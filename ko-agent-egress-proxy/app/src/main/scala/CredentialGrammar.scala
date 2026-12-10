// This file holds:
//
// - what a brokered credential may be (doc/egress-proxy.md, "Where the value goes");
// - the binding, which says where the credential goes;
// - the lines from which a proxy reads its bindings.
//
// The launcher's jar compiles this file too, so `--egress-cred` and the proxy's start-up run the same checks
// (build.sbt).

package agentsandbox.egress

import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.Locale
import scala.annotation.tailrec

import IPAddrHelper.{isIpLiteral, normalizeHost}

/** Where a binding's value is substituted. */
enum CredentialPlace:
  case Header(name: String)
  case Parameter(name: String)

  /** As a binding spells it after the host: `:<header>` or `?<param>`. */
  def spelled: String = this match
    case Header(name)    => s":$name"
    case Parameter(name) => s"?$name"

  /** As the launch banner shows it: `Authorization` or `?sig`. */
  def shown: String = this match
    case Header(name)    => name
    case Parameter(name) => s"?$name"

/** `<name>@<host>[/<prefix>/][:<header>|?<param>]`, with `/` as the prefix of a binding naming none. */
case class CredentialBinding(name: String, host: String, prefix: String, place: CredentialPlace):
  def spelled: String = s"$name@$target${place.spelled}"

  /** The host and the prefix a binding names, as it spells them: `api.github.com`, `h.example/owner/`. */
  def target: String = if prefix == RulePath.Root then host else s"$host$prefix"

  /** Whether this binding's value may go with a request to `requestHost` at `path`. Under a prefix, the path must be
    * literal, as under a rule's own path: a spelling that the origin decodes could leave the prefix. */
  def covers(requestHost: String, path: String): Boolean =
    requestHost == host
      && (prefix == RulePath.Root || RulePath.literalPathProblem(path).isEmpty && RulePath.contains(prefix, path))

/** A binding with what the sandbox holds for it and what the origin receives in its place. */
case class BrokeredCredential(binding: CredentialBinding, placeholder: String, value: String):
  override def toString: String = s"BrokeredCredential(${binding.spelled})"

object CredentialGrammar:

  /** The longest value. A value travels in a request head, and the proxy reads no head longer than this. The bound
    * is set against the tokens and the origins' limits (doc/egress-proxy.md, "Where the value goes"). */
  val MaxValueBytes: Int = AgentEgressProxy.MaxHttpHeaderBytes

  /** The headers this proxy reads or removes: a value bound to one would never reach the origin as that header,
    * and Host, the framing pair and Upgrade route or frame the request. */
  val RefusedHeaders: Set[String] = HTTPHelper.ConnectionProtectedHeaders ++ HTTPHelper.HopByHopHeaders

  val DefaultPlace: CredentialPlace = CredentialPlace.Header("Authorization")

  val MaxBindings = 256

  /** The longest binding, as `CredentialBinding.spelled` writes it. The head of a request that a binding applies to
    * holds the binding's host, prefix and header or parameter name, and that head is no longer than this. */
  val MaxBindingBytes: Int = AgentEgressProxy.MaxHttpHeaderBytes

  /** A binding, a placeholder and a value at their longest, and the two spaces between them. */
  private val MaxLineBytes = MaxBindingBytes + 2 * MaxValueBytes + 2

  /** Set to StdinValue in a proxy's environment, this variable tells the proxy that its bindings follow on its
    * standard input. Without the variable, the proxy reads nothing from its standard input. */
  val StdinVariable = "EGRESS_CREDS"
  val StdinValue = "stdin"

  /** A value is 1 to MaxValueBytes bytes of visible ASCII, so it cannot end a field, start another, or alter framing.
    * `subject` names the value in the refusal, which never contains the value itself. */
  def valueProblem(subject: String, value: String): Option[String] =
    if value.isEmpty then Some(s"$subject is empty")
    else
      value.indexWhere(char => char < 0x21 || char > 0x7e) match
        // Every char before the first refused one is ASCII, so its index is its byte offset.
        case -1 if value.length > MaxValueBytes => Some(s"$subject is longer than $MaxValueBytes bytes")
        case -1                                 => None
        case offset => Some(s"$subject contains a character outside visible ASCII, at offset $offset")

  /** The launcher's one test of a variable name, for `--env` as for a binding. */
  def environmentName(name: String): Boolean = name.matches("[A-Za-z_][A-Za-z0-9_]*")

  /** environmentName's rule, as a refusal states it. */
  val EnvironmentNameForm = "a letter or _, then letters, digits and _"

  def boundTwice(name: String): String = s"$name is bound twice; bind each variable to one host"

  /** A parameter frames nothing, so its name is free within the value grammar. The exceptions are the characters
    * that would split or end the query, and `+`, which a form parser reads as a space: the origin would read `a+b`
    * as `a b`. */
  private def parameterProblem(name: String): Option[String] =
    Option.when(name.isEmpty || name.exists(char => char < 0x21 || char > 0x7e || "&=#+".contains(char)))(
      s"'$name' is not a query parameter name: visible ASCII without &, =, # or +",
    )

  /**
   * Parses `<name>@<host>[/<prefix>/][:<header>|?<param>]`.
   *
   * - The host ends at the first `/`, `:` or `?`. A prefix runs to its last `/`, and the place follows the prefix.
   * - A refusal says what is wrong and what a binding is instead.
   * - A caller that restricts names further refuses them itself, as the launcher refuses `KO_AGENT_SANDBOX_*`.
   */
  def parseBinding(spelled: String): Either[String, CredentialBinding] =
    spelled.indexOf('@') match
      case -1 =>
        Left("a credential needs a host; to set the value itself in the sandbox, use --env=<name>")
      case at =>
        val name = spelled.take(at)
        if name.contains('=') then
          Left(
            "a credential's value is not given on the command line; set the variable for the launch and pass " +
              "<name>@<host>",
          )
        else if !environmentName(name) then
          Left(s"'$name' is not an environment variable name: $EnvironmentNameForm")
        else
          val rest = spelled.drop(at + 1)
          val hostEnd = rest.indexWhere(char => char == '/' || char == ':' || char == '?') match
            case -1    => rest.length
            case index => index
          val (prefix, placeText) =
            if rest.lift(hostEnd).contains('/') then
              val lastSlash = rest.lastIndexOf('/')
              (rest.substring(hostEnd, lastSlash + 1), rest.drop(lastSlash + 1))
            else (RulePath.Root, rest.drop(hostEnd))
          for
            host <- bindingHost(rest.take(hostEnd))
            _ <- prefixProblem(prefix).toLeft(())
            place <- parsePlace(placeText)
            binding = CredentialBinding(name, host, prefix, place)
            // Every character of a parsed binding is ASCII, so its length is its bytes.
            _ <- Either.cond(
              binding.spelled.length <= MaxBindingBytes, (),
              s"a binding is at most $MaxBindingBytes bytes; this one is ${binding.spelled.length}, written " +
                "with its host normalized and its place named",
            )
          yield binding

  private def bindingHost(spelled: String): Either[String, String] =
    if spelled.isEmpty then Left("a credential needs a host after @")
    else
      try
        val host = normalizeHost(spelled)
        if isIpLiteral(host) then Left(s"'$spelled' is an IP literal; a credential is bound to a hostname")
        else Right(host)
      catch case ex: BadRequest => Left(s"'$spelled' is not a hostname: ${ex.getMessage}")

  /** A prefix is a rule's path in canonical form, and a tree: the prefix names the requests under it. */
  private def prefixProblem(prefix: String): Option[String] =
    if prefix == RulePath.Root then None
    else if prefix.contains('?') then Some("a prefix ends at its last /, before ?<param>")
    else
      RulePath.literalPathProblem(prefix)
        .map(problem => s"a prefix has $problem; it is written in canonical form, as a rule's path is")

  private def parsePlace(text: String): Either[String, CredentialPlace] =
    if text.isEmpty then Right(DefaultPlace)
    else if text.contains(':') && text.contains('?') then
      Left("a binding names one place: :<header> or ?<param>, not both")
    else if text.startsWith(":") then headerPlace(text.drop(1))
    else if text.startsWith("?") then
      val name = text.drop(1)
      parameterProblem(name).toLeft(CredentialPlace.Parameter(name))
    else Left(s"'$text' follows the host; a binding is <name>@<host>[/<prefix>/][:<header>|?<param>]")

  /** Any header name but those the proxy reads or removes, kept as the user spells it. `Authorization` is the
    * default place, and the rewrite finds its token after the scheme. */
  private def headerPlace(name: String): Either[String, CredentialPlace] =
    val folded = name.toLowerCase(Locale.ROOT)
    if name.nonEmpty && name.forall(_.isDigit) then
      Left(s"'$name' is a port, not a header name; a credential is bound to a hostname, reached on port 443 only")
    else if name.isEmpty || !name.forall(HTTPHelper.isHttpTokenChar) then
      Left(s"'$name' is not a header name: only letters, digits and !#$$%&'*+-.^_`|~")
    else if RefusedHeaders(folded) then
      Left(s"the proxy reads or removes $name; bind the header the service authenticates with")
    else if folded == "authorization" then Right(DefaultPlace)
    else Right(CredentialPlace.Header(name))

  /** One binding's line: the binding, the placeholder and the value, each without a space. */
  private def bindingLine(credential: BrokeredCredential): String =
    s"${credential.binding.spelled} ${credential.placeholder} ${credential.value}"

  /** The whole input a proxy reads: a count line, then one line per binding, nothing after them. */
  def bindingInput(credentials: Seq[BrokeredCredential]): String =
    (credentials.size.toString +: credentials.map(bindingLine)).map(_ + "\n").mkString

  /** bindingInput as written to a pipe: every byte is ASCII, which the value grammar guarantees. */
  def bindingBytes(credentials: Seq[BrokeredCredential]): Array[Byte] =
    bindingInput(credentials).getBytes(StandardCharsets.US_ASCII)

  /**
   * Reads what bindingInput wrote, one byte at a time and no further, so the read neither waits for the end of
   * input nor takes a byte that belongs to another reader. Every binding passes the launcher's checks again. A
   * refusal names the binding, never the value.
   */
  def readBindings(in: InputStream): Either[String, Vector[BrokeredCredential]] =
    readLine(in).flatMap: countText =>
      HTTPHelper.parseDecimal(countText).filter(_ <= MaxBindings).map(_.toInt) match
        case None => Left(s"the bindings' count line is '$countText', not a count up to $MaxBindings")
        case Some(count) =>
          val read = (1 to count).foldLeft[Either[String, Vector[BrokeredCredential]]](Right(Vector.empty)):
            (credentials, _) => credentials.flatMap(done => readLine(in).flatMap(parseBindingLine).map(done :+ _))
          read.flatMap(checkDistinct)

  private def readLine(in: InputStream): Either[String, String] =
    val bytes = java.io.ByteArrayOutputStream()
    @tailrec
    def loop(): Either[String, String] =
      in.read() match
        case -1                              => Left("the bindings ended before their count")
        case 0x0a                            => Right(String(bytes.toByteArray, StandardCharsets.ISO_8859_1))
        case _ if bytes.size >= MaxLineBytes => Left("a binding line is longer than a binding can be")
        case byte =>
          bytes.write(byte)
          loop()
    loop()

  private def parseBindingLine(line: String): Either[String, BrokeredCredential] =
    line.split(" ", -1) match
      case Array(spelled, placeholder, value) =>
        for
          binding <- parseBinding(spelled)
          _ <- valueProblem(s"the placeholder of ${binding.name}", placeholder).toLeft(())
          _ <- valueProblem(binding.name, value).toLeft(())
        yield BrokeredCredential(binding, placeholder, value)
      case _ => Left("a binding line is not <binding> <placeholder> <value>")

  private def checkDistinct(credentials: Vector[BrokeredCredential]): Either[String, Vector[BrokeredCredential]] =
    val names = credentials.map(_.binding.name)
    val placeholders = credentials.map(_.placeholder)
    names.diff(names.distinct).headOption match
      case Some(duplicate) => Left(boundTwice(duplicate))
      case None if placeholders.distinct.size != placeholders.size => Left("two bindings share a placeholder")
      case None => Right(credentials)
