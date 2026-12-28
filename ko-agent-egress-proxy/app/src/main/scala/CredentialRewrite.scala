// The rewrite of a request head for brokered credentials (doc/egress-proxy.md, "Where the value goes"). This file
// holds:
//
// - the substitution of each value for its placeholder, in the one place that the value's binding names;
// - the target as the audit line prints it.
//
// The rewrite is pure, so the tests exercise it with only heads. AgentEgressProxy applies the rewrite before it
// authorizes a request.

package agentsandbox.egress

import java.nio.charset.StandardCharsets
import scala.annotation.tailrec

import HTTPHelper.HttpRequestHead

/** A head with brokered values substituted, and the names of the bindings whose value it carries. */
case class Substituted(head: HttpRequestHead, injected: Vector[String])

object CredentialRewrite:

  extension (head: HttpRequestHead)
    /**
     * The head with each brokered value in place of its placeholder, for a request to `host`.
     *
     * - A credential is substituted only where its binding covers the request and the whole token in its one
     *   place equals its placeholder. The token is one of these:
     *   - in `Authorization`, the token of `Bearer` or `token`, or `Basic`'s password half;
     *   - the whole value of another bound header;
     *   - the percent-decoded value of a bound query parameter.
     * - Each occurrence of the place is rewritten on its own. So a header or parameter sent twice keeps one
     *   meaning, whichever occurrence the origin reads.
     * - A placeholder anywhere else is forwarded as it is: it authenticates nothing.
     * - `logins` are the substitutes of the brokered logins at `host`, which the caller selected (LoginBrokering).
     */
    def withCredentials(
      host: String,
      credentials: Seq[BrokeredCredential],
      logins: Seq[Substitute] = Vector.empty,
    ): Substituted =
      withSubstitutes(credentials.filter(_.binding.covers(host, head.path)).map(_.substitute) ++ logins)

    /** The head with the value of each of `bound` in its placeholder's place, as withCredentials describes, for
      * substitutes that cover the request. One pass judges each token as the client sent it: a value that the pass
      * puts in is never read as another substitute's placeholder. */
    def withSubstitutes(bound: Seq[Substitute]): Substituted =
      val headerResults = head.headers.map: (spelledName, value) =>
        // A header that this hop removes never reaches the origin, so its value is left, and no inject= names it.
        val replaced = if head.forwards(spelledName) then headerWith(spelledName, value, bound) else None
        replaced match
          case Some((newValue, substitute)) => (spelledName -> newValue, Some(substitute.name))
          case None                         => (spelledName -> value, None)

      val parameterResults = head.query.split("&", -1).toVector.map: piece =>
        parameterWith(piece, bound) match
          case Some((newPiece, substitute)) => (newPiece, Some(substitute.name))
          case None                         => (piece, None)
      val rewrittenQuery = parameterResults.map(_(0)).mkString("&")

      val rewrittenTarget = if head.target.contains('?') then s"${head.path}?$rewrittenQuery" else head.target
      Substituted(
        head.copy(target = rewrittenTarget, headers = headerResults.map(_(0))),
        (headerResults ++ parameterResults).flatMap(_(1)).distinct,
      )

    /** The target as the audit line prints it. Each parameter whose value is a placeholder prints that value as
      * its binding's name, and so does each placeholder spelled out anywhere else. The name of a parameter whose value
      * is a placeholder prints as sent (doc/TODO.md has the gap). A percent-escaped spelling prints as sent, except as
      * the whole value of a parameter. */
    def printedTarget(credentials: Seq[BrokeredCredential], logins: Seq[Substitute] = Vector.empty): String =
      def named(text: String): String =
        credentials.foldLeft(text)((printed, credential) =>
          printed.replace(credential.placeholder, credential.binding.name),
        )
      if !head.target.contains('?') then named(head.target)
      else
        val pieces = head.query.split("&", -1).toVector.map: piece =>
          val (name, value) = piece.span(_ != '=')
          val decoded = Option.when(value.nonEmpty)(percentDecoded(value.drop(1)))
          // A login's access placeholder has no one spelling, so it prints as its name only as the value of the
          // parameter that the login declares.
          def login = logins.find: substitute =>
            substitute.place == CredentialPlace.Parameter(percentDecoded(name))
              && decoded.exists(substitute.valueFor(_).isDefined)
          credentials.find(credential => decoded.contains(credential.placeholder)) match
            case Some(credential) => s"$name=${credential.binding.name}"
            case None             => login.fold(named(piece))(substitute => s"$name=${substitute.name}")
        s"${named(head.path)}?${pieces.mkString("&")}"

  /** The value behind `token` in the first of `candidates` whose placeholder it is, with that substitute. */
  private def resolved(token: String, candidates: Seq[Substitute]): Option[(String, Substitute)] =
    candidates.iterator.flatMap(substitute => substitute.valueFor(token).map(_ -> substitute)).nextOption()

  /** The header's value with a value of `bound` substituted, and its substitute, when the header is a substitute's
    * place and its token is that substitute's placeholder. */
  def headerWith(spelledName: String, value: String, bound: Seq[Substitute]): Option[(String, Substitute)] =
    val candidates = bound.filter:
      _.place match
        case CredentialPlace.Header(name) => name.equalsIgnoreCase(spelledName)
        case _                            => false
    if candidates.isEmpty then None
    else if spelledName.equalsIgnoreCase("Authorization") then authorizationWith(value, candidates)
    else resolved(value, candidates)

  /** One query piece, `<name>=<value>` as sent, with a value of `bound` substituted, and its substitute, when the
    * decoded name is a substitute's place and the decoded value is its placeholder. */
  def parameterWith(piece: String, bound: Seq[Substitute]): Option[(String, Substitute)] =
    val (spelledName, value) = piece.span(_ != '=')
    val candidates = bound.filter(_.place == CredentialPlace.Parameter(percentDecoded(spelledName)))
    Option.when(value.nonEmpty)(percentDecoded(value.drop(1))).flatMap(resolved(_, candidates))
      .map((real, substitute) => (s"$spelledName=${percentEncoded(real)}", substitute))

  /** An `Authorization` value split into its scheme, the spaces after the scheme, and its token. None when one of
    * the three is empty. */
  def authorizationParts(value: String): Option[(String, String, String)] =
    val scheme = value.takeWhile(_ != ' ')
    val separator = value.drop(scheme.length).takeWhile(_ == ' ')
    val token = value.drop(scheme.length + separator.length)
    Option.when(scheme.nonEmpty && separator.nonEmpty && token.nonEmpty)((scheme, separator, token))

  /** The `Authorization` schemes whose token the rewrite substitutes. Their tokens stay the same across requests,
    * unlike a scheme that signs each request (RequestAudit counts them). */
  val SubstitutedSchemes: Vector[String] = Vector("Bearer", "token", "Basic")

  /** Replaces the token after `Bearer` or `token`, or the password half after `Basic`, when that token or half is a
    * placeholder. Any other scheme stays as sent. The scheme's spelling and the spaces after it are kept. */
  private def authorizationWith(value: String, candidates: Seq[Substitute]): Option[(String, Substitute)] =
    authorizationParts(value).flatMap: (scheme, separator, token) =>
      if scheme.equalsIgnoreCase("Bearer") || scheme.equalsIgnoreCase("token") then
        resolved(token, candidates).map((real, substitute) => (s"$scheme$separator$real", substitute))
      else if scheme.equalsIgnoreCase("Basic") then
        val decoded =
          try Some(String(java.util.Base64.getDecoder.decode(token), StandardCharsets.ISO_8859_1))
          catch case _: IllegalArgumentException => None
        decoded.flatMap: pair =>
          val (user, password) = pair.span(_ != ':')
          Option.when(password.nonEmpty)(password.drop(1)).flatMap(resolved(_, candidates)).map: (real, substitute) =>
            val encoded = java.util.Base64.getEncoder.encodeToString(
              s"$user:$real".getBytes(StandardCharsets.ISO_8859_1),
            )
            (s"$scheme$separator$encoded", substitute)
      else None

  /**
   * One decode pass, which keeps a malformed escape as it is. Whichever way the sandbox spelled a bound
   * parameter, the origin reads the parameter's name and value decoded.
   *
   * - GitHelper has a decoder of its own, and says why the two do not share one.
   * - This decoder decides a substitution, and one pass is safe for that decision. An origin that decodes
   *   otherwise reads a name or a value that this pass did not match. The value is then not substituted, and the
   *   origin answers the placeholder with 401.
   */
  def percentDecoded(text: String): String =
    val out = StringBuilder()
    @tailrec
    def loop(index: Int): String =
      if index >= text.length then out.toString
      else if text.charAt(index) == '%' && index + 2 < text.length
        && Character.digit(text.charAt(index + 1), 16) >= 0 && Character.digit(text.charAt(index + 2), 16) >= 0
      then
        out.append(Integer.parseInt(text.substring(index + 1, index + 3), 16).toChar)
        loop(index + 3)
      else
        out.append(text.charAt(index))
        loop(index + 1)
    loop(0)

  /** RFC 3986's unreserved characters as they are, every other byte as `%XX`. The value grammar admits `&`, `=`,
    * `#` and `%`, which would split or re-parse the query if sent raw. A form value is spelled the same way
    * (TokenBody.formEncoded). */
  def percentEncoded(value: String): String =
    value.getBytes(StandardCharsets.UTF_8).map: byte =>
      val char = (byte & 0xff).toChar
      if char.isLetterOrDigit && char < 0x80 || "-._~".contains(char) then char.toString
      else f"%%${byte & 0xff}%02X"
    .mkString
