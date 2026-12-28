// The logins of a persistent volume's store (doc/login-brokering-internals.md, "A brokered login in the store"): per
// login of the catalog, the placeholders that the sandbox holds, the real tokens that they stand for, and the account
// that the login named. The store is a plaintext file that the sandbox cannot read (doc/design.md, "The persistent
// volume's store").

package agentsandbox.egress

import java.nio.charset.StandardCharsets
import java.nio.file.Path

/**
 * What makes a string a token's placeholder: the whole placeholder of an opaque token, or the signature of a JWT's.
 * A JWT's placeholder keeps the real token's header and claims, which the client reads, so any header and claims
 * with this signature are the placeholder, and an older one that a client kept still works.
 */
case class Placeholder(shape: TokenShape, secret: String):

  /** The placeholder that stands for `real`, or None for a JWT placeholder of a token that is no JWT. */
  def standingFor(real: String): Option[String] =
    shape match
      case TokenShape.Opaque => Some(secret)
      case TokenShape.Jwt    => TokenBody.jwtParts(real).map((header, claims, _) => s"$header.$claims.$secret")

  def matches(sent: String): Boolean =
    shape match
      case TokenShape.Opaque => sent == secret
      case TokenShape.Jwt    => TokenBody.jwtParts(sent).exists(_(2) == secret)

/** The account that a login's response named. `scopes` are the login's, which bound every refresh. `email` is
  * recorded only where the response says that the address is verified, for a login that declares `email-verified`. */
case class StoredAccount(
  user: Option[String] = None,
  org: Option[String] = None,
  project: Option[String] = None,
  scopes: Vector[String] = Vector.empty,
  email: Option[String] = None,
  orgName: Option[String] = None,
  projectName: Option[String] = None,
)

/** A further token that the provider issued under a login, with a placeholder of its own, until `ends`, in seconds
  * since the epoch. */
case class IssuedToken(placeholder: Placeholder, token: String, ends: Long):
  override def toString: String = s"IssuedToken($ends)"

/** A volume's login. The store keeps no real ID token: its placeholder resolves nowhere. `issued` are inside the login
  * that they were issued under, so a new login, a revoke and --reset-login retire them too. */
case class StoredLogin(
  access: Placeholder,
  accessToken: String,
  refresh: Placeholder,
  refreshToken: String,
  id: Option[Placeholder],
  account: StoredAccount,
  issued: Vector[IssuedToken] = Vector.empty,
):
  override def toString: String = s"StoredLogin(${account.email.getOrElse("-")})"

  /** The real access token, when `sent` is this login's access placeholder. */
  def resolveAccess(sent: String): Option[String] = Option.when(access.matches(sent))(accessToken)

  /** The real token that `sent` stands for at the login's API hosts: the access token or an issued one. */
  def resolve(sent: String): Option[String] =
    resolveAccess(sent).orElse(issued.find(_.placeholder.matches(sent)).map(_.token))

  /** The login without the issued tokens that ended LoginStore.EndedKeptSeconds before `now`, in seconds since the
    * epoch, or earlier. */
  def withoutEnded(now: Long): StoredLogin =
    copy(issued = issued.filter(_.ends > now - LoginStore.EndedKeptSeconds))

  /** The real refresh token, when `sent` is this login's refresh placeholder. */
  def resolveRefresh(sent: String): Option[String] = Option.when(refresh.matches(sent))(refreshToken)

/**
 * The logins of the store at `directory`, by the catalog's login names. Every decision that depends on a login
 * reads it here, under the lock, so a login or a dropped login in one proxy applies to the next request in
 * every other.
 */
final class LoginStore(directory: Path, now: () => java.time.Instant = () => java.time.Instant.now()):
  private val lock = VolumeLayout.storeLock(directory)
  private val file = directory.resolve(LoginStore.File)

  private def stored(): Map[String, StoredLogin] =
    VolumeLayout.storedText(file).fold(Map.empty)(LoginStore.parse(file.toString, _))

  /** The logins, read under the shared lock: the read waits while another proxy changes them. A file that does not
    * parse is refused with IllegalArgumentException, naming the file. */
  def logins(): Map[String, StoredLogin] = reading(identity)

  /** Runs `use` on the logins under the shared lock, so that no change happens before `use` returns. */
  def reading[A](use: Map[String, StoredLogin] => A): A = lock.holding(shared = true)(use(stored()))

  /**
   * Changes the logins under the exclusive lock, held from the read to the write: `change` gets the logins and
   * returns the logins to keep and its own result. A refresh runs its exchange with the provider inside `change`,
   * so refreshes serialize, and each sends the newest refresh token.
   *
   * - `change` gets no issued token that ended long ago (StoredLogin.withoutEnded), so every write drops those of every
   *   login.
   * - The whole file is written, and only when `change` changes the logins that it got (VolumeLayout.replaceStoreFile).
   *   A request that changes no login, such as a revoke of another token, then needs no write that could fail.
   * - A `change` that throws leaves the file as it is.
   * - `written` gets the logins before and after a write, still under the lock, so that what it reports keeps the
   *   order of the writes across proxies.
   */
  def update[A](
    change: Map[String, StoredLogin] => (Map[String, StoredLogin], A),
    written: (Map[String, StoredLogin], Map[String, StoredLogin]) => Unit = (_, _) => (),
  ): A =
    lock.holding(shared = false):
      val time = now().getEpochSecond
      val before = stored().view.mapValues(_.withoutEnded(time)).toMap
      val (after, result) = change(before)
      if after != before then
        VolumeLayout.replaceStoreFile(file, LoginStore.text(after))
        written(before, after)
      result

object LoginStore:

  val File = "logins"

  /** The longest logins file that a proxy reads. A login holds two tokens of at most a request head's length. */
  val MaxBytes: Int = 1024 * 1024

  /** The longest file that a write for an issued token may produce. The rest is for the logins and refreshes that
    * follow: a proxy reads no file over MaxBytes, and a process in the sandbox can ask for issued tokens without a
    * limit. */
  val MaxBytesIssuing: Int = MaxBytes / 2

  /** How long an issued token stays after its end. Its client then gets the provider's answer to an expired token, not
    * this proxy's refusal of an unknown one, also where a computer slept past the end. */
  val EndedKeptSeconds: Long = 24 * 60 * 60

  /** The file's text: one JSON object, with a member per login in the order of their names. */
  def text(logins: Map[String, StoredLogin]): String =
    def string(value: String) = TokenBody.jsonString(value)
    def members(fields: Seq[(String, Option[String])]): String =
      fields.collect { case (name, Some(spelled)) => s"${string(name)}: $spelled" }.mkString("{", ", ", "}")
    def placeholder(placeholder: Placeholder, token: Option[String], ends: Option[Long] = None) =
      members(
        Vector(
          "shape" -> Some(string(placeholder.shape.spelled)),
          "secret" -> Some(string(placeholder.secret)),
          "token" -> token.map(string),
          "ends" -> ends.map(_.toString),
        ),
      )
    def account(account: StoredAccount) =
      members(
        Vector(
          "user" -> account.user.map(string),
          "org" -> account.org.map(string),
          "project" -> account.project.map(string),
          "scopes" -> Some(account.scopes.map(string).mkString("[", ", ", "]")),
          "email" -> account.email.map(string),
          "org-name" -> account.orgName.map(string),
          "project-name" -> account.projectName.map(string),
        ),
      )
    val entries = logins.toVector.sortBy(_(0)).map: (name, login) =>
      val fields = members(
        Vector(
          "access" -> Some(placeholder(login.access, Some(login.accessToken))),
          "refresh" -> Some(placeholder(login.refresh, Some(login.refreshToken))),
          "id" -> login.id.map(placeholder(_, None)),
          "account" -> Some(account(login.account)),
          "issued" -> Option.when(login.issued.nonEmpty):
            login.issued.map(issued => placeholder(issued.placeholder, Some(issued.token), Some(issued.ends)))
              .mkString("[", ", ", "]"),
        ),
      )
      s"  ${string(name)}: $fields"
    if entries.isEmpty then "{}\n" else entries.mkString("{\n", ",\n", "\n}\n")

  /** The logins of a file's text. A text that lacks a part which `text` always writes, or holds one in a form that
    * `text` does not write, is refused with IllegalArgumentException, naming the file and never a token. A member with
    * a name that `text` does not write is ignored, and the next write drops it. */
  def parse(file: String, text: String): Map[String, StoredLogin] =
    def refuse(problem: String): Nothing =
      throw IllegalArgumentException(s"$file: $problem; only the egress proxy writes it")
    def members(value: Option[BodyValue], subject: String): Vector[(String, BodyValue)] =
      value match
        case Some(BodyValue.Members(fields)) => fields
        case _                               => refuse(s"$subject is not an object")
    def string(fields: Vector[(String, BodyValue)], name: String): Option[String] =
      fields.collectFirst { case (`name`, value) => value }.map:
        case BodyValue.Text(text, _, _) => text
        case _                          => refuse(s"a $name is not a string")
    def required(fields: Vector[(String, BodyValue)], name: String, subject: String): String =
      string(fields, name).getOrElse(refuse(s"$subject has no $name"))
    def placeholder(fields: Vector[(String, BodyValue)], kind: String, subject: String): (Placeholder, Option[String]) =
      spelled(members(fields.collectFirst { case (`kind`, value) => value }, s"$subject's $kind token"), kind, subject)
    def spelled(own: Vector[(String, BodyValue)], kind: String, subject: String): (Placeholder, Option[String]) =
      val shape = TokenShape.named(required(own, "shape", s"$subject's $kind token"))
        .getOrElse(refuse(s"$subject's $kind token has a shape that is neither opaque nor jwt"))
      val secret = required(own, "secret", s"$subject's $kind token")
      val token = string(own, "token")
      (Vector(s"the placeholder of $subject's $kind token" -> Some(secret), s"$subject's $kind token" -> token))
        .foreach((what, value) => value.flatMap(CredentialGrammar.valueProblem(what, _)).foreach(refuse))
      (Placeholder(shape, secret), token)
    def issued(value: BodyValue, subject: String): IssuedToken =
      val own = members(Some(value), s"$subject's issued token")
      val (placeholder, token) = spelled(own, "issued", subject)
      val ends = own.collectFirst { case ("ends", BodyValue.Literal(number)) => number }.flatMap(_.toLongOption)
      IssuedToken(
        placeholder, token.getOrElse(refuse(s"$subject has an issued token without its value")),
        ends.getOrElse(refuse(s"$subject has an issued token without its end")),
      )
    val root = TokenBody.parse(BodyFormat.Json, text.getBytes(StandardCharsets.UTF_8), MaxBytes)
      .fold(problem => refuse(s"the file holds $problem"), _.root)
    root.fields.map: (name, value) =>
      val subject = s"the login ${TokenBody.shown(name)}"
      val fields = members(Some(value), subject)
      val (access, accessToken) = placeholder(fields, "access", subject)
      val (refresh, refreshToken) = placeholder(fields, "refresh", subject)
      val id = Option.when(fields.exists(_(0) == "id"))(placeholder(fields, "id", subject)(0))
      val account = members(fields.collectFirst { case ("account", value) => value }, s"$subject's account")
      val scopes = account.collectFirst { case ("scopes", BodyValue.Items(values)) => values } match
        case Some(values) =>
          values.map:
            case BodyValue.Text(scope, _, _) => scope
            case _                           => refuse(s"$subject has a scope that is not a string")
        case None => refuse(s"$subject's account has no scopes")
      name -> StoredLogin(
        access, accessToken.getOrElse(refuse(s"$subject has no access token")),
        refresh, refreshToken.getOrElse(refuse(s"$subject has no refresh token")),
        id,
        StoredAccount(
          string(account, "user"), string(account, "org"), string(account, "project"), scopes,
          string(account, "email"), string(account, "org-name"), string(account, "project-name"),
        ),
        fields.collectFirst { case ("issued", value) => value } match
          case None                          => Vector.empty
          case Some(BodyValue.Items(values)) => values.map(issued(_, subject))
          case Some(_)                       => refuse(s"$subject's issued tokens are not a list"),
      )
    .toMap
