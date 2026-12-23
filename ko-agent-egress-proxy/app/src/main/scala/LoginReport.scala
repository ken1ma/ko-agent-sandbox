// The report of a volume's logins, which a proxy logs at its start and after each write that changes it, and which
// the launcher saves for each launch's banner (doc/login-brokering-internals.md, "Brokered agent logins").

package agentsandbox.egress

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.format.DateTimeParseException

/** What the banner shows of a login: the email address that the store records, the names, and the user's ID at the
  * provider, by which `account-id=` declares the account. */
case class ReportedLogin(
  email: Option[String] = None,
  organizationName: Option[String] = None,
  workspaceName: Option[String] = None,
  id: Option[String] = None,
)

/** A report: the instant that the proxy logged it, and the volume's logins by name. */
case class LoginReport(at: Instant, logins: Map[String, ReportedLogin]):

  /**
   * The log line: `logins reported: <instant> <JSON object>`.
   *
   * - The ID and the names come from a body, which an attacker's sign-in chooses. JSON's escapes keep every character
   *   outside printable ASCII out of the line, so a name adds no line and no control character to the log.
   * - The stamp of the log's lines has whole seconds, and two proxies on a volume can report within one second. The
   *   line's own instant orders the reports: every proxy on a volume runs on one kernel, and logs its report under
   *   the store's lock.
   */
  def line: String =
    def member(name: String, value: Option[String]) = value.map(spelled => s"${TokenBody.jsonString(name)}: " +
      TokenBody.jsonString(spelled))
    val entries = logins.toVector.sortBy(_(0)).map: (name, login) =>
      val fields = Vector(
        member("email", login.email),
        member(AccountLabel.Id.spelled, login.id),
        member("organization-name", login.organizationName),
        member("workspace-name", login.workspaceName),
      ).flatten
      s"${TokenBody.jsonString(name)}: ${fields.mkString("{", ", ", "}")}"
    s"${LoginReport.LineHead}$at ${entries.mkString("{", ", ", "}")}"

object LoginReport:

  val LineHead = "logins reported: "

  def of(at: Instant, logins: Map[String, StoredLogin]): LoginReport =
    LoginReport(
      at,
      logins.map: (name, login) =>
        val account = login.account
        name -> ReportedLogin(account.email, account.organizationName, account.workspaceName, account.user),
    )

  /** The report that a line holds after its stamp, or None for any other line and for one that does not parse. */
  def parse(line: String): Option[LoginReport] =
    Option.when(line.startsWith(LineHead))(line.stripPrefix(LineHead)).flatMap: rest =>
      rest.split(" ", 2) match
        case Array(instant, json) =>
          for
            at <-
              try Some(Instant.parse(instant))
              catch case _: DateTimeParseException => None
            // A report holds what the store holds of each login, escaped, so the store's bound bounds it.
            parsed <- TokenBody.parse(BodyFormat.Json, json.getBytes(StandardCharsets.UTF_8), LoginStore.MaxBytes)
              .toOption
            logins <- parsed.root.fields.foldLeft(Option(Map.empty[String, ReportedLogin])):
              case (done, (name, BodyValue.Members(fields))) =>
                def text(field: String) = fields.collectFirst { case (`field`, BodyValue.Text(value, _, _)) => value }
                val login = ReportedLogin(
                  text("email"), text("organization-name"), text("workspace-name"), text(AccountLabel.Id.spelled),
                )
                done.map(_ + (name -> login))
              case _ => None
          yield LoginReport(at, logins)
        case _ => None

  /** The latest report in a proxy's log, with or without the lines' stamps (LogHelper.unstamped). */
  def latestIn(log: String): Option[LoginReport] =
    log.linesIterator.map(line => LogHelper.unstamped(line).getOrElse(line)).flatMap(parse).maxByOption(_.at)
