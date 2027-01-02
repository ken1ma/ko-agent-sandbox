// The report of a volume's logins, which a proxy logs at its start and after each write that changes it, and which
// the launcher saves for each launch's banner (doc/login-brokering-internals.md, "Brokered agent logins").

package agentsandbox.egress

import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.format.DateTimeParseException

/** What the banner shows of a login: the email address that the store records, the names, and the user's ID at the
  * provider, by which `user=` allows the account. */
case class ReportedLogin(
  email: Option[String] = None,
  orgName: Option[String] = None,
  projectName: Option[String] = None,
  id: Option[String] = None,
)

/** A report: the instant that the proxy logged it, and the volume's logins by name. */
case class LoginReport(at: Instant, logins: Map[String, ReportedLogin]):

  /**
   * The log line: `logins reported: <instant> <JSON object>`.
   *
   * - The ID and the names come from a body, which an attacker's login chooses. JSON's escapes keep every character
   *   outside printable ASCII out of the line, so a name adds no line and no control character to the log.
   * - The stamp of the log's lines is cut to the millisecond, and two proxies on a volume can report within one. The
   *   line's own instant, which is as precise as the clock, orders the reports: every proxy on a volume runs on one
   *   kernel, and logs its report under the store's lock.
   */
  def line: String = lineAfter(LoginReport.LineHead)

  /** `line` under another head, such as LoginReport.HeldHead. */
  def lineAfter(head: String): String =
    def member(name: String, value: Option[String]) = value.map(spelled => s"${TokenBody.jsonString(name)}: " +
      TokenBody.jsonString(spelled))
    val entries = logins.toVector.sortBy(_(0)).map: (name, login) =>
      val fields = Vector(
        member("email", login.email),
        member(AccountLabel.User.spelled, login.id),
        member("org-name", login.orgName),
        member("project-name", login.projectName),
      ).flatten
      s"${TokenBody.jsonString(name)}: ${fields.mkString("{", ", ", "}")}"
    s"$head$at ${entries.mkString("{", ", ", "}")}"

object LoginReport:

  val LineHead = "logins reported: "

  /** Starts the line that reports the held login (LoginHold), or no login after its client revoked it. */
  val HeldHead = "login held: "

  def of(at: Instant, logins: Map[String, StoredLogin]): LoginReport =
    LoginReport(
      at,
      logins.map: (name, login) =>
        val account = login.account
        name -> ReportedLogin(account.email, account.orgName, account.projectName, account.user),
    )

  /** The report that a line holds after its stamp, or None for any other line and for one that does not parse. */
  def parse(line: String, head: String = LineHead): Option[LoginReport] =
    Option.when(line.startsWith(head))(line.stripPrefix(head)).flatMap: rest =>
      rest.split(" ", 2) match
        case Array(instant, json) =>
          for
            at <-
              try Some(Instant.parse(instant))
              catch case _: DateTimeParseException => None
            // A report holds what the store holds of each login, escaped, so the store's size limit applies to it.
            parsed <- TokenBody.parse(BodyFormat.Json, json.getBytes(StandardCharsets.UTF_8), LoginStore.MaxBytes)
              .toOption
            logins <- parsed.root.fields.foldLeft(Option(Map.empty[String, ReportedLogin])):
              case (done, (name, BodyValue.Members(fields))) =>
                def text(field: String) = fields.collectFirst { case (`field`, BodyValue.Text(value, _, _)) => value }
                val login = ReportedLogin(
                  text("email"), text("org-name"), text("project-name"), text(AccountLabel.User.spelled),
                )
                done.map(_ + (name -> login))
              case _ => None
          yield LoginReport(at, logins)
        case _ => None

  /** The latest report in a proxy's log, with or without the lines' stamps (LogHelper.unstamped). */
  def latestIn(log: String): Option[LoginReport] =
    log.linesIterator.map(line => LogHelper.unstamped(line).getOrElse(line)).flatMap(parse(_)).maxByOption(_.at)

  /** The last report of the held login in one proxy's log, or None without one. The proxy logs these reports one at a
    * time, in the order of the events (LoginHold.update), so no clock decides between them. */
  def lastHeldIn(lines: Iterator[String]): Option[LoginReport] =
    lines.filter(_.contains(HeldHead)).map(line => LogHelper.unstamped(line).getOrElse(line))
      .flatMap(parse(_, HeldHead))
      .foldLeft(Option.empty[LoginReport])((_, report) => Some(report))
