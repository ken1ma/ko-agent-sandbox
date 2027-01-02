// The end of an --accept-any-login session: the launcher asks whether the login that the proxy holds is the user's, and
// the proxy stores it on a `y` (doc/login-brokering-internals.md, "Brokered agent logins"). The proxy logs which login
// it holds and what it did with the answer, which it reads from its standard input.

package agentsandbox.launcher

import java.io.{IOException, UncheckedIOException}
import java.nio.channels.{Channels, FileChannel}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

import scala.jdk.CollectionConverters.*
import scala.util.Using

import agentsandbox.egress.{AccountLabel, LogHelper, LoginBrokering, LoginCatalog, LoginReport, LoginSelection}

import HostCommands.*

object LoginConfirmation:

  /** What the proxy's log says about the login of the session. */
  enum Held:
    /** Nothing to ask about, and why. */
    case Absent(reason: String)

    /** `described` shows the account to the user, its address in orange: a `y` to another person's address would let
      * later sessions send files to that account. `setting` is the value of LoginSelection.OptionName that
      * allows it in later launches. */
    case Confirmable(login: String, described: String, setting: String)

  private val Unchanged = "the persistent volume's logins stay as they are"

  /** The login that the session's log, given by its lines, reports as held. The launcher allows an account here only by
    * its address, so it asks about no login without one. `color` is that of the reader that asks. */
  def heldIn(log: Iterator[String], color: Boolean, catalog: LoginCatalog = LoginCatalog.Image): Held =
    LoginReport.lastHeldIn(log) match
      case None =>
        Held.Absent("no login to confirm: the session completed none to an account that it does not already allow")
      case Some(report) =>
        report.logins.headOption match
          case None =>
            Held.Absent(
              s"no login to confirm: the client revoked the session's login; $Unchanged. To log in, launch with " +
                s"${LoginSelection.AnyOption} again",
            )
          case Some((name, login)) =>
            val setting =
              for
                email <- login.email.toRight("its provider returned no verified email address")
                spelled = s"$name:${AccountLabel.Email.spelled}=$email"
                _ <- LoginSelection.parseValue(spelled, catalog)
              yield spelled
            setting match
              case Left(problem) =>
                val byId =
                  for
                    id <- login.id
                    entry <- catalog.login(name) if entry.accountLabels.contains(AccountLabel.User)
                  yield s". If the user ID ${shown(id)} is yours, launch with " +
                    s"${LoginSelection.allowingOption(entry, AccountLabel.User)} and log in again"
                Held.Absent(
                  s"the session's $name login is discarded, because the launcher cannot allow its account by an " +
                    s"address: ${shown(problem)}; $Unchanged${byId.getOrElse("")}",
                )
              case Right(spelled) =>
                val described = catalog.login(name).fold("")(LoginReports.described(_, login, weakened(_, color)))
                Held.Confirmable(name, described, spelled)

  /** What the proxy logged about the user's answer, or None before that. A last line without its end is left out. */
  def outcomeIn(log: String): Option[Either[String, Unit]] =
    val whole = log.take(log.lastIndexOf('\n') + 1)
    whole.linesIterator.map(line => LogHelper.unstamped(line).getOrElse(line)).collectFirst:
      case LoginBrokering.HeldStoredLine => Right(())
      case line if line.startsWith(LoginBrokering.HeldUnconfirmedHead) =>
        Left(line.stripPrefix(LoginBrokering.HeldUnconfirmedHead))

  /** How long the proxy may take to store the login: the write waits while another proxy on the volume refreshes one
    * (LoginBrokering.RefreshExchangeMillis). */
  private val StoreBound = java.time.Duration.ofMillis(LoginBrokering.RefreshExchangeMillis + 10_000L)

  /** Waits for the outcome in what the proxy appends to `log` after `answered`, the log's size before the answer. A
    * session can make its log arbitrarily large, so no poll reads the earlier part. */
  private def awaitOutcome(log: Path, answered: Long, bound: java.time.Duration): Either[String, Unit] =
    val deadline = System.nanoTime() + bound.toNanos
    def appended(): String =
      Using.resource(FileChannel.open(log)): channel =>
        channel.position(answered)
        String(Channels.newInputStream(channel).readAllBytes(), UTF_8)
    @scala.annotation.tailrec
    def poll(): Either[String, Unit] =
      outcomeIn(appended()) match
        case Some(outcome) => outcome
        case None if System.nanoTime() >= deadline =>
          Left(s"the egress proxy did not answer within ${bound.toSeconds}s")
        case None =>
          Thread.sleep(50)
          poll()
    try poll()
    catch case ex: IOException => Left(ex.toString)

  /**
   * Asks about the held login and does what the user answers.
   *
   * - `sessionEnded` ends the session and says whether it did. A login of a session that may still run is discarded:
   *   the user would confirm it while the session's processes can still use the proxy.
   * - `answer` writes one line to the proxy, and `discard` closes the proxy's input without one.
   * - `allow` adds the setting to the options file once the proxy has stored the login, and returns the lines to
   *   print.
   * - When the proxy does not report that it stored the login, the store can have the earlier login or the new one: the
   *   proxy writes before it logs. No later launch accepts either without an allowed account, so the user logs in
   *   again.
   */
  def settle(
    sessionEnded: => Boolean,
    log: Path,
    reader: AgentSandboxLauncher.Reader,
    answer: String => Unit,
    discard: () => Unit,
    allow: (String, String) => Vector[String],
    bound: java.time.Duration = StoreBound,
  ): Vector[String] =
    def held = Using.resource(Files.lines(log, UTF_8))(lines => heldIn(lines.iterator.asScala, reader.color))
    try
      if !sessionEnded then
        discard()
        Vector(
          s"error: podman did not confirm that the session ended, so its login is discarded; $Unchanged. Log in " +
            s"again with ${LoginSelection.AnyOption}",
        )
      else held match
        case Held.Absent(reason) =>
          discard()
          Vector(reason)
        case Held.Confirmable(login, described, setting) =>
          val agreed = AgentSandboxLauncher.agreed(
            reader,
            s"\nThe session logged in with $login as $described.\n" +
              s"Is this your account? Keep the login, and allow this account from now on? [y/n] ",
            enter = None,
          )
          if !agreed then
            discard()
            Vector(s"the $login login is discarded; $Unchanged. Its client must log in again")
          else
            val size = Files.size(log)
            answer(setting)
            awaitOutcome(log, size, bound) match
              case Left(problem) =>
                Vector(
                  s"error: the $login login may not be stored: ${shown(problem)}. The volume has this login or " +
                    s"the earlier one; log in again with ${LoginSelection.AnyOption}",
                )
              case Right(()) => allow(login, setting)
    catch
      case ex: (IOException | UncheckedIOException) =>
        discard()
        Vector(s"error: the session's login is not confirmed: $ex; log in again with ${LoginSelection.AnyOption}")
