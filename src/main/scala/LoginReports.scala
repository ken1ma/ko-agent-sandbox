// The banner's logins (doc/login-brokering-internals.md, "Brokered agent logins"; doc/login-brokering.md, "What the
// launch checks and shows"). A proxy reports its volume's logins in its log (LoginReport). On macOS and Linux no
// launcher runs after the handover, so a launch saves the latest report that this workspace's earlier runs on the
// volume logged, and its own proxy's start report, one saved report per volume for every workspace.
//
// A volume's name outlives the volume: a reset removes it, and a launch creates it again under its name. A report
// counts for the volume only when it is later than the volume's creation, which podman reports on the clock of the
// kernel that every proxy on the volume runs on (current).

package agentsandbox.launcher

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.time.Instant

import scala.jdk.CollectionConverters.*

import agentsandbox.egress.{
  AccountLabel, AllowedAccount, Login, LoginCatalog, LoginReport, LoginSelection, ReportedLogin,
}
import agentsandbox.egress.LogHelper.sha256Hex

object LoginReports:

  /** The file in each run's log directory that names the run's persistent volume. */
  val VolumeFile = "persistent-volume"

  /** The saved reports, one file per volume. The file's name is a digest of the volume's name, which a user chose. */
  def savedFile(stateRoot: Path, volume: String): Path = reportsDir(stateRoot).resolve(sha256Hex(volume).take(32))

  def reportsDir(stateRoot: Path): Path = stateRoot.resolve("login-reports")

  /** The lock that every save and removal of a report holds. It lies outside the reports' directory, which
    * --reset-all empties, so that no writer locks a file that a removal unlinked. */
  private def lockFile(stateRoot: Path): Path = stateRoot.resolve("login-reports.lock")

  /** The report among `reports` that counts for a volume created at `createdAt`: the latest one after it. None for a
    * volume that does not exist. */
  def current(reports: Iterable[LoginReport], createdAt: Option[Instant]): Option[LoginReport] =
    createdAt.flatMap(created => reports.filter(_.at.isAfter(created)).maxByOption(_.at))

  /** `volume`'s creation, as `podman volume inspect` prints `{{.Name}} {{.CreatedAt.UnixNano}}`; None for another
    * answer. Podman also answers for a unique partial name (podman-volume-inspect(1)), so the answer must name
    * `volume` exactly: once `<volume>` is removed, podman could print the creation time of `<volume>-backup`. */
  def createdAtOf(printed: String, volume: String): Option[Instant] =
    printed.trim.split(" ") match
      case Array(`volume`, nanos) => nanos.toLongOption.map(Instant.EPOCH.plusNanos)
      case _                      => None

  /** How long a save waits for podman's answer while it holds the reports' lock, which every launch's save and every
    * reset take. A podman that does not answer costs one launch's report; other saves and resets wait while the
    * launcher runs the inspection and cleans up a stalled command. */
  val VolumeInspectBound: java.time.Duration = java.time.Duration.ofSeconds(10)

  /** The volume's creation, or None where podman finds no such volume or does not answer within `bound`. */
  def volumeCreatedAt(podman: String, volume: String, bound: java.time.Duration = VolumeInspectBound)
    : Option[Instant] =
    val answer = HostCommands.runWithin(
      bound, podman, "volume", "inspect", "--format", "{{.Name}} {{.CreatedAt.UnixNano}}", volume,
    )
    Option.when(answer.ok)(answer.text).flatMap(createdAtOf(_, volume))

  /** Removes the saved report of a volume that a reset removed, under the lock that a save holds, so a volume
    * created again under its name shows no earlier account. */
  def forget(stateRoot: Path, volume: String): Unit =
    FileHelper.withFileLock(lockFile(stateRoot))(Files.deleteIfExists(savedFile(stateRoot, volume)))

  /** Removes every saved report, for --reset-all, under the lock that a save holds. A retry after a failed step
    * removes what the first try left without naming the volumes; a user-named volume, which the reset keeps, gets
    * its report again from its next proxy's start. */
  def forgetAll(stateRoot: Path): Unit =
    FileHelper.withFileLock(lockFile(stateRoot)):
      if Files.isDirectory(reportsDir(stateRoot)) then FileHelper.deleteRecursively(reportsDir(stateRoot))

  def recordVolume(runLogs: Path, volume: String): Unit = FileHelper.writePrivate(runLogs.resolve(VolumeFile), volume)

  def saved(stateRoot: Path, volume: String): Option[LoginReport] =
    FileHelper.readIfPresent(savedFile(stateRoot, volume)).flatMap(text => LoginReport.parse(text.trim))

  /**
   * Saves `report` for `volume` where it counts for the volume as it exists now, and is later than the saved one.
   *
   * - `createdAt` asks podman under the lock. A reset removes the volume before it removes the report under the same
   *   lock, so a launch that waited at its start prompt through a reset saves nothing of the removed volume.
   * - Launches that save at once serialize on the lock, so an earlier report never replaces a later one.
   * - Each launch offers its runs' latest report again, so the method asks podman nothing about a saved report.
   */
  def save(stateRoot: Path, volume: String, report: LoginReport, createdAt: () => Option[Instant]): Unit =
    FileHelper.withFileLock(lockFile(stateRoot)):
      if saved(stateRoot, volume).forall(_.at.isBefore(report.at)) && current(Some(report), createdAt()).isDefined
      then
        FileHelper.createPrivateDirectories(reportsDir(stateRoot))
        FileHelper.writePrivate(savedFile(stateRoot, volume), report.line + "\n")

  /**
   * The latest report in the session proxy's log of each of this workspace's runs on `volume`.
   *
   * - A run's directory names its volume (recordVolume). A run from before the file names none, and counts as
   *   another volume's.
   * - A run-on-host proxy has no store, so its log holds no report.
   * - The read covers every retained log (EgressRules.RetainedRuns), not only those that changed since the saved
   *   report: a log's modification time can be the host's clock, and the report's instant is the podman machine's.
   *   It streams each log, which retention bounds by count, not by size.
   */
  def latestOfRuns(logDir: Path, volume: String): Option[LoginReport] =
    EgressRules.runLogDirs(logDir)
      .filter(run => FileHelper.readIfPresent(run.resolve(VolumeFile)).map(_.trim).contains(volume))
      .map(_.resolve(SessionProxyLog))
      .filter(log => Files.isRegularFile(log))
      .flatMap(latestIn)
      .maxByOption(_.at)

  /** The latest report in a proxy's log, read as a stream: a session can make its log arbitrarily large. */
  def latestIn(log: Path): Option[LoginReport] =
    scala.util.Using.resource(Files.lines(log, StandardCharsets.UTF_8)): lines =>
      val reporting = lines.iterator.asScala.filter(_.contains(LoginReport.LineHead))
      reporting.foldLeft(Option.empty[LoginReport]): (latest, line) =>
        LoginReport.latestIn(line).filter(report => latest.forall(_.at.isBefore(report.at))).orElse(latest)

  /** The session proxy's log in a run's log directory (EgressRules.proxyLogsOf). */
  private val SessionProxyLog = "proxy.log"

  /** An account as the launcher shows it: the email address, the ID where `user=` accepts it, and the names. They come
    * from a body that an attacker's login chooses, so a control or format character prints spelled out
    * (HostCommands.shown). `tint` applies only to the address. */
  private[launcher] def described(entry: Login, login: ReportedLogin, tint: String => String = identity): String =
    val names = Vector(
      login.id.filter(_ => entry.accountLabels.contains(AccountLabel.User)).map(id => s"user ID $id"),
      login.orgName.map(name => s"organization $name"),
      login.projectName.map(name => s"project $name"),
    ).flatten
    val address = tint(HostCommands.shown(login.email.getOrElse("no verified email address")))
    if names.isEmpty then address else s"$address (${HostCommands.shown(names.mkString(", "))})"

  /**
   * The banner's block on the logins: a heading, and one line per login that matters to this launch. A login matters
   * where the launch allows an account for it, or the volume's store has one, so an agent that the user never runs adds
   * no line.
   *
   * - `reachable` are the logins that the session's rules let a stored login use (Login.reachableIn). Another login
   *   has a line only where the launch allows an account for it, since every launch shows what the options file
   *   supplies.
   * - A line is short where all is as the user set it: the allowed account's address.
   * - Several settings keep the order in which the user gave them, and each one that matches the store's login says so.
   * - A refused login's line describes the stored account in full, since the user decides from it whether the account
   *   is theirs.
   * - `report` is None where no proxy has reported the volume yet, and the lines then say nothing about the store. The
   *   report can be older than a login in another workspace on the volume.
   * - `fromFile` are the logins whose setting the options file `file` gave. The heading says so once where that holds
   *   for every line.
   * - Under --accept-any-login the block leaves out the logins without an allowed account, one of which the session
   *   replaces.
   */
  def bannerLines(
    report: Option[LoginReport],
    selection: LoginSelection,
    reachable: Vector[Login],
    fromFile: Set[String] = Set.empty,
    file: String = "",
    color: Boolean = HostCommands.colorStderr,
  ): Vector[String] =
    val stored = report.fold(Map.empty[String, ReportedLogin])(_.logins)
    val listed = LoginCatalog.Image.logins.filter(login => selection.brokers(login.name)).flatMap: login =>
      val allowed = selection.accounts.getOrElse(login.name, Vector.empty)
      val account = stored.get(login.name)
      def shownAllowed(setting: AllowedAccount) =
        val value = if setting.label == AccountLabel.User then s"user ID ${setting.value}" else setting.value
        HostCommands.chosen(value, color, fromFile(login.name))
      def anyAllowed = allowed.map(shownAllowed).mkString(" or ")
      val text = account match
        case _ if !reachable.contains(login) =>
          Option.when(allowed.nonEmpty)(s"$anyAllowed, unused: this launch allows none of the login's requests")
        case Some(held) if allowed.nonEmpty =>
          def shownMatching(setting: AllowedAccount) =
            val address = held.email.filter(_ => setting.label == AccountLabel.User).map(HostCommands.shown(_))
            shownAllowed(setting) + (
              if allowed.size == 1 then address.fold("")(email => s", $email")
              else address.fold(" (logged in)")(email => s" (logged in as $email)")
            )
          val matching = allowed.filter(_.matches(held.email, held.id))
          Some(
            if matching.isEmpty then
              s"refused, the store has ${described(login, held)}, but this launch allows $anyAllowed"
            else
              allowed
                .map(setting => if matching.contains(setting) then shownMatching(setting) else shownAllowed(setting))
                .mkString(" or "),
          )
        case None if allowed.nonEmpty => Some(anyAllowed + (if report.isDefined then ", not logged in" else ""))
        case Some(held) if !selection.any =>
          Some(s"refused, no account allowed; the store has ${described(login, held)}")
        case _ => None
      text.map(login.name -> _)
    val allFromFile = listed.nonEmpty && listed.forall((name, _) => fromFile(name))
    val heading =
      if allFromFile then s"logins (allowed in ${HostCommands.fromOptionsFile(file, color)}):" else "logins:"
    Option.when(listed.nonEmpty)(heading).toVector ++ listed.map: (name, text) =>
      val source =
        if fromFile(name) && !allFromFile then s" ${HostCommands.fromOptionsFile(s"(from $file)", color)}" else ""
      s"  $name: $text$source"

  /** The report that `read` gives, or a note that says why there is none. */
  def readReport(read: => Option[LoginReport]): (Option[LoginReport], Option[String]) =
    try (read, None)
    catch
      case ex: (java.io.IOException | java.io.UncheckedIOException) =>
        (None, Some(s"note: could not read the reported logins: ${ex.getMessage}"))
