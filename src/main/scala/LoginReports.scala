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

import agentsandbox.egress.{AccountLabel, Login, LoginCatalog, LoginReport, LoginSelection, ReportedLogin}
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
    * `volume` exactly: an older `<volume>-backup` would otherwise stand for a removed `<volume>`. */
  def createdAtOf(printed: String, volume: String): Option[Instant] =
    printed.trim.split(" ") match
      case Array(`volume`, nanos) => nanos.toLongOption.map(Instant.EPOCH.plusNanos)
      case _                      => None

  /** How long a save waits for podman's answer while it holds the reports' lock, which every launch's save and every
    * reset take. A podman that does not answer costs one launch's report; other saves and resets wait while the
    * launcher runs the inspection and cleans up a stalled command. */
  val VolumeInspectBound: java.time.Duration = java.time.Duration.ofSeconds(10)

  /** The volume's creation, or None where podman names no such volume or does not answer within `bound`. */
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
   * - Each launch offers its runs' latest report again, so a report that is already saved costs no question to podman.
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
   * - The read takes every retained log (EgressRules.RetainedRuns), not only those that changed since the saved
   *   report: a log's modification time can be the host's clock, and the report's instant is the podman machine's.
   *   It streams each log, which retention bounds by count, not by size.
   */
  def latestOfRuns(logDir: Path, volume: String): Option[LoginReport] =
    EgressRules.runLogDirs(logDir)
      .filter(run => FileHelper.readIfPresent(run.resolve(VolumeFile)).map(_.trim).contains(volume))
      .map(_.resolve(SessionProxyLog))
      .filter(log => Files.isRegularFile(log))
      .flatMap: log =>
        scala.util.Using.resource(Files.lines(log, StandardCharsets.UTF_8)): lines =>
          val reporting = lines.iterator.asScala.filter(_.contains(LoginReport.LineHead))
          reporting.foldLeft(Option.empty[LoginReport]): (latest, line) =>
            LoginReport.latestIn(line).filter(report => latest.forall(_.at.isBefore(report.at))).orElse(latest)
      .maxByOption(_.at)

  /** The session proxy's log in a run's log directory (EgressRules.proxyLogsOf). */
  private val SessionProxyLog = "proxy.log"

  /** What the banner shows of one login: the email address, the ID where a launch can declare the login by it, and the
    * names. */
  private def described(entry: Login, login: ReportedLogin): String =
    val names = Vector(
      login.id.filter(_ => entry.declarable.contains(AccountLabel.Id)).map(id => s"account ID $id"),
      login.organizationName.map(name => s"organization $name"),
      login.workspaceName.map(name => s"workspace $name"),
    ).flatten
    val address = login.email.getOrElse("no verified email address")
    if names.isEmpty then address else s"$address (${names.mkString(", ")})"

  /**
   * The banner's lines on the volume's logins, from the saved report and the launch's selection.
   *
   * - The names come from a body that an attacker's sign-in chooses, so a control or format character prints spelled
   *   out (HostCommands.shown).
   * - `locked` are the session's credential-locked hosts (EgressCredentials.lockedHostsOf).
   * - The line of a login that the launch declares says whether its account is the declared one.
   * - Another brokered login's line names the hosts where no other credential is refused, or says that the proxy
   *   refuses the login's requests at a locked host (CredentialLock), and names the option that declares the login.
   *   The option has a placeholder in the account's place: a user who copied the line's own address could declare the
   *   account of an attacker's sign-in.
   * - A report tells what the store holds. A client can also hold real tokens of its own, from before brokering or
   *   from a launch without it, so the heading names the store.
   */
  def bannerLines(
    report: Option[LoginReport],
    selection: LoginSelection,
    locked: Set[String],
    catalog: LoginCatalog = LoginCatalog.Image,
  ): Vector[String] =
    report.toVector.flatMap: reported =>
      val logins = reported.logins.toVector.sortBy(_(0)).flatMap((name, login) => catalog.login(name).map(_ -> login))
      val heading =
        if logins.isEmpty then
          "logins in the persistent volume's store: none, as last reported; a client can hold a sign-in that is not " +
            "brokered"
        else "logins in the persistent volume's store, as last reported; a client's active account can differ:"
      heading +: logins.map: (entry, login) =>
        val (refusing, open) = entry.apiHosts.map(_.host).distinct.partition(locked)
        val setting = selection.accounts.get(entry.name) match
          case _ if !selection.brokers(entry.name) => Vector("not brokered in this launch")
          case Some(declared) if declared.matches(login.email, login.id) =>
            Vector("the account that this launch declares")
          case Some(declared) =>
            Vector(
              s"not the account that this launch declares, ${declared.spelled}: the proxy refuses the login's " +
                "requests until a sign-in to that account",
            )
          case None =>
            Vector(
              Option.when(open.nonEmpty)(s"no other credential is refused at ${open.mkString(", ")}"),
              Option.when(refusing.nonEmpty)(
                s"the proxy refuses this login's requests at ${refusing.mkString(", ")}, which " +
                  s"${if refusing.size == 1 then "is" else "are"} credential-locked",
              ),
              LoginSelection.declaringOption(entry).map(option => s"$option declares your account"),
            ).flatten
        s"  ${entry.name}: ${(HostCommands.shown(described(entry, login)) +: setting).mkString("; ")}"

  /** The banner's lines with the report that `read` gives. A report that cannot be read or saved costs the lines, and
    * a note says so. */
  def bannerAfterReading(selection: LoginSelection, locked: Set[String])(read: => Option[LoginReport]): Vector[String] =
    val (report, failure) =
      try (read, None)
      catch
        case ex: (java.io.IOException | java.io.UncheckedIOException) =>
          (None, Some(s"note: could not read the reported logins: ${ex.getMessage}"))
    failure.toVector ++ bannerLines(report, selection, locked)
