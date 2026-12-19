// What the container-launching suites share: the testWithPodman condition, a scratch workspace of their
// own, and starting and stopping real sessions.
//
// The shared code lets each suite read as its assertions rather than its setup. The shared code also
// takes a run's resource names from the launcher's own builders rather than from a second spelling of
// them; a second spelling is the drift that a test like this would otherwise be the first to introduce.

package agentsandbox.launcher

import java.nio.file.{Files, Path, Paths}
import java.util.jar.JarFile
import scala.concurrent.duration.DurationInt
import scala.jdk.CollectionConverters.*
import scala.util.Using

import munit.EventuallyOptions

import HostCommands.*
import Podman.*
import FileHelper.*

object WithPodman extends munit.Assertions:

  val jar: Path = Paths.get("dist/ko-agent-sandbox.jar").toAbsolutePath

  /** Whether this is a `testWithPodman` run, never detected from the host: these suites launch
    * containers, and an ordinary `sbt test` must never start a session. That command sets the
    * property for its run alone (build.sbt gives the reason for a command rather than an environment
    * variable). */
  def underTestWithPodman: Boolean = sys.props.contains("ko-agent-sandbox.testWithPodman")

  /** Skips outside a `testWithPodman` run. Inside such a run, a missing jar means a broken run, not a
    * host without a jar, so the check fails rather than let the run pass with every session suite
    * skipped. */
  def requireTestWithPodman(): Unit =
    assume(underTestWithPodman, "run `sbt testWithPodman` to run the container-launching suites")
    assert(Files.isRegularFile(jar), s"testWithPodman needs $jar: run `sbt dist` first")
    requireJarCurrent()
    // Before anything reads `Podman.podman`: when podman is missing, that lookup exits the JVM, and these
    // suites run in sbt's own JVM, so the exit would end the sbt server rather than fail the test.
    commandMissing("podman", env("PATH").getOrElse("")).foreach(fail(_))
    requireImagesCurrent()
    sweepEarlierRuns()

  /** The failure to report when `pathValue` has no `name`, looked up as the launcher looks it up. */
  def commandMissing(name: String, pathValue: String): Option[String] =
    Option.when(findOnPath(name, pathValue, currentOs).isEmpty):
      s"testWithPodman needs $name on the PATH of the JVM that runs sbt's tests: " +
        s"run sbt from a shell where `$name --version` works"

  /** The distribution jar must contain every class and resource compiled for this test JVM, byte
    * for byte: the launcher's and the egress proxy's (CompiledOutput). Otherwise a stale parser or
    * source digest fails only after the launch begins, with the reason at the bottom of the launch's
    * log. The check runs before any session starts. The check skips a hidden entry, such as the
    * `.DS_Store` that Finder writes into a directory it opened: sbt packages no hidden file, so the
    * jar can never hold one. */
  private def requireJarCurrent(): Unit =
    Using.resource(JarFile(jar.toFile)): distJar =>
      def hidden(name: String): Boolean = name.split("/").last.startsWith(".")
      def missingOrDifferent(name: String, bytes: () => Array[Byte]): Boolean =
        !name.startsWith("META-INF/") && !hidden(name) && !Option(distJar.getJarEntry(name)).exists: entry =>
          java.util.Arrays.equals(Using.resource(distJar.getInputStream(entry))(_.readAllBytes()), bytes())
      val compiled = CompiledOutput.allEntries
      (CompiledOutput.RepresentativeEntries :+ "defaults/host").foreach: entry =>
        assert(compiled.exists(_._1 == entry), s"$entry is not among the compiled output")
      val stale = compiled.collectFirst { case (name, bytes) if missingOrDifferent(name, bytes) => name }
      assert(stale.isEmpty, s"$jar differs from the compiled ${stale.get}: run `sbt dist` first")

  /** Applies the launch's version lock before any launch. The launcher rejects images that another
    * jar built, and each test would otherwise wait for that refusal one poll at a time, with the
    * refusal at the bottom of the test's log. The digests are the jar's, by the check above. The
    * suites launch the default images (launcherCommand reads no options file), so each default image
    * must be current. */
  private def requireImagesCurrent(): Unit =
    Seq(
      LauncherImages.SandboxImage -> LauncherImages.bundledSourceId("ko-agent-sandbox"),
      LauncherImages.ProxyImage -> LauncherImages.bundledEgressProxyBundleId(),
    ).foreach: (image, expected) =>
      assert(runOk(podman, "image", "exists", image), s"$image is not built; run `java -jar $jar --build` first")
      val label = inspect(image, LauncherImages.BundleLabelTemplate)
      LauncherImages.bundleMismatch(image, expected, label).foreach(fail(_))

  /** One scratch workspace as the registry records it: the id that the launcher gives its directory;
    * the JVM that created it, by pid and start time, because a pid alone is reused; and the directory
    * itself, so the sweep deletes the directory even when no launch ever wrote state for it. */
  case class Scratch(id: String, ownerPid: Long, ownerStart: Long, directory: Path)

  /** A process as an owner: its pid and its start time in epoch milliseconds, 0 where the platform
    * does not report one. */
  private def owner(handle: ProcessHandle): (Long, Long) =
    (handle.pid, handle.info.startInstant.map(_.toEpochMilli).orElse(0L))

  /** Whether the owner recorded in `entry` is still running: the pid is live and, where start
    * times are known, belongs to the same process rather than to one that inherited the number. */
  private def ownerAlive(entry: Scratch): Boolean =
    ProcessHandle.of(entry.ownerPid).map[Boolean]: handle =>
      val (_, start) = owner(handle)
      handle.isAlive && (entry.ownerStart == 0L || start == 0L || start == entry.ownerStart)
    .orElse(false)

  /** The scratch workspaces that the suites created and have not discarded. The registry is the
    * sweep's evidence that an id belongs to the suites, because a real workspace could carry a name
    * that matches the id pattern. The registry lies under target/, so it outlives the scratch
    * directory and the run, and `sbt clean` removes it; after that, a leftover is the user's to
    * remove with `--reset <id>`. */
  private val ScratchRegistry = Paths.get("target/ko-agent-scratch-workspaces").toAbsolutePath
  private val ScratchRegistryLock = ScratchRegistry.resolveSibling("ko-agent-scratch-workspaces.lock")

  private def registered(): Vector[Scratch] =
    if !Files.exists(ScratchRegistry) then Vector.empty
    else
      Files.readAllLines(ScratchRegistry).asScala.toVector.flatMap: line =>
        line.split('\t') match
          case Array(id, pid, start, directory) =>
            for p <- pid.toLongOption; s <- start.toLongOption yield Scratch(id, p, s, Paths.get(directory))
          case _ => None

  /** Reads, changes and replaces the registry whole under a lock across processes. Two runs on one
    * host must not lose each other's entries, and an interrupted write must not truncate the
    * evidence. */
  private def updateRegistry(change: Vector[Scratch] => Vector[Scratch]): Unit =
    withFileLock(ScratchRegistryLock):
      val lines = change(registered()).map: entry =>
        s"${entry.id}\t${entry.ownerPid}\t${entry.ownerStart}\t${entry.directory}"
      writeReadable(ScratchRegistry, lines.mkString("", "\n", "\n"))

  /** The id the launcher gives a directory: the real path, less the macOS data-volume alias
    * (SandboxWorkspace.canonicalWorkspaceRoot), hashed. */
  def launcherId(workspace: Path): String =
    val workspaceRoot = SandboxWorkspace.canonicalWorkspaceRoot(workspace.toRealPath(), currentOs)
    SandboxWorkspace.workspaceIdOf(workspaceRoot, currentOs)

  private def scratchId(workspace: Path): String = launcherId(workspace)

  private def forget(id: String): Unit = updateRegistry(_.filterNot(_.id == id))

  /** The registered scratch workspaces that a sweep may delete: the orphans, whose owning JVM is gone,
    * and this JVM's own, whose test runs are sequential. A sweep never deletes another live JVM's
    * workspaces, whichever of that JVM's sessions are running at the moment. `alive` reports whether an
    * entry's recorded owner still runs. */
  def orphanScratch(entries: Vector[Scratch], selfPid: Long, alive: Scratch => Boolean): Vector[Scratch] =
    entries.filter(entry => entry.ownerPid == selfPid || !alive(entry))

  private var swept = false

  /** Discards the scratch workspaces that an earlier run left, because the test failed before
    * `discard` removed them, or a launch wrote after its poll ended and after the reset. The sweep
    * resets by id where state remains, and deletes the registered directory where the directory
    * remains. The sweep runs once per JVM, before this run's first launch. The sweep is marked done
    * only when it succeeded, so a failed sweep fails every test rather than one. */
  private def sweepEarlierRuns(): Unit =
    if !swept then
      val volumes = listed(podman, "volume", "ls", "--format", "{{.Name}}")
      val known = SandboxStats.workspaceIds(currentOs, volumes).toSet
      val orphans = orphanScratch(registered(), ProcessHandle.current.pid, ownerAlive)
      val stale = orphans.map(_.id).filter(known)
      if stale.nonEmpty then
        val from = scratchWorkspace()
        val fromId = scratchId(from)
        try
          val (ok, output) = resetIds(from, stale*)
          assert(ok, s"--reset ${stale.mkString(" ")}, sweeping earlier runs' scratch workspaces, failed:\n$output")
        finally
          deleteRecursively(from)
          forget(fromId)
      orphans.map(_.directory).filter(Files.exists(_)).foreach(deleteRecursively)
      updateRegistry(_.filterNot(entry => orphans.exists(_.id == entry.id)))
      swept = true

  /** Long enough that a session outlives its suite; the tests stop sessions explicitly before this
    * command ends. */
  private val Linger = "900"

  /** A launch does the self-test, the mount, the certificates and the proxy before its container
    * runs; a teardown waits on `podman wait` and retries the network removals. */
  val Patience = 180

  /** One poll a second, for as long as a launch or a teardown can take. */
  given polling: EventuallyOptions = EventuallyOptions(Patience, 1.second)

  /** One live session, the names of everything its run created, and the launcher process that
    * performs its teardown. */
  case class Session(
    container: String, id: String, suffix: String, workspaceRoot: Path, log: Path, launcher: Process,
  ):
    def proxy: String = AgentSandboxLauncher.proxyRunContainer(id, suffix)
    def sandboxNetwork: String = AgentSandboxLauncher.sandboxRunNetwork(id, suffix)
    def egressNetwork: String = AgentSandboxLauncher.egressRunNetwork(id, suffix)
    def output: String = Files.readString(log)

  /** A listing that did not answer is a failure, never an empty set: an absence a suite asserts
    * on, or a sweep acts on, must be podman's answer. */
  private def listed(command: String*): Vector[String] =
    val answer = run(command*)
    assert(answer.ok, s"${command.mkString(" ")} failed: ${answer.err}")
    answer.text.linesIterator.map(_.trim).toVector

  def running(): Vector[String] =
    listed(podman, "ps", "--format", "{{.Names}}").filter(_.startsWith("ko-agent-sandbox-run-")).sorted

  def networks(): Vector[String] = listed(podman, "network", "ls", "--format", "{{.Name}}")

  /** A scratch workspace, registered by the id the launcher will give it ([[ScratchRegistry]]). */
  def scratchWorkspace(): Path =
    val workspace = Files.createTempDirectory("ko-agent-scratch").toRealPath()
    val (pid, start) = owner(ProcessHandle.current)
    updateRegistry(_ :+ Scratch(SandboxWorkspace.workspaceIdOf(workspace, currentOs), pid, start, workspace))
    workspace

  /** Labels a directory that a launch binds as it is, where the host enforces SELinux: a plugin, a cache, or the
    * workspace of a read-only session. The launcher refuses such a directory when the host keeps it from containers,
    * and never relabels one. */
  def labelForContainers(directory: Path): Unit =
    val enforcing = currentOs == Os.Linux &&
      findOnPath("getenforce", Os.Linux).exists(path => run(path.toString).text.trim == "Enforcing")
    if enforcing then
      val labeled = run("chcon", "-R", "-t", "container_file_t", "-l", "s0", directory.toString)
      assert(labeled.ok, s"could not label $directory for containers: ${labeled.err}")

  /**
   * The shared sessions state --egress=deny-unless-allowed rather than inherit it as the default.
   * The suites' assertions are written against the defaults and must not drift with the default.
   * A suite that asserts a profile's own behavior launches through launchWith and passes its own
   * options.
   */
  def launch(workspace: Path, log: Path, extra: (String, String)*): Session =
    launchWith(workspace, log, Vector("--egress=deny-unless-allowed"), extra*)

  def launchWith(
    workspace: Path,
    log: Path,
    options: Vector[String],
    extra: (String, String)*
  ): Session =
    // The id that the launcher will compute for this directory, derived through the launcher's own
    // function rather than parsed back out of whatever container turns up. Waiting for *any* new
    // session instead could select a session that another suite started concurrently.
    val id = launcherId(workspace)
    val prefix = AgentSandboxLauncher.sandboxRunContainer(id, "")
    if options.exists(_.startsWith("--workspace=read-only")) then labelForContainers(workspace)

    val before = running()
    val builder = ProcessBuilder((launchCommand ++ onThisHost(options) ++ Vector("sleep", Linger))*)
    extra.foreach((name, value) => builder.environment().put(name, value))
    builder.directory(workspace.toFile)
    builder.redirectErrorStream(true)
    builder.redirectOutput(log.toFile)
    val launcher = builder.start()

    // Poll directly rather than through eventually, so a launcher that exits before creating a
    // container reports its refusal immediately.
    var appeared = Vector.empty[String]
    val deadline = System.nanoTime() + Patience * 1_000_000_000L
    while appeared.isEmpty && launcher.isAlive && System.nanoTime() < deadline do
      Thread.sleep(200)
      appeared = running().diff(before).filter(_.startsWith(prefix))
    val ended = if launcher.isAlive then "" else s" (the launcher exited with ${launcher.exitValue})"
    assert(appeared.nonEmpty, s"a session never started$ended; its output:\n${Files.readString(log)}")
    val container = appeared.head

    Session(container, id, container.stripPrefix(prefix), workspace, log, launcher)

  def stop(session: Session): Unit =
    run(podman, "stop", "--time", "2", session.container)
    // On Windows, the launcher keeps running after the container exits, while it removes the run's
    // resources. The launcher holds session.log open meanwhile, which makes the discard's delete a
    // sharing violation. On POSIX, the exec'd podman exits with the container, and the wait is
    // instant.
    session.launcher.waitFor(Patience, java.util.concurrent.TimeUnit.SECONDS): Unit

  /** Runs a launch from `from` that is expected to end on its own with a refusal, and returns its exit
    * status and output. A launch that ran instead ends with its command, `true`, and answers 0. */
  def launchOutcome(from: Path, log: Path, options: Vector[String] = Vector.empty): (Int, String) =
    val builder = ProcessBuilder((launchCommand ++ onThisHost(options) ++ Vector("--", "true"))*)
    builder.directory(from.toFile)
    builder.redirectErrorStream(true)
    builder.redirectOutput(log.toFile)
    val launcher = builder.start()
    if !launcher.waitFor(Patience, java.util.concurrent.TimeUnit.SECONDS) then
      launcher.destroyForcibly()
      fail(s"a launch from $from did not end; its output:\n${Files.readString(log)}")
    (launcher.exitValue, Files.readString(log))

  /** Runs `--reset` in a workspace, as the user runs it after a crash. Returns whether the reset
    * succeeded, and its own output, which is all that is worth printing when it did not. */
  def reset(workspace: Path, options: Vector[String] = Vector.empty): (Boolean, String) =
    action(workspace, Vector("--reset"), options)

  /** Runs `--reset <id>...` from `from`, because the workspaces' own directories are gone. */
  def resetIds(from: Path, ids: String*): (Boolean, String) = action(from, Vector("--reset") ++ ids, Vector.empty)

  /** Runs `--egress-effective` in a workspace, under `options`. */
  def egressEffective(workspace: Path, options: Vector[String]): (Boolean, String) =
    action(workspace, Vector("--egress-effective"), options)

  /** Runs `--reset-login=<login>` in a workspace. */
  def resetLogin(workspace: Path, login: String): (Boolean, String) =
    action(workspace, Vector(s"${CommandLine.ResetLoginAction}=$login"), Vector.empty)

  def resetRunOnHost(workspace: Path): (Boolean, String) =
    action(workspace, Vector("--reset-run-on-host"), Vector.empty)

  /** Runs `--reset-all` from `from`, under the roots that `extra` names, never the test host's own. */
  def resetAll(from: Path, extra: (String, String)*): (Boolean, String) =
    action(from, Vector("--reset-all"), Vector.empty, extra*)

  /** The launcher as the suites run it: never under the test host's options file, which would give
    * each run the options a user chose for theirs. */
  val launcherCommand: Vector[String] = Vector("java", "-jar", jar.toString, "--no-options-file")

  /** `--workspace=<mode>` under the default backend, or under `fuse` on native Linux, where the BPF backend does not
    * run. */
  def workspaceOption(mode: String): String = s"--workspace=$mode" + (if currentOs == Os.Linux then ",fuse" else "")

  /** `options` with workspaceOption("live") when they state no `--workspace`. */
  private def onThisHost(options: Vector[String]): Vector[String] =
    if options.exists(_.startsWith("--workspace=")) then options else options :+ workspaceOption("live")

  /** A launch that holds nothing: the suites read its lines from the log, and no one answers the prompt. */
  val launchCommand: Vector[String] = launcherCommand :+ "--session-start=immediate"

  /** Runs `action` with its arguments, with the launch `options` before it. */
  private def action(
    workspace: Path,
    action: Vector[String],
    options: Vector[String],
    extra: (String, String)*
  ): (Boolean, String) =
    val log = workspace.resolve(s"${action.head.stripPrefix("--")}.log")
    val builder = ProcessBuilder((launcherCommand ++ options ++ action)*)
    extra.foreach((name, value) => builder.environment().put(name, value))
    builder.directory(workspace.toFile)
    builder.redirectErrorStream(true)
    builder.redirectOutput(log.toFile)
    val ok = builder.start().waitFor() == 0
    (ok, Files.readString(log))

  /** The file `--stats` names this workspace's root from. */
  def workspaceRecord(workspace: Path): Path =
    LauncherState.workspacesStateRoot(currentOs).resolve(launcherId(workspace))

  /** Each session creates workspace state: a volume, a CA, a ruleset cache, logs and the mount
    * tree. A scratch workspace is therefore reset before it is deleted. A scratch workspace never
    * builds on the host, so the reset removes its --stats record with the rest. */
  def discard(workspace: Path): Unit =
    try
      val (ok, output) = reset(workspace)
      assert(ok, s"--reset failed; its output:\n$output")
      val record = workspaceRecord(workspace)
      assert(!Files.exists(record), s"--reset left the workspace's --stats record $record; its output:\n$output")
      forget(scratchId(workspace))
    finally deleteRecursively(workspace)

  /** The kernel writes a space, tab, newline or backslash in a mountinfo path as `\NNN` octal (`show_mountinfo`,
    * `mangle_path`). A workspace path that holds such a character therefore matches only after decoding. */
  def unescapeMountinfo(field: String): String =
    "\\\\([0-7]{3})".r.replaceAllIn(
      field,
      found => java.util.regex.Matcher.quoteReplacement(Integer.parseInt(found.group(1), 8).toChar.toString),
    )

  def mountPath(session: Session): String =
    val workspaceRoot = SandboxWorkspace.canonicalWorkspaceRoot(session.workspaceRoot, currentOs)
    SandboxWorkspace.mountPathOf(currentOs, workspaceRoot).fold(reason => throw AssertionError(reason), identity)

  /** Runs a command inside a live session, the way the agent in it would. No word may hold a double
    * quote or a newline, which a Windows host cannot pass to podman (Podman.quoteFreeSh). The
    * check runs on every platform, so a macOS or Linux run finds such a word first. */
  def exec(session: Session, command: String*): Run =
    val unpassable = command.filter(_.exists(char => char == '"' || char == '\n'))
    assert(unpassable.isEmpty, s"a Windows host cannot pass these words to podman; use execSh: $unpassable")
    run((Vector(podman, "exec", session.container) ++ command)*)

  /** Runs `sh -c` inside a live session, with the script crossing quote-free. */
  def execSh(session: Session, script: String, arguments: String*): Run =
    exec(session, quoteFreeSh(script, arguments*)*)

  /** `podman inspect` through a Go template, as one trimmed string. An inspect that did not
    * answer fails here: read as an empty string, it would pass every assertion of
    * absence, the security ones included. */
  def inspect(target: String, template: String): String =
    val answer = run(podman, "inspect", "--format", template, target)
    assert(answer.ok, s"podman inspect $target failed: ${answer.err}")
    answer.text.trim
