// Runs the microphone's POSIX and Windows relays for real, against the same scripts in place of podman and the
// sandbox's writer, and FakeMicRecorder in place of the recorders. The POSIX relay is the reaper's shell functions
// under /bin/sh with its tree functions; the Windows relay is the resident launcher's threads, which Windows runs.
// The tests check:
//
// - the probe's report to the launcher;
// - the forwarding's contract with the writer: nothing before `ready`, the audio of the round trip first,
//   no gap, and nothing that one request left behind reaching the next.
//
// Two tests cover the Windows relay's recorders, which end with the launcher. The tests after them cover the recorder
// candidates, the probe's failures and the Windows diagnosis.

package agentsandbox.launcher

import java.nio.file.{Files, NoSuchFileException, Path, Paths}
import java.nio.file.attribute.PosixFilePermissions

import scala.jdk.CollectionConverters.*
import scala.jdk.OptionConverters.*
import scala.util.Using

class MicRelayTest extends munit.FunSuite:

  private val programs = Vector("sh", "mkfifo", "dd", "head", "tr", "wc", "base64")
  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(":").exists(dir => Files.isExecutable(Paths.get(dir, program)))

  import FakeMicRecorder.{LateZeroPeriods, PeriodBytes, Periods}

  private def executable(path: Path, body: String): Unit =
    Files.writeString(path, body)
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwx------"))

  /** The relay under test: the reaper's shell functions on POSIX, or the resident launcher's threads,
    * which Windows runs and which run here against the same fakes. */
  private enum Relay(val label: String):
    case Posix extends Relay("POSIX")
    case Windows extends Relay("Windows")

  /** One run of the relay: its directories, the fakes' records under `host`, and whether the relay runs. */
  private final class Harness(
    val relay: Relay,
    val host: Path,
    val sandbox: Path,
    val status: Path,
    val log: Path,
    val alive: () => Boolean,
  ):
    def statusLines: Vector[String] =
      if Files.exists(status) then Files.readAllLines(status).asScala.toVector else Vector.empty
    def logText: String = if Files.exists(log) then Files.readString(log) else ""
    /** What a failure shows: the relay's stderr, its request readers' stderr, its log and its status. Both relays
      * discard a request reader's stderr, which would say why `req` is missing. */
    def diagnostics: String =
      def text(file: Path) = if Files.exists(file) then Files.readString(file) else ""
      s"\nstderr:\n${text(status.resolveSibling("relay.err"))}\nrequest readers' stderr:\n" +
        s"${text(host.resolve("reader.err"))}\nlog:\n$logText\nstatus:\n${statusLines.mkString("\n")}"
    def count(name: String): Int =
      val file = host.resolve(name)
      if Files.exists(file) then Files.readString(file).trim.toIntOption.getOrElse(0) else 0
    /** The count of the recorder's latest period, which FakeMicRecorder's `good` replaces in one step. */
    def latestPeriod: Int =
      val file = host.resolve("at")
      if Files.exists(file) then Files.readString(file).trim.toInt else 0
    def capture(exec: Int): Array[Byte] =
      val file = host.resolve(s"exec-$exec.raw")
      if Files.exists(file) then Files.readAllBytes(file) else Array.empty
    /** What the writer's stand-in had read of its stdin when it answered `ready`. */
    def beforeReady(exec: Int): Option[Long] =
      val file = host.resolve(s"exec-$exec.before-ready")
      Option.when(Files.exists(file))(Files.readString(file).trim.toLong)

    /** A timeout shows the diagnostics. */
    def await(what: => String, seconds: Int = 20)(condition: => Boolean): Unit =
      val deadline = System.nanoTime() + seconds * 1_000_000_000L
      while !condition do
        assert(System.nanoTime() < deadline, s"timed out waiting for $what$diagnostics")
        Thread.sleep(50)

    def awaitStatus(): Vector[String] =
      await("the probe's outcome")(MicRelay.probeOutcome(statusLines).nonEmpty)
      statusLines

    /** Writes a `start` as the controller writes it: to a reader of `req`, which the relay's exec makes. */
    def request(line: String = "start"): Unit =
      val req = sandbox.resolve("req")
      await("the relay's request FIFO")(Files.exists(req))
      // The reader exec may be between two requests, so this method retries, as the controller does.
      await(s"a reader of req for `$line`"):
        val writer = ProcessBuilder("sh", "-c", s"""printf '%s\\n' '$line' > "$req"""").start()
        writer.waitFor(2, java.util.concurrent.TimeUnit.SECONDS) && writer.exitValue() == 0 || {
          writer.destroyForcibly()
          false
        }

    /** Sends the controller's SIGTERM, which a real writer obeys. The stand-in is KILLed, as podman's exec is. */
    def endWriter(): Unit =
      val pid = Files.readString(host.resolve("writer.pid")).trim
      ProcessBuilder("kill", "-KILL", pid).start().waitFor()

  /** The period indices of a capture, which must be whole periods. */
  private def indices(capture: Array[Byte]): Vector[Int] =
    assertEquals(capture.length % PeriodBytes, 0, "a capture holds part of a period")
    capture.grouped(PeriodBytes).map(period => (period(0) & 0xff) | ((period(1) & 0xff) << 8)).toVector

  private def consecutive(found: Vector[Int]): Boolean =
    found.sliding(2).forall:
      case Vector(a, b) => b == (a + 1) % Periods
      case _            => true

  /** FakeMicRecorder in `mode`, run by this JVM's java from the classes this suite runs on, through a script named
    * `mode`: the POSIX relay names a recorder after its program's file name. */
  private def recorder(host: Path, mode: String): String =
    def location(of: Class[?]) = Paths.get(of.getProtectionDomain.getCodeSource.getLocation.toURI).toString
    val classpath = Vector(FakeMicRecorder.getClass, MicRelay.getClass, scala.runtime.LazyVals.getClass,
      classOf[Option[?]]).map(location).distinct.mkString(java.io.File.pathSeparator)
    val command = JavaWithParsedStdout.command ++
      Vector("-cp", classpath, "agentsandbox.launcher.FakeMicRecorder", mode, host.toString)
    val path = host.resolve(mode)
    val quoted = command.map(word => "'" + word.replace("'", "'\"'\"'") + "'")
    executable(path, s"#!/bin/sh\nexec ${quoted.mkString(" ")}\n")
    path.toString

  /** Runs a scenario against both relays, under one name for each relay. */
  private def bothRelays(name: String, labels: String*)(check: Harness => Unit): Unit =
    Relay.values.foreach: relay =>
      test(s"$name (${relay.label} relay)")(run(relay, labels)(check))

  /** `jobWritable = false` takes the write permission off the POSIX relay's directory. */
  private def run(relay: Relay, labels: Seq[String], jobWritable: Boolean = true)(check: Harness => Unit): Unit =
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    val ps = HostPs.answering()
    // The root is never under the workspace: on a podman machine served by libkrun, a FIFO there whose
    // times change hangs the machine's whole /Users share (doc/upstream-issues.md).
    val root = Files.createTempDirectory("mic-relay").toRealPath()
    val host = Files.createDirectory(root.resolve("host"))
    val sandbox = Files.createDirectory(root.resolve("sandbox"))
    val job = Files.createDirectory(root.resolve("job"))
    if !jobWritable then job.toFile.setWritable(false)
    // The fake podman runs S here for "exec C sh -c S", against the test's sandbox directory, and keeps S's stderr. The
    // writer's command runs the stand-in below, and an exec -i that leaves the detach keys on fails.
    // The file `stopped` stands for the container stopping.
    executable(
      host.resolve("podman"),
      s"""#!/bin/sh
         |case "$$1 $$2" in
         |  "container inspect") if [ -e "$host/stopped" ]; then echo false; else echo true; fi; exit 0 ;;
         |  "container exists") [ -e "$host/stopped" ] && exit 1; exit 0 ;;
         |esac
         |shift
         |if [ "$$1" = -i ]; then
         |  [ "$$2" = --detach-keys= ] || { echo "exec -i with the detach keys on" >&2; exit 125; }
         |  shift 2
         |fi
         |shift
         |[ "$$1" = ko-sandbox-mic ] && exec "$host/writer"
         |exec "$$@" 2>>"$host/reader.err"
         |""".stripMargin,
    )
    // The writer's stand-in reads its stdin from its start, as podman does whether or not the
    // process inside reads it. The stand-in records how much it had read when it answered `ready`.
    // The stand-in reads in its own process, the process that the relay ends, so a `SIGSTOP` of its
    // pid stands for a daemon that stopped reading. The file `stale` means that the stream closed
    // before the stand-in looked; `ready-delay` makes a slow round trip.
    executable(
      host.resolve("writer"),
      s"""#!/bin/sh
         |n=$$(( $$(cat "$host/execs" 2>/dev/null || echo 0) + 1 ))
         |echo "$$n" > "$host/execs"
         |echo "$$$$" > "$host/writer.pid"
         |[ -e "$host/stale" ] && exit 0
         |: > "$host/exec-$$n.raw"
         |{
         |  sleep "$$(cat "$host/ready-delay" 2>/dev/null || echo 0)"
         |  wc -c < "$host/exec-$$n.raw" | tr -d ' ' > "$host/exec-$$n.before-ready"
         |  echo ready
         |} &
         |exec cat > "$host/exec-$$n.raw"
         |""".stripMargin,
    )
    val recorders = labels.toVector.map(label => MicRelay.Recorder(label, Vector(recorder(host, label))))
    val podman = host.resolve("podman").toString
    val (status, log) = (root.resolve("status"), root.resolve("mic.log"))
    // Every process that the run starts is this JVM's descendant, the relay and its recorders alike.
    // Suites run one at a time (build.sbt), so the descendants absent before the start belong to the run.
    // The test collects the descendants while the run runs, because a process whose parent ended leaves the tree.
    val before = ProcessHandle.current().descendants().map(_.pid).toList.asScala.toSet
    val owned = scala.collection.mutable.Map.empty[Long, ProcessHandle]
    @volatile var ended = false
    val watcher = Thread(() =>
      while !ended do
        ProcessHandle.current().descendants().filter(handle => !before(handle.pid)).forEach: handle =>
          owned.synchronized(owned.getOrElseUpdate(handle.pid, handle))
        Thread.sleep(20),
    )
    watcher.setDaemon(true)
    watcher.start()
    var alive: () => Boolean = () => false
    // The relay starts processes until it finds the container stopped, and one of them is a request
    // reader that waits on `req` for a writer. endAll therefore ends the owned processes until the relay
    // ends, for at most ten seconds.
    def endAll(): Unit =
      val deadline = System.nanoTime() + 10_000_000_000L
      // A Windows relay that has not yet found the container running takes `stopped` for a sandbox still to start,
      // and waits out startResident's bound long after the run. The relay's first request reader makes `req`, and
      // the relay starts that reader only after finding the container running.
      while relay == Relay.Windows && alive() && !Files.exists(sandbox.resolve("req")) && System.nanoTime() < deadline
      do Thread.sleep(20)
      // A process forked as its parent died leaves the tree before the watcher sees it, and the relay waits on a
      // request reader's `head` that keeps its stdout open. Every process that the scripts start has the run's
      // directory in its command line, or descends from a process that does.
      def endProcesses(): Unit =
        owned.synchronized(owned.values.foreach(_.destroyForcibly()))
        ProcessHandle.allProcesses()
          .filter(_.info.commandLine.toScala.exists(_.contains(root.toString)))
          .forEach: handle =>
            handle.descendants().forEach(_.destroyForcibly())
            handle.destroyForcibly()
      Files.writeString(host.resolve("stopped"), "")
      while alive() && System.nanoTime() < deadline do
        endProcesses()
        Thread.sleep(50)
      ended = true
      watcher.join()
      endProcesses()
    try
      alive = relay match
        case Relay.Posix =>
          val script =
            s"trap '' INT HUP TERM\nps_command='$ps'\n" + SandboxLifecycle.TreeFunctions +
              MicRelay.hostShellFunctions(sandbox.toString, probeBound = Some(3)) +
              "mic_relay \"$@\"\n"
          Files.writeString(root.resolve("relay.sh"), script)
          val process = ProcessBuilder(
            (Vector("sh", "-c", script, "relay", podman, "sandbox", job.toString, status.toString, log.toString)
              ++ recorders.map(MicRelay.encodedCandidate))*,
          ).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(root.resolve("relay.err").toFile).start()
          () => process.isAlive
        case Relay.Windows =>
          // The launcher's own steps (AgentSandboxLauncher.startSandbox), with their outcome written as the
          // POSIX relay's status lines.
          MicRelay.probeResident(recorders, 3, log) match
            case Right(kept) =>
              Files.write(
                status,
                (Option.when(kept.silent)("silent").toVector :+ s"recording ${kept.recorder.label}").asJava,
              )
              val thread = MicRelay.startResident(kept, podman, "sandbox", log, sandbox.toString)
              () => thread.isAlive
            case Left(reasons) =>
              Files.write(status, (reasons.map("failed " + _) :+ "none").asJava)
              () => false
      check(Harness(relay, host, sandbox, status, log, () => alive()))
      // The run's directory stays after a failure, for its records.
      endAll()
      assert(!alive(), s"the relay outlived its run${Harness(relay, host, sandbox, status, log, alive).diagnostics}")
      Using.resource(Files.walk(root))(_.iterator().asScala.toVector.reverse.foreach(Files.deleteIfExists))
    finally if !ended then endAll()

  bothRelays(
    "the probe keeps the first candidate that records and reports each that did not",
    "failing",
    "mute",
    "good",
  ): harness =>
    val lines = harness.awaitStatus()
    assertEquals(lines.last, "recording good", lines.mkString("\n"))
    // The Windows relay's probe returns the candidates' reasons only when none records (probeResident).
    if harness.relay == Relay.Posix then
      assertEquals(
        lines.filter(_.startsWith("failed ")),
        Vector(
          "failed failing: exited with status 2 (rec FAIL formats: can't open input)",
          "failed mute: delivered no audio within 3s",
        ),
      )
    assert(!lines.contains("silent"))
    // The probe keeps a count, never the audio: no file of the job's holds a period.
    // The relay is still running and removes its own files, such as `listening`, between the listing and the
    // read: a file that is gone holds no audio.
    val kept = Using.resource(Files.list(harness.status.resolveSibling("job"))): files =>
      files.iterator().asScala.toVector.flatMap: file =>
        try Option.when(Files.isRegularFile(file))(file -> Files.size(file))
        catch case _: NoSuchFileException => None
    assert(
      kept.forall((_, size) => size < PeriodBytes),
      kept.map((file, size) => s"$file $size").mkString("\n"),
    )

  bothRelays(
    "a probe whose first moment is exact silence warns and keeps the recorder",
    "silent",
  ): harness =>
    assertEquals(
      MicRelay.probeOutcome(harness.awaitStatus()),
      Some(MicRelay.ProbeOutcome.Recording("silent", silent = true)),
    )

  bothRelays(
    "no candidate that records ends the probe with none",
    "failing",
  ): harness =>
    val outcome = MicRelay.probeOutcome(harness.awaitStatus())
    assertEquals(
      outcome,
      Some(
        MicRelay.ProbeOutcome.Failed(
          Vector("failing: exited with status 2 (rec FAIL formats: can't open input)"),
        ),
      ),
    )

  bothRelays(
    "a request's capture starts at the request, reaches the exec only from ready, and leaves nothing for the next",
    "good",
  ): harness =>
    assertEquals(harness.awaitStatus().last, "recording good")
    // While the relay is idle, the drain keeps nothing: the capture begins at the request, not at the launch.
    Thread.sleep(1500)
    Files.writeString(harness.host.resolve("ready-delay"), "0.6")
    val requestedAt = harness.latestPeriod
    harness.request()
    harness.await("forwarded audio")(harness.capture(1).length >= PeriodBytes * 60)
    assertEquals(harness.beforeReady(1), Some(0L), "audio reached the exec before its ready")
    val first = indices(harness.capture(1))
    assert(consecutive(first), s"a gap or repeat: ${first.take(80)}${harness.diagnostics}")
    // The 0.6s before `ready` are 30 periods, and the capture starts at the request, not after those periods.
    assert(
      (first.head - requestedAt + Periods) % Periods <= 8,
      s"requested at $requestedAt, began at ${first.head}${harness.diagnostics}",
    )

    // The controller ends the writer. The next request's capture begins at that request, with no
    // byte that the first exec left behind.
    harness.endWriter()
    Files.writeString(harness.host.resolve("ready-delay"), "0")
    Thread.sleep(1500)
    val secondAt = harness.latestPeriod
    harness.request()
    harness.await("the second request's audio")(harness.capture(2).length >= PeriodBytes * 20)
    val second = indices(harness.capture(2))
    assert(consecutive(second), s"a gap or repeat: ${second.take(80)}${harness.diagnostics}")
    assert(
      (second.head - secondAt + Periods) % Periods <= 8,
      s"requested at $secondAt, began at ${second.head}${harness.diagnostics}",
    )
    assertEquals(harness.count("starts-good"), 1, s"the recorder was started again${harness.diagnostics}")

  bothRelays(
    "a stale start costs one exec and forwards nothing, and a refused line is logged and skipped",
    "good",
  ): harness =>
    harness.awaitStatus()
    Files.writeString(harness.host.resolve("stale"), "")
    harness.request()
    harness.await("the stale exec")(harness.count("execs") == 1)
    Thread.sleep(500)
    assertEquals(harness.capture(1).length, 0)
    harness.request("junk")
    harness.await("the refusal in the log")(harness.logText.contains("refused a request other than start"))
    Files.delete(harness.host.resolve("stale"))
    harness.request()
    harness.await("the next request's audio")(harness.capture(2).length >= PeriodBytes * 10)
    assert(consecutive(indices(harness.capture(2))))

  bothRelays(
    "a recorder that stops delivering is ended and logged, and the next request starts it again",
    "stalling",
  ): harness =>
    assertEquals(harness.awaitStatus().last, "recording stalling")
    harness.await("the stall in the log", seconds = 15)(harness.logText.contains("delivered no audio for 5s"))
    harness.request()
    harness.await("a second start")(harness.count("starts-stalling") == 2)
    harness.await("the restarted recorder's audio")(harness.capture(1).length >= PeriodBytes * 10)

  bothRelays(
    "the relay ends when the container stops, its log naming the recorder and the first sound",
    "good",
  ): harness =>
    harness.awaitStatus()
    harness.request()
    harness.await("forwarded audio")(harness.capture(1).length > 0)
    // The forwarding ends with the container's exec, and the relay finds the container stopped.
    Files.writeString(harness.host.resolve("stopped"), "")
    harness.endWriter()
    harness.await("the relay's end")(!harness.alive())
    assert(harness.logText.contains("recording with good"), harness.logText)
    // The indexed periods begin with a period of zeros.
    assert(harness.logText.contains(MicRelay.firstSoundLine(PeriodBytes)), harness.logText)

  bothRelays(
    "a writer slower than the bound forwards nothing, is logged, and the next request records",
    "good",
  ): harness =>
    harness.awaitStatus()
    // The delay exceeds both the two seconds that the recorder's FIFO holds and the relay's bound.
    Files.writeString(harness.host.resolve("ready-delay"), "12")
    harness.request()
    // The POSIX relay's recorder blocks on its full FIFO, and the recorder's supervisor ends it. The
    // Windows relay keeps the audio in memory and gives up at the bound.
    val failure = harness.relay match
      case Relay.Posix   => "delivered no audio for 5s"
      case Relay.Windows => "the writer did not answer within 10s"
    harness.await(s"`$failure` in the log", seconds = 20)(harness.logText.contains(failure))
    assertEquals(harness.capture(1).length, 0, "audio reached a writer that never answered")
    Files.writeString(harness.host.resolve("ready-delay"), "0")
    harness.request()
    harness.await("the next request's audio")(harness.capture(2).length >= PeriodBytes * 10)
    assert(consecutive(indices(harness.capture(2))))

  bothRelays(
    "a daemon that stops reading ends the recorder and the forwarding, and the next request records",
    "good",
  ): harness =>
    harness.awaitStatus()
    harness.request()
    harness.await("forwarded audio")(harness.capture(1).length >= PeriodBytes * 10)
    val writer = Files.readString(harness.host.resolve("writer.pid")).trim
    ProcessBuilder("kill", "-STOP", writer).start().waitFor()
    harness.await("the stall in the log", seconds = 20)(harness.logText.contains("delivered no audio for 5s"))
    // The writer reads again, and a TERM that the stopped writer holds pending ends it now.
    ProcessBuilder("kill", "-CONT", writer).start().waitFor()
    harness.request()
    harness.await("a second start")(harness.count("starts-good") == 2)
    harness.await("the next request's audio")(harness.capture(2).length >= PeriodBytes * 10)
    assert(consecutive(indices(harness.capture(2))))

  bothRelays(
    "the launch recorder's first sound is logged as audio time, after a silent start too",
    "late",
  ): harness =>
    assertEquals(
      MicRelay.probeOutcome(harness.awaitStatus()),
      Some(MicRelay.ProbeOutcome.Recording("late", silent = true)),
    )
    // The periods of zeros, then the indexed periods, whose first is zeros too.
    val firstSound = MicRelay.firstSoundLine((LateZeroPeriods + 1) * PeriodBytes)
    harness.await("the first sound in the log")(harness.logText.contains(firstSound))

  test("a relay directory the POSIX relay cannot write fails the probe, naming the directory"):
    run(Relay.Posix, Vector("good"), jobWritable = false): harness =>
      val lines = harness.awaitStatus()
      assert(lines.exists(_.startsWith("failed relay: could not make a FIFO in ")), lines.mkString("\n"))
      assertEquals(lines.last, "none")

  test("the Windows relay's recorders end with the launcher, and none starts after"):
    assume(onPath("sleep"), "needs sleep on PATH")
    // Where this JVM cannot signal its child, as in a sandbox that denies signals, the recorder would outlive the hook.
    val probe = ProcessBuilder("sleep", "10").start()
    probe.destroyForcibly()
    assume(probe.waitFor(2, java.util.concurrent.TimeUnit.SECONDS), "needs to end its own child process")
    val hooks = Vector.newBuilder[Thread]
    val owner = MicRelay.Recorders(register = hooks += _)
    val running = owner.start(Vector("sleep", "60")).getOrElse(fail("the recorder did not start"))
    val registered = hooks.result()
    assertEquals(registered.length, 1, "the hook, registered by the first start")
    registered.head.run()
    assert(running.waitFor(5, java.util.concurrent.TimeUnit.SECONDS), "the recorder outlived the hook")
    assertEquals(owner.start(Vector("sleep", "60")), None, "a recorder started after the hook ran")

  test("a resident recorder the shutdown overtakes never starts"):
    val marker = Files.createTempDirectory("mic-recorders").resolve("started")
    val owner = MicRelay.Recorders(register = _ => throw IllegalStateException("Shutdown in progress"))
    assertEquals(owner.start(Vector("sh", "-c", s"touch '$marker'")), None)
    Thread.sleep(200)
    assert(!Files.exists(marker), "a recorder started during the shutdown")
    Files.delete(marker.getParent)

  test("a line of the POSIX relay has the time to the millisecond, or to the second where date has no %N"):
    assume(!scala.util.Properties.isWin, "the relay runs under /bin/sh here")
    def said(date: String): String =
      val log = Files.createTempFile("mic-say", ".log")
      try
        val script = HostCommands.withScriptPath(
          s"$date\n${MicRelay.hostShellFunctions()}\nmic_log=$$1\nmic_say recording with x\n",
        )
        val run = ProcessBuilder("/bin/sh", "-c", script, "sh", log.toString).inheritIO().start()
        assertEquals(run.waitFor(), 0)
        Files.readString(log)
      finally Files.deleteIfExists(log)
    // The date that the reaper's PATH finds on this host, which may have no %N.
    val nanoseconds = HostCommands.run("/bin/sh", "-c", HostCommands.withScriptPath("date +%N")).text.trim
    val fraction = if nanoseconds.matches("\\d{9}") then "\\.\\d{3}" else ""
    val own = said("")
    assert(own.matches(s"\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}${fraction}Z recording with x\n"), own)
    assertEquals(said("date() { echo 2027-01-02T03:04:05.987654321; }"), "2027-01-02T03:04:05.987Z recording with x\n")
    assertEquals(said("date() { echo 2027-01-02T03:04:05.N; }"), "2027-01-02T03:04:05Z recording with x\n")

  test("the launch probe's candidates on each OS, in order, a refusal naming the package, and a failure naming " +
    "each reason and its next step"):
    assume(!scala.util.Properties.isWin, "the stand-in recorders are POSIX executables")
    val bin = Files.createTempDirectory("mic-candidates").toRealPath()
    Vector("rec", "sox_ng.exe", "arecord", "parecord").foreach(name => executable(bin.resolve(name), "#!/bin/sh\n"))
    def commands(os: HostCommands.Os): Vector[Vector[String]] =
      MicRelay.recorders(os, bin.toString).fold(fail(_), _.map(_.command))
    // Each command names its mode, because the resolved path is the canonical file.
    assertEquals(commands(HostCommands.Os.Mac).map(_.head), Vector(bin.resolve("rec").toString))
    assertEquals(commands(HostCommands.Os.Windows).map(_.head), Vector(bin.resolve("sox_ng.exe").toString))
    assert(commands(HostCommands.Os.Windows).head.contains("-d"), "sox_ng without its default device")
    assertEquals(
      commands(HostCommands.Os.Linux).map(command => command.take(2)),
      Vector(Vector(bin.resolve("arecord").toString, "-C"), Vector(bin.resolve("parecord").toString, "--record")),
    )
    Files.delete(bin.resolve("arecord"))
    assertEquals(commands(HostCommands.Os.Linux).map(_.head), Vector(bin.resolve("parecord").toString))
    val packages = Map(
      HostCommands.Os.Mac     -> "brew install sox_ng",
      HostCommands.Os.Windows -> "winget install --id sox_ng.sox_ng -e",
      HostCommands.Os.Linux   -> "pulseaudio-utils",
    )
    // A recorder that failed is installed, so its next step addresses the cause and never installs the
    // recorder again.
    val nextSteps = Map(
      HostCommands.Os.Mac     -> "Privacy & Security > Microphone",
      HostCommands.Os.Windows -> "change what the lines above name",
      HostCommands.Os.Linux   -> "pulseaudio-utils",
    )
    val empty = Files.createTempDirectory("mic-no-candidates").toRealPath()
    packages.foreach: (os, name) =>
      val refusal = MicRelay.recorders(os, empty.toString).left.getOrElse(fail(s"$os found a recorder"))
      assert(refusal.contains(name), refusal)
      val message = MicRelay.failureMessage(
        Vector("first: exited with status 1 (its last word)", "second: delivered no audio within 10s"),
        os,
        Vector("a diagnosis"),
      )
      Vector("first: exited with status 1 (its last word)", "second: delivered no audio", "a diagnosis", nextSteps(os))
        .foreach(part => assert(message.contains(part), s"$os: $message"))
      if os != HostCommands.Os.Linux then assert(!message.contains(name), s"$os: $message")
    assert(
      MicRelay.failureMessage(Vector("sox_ng: exited with status 2"), HostCommands.Os.Windows)
        .contains("Settings > System > Sound > Input"),
      "a Windows failure the diagnosis cannot explain",
    )
    Using.resource(Files.walk(bin))(_.iterator().asScala.toVector.reverse.foreach(Files.deleteIfExists))
    Files.delete(empty)

  test("a relay that failed before recording gets a next step for the relay, never microphone or recorder advice"):
    val microphoneAdvice = Vector("Privacy & Security", "Sound > Input", "pulseaudio-utils", "found no recorder")
    Vector(HostCommands.Os.Mac, HostCommands.Os.Linux).foreach: os =>
      val fifo = MicRelay.failureMessage(Vector("relay: could not make a FIFO in /tmp/ko-agent-sandbox-mic.x"), os)
      Vector("could not start its relay", "could not make a FIFO", "point TMPDIR at")
        .foreach(part => assert(fifo.contains(part), s"$os: $fifo"))
      // A relay that wrote no status may have started and stalled, so the heading claims no failed start.
      val silent = MicRelay.failureMessage(Vector(s"relay: ${MicRelay.WroteNothing} within 9s"), os)
      Vector("received no result from --audio=mic's probe", "Launch again", "without --audio=mic")
        .foreach(part => assert(silent.contains(part), s"$os: $silent"))
      assert(!silent.contains("could not start"), s"$os: $silent")
      Vector(fifo, silent).foreach: message =>
        microphoneAdvice.foreach(advice => assert(!message.contains(advice), s"$os: $message"))

  test("a probe past its bound keeps what the relay reported, and says that the probe did not finish"):
    val status = Files.createTempFile("mic-status", "")
    try
      Files.writeString(status, "waiting\nfailed afrecord: no permission\n")
      var noticed = 0
      val outcome = MicRelay.awaitProbe(status, HostCommands.Os.Mac, () => noticed += 1, boundSeconds = 0)
      assertEquals(noticed, 1)
      assertEquals(
        outcome,
        MicRelay.ProbeOutcome.Failed(Vector("afrecord: no permission", s"relay: ${MicRelay.Unfinished} within 0s")),
      )
      val reasons = outcome match
        case MicRelay.ProbeOutcome.Failed(reasons) => reasons
        case other                                 => fail(other.toString)
      val mac = MicRelay.failureMessage(reasons, HostCommands.Os.Mac)
      assert(mac.startsWith("error: --audio=mic's probe did not finish on this host:"), mac)
      assert(mac.contains("Privacy & Security") && !mac.contains(MicRelay.WroteNothing), mac)
      val linux = MicRelay.failureMessage(reasons, HostCommands.Os.Linux)
      assert(linux.contains("if the probe stops again"), linux)
      Files.writeString(status, "")
      assertEquals(
        MicRelay.awaitProbe(status, HostCommands.Os.Linux, () => (), boundSeconds = 0),
        MicRelay.ProbeOutcome.Failed(Vector(s"relay: ${MicRelay.WroteNothing} within 0s")),
      )
      // A status that vanishes before the bound keeps the lines of the last read, and may have held the outcome.
      // The notice runs after the read that found `waiting`, so the next poll finds the file gone.
      Files.writeString(status, "waiting\nfailed parecord: no device\n")
      val vanished =
        MicRelay.awaitProbe(status, HostCommands.Os.Linux, () => Files.delete(status), boundSeconds = 1) match
          case MicRelay.ProbeOutcome.Failed(reasons) => reasons
          case other                                 => fail(other.toString)
      assertEquals(vanished.head, "parecord: no device")
      assert(vanished.last.startsWith(s"relay: ${MicRelay.Unread} within 1s: "), vanished)
      assert(MicRelay.failureMessage(vanished, HostCommands.Os.Linux).contains("received no result from"), vanished)
      // A status that the last read failed on is not a relay that wrote nothing, nor a probe known to be unfinished.
      if !scala.util.Properties.isWin then
        Files.writeString(status, "failed parecord: no device\n")
        Files.setPosixFilePermissions(status, java.util.Set.of())
        if !Files.isReadable(status) then
          val unread = MicRelay.awaitProbe(status, HostCommands.Os.Linux, () => (), boundSeconds = 0)
          val reasons = unread match
            case MicRelay.ProbeOutcome.Failed(reasons) => reasons
            case other                                 => fail(other.toString)
          assert(reasons.exists(_.startsWith(s"relay: ${MicRelay.Unread} within 0s: ")), reasons)
          val message = MicRelay.failureMessage(reasons, HostCommands.Os.Linux)
          assert(message.contains("received no result from") && !message.contains("did not finish"), message)
          assert(message.contains("Launch again"), message)
    finally Files.deleteIfExists(status)

  private def diagnosis(endpoints: String, permissions: String): Vector[String] =
    MicRelay.windowsDiagnosis(s"endpoints $endpoints\npermissions $permissions\n")

  test("a failed Windows probe is explained by the endpoint count, the default device and the permission values"):
    assert(diagnosis("0 nodefault", "Allow Allow Allow").head.contains("no active capture device"))
    assert(diagnosis("1 nodefault", "Allow Allow Allow").head.contains("no default communications capture device"))
    assertEquals(diagnosis("1 default", "Allow Allow Allow"), Vector.empty)
    // A Deny in any value, and an absent per-user value, stop the recorder; the diagnosis names the switch
    // of the first such value.
    assert(diagnosis("1 default", "Deny Allow Allow").head.contains("Microphone access is off"))
    assert(diagnosis("1 default", "absent Allow Allow").head.contains("Microphone access is off"))
    assert(diagnosis("1 default", "Allow Deny Deny").head.contains("Let desktop apps access your microphone"))
    assert(diagnosis("1 default", "Allow Allow Deny").head.contains("machine-wide microphone policy"))
    // An absent NonPackaged or machine-wide value leaves the recorder recording.
    assertEquals(diagnosis("1 default", "Allow absent absent"), Vector.empty)
    assertEquals(diagnosis("0 nodefault", "Deny Allow Allow").length, 2, "the endpoints, then the permission")

  test("the Windows diagnostics run through the script's runner, and a script that failed explains nothing"):
    assume(!scala.util.Properties.isWin, "the stand-in for powershell is a /bin/sh script")
    // The stand-in answers as the script prints.
    val dir = Files.createTempDirectory("mic-diagnostics").toRealPath()
    val powershell = dir.resolve("powershell")
    executable(powershell, "#!/bin/sh\nprintf 'endpoints 0 nodefault\\npermissions Allow Allow Allow\\n'\n")
    assertEquals(MicRelay.windowsDiagnostics(powershell), diagnosis("0 nodefault", "Allow Allow Allow"))
    executable(powershell, "#!/bin/sh\nexit 1\n")
    assertEquals(MicRelay.windowsDiagnostics(powershell), Vector.empty, "a script that failed explains nothing")
    Files.delete(powershell)
    Files.delete(dir)
