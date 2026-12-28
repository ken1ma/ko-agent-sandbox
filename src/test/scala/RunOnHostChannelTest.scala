// Tests the command channel end to end on one host: the real runner against the image's real shim. The tests stub the
// transport and the command, never the protocol:
// - a script replaces `podman exec`;
// - the shim's FIFO directory is rewritten;
// - scripts that the tests choose replace the supervisor.
//
// The suite tests the channel's contract:
// - framing under bounds;
// - the working-directory boundary;
// - streamed output, complete, with the command's own exit code;
// - teardown by descriptor lifetime: a dead shim ends the running command, a handshake whose requester died expires
//   with no command started, and a competing shim waits its turn rather than attaching to a predecessor's streams.
//
// ChannelCheck (src/test/run-on-host/) reruns the protocol against real sbt. This suite needs no sbt, and its
// end-to-end tests skip where a program that they run, such as flock, is not on PATH.

package agentsandbox.launcher

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, LinkOption, Path, Paths}
import java.nio.file.attribute.{BasicFileAttributes, PosixFilePermissions}
import java.util.concurrent.atomic.AtomicBoolean

import scala.jdk.CollectionConverters.*
import scala.util.Using

import RunOnHostChannel.*

class RunOnHostChannelTest extends munit.FunSuite:

  private val programs = Vector("sh", "flock", "mkfifo", "timeout", "pkill")
  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(":").exists(dir => Files.isExecutable(Paths.get(dir, program)))

  /** Never the production path, for the reason that ClipboardRelayTest's own FIFO directory gives. Both sides point
    * here instead: the runner through its transport, and the shim through the line rewritten below. */
  private val FifoDir = Files.createTempDirectory("channel-fifos")

  /** The seconds that the shim copy waits for the runner, in place of the image's bound. A dead runner costs each of
    * the tests below this long. */
  private val ShimBound = 3

  /** The image's shim with its directory and bound lines rewritten and nothing else.
    * - When the rewrite no longer finds a spelling, the suite fails rather than testing a script that the image does
    *   not ship.
    * - The copy is made on first use, so a platform whose tests all skip never sets POSIX permissions. Cleanup must not
    *   set them either, which is why the suite tracks the copy rather than forcing the value. */
  private var shimCopy: Option[Path] = None
  private def Shim: Path = shimCopy.getOrElse:
    val source = Paths.get("container/ko-agent-sandbox/ko-sandbox-run-on-host").toAbsolutePath
    val text = Files.readString(source)
    val rewritten = Map(s"dir=${RunOnHostChannel.SandboxDir}" -> s"dir=$FifoDir", "bound=30" -> s"bound=$ShimBound")
    rewritten.keys.foreach: line =>
      require(text.linesIterator.count(_ == line) == 1, s"$source no longer spells `$line`")
    val copy = Files.createTempFile("ko-sandbox-run-on-host", "")
    Files.writeString(copy, rewritten.foldLeft(text)((text, entry) => text.replace(entry._1, entry._2)))
    Files.setPosixFilePermissions(copy, PosixFilePermissions.fromString("rwxr-xr-x"))
    shimCopy = Some(copy)
    copy

  override def afterAll(): Unit =
    deleteRecursively(FifoDir)
    shimCopy.foreach(Files.deleteIfExists)
    ()

  // ---------------------------------------------------------------------------
  // Framing
  // ---------------------------------------------------------------------------

  /** The request bytes exactly as the shim's printf pair produces them. */
  private def framed(program: String, cwd: String, args: String*): Array[Byte] =
    (s"$program ${args.size}\n" + (cwd +: args).map(_ + "\u0000").mkString).getBytes(UTF_8)

  test("a request round-trips, empty and awkward arguments included"):
    val bytes = framed("sbt", "/Users/me/app/sub dir", "test", "", "set x := \"a\nb\"", "λ")
    assertEquals(
      readRequest(ByteArrayInputStream(bytes)),
      Right(Some(Request("sbt", "/Users/me/app/sub dir", Vector("test", "", "set x := \"a\nb\"", "λ")))),
    )

  test("no arguments is a request; end of stream at a boundary is None"):
    val in = ByteArrayInputStream(framed("mill", "/Users/me/app"))
    assertEquals(readRequest(in), Right(Some(Request("mill", "/Users/me/app", Vector.empty))))
    assertEquals(readRequest(in), Right(None))

  test("a stream that cannot frame a request is refused"):
    def refused(bytes: Array[Byte]): Unit =
      assert(readRequest(ByteArrayInputStream(bytes)).isLeft, String(bytes, UTF_8))
    refused("sbt\n".getBytes(UTF_8)) // no argument count
    refused("sbt one\n".getBytes(UTF_8)) // a count that is no number
    refused("sbt +0\n/Users/me/app\u0000".getBytes(UTF_8)) // a sign
    refused("sbt ٠\n/Users/me/app\u0000".getBytes(UTF_8)) // another script's digit
    refused(s"sbt ${MaxArguments + 1}\n".getBytes(UTF_8)) // over the bound
    refused("sbt 0\n".getBytes(UTF_8) ++ Array.fill(MaxRequestBytes + 1)('a'.toByte)) // too big
    refused(Array.fill(MaxLineBytes + 1)('a'.toByte)) // a header that never ends
    refused("sbt 2\n/Users/me/app\u0000only-one\u0000".getBytes(UTF_8)) // ends inside the request

  test("the request bound counts the NUL delimiters, as the drain does"):
    // An empty argument is only its delimiter, so a frame with MaxArguments empty arguments has the most NULs that an
    // accepted request can hold.
    def withCwdOf(bytes: Int): Array[Byte] =
      framed("sbt", "a" * bytes, Vector.fill(MaxArguments)("")*)
    val fits = withCwdOf(MaxRequestBytes - MaxArguments - 1)
    assertEquals(fits.length - s"sbt $MaxArguments\n".length, MaxRequestBytes, "fields and NULs fill the bound")
    assert(readRequest(ByteArrayInputStream(fits)).isRight, "a request at the bound")
    val over = ByteArrayInputStream(withCwdOf(MaxRequestBytes - MaxArguments))
    assert(readRequest(over).isLeft, "one byte past it")
    assertEquals(over.available(), 0, "the whole refused frame is drained")

  test("a NUL-dense frame is bounded by bytes, not by its claimed field count"):
    // The drain must count the NUL delimiters too. With an argument count near Int.MaxValue and an endless all-NUL
    // stream, only the byte budget ends this read.
    // - The assertion is that the read returns at all.
    // - The overflow of argc + 1 must not end the read early either.
    val endlessNuls = new java.io.InputStream:
      def read(): Int = 0
    val in = java.io.SequenceInputStream(
      ByteArrayInputStream(s"sbt ${Int.MaxValue}\n".getBytes(UTF_8)),
      endlessNuls,
    )
    assert(readRequest(in).isLeft)

  // ---------------------------------------------------------------------------
  // The boundary
  // ---------------------------------------------------------------------------

  /** A service with the workspace root mounted at its own path, as a launch has it. */
  private def service(workspace: Path, deadline: Long = 30_000): Service =
    Service(
      workspace, Set("sbt"), (_, _, _, _) => Seq("true"),
      buildLock = (_, _) => Right(Path.of("/unused")),
      runtime = (_, _, _) => Right(Seq.empty),
      mount = workspace.toString, requestDeadlineMillis = deadline,
    )

  test("the working directory is translated, and checked to resolve inside the workspace root"):
    val workspace = Files.createTempDirectory("channel-workspace").toRealPath()
    val sub = Files.createDirectory(workspace.resolve("sub"))
    val outside = Files.createTempDirectory("channel-outside").toRealPath()
    val svc = service(workspace)
    assertEquals(validated(svc, Request("sbt", workspace.toString, Vector.empty)), Right(workspace))
    assertEquals(validated(svc, Request("sbt", s"$workspace/sub", Vector.empty)), Right(sub))
    def refused(workingDirectory: String): Unit =
      val answer = validated(svc, Request("sbt", workingDirectory, Vector.empty))
      assert(answer.left.exists(_.startsWith("CHANNEL_UNAVAILABLE")), s"$workingDirectory: $answer")
    refused(outside.toString) // an unrelated host path
    refused(s"$workspace/../escape") // climbing out
    refused(s"$workspace/absent") // nothing to canonicalize
    Files.createSymbolicLink(workspace.resolve("link"), outside)
    refused(s"$workspace/link") // a symlink leaving the workspace

  test("a program the launch did not name is refused, not run"):
    val workspace = Files.createTempDirectory("channel-workspace").toRealPath()
    val answer = validated(service(workspace), Request("mill", workspace.toString, Vector.empty))
    assert(answer.left.exists(_.contains("does not name mill")), answer.toString)

  // ---------------------------------------------------------------------------
  // End to end: the real shim against the real runner over a stubbed transport
  // ---------------------------------------------------------------------------

  private def executable(path: Path, body: String): Unit =
    Files.writeString(path, body)
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"))

  private def deleteRecursively(path: Path): Unit =
    if Files.exists(path) then
      Using.resource(Files.walk(path)): entries =>
        entries.iterator().asScala.toVector.reverse.foreach(Files.deleteIfExists)

  /**
   * Serves the runner as production does, with the same exec argument pattern. `podman` is a script that runs the
   * exec locally.
   * - The service's mount path is the workspace root itself, so the runner accepts the $PWD that a shim on this host
   *   sends.
   * - The supervisor command is the test's, run under the real lock holder, because dispatch follows the lock
   *   holder's protocol.
   * - `runtime` gives the options, or the refusal, that the runner's word passes on.
   */
  private def channel(
    supervisorCommand: (String, Path, Seq[String]) => Seq[String],
    deadline: Long = 30_000,
    runtime: (String, Path, Seq[String]) => Either[String, Seq[String]] = (_, _, _) => Right(Seq.empty),
    ended: String => Unit = _ => (),
  )(check: (Path, Path, () => String) => Unit): Unit =
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    val dir = Files.createTempDirectory("channel")
    val host = Files.createDirectory(dir.resolve("host"))
    val workspace = Files.createDirectory(dir.resolve("workspace")).toRealPath()
    val lockFile = host.resolve("build-lock")
    // On the host, `podman exec` returns tens of milliseconds after the container-side process ends, as measured in a
    // session's channel log. The protocol can observe only the exit writer's delay, because the shim's ctl closes
    // before the runner sees that writer end. The stub therefore delays only that exec.
    executable(
      host.resolve("podman"),
      """#!/bin/sh
        |case "$1 $2" in
        |  "exec -i")
        |    [ "$3" = --detach-keys= ] || { echo "exec -i with the detach keys on" >&2; exit 125; }
        |    shift 4
        |    case "$*" in
        |      *"/exit."*) "$@"; sleep 0.3 ;;
        |      *) exec "$@" ;;
        |    esac ;;
        |esac
        |""".stripMargin,
    )
    deleteRecursively(FifoDir)
    val running = AtomicBoolean(true)
    val transport =
      Transport(
        host.resolve("podman").toString +: Podman.ExecWithInput :+ "C", () => running.get, FifoDir.toString,
      )
    val log = StringBuilder()
    val runner = Thread(() =>
      serve(
        transport,
        service(workspace, deadline = deadline).copy(
          buildLock = (_, _) => Right(lockFile),
          supervisorCommand = (program, directory, _, arguments) =>
            RunOnHostSession.lockedSpawn(
              lockFile, supervisorCommand(program, directory, arguments), underRunner = true),
          runtime = runtime,
          ended = ended,
        ),
        line => log.synchronized { log.append(line).append('\n'); () },
      ),
    )
    runner.start()
    var waited = 0
    while !Files.exists(FifoDir.resolve("req")) && waited < 100 do
      Thread.sleep(100)
      waited += 1
    try check(workspace, host, () => log.synchronized(log.toString))
    finally
      running.set(false)
      // A handshake that is not a transaction id ends the cycle empty. With running set to false, it also ends the
      // loop, and it is the one way that this side of the FIFO can end the loop. A runner between cycles ends without
      // reading it, and the write's open then blocks forever, so the wait ends with the runner.
      val poison = ProcessBuilder("sh", "-c", s"echo poison > $FifoDir/req").start()
      val poisonDeadline = System.nanoTime() + 5_000_000_000L
      while poison.isAlive && runner.isAlive && System.nanoTime() < poisonDeadline do Thread.sleep(20)
      if poison.isAlive then poison.destroyForcibly()
      runner.join(10_000)
      deleteRecursively(FifoDir)
      deleteRecursively(dir)

  /** Runs the shim as the agent runs it, from `cwd`, and returns (exit, stdout, stderr). */
  private def shimCall(cwd: Path, command: String*): (Int, String, String) =
    shimCallWith(Map.empty, cwd, command*)

  /** `environment` adds to the variables that the suite inherits. */
  private def shimCallWith(environment: Map[String, String], cwd: Path, command: String*): (Int, String, String) =
    val builder = ProcessBuilder((Shim.toString +: command)*)
    builder.directory(cwd.toFile)
    builder.environment.putAll(environment.asJava)
    val process = builder.start()
    process.getOutputStream.close()
    val out = process.getInputStream.readAllBytes()
    val err = process.getErrorStream.readAllBytes()
    (process.waitFor(), String(out, UTF_8), String(err, UTF_8))

  test("a command streams both channels back and returns its own exit code"):
    val endedPrograms = java.util.concurrent.CopyOnWriteArrayList[String]()
    channel(
      (program, cwd, args) =>
        Seq("sh", "-c", s"echo ran $program ${args.mkString(" ")} in $cwd; echo complaint >&2; exit 7"),
      ended = endedPrograms.add(_),
    ): (workspace, _, runnerLog) =>
      val (exit, out, err) = shimCall(workspace, "sbt", "test", "-v")
      assertEquals(exit, 7)
      assertEquals(out, s"ran sbt test -v in $workspace\n")
      assertEquals(err, "complaint\n")
      // The service learns of the command's end, with its program, once the child is gone.
      assertEquals(endedPrograms.asScala.toList, List("sbt"))
      // The shim leaves as soon as it has its exit code. The log records that as the answer's end, never as a requester
      // lost mid-command. The runner logs the exit line after the shim has returned, when the exit writer ends, so the
      // test waits for the line.
      var waited = 0
      while !runnerLog().contains("exit 7") && waited < 100 do
        Thread.sleep(100)
        waited += 1
      val logged = runnerLog()
      assert(logged.contains("exit 7"), logged)
      assert(!logged.contains("requester is gone"), logged)

  test("small stdout and stderr writes arrive before the command can finish"):
    channel((_, cwd, _) =>
      Seq("sh", "-c", s"printf ready; printf 'waiting\\n' >&2; while [ ! -f '$cwd/release' ]; do sleep 0.1; done"),
    ): (workspace, host, _) =>
      val out = host.resolve("stdout")
      val err = host.resolve("stderr")
      val process = ProcessBuilder(Shim.toString, "sbt")
        .directory(workspace.toFile)
        .redirectOutput(out.toFile)
        .redirectError(err.toFile)
        .start()
      process.getOutputStream.close()
      try
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(10)
        while process.isAlive && System.nanoTime() < deadline &&
            (Files.readString(out) != "ready" || Files.readString(err) != "waiting\n") do
          Thread.sleep(20)
        assert(process.isAlive, "the command must still be waiting for release")
        assertEquals(Files.readString(out), "ready")
        assertEquals(Files.readString(err), "waiting\n")
      finally
        Files.writeString(workspace.resolve("release"), "")
        if !process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS) then process.destroyForcibly()

  test("the banner the injected _JAVA_OPTIONS causes is dropped, and nothing else is"):
    val banner = "Picked up _JAVA_OPTIONS: -Djava.io.tmpdir=/x"
    channel((_, _, _) =>
      Seq(
        "sh", "-c",
        s"echo '$banner' >&2; echo complaint >&2; echo 'Picked up JAVA_TOOL_OPTIONS: -Dx=1' >&2; " +
          s"echo '[warn] $banner' >&2; echo '$banner'",
      ),
    ): (workspace, _, _) =>
      val (exit, out, err) = shimCall(workspace, "sbt")
      assertEquals(exit, 0)
      // The channel hides only what the supervisor's own injection causes:
      // - another VM-options variable comes from the host's environment, not from the supervisor;
      // - a line that merely quotes the banner belongs to the command;
      // - the JVM does not write the announcement to stdout.
      assertEquals(err, s"complaint\nPicked up JAVA_TOOL_OPTIONS: -Dx=1\n[warn] $banner\n")
      assertEquals(out, s"$banner\n")

  test("a refused request answers on stderr with exit 2, and the channel keeps serving"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd")): (workspace, _, _) =>
      val (exit, _, err) = shimCall(workspace, "mill", "build")
      assertEquals(exit, 2)
      assert(err.contains("CHANNEL_UNAVAILABLE"), err)
      val (again, out, _) = shimCall(workspace, "sbt")
      assertEquals(again, 0)
      assertEquals(out, s"built in $workspace\n")

  test("the call after the request FIFO was removed, or became a regular file or a link, is served and makes it again"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd")): (workspace, _, _) =>
      // The shim waits for the FIFO only in a session launched with --run-on-host.
      val session = Map("KO_AGENT_SANDBOX_RUN_ON_HOST" -> "sbt")
      val req = FifoDir.resolve("req")
      val elsewhere = Files.createTempDirectory("elsewhere").resolve("fifo")
      assume(ProcessBuilder("mkfifo", elsewhere.toString).start().waitFor() == 0)
      for replacement <- Seq("nothing", "regular file", "link to a FIFO") do
        Files.delete(req)
        // `exec 7>` in the shim leaves a regular file where it found the FIFO removed while it waited for the lock.
        if replacement == "regular file" then Files.writeString(req, "1\n")
        if replacement == "link to a FIFO" then Files.createSymbolicLink(req, elsewhere)
        assertEquals(shimCallWith(session, workspace, "sbt"), (0, s"built in $workspace\n", ""), replacement)
        // A FIFO is neither a regular file, a directory nor a link.
        assert(Files.readAttributes(req, classOf[BasicFileAttributes], LinkOption.NOFOLLOW_LINKS).isOther, req)

  test("an end asked for during preparation waits for the word, so the build lock is held throughout"):
    // The runtime's preparation is slow enough to be interrupted. The preparation records whether the build lock is
    // still held halfway through; a lock holder that ended early would have freed the lock.
    val runtime = (_: String, buildDirectory: Path, _: Seq[String]) =>
      Files.writeString(buildDirectory.resolve("preparing"), "")
      Thread.sleep(1500)
      val lockFile = buildDirectory.getParent.resolve("host").resolve("build-lock")
      val held = ProcessBuilder("flock", "-n", lockFile.toString, "true").start().waitFor() != 0
      Files.writeString(buildDirectory.resolve(if held then "held" else "free"), "")
      Right(Seq.empty)
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd"), runtime = runtime): (workspace, host, runnerLog) =>
      def await(what: String)(condition: => Boolean): Unit =
        var waited = 0
        while !condition && waited < 100 do
          Thread.sleep(100)
          waited += 1
        assert(condition, what)
      def lockFree = ProcessBuilder("flock", "-n", host.resolve("build-lock").toString, "true").start().waitFor() == 0
      // The requester leaves mid-preparation.
      val shim = ProcessBuilder(Shim.toString, "sbt", "test")
        .directory(workspace.toFile)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .redirectError(ProcessBuilder.Redirect.DISCARD)
        .start()
      await("preparation started")(Files.exists(workspace.resolve("preparing")))
      shim.destroyForcibly()
      await("preparation finished")(Files.exists(workspace.resolve("held")) || Files.exists(workspace.resolve("free")))
      assert(Files.exists(workspace.resolve("held")), "the lock was freed while the runtime was prepared")
      await("the transaction ended")(runnerLog().contains("for a requester already gone"))
      assert(lockFree, "the lock is freed once the word is out")
      assert(!runnerLog().contains("exit 0"), "the supervisor never ran: the word was the refusal")
      // The runner's own end arrives mid-preparation, as the runner's TERM hook asks for it. The end returns after the
      // preparation, and the requester gets the refusal.
      Files.delete(workspace.resolve("preparing"))
      Files.delete(workspace.resolve("held"))
      val second = ProcessBuilder(Shim.toString, "sbt", "test").directory(workspace.toFile).start()
      second.getOutputStream.close()
      await("preparation started again")(Files.exists(workspace.resolve("preparing")))
      endCurrentCommand()
      assert(Files.exists(workspace.resolve("held")), "the end returned before the preparation finished")
      val err = String(second.getErrorStream.readAllBytes(), UTF_8)
      assertEquals(second.waitFor(), 2)
      assertEquals(err, "refused: the command was ended before it started\n")
      assert(lockFree)

  test("the supervisor gets the runtime as options; a refusal or an exception preparing it refuses the command"):
    val prepared = java.util.concurrent.atomic.AtomicReference[(String, Path, Seq[String])]()
    channel(
      (_, _, args) => Seq("sh", "-c", "printf '%s\\n' \"$@\"", "sh", "--") ++ args,
      runtime = (program, buildDirectory, arguments) =>
        prepared.set((program, buildDirectory, arguments))
        buildDirectory.getFileName.toString match
          case "sub"    => Left("no runtime for sub")
          case "broken" => throw java.nio.charset.MalformedInputException(1)
          case _        => Right(Seq("--proxy-port=1")),
    ): (workspace, host, runnerLog) =>
      val (exit, out, _) = shimCall(workspace, "sbt", "compile")
      assertEquals(exit, 0)
      assertEquals(out, "--proxy-port=1\n--\ncompile\n")
      assertEquals(prepared.get, ("sbt", workspace, Seq("compile")))
      val sub = Files.createDirectory(workspace.resolve("sub"))
      val (refused, _, err) = shimCall(sub, "sbt", "compile")
      assertEquals(refused, 2)
      assertEquals(err, "refused: no runtime for sub\n")
      assert(runnerLog().contains("refused: no runtime for sub"), runnerLog())
      // The runner answers an exception the same way, and the child ends with the lock released.
      val broken = Files.createDirectory(workspace.resolve("broken"))
      val (thrown, _, thrownErr) = shimCall(broken, "sbt", "compile")
      assertEquals(thrown, 2)
      assertEquals(thrownErr, "refused: preparing the runtime: MalformedInputException: Input length = 1\n")
      assertEquals(ProcessBuilder("flock", "-n", host.resolve("build-lock").toString, "true").start().waitFor(), 0)

  test("a dead shim ends the running command: teardown follows the descriptor"):
    channel((_, cwd, _) =>
      // The validated working directory arrives as an argument, so the markers spell it out. The child's own cwd is the
      // runner's and says nothing.
      Seq(
        "sh", "-c",
        s"echo started > $cwd/started; trap 'echo 143 > $cwd/ended; exit 143' TERM; " +
          "while :; do sleep 0.1; done",
      ),
    ): (workspace, _, _) =>
      val shim = ProcessBuilder(Shim.toString, "sbt", "test")
        .directory(workspace.toFile)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .redirectError(ProcessBuilder.Redirect.DISCARD)
        .start()
      var waited = 0
      while !Files.exists(workspace.resolve("started")) && waited < 100 do
        Thread.sleep(100)
        waited += 1
      assert(Files.exists(workspace.resolve("started")), "the command never started")
      shim.destroyForcibly()
      waited = 0
      while !Files.exists(workspace.resolve("ended")) && waited < 100 do
        Thread.sleep(100)
        waited += 1
      assert(Files.exists(workspace.resolve("ended")), "the shim died and the command kept running")

  test("a request the runner cannot frame is answered, not left hanging"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd")): (workspace, _, _) =>
      // The request goes over the argument bound, which a legitimate shim can reach because ARG_MAX allows it. The
      // request also goes past the capacity of the FIFO plus the pipe. Without the drain, the shim would still be
      // blocked writing and would never reach the streams that the refusal answers on.
      val (exit, _, err) = shimCall(workspace, ("sbt" +: Seq.fill(MaxArguments + 1)("x" * 100))*)
      assertEquals(exit, 2)
      assert(err.contains("could not be read"), err)
      val (again, out, _) = shimCall(workspace, "sbt")
      assertEquals(again, 0)
      assertEquals(out, s"built in $workspace\n")

  test("a refusal to a requester whose FIFOs are gone leaves no regular files behind"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd")): (workspace, _, runnerLog) =>
      // A request ends mid-frame, and its requester then removes its output FIFOs, as a shim killed mid-request does.
      // The refusal's writers must not create those FIFOs as regular files.
      ProcessBuilder("sh", "-c",
        s"mkfifo -m 600 $FifoDir/ctl.4300; echo 4300 > $FifoDir/req; printf 'sbt 1\\n' > $FifoDir/ctl.4300",
      ).start().waitFor()
      // Cycles are serial, so serving the next request means that the refusal is over, writers included.
      val (exit, out, _) = shimCall(workspace, "sbt")
      assertEquals(exit, 0)
      assertEquals(out, s"built in $workspace\n")
      assert(runnerLog().contains("ended inside a request"), runnerLog())
      val left = FileHelper.directoryEntries(FifoDir).map(_.getFileName.toString).filter(_.endsWith(".4300")).toSet
      assertEquals(left, Set("ctl.4300"))
      Files.delete(FifoDir.resolve("ctl.4300"))

  test("a handshake queued behind a dying predecessor's is consumed, never discarded"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd")): (workspace, _, runnerLog) =>
      // Both ids go through one writer connection, the same cat, when a shim dies right after its handshake and the
      // next shim connects before the reader sees EOF.
      ProcessBuilder("sh", "-c", s"printf '9998\\n9999\\n' > $FifoDir/req").start().waitFor()
      val (exit, out, _) = shimCall(workspace, "sbt")
      assertEquals(exit, 0)
      assertEquals(out, s"built in $workspace\n")
      val logged = runnerLog()
      assert(logged.contains("9998"), logged)
      assert(logged.contains("9999"), logged)

  test("a transaction whose requester died without a request expires: no command, and the channel keeps serving"):
    channel((_, cwd, _) => Seq("sh", "-c", s"echo built in $cwd"), deadline = 1500): (workspace, _, _) =>
      // Two incomplete handshakes: one whose ctl exists but is never opened, because the shim died between its two
      // steps, and one whose ctl never existed at all. Neither may start a command or leave the runner blocked on a
      // FIFO.
      ProcessBuilder("sh", "-c", s"mkfifo -m 600 $FifoDir/ctl.4242; echo 4242 > $FifoDir/req")
        .start().waitFor()
      ProcessBuilder("sh", "-c", s"echo 4243 > $FifoDir/req").start().waitFor()
      // Serving the next transaction proves that both incomplete transactions expired. Cycles are serial, so a
      // transaction still blocked on its FIFO would prevent the next one.
      val (exit, out, _) = shimCall(workspace, "sbt")
      assertEquals(exit, 0)
      assertEquals(out, s"built in $workspace\n")

  test("a competing shim waits its turn, and is served after the first one's death"):
    channel((_, cwd, args) =>
      if args.contains("quick") then Seq("sh", "-c", s"echo done in $cwd")
      else
        Seq(
          "sh", "-c",
          s"echo started > $cwd/started; trap 'exit 143' TERM; while :; do sleep 0.1; done",
        ),
    ): (workspace, _, _) =>
      val first = ProcessBuilder(Shim.toString, "sbt", "slow")
        .directory(workspace.toFile)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .redirectError(ProcessBuilder.Redirect.DISCARD)
        .start()
      var waited = 0
      while !Files.exists(workspace.resolve("started")) && waited < 100 do
        Thread.sleep(100)
        waited += 1
      assert(Files.exists(workspace.resolve("started")), "the first command never started")
      val second = ProcessBuilder(Shim.toString, "sbt", "quick").directory(workspace.toFile).start()
      second.getOutputStream.close()
      Thread.sleep(500)
      assert(second.isAlive, "the second shim did not wait for the first")
      first.destroyForcibly()
      val out = String(second.getInputStream.readAllBytes(), UTF_8)
      assertEquals(second.waitFor(), 0)
      assertEquals(out, s"done in $workspace\n")

  test("all of the output arrives, however large"):
    val payload = 1 << 20
    channel((_, _, _) =>
      Seq("sh", "-c", s"i=0; while [ $$i -lt ${payload / 1024} ]; do printf '%01024d' $$i; i=$$((i+1)); done"),
    ): (workspace, _, _) =>
      val (exit, out, _) = shimCall(workspace, "sbt")
      assertEquals(exit, 0)
      assertEquals(out.length, payload)

  test("a slow reader is never truncated: writers die only with their requester"):
    val payload = 1 << 20
    channel((_, _, _) =>
      Seq(
        "sh", "-c",
        s"i=0; while [ $$i -lt ${payload / 1024} ]; do printf '%01024d' $$i; i=$$((i+1)); done; exit 5",
      ),
    ): (workspace, host, _) =>
      // A hand-rolled requester opens its readers only after fifteen seconds, past a ten-second writer bound that would
      // truncate the output. The output exceeds the pipes' capacity, so the runner's pumps are genuinely blocked while
      // the requester sleeps.
      val script = host.resolve("slow-shim.sh")
      executable(
        script,
        s"""#!/bin/sh
           |set -eu
           |d=$FifoDir
           |id=$$$$
           |rm -f "$$d/ctl.$$id" "$$d/out.$$id" "$$d/err.$$id" "$$d/exit.$$id"
           |mkfifo -m 600 "$$d/ctl.$$id" "$$d/out.$$id" "$$d/err.$$id" "$$d/exit.$$id"
           |printf '%s\\n' "$$id" > "$$d/req"
           |exec 8> "$$d/ctl.$$id"
           |{ printf 'sbt 0\\n'; printf '%s\\0' "$workspace"; } >&8
           |sleep 15
           |cat "$$d/out.$$id" > "$host/slow.out" 8>&-
           |cat "$$d/err.$$id" > /dev/null 8>&-
           |code=$$(cat "$$d/exit.$$id" 8>&-)
           |printf '%s' "$$code" > "$host/slow.code"
           |""".stripMargin,
      )
      val slow = ProcessBuilder(script.toString).start()
      assertEquals(slow.waitFor(), 0)
      assertEquals(Files.size(host.resolve("slow.out")), payload.toLong)
      assertEquals(Files.readString(host.resolve("slow.code")), "5")

  test("a runner gone before the streams open leaves no shim hanging"):
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    deleteRecursively(FifoDir)
    Files.createDirectories(FifoDir)
    val workspace = Files.createTempDirectory("channel-gone")
    def unanswered(standIn: Option[String]): Unit =
      ProcessBuilder("sh", "-c", s"rm -f $FifoDir/req; mkfifo -m 600 $FifoDir/req").start().waitFor()
      val runner = standIn.map(script => ProcessBuilder("sh", "-c", script).start())
      val (exit, _, err) = shimCall(workspace, "sbt", "test")
      assertEquals(exit, 70, err)
      assert(err.contains("did not answer"), err)
      // The stand-in ends with the shim, because the shim's ctl closed. Nothing of the transaction stays held.
      runner.foreach: process =>
        assert(process.waitFor(5, java.util.concurrent.TimeUnit.SECONDS), "the stand-in outlived the shim")
      val left = FileHelper.directoryEntries(FifoDir).map(_.getFileName.toString).toSet
      assertEquals(left, Set("req", "lock"))
    // Nobody reads the req: the runner died, and its FIFO stays on the container's tmpfs.
    unanswered(None)
    // A runner reads the handshake and the request, then dies before opening the streams.
    unanswered(Some(s"id=$$(head -n 1 $FifoDir/req); cat $FifoDir/ctl.$$id > /dev/null"))

  test("a watchdog marker left without its signal does not turn the command's exit into 70"):
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    deleteRecursively(FifoDir)
    Files.createDirectories(FifoDir)
    ProcessBuilder("sh", "-c", s"rm -f $FifoDir/req; mkfifo -m 600 $FifoDir/req").start().waitFor()
    val workspace = Files.createTempDirectory("channel-marker")
    // The watchdog's marker arrives between the request and the opening of the streams, with no TERM behind it. A
    // watchdog that was ended between its two steps leaves this state.
    val standIn = ProcessBuilder("sh", "-c",
      s"id=$$(head -n 1 $FifoDir/req); exec 6< $FifoDir/ctl.$$id; : > $FifoDir/unanswered.$$id;" +
        s" echo answered > $FifoDir/out.$$id; : > $FifoDir/err.$$id; echo 5 > $FifoDir/exit.$$id",
    ).start()
    val (exit, out, err) = shimCall(workspace, "sbt", "test")
    assertEquals(exit, 5, err)
    assertEquals(out, "answered\n")
    assert(standIn.waitFor(5, java.util.concurrent.TimeUnit.SECONDS), "the stand-in outlived the shim")
    val left = FileHelper.directoryEntries(FifoDir).map(_.getFileName.toString).toSet
    assertEquals(left, Set("req", "lock"))

  for (ending, expectedExit) <- Vector(
    "HUP" -> 129,
    "INT" -> 130,
    "TERM" -> 143,
    "PIPE" -> 141,
    "open failure" -> 2,
    "broken request pipe" -> 141,
  ) do
    test(s"$ending during startup ends the watchdog before cleanup"):
      assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
      deleteRecursively(FifoDir)
      Files.createDirectories(FifoDir)
      assertEquals(ProcessBuilder("mkfifo", FifoDir.resolve("req").toString).start().waitFor(), 0)
      val argument = if ending == "broken request pipe" then "x" * (100 * 1024) else "test"
      val shim = ProcessBuilder(Shim.toString, "sbt", argument)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .redirectError(ProcessBuilder.Redirect.DISCARD)
        .start()
      val descendants = scala.collection.mutable.ArrayBuffer.empty[ProcessHandle]
      var handshake: Option[Process] = None
      try
        val deadline = System.nanoTime() + 2_000_000_000L
        while descendants.isEmpty && System.nanoTime() < deadline do
          val children = shim.toHandle.descendants()
          try descendants ++= children.iterator.asScala.filter(_.info().command().orElse("").endsWith("/sleep"))
          finally children.close()
          if descendants.isEmpty then Thread.sleep(10)
        assert(descendants.nonEmpty, s"$ending: the watchdog never started")
        // The test keeps the watchdog's handle too, so a failing regression test can clean up its timer.
        descendants.head.parent().ifPresent(parent => { descendants += parent; () })
        if ending == "open failure" then
          val ctl = FifoDir.resolve(s"ctl.${shim.pid()}")
          Files.delete(ctl)
          // Opening the directory fails, but cleanup can unlink this symlink successfully.
          Files.createSymbolicLink(ctl, FifoDir)
          handshake = Some(ProcessBuilder("head", "-n", "1", FifoDir.resolve("req").toString).start())
        else if ending == "broken request pipe" then
          // The argument exceeds a FIFO buffer, so closing the reader interrupts a real request write.
          handshake = Some(ProcessBuilder("sh", "-c",
            s"read -r transaction < $FifoDir/req; exec 6< $FifoDir/ctl.$$transaction; exec 6<&-",
          ).start())
        else
          assertEquals(ProcessBuilder("kill", s"-$ending", shim.pid().toString).start().waitFor(), 0)
        handshake.foreach: process =>
          assert(process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS), "handshake did not finish")
        assert(shim.waitFor(2, java.util.concurrent.TimeUnit.SECONDS), s"$ending: shim did not exit promptly")
        assertEquals(shim.exitValue(), expectedExit, ending)
        Thread.sleep((ShimBound + 1) * 1000L)
        val entries = FileHelper.directoryEntries(FifoDir).map(_.getFileName.toString).toSet
        assertEquals(entries, Set("req", "lock"), ending)
      finally
        handshake.foreach(_.destroyForcibly())
        descendants.reverseIterator.foreach(_.destroyForcibly())
        shim.destroyForcibly()
        shim.waitFor()

  test("opening the streams disarms the startup deadline for a longer running command"):
    channel((_, _, _) => Seq("sh", "-c", s"sleep ${ShimBound + 1}; echo completed; exit 7")):
      (workspace, _, _) =>
        val (exit, out, _) = shimCall(workspace, "sbt", "test")
        assertEquals(exit, 7)
        assertEquals(out, "completed\n")
        val entries = FileHelper.directoryEntries(FifoDir).map(_.getFileName.toString).toSet
        assertEquals(entries, Set("req", "lock"))

  test("without a runner the shim fails at once, naming the launch option"):
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    deleteRecursively(FifoDir)
    val workspace = Files.createTempDirectory("channel-none")
    val (exit, _, err) = shimCall(workspace, "sbt", "test")
    assertEquals(exit, 1)
    assert(err.contains("--run-on-host"), err)
    // An unknown program is a usage error, raised before the shim consults the channel.
    assertEquals(shimCall(workspace, "ant", "build")._1, 64)
