// Tests the clipboard protocol end to end on one host: the reaper's real shell functions against the
// image's real shim, with scripts in place of podman and the host clipboard programs. The suite
// checks the contract between the three parties, which no unit test of one side can check by itself.

package agentsandbox.launcher

import java.io.IOException
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, LinkOption, Path, Paths}
import java.nio.file.attribute.{BasicFileAttributes, PosixFilePermissions}
import java.util.concurrent.{CompletableFuture, TimeUnit}

import scala.jdk.CollectionConverters.*
import scala.util.Using

class ClipboardRelayTest extends munit.FunSuite:

  // The shim runs in the Debian image, so its programs are the image's; a macOS host lacks them.
  private val programs = Vector("sh", "flock", "timeout", "setsid", "mkfifo", "pkill")
  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(":").exists(dir => Files.isExecutable(Paths.get(dir, program)))

  private val Image = "PNG binary".getBytes(UTF_8)

  /**
   * The suite never uses the production path. A suite runs inside a sandbox session as readily as
   * outside one, and there ClipboardRelay.SandboxDir holds the FIFOs that the session's relay
   * is reading. Removing them would make the session's next call kill the session's reader.
   * The suite points both sides here instead: the relay's shell functions by their argument, and the
   * shim by the one line rewritten below.
   */
  private val FifoDir = Files.createTempDirectory("clipboard-fifos")

  /** The image's shim with its directory line rewritten and nothing else. When the rewrite no longer
    * finds that line's spelling, the suite fails rather than test a script that the image does not ship.
    * The copy is made on first use, so a platform whose tests all skip never sets POSIX permissions, not
    * at cleanup either. The suite therefore tracks the copy rather than forcing the value. */
  private var shimCopy: Option[Path] = None
  private def Shim: Path = shimCopy.getOrElse:
    val copy = writeShim(Files.createTempFile("ko-sandbox-clipboard", ""), FifoDir)
    shimCopy = Some(copy)
    copy

  private def writeShim(copy: Path, fifoDir: Path): Path =
    val source = Paths.get("container/ko-agent-sandbox/ko-sandbox-clipboard").toAbsolutePath
    val text = Files.readString(source)
    val line = s"dir=${ClipboardRelay.SandboxDir}"
    require(text.linesIterator.count(_ == line) == 1, s"$source no longer spells `$line`")
    executable(copy, text.replace(line, s"dir=$fifoDir"))
    copy

  override def afterAll(): Unit =
    deleteRecursively(FifoDir)
    shimCopy.foreach(Files.deleteIfExists)
    ()

  private def executable(path: Path, body: String): Unit =
    Files.writeString(path, body)
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"))

  /** A file of zeros for a stand-in script to print: the run-on-host Seatbelt profile denies reading /dev/zero. */
  private def zeros(dir: Path, bytes: Int): Path =
    Files.write(dir.resolve(s"zeros-$bytes"), Array.ofDim[Byte](bytes))

  // Calls the shim by its symlink name, as Claude Code invokes it. ProcessBuilder resolves a bare name
  // through the parent's PATH, so this method passes an absolute path.
  private def sandboxCall(sandboxBin: Path, stdin: Array[Byte], command: String*): (Int, Array[Byte]) =
    sandboxCallWith(Map.empty, sandboxBin, stdin, command*)

  /** `environment` adds to the variables that the suite inherits. */
  private def sandboxCallWith(
      environment: Map[String, String],
      sandboxBin: Path,
      stdin: Array[Byte],
      command: String*,
  ): (Int, Array[Byte]) =
    val builder = ProcessBuilder((sandboxBin.resolve(command.head).toString +: command.tail)*)
    builder.environment.putAll(environment.asJava)
    builder.redirectError(ProcessBuilder.Redirect.DISCARD)
    val process = builder.start()
    process.getOutputStream.write(stdin)
    process.getOutputStream.close()
    val out = process.getInputStream.readAllBytes()
    (process.waitFor(), out)

  /** Asserts that the call exits 1 and prints nothing but one line on stderr, and returns that line. */
  private def failure(
      environment: Map[String, String],
      sandboxBin: Path,
      stdin: Array[Byte],
      command: String*,
  ): String =
    val said = Files.createTempFile("clipboard-stderr", "")
    try
      val builder = ProcessBuilder((sandboxBin.resolve(command.head).toString +: command.tail)*)
      builder.environment.remove("KO_AGENT_SANDBOX_CLIPBOARD")
      builder.environment.putAll(environment.asJava)
      val process = builder.redirectError(said.toFile).start()
      // A call that fails before it reads its copy closes the pipe.
      try
        process.getOutputStream.write(stdin)
        process.getOutputStream.close()
      catch case _: IOException => ()
      assertEquals(String(process.getInputStream.readAllBytes(), UTF_8), "")
      val status = process.waitFor()
      val lines = Files.readAllLines(said).asScala.toVector
      assertEquals((status, lines.length), (1, 1), lines)
      lines.head
    finally Files.delete(said)

  // - `wayland`: the host has only wl-clipboard, so the relay's xclip-first chain must fall through.
  // - `blockingCopy`: the host's copy never returns, as a clipboard program that waits on its display
  //   may not.
  // - `failingCopy`: the host's copy exits nonzero, as a copy with no display does.
  // - `failingXclip`: the host has both programs, and xclip fails after it has read a copy, as xclip does when
  //   another program takes the selection first.
  // - `system`: what `uname -s` prints to the relay.
  //
  // The relay's temporary files go under `host/tmp`.
  private def exchange(
    mode: String,
    wayland: Boolean = false,
    blockingCopy: Boolean = false,
    failingCopy: Boolean = false,
    failingXclip: Boolean = false,
    system: String = "Linux",
  )(
    check: (Path, Path) => Unit,
  ): Unit =
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    val dir = Files.createTempDirectory("clipboard")
    val host = Files.createDirectory(dir.resolve("host"))
    val sandboxBin = Files.createDirectory(dir.resolve("sandbox"))
    Files.write(host.resolve("image.bin"), Image)
    // The fake podman runs S here for "podman exec -i --detach-keys= C sh -c S", and fails an exec -i that
    // leaves the detach keys on. The container is always running.
    executable(
      host.resolve("podman"),
      """#!/bin/sh
        |case "$1 $2" in
        |  "container inspect") echo true ;;
        |  "exec -i")
        |    [ "$3" = --detach-keys= ] || { echo "exec -i with the detach keys on" >&2; exit 125; }
        |    shift 4; exec "$@" ;;
        |esac
        |""".stripMargin
    )
    // Stand-ins for the host's real clipboard programs answer the three calls that the relay makes. The
    // relay calls them by absolute path, as the launcher resolves them; the test deliberately offers no
    // host PATH. xclip's copy leaves a child behind that holds stdout, as xclip's selection owner does
    // (wl-copy's child has stdout on /dev/null). On the response pipe, that child would keep the shim
    // waiting past `ok` until the writer's timeout.
    val copyAction =
      if blockingCopy then "sleep 60"
      else if failingCopy then "cat >/dev/null; exit 1"
      else s"""cat > "$host/copied.txt"; sleep 60 &"""
    val copyPngAction = copyAction.replace("copied.txt", "copied.png")
    val copyPrimaryAction = copyAction.replace("copied.txt", "primary.txt")
    executable(
      host.resolve("xclip"),
      s"""#!/bin/sh
         |${if failingXclip then "cat >/dev/null; exit 1" else ""}
         |case "$$*" in
         |  "-selection clipboard -t TARGETS -o") printf 'text/plain\\nimage/png\\n' ;;
         |  "-selection clipboard -t image/png -o") cat "$host/image.bin" ;;
         |  "-selection clipboard -i") $copyAction ;;
         |  "-selection clipboard -t image/png -i") $copyPngAction ;;
         |  "-selection primary -i") $copyPrimaryAction ;;
         |esac
         |""".stripMargin
    )
    executable(
      host.resolve("wl-paste"),
      s"""#!/bin/sh
         |case "$$*" in
         |  "-l") printf 'text/plain\\nimage/png\\n' ;;
         |  "--type image/png") cat "$host/image.bin" ;;
         |esac
         |""".stripMargin
    )
    executable(
      host.resolve("wl-copy"),
      s"""#!/bin/sh
         |case "$$*" in
         |  "--type image/png") cat > "$host/copied.png" ;;
         |  "--type text/plain") cat > "$host/copied.txt" ;;
         |  "--primary --type text/plain") ${if failingCopy then "exit 1" else s"cat > \"$host/primary.txt\""} ;;
         |esac
         |""".stripMargin
    )
    Vector("xclip", "xsel", "wl-paste", "wl-copy").foreach: name =>
      Files.createSymbolicLink(sandboxBin.resolve(name), Shim)
    deleteRecursively(FifoDir)
    val hostPrograms =
      if wayland then s"'' $host/wl-paste $host/wl-copy"
      else if failingXclip then s"$host/xclip $host/wl-paste $host/wl-copy"
      else s"$host/xclip '' ''"
    val relay = ProcessBuilder(
      "setsid", "sh", "-c",
      s"uname() { echo $system; }\n${ClipboardRelay.hostShellFunctions(FifoDir.toString)}\n" +
        s"clipboard_relay $host/podman C $mode $hostPrograms",
    )
    relay.redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD)
    relay.environment().put("TMPDIR", Files.createDirectory(host.resolve("tmp")).toString)
    val process = relay.start()
    try
      Thread.sleep(500)
      check(sandboxBin, host)
    finally
      // A stopped container would have ended the fake exec's `cat` on the FIFO. That `cat` ignores
      // TERM by design, so the teardown kills it forcibly.
      // - The relay forks a new reader on every pass of its loop. A reader forked after a snapshot of
      //   the tree outlives the teardown, and blocks on a FIFO at the path that the next test reuses.
      //   That reader can take the next test's request, which then gets no answer.
      // - So the teardown first stops the relay's process group, which setsid made the relay's pid.
      //   The stopped relay forks nothing, and its tree stays whole for the snapshot, the
      //   response writers that `timeout` moved into groups of their own included.
      signalGroup(process, "STOP")
      process.descendants().forEach(_.destroyForcibly())
      signalGroup(process, "KILL")
      process.destroyForcibly()
      deleteRecursively(FifoDir)
      deleteRecursively(dir)

  private def signalGroup(leader: Process, signal: String): Unit =
    ProcessBuilder("kill", s"-$signal", "--", s"-${leader.pid}").start().waitFor()
    ()

  private def deleteRecursively(path: Path): Unit =
    if Files.exists(path) then
      Using.resource(Files.walk(path)): entries =>
        entries.iterator().asScala.toVector.reverse.foreach(Files.deleteIfExists)

  test("paste serves the image to every command that Claude Code asks with, and drops a copy"):
    exchange("paste"): (sandboxBin, host) =>
      val (rc, types) = sandboxCall(sandboxBin, Array.empty, "xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")
      assertEquals(rc, 0)
      assertEquals(String(types, UTF_8), "image/png\n")
      assertEquals(String(sandboxCall(sandboxBin, Array.empty, "wl-paste", "-l")._2, UTF_8), "image/png\n")
      val (_, png) = sandboxCall(sandboxBin, Array.empty, "xclip", "-selection", "clipboard", "-t", "image/png", "-o")
      assertEquals(png.toVector, Image.toVector)
      assertEquals(sandboxCall(sandboxBin, Array.empty, "wl-paste", "--type", "image/png")._2.toVector, Image.toVector)
      // The same requests with xclip's options in the other order, and wl-paste's long option.
      val optionFirst = Seq("xclip", "-selection", "clipboard", "-o", "-t")
      assertEquals(String(sandboxCall(sandboxBin, Array.empty, (optionFirst :+ "TARGETS")*)._2, UTF_8), "image/png\n")
      assertEquals(sandboxCall(sandboxBin, Array.empty, (optionFirst :+ "image/png")*)._2.toVector, Image.toVector)
      assertEquals(String(sandboxCall(sandboxBin, Array.empty, "wl-paste", "--list-types")._2, UTF_8), "image/png\n")
      assertEquals(sandboxCall(sandboxBin, Array.empty, "wl-paste", "-t", "image/png")._2.toVector, Image.toVector)
      // Paste mode acknowledges the drop without changing the host clipboard, for text and for a PNG.
      assertEquals(sandboxCall(sandboxBin, "secret".getBytes(UTF_8), "wl-copy")._1, 0)
      val screenshot = Files.write(host.resolve("..").resolve("shot.png"), Image)
      val pngCopy = Seq("xclip", "-selection", "clipboard", "-t", "image/png", "-i", screenshot.toString)
      assertEquals(sandboxCall(sandboxBin, Array.empty, pngCopy*)._1, 0)
      Thread.sleep(300)
      assert(!Files.exists(host.resolve("copied.txt")), "paste mode set the host clipboard")
      assert(!Files.exists(host.resolve("copied.png")), "paste mode set the host clipboard to a PNG")
      assertEquals(String(sandboxCall(sandboxBin, Array.empty, "wl-paste", "-l")._2, UTF_8), "image/png\n")

  /** Returns the call's exit status, and asserts that the call returned on the relay's answer rather
    * than on the response writer's ten-second timeout. A copy's child that holds the pipe would cost
    * that timeout. */
  private def promptly(call: => (Int, Array[Byte])): Int =
    val started = System.nanoTime()
    val (rc, _) = call
    val seconds = (System.nanoTime() - started) / 1e9
    assert(seconds < 5, s"the shim returned after ${seconds}s, on a timeout rather than an answer")
    rc

  test("bidirectional sets the host clipboard from every copy spelling"):
    exchange("bidirectional"): (sandboxBin, host) =>
      def copied(): String =
        Thread.sleep(300)
        Files.readString(host.resolve("copied.txt"))
      assertEquals(promptly(sandboxCall(sandboxBin, "via wl-copy".getBytes(UTF_8), "wl-copy")), 0)
      assertEquals(copied(), "via wl-copy")
      sandboxCall(sandboxBin, "via xsel".getBytes(UTF_8), "xsel", "--clipboard", "--input")
      assertEquals(copied(), "via xsel")
      sandboxCall(sandboxBin, "via xclip\n".getBytes(UTF_8), "xclip", "-selection", "clipboard")
      assertEquals(copied(), "via xclip\n")
      // Copilot's /copy spelling, under the WAYLAND_DISPLAY the launcher exports in this mode.
      assertEquals(sandboxCall(sandboxBin, "via copilot".getBytes(UTF_8), "wl-copy", "--type", "text/plain")._1, 0)
      assertEquals(copied(), "via copilot")
      // wl-clipboard's short options for the same forms.
      val shortOptions = Seq(Seq("-t", "text/plain") -> "via -t", Seq("-t", "text/html") -> "via html")
      for (options, text) <- shortOptions do
        assertEquals(sandboxCall(sandboxBin, text.getBytes(UTF_8), ("wl-copy" +: options)*)._1, 0, options)
        assertEquals(copied(), text)

  /** The `wl-copy` options that name the primary selection: Claude Code and Copilot use the first. */
  private val PrimaryOptions = Seq(Seq("--primary", "--type", "text/plain"), Seq("--primary"), Seq("-p"))

  for (host, wayland, failingXclip) <- Seq(
      ("xclip", false, false), ("only wl-copy", true, false), ("wl-copy after a failing xclip", false, true),
    )
  do
    test(s"bidirectional sets a Linux host's primary selection and leaves its clipboard ($host)"):
      exchange("bidirectional", wayland = wayland, failingXclip = failingXclip): (sandboxBin, host) =>
        assertEquals(promptly(sandboxCall(sandboxBin, "the clipboard".getBytes(UTF_8), "wl-copy")), 0)
        for options <- PrimaryOptions do
          val text = s"selected with $options\n"
          assertEquals(promptly(sandboxCall(sandboxBin, text.getBytes(UTF_8), ("wl-copy" +: options)*)), 0, options)
          Thread.sleep(300)
          assertEquals(Files.readString(host.resolve("primary.txt")), text)
        assertEquals(Files.readString(host.resolve("copied.txt")), "the clipboard")

  for (mode, system) <- Seq("paste" -> "Linux", "paste" -> "Darwin", "bidirectional" -> "Darwin") do
    test(s"$mode on a $system host drops a primary copy, answers ok, and serves the next request"):
      exchange(mode, system = system): (sandboxBin, host) =>
        for options <- PrimaryOptions do
          assertEquals(promptly(sandboxCall(sandboxBin, "text".getBytes(UTF_8), ("wl-copy" +: options)*)), 0, options)
        // An undrained body is an invalid request line, so the second request would go unanswered.
        assertEquals(rawRequest("primary 5\njunk\nprimary 0\n".getBytes(UTF_8)), 0)
        assertEquals(String(rawResponse(), UTF_8), "ok\n")
        assertEquals(String(rawResponse(), UTF_8), "ok\n")
        for copied <- Seq("copied.txt", "primary.txt") do assert(!Files.exists(host.resolve(copied)), copied)

  for (wayland, failingXclip) <- Vector((false, false), (true, false), (false, true)) do
    test(
      "bidirectional sets the host clipboard to Claude Code's screenshot copy " +
        s"(wayland=$wayland, failingXclip=$failingXclip)",
    ):
      exchange("bidirectional", wayland = wayland, failingXclip = failingXclip): (sandboxBin, host) =>
        // The file's name has a space, and the bytes hold a NUL, a newline and the request grammar's words.
        val png = Array[Byte](0x89.toByte, 'P', 'N', 'G', 0, '\n') ++ "set 3\ntypes\n".getBytes(UTF_8) ++ Image
        val screenshot = Files.write(host.resolve("..").resolve("screen shot.png"), png)
        val pngCopy = Seq("xclip", "-selection", "clipboard", "-t", "image/png", "-i", screenshot.toString)
        assertEquals(promptly(sandboxCall(sandboxBin, Array.empty, pngCopy*)), 0)
        Thread.sleep(300)
        assertEquals(Files.readAllBytes(host.resolve("copied.png")).toVector, png.toVector)
        assert(!Files.exists(host.resolve("copied.txt")), "the PNG copy set the clipboard as text")

  /** Writes to the request FIFO without the shim, as any process in the sandbox can. */
  private def rawRequest(bytes: Array[Byte]): Int =
    val writer = ProcessBuilder("timeout", "5", "sh", "-c", s"cat > $FifoDir/req").start()
    writer.getOutputStream.write(bytes)
    writer.getOutputStream.close()
    writer.waitFor()

  /** Reads one response to EOF, and keeps the newline that the shim's command substitution removes. */
  private def rawResponse(): Array[Byte] =
    val reader = ProcessBuilder("timeout", "10", "cat", s"$FifoDir/rsp").start()
    val out = reader.getInputStream.readAllBytes()
    assertEquals(reader.waitFor(), 0, "the response reader failed or timed out")
    out

  for
    mode <- Vector("paste", "bidirectional")
    wayland <- Vector(false, true)
  do
    test(s"$mode consumes a set body before the next request in the same stream (wayland=$wayland)"):
      exchange(mode, wayland = wayland): (sandboxBin, host) =>
        // An undrained body is an invalid request line, so the following types request goes unanswered.
        for body <- Vector("junk\n", "") do
          assertEquals(rawRequest(s"set ${body.getBytes(UTF_8).length}\n${body}types\n".getBytes(UTF_8)), 0)
          assertEquals(String(rawResponse(), UTF_8), "ok\n")
          assertEquals(String(rawResponse(), UTF_8), "image/png\n")
          if mode == "bidirectional" then assertEquals(Files.readString(host.resolve("copied.txt")), body)
          else assert(!Files.exists(host.resolve("copied.txt")), "paste mode set the host clipboard")
          val (status, types) = sandboxCall(sandboxBin, Array.empty, "wl-paste", "-l")
          assertEquals(status, 0)
          assertEquals(String(types, UTF_8), "image/png\n")

  test("the relay drops the whole of a request that the grammar or the cap refuses, and serves the next"):
    exchange("bidirectional"): (sandboxBin, host) =>
      def copied(): Option[String] =
        Thread.sleep(300)
        Option.when(Files.exists(host.resolve("copied.txt")))(Files.readString(host.resolve("copied.txt")))
      // A line outside the grammar, with a request behind it: the relay stops reading at the line,
      // so it never reads the `get` as a request. A PNG answered to nobody would hold the relay for
      // the response writer's ten seconds, past the shim's own wait.
      // A `types` with an argument and a `get` without one are outside the grammar too, as the
      // Windows relay reads them.
      Vector("junk\nget image/png\n", "types x\nget image/png\n", "get\nget image/png\n").foreach: refused =>
        assertEquals(rawRequest(refused.getBytes(UTF_8)), 0, refused)
        val (_, types) = sandboxCall(sandboxBin, Array.empty, "wl-paste", "-l")
        assertEquals(String(types, UTF_8), "image/png\n", refused)
      // Two requests in one stream, from a writer that opened before the reader saw the last request's
      // end, are both served in order: the line and its count form the boundary, not the exec.
      assertEquals(rawRequest("types\nget image/png\n".getBytes(UTF_8)), 0)
      assertEquals(String(rawResponse(), UTF_8), "image/png\n")
      assertEquals(rawResponse().toVector, Image.toVector)
      // A `set` past the cap, and a `set` whose count `[` could not compare, copy nothing. The relay
      // reads the writer's end as it does for a served request.
      assertEquals(rawRequest(s"set ${ClipboardRelay.MaxRequestBytes + 1}\nabc".getBytes(UTF_8)), 0)
      assertEquals(rawRequest("set 99999999999999999999\nabc".getBytes(UTF_8)), 0)
      assertEquals(copied(), None)
      // A body that the writer cut short, and a count with a leading zero, copy nothing.
      assertEquals(rawRequest("set 6\nabc".getBytes(UTF_8)), 0)
      assertEquals(rawRequest("set 03\nabc".getBytes(UTF_8)), 0)
      assertEquals(copied(), None)
      // The same refusals of a `primary`, which has no type either.
      Vector(
        s"primary ${ClipboardRelay.MaxRequestBytes + 1}\nabc", "primary 6\nabc", "primary 03\nabc", "primary\nabc",
        "primary image/png 3\nabc",
      ).foreach(refused => assertEquals(rawRequest(refused.getBytes(UTF_8)), 0, refused))
      assertEquals(copied(), None)
      assert(!Files.exists(host.resolve("primary.txt")), "a refused request set the primary selection")
      // The relay reads the count's bytes and no more, as the Windows relay reads them (`requests`). Without
      // a response reader, the relay waits for the response writer's timeout before it serves the next request.
      assertEquals(rawRequest("set 3\nabcdef".getBytes(UTF_8)), 0)
      assertEquals(String(rawResponse(), UTF_8), "ok\n")
      assertEquals(copied(), Some("abc"))
      assertEquals(sandboxCall(sandboxBin, "after".getBytes(UTF_8), "wl-copy")._1, 0)
      assertEquals(copied(), Some("after"))

  test("the call after a FIFO was removed, or became a regular file or a link, is served and makes the FIFO again"):
    exchange("paste"): (sandboxBin, _) =>
      // The shim waits for the FIFOs only in a session launched with --clipboard.
      val session = Map("KO_AGENT_SANDBOX_CLIPBOARD" -> "paste")
      val elsewhere = Files.createTempDirectory("elsewhere").resolve("fifo")
      assume(ProcessBuilder("mkfifo", elsewhere.toString).start().waitFor() == 0)
      for name <- Seq("req", "rsp"); replacement <- Seq("nothing", "regular file", "link to a FIFO") do
        val fifo = FifoDir.resolve(name)
        Files.delete(fifo)
        // A shell `>` leaves a regular file where a writer found its FIFO removed in mid-call.
        if replacement == "regular file" then Files.writeString(fifo, "set 4\nheld")
        // ko-sandbox-mic opens no link, so the relay replaces a link even to a FIFO.
        if replacement == "link to a FIFO" then Files.createSymbolicLink(fifo, elsewhere)
        val answer = sandboxCallWith(session, sandboxBin, Array.empty, "wl-paste", "--list-types")
        assertEquals((answer._1, String(answer._2, UTF_8)), (0, "image/png\n"), s"$name, $replacement")
        // A FIFO is neither a regular file, a directory nor a link.
        assert(Files.readAttributes(fifo, classOf[BasicFileAttributes], LinkOption.NOFOLLOW_LINKS).isOther, fifo)

  test("a copy blocked in the clipboard program leaves no body file when the session ends"):
    exchange("bidirectional", blockingCopy = true): (sandboxBin, host) =>
      // The copy never returns, so the shim waits out its own timeout for the `ok` that never comes. The
      // test checks the body file during that wait, in a thread that the exchange's teardown abandons.
      val call = Thread(() => { sandboxCall(sandboxBin, "held".getBytes(UTF_8), "wl-copy"); () })
      call.setDaemon(true)
      call.start()
      Thread.sleep(500)
      // The body must have no name while the copy is blocked, because a session that ends here KILLs the
      // relay's tree.
      assertEquals(Files.list(host.resolve("tmp")).count(), 0L)

  test("a copy the host program fails is reported to the caller, not answered ok"):
    exchange("bidirectional", failingCopy = true): (sandboxBin, host) =>
      val text = failure(Map.empty, sandboxBin, "lost".getBytes(UTF_8), "wl-copy")
      assert(text.contains("the host's clipboard program failed; try again"), text)
      val primary = failure(Map.empty, sandboxBin, "lost".getBytes(UTF_8), ("wl-copy" +: PrimaryOptions.head)*)
      assert(primary.contains("the host's clipboard program failed; try again"), primary)
      val screenshot = Files.write(host.resolve("shot.png"), Image)
      val pngCopy = Seq("xclip", "-selection", "clipboard", "-t", "image/png", "-i", screenshot.toString)
      val png = failure(Map.empty, sandboxBin, Array.empty, pngCopy*)
      assert(png.contains("the host's clipboard program failed; try again"), png)

  test("the shim sends the longest copy that the relays read, and refuses a longer one before it sends it"):
    exchange("bidirectional"): (sandboxBin, host) =>
      val longest = ClipboardRelay.MaxRequestBytes - s"set ${ClipboardRelay.MaxRequestBytes}\n".length
      val whole = Array.fill[Byte](longest)('x')
      assertEquals(
        ClipboardRelay.requests(s"set $longest\n".getBytes(UTF_8) ++ whole).length, 1, "the Windows relay's reading",
      )
      assertEquals(sandboxCall(sandboxBin, whole, "wl-copy")._1, 0)
      Thread.sleep(300)
      assertEquals(Files.size(host.resolve("copied.txt")), longest.toLong)
      val tooLong = s"the copy does not fit the clipboard's limit of ${ClipboardRelay.MaxRequestBytes} bytes"
      val text = failure(Map.empty, sandboxBin, whole :+ 'x'.toByte, "wl-copy")
      assert(text.contains(tooLong), text)
      // The shim stops reading at the limit: it refuses a copy that has reached the limit and not ended.
      val unended = ProcessBuilder(sandboxBin.resolve("wl-copy").toString).start()
      try
        unended.getOutputStream.write(Array.fill[Byte](ClipboardRelay.MaxRequestBytes)('x'))
        unended.getOutputStream.flush()
        assert(unended.waitFor(10, TimeUnit.SECONDS), "the shim waits for the end of a copy that has reached the limit")
        val said = String(unended.getErrorStream.readAllBytes(), UTF_8)
        assert(unended.exitValue == 1 && said.contains(tooLong), said)
      finally
        unended.descendants().forEach(_.destroyForcibly())
        unended.destroyForcibly()
      // A PNG's request line is longer, so its longest body is shorter.
      val screenshot = Files.write(host.resolve("shot.png"), whole)
      val pngCopy = Seq("xclip", "-selection", "clipboard", "-t", "image/png", "-i", screenshot.toString)
      val png = failure(Map.empty, sandboxBin, Array.empty, pngCopy*)
      assert(png.contains(tooLong), png)
      assertEquals(Files.size(host.resolve("copied.txt")), longest.toLong, "a refused copy reached the host")

  test("the shim says why a relay left a call unserved, for each cause"):
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    val (copy, read) = (Seq("wl-copy"), Seq("wl-paste", "-l"))
    val session = Map("KO_AGENT_SANDBOX_CLIPBOARD" -> "bidirectional")
    /** A channel of its own, with or without its FIFOs, and a shell script in the relay's place. The script takes
      * the channel's directory as `$1`. */
    case class Unserved(
      expected: String,
      command: Seq[String],
      environment: Map[String, String] = session,
      fifos: Boolean = true,
      relay: String = ":",
    )
    def answering(word: String): String = s"cat $$1/req >/dev/null; printf '$word' > $$1/rsp"
    val silent = "while :; do cat $1/req >/dev/null; done"
    val cases = Seq(
      Unserved("--clipboard=bidirectional to copy, or =paste only to paste images", copy, Map.empty, fifos = false),
      Unserved("the clipboard's FIFOs are unavailable; try again", copy, fifos = false),
      Unserved("another clipboard call is still running", copy, relay = "exec flock $1/lock sleep 60"),
      Unserved("could not send the request to the host's clipboard relay", copy),
      Unserved("could not send the request to the host's clipboard relay", read),
      Unserved("could not pass on an answer from the host's clipboard relay", copy, relay = silent),
      Unserved("could not pass on an answer from the host's clipboard relay", read, relay = silent),
      Unserved("is not a PNG", copy, relay = answering("not-png")),
      Unserved("the host did not confirm the copy", copy, relay = answering("")),
    )
    def said(unserved: Unserved): String =
      val dir = Files.createTempDirectory("clipboard-unserved")
      val channel = Files.createDirectory(dir.resolve("channel"))
      if unserved.fifos then
        for name <- Seq("req", "rsp") do ProcessBuilder("mkfifo", channel.resolve(name).toString).start().waitFor()
      Files.createSymbolicLink(dir.resolve(unserved.command.head), writeShim(dir.resolve("shim"), channel))
      val relay = ProcessBuilder("setsid", "sh", "-c", unserved.relay, "sh", channel.toString).start()
      try
        Thread.sleep(500)
        failure(unserved.environment, dir, "copy".getBytes(UTF_8), unserved.command*)
      finally
        signalGroup(relay, "KILL")
        relay.waitFor()
        deleteRecursively(dir)
    // The cases wait out the shim's own timeouts, so they run at once.
    val calls = cases.map: unserved =>
      unserved -> CompletableFuture.supplyAsync(() => said(unserved), Thread(_).start())
    for (unserved, call) <- calls do
      val line = call.get()
      assert(line.contains(unserved.expected), s"$unserved: $line")

  test("the Windows relay answers a copy with ok, failed or not-png"):
    assume(onPath("sh"), "the stand-ins for PowerShell and podman are shell scripts")
    import ClipboardRelay.Request
    val dir = Files.createTempDirectory("powershell")
    def exiting(status: Int): Path =
      val script = dir.resolve(s"exit-$status")
      executable(script, s"#!/bin/sh\ncat >/dev/null\nexit $status\n")
      script
    val png = Request.SetPng(Array[Byte](0x89.toByte, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'))
    val text = Request.Set("text".getBytes(UTF_8))
    val notPng = Request.SetPng(Image)
    def answer(mode: String, powershell: Path, request: Request): String =
      String(ClipboardRelay.answer(powershell, exiting(1).toString, "sandbox", mode, request), UTF_8)
    try
      for (request, status, expected) <- Seq(
          (text, 0, "ok"), (text, 1, "failed"), (png, 0, "ok"), (png, 1, "failed"), (notPng, 0, "not-png"),
          // A primary copy runs no host program, so a program that would fail changes nothing.
          (Request.Primary, 1, "ok"),
        )
      do
        assertEquals(answer("bidirectional", exiting(status), request), expected, s"$request, $status")
        // Paste mode drops every copy and runs no host program.
        assertEquals(answer("paste", dir.resolve("absent"), request), "ok", s"$request under paste")
    finally deleteRecursively(dir)

  test("the Windows relay stores a PNG copy only when the body starts with the PNG signature"):
    val png = Array[Byte](0x89.toByte, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13)
    assert(ClipboardRelay.startsAsPng(png))
    // WinForms' serialized-object header starts with a GUID, never with the signature.
    for body <- Seq(Array.empty[Byte], Image, Array.fill[Byte](32)(0x16), png.drop(1)) do
      assert(!ClipboardRelay.startsAsPng(body), body.toSeq)

  test("the Windows relay stores a bitmap only with its one header and exactly the pixels that the header announces"):
    import ClipboardRelay.{BitmapHeaderBytes, bitmapHeader, isStorableBitmap}
    val stored = ClipboardBitmaps.bitmap(3, 2)((x, y) => 0xff000000 | (x << 8) | y)
    assert(isStorableBitmap(stored))
    for other <- Seq(stored.dropRight(1), stored :+ 0.toByte, stored.take(BitmapHeaderBytes), Array.empty[Byte]) do
      assert(!isStorableBitmap(other), other.length)
    // A changed width or height no longer announces the length, and any other changed field is another header.
    for offset <- 0 until BitmapHeaderBytes; bit <- 0 until 8 do
      assert(!isStorableBitmap(stored.updated(offset, (stored(offset) ^ (1 << bit)).toByte)), s"byte $offset bit $bit")
    // Rows top-down, which a negative height says, no pixel, and a size that passes an Int.
    for (width, height) <- Seq((3, -2), (-3, -2), (0, 2), (3, 0), (0x10000, 0x10000)) do
      assert(!isStorableBitmap(bitmapHeader(width, height) ++ stored.drop(BitmapHeaderBytes)), s"$width x $height")

  test("the Windows relay takes a copied PNG's bitmap from the image's converter, and nothing else that it prints"):
    assume(onPath("sh"), "the stand-in for podman is a shell script")
    import ClipboardRelay.{MaxBitmapBytes, sandboxBitmap}
    val dir = Files.createTempDirectory("podman")
    val stored = ClipboardBitmaps.bitmap(3, 2)((x, y) => 0xff000000 | (x << 8) | y)
    /** A podman that records its arguments and stdin, prints `output` and exits `status`. */
    def answering(output: String, status: Int): Path =
      val script = dir.resolve("podman")
      Files.writeString(script, s"#!/bin/sh\necho \"$$*\" > $dir/arguments\ncat > $dir/stdin\n$output\nexit $status\n")
      script.toFile.setExecutable(true)
      script
    try
      Files.write(dir.resolve("bitmap"), stored)
      assertEquals(sandboxBitmap(answering(s"cat $dir/bitmap", 0).toString, "sandbox", Image).toVector, stored.toVector)
      assertEquals(Files.readAllBytes(dir.resolve("stdin")).toVector, Image.toVector)
      assertEquals(
        Files.readString(dir.resolve("arguments")),
        s"exec -i --detach-keys= sandbox timeout 5 ko-sandbox-png-to-dibv5 $MaxBitmapBytes\n",
      )
      // A 3840×2160 image's bitmap passes the limit on requests and pastes, and is stored.
      val large = ClipboardRelay.bitmapHeader(3840, 2160) ++ Array.fill[Byte](3840 * 2160 * 4)(0x7f)
      assert(large.length > ClipboardRelay.MaxPasteBytes && large.length <= MaxBitmapBytes)
      Files.write(dir.resolve("large"), large)
      assert(sandboxBitmap(answering(s"cat $dir/large", 0).toString, "sandbox", Image).sameElements(large))
      // An exec that failed after printing, such as a converter that `timeout` cut, an image without the converter,
      // bytes that are no storable bitmap, and more bytes than the relay reads.
      // A podman that cannot start is no failure of the copy either.
      assertEquals(sandboxBitmap(dir.resolve("absent").toString, "sandbox", Image).toVector, Vector.empty)
      val refused = Seq(
        s"cat $dir/bitmap" -> 124, "" -> 127, s"head -c ${stored.length - 1} $dir/bitmap" -> 0,
        s"cat $dir/bitmap ${zeros(dir, MaxBitmapBytes)}" -> 0,
      )
      for (output, status) <- refused do
        val found = sandboxBitmap(answering(output, status).toString, "sandbox", Image)
        assertEquals(found.toVector, Vector.empty, output)
    finally deleteRecursively(dir)

  test("the Windows relay's PNG copy takes both lengths, and stores the PNG before a bitmap that arrived whole"):
    // No PowerShell runs here: ClipboardRelayWindowsCheck runs the command against a Windows clipboard.
    val command = ClipboardRelay.copyPng(4321, 987)
    assert(command.contains("$n = 4321; $b = 987; "), command)
    // The bitmap's handle exists only when stdin held both counts in full.
    assert(command.contains("if ($b -gt 0 -and $length -eq $n + $b) { try { $bitmap = & $handle $n $b }"), command)
    val pngStored = command.indexOf("SetClipboardData($f, $png)")
    val bitmapStored = command.indexOf("SetClipboardData(17, $bitmap)")
    assert(pngStored > 0 && bitmapStored > pngStored, command)
    // Zero-filled handles, made before the clipboard is emptied.
    val allocated = command.indexOf("GlobalAlloc(0x42, ")
    val emptied = command.indexOf("[KoSandbox.Clip]::EmptyClipboard()")
    assert(allocated > 0 && emptied > 0 && command.indexOf("$png = & $handle 0 $n") < emptied, command)

  test("the Windows relay reads a host command's output up to MaxPasteBytes, and nothing of a longer one"):
    assume(onPath("sh"), "the stand-in for PowerShell is a shell script")
    import ClipboardRelay.{MaxPasteBytes, host}
    val dir = Files.createTempDirectory("powershell")
    def printing(bytes: Int): Path =
      val script = dir.resolve(s"powershell-$bytes")
      Files.writeString(script, s"#!/bin/sh\ncat ${zeros(dir, bytes)}\n")
      script.toFile.setExecutable(true)
      script
    try
      val (whole, wholeStatus) = host(printing(MaxPasteBytes), "ignored", Array.empty)
      assertEquals((whole.length, wholeStatus), (MaxPasteBytes, 0))
      val (cut, cutStatus) = host(printing(MaxPasteBytes + 1), "ignored", Array.empty)
      assertEquals((cut.length, cutStatus), (0, -1))
    finally deleteRecursively(dir)

  test("the Windows relay answers types with the POSIX relay's line, whatever line ending PowerShell prints"):
    assume(onPath("sh"), "the stand-in for PowerShell is a shell script")
    val dir = Files.createTempDirectory("powershell")
    def printing(output: String): Path =
      val script = dir.resolve(s"powershell-${output.length}")
      Files.writeString(script, s"#!/bin/sh\nprintf '$output'\n")
      script.toFile.setExecutable(true)
      script
    try
      for output <- Seq("image/png\\r\\n", "image/png\\n") do
        assertEquals(String(ClipboardRelay.types(printing(output)), UTF_8), "image/png\n", output)
      assertEquals(ClipboardRelay.types(printing("")).toVector, Vector.empty[Byte])
    finally deleteRecursively(dir)

  test("the Windows relay's stream grammar is the POSIX relay's"):
    import ClipboardRelay.{MaxRequestBytes, Request, requests}
    def stream(text: String): Array[Byte] = text.getBytes(UTF_8)
    def bodies(text: String): Vector[String] =
      requests(stream(text)).map:
        case Request.Set(body)    => String(body, UTF_8)
        case Request.SetPng(body) => s"PNG ${String(body, UTF_8)}"
        case other                => other.toString
    assertEquals(requests(stream("types\n")), Vector(Request.Types))
    assertEquals(requests(stream("get image/png\n")), Vector(Request.Get("image/png")))
    assertEquals(requests(stream("get text/plain\n")), Vector(Request.Get("text/plain")))
    assertEquals(bodies("set 3\nabc"), Vector("abc"))
    assertEquals(bodies("set 0\n"), Vector(""))
    assertEquals(bodies("set image/png 3\nabc"), Vector("PNG abc"))
    assertEquals(bodies("set image/png 3\nabcset 1\nd"), Vector("PNG abc", "d"))
    assertEquals(bodies("primary 3\nabcprimary 0\nset 1\nd"), Vector("Primary", "Primary", "d"))
    // The parser reads requests in order, up to the first request that cannot be read: the counted body
    // frames the next line.
    assertEquals(bodies("types\nget image/png\n"), Vector("Types", "Get(image/png)"))
    assertEquals(bodies("set 5\nhe\nlotypes\n"), Vector("he\nlo", "Types"))
    assertEquals(bodies("set 3\nabcdef"), Vector("abc"))
    assertEquals(bodies("types\njunk\ntypes\n"), Vector("Types"))
    // A body that is incomplete in the stream, because the writer stopped or the cap cut the stream, is refused.
    Vector(
      "types", "junk\nget image/png\n", "types x\n", "types \n", "get\n",
      "set\n", "set -1\nx", "set +1\nx", "set 1 2\nx", "set 6\nabc",
      "set 03\nabc", "set 00\n", "set ٣\nabc",
      "set image/png\n", "set image/png \n", "set image/png  3\nabc", "set image/jpeg 3\nabc", "set image/png 6\nabc",
      s"set ${MaxRequestBytes + 1}\nx", "set 99999999999999999999\nx",
      "primary\n", "primary 6\nabc", "primary 03\nabc", "primary image/png 3\nabc",
      s"primary ${MaxRequestBytes + 1}\nx",
    ).foreach(text => assertEquals(requests(stream(text)), Vector.empty, text))
    val cut = stream(s"set ${MaxRequestBytes - 8}\n") ++ Array.fill[Byte](MaxRequestBytes - 13)(0)
    assertEquals(cut.length, MaxRequestBytes, "a stream cut at the cap")
    assertEquals(requests(cut), Vector.empty, "the body the cut shortened")

  test("a Wayland-only host serves both directions"):
    exchange("bidirectional", wayland = true): (sandboxBin, host) =>
      val (_, png) = sandboxCall(sandboxBin, Array.empty, "xclip", "-selection", "clipboard", "-t", "image/png", "-o")
      assertEquals(png.toVector, Image.toVector)
      assertEquals(promptly(sandboxCall(sandboxBin, "via wl-copy".getBytes(UTF_8), "wl-copy")), 0)
      Thread.sleep(300)
      assertEquals(Files.readString(host.resolve("copied.txt")), "via wl-copy")

  test("without a relay the shim fails at once, and an unknown argument pattern is a usage error"):
    assume(programs.forall(onPath), s"needs ${programs.mkString(", ")} on PATH")
    val sandboxBin = Files.createTempDirectory("clipboard-none")
    Files.createSymbolicLink(sandboxBin.resolve("xclip"), Shim)
    deleteRecursively(FifoDir)
    assertEquals(sandboxCall(sandboxBin, Array.empty, "xclip", "-selection", "clipboard", "-t", "TARGETS", "-o")._1, 1)
    // With a relay present, an argument pattern that the shim does not answer is refused before any FIFO
    // is touched.
    Files.createDirectories(FifoDir)
    try
      for name <- Seq("req", "rsp") do ProcessBuilder("mkfifo", FifoDir.resolve(name).toString).start().waitFor()
      assertEquals(sandboxCall(sandboxBin, Array.empty, "xclip", "-o")._1, 64)
      // A form with one word more than a served form is refused, not read as the shorter form.
      val longer =
        sandboxCall(sandboxBin, Array.empty, "xclip", "-selection", "clipboard", "-t", "image/png", "-o", "x")
      assertEquals((longer._1, longer._2.toVector), (64, Vector.empty[Byte]))
      // The refusal lists the forms that the called name supports, and says how to paste text instead.
      for name <- Seq("wl-paste", "xsel", "wl-copy") do Files.createSymbolicLink(sandboxBin.resolve(name), Shim)
      def refusal(command: String*): String =
        val process = ProcessBuilder((sandboxBin.resolve(command.head).toString +: command.tail)*).start()
        process.getOutputStream.close()
        val said = String(process.getErrorStream.readAllBytes(), UTF_8)
        assertEquals(process.waitFor(), 64, said)
        said
      val bare = refusal("wl-paste")
      assert(bare.contains("unsupported arguments: ''"), bare)
      assert(bare.contains("'wl-paste -l', 'wl-paste --list-types' and 'wl-paste --type image/<type>' or '-t"), bare)
      assert(bare.contains("paste text through the terminal"), bare)
      assert(refusal("xclip", "-o").contains("'xclip -selection clipboard -t TARGETS -o'"))
      assert(refusal("xsel", "-o").contains("'xsel --clipboard --input'"))
      assert(refusal("wl-copy", "--paste-once").contains("'wl-copy --primary'"))
    finally deleteRecursively(FifoDir)
