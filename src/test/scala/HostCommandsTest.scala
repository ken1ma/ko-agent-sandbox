// Host command tests cover executable resolution, the PATH of generated scripts, launcher diagnostics and the sizes
// that the diagnostics print.
// FileHelperTest and DirectoryStreamsTest cover the shared file operations.

package agentsandbox.launcher

import java.nio.file.{Files, Paths}
import scala.jdk.CollectionConverters.*

import HostCommands.*
import FileHelper.*
import KoAgentFs.*
import SandboxLifecycle.*

class HostCommandsTest extends munit.FunSuite:

  test("a failed step's refusal shows its error, or says it printed none, then the next step"):
    assertEquals(
      stepFailure("could not create the network n", "Error: network n exists\n"),
      "error: could not create the network n\nError: network n exists\n" +
        "Fix the error above, then run the same command again.",
    )
    assertEquals(
      stepFailure("could not create the network n", "  \n"),
      "error: could not create the network n; the step printed no error\n" +
        "Run the same command again, and report this if it recurs.",
    )

  test("a script receives a path byte for byte, trailing newlines included"):
    assume(!scala.util.Properties.isWin, "the commands are POSIX sh")
    for text <- Vector("/Users/me/proj\n", "/a b/$HOME/'q'\n\n", "/plain") do
      val script = s"""${assigningCommand("p", text)}; printf %s "$$p" | od -An -c"""
      val expected = ProcessBuilder("/bin/sh", "-c", "od -An -c").start()
      expected.getOutputStream.write(text.getBytes)
      expected.getOutputStream.close()
      val decoded = ProcessBuilder("/bin/sh", "-c", script).start()
      assertEquals(String(decoded.getInputStream.readAllBytes()), String(expected.getInputStream.readAllBytes()), text)

  test("a path that cannot be decoded stops the script"):
    assume(!scala.util.Properties.isWin, "the commands are POSIX sh")
    val dir = Files.createTempDirectory("broken-base64")
    try
      val broken = Files.writeString(dir.resolve("base64"), "#!/bin/sh\nprintf /partial\nexit 1\n")
      broken.toFile.setExecutable(true)
      val script = s"""${assigningCommand("p", "/Users/me/proj")}; echo "reached $$p""""
      val process = ProcessBuilder("/bin/sh", "-c", script)
      process.environment.put("PATH", s"$dir:${System.getenv("PATH")}")
      val started = process.start()
      val out = String(started.getInputStream.readAllBytes())
      val err = String(started.getErrorStream.readAllBytes())
      assertEquals(started.waitFor(), 1)
      assertEquals(out, "")
      assertEquals(err, "base64 could not decode p\n")
    finally deleteRecursively(dir)

  test("a version check reports a failed run with its status, and any other version as stale"):
    assume(!scala.util.Properties.isWin, "the commands are POSIX sh")
    def check(program: String): Run =
      val script = versionCheck(program, "tool", "abc", "tool is another build")
      val process = ProcessBuilder("/bin/sh", "-c", script).start()
      val out = process.getInputStream.readAllBytes()
      Run(process.waitFor(), out, String(process.getErrorStream.readAllBytes()))
    val dir = Files.createTempDirectory("version-check")
    try
      def stub(name: String, body: String): String =
        val path = dir.resolve(name)
        Files.writeString(path, s"#!/bin/sh\n$body\n")
        path.toFile.setExecutable(true)
        path.toString
      assert(check(stub("this", "echo 'tool 1 source abc'")).ok)
      val other = check(stub("other", "echo 'tool 1 source other'"))
      assertEquals(other.err, "tool 1 source other\ntool is another build\n")
      assertEquals(check(stub("unnamed", "echo 'tool 1'")).err, "tool 1\ntool is another build\n")
      val missing = dir.resolve("missing").toString
      val failed = check(missing)
      assert(!failed.ok && failed.err.contains(missing), failed.err)
      assert(failed.err.endsWith(versionUnrun("tool") + "\n") && !failed.err.contains("another build"), failed.err)
      // A run that fails and prints nothing keeps its status.
      val silent = check(stub("silent", "exit 3"))
      assertEquals(silent.err, s"tool --version exited with status 3\n${versionUnrun("tool")}\n")
    finally deleteRecursively(dir)

  test("a one-line command prints its value on one line, whatever separators or backslashes the value holds"):
    assume(!scala.util.Properties.isWin, "the commands are POSIX sh")
    val value = "a\\nb\rc\nd\\"
    val script = s"""v='$value'; ${oneLineCommand("key=", "\"$v\"")}"""
    val process = ProcessBuilder("/bin/sh", "-c", script).start()
    val out = String(process.getInputStream.readAllBytes())
    assertEquals(process.waitFor(), 0)
    assertEquals(out, "key=a\\nb c d\\\n")

  test("runWithin gives a command's result, and ends a command and its children at the bound"):
    assume(!scala.util.Properties.isWin, "the commands are POSIX sh")
    assertEquals(runWithin(java.time.Duration.ofSeconds(10), "/bin/sh", "-c", "echo out; echo err >&2").text, "out")
    val began = System.nanoTime()
    val stalled = runWithin(java.time.Duration.ofMillis(200), "/bin/sh", "-c", "sleep 30 & sleep 30")
    assert(System.nanoTime() - began < java.time.Duration.ofSeconds(10).toNanos, "the bound ended the wait")
    assertEquals(stalled.exit, UnansweredExit)
    // The reason shows the command as an echo would, so a quoted script reads as one word.
    assertEquals(stalled.err, "/bin/sh -c 'sleep 30 & sleep 30' did not end within 0s")
    // A command that ends while its child holds the output pipe returns by the bound. OpenJDK's reaper can drain and
    // close the pipe when the command exits before a reader blocks, so the output may also arrive whole.
    val inheriting = System.nanoTime()
    val inherited = runWithin(java.time.Duration.ofMillis(500), "/bin/sh", "-c", "echo out; sleep 30 &")
    assert(System.nanoTime() - inheriting < java.time.Duration.ofSeconds(10).toNanos, "the bound ended the wait")
    assert(Set((0, "out"), (UnansweredExit, "")).contains((inherited.exit, inherited.text)), inherited.toString)

  test("a command that ended with output still arriving at the bound gives no partial output"):
    val held = java.io.PipedOutputStream()
    val heldOpen = java.io.PipedInputStream(held)
    held.write("partial".getBytes)
    val ended = new Process:
      def getOutputStream: java.io.OutputStream = java.io.OutputStream.nullOutputStream()
      def getInputStream: java.io.InputStream = heldOpen
      def getErrorStream: java.io.InputStream = java.io.InputStream.nullInputStream()
      def waitFor(): Int = 0
      def exitValue(): Int = 0
      def destroy(): Unit = ()
    val collected = collectWithin(ended, java.time.Duration.ofMillis(200), "podman inspect")
    assertEquals((collected.exit, collected.text), (UnansweredExit, ""))
    assertEquals(collected.err, "podman inspect ended, but its output did not end within 0s")
    held.close()

  test("a command whose output fails partway gives no partial output"):
    val failing = new Process:
      private val prefix = java.io.ByteArrayInputStream("10.89.".getBytes)
      def getOutputStream: java.io.OutputStream = java.io.OutputStream.nullOutputStream()
      def getInputStream: java.io.InputStream = new java.io.InputStream:
        def read(): Int =
          val next = prefix.read()
          if next >= 0 then next else throw java.io.IOException("Stream closed")
      def getErrorStream: java.io.InputStream = java.io.InputStream.nullInputStream()
      def waitFor(): Int = 0
      def exitValue(): Int = 0
      def destroy(): Unit = ()
    val collected = collectWithin(failing, java.time.Duration.ofSeconds(5), "podman inspect")
    assertEquals((collected.exit, collected.text), (UnansweredExit, ""))
    assertEquals(collected.err, "podman inspect ended, but reading its output failed: Stream closed")

  test("sizes print as `numfmt --to=iec` prints them, the rule of df, du and ls -h"):
    // Each expected string is numfmt's own output for the same byte count.
    assertEquals(humanBytes(0), "0")
    assertEquals(humanBytes(1023), "1023")
    assertEquals(humanBytes(1024), "1.0K")
    assertEquals(humanBytes(1025), "1.1K")
    assertEquals(humanBytes(1536), "1.5K")
    assertEquals(humanBytes(10188), "10K")
    assertEquals(humanBytes(10240), "10K")
    assertEquals(humanBytes(10241), "11K")
    assertEquals(humanBytes(1047552), "1023K")
    assertEquals(humanBytes(1048064), "1.0M")
    assertEquals(humanBytes(1048575), "1.0M")
    assertEquals(humanBytes(1073321984), "1.0G")
    assertEquals(humanBytes(11381243904L), "11G")
    assertEquals(humanBytes(1L << 40), "1.0T")
    assertEquals(humanBytes(3L << 40), "3.0T")
    assertEquals(humanBytes(3L << 50), "3.0P")
    assertEquals(humanBytes((1L << 62) - 1), "4.0E")
    assertEquals(humanBytes(Long.MaxValue), "8.0E")
    // humanPair prints a part in its whole's unit and rounds the part by the same rule at that unit.
    assertEquals(humanPair(237L << 20, 11381243904L), ("0.3", "11G"))
    assertEquals(humanPair(8L << 20, 256L << 20), ("8.0", "256M"))
    assertEquals(humanPair(15L << 20, 256L << 20), ("15", "256M"))
    assertEquals(humanPair(0, 256L << 20), ("0.0", "256M"))
    assertEquals(humanPair(1048064, 1048064), ("1.0", "1.0M"))

  test("a share line says the percentage first and the figure the thresholds act on beside it"):
    assertEquals(shareLine("storage", (9367L << 30) / 10, (16L << 40) / 10, "free"), "storage: 57% (937G) free")
    assertEquals(shareLine("memory", 6L << 30, 8L << 30, "available"), "memory: 75% (6.0G) available")
    // The tint wraps only the figure, so the words stay readable where the escape does not render.
    assertEquals(
      shareLine("memory", 6L << 30, 8L << 30, "available", "<" + _ + ">"),
      "memory: <75% (6.0G)> available",
    )

  test("POSIX log paths abbreviate only the host user's home"):
    assume(!isWindows, "POSIX path spellings need a POSIX filesystem")
    val root = Paths.get("").toAbsolutePath.getRoot
    val home = root.resolve("Users").resolve("test user")
    val otherHome = root.resolve("Users").resolve("someone else")
    for os <- Seq(Os.Linux, Os.Mac) do
      val environment = Map("HOME" -> home.toString, "USERPROFILE" -> otherHome.toString)
      for name <- Seq("proxy-run.log", "run-on-host-run.log") do
        val relative = Paths.get("logs", name)
        val log = home.resolve(relative)
        assertEquals(displayPath(log, os, environment.get), s"~${root.getFileSystem.getSeparator}$relative")
      assertEquals(displayPath(home, os, environment.get), "~")
      for (outside, expected) <- Seq(
          otherHome.resolve("log") -> s"'${otherHome.resolve("log")}'",
          home.resolveSibling("test user-other").resolve("log") ->
            s"'${home.resolveSibling("test user-other").resolve("log")}'",
          root.resolve("logs").resolve("proxy-run.log") -> root.resolve("logs").resolve("proxy-run.log").toString,
          Paths.get("logs", "proxy-run.log") -> "logs/proxy-run.log",
        )
      do assertEquals(displayPath(outside, os, environment.get), expected)
      for missing <- Seq(None, Some(""), Some("relative/home"), Some("bad\u0000home")) do
        val log = home.resolve("log")
        assertEquals(displayPath(log, os, _ => missing), s"'$log'")

  test("POSIX log paths paste into a shell as one unchanged argument, including after home expansion"):
    assume(!isWindows, "the round trip uses a POSIX shell")
    val home = Paths.get("/Users/test user")
    val environment = Map("HOME" -> home.toString)
    for
      os <- Seq(Os.Linux, Os.Mac)
      directory <- Seq(home, Paths.get("/var/log"))
      name <- Seq("proxy-run.log", "host command.log", "quote's\"$cash$(printf changed);[glob]*\\backslash.log")
    do
      val path = directory.resolve(name)
      val displayed = displayPath(path, os, environment.get)
      assertEquals(pathLine("log", path, os, environment.get), s"log: $displayed")
      assertEquals(pathLine("==>", path, os, environment.get, separator = " "), s"==> $displayed")
      val builder = ProcessBuilder("/bin/sh", "-c", s"set -- $displayed; printf '%s\\n' \"$$#\"; printf '%s' \"$$1\"")
      builder.environment().put("HOME", home.toString)
      val process = builder.start()
      process.getOutputStream.close()
      val output = String(process.getInputStream.readAllBytes())
      val error = String(process.getErrorStream.readAllBytes())
      assertEquals(process.waitFor(), 0, error)
      assertEquals(output, s"1\n$path", displayed)
    assertEquals(displayPath(home.resolve("host command.log"), Os.Mac, environment.get), "~/'host command.log'")
    val posix = Paths.get("/var/log/$USER.log")
    assertEquals(pathLine("log", posix, Os.Linux, _ => None), "log: '/var/log/$USER.log'")

  test("Windows paths abbreviate only the user profile, as PowerShell's ~"):
    for
      user <- Seq("kenichi", "test user", "test&user", "test(user)", "test^user", "test;user", "test'user")
      name <- Seq("proxy-run.log", "run-on-host-run.log")
    do
      val home = s"C:\\Users\\$user"
      val environment = Map("USERPROFILE" -> home, "HOME" -> "C:\\elsewhere").get
      val relative = s"AppData\\Local\\ko-agent-sandbox\\log\\$name"
      for profile <- Seq(home, s"$home\\", home.toUpperCase) do
        assertEquals(
          displayPath(Paths.get(s"$home\\$relative"), Os.Windows, Map("USERPROFILE" -> profile).get),
          s"~\\$relative",
        )
      assertEquals(displayPath(Paths.get(home), Os.Windows, environment), "~")
      assertEquals(displayPath(Paths.get(s"$home\\My Projects"), Os.Windows, environment), "\"~\\My Projects\"")
      assertEquals(
        pathLine("log", Paths.get(s"$home\\$$x"), Os.Windows, environment),
        "log (PowerShell): '~\\$x'",
      )
      for missing <- Seq(None, Some(""), Some("Users\\me")) do
        assertEquals(displayPath(Paths.get(s"D:\\$relative"), Os.Windows, _ => missing), s"D:\\$relative")
    // The label follows the displayed text: a profile's `$` that the ~ replaces needs no PowerShell literal.
    val dollarProfile = Map("USERPROFILE" -> "C:\\Users\\a$b").get
    val underDollarProfile = Paths.get("C:\\Users\\a$b\\logs")
    assertEquals(pathLine("log", underDollarProfile, Os.Windows, dollarProfile), "log: ~\\logs")
    assertEquals(pathInline(underDollarProfile, Os.Windows, dollarProfile), "~\\logs")

  test("Windows paths outside the user profile quote spaces and separators for cmd.exe and PowerShell"):
    for
      user <- Seq("kenichi", "test user", "test&user", "test(user)", "test^user", "test;user", "test'user")
      name <- Seq("proxy-run.log", "run-on-host-run.log")
    do
      val home = s"C:\\Users\\$user"
      val environment = Map("USERPROFILE" -> home).get
      for path <- Seq(Paths.get(s"D:\\$user\\log\\$name"), Paths.get(s"$home-other\\log\\$name")) do
        val expected = if user == "kenichi" then path.toString else s"\"$path\""
        assertEquals(displayPath(path, Os.Windows, environment), expected)
        assertEquals(pathLine("log", path, Os.Windows, environment), s"log: $expected")
        assertEquals(pathLine("==>", path, Os.Windows, environment, separator = " "), s"==> $expected")

  test("Windows paths with expansions use labeled PowerShell literals, including embedded quote characters"):
    for
      (name, escaped) <- Seq(
        "$USER.log" -> "$USER.log",
        "$(Write-Output changed).log" -> "$(Write-Output changed).log",
        "%USERPROFILE%.log" -> "%USERPROFILE%.log",
        "!USERNAME!.log" -> "!USERNAME!.log",
        "back`tick.log" -> "back`tick.log",
        "a'$USER.log" -> "a''$USER.log",
        "\u2018\u2019\u201a\u201b$USER.log" -> "\u2018\u2018\u2019\u2019\u201a\u201a\u201b\u201b$USER.log",
        "\u201c\u201d\u201e.log" -> "\u201c\u201d\u201e.log",
      )
    do
      val path = Paths.get(s"C:\\logs\\$name")
      val expected = s"'C:\\logs\\$escaped'"
      assertEquals(displayPath(path, Os.Windows), expected)
      assertEquals(pathLine("log", path, Os.Windows), s"log (PowerShell): $expected")
      assertEquals(pathLine("==>", path, Os.Windows, separator = " "), s"==> (PowerShell) $expected")
      // Inside a sentence, the label follows the path. A tint covers only the path.
      assertEquals(pathInline(path, Os.Windows), s"$expected (PowerShell)")
      assertEquals(pathLine("log", path, Os.Windows, tint = text => s"<$text>"), s"log (PowerShell): <$expected>")

  test("a directory's displayed path ends in the separator of its system, unless it is quoted"):
    assertEquals(asDirectory("~/log/run-1", Os.Mac), "~/log/run-1/")
    assertEquals(asDirectory("~\\log\\run-1", Os.Windows), "~\\log\\run-1\\")
    Vector("~/'test user'", "'C:\\$x'", "\"C:\\test user\"").foreach: quoted =>
      Vector(Os.Linux, Os.Windows).foreach(os => assertEquals(asDirectory(quoted, os), quoted))

  test("only an explicit yes is consent"):
    assert(consented(Some("y")))
    assert(consented(Some("Y")))
    assert(consented(Some(" YES ")))
    assert(!consented(Some("")))
    assert(!consented(Some("n")))
    assert(!consented(Some("yeah")))
    assert(!consented(None))

  test("color is for a terminal that will render it, and for no one else"):
    assertEquals(colorAllowed(None, Some("xterm-256color")), true)
    assertEquals(colorAllowed(None, None), true)
    assertEquals(colorAllowed(Some("1"), Some("xterm-256color")), false)
    assertEquals(colorAllowed(None, Some("dumb")), false)

  test("emphasis tints the severity label, and a refusal's whole first line, and leaves every word as written"):
    val warning = "warning: podman runs on 3.0G of memory\n  raise it with `podman machine set`"
    assertEquals(emphasized(warning, color = false), warning)
    assertEquals(
      emphasized(warning, color = true),
      "\u001b[38;5;208mwarning:\u001b[0m podman runs on 3.0G of memory\n  raise it with `podman machine set`",
    )
    // Each line of a block has its own label, and a line without a label keeps its own spelling.
    assertEquals(
      emphasized("error: no\nplain\nwarning: yes", color = true),
      "\u001b[31merror:\u001b[0m no\nplain\n\u001b[38;5;208mwarning:\u001b[0m yes",
    )
    assertEquals(
      refusal("error: no\nplain\nerror: quoted", color = true),
      "\u001b[31merror: no\u001b[0m\nplain\n\u001b[31merror:\u001b[0m quoted",
    )
    assertEquals(refusal("error: no", color = true), "\u001b[31merror: no\u001b[0m")
    assertEquals(refusal("error: no\nplain", color = false), "error: no\nplain")
    // A label is a line prefix, never a word in the middle of a line. This line quotes a subprocess's text.
    assertEquals(emphasized("the proxy said warning: x", color = true), "the proxy said warning: x")

  test("a span tinted inside another ends its own tint, and the outer one resumes after it"):
    val (orange, gray, off) = ("\u001b[38;5;208m", "\u001b[38;5;245m", "\u001b[0m")
    assertEquals(
      weakened(s"a ${lookedUp("b", color = true)} c ${lookedUp("d", color = true)}", color = true),
      s"${orange}a ${gray}b$off$orange c ${gray}d$off$orange$off",
    )
    assertEquals(weakened(s"a ${lookedUp("b", color = false)}", color = false), "a b")

  test("a refusal raised while the JVM is shutting down reports the interruption first, and waits"):
    assert(!shuttingDown, "a JVM with no shutdown under way reported one")
    // The true case needs a shutdown under way, so the case runs in a JVM of its own on this test's classes
    // (FailDuringShutdown).
    // - The exit status is the shutdown's, not the refusal's. The refusal's exit blocked indefinitely, and the JVM
    //   ended when the hook finished.
    // - ownJvm grants native access for the isatty or console-mode call behind colorStderr. The child JVM's stderr is a
    //   pipe, so the plain labels below also show what that call answers for a redirected stream. sbt's own JVM, run
    //   from a console, cannot show that answer.
    // - The test sets the environment so that colorAllowed passes and the isatty or console-mode call decides.
    // - The lines before the first refusal line are the JVM's own output: it echoes _JAVA_OPTIONS back.
    val builder = ownJvm(FailDuringShutdown)
    builder.environment().remove("NO_COLOR")
    builder.environment().put("TERM", "xterm-256color")
    val process = builder.start()
    process.getOutputStream.close()
    process.getInputStream.readAllBytes()
    val stagedErr = String(process.getErrorStream.readAllBytes())
    assertEquals(
      stagedErr.linesIterator.dropWhile(!_.startsWith("error:")).toVector,
      Vector(
        "error: the launcher was interrupted, and the failure below comes from the interruption",
        "error: podman failed",
        "its stderr",
        "hook: removed",
      ),
    )
    assertEquals(process.waitFor(), 130)

  test("a background step gives its result or its exception, and a refusal meanwhile waits for it"):
    assertEquals(inBackground("sum")(1 + 2)(), 3)
    val failing = inBackground("failing")(throw IllegalArgumentException("no answer"))
    assertEquals(intercept[IllegalArgumentException](failing()).getMessage, "no answer")
    // The refusal exits the JVM, so the refusal runs in a JVM of its own (RefuseDuringBackgroundStep).
    val process = ownJvm(RefuseDuringBackgroundStep).start()
    process.getOutputStream.close()
    process.getInputStream.readAllBytes()
    val err = String(process.getErrorStream.readAllBytes())
    assertEquals(
      err.linesIterator.dropWhile(!_.startsWith("error:")).toVector,
      Vector("error: refused", "step: finished"),
    )
    assertEquals(process.waitFor(), 1)

  test("a lock that a body runs under outlives the background step joined after it, when the body throws"):
    val lockFile = Files.createTempFile("joining-after", ".lock")
    try
      val release = java.util.concurrent.CountDownLatch(1)
      val holder = Thread: () =>
        try
          withFileLock(lockFile):
            val step = inBackground("pending step", _ => ())(release.await())
            joiningAfter(step)(throw IllegalStateException("the body failed"))
        catch case _: IllegalStateException => ()
      holder.start()
      // The holder waits in its join once the body has thrown; without the join it would end and release the lock.
      while holder.getState != Thread.State.WAITING && holder.isAlive do Thread.sleep(5)
      def lockIsFree(): Boolean =
        val channel = java.nio.channels.FileChannel.open(lockFile, java.nio.file.StandardOpenOption.WRITE)
        try
          try Option(channel.tryLock()).map(_.release()).isDefined
          catch case _: java.nio.channels.OverlappingFileLockException => false
        finally channel.close()
      assert(holder.isAlive && !lockIsFree())
      // An interrupt does not end the wait.
      holder.interrupt()
      Thread.sleep(50)
      while holder.getState != Thread.State.WAITING && holder.isAlive do Thread.sleep(5)
      assert(holder.isAlive && !lockIsFree())
      release.countDown()
      holder.join()
      assert(lockIsFree())
    finally Files.deleteIfExists(lockFile)

  test("a background step a shutdown overtakes does not start"):
    // The shutdown ends the JVM, so each case runs in a JVM of its own (BackgroundStepDuringShutdown).
    def stepLines(mode: String): Vector[String] =
      val process = ownJvm(BackgroundStepDuringShutdown, mode).start()
      process.getOutputStream.close()
      process.getInputStream.readAllBytes()
      val err = String(process.getErrorStream.readAllBytes())
      assertEquals(process.waitFor(), 3, err)
      err.linesIterator.filter(_.startsWith("step:")).toVector
    assertEquals(stepLines("begun"), Vector.empty)
    assertEquals(stepLines("window"), Vector.empty)

  test("every warning and refusal the launcher writes goes through the one label"):
    // warn and fail spell and tint the label. A separate println would print the label without color on a terminal, and
    // would keep the old spelling when the rule changes.
    val printedLabel = """System\.err\.println\(\s*s?"(warning|error):""".r
    val offenders =
      for
        file <- directoryEntries(Paths.get("src", "main", "scala"))
        if file.getFileName.toString != "HostCommands.scala"
        hit <- printedLabel.findFirstIn(Files.readString(file))
      yield s"${file.getFileName}: $hit"
    assertEquals(offenders, Vector.empty)

  test("every process the launcher starts comes from hostProcess, which gives it childPath"):
    // A ProcessBuilder of its own would give the child the inherited PATH. The workspace can supply a program there,
    // and on Windows, Git Bash's ssh can come first and write podman's `NUL` into the working directory.
    val builders =
      for
        file <- directoryEntries(Paths.get("src", "main", "scala"))
        _ <- raw"\bProcessBuilder\(".r.findAllMatchIn(Files.readString(file))
      yield file.getFileName.toString
    assertEquals(builders, Vector("HostCommands.scala"))
    val started = hostProcess(Seq("unstarted")).environment.asScala.collectFirst:
      case (name, value) if name == "PATH" || (isWindows && name.equalsIgnoreCase("PATH")) => value
    assertEquals(started, childPath)
    if currentOs == Os.Mac then assert(childPath.exists(path => path == "/usr/bin" || path.startsWith("/usr/bin:")))

    def environmentWith(path: Option[String], inherited: Map[String, String], os: Os): Map[String, String] =
      val builder = ProcessBuilder("unstarted")
      builder.environment.clear()
      builder.environment.putAll(inherited.asJava)
      withPath(builder, path, os).environment.asScala.toMap
    // Windows names it `Path`, and ProcessBuilder's environment keeps the name's case.
    assertEquals(environmentWith(Some("new"), Map("Path" -> "old"), Os.Windows), Map("Path" -> "new"))
    assertEquals(environmentWith(Some("new"), Map.empty, Os.Windows), Map("Path" -> "new"))
    // A POSIX `Path` is another variable, which stays as it is.
    assertEquals(
      environmentWith(Some("new"), Map("PATH" -> "old", "Path" -> "x"), Os.Linux), Map("PATH" -> "new", "Path" -> "x"),
    )
    assertEquals(environmentWith(None, Map("PATH" -> "old"), Os.Linux), Map.empty)

  test("the launcher starts no host program by a bare name"):
    // Java looks a bare name up on the launcher's own PATH, not on the childPath that hostProcess gives the child, so
    // the workspace could supply the program. findOnPath gives the path to start instead.
    val direct = "run|runOk|stepOk|listedNames|hostProcess|relayRequest"
    val start = raw"\b(?:(?:$direct)\(|(?:runWithin|runWithEnvironment)\([^,()]+(?:\([^()]*\))?,)"
    val bareName = (start + """\s*(?:(?:Seq|Vector)\()?"[^/"]+"""").r
    val offenders =
      for
        file <- directoryEntries(Paths.get("src", "main", "scala"))
        hit <- bareName.findAllIn(Files.readString(file))
      yield s"${file.getFileName}: $hit"
    assertEquals(offenders, Vector.empty)

  test("a child's PATH has no entry through which the workspace can supply a program"):
    assume(!isWindows, "POSIX PATH strings cannot hold drive-letter directories")
    val root = Files.createTempDirectory("child-path").toRealPath()
    try
      val workspace = Files.createDirectories(root.resolve("workspace"))
      val present = Files.createDirectories(workspace.resolve("node_modules/.bin"))
      val system = Files.createDirectories(root.resolve("system"))
      // Shares a prefix with the workspace, and is not inside it.
      val sibling = Files.createDirectories(root.resolve("workspace-tools"))
      val leadingIn = Files.createSymbolicLink(root.resolve("leading-in"), present)
      val leadingToAbsent = Files.createSymbolicLink(root.resolve("leading-to-absent"), workspace.resolve("not-made"))
      val leadingOut = Files.createSymbolicLink(workspace.resolve("leading-out"), sibling)
      val leadingThrough = Files.createSymbolicLink(root.resolve("leading-through"), leadingOut)
      val dropped = Vector(
        "", ".", "bin", present, workspace.resolve("not/made/yet"), leadingIn, leadingToAbsent,
        // Go reads the first as workspace/bin, and the kernel reads the second as workspace/node_modules.
        root.resolve("absent/../workspace/bin"), leadingIn.resolve(".."),
        // No PATH entry can name the directory that this one leads to.
        Files.createSymbolicLink(root.resolve("leading-to-colon"), Files.createDirectories(root.resolve("a:b"))),
      )
      dropped.foreach: entry =>
        assertEquals(outsideWorkspace(s"$entry:$system", Os.Linux, workspace), Vector(system.toString), s"<$entry>")
      // The child gets the real directory, which no later change to the workspace's symlink redirects.
      Vector(sibling, leadingOut, leadingThrough, system.resolve("../workspace-tools")).foreach: entry =>
        assertEquals(outsideWorkspace(s"$entry", Os.Linux, workspace), Vector(sibling.toString), s"<$entry>")
      // A space at a name's end belongs to the name.
      val spaced = Files.createDirectories(root.resolve("system "))
      assertEquals(outsideWorkspace(s"$spaced:$system", Os.Linux, workspace), Vector(s"$spaced", s"$system"))
      // The workspace under macOS's other spelling of the data volume, for a child's lookup and the launcher's own.
      val respelled = Paths.get(SandboxWorkspace.MacDataVolumePrefix + workspace)
      assertEquals(outsideWorkspace(s"$present:$system", Os.Mac, respelled), Vector(system.toString))
      val planted = Files.createFile(present.resolve("podman"))
      planted.toFile.setExecutable(true)
      assertEquals(findOnPath("podman", present.toString, Os.Linux, root.resolve("absent")), Some(planted))
      assertEquals(findOnPath("podman", present.toString, Os.Mac, respelled), None)
      // The workspace under a second path, as a bind mount gives it: a symlink stands in for one, which needs a
      // privilege.
      val second = Files.createSymbolicLink(root.resolve("second"), workspace)
      assertEquals(findOnPath("podman", present.toString, Os.Linux, second), None)
      // A bind mount of a directory below the workspace, and of one beside it.
      val mounts = CacheOverlay.parseMountInfo(
        """20 1 8:1 / / rw - ext4 /dev/a rw
          |30 20 8:1 /ws/tools /srv/tools rw - ext4 /dev/a rw
          |31 20 8:1 /other /srv/other rw - ext4 /dev/a rw
          |32 20 8:2 /ws/tools /srv/device rw - ext4 /dev/b rw""".stripMargin,
      )
      def inWorkspace(path: String) = isUnder(Paths.get(path), Paths.get("/ws"), Os.Linux, mounts)
      assert(inWorkspace("/srv/tools/git"))
      Vector("/srv", "/srv/other/git", "/srv/device/git", "/").foreach(path => assert(!inWorkspace(path), path))
    finally deleteRecursively(root)

  test("a quoted PATH entry on Windows is one directory, whose separators separate nothing"):
    assume(isWindows, "a drive-letter path is absolute only on Windows")
    assertEquals(
      pathDirectories(raw""""C:\Tool;Suite";C:\Other;;"C:\Quoted"""", Os.Windows),
      Vector(raw"C:\Tool;Suite", raw"C:\Other", raw"C:\Quoted").map(Paths.get(_)),
    )

  test("only Windows gives the quotes of a PATH entry a meaning"):
    assume(!isWindows, "a path from the root is absolute only on POSIX")
    // Os.Windows here checks the split and the quotes, which read no filesystem.
    assertEquals(pathDirectories("\"/tool;suite\";/other;;\"/quoted\"", Os.Windows),
      Vector("/tool;suite", "/other", "/quoted").map(Paths.get(_)))
    assertEquals(pathDirectories("/\"a:/b\":/c", Os.Linux), Vector("/\"a", "/b\"", "/c").map(Paths.get(_)))

  test("the podman that a launch hands over to gets childPath too"):
    assume(!isWindows, "Windows has no execvp")
    val workspace = Files.createTempDirectory("handover").toRealPath()
    try
      val builder = ownJvm(HandOverToEnv).directory(workspace.toFile)
      builder.environment.put("PATH", s"$workspace/node_modules/.bin:bin:/bin")
      val process = builder.start()
      process.getOutputStream.close()
      val printed = String(process.getInputStream.readAllBytes()).linesIterator.toVector
      val error = String(process.getErrorStream.readAllBytes())
      assertEquals(process.waitFor(), 0, error)
      assert(!printed.contains("resident"), s"execvp did not replace the JVM: $error")
      val bin = Paths.get("/bin").toRealPath()
      val expected = if currentOs == Os.Mac then s"/usr/bin:$bin" else s"$bin"
      assertEquals(printed.filter(_.startsWith("PATH=")), Vector(s"PATH=$expected"))
    finally deleteRecursively(workspace)

  /** A JVM of its own that runs `fixture`'s main on this test's classes, with native access as the jar's manifest
    * grants it. */
  private def ownJvm(fixture: Any, args: String*): ProcessBuilder =
    def location(of: Class[?]) = Paths.get(of.getProtectionDomain.getCodeSource.getLocation.toURI).toString
    val classpath = Vector(
      fixture.getClass, HostCommands.getClass, scala.runtime.LazyVals.getClass, classOf[Option[?]],
      // HostCommands.withPath scrubs through EgressCredentials, which reads the proxy's grammar.
      agentsandbox.egress.CredentialGrammar.getClass,
    ).map(location).distinct.mkString(java.io.File.pathSeparator)
    val jvm = Paths.get(sys.props("java.home"), "bin", "java").toString
    val main = fixture.getClass.getName.stripSuffix("$")
    ProcessBuilder((Vector(jvm, "--enable-native-access=ALL-UNNAMED", "-cp", classpath, main) ++ args)*)

  // The resolution tests of the POSIX branch below build ':'-separated PATH strings out of real directories. On a
  // Windows host, those directories have their own ':' after the drive letter, so the string cannot be built there at
  // all; the branch is not merely untested. The Windows branch has its own test, which runs everywhere.
  private val isWindows = scala.util.Properties.isWin

  test("executables resolve only through absolute PATH entries"):
    assume(!isWindows, "POSIX PATH strings cannot hold drive-letter directories")
    val dir = Files.createTempDirectory("path-resolve").toRealPath()
    val program = dir.resolve("myprogram")
    Files.createFile(program)
    program.toFile.setExecutable(true)
    // Resolution skips `.` and a repository-relative directory and never searches them.
    assertEquals(findOnPath("myprogram", s".:relative/dir:$dir", Os.Linux), Some(program))
    assertEquals(findOnPath("myprogram", ".:relative/dir", Os.Linux), None)
    assertEquals(findOnPath("absent", dir.toString, Os.Linux), None)
    assertEquals(findOnPath("myprogram", "", Os.Linux), None)

  test("an absolute PATH entry inside the workspace is skipped, not preferred"):
    assume(!isWindows, "POSIX PATH strings cannot hold drive-letter directories")
    // The case of an absolute entry inside the workspace (HostCommands.findOnPath's doc; `doc/design.md`, "No
    // repository-controlled host executable resolution").
    val workspace = Files.createTempDirectory("untrusted-workspace").toRealPath()
    val shipped = Files.createDirectories(workspace.resolve("node_modules/.bin"))
    val planted = shipped.resolve("podman")
    Files.createFile(planted)
    planted.toFile.setExecutable(true)

    val system = Files.createTempDirectory("system-bin").toRealPath()
    val real = system.resolve("podman")
    Files.createFile(real)
    real.toFile.setExecutable(true)

    // The workspace entry comes ahead of the system directory, which is exactly where it would otherwise win.
    assertEquals(findOnPath("podman", s"$shipped:$system", Os.Linux, workspace), Some(real))
    // Resolution skips the workspace entry rather than merely deprioritizing it: with nothing else on PATH, it finds
    // nothing.
    assertEquals(findOnPath("podman", shipped.toString, Os.Linux, workspace), None)
    // A directory that merely shares a prefix with the workspace is not inside it.
    val sibling = Files.createDirectories(workspace.resolveSibling(s"${workspace.getFileName}x"))
    val neighbour = sibling.resolve("podman")
    Files.createFile(neighbour)
    neighbour.toFile.setExecutable(true)
    assertEquals(findOnPath("podman", sibling.toString, Os.Linux, workspace), Some(neighbour))

  test("an executable symlinked out of the workspace is skipped, and the real path is returned"):
    assume(!isWindows, "POSIX PATH strings cannot hold drive-letter directories")
    val workspace = Files.createTempDirectory("untrusted-workspace").toRealPath()
    val shipped = Files.createDirectories(workspace.resolve("bin"))
    val planted = shipped.resolve("podman")
    Files.createFile(planted)
    planted.toFile.setExecutable(true)

    val outside = Files.createTempDirectory("outside-bin").toRealPath()
    Files.createSymbolicLink(outside.resolve("podman"), planted)
    assertEquals(findOnPath("podman", outside.toString, Os.Linux, workspace), None)

    val elsewhere = Files.createTempDirectory("real-bin").toRealPath()
    val real = elsewhere.resolve("podman")
    Files.createFile(real)
    real.toFile.setExecutable(true)
    val shim = Files.createTempDirectory("shim-bin").toRealPath()
    Files.createSymbolicLink(shim.resolve("podman"), real)
    assertEquals(findOnPath("podman", shim.toString, Os.Linux, workspace), Some(real))

  test("Windows resolution appends executable extensions and splits on ;"):
    val dir = Files.createTempDirectory("path-resolve-win").toRealPath()
    val program = dir.resolve("myprogram.exe")
    Files.createFile(program)
    program.toFile.setExecutable(true)
    assertEquals(findOnPath("myprogram", s"relative\\dir;$dir", Os.Windows), Some(program))
    // A bare name without an extension is not a Windows executable, so resolution never considers it.
    val bare = Files.createFile(dir.resolve("otherprogram"))
    bare.toFile.setExecutable(true)
    assertEquals(findOnPath("otherprogram", dir.toString, Os.Windows), None)

  test("the FUSE backend's mount, resolve, reap and unmount scripts, and the reaper, set PATH before anything else"):
    val scripts = Vector(
      "mount" -> koAgentFsMountScript("/tmp/backing", "app-abc123def456", "d" * 64, "run-1", "host-view /\n"),
      "resolve" -> koAgentFsResolveScript("/tmp/backing", "d" * 64, "host-view /\n"),
      "reap" -> koAgentFsReapScript("/usr/bin/podman", "app-abc123def456", "run-1"),
      "unmount" -> koAgentFsUnmountScript("app-abc123def456"),
      "unmount-all" -> koAgentFsUnmountAllScript,
      "in podman's namespaces" -> inPodmanNamespaces("/usr/bin/podman", "echo it's \"quoted\"", WhereFuseStateExists),
      "through stdin" -> stdinScriptCommand("/usr/bin/podman", Os.Linux).last,
      "reaper" -> ReaperScript,
    )
    scripts.foreach: (name, script) =>
      assertEquals(script.linesIterator.next(), s"export PATH=$ScriptPath", name)
      // The interpreter that runs the script checks its syntax only. Each script's own behavioral test checks what a
      // valid script does.
      if !isWindows then
        val parsed = ProcessBuilder("/bin/sh", "-n", "-c", script).redirectErrorStream(true).start()
        val output = String(parsed.getInputStream.readAllBytes())
        assertEquals(parsed.waitFor(), 0, s"$name does not parse:\n$output")
    // ScriptPath holds absolute system directories only, because a relative entry is exactly what it keeps out.
    assert(
      ScriptPath.split(":").forall(entry => entry.startsWith("/") && entry.length > 1),
      ScriptPath,
    )
