package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit

/** Runs the image's ko-sandbox-mic through its Python suite (src/test/python/ko_sandbox_mic_test.py). */
class SandboxMicTest extends munit.FunSuite:

  // The suite takes about 35 seconds where pulseaudio is installed and its DaemonTest runs.
  override val munitTimeout = scala.concurrent.duration.Duration(4, "min")

  /** Runs the Python suite, or the named test classes of it, and gives its exit status and verbose output. */
  private def python(arguments: Seq[String], environment: Map[String, String]): (Int, String) =
    // The program runs in the Debian image and uses pidfds and /proc, so the suite runs only on Linux.
    assume(System.getProperty("os.name") == "Linux", "runs the image's ko-sandbox-mic with Python 3 on Linux")
    val output = Files.createTempFile("ko-sandbox-mic-test", ".log")
    val builder = ProcessBuilder(
      ("python3" +: "-I" +: Path.of("src/test/python/ko_sandbox_mic_test.py").toAbsolutePath.toString +: arguments)*,
    ).redirectErrorStream(true).redirectOutput(output.toFile)
    environment.foreach(builder.environment.put(_, _))
    val process = builder.start()
    try
      assert(process.waitFor(180, TimeUnit.SECONDS), "the ko-sandbox-mic tests exceeded 180 seconds")
      (process.exitValue(), Files.readString(output))
    finally
      // Ending the descendants also ends the suite's daemons and streams, which the suite's own cleanup ends only when
      // the suite finishes.
      process.descendants().forEach(_.destroyForcibly())
      process.destroyForcibly()
      Files.deleteIfExists(output)

  test("the microphone controller and writer keep their contract with the daemon and the relay"):
    val (status, output) = python(Seq.empty, Map("KO_SANDBOX_MIC_SUITE" -> "without-claude"))
    assertEquals(status, 0, output)

  // Its own test, so that sbt reports a skip with its reason: a passing Python run does not say what it skipped.
  test("Claude Code's /voice runs SoX's rec with the arguments that the daemon serves"):
    val skipFile = Files.createTempFile("ko-sandbox-mic-skip", ".txt")
    try
      // An empty KO_SANDBOX_MIC_SUITE overrides an inherited `without-claude`, which would skip the class unreported.
      val (status, output) = python(
        Seq("ClaudeCodeRecorderContractTest"),
        Map("KO_SANDBOX_MIC_SKIP_FILE" -> skipFile.toString, "KO_SANDBOX_MIC_SUITE" -> ""),
      )
      assertEquals(status, 0, output)
      val reason = Files.readString(skipFile)
      assume(reason.isEmpty, reason)
    finally Files.deleteIfExists(skipFile)
