package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit

/** Runs sbt in a build that a test made, and waits for the end of the server that it started there. */
object SbtInBuild:

  val sbtOnPath: Option[Path] = sys.env.getOrElse("PATH", "").split(java.io.File.pathSeparator).map(Path.of(_, "sbt"))
    .find(Files.isExecutable)

  /** Runs sbt in `build`, with the output in a file (KoReviewTest.runIn gives the reason). */
  def runSbt(build: Path, environment: Map[String, String], arguments: String*): (Int, String) =
    val output = Files.createTempFile("sbt-in-build", ".log")
    val builder = ProcessBuilder((sbtOnPath.get.toString +: arguments)*).directory(build.toFile)
      .redirectErrorStream(true).redirectOutput(output.toFile)
    builder.environment().remove(RunOnHostSandbox.HostCommandVariable)
    environment.foreach((name, value) => builder.environment().put(name, value))
    val process = builder.start()
    try
      assert(process.waitFor(240, TimeUnit.SECONDS), s"sbt ${arguments.mkString(" ")} exceeded 240 seconds")
      (process.exitValue(), Files.readString(output))
    finally
      process.destroyForcibly()
      Files.deleteIfExists(output)

  /** Whether the server deleted its portfile within 10 seconds. The server deletes it after the client that stopped
    * the server has returned, so a deletion of the build before then can race the server's own. */
  def serverEnded(build: Path): Boolean =
    val portfile = build.resolve("project/target/active.json")
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
    while Files.exists(portfile) && System.nanoTime() < deadline do Thread.sleep(100)
    !Files.exists(portfile)
