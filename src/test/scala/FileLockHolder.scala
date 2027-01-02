package agentsandbox.launcher

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

/** Holds a file's exclusive lock in another process, since a JVM cannot wait for a lock of its own: a second
  * `FileChannel.lock` throws OverlappingFileLockException. */
object FileLockHolder:

  private val Source =
    """import java.nio.channels.FileChannel;
      |import java.nio.file.*;
      |public class HoldLock {
      |  public static void main(String[] args) throws Exception {
      |    try (var channel = FileChannel.open(Path.of(args[0]), StandardOpenOption.WRITE);
      |         var held = channel.lock()) {
      |      System.out.println("locked");
      |      System.out.flush();
      |      System.in.read();
      |    }
      |  }
      |}
      |""".stripMargin

  /** Runs `body` while another process holds the lock of `lockFile`, which exists. `body` can release the lock early
    * through its argument. */
  def whileHeld[A](lockFile: Path)(body: (() => Unit) => A): A =
    val source = Files.createTempDirectory("lock-holder").resolve("HoldLock.java")
    Files.writeString(source, Source)
    val process = ProcessBuilder((JavaWithParsedStdout.command ++ Vector(source.toString, lockFile.toString))*)
      .redirectError(ProcessBuilder.Redirect.DISCARD).start()
    try
      val said = java.io.BufferedReader(java.io.InputStreamReader(process.getInputStream, UTF_8)).readLine()
      assert(said == "locked", s"the lock's holder said $said")
      body(() => process.getOutputStream.close())
    finally
      process.getOutputStream.close()
      process.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)
      process.destroyForcibly()
      FileHelper.deleteRecursively(source.getParent)
