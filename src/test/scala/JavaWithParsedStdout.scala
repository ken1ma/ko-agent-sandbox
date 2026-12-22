package agentsandbox.launcher

import java.nio.file.Path

/** How a test starts a JVM whose stdout it reads as the program's own output. */
object JavaWithParsedStdout:

  /** This JVM's `java`, kept from printing the hsperfdata warning to stdout (VolumeLayoutTest.storeProcess). */
  val command: Vector[String] =
    Vector(Path.of(System.getProperty("java.home"), "bin", "java").toString, "-XX:-UsePerfData")
