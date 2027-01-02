// How long each part of a launch took: the run's `launch.log`, written just before the handover to podman.
// - The terminal shows nothing during a slow podman call or a short lock wait, so the log is where a slow launch shows
//   which part it was.
// - The log ends with the handover's wall-clock time. Inside the session, the start times of the container's first
//   processes (/proc/1/stat and /proc/2/stat, in clock ticks since the kernel's boot) continue the timeline.
// - A refused launch exits before the handover and writes no launch.log.
// - The run's `quit.log` gives the same for the cleanup, where the launcher itself removes what the run created
//   (SandboxLifecycle.removeRunResources). After a session, the cleanup begins once `podman start` has returned, so
//   the log leaves out what podman did between the agent's exit and that return.
// - Steps run in the background beside the main thread's (inBackground, ResourceSteps), so each line says when its part
//   began, and the lines come in the order the parts ended.

package agentsandbox.launcher

import java.nio.file.Path
import java.time.Instant

import agentsandbox.egress.LogHelper

final class LaunchTimings:
  private val startNanos = System.nanoTime()
  private val lines = Vector.newBuilder[String]

  def since(what: String, partStart: Long): Unit =
    val line = s"$what: ${millis(partStart, System.nanoTime())}ms, from ${millis(startNanos, partStart)}ms"
    synchronized(lines += line)

  private def millis(from: Long, to: Long): Long = (to - from) / 1_000_000

  def timed[A](what: String)(body: => A): A =
    val start = System.nanoTime()
    try body
    finally since(what, start)

  /** The parts as they ended, then the whole launch, the start prompt's wait included, and the handover's time. */
  def text(handover: Instant): String =
    logText(
      parts :+ whole("the launch until the handover")
        :+ s"handed over to podman start at ${LogHelper.timestamp(handover)}",
    )

  /** The cleanup's beginning, its parts as they ended, then the whole cleanup. */
  def quitText(began: Instant): String =
    logText((s"the cleanup began at ${LogHelper.timestamp(began)}" +: parts) :+ whole("the cleanup"))

  private def parts: Vector[String] = synchronized(lines.result())
  private def whole(what: String): String = s"$what: ${millis(startNanos, System.nanoTime())}ms"
  private def logText(all: Vector[String]): String = all.mkString("", "\n", "\n")

  def write(file: Path, handover: Instant): Unit = writeLog(file, text(handover))
  def writeQuit(file: Path, began: Instant): Unit = writeLog(file, quitText(began))

  /** A failed write loses only the log. */
  private def writeLog(file: Path, text: String): Unit =
    try FileHelper.writePrivate(file, text)
    catch case _: java.io.IOException => ()
