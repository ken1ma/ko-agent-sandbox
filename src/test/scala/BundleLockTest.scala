// Tests the bundle version lock end to end, through the real launcher. LauncherImages.bundleMismatch decides
// both cases:
//
// - For an image under the default name whose label does not hold this jar's digest, the launcher refuses
//   the launch with the rebuild hint.
// - For an explicitly overridden image, the launcher only warns.
// - The lock covers the proxy image for the egress actions as well as for a launch, because those actions
//   run the proxy image too.
//
// The suite builds each mislabelled fixture FROM the real image and replaces only the label, so nothing
// else about the image changes. The refusal path needs the mislabelled image under the *default* name, so
// the suite retags the `:latest` image aside and restores the tag in the teardown. A run that dies between
// the two steps leaves the original image under `<image>:bundle-lock-backup`. To restore it by hand, run
// `podman tag ko-agent-sandbox:bundle-lock-backup ko-agent-sandbox:latest`, and likewise for
// ko-agent-egress-proxy.
//
// The suite runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *BundleLockTest"

package agentsandbox.launcher

import java.nio.file.{Files, Path}

import LauncherImages.BundleLabel
import HostCommands.*
import Podman.*
import WithPodman.*

class BundleLockTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  private val Latest = "ko-agent-sandbox:latest"
  private val Backup = "ko-agent-sandbox:bundle-lock-backup"
  private val Mislabelled = "ko-agent-sandbox:bundle-lock-mislabelled"

  private val ProxyLatest = "ko-agent-egress-proxy:latest"
  private val ProxyBackup = "ko-agent-egress-proxy:bundle-lock-backup"
  private val ProxyMislabelled = "ko-agent-egress-proxy:bundle-lock-mislabelled"

  private val LockRefusal = "was not built from the sources this launcher bundles"

  /** Whether a `warning:` line contains `text`. A launch prints other warnings, such as an old podman's, so the label
    * and the text must share the line. */
  private def warnedOf(output: String, text: String): Boolean =
    output.linesIterator.exists(line => line.startsWith("warning:") && line.contains(text))

  /** Runs the launcher to completion, for the paths that end without a session, and returns its exit
    * status and output. */
  private def launcherOutcome(workspace: Path, log: Path, arguments: Vector[String]): (Int, String) =
    val builder = ProcessBuilder((launcherCommand ++ arguments)*)
    builder.directory(workspace.toFile)
    builder.redirectErrorStream(true)
    builder.redirectOutput(log.toFile)
    val exit = builder.start().waitFor()
    (exit, Files.readString(log))

  private def buildMislabelled(latest: String, mislabelled: String): Unit =
    val context = Files.createTempDirectory("bundle-lock")
    Files.writeString(context.resolve("Containerfile"), s"FROM $latest\n")
    val built = run(
      podman, "build", "--pull=never",
      "--label", s"$BundleLabel=stale-for-the-bundle-lock-test",
      "-t", mislabelled, context.toString,
    )
    assert(built.ok, s"could not build the mislabelled fixture:\n${built.err}")

  test("a mislabelled default image refuses the launch; the same image overridden only warns"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var retagged = false
    var live: Option[Session] = None
    try
      buildMislabelled(Latest, Mislabelled)

      assert(runOk(podman, "tag", Latest, Backup), "could not back up ko-agent-sandbox:latest")
      retagged = true
      assert(runOk(podman, "tag", Mislabelled, Latest))

      val (exit, output) =
        launcherOutcome(workspace, workspace.resolve("refused.log"), Vector("--session-start=immediate", "sleep", "5"))
      assert(exit != 0, s"the launch was not refused:\n$output")
      assert(output.contains(LockRefusal), s"the refusal does not name the version lock:\n$output")
      assert(output.contains("rebuild with --build"), s"no rebuild hint:\n$output")

      // The test puts the real image back under its name before the warn path, which must not depend on the
      // default tag.
      assert(runOk(podman, "tag", Backup, Latest))
      retagged = false

      val session = launchWith(
        workspace, workspace.resolve("warned.log"), Vector("--egress=deny-unless-allowed", s"--image=$Mislabelled"),
      )
      live = Some(session)
      assert(
        warnedOf(session.output, LockRefusal),
        s"no warning for the explicitly overridden image:\n${session.output}",
      )
    finally
      live.foreach(stop)
      if retagged then runOk(podman, "tag", Backup, Latest)
      runOk(podman, "rmi", Backup)
      runOk(podman, "rmi", Mislabelled)
      discard(workspace)

  test("a mislabelled default proxy image refuses a launch and both egress actions; overridden, it only warns"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var retagged = false
    var live: Option[Session] = None
    try
      buildMislabelled(ProxyLatest, ProxyMislabelled)

      assert(runOk(podman, "tag", ProxyLatest, ProxyBackup), "could not back up ko-agent-egress-proxy:latest")
      retagged = true
      assert(runOk(podman, "tag", ProxyMislabelled, ProxyLatest))

      Vector(
        "launch" -> Vector("--session-start=immediate", "sleep", "5"),
        "egress-effective" -> Vector("--egress-effective"),
        "egress-check" -> Vector("--egress-check=unlisted.invalid"),
      ).foreach: (name, arguments) =>
        val (exit, output) = launcherOutcome(workspace, workspace.resolve(s"refused-$name.log"), arguments)
        assert(exit != 0, s"$name was not refused:\n$output")
        assert(
          output.contains(s"container image $ProxyLatest $LockRefusal"),
          s"the $name refusal does not name the version lock:\n$output",
        )
        assert(output.contains("rebuild with --build"), s"no rebuild hint from $name:\n$output")

      // The test puts the real image back under its name before the warn paths, which must not depend on the
      // default tag.
      assert(runOk(podman, "tag", ProxyBackup, ProxyLatest))
      retagged = false

      val overridden = s"--proxy-image=$ProxyMislabelled"
      def warned(output: String): Boolean = warnedOf(output, s"container image $ProxyMislabelled $LockRefusal")

      val (effectiveExit, effective) = launcherOutcome(
        workspace, workspace.resolve("warned-egress-effective.log"), Vector(overridden, "--egress-effective"),
      )
      assertEquals(effectiveExit, 0, s"--egress-effective failed on the overridden image:\n$effective")
      assert(warned(effective), s"no warning from --egress-effective:\n$effective")

      // The proxy's own `ruleset:` line shows that the check ran after the warning. The test does not
      // assert the exit status: with HTTPS_PROXY set, the proxy exits 2 when it cannot set up the
      // upstream proxy (AgentEgressProxy.checkHost).
      val (_, checked) = launcherOutcome(
        workspace, workspace.resolve("warned-egress-check.log"), Vector(overridden, "--egress-check=unlisted.invalid"),
      )
      assert(warned(checked), s"no warning from --egress-check:\n$checked")
      assert(
        checked.contains("ruleset: unlisted.invalid"),
        s"--egress-check did not run the overridden image:\n$checked",
      )

      val session =
        launchWith(workspace, workspace.resolve("warned.log"), Vector("--egress=deny-unless-allowed", overridden))
      live = Some(session)
      assert(warned(session.output), s"no warning for the explicitly overridden image:\n${session.output}")
    finally
      live.foreach(stop)
      if retagged then runOk(podman, "tag", ProxyBackup, ProxyLatest)
      runOk(podman, "rmi", ProxyBackup)
      runOk(podman, "rmi", ProxyMislabelled)
      discard(workspace)
