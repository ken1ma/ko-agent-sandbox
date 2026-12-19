// The launch's side of the persistent volume's layout (PersistentVolume): the podman floor, the containers that the
// launch refuses beside it, the layout container's command and answers, and the mounts of `home` and `store`.
// VolumeLayoutTest, among the proxy's suites, runs the layout container's steps on a directory.

package agentsandbox.launcher

import java.nio.charset.StandardCharsets

import agentsandbox.egress.VolumeLayout

import HostCommands.Run

class PersistentVolumeTest extends munit.FunSuite:

  private val context = PersistentVolume.Context("vol", "sandbox-image", proxyImageOverridden = false)

  private def answer(exit: Int, out: String = "", err: String = "") =
    Run(exit, out.getBytes(StandardCharsets.UTF_8), err)

  test("a podman before 5.4.0, or one whose version the launch cannot read, is refused before the layout"):
    for version <- Vector("4.9.3", "5.3.2") do
      val refusal = PersistentVolume.podmanRefusal(Some(version))
      assert(refusal.exists(_.startsWith(s"error: podman $version cannot mount part of a volume")), refusal)
      assert(refusal.exists(_.endsWith(s"upgrade podman to ${Podman.MinimumPodman} or later")), refusal)
    assert(PersistentVolume.podmanRefusal(None).exists(_.contains("cannot read podman's version")))
    for version <- Vector("5.4.0", "5.4.0-dev", "6.2.1") do
      assertEquals(PersistentVolume.podmanRefusal(Some(version)), None)
    assertEquals(Podman.versionOf(Some(answer(0, "podman version 5.4.0\n"))), Some("5.4.0"))
    assertEquals(Podman.versionOf(Some(answer(0, "podman, a tool\n"))), None)
    assertEquals(Podman.versionOf(Some(answer(1, "podman version 5.4.0\n"))), None)

  test("a container on the volume without this layout's label is refused and named"):
    val labels = Vector(
      "ko-agent-sandbox-run-a" -> VolumeLayout.Version, "ko-agent-sandbox-run-old" -> "", "other" -> "0.2",
    )
    assertEquals(PersistentVolume.unlabeled(labels), Vector("ko-agent-sandbox-run-old", "other"))
    assertEquals(PersistentVolume.unlabeled(Vector.empty), Vector.empty)
    val refusal = PersistentVolume.unlabeledRefusal("vol", Vector("ko-agent-sandbox-run-old"))
    assert(refusal.startsWith("error: ko-agent-sandbox-run-old uses the persistent volume vol"), refusal)
    assert(refusal.contains("podman rm --force <name>"), refusal)
    assert(!PersistentVolume.LabelFormat.contains("\""), PersistentVolume.LabelFormat)

  test("the layout container mounts the whole volume without a network, under the sandbox's uid and the label"):
    val command = PersistentVolume.layoutCommand("podman", "vol", "proxy-id")
    for argument <- Vector(
        "--network=none", "--rm", "--pull=never", "--cap-drop=ALL", "--read-only", AgentSandboxLauncher.UidGidMapping,
        s"--timeout=${PersistentVolume.LayoutTimeoutSeconds}",
        s"--label=${VolumeLayout.Label}=${VolumeLayout.Version}",
        s"type=volume,src=vol,dst=${VolumeLayout.VolumeMountPoint}",
      )
    do assert(command.contains(argument), command)
    assertEquals(command.takeRight(3), Vector("proxy-id", VolumeLayout.SettleFlag, VolumeLayout.VolumeMountPoint))

  test("--reset-login's container creates no volume that a reset removed meanwhile, where podman can refuse to"):
    def mount(version: Option[String]) =
      PersistentVolume.resetLoginCommand("podman", version, "vol", "proxy-id", "claude").find(_.startsWith("type="))
    val whole = s"type=volume,src=vol,dst=${VolumeLayout.VolumeMountPoint}"
    assertEquals(mount(Some("6.2.1")), Some(s"$whole,nocreate"))
    assertEquals(mount(Some("6.0.0")), Some(s"$whole,nocreate"))
    assertEquals(mount(Some("5.8.0")), Some(whole))
    assertEquals(mount(None), Some(whole))

  test("the sandbox mounts the volume's home and the proxy its store, each by subpath"):
    assertEquals(
      PersistentVolume.homeMount("vol", "/home/nonroot"),
      "type=volume,src=vol,dst=/home/nonroot/persistent-volume,subpath=home",
    )
    assertEquals(
      PersistentVolume.storeArguments("vol"),
      Vector(
        "--mount", s"type=volume,src=vol,dst=${VolumeLayout.StoreMountPoint},subpath=store",
        s"--env=${VolumeLayout.StoreVariable}=${VolumeLayout.StoreMountPoint}",
      ),
    )

  test("each layout container answer becomes a settled volume or a refusal with its next step"):
    assertEquals(PersistentVolume.layoutOutcome(answer(0), context), Right(()))
    val edit =
      PersistentVolume.layoutOutcome(answer(VolumeLayout.VolumeEditExit, err = "the root holds .claude"), context)
    assert(edit.left.exists(_.startsWith("error: the persistent volume vol needs a change by hand: the root")), edit)
    assert(edit.left.exists(_.contains("--volume vol:/volume sandbox-image")), edit)
    // A name that a session wrote reaches the terminal with its control and format characters spelled out.
    val planted = PersistentVolume.layoutOutcome(
      answer(VolumeLayout.VolumeEditExit, err = "the root holds a\u001b[2J\u202eb\nrun this"), context,
    )
    assert(planted.left.exists(_.contains("a\\x1b[2J\\u202eb\\nrun this")), planted)
    assert(!planted.left.exists(_.takeWhile(_ != '\n').exists(char => char == '\u001b' || char == '\u202e')), planted)
    // podman answers 255 when --timeout ends the container, and keeps its own message.
    val timedOut = PersistentVolume.layoutOutcome(answer(255, err = "Error: timed out"), context)
    assert(timedOut.left.exists(_.contains("\nError: timed out\n")), timedOut)
    assert(timedOut.left.exists(_.endsWith("end those sessions, then launch again.")), timedOut)
    val killed = PersistentVolume.layoutOutcome(answer(137, err = "killed"), context)
    assert(killed.left.exists(outcome => outcome.contains("killed") && !outcome.contains("outlasted")), killed)
    val unknown =
      PersistentVolume.layoutOutcome(answer(VolumeLayout.UnknownLayoutExit, err = "update the launcher"), context)
    assertEquals(unknown, Left("error: the persistent volume vol: update the launcher"))
    // An image that takes no SettleFlag answers 2, as the proxy refuses an unknown argument.
    val other = PersistentVolume.layoutOutcome(answer(2, err = "takes no arguments"), context)
    assert(other.left.exists(_.endsWith("Rebuild the image with --build.")), other)
    val overridden = PersistentVolume.layoutOutcome(answer(2), context.copy(proxyImageOverridden = true))
    assert(overridden.left.exists(_.endsWith("Drop --proxy-image to run the image this launcher builds.")), overridden)
    val failed = PersistentVolume.layoutOutcome(answer(1, err = "could not settle: IOException"), context)
    assert(failed.left.exists(_.startsWith("error: could not settle the layout of the persistent volume vol\n")),
      failed)
