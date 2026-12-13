// Tests the pure half of the share rows: the probe command with a session's own flags, the line
// protocol that both sides speak, and the names that keep a killed run inside the reset sweep's reach.

package agentsandbox.launcher

import munit.FunSuite

import KoAgentFs.*
import SelfTestShare.*

class SelfTestShareTest extends FunSuite:

  test("the probe container runs with a session's own mapping, disposable and offline"):
    val mountpoint = "/home/core/.local/share/ko-agent-sandbox/mounts/self-test-share-1a2b3c4d/workspace"
    val command = probeRunCommand("podman", mountpoint, probeContainerName("1a2b3c4d"))
    assert(command.contains("--rm"))
    assert(command.contains("--network=none"))
    assert(command.contains("--entrypoint="))
    assert(command.contains("--userns=keep-id:uid=65532,gid=65532"))
    assert(command.contains("--user=65532:65532"))
    assert(command.contains(s"--volume=$mountpoint:$ProbeMount:rw"))
    assert(SessionProbe.contains(s"os.chdir(\"$ProbeMount\")"))
    // The probe builds no image and creates no volume. The probe reuses the sandbox image as it is,
    // so a second run rebuilds nothing and leaves no second container or volume behind.
    assertEquals(command.takeRight(3), Vector("ko-agent-sandbox:latest", "python3", "-"))

  test("a killed run's mount and container fall inside the sweeps a reset already makes"):
    assert(koAgentFsMountDir(shareMountId("1a2b3c4d")).startsWith(s"$KoAgentFsInstallDir/mounts/"))
    assertEquals(
      probeContainers(
        Seq(probeContainerName("1a2b3c4d"), "ko-agent-self-test-share-mine", "ko-agent-sandbox-run-x"),
      ),
      Seq(probeContainerName("1a2b3c4d")),
    )
    // The test checks the generated name itself, so the sweep and the builder cannot drift apart.
    assert(probeContainers(Seq(probeContainerName(AgentSandboxLauncher.newRunSuffix()))).nonEmpty)

  test("the probe program speaks exactly the protocol the orchestrator reads"):
    assertEquals(interpret("stack fuse"), ProbeEvent.Stack(true))
    assertEquals(interpret("stack plain"), ProbeEvent.Stack(false))
    assertEquals(interpret("READY"), ProbeEvent.ReadySeen)
    assertEquals(interpret("read-visible"), ProbeEvent.ReadSeen(true))
    assertEquals(interpret("read-visible never"), ProbeEvent.ReadSeen(false))
    assertEquals(interpret("mmap-visible 42"), ProbeEvent.MmapSeen(Some(42L)))
    assertEquals(interpret("mmap-visible never"), ProbeEvent.MmapSeen(None))
    assertEquals(interpret("mmap-visible ??"), ProbeEvent.Noise("mmap-visible ??"))
    assertEquals(interpret("abort: the seed reads b'CCCC'"), ProbeEvent.Aborted("the seed reads b'CCCC'"))
    assertEquals(interpret("WARNING: something"), ProbeEvent.Noise("WARNING: something"))
    // The program interpolates the same constants that interpret reads. Their presence guards the
    // Python side against drift.
    for marker <- Seq("READY", "read-visible", "mmap-visible", "stack ", SeedName, OldBytes, NewBytes) do
      assert(SessionProbe.contains(marker), marker)

  test("the podman machine's view script asks about the backing path without splicing it"):
    val script = machineViewScript("/Users/x/proj/self-test-share.1")
    assert(!script.contains("/Users/x/proj"))
    assert(script.contains("base64 -d"))
    assert(script.contains("uname -r"))
    // The script uses findmnt, not stat: virtiofs registers under FUSE's statfs magic, and the record's
    // line exists to tell the share from the FUSE backend's own mounts.
    assert(script.contains("findmnt"))
