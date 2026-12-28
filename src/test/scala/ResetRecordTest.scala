// Tests the --stats record across the resets that can leave a generated volume behind:
//
// - a --reset under a configured shared volume keeps this workspace's generated volume and, with the
//   volume, the record;
// - a --reset-run-on-host after that reset asks podman for the volume, rather than inferring the volume's
//   absence from the state directories that the reset removed;
// - the plain --reset then removes both.
//
// discard covers the common case, a reset that keeps nothing, in every suite's teardown. The last test
// covers a workspace whose root went away before any reset: --stats can only name that workspace by id,
// and --reset takes the id. --reset-all also removes the records that launchers kept when they called
// the workspace a project. A --reset-run-on-host or --reset that finds nothing left echoes no removal.
//
// The suite runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *ResetRecordTest"

package agentsandbox.launcher

import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

import HostCommands.*
import Podman.*
import FileHelper.*
import WithPodman.*

class ResetRecordTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  test("the record stays while a reset under a shared volume keeps the generated volume, and no longer"):
    requireTestWithPodman()

    val workspaceRoot = scratchWorkspace()
    try
      val session = launch(workspaceRoot, workspaceRoot.resolve("launch.log"))
      stop(session)
      val record = workspaceRecord(workspaceRoot)
      val volume = s"ko-agent-sandbox-persistent-${session.id}"
      assert(Files.exists(record), "the launch recorded the workspace")
      assert(runOk(podman, "volume", "exists", volume), "the launch created the generated volume")

      val (sharedOk, sharedOutput) =
        reset(workspaceRoot, Vector("--persistent-volume=reset-record-test-shared"))
      assert(sharedOk, s"--reset under a shared volume failed; its output:\n$sharedOutput")
      assert(runOk(podman, "volume", "exists", volume), "the reset removed the generated volume it was to keep")
      assert(Files.exists(record), "the record went while the generated volume remained")

      val (cacheOk, cacheOutput) = resetRunOnHost(workspaceRoot)
      assert(cacheOk, s"--reset-run-on-host failed; its output:\n$cacheOutput")
      assert(!cacheOutput.contains("+ rm"), s"--reset-run-on-host echoed a removal of nothing:\n$cacheOutput")
      assert(Files.exists(record), "--reset-run-on-host dropped the record with the generated volume still there")

      val (ok, output) = reset(workspaceRoot)
      assert(ok, s"--reset failed; its output:\n$output")
      assert(!runOk(podman, "volume", "exists", volume), "the reset left the generated volume")
      assert(!Files.exists(record), "the record outlived everything it named")
    finally
      discard(workspaceRoot)

  test("--reset-all refuses a state root under the run-on-host tree before removing anything"):
    requireTestWithPodman()
    // The roots come from XDG variables, which a Windows launcher does not read, so on Windows the
    // reset would run against the workstation's own state.
    assume(!scala.util.Properties.isWin, "the nested layout is an XDG one")

    // XDG_STATE_HOME can name a directory under the tree that --reset-all removes. The reset must
    // refuse rather than remove the images' cleanup journal and the workspace records with that
    // tree. The stub podman passes the check that every podman action runs first and fails every
    // other command, and the test gives the reset a temporary home. Otherwise a reset that did not
    // refuse would sweep the workstation's containers, volumes and networks. On Linux, the reset
    // would also unmount every workspace's FUSE mount under the real home through /bin/sh, which no
    // temporary root confines.
    val roots = Files.createTempDirectory("reset-all-nested").toRealPath()
    val bin = Files.createDirectories(roots.resolve("bin"))
    Files.writeString(
      bin.resolve("podman"),
      """#!/bin/sh
        |case "$1" in
        |  --version) echo "podman version 6.1.1" ;;
        |  info | machine) exit 0 ;;
        |  *) exit 1 ;;
        |esac
        |""".stripMargin,
    )
    Files.setPosixFilePermissions(bin.resolve("podman"), PosixFilePermissions.fromString("rwxr-xr-x"))
    val state = roots.resolve("ko-agent-sandbox/run-on-host/ko-agent-sandbox")
    val journal = Files.createDirectories(state.resolve("image-build")).resolve("cleanup.ids")
    Files.writeString(journal, "")
    val record = Files.createDirectories(state.resolve("workspaces")).resolve("kept-0123456789ab")
    Files.writeString(record, roots.toString)
    val workspaceRoot = scratchWorkspace()
    try
      val (ok, output) = resetAll(
        workspaceRoot,
        "XDG_CACHE_HOME" -> roots.toString,
        "XDG_STATE_HOME" -> state.getParent.toString,
        "PATH" -> s"$bin:${sys.env("PATH")}",
        "HOME" -> Files.createDirectories(roots.resolve("home")).toString,
      )
      assert(!ok, s"--reset-all ran under a state root inside the tree it removes; its output:\n$output")
      assert(output.contains("overlaps the launcher's state root"), output)
      assert(Files.exists(journal), "the cleanup journal was removed")
      assert(Files.exists(record), "the workspace record was removed")
    finally
      discard(workspaceRoot)
      deleteRecursively(roots)

  test("--reset-all removes the records launchers that called the workspace a project kept"):
    requireTestWithPodman()
    assume(!scala.util.Properties.isWin, "the roots are XDG ones")

    // A stub podman that lists nothing lets the reset succeed without touching the workstation's
    // resources. The reset runs under a temporary home for the same reason as in the test above.
    val roots = Files.createTempDirectory("reset-all-former").toRealPath()
    val bin = Files.createDirectories(roots.resolve("bin"))
    Files.writeString(
      bin.resolve("podman"),
      """#!/bin/sh
        |case "$1" in
        |  --version) echo "podman version 6.1.1" ;;
        |esac
        |exit 0
        |""".stripMargin,
    )
    Files.setPosixFilePermissions(bin.resolve("podman"), PosixFilePermissions.fromString("rwxr-xr-x"))
    val state = Files.createDirectories(roots.resolve("state"))
    val former = Files.createDirectories(state.resolve("ko-agent-sandbox/projects"))
    Files.writeString(former.resolve("kept-0123456789ab"), roots.toString)
    val workspaceRoot = scratchWorkspace()
    try
      val (ok, output) = resetAll(
        workspaceRoot,
        "XDG_CACHE_HOME" -> Files.createDirectories(roots.resolve("cache")).toString,
        "XDG_STATE_HOME" -> state.toString,
        "PATH" -> s"$bin:${sys.env("PATH")}",
        "HOME" -> Files.createDirectories(roots.resolve("home")).toString,
      )
      assert(ok, s"--reset-all failed; its output:\n$output")
      assert(!Files.exists(former), s"--reset-all left the former records; its output:\n$output")
    finally
      discard(workspaceRoot)
      deleteRecursively(roots)

  test("a workspace whose root is gone is listed by its id, which --reset takes from anywhere"):
    requireTestWithPodman()

    val workspaceRoot = scratchWorkspace()
    val elsewhere = scratchWorkspace()
    try
      val session = launch(workspaceRoot, workspaceRoot.resolve("launch.log"))
      stop(session)
      val record = workspaceRecord(workspaceRoot)
      val volume = s"ko-agent-sandbox-persistent-${session.id}"
      assertEquals(
        SandboxStats.workspaceDirectories(record.getParent).get(session.id),
        Some(workspaceRoot.toRealPath().toString),
        "the launch recorded the workspace root",
      )

      // The test leaves a cache as a host command would, because --reset removes the cache with the rest.
      val cache = RunOnHostPrereqs.runOnHostCacheDir(
        RunOnHostPrereqs.cacheRootOf(currentOs, env).fold(refusal => fail(refusal.toString), identity), session.id,
      )
      Files.createDirectories(cache)
      Files.writeString(cache.resolve("planted"), "")

      // The reported case: the directory is removed before any reset, so the row can only name the id.
      deleteRecursively(workspaceRoot)
      assertEquals(
        SandboxStats.workspaceDirectories(record.getParent).get(session.id), None, "removed directory still named",
      )
      assert(Files.exists(record), "the record itself stays until a reset")

      // Several ids at once, each reset before any is reported: the unknown id fails the invocation,
      // and the known id is gone all the same.
      val (ok, output) = resetIds(elsewhere, session.id, "never-000000000000")
      assert(!ok && output.contains("no workspace never-000000000000"), output)
      assert(!runOk(podman, "volume", "exists", volume), "the reset left the generated volume")
      assert(!Files.exists(record), "the reset left the record")
      assert(!Files.exists(cache), "the reset left the run-on-host cache")
      assert(
        !SandboxStats.workspaceIds(currentOs, Vector.empty).contains(session.id), "the reset left state under the id",
      )

      // Again, with nothing left: the reset reports no removal.
      val (againOk, again) = resetIds(elsewhere, session.id)
      assert(!againOk && again.contains(s"no workspace ${session.id}"), again)
      assert(!again.contains("+ ") && !again.contains("FUSE backend"), s"a removal of nothing was reported:\n$again")
    finally
      // The same path gives the same id, so after a failure above, the teardown resets the workspace
      // from the recreated directory.
      Files.createDirectories(workspaceRoot)
      discard(workspaceRoot)
      deleteRecursively(elsewhere)
