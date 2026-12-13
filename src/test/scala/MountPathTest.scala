// Tests, against real sessions, that the workspace root is mounted at its own path:
//
// - the working directory is the launch line's path, and both guards hold there under every mode;
// - a macOS launch from the data-volume alias mounts at the plain path;
// - a path at which the image has an entry is refused before anything is created.
//
// The other suites test what a session may write there; this suite asks where the session is.
//
// The suite runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *MountPathTest"

package agentsandbox.launcher

import java.nio.file.{Files, Path, Paths}

import HostCommands.*
import WithPodman.*

class MountPathTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  private val Modes = Vector("live", "read-only")

  private def repository(): Path =
    val workspaceRoot = scratchWorkspace()
    assert(run("git", "init", "--quiet", workspaceRoot.toString).ok, "could not create a scratch repository")
    workspaceRoot

  private def sessionFrom(from: Path, log: Path, mode: String): Session =
    launchWith(from, log, Vector(workspaceOption(mode), "--egress=deny-unless-allowed"))

  /** Asserts where the session is, and that the protection holds there too: the launch line names the
    * path, `pwd` answers it, and both protected writes are refused there. Appending nothing to
    * `.git/config` tests the refusal without changing the repository. */
  private def assertAtOwnPath(session: Session, expected: String, mode: String): Unit =
    assert(session.output.contains(expected), s"$mode: the launch line does not name $expected:\n${session.output}")
    assertEquals(exec(session, "pwd").text.trim, expected, s"$mode: pwd")
    assert(!exec(session, "sh", "-c", ": >> .git/config").ok, s"$mode: .git/config accepted a write")
    assert(
      !exec(session, "sh", "-c", "mkdir -p .ko-agent-sandbox && : > .ko-agent-sandbox/x").ok,
      s"$mode: .ko-agent-sandbox accepted a write",
    )

  test("the session runs at the workspace root's own path, where both guards hold, under every mode"):
    requireTestWithPodman()
    val workspaceRoot = repository()
    try
      for mode <- Modes do
        val session = sessionFrom(workspaceRoot, workspaceRoot.resolve(s"$mode.log"), mode)
        try assertAtOwnPath(session, mountPath(session), mode)
        finally stop(session)
    finally discard(workspaceRoot)

  test("a macOS launch from the data-volume alias mounts at the plain path, under every mode"):
    requireTestWithPodman()
    assume(currentOs == Os.Mac, "the firmlink alias is macOS's")
    val workspaceRoot = repository()
    val alias = Paths.get(SandboxWorkspace.MacDataVolumePrefix + workspaceRoot.toString)
    assume(Files.isDirectory(alias), s"$alias does not reach the workspace root on this machine")
    try
      for mode <- Modes do
        val session = sessionFrom(alias, workspaceRoot.resolve(s"alias-$mode.log"), mode)
        try assertAtOwnPath(session, workspaceRoot.toString, mode)
        finally stop(session)
    finally discard(workspaceRoot)

  /** The state that a launch may create before its container, listed by name so that an addition shows. */
  private def stateEntries(): Vector[String] =
    Vector(
      LauncherState.rulesetStateRoot(currentOs),
      LauncherState.tlsStateRoot(currentOs),
      LauncherState.logStateRoot(currentOs),
      LauncherState.workspacesStateRoot(currentOs),
    ).flatMap(root => FileHelper.directoryEntries(root).map(_.toString))

  test("a path the image has an entry at is refused, naming it, before anything is created"):
    requireTestWithPodman()
    // The test judges by additions, because another session's teardown may remove that session's networks
    // meanwhile.
    def refusedFrom(from: Path, entry: String): Unit =
      assume(Files.isDirectory(from), s"$from exists on this host")
      val before = stateEntries() ++ networks()
      val (exit, output) = launchOutcome(from, Files.createTempFile("mount-path-refusal", ".log"))
      assertNotEquals(exit, 0, s"a launch from $from ran:\n$output")
      assert(output.contains(s"has an entry at $entry"), output)
      assertEquals((stateEntries() ++ networks()).diff(before), Vector.empty, "the refusal created state or a network")
    refusedFrom(Paths.get("/usr/local/bin"), "/usr/local/bin")
    // /tmp belongs to the image on every host, but only a Linux host launches from its own /tmp. The
    // macOS /tmp is /private/tmp, which the image lacks and the podman machine does not share.
    if currentOs == Os.Linux then refusedFrom(Paths.get("/tmp"), "/tmp")
