// What the launcher does about ko-agent-fs, the workspace policy, and ko-agent-fs-fuse, the FUSE backend
// that serves the policy:
// - digesting the source the launcher bundles;
// - building and installing the binaries;
// - proving the installed binaries are that source's build;
// - the per-workspace mount lifecycle that every session under the FUSE backend runs through.
//
// The two are separate programs with their own source tree, docs, tests and version check
// (ko-agent-fs/policy/, ko-agent-fs/fuse/), and they reach the launch through prepareKoAgentFs and
// mountKoAgentFs. That is why this code is a file rather than a section.

package agentsandbox.launcher

import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import agentsandbox.egress.RepositoryDocument

import HostCommands.*
import Podman.*
import FileHelper.*
import LauncherImages.{bundledSourceId, contextSourceId}

object KoAgentFs:

  /**
   * The bundled source's identity. The image build receives it as KO_AGENT_FS_SOURCE_ID, and both
   * installed binaries report it back in `--version`. A binary that is not the one this launcher
   * would build is therefore detected rather than trusted (ko-agent-fs/fuse/doc/architecture.md,
   * "Build and install").
   *
   * Every bundled file the image copies counts, tests included:
   * - the digest names the source a binary was built from, which is also the source its suites
   *   covered (the developer's run and `--self-test`);
   * - picking out which of the copied files "really" affect the binary is a judgement that can become wrong.
   *
   * The exclusions need no such judgement:
   * - the doc/ and probe/ directories are not bundled at all (build.sbt), so they are neither
   *   distributed nor digested. Editing a design document or a platform probe therefore does not
   *   invalidate every installed binary;
   * - bpf/ belongs to the BPF backend, which the image does not copy (KoAgentBpf.sourceId).
   */
  def koAgentFsSourceId(context: Path): String = contextSourceId(context, "ko-agent-fs", rustImageInput)

  /** The bundled ko-agent-fs/ files the Rust image builds from: its Containerfile and what it copies, not bpf/. */
  private def rustImageInput(path: String): Boolean = !path.startsWith("bpf/")

  /**
   * Where the binaries are installed, relative to the home of the user the daemon runs as: the podman
   * machine's user, or the host's user on native Linux. The path is relative on purpose.
   * `podman machine ssh` starts in the home of the podman machine's user, whoever that user is (core
   * on macOS, the WSL distribution's user under the WSL provider on Windows), so this code needs no
   * per-platform absolute path.
   */
  val KoAgentFsInstallDir = ".local/share/ko-agent-sandbox"
  val KoAgentFsBinary = s"$KoAgentFsInstallDir/ko-agent-fs"
  val KoAgentFsFuseBinary = s"$KoAgentFsInstallDir/ko-agent-fs-fuse"
  val KoAgentFsBinaries: Vector[String] = Vector(KoAgentFsBinary, KoAgentFsFuseBinary)

  /**
   * Steps 3–4 of the FUSE backend's pipeline: take both binaries out of the image's scratch stage and put
   * them where the daemon must run (ko-agent-fs/fuse/doc/architecture.md, "Build and install").
   * - On a podman machine, both the image storage and the daemon are inside that machine. The whole
   *   extraction therefore runs there through `machine ssh`; a host-side `podman cp` would put the
   *   binary on the host.
   * - The ssh script is fixed text; nothing user-controlled is interpolated into it.
   * - `--replace` clears a leftover extract container from a crashed earlier run.
   */
  def koAgentFsInstallCommands(podman: String, os: Os, home: String): Vector[Vector[String]] =
    os match
      case Os.Linux =>
        Vector(
          Vector(podman, "create", "--replace", "--name", "ko-agent-fs-extract", LauncherImages.KoAgentFsImage),
          Vector(podman, "cp", "ko-agent-fs-extract:/ko-agent-fs", s"$home/$KoAgentFsBinary"),
          Vector(podman, "cp", "ko-agent-fs-extract:/ko-agent-fs-fuse", s"$home/$KoAgentFsFuseBinary"),
          Vector(podman, "rm", "ko-agent-fs-extract"),
        )
      case Os.Mac | Os.Windows =>
        val script =
          s"""set -eu
             |mkdir -p $KoAgentFsInstallDir
             |podman create --replace --name ko-agent-fs-extract ${LauncherImages.KoAgentFsImage} >/dev/null
             |podman cp ko-agent-fs-extract:/ko-agent-fs $KoAgentFsBinary
             |podman cp ko-agent-fs-extract:/ko-agent-fs-fuse $KoAgentFsFuseBinary
             |podman rm ko-agent-fs-extract >/dev/null""".stripMargin
        Vector(Vector(podman, "machine", "ssh", script))

  def koAgentFsVersionCommand(podman: String, os: Os, home: String, binary: String): Vector[String] =
    os match
      case Os.Linux => Vector(s"$home/$binary", "--version")
      case Os.Mac | Os.Windows => Vector(podman, "machine", "ssh", s"./$binary --version")

  /** The self-test in podman's namespaces, where a session's daemon mounts (inPodmanNamespaces). */
  def koAgentFsSelfTestCommand(podman: String, os: Os, home: String): Vector[String] =
    os match
      case Os.Linux => Vector(podman, "unshare", s"$home/$KoAgentFsFuseBinary", "--self-test")
      case Os.Mac | Os.Windows =>
        Vector(podman, "machine", "ssh", s"podman unshare ./$KoAgentFsFuseBinary --self-test")

  /** "<program> installed: <the rest of its --version line>". */
  def koAgentFsInstalledLine(versionLine: String): String =
    val program = versionLine.trim.takeWhile(!_.isWhitespace)
    s"$program installed: ${versionLine.trim.stripPrefix(program).trim}"

  /** "ko-agent-fs <version> source <id>", or ko-agent-fs-fuse's line, → the id; None for anything else. */
  def koAgentFsReportedSourceId(versionLine: String): Option[String] =
    versionLine.trim.split("\\s+") match
      case Array("ko-agent-fs" | "ko-agent-fs-fuse", _, "source", id) => Some(id)
      case _ => None

  /**
   * Step 5: install the freshly built binaries and prove that each installed binary is the one this
   * launcher's bundled source builds. Each binary's --version must echo the digest passed to the
   * image build. A mismatch after a fresh install means the image tagged ko-agent-fs:latest is not
   * the one --build just produced, and the launch pipeline must not trust that image.
   */
  def installKoAgentFs(podman: String, os: Os, expectedId: String): Unit =
    val home = sys.props("user.home")
    if os == Os.Linux then Files.createDirectories(Paths.get(home, KoAgentFsInstallDir))
    koAgentFsInstallCommands(podman, os, home).foreach: command =>
      if os == Os.Linux then echoCommand(command)
      else announceScript("installing the FUSE backend in the podman machine")
      val result = run(command*)
      if !result.ok then
        fail(stepFailure(s"ko-agent-fs install failed: ${shownCommand(command)}", result.err), result.exit)
    KoAgentFsBinaries.foreach: binary =>
      val program = Paths.get(binary).getFileName
      val version = run(koAgentFsVersionCommand(podman, os, home, binary)*)
      if !version.ok then
        fail(s"error: the installed $program does not run: ${version.err}", version.exit)
      koAgentFsReportedSourceId(version.text) match
        case Some(id) if id == expectedId =>
          System.err.println(koAgentFsInstalledLine(version.text))
        case Some(id) =>
          fail(
            s"""error: the installed $program reports source $id, expected $expectedId
               |
               |The image tagged ko-agent-fs:latest is not the one this --build produced. Run --build again, and
               |report it if it recurs.""".stripMargin,
          )
        case None =>
          fail(
            s"error: unrecognized $program --version output: ${version.text}\n" +
              "Run --build again, and report it if it recurs.",
          )
    // The self-test proves the whole stack where it will run: a mount in podman's namespaces over a scratch
    // tree, with the policy shown to refuse. The self-test's failure text names the environment fix.
    val selfTest = run(koAgentFsSelfTestCommand(podman, os, home)*)
    if !selfTest.ok then
      fail(s"error: ko-agent-fs-fuse self-test failed after install:\n${selfTest.err}", selfTest.exit)
    System.err.println(selfTest.text)

  // ---------------------------------------------------------------------------
  // The FUSE backend's mount lifecycle, which every live session under that backend runs through
  //
  // Each workspace has one daemon, alive while the workspace has sessions:
  // - a session starts the daemon on demand, and concurrent sessions reuse it;
  // - a launch restarts the daemon when the mountpoint is stale or the installed binary is not the
  //   one this launcher's source builds;
  // - the mount is unmounted when the workspace's last session ends.
  //
  // The session markers under <mountdir>/sessions/ are the reference count.
  // - The mount script writes a session's marker once the session's container exists, and *before*
  //   it touches the mount.
  // - The reaper, or the resident path, collects the marker after `podman wait`.
  // - The two orderings and the workspace lock that the scripts share keep a concurrent reap off a
  //   live session; koAgentFsReapScript says what each covers.
  // - The resets remove whatever a crashed launcher leaves.
  //
  // A daemon that dies mid-session leaves the container's bind on a dead FUSE superblock. Every
  // access then fails with ENOTCONN, and no access falls through to the tree beneath the mount.
  // ---------------------------------------------------------------------------

  def bundledKoAgentFsSourceId(): String = bundledSourceId("ko-agent-fs", rustImageInput)

  /** Runs an unmount script and prints its [[unmountReport]]; true when the script acted on any FUSE backend state. */
  def unmountKoAgentFs(os: Os, script: String): Boolean =
    val result =
      try
        Some(runInPodmanNamespaces(podman, os, script, WhereFuseStateExists))
      catch case _: IOException => None
    val lines = unmountReport(koAgentFsLabel(os), result)
    lines.foreach(System.err.println)
    result.exists(_.text.nonEmpty)

  /** The lines that report an unmount script's run, given None when the script could not start:
    * every action the script printed, even when a later action failed, then a note if the run
    * failed, with the script's error. */
  def unmountReport(label: String, result: Option[Run]): Vector[String] =
    val done = result.toVector.flatMap(_.text.linesIterator).map(line => s"$label: $line")
    val error = result.map(_.err.strip).filter(_.nonEmpty).fold("")(err => s":\n$err")
    if result.exists(_.ok) then done
    else if done.isEmpty then
      Vector(s"note: FUSE backend unmount skipped: the unmount script reported no action$error")
    else done :+ s"note: the FUSE backend's unmount script failed after the actions above$error"

  /** Ends an unmount script outside podman's namespaces where the FUSE backend has no state. The resets also serve a
    * rootful podman, whose `podman unshare` refuses to run, and a host that never used the backend. */
  val WhereFuseStateExists: String =
    val mounts = s"\"$$HOME/$KoAgentFsInstallDir/mounts\""
    s"[ -e $mounts ] || [ -L $mounts ] || exit 0"

  def koAgentFsMountDir(workspaceId: String): String = s"$KoAgentFsInstallDir/mounts/$workspaceId"

  /** The installed ko-agent-fs-fuse, as the podman machine's scripts name it. */
  private val installedFuseBinary = s"\"$$HOME/$KoAgentFsFuseBinary\""

  val installedFsBinary = s"\"$$HOME/$KoAgentFsBinary\""

  /** The mount script's error when the installed daemon is another build's, which prepareKoAgentFs checked earlier in
    * the launch. A --build can replace the binary in between, and only this launcher's --build installs this build. */
  val StaleDuringLaunch =
    "the installed ko-agent-fs-fuse changed during this launch and is not this launcher's build; run --build, then " +
      "launch again"

  /**
   * Starts or reuses the workspace's FUSE backend daemon and leaves the mountpoint serving.
   *
   * The script is fixed text except for five values:
   * - the workspace id and the sandbox container's name, podman-safe by construction;
   * - the source id, in hex;
   * - the backing path and the file rules, which are user-controlled and are therefore passed
   *   base64-encoded, never spliced into shell text.
   *
   * Each step fails closed.
   * - The workspace lock is `lock` in koAgentFsReapScript.
   * - A non-empty mountpoint is refused, because a vanished mount must expose nothing.
   * - The statfs check matches `fuse*`, because stat versions differ in naming fuse and fuseblk.
   *
   * The file rules (FileRules.ruleFileText) belong to the mount, as its source id does. A launch joins
   * a live mount only under the same rules, since every session on one mount runs under the set its
   * first launch resolved.
   * - The repositories that the launches found do not count (FileRules.withoutRepositories). A repository that the
   *   host made since the mount is protected from the next mount on.
   * - A launch after an edit passes the running mount's rules that the start prompt showed
   *   (joinUnderOtherRules). A refusal here, naming the sessions holding the mount, therefore means
   *   that the running mount's rules changed after the start prompt.
   * - Either way, the script ends with the resolved set after FileRules.ResolvedMarker.
   */
  def koAgentFsMountScript(
    backing: String,
    workspaceId: String,
    sourceId: String,
    sandboxContainer: String,
    fileRules: String,
  ): String =
    withScriptPath(
      s"""set -eu
       |${assigningCommand("backing", backing)}
       |$backingCheck
       |dir="$$HOME/${koAgentFsMountDir(workspaceId)}"
       |mnt="$$dir/workspace"
       |mkdir -p "$$mnt" "$$dir/sessions"
       |: > "$$dir/sessions/$sandboxContainer"
       |exec 9>"$$dir/lock"
       |flock 9 2>/dev/null || true
       |${printingCommand(fileRules)} > "$$dir/file-rules.new"
       |if mountpoint -q "$$mnt"; then
       |  if [ "$$(cat "$$dir/source-id" 2>/dev/null || true)" = "$sourceId" ] \\
       |      && ls "$$mnt" >/dev/null 2>&1; then
       |    if [ "$$(grep -v '^${FileRules.RepositoryPrefix}' "$$dir/file-rules.new")" != \\
       |        "$$(grep -v '^${FileRules.RepositoryPrefix}' "$$dir/file-rules" 2>/dev/null || true)" ]; then
       |      rm -f "$$dir/file-rules.new"
       |      others=""
       |      for marker in "$$dir/sessions"/*; do
       |        [ "$$(basename "$$marker")" = "$sandboxContainer" ] || others="$$others $$(basename "$$marker")"
       |      done
       |      echo "this workspace is mounted for sessions under other file rules:$$others" >&2
       |      echo "launch again: the start prompt then shows the rules they run under" >&2
       |      exit 1
       |    fi
       |    rm -f "$$dir/file-rules.new"
       |    echo "reusing the existing mount"
       |    echo "${FileRules.ResolvedMarker}"
       |    cat "$$dir/file-rules.resolved"
       |    exit 0
       |  fi
       |  fusermount3 -uz "$$mnt"
       |fi
       |ls "$$mnt" >/dev/null 2>&1 || fusermount3 -uz "$$mnt" || true
       |if [ -n "$$(ls -A "$$mnt")" ]; then
       |  echo "mountpoint $$mnt is not empty; refusing" >&2
       |  exit 1
       |fi
       |# The binary prepareKoAgentFs verified can be replaced by a --build between that check and
       |# here, since execution pauses at the start prompt. Checked again beside the start, under the
       |# image-build lock the launcher holds across this script and the installer holds while it
       |# replaces the binary (mountKoAgentFs), so the daemon started is the build source-id names.
       |${HostCommands.versionCheck(installedFuseBinary, "ko-agent-fs-fuse", sourceId, StaleDuringLaunch)}
       |printf %s "$sourceId" > "$$dir/source-id"
       |mv -f "$$dir/file-rules.new" "$$dir/file-rules"
       |rm -f "$$dir/file-rules.resolved"
       |mv -f "$$dir/daemon.log" "$$dir/daemon.log.1" 2>/dev/null || true
       |# 9>&- so the daemon does not inherit the workspace lock and hold it for the session's
       |# whole life, which would block every later reap forever.
       |nohup "$$HOME/$KoAgentFsFuseBinary" --source "$$backing" --mount "$$mnt" \\
       |  --file-rules "$$dir/file-rules" --foreground 9>&- >>"$$dir/daemon.log" 2>&1 &
       |i=0
       |while [ $$i -lt 100 ]; do
       |  case "$$(stat -f -c %T "$$mnt" 2>/dev/null || true)" in
       |    fuse*)
       |      echo "mounted"
       |      echo "${FileRules.ResolvedMarker}"
       |      cat "$$dir/file-rules.resolved"
       |      exit 0 ;;
       |  esac
       |  i=$$((i+1))
       |  sleep 0.1
       |done
       |echo "the FUSE backend did not mount the workspace; daemon log:" >&2
       |cat "$$dir/daemon.log" >&2 || true
       |exit 1""".stripMargin,
    )

  /**
   * The last-session teardown, run where the daemon runs after a sandbox container exits. The
   * session markers are the reference count. The script removes this run's marker, prunes the dead
   * markers (a crashed launcher leaves its marker behind), and unmounts only when none remain.
   *
   * A marker is dead when its container is gone, and for no other reason. A session creates its
   * container before it mounts, so its marker never exists without a container podman can name. A
   * launcher that died between its `create` and `start` left the container behind. That container
   * keeps the marker until the reaper's bounded wait removes the stray
   * (SandboxLifecycle.ReaperScript) or a reset does.
   *
   * Three safeguards keep a reap off a live session, and none is sufficient alone:
   * - The container exists before the marker, which covers a launch still on its way to starting.
   * - The marker is written before the mount, so a reap that starts later must see it.
   * - `lock` is held here across counting the markers and unmounting, and by the mount script across
   *   its reuse decision. The lock covers a sequence the orderings alone do not: a reap counts zero
   *   markers, then a launch writes its marker and reuses the still-live mount, then the unmount
   *   runs under that launch. Serialized, that launch either takes the lock first and is counted, or
   *   finds the mount gone and starts a fresh daemon.
   *
   * A podman machine or Linux host without flock degrades to the orderings, which is why the marker is written first
   * and outside the lock.
   *
   * The caller decides which podman the script calls: koAgentFsScriptPodman.
   */
  def koAgentFsReapScript(podman: String, workspaceId: String, sandboxContainer: String): String =
    withScriptPath(
      s"""${assigningCommand("podman", podman)}
       |dir="$$HOME/${koAgentFsMountDir(workspaceId)}"
       |rm -f "$$dir/sessions/$sandboxContainer"
       |# A reset that removed this directory removed the markers and the mount too, so there is nothing
       |# to reap. Recreating it for the lock would show the workspace to the next reset again.
       |[ -d "$$dir" ] || exit 0
       |# The workspace lock (see above). A shell that cannot even open it exits here, which leaves
       |# the mount up, as every other failure in this script does.
       |exec 9>"$$dir/lock"
       |flock 9 2>/dev/null || true
       |for marker in "$$dir/sessions"/*; do
       |  [ -e "$$marker" ] || continue
       |  gone=0
       |  "$$podman" container exists "$$(basename "$$marker")" >/dev/null 2>&1 || gone=$$?
       |  # Only podman's own "no such container" answer (exit 1) prunes. Anything else (a broken
       |  # podman is exit 125) is unknown liveness, and pruning on unknown is how the last-session
       |  # unmount below runs under a live session; the marker leaks toward a later reap instead.
       |  [ "$$gone" -eq 1 ] && rm -f "$$marker"
       |done
       |# A sessions directory that exists but cannot be listed is unknown liveness too, and keeps
       |# the mount; one that does not exist never held a marker.
       |if sessions="$$(ls -A "$$dir/sessions" 2>/dev/null)" || [ ! -e "$$dir/sessions" ]; then
       |  [ -z "$$sessions" ] && fusermount3 -uz "$$dir/workspace" 2>/dev/null || true
       |fi""".stripMargin,
    )

  /**
   * The podman that a script calls, inPodmanNamespaces's `podman unshare` included.
   * - Inside the podman machine, the bare name is the only right answer. The name resolves to the podman
   *   installed there, which owns those containers, and the host cannot know that podman's path.
   *   ScriptPath puts that podman in reach.
   * - On native Linux, the script runs on this host, and a host's podman need not be in ScriptPath's
   *   system directories at all (/opt/podman/bin is a real layout). The path findOnPath resolved is
   *   the one this run created those containers with, so that podman knows them.
   * - The reap prunes a marker only on podman's not-exists answer, so a podman that fails rather
   *   than answers prunes nothing.
   */
  def koAgentFsScriptPodman(podman: String, os: Os): String =
    os match
      case Os.Linux => podman
      case Os.Mac | Os.Windows => "podman"

  /**
   * `script`, run in rootless podman's user and mount namespaces. Every script that makes, finds or removes the FUSE
   * backend's mount runs there, because podman starts a container from that mount namespace, which a mount made
   * outside it need not reach (ko-agent-fs/fuse/doc/architecture.md, "Where the mount is made").
   *
   * - The script is uid 0 there, which is this user outside, and holds that user namespace's capabilities, as does
   *   the daemon it starts until the daemon has mounted (mount_without_capabilities, ko-agent-fs/fuse/src/main.rs).
   * - `podman` is koAgentFsScriptPodman's.
   * - `outside` is shell text that runs first, outside the namespaces. The script sees what `outside` exports.
   * - The script is a quoted here-document, which the shell passes on as it is. Encoding it would add a third to the
   *   argument that contains the file rules, whose length the host limits.
   */
  def inPodmanNamespaces(podman: String, script: String, outside: String = ""): String =
    // Concatenated, for the reason withScriptPath states.
    withScriptPath(
      assigningCommand("podman", podman) + "\n" + outside + "\n" +
        s"\"$$podman\" unshare /bin/sh -s <<'$NamespaceScriptEnd'\n$script\n$NamespaceScriptEnd",
    )

  /** Ends inPodmanNamespaces's here-document. No script has such a line: the scripts are this file's, and what a user
    * controls in them is base64. */
  private val NamespaceScriptEnd = "KO_AGENT_FS_NAMESPACE_SCRIPT_END"

  def runInPodmanNamespaces(podman: String, os: Os, script: String, outside: String = ""): Run =
    runScript(podman, os, inPodmanNamespaces(koAgentFsScriptPodman(podman, os), script, outside))

  /** Exports the identity of the workspace root outside podman's namespaces, for backingCheck. */
  private[launcher] def exportBackingIdentity(backing: String): String =
    s"""${assigningCommand("backing", backing)}
       |backing_identity="$$(stat -L -c %d:%i -- "$$backing")" || exit 1
       |export backing_identity""".stripMargin

  /** A filesystem mounted after podman's mount namespace was made is missing there unless its mount propagates, and
    * its path then names the directory beneath, or nothing. */
  private val MissingMount =
    "a filesystem mounted since podman made that namespace does not reach it. Run `podman system migrate`, which " +
      "stops your containers and ends the namespace, then launch again."

  /** What the mount script prints where the workspace root's path names another directory in podman's mount
    * namespace. */
  val OtherBacking = s"podman's mount namespace has another directory at the workspace's path: $MissingMount"

  /** What the mount script prints after stat's error where it cannot inspect the workspace root there. */
  val UnreadBacking =
    "podman's mount namespace cannot inspect the workspace root, as the error above says. If the path does not " +
      s"exist there, $MissingMount Otherwise fix that error, then launch again."

  /** Refuses a `$$backing` that names another object than outside (exportBackingIdentity). */
  private val backingCheck =
    def printed(message: String) = message.replace("`", "\\`")
    s"""backing_inside="$$(stat -L -c %d:%i -- "$$backing")" || { echo "${printed(UnreadBacking)}" >&2; exit 1; }
       |if [ "$$backing_inside" != "$$backing_identity" ]; then
       |  echo "${printed(OtherBacking)}" >&2
       |  exit 1
       |fi""".stripMargin

  /**
   * How launcher output names the program: its binary name, which is also what `findmnt` shows, with
   * where it runs. On macOS and Windows, it does not run on the host. The FUSE backend's mount and a
   * read-only session's `--resolve` both run it, so the label names no backend.
   */
  def koAgentFsLabel(os: Os): String =
    val where = os match
      case Os.Linux => "on the host"
      case Os.Mac | Os.Windows => "in the podman machine"
    s"ko-agent-fs $where"

  def koAgentFsTeardownMode(os: Os): String =
    os match
      case Os.Linux => "local"
      case Os.Mac | Os.Windows => "machine"

  /**
   * `remove_state <directory>` unmounts and removes one workspace's FUSE backend state. It prints a line for each
   * unmount and removal it made. An unmount is reported only when fusermount3 made one, because a launch that ended
   * before its mount (koAgentFsPrepareScript) leaves the state directory without one.
   *
   * - `-z`, because a bind may still hold the mount.
   * - The script removes the mountpoint only with rmdir, and removes nothing that could hold it recursively. rmdir(2)
   *   refuses a mountpoint and a directory with entries, so no removal goes through a mount into the workspace, also
   *   when a concurrent launch mounts between two steps. The entries of an unmounted mountpoint may be a session's work
   *   (troubleshooting.md, "The launch refuses to start").
   * - A mount of the directory in another mount namespace is removed with the directory (mount_namespaces(7)).
   */
  private val RemoveState =
    """remove_state() {
      |  if [ -L "$1" ] || [ ! -d "$1" ]; then
      |    rm -f "$1" && echo "removed $1"
      |    return
      |  fi
      |  fusermount3 -uz "$1/workspace" 2>/dev/null && echo "unmounted $1/workspace"
      |  rmdir "$1/workspace" 2>/dev/null
      |  # The listing names a mountpoint whose daemon is gone, which `[ -e ]` would not see.
      |  if ls -A "$1" | grep -qx workspace; then
      |    echo "$1/workspace is still mounted or not empty; not removing $1" >&2
      |    return 1
      |  fi
      |  find "$1" -mindepth 1 -maxdepth 1 ! -name workspace -exec rm -rf {} + && rmdir "$1" && echo "removed $1"
      |}""".stripMargin

  /** Removes one workspace's FUSE backend state (RemoveState), and prints nothing where there is none. */
  def koAgentFsUnmountScript(workspaceId: String): String =
    withScriptPath(
      s"""$RemoveState
       |dir="$$HOME/${koAgentFsMountDir(workspaceId)}"
       |[ -e "$$dir" ] || [ -L "$$dir" ] || exit 0
       |remove_state "$$dir"""".stripMargin,
    )

  /** [[koAgentFsUnmountScript]] for every workspace. Where one workspace's state cannot be removed, the script still
    * removes the others'. */
  def koAgentFsUnmountAllScript: String =
    withScriptPath(
      s"""$RemoveState
       |mounts="$$HOME/$KoAgentFsInstallDir/mounts"
       |[ -e "$$mounts" ] || [ -L "$$mounts" ] || exit 0
       |if [ -L "$$mounts" ]; then
       |  rm -f "$$mounts" && echo "removed $$mounts"
       |  exit
       |fi
       |status=0
       |for dir in "$$mounts"/*; do
       |  [ -e "$$dir" ] || [ -L "$$dir" ] || continue
       |  remove_state "$$dir" || status=1
       |done
       |[ "$$status" -eq 0 ] && rmdir "$$mounts"""".stripMargin,
    )

  def koAgentFsScriptCommand(podman: String, os: Os, script: String): Vector[String] =
    os match
      // /bin/sh, not a PATH-resolved `sh`, for the reason findOnPath states. ReaperScript spells the
      // shell the same way.
      case Os.Linux => Vector("/bin/sh", "-c", script)
      // The script is passed base64-encoded.
      // - Windows needs the encoding. The script is full of double quotes, which Windows argument
      //   encoding passes through unescaped, so the podman machine receives a mangled command line
      //   (LauncherImages.BundleLabelTemplate has the same problem).
      // - macOS does not need the encoding but uses it too, so daily macOS runs detect a broken
      //   wrapper before it is used on Windows.
      //
      // Not the faster `wsl.exe -d <machine>`, whose commands run outside the machine's login
      // session (design-win.md, "Machine scripts go through `podman machine ssh`, not `wsl.exe`").
      case Os.Mac | Os.Windows =>
        Vector(podman, "machine", "ssh", s"${printingCommand(script)} | sh")

  /** Runs a script of any length where koAgentFsScriptCommand runs it. The repositories below the workspace root can
    * make a script longer than the host allows a command's argument to be, so the script goes through stdin. An ssh
    * that passes no input gets it as an argument (MachineShell), if it is short enough for one. */
  def runScript(podman: String, os: Os, script: String): Run =
    MachineShell(Some(stdinScriptCommand(podman, os)), runAsArgument(podman, os, _)).run(script)

  private[launcher] def stdinScriptCommand(podman: String, os: Os): Vector[String] =
    os match
      case Os.Linux            => Vector("/bin/sh", "-c", withScriptPath(EarlyShellCommand))
      case Os.Mac | Os.Windows => Vector(podman, "machine", "ssh", EarlyShellCommand)

  /** Windows allows a command line of 32,767 characters (CreateProcessW), and Linux, which runs the script's shell for
    * the other two hosts, an argument of 128 KiB (execve(2)). The bounds leave room for the rest of the command. */
  private[launcher] def runAsArgument(podman: String, os: Os, script: String): Run =
    val command = koAgentFsScriptCommand(podman, os, script)
    val longest = if os == Os.Windows then 30_000 else 120_000
    if command.last.length <= longest then run(command*)
    else
      Run(
        1,
        Array.emptyByteArray,
        s"ko-agent-sandbox: a script of ${command.last.length} characters is too long for a command's argument, and " +
          "it could not be passed through stdin.\n" +
          (if os == Os.Linux then "Report this."
           else
             "If your ssh configuration sets `StdinNull yes`, set it to `no` for the podman machine, then launch " +
               "again."),
      )

  /**
   * Runs machine scripts as koAgentFsScriptCommand does, the first of them through a `podman machine
   * ssh` started before the script is known, so the connection's setup overlaps the launch's other
   * steps. A cold `podman machine ssh` on WSL takes 0.7 to 1.1s, and a started one runs a short
   * script in 0.13s.
   * - The script is passed on stdin as its base64 length, a newline and its base64 text
   *   (EarlyShellCommand). The machine then runs it as koAgentFsScriptCommand's `| sh` does.
   * - `run` uses the cold run, runScript, instead when the started shell has already ended, or when its
   *   machine side refused the script before running any of it. An ssh configured with
   *   `StdinNull yes` passes the shell no input, and podman runs the user's ssh.
   * - `close` lets an unused shell's machine side read the end of its input and exit. A launcher
   *   that exits closes the input too.
   * - Linux runs its scripts on the host and starts nothing.
   */
  final class MachineShell private[launcher] (
    earlyCommand: Option[Vector[String]],
    coldRun: String => Run,
  ):
    // A shell that does not start leaves the error to the cold run, which reports it.
    private var unused: Option[StartedShell] = earlyCommand.flatMap: command =>
      try Some(StartedShell(command))
      catch case _: IOException => None

    def run(script: String): Run =
      val early = synchronized:
        val taken = unused
        unused = None
        taken
      early.filter(_.alive).flatMap(_.send(script)).getOrElse(coldRun(script))

    def close(): Unit =
      synchronized:
        unused.foreach(_.close())
        unused = None

  object MachineShell:
    def start(podman: String, os: Os): MachineShell =
      MachineShell(
        Option.when(os != Os.Linux)(Vector(podman, "machine", "ssh", EarlyShellCommand)),
        script => runScript(podman, os, script),
      )

  // Defined before EarlyShellCommand, since an object initializes its vals in order.
  private val EarlyShellRefusal = "ko-agent-sandbox: the launcher sent no complete script"
  private val EarlyShellRunning = "ko-agent-sandbox: running the script"

  /**
   * The podman machine's side of a MachineShell. The command contains no double quote, for the reason
   * koAgentFsScriptCommand states.
   * - The script runs only once all of it has arrived. A launcher killed during the write leaves a
   *   short read, and a script cut at a line break would otherwise run its first lines.
   * - `$x` holds base64 text, whose alphabet has no character that word splitting or a glob acts on.
   * - The line EarlyShellRunning on stdout comes before `sh` starts. A refusal's exit status arrives
   *   after all of the stdout before it, so a refusal without that line is one before `sh` ran, and
   *   nothing a script prints can fake it (StartedShell.send).
   *   - ssh itself may print before the line, such as through a LocalCommand, without ending its
   *     own line. The wrapper therefore prints a newline before the line too, and the launcher
   *     removes both.
   */
  private[launcher] val EarlyShellCommand =
    "read n && x=$(head -c $n) && [ ${#x} = $n ] " +
      s"|| { echo $EarlyShellRefusal >&2; exit 2; }; " +
      s"echo; echo $EarlyShellRunning; printf %s $$x | base64 -d | /bin/sh"

  /** A started MachineShell process, its stdout and stderr drained from the start, since either can
    * fill its pipe before the script arrives. */
  private final class StartedShell(command: Vector[String]):
    private val process = hostProcess(command).start()
    private def drained(stream: java.io.InputStream) =
      val task = java.util.concurrent.FutureTask(() => stream.readAllBytes())
      val reader = Thread(task)
      reader.setDaemon(true)
      reader.start()
      task
    private val out = drained(process.getInputStream)
    private val err = drained(process.getErrorStream)

    def alive: Boolean = process.isAlive

    /** The script's run, or None when the podman machine side refused the script before `sh` started, so a
      * cold run cannot run it twice. */
    def send(script: String): Option[Run] =
      val encoded = java.util.Base64.getEncoder.encodeToString(script.getBytes(StandardCharsets.UTF_8))
      val writeFailure =
        try
          val stdin = process.getOutputStream
          stdin.write(s"${encoded.length}\n$encoded".getBytes(StandardCharsets.US_ASCII))
          stdin.close()
          ""
        // The process ended between `alive` and the write. The script did not run, since not all of it
        // arrived.
        catch case ex: IOException => s"\n${ex.getMessage}"
      val exit = process.waitFor()
      val stderr = String(err.get(), StandardCharsets.UTF_8).stripLineEnd
      val running = s"\n$EarlyShellRunning\n".getBytes(StandardCharsets.US_ASCII)
      val stdout = out.get()
      // The wrapper's marker comes before any script output, so the first one is the wrapper's.
      Some(stdout.indexOfSlice(running)).filter(_ >= 0) match
        case Some(start) => Some(Run(exit, stdout.patch(start, Nil, running.length), stderr + writeFailure))
        case None if exit == 2 && stderr.linesIterator.contains(EarlyShellRefusal) => None
        case None => Some(Run(exit, stdout, stderr + writeFailure))

    def close(): Unit =
      try process.getOutputStream.close()
      catch case _: IOException => ()

  /**
   * Makes the mountpoint ready for a `podman create` that binds it.
   * - The mountpoint must be a directory, because podman's statfs of every bind source at create
   *   must find one.
   * - The mountpoint must not be a dead mount. A daemon gone mid-session leaves a mountpoint where
   *   every access fails with ENOTCONN, statfs included, and the mount script would repair the
   *   mountpoint too late, after the create.
   * - The script runs under the workspace lock, like every decision about the mount. A live mount
   *   answers `ls` and is left alone.
   * - The script describes a live mount that the mount script would join, one that a daemon of the
   *   build `sourceId` serves, after RunningMountMarker: its sessions, its file rules and what its guard
   *   resolved them to (runningMountOf).
   */
  def koAgentFsPrepareScript(workspaceId: String, sourceId: String): String =
    withScriptPath(
      s"""dir="$$HOME/${koAgentFsMountDir(workspaceId)}"
       |mnt="$$dir/workspace"
       |mkdir -p "$$mnt" "$$dir/sessions"
       |exec 9>"$$dir/lock"
       |flock 9 2>/dev/null || true
       |ls "$$mnt" >/dev/null 2>&1 || fusermount3 -uz "$$mnt" || true
       |if mountpoint -q "$$mnt" && [ "$$(cat "$$dir/source-id" 2>/dev/null || true)" = "$sourceId" ] \\
       |    && [ -f "$$dir/file-rules" ]; then
       |  echo "$RunningMountMarker"
       |  for marker in "$$dir/sessions"/*; do
       |    [ -e "$$marker" ] && echo "session $$(basename "$$marker")"
       |  done
       |  echo "$RunningRulesMarker"
       |  cat "$$dir/file-rules"
       |  echo "$RunningResolvedMarker"
       |  cat "$$dir/file-rules.resolved" 2>/dev/null
       |fi""".stripMargin,
    )

  /** The lines before a running mount's sessions, its file rules and its resolved set (koAgentFsPrepareScript). */
  val RunningMountMarker = "running mount:"
  val RunningRulesMarker = "running mount's file rules:"
  val RunningResolvedMarker = "running mount's resolved file rules:"

  /** A live mount of the workspace a launch would join: the sessions holding it, as their containers
    * are named, the file rules it serves, as FileRules.ruleFileText wrote them, and what its guard resolved them to,
    * None where that could not be read. */
  final case class RunningMount(
    sessions: Vector[String],
    rules: String,
    resolved: Option[FileRules.Resolved] = None,
  )

  def runningMountOf(output: String): Option[RunningMount] =
    val lines = output.linesIterator.toVector
    val start = lines.indexOf(RunningMountMarker)
    val rules = lines.indexOf(RunningRulesMarker)
    val resolved = lines.indexOf(RunningResolvedMarker)
    Option.when(start >= 0 && rules > start && resolved > rules)(
      RunningMount(
        lines.slice(start + 1, rules).collect { case s"session $name" => name },
        lines.slice(rules + 1, resolved).map(_ + "\n").mkString,
        FileRules.parseResolved(lines.drop(resolved + 1).mkString("\n")).toOption.filter(_.lines.nonEmpty),
      ),
    )

  /**
   * The mount that a launch whose file rules are `wanted` joins under rules other than its own, with
   * the start prompt as the consent (doc/file-rules.md, "One mount per workspace").
   * - When no prompt will ask, the result is the refusal, because the running rules may be weaker than the edit.
   * - A mount with another Git setting is refused, prompt or not: `git-write` is an option of each launch, and a
   *   session without it could write `.git` through a mount that has it.
   */
  def joinUnderOtherRules(
    running: Option[RunningMount],
    wanted: String,
    prompted: Boolean,
  ): Either[String, Option[RunningMount]] =
    val wantsGitWrite = FileRules.allowsGitWrite(wanted)
    running.filter(other => FileRules.withoutRepositories(other.rules) != FileRules.withoutRepositories(wanted)) match
      case Some(other) if FileRules.allowsGitWrite(other.rules) != wantsGitWrite =>
        val (theirs, option) =
          if wantsGitWrite then ("without", CommandLine.NoGitWriteValue) else ("with", CommandLine.GitWriteValue)
        Left(
          s"error: this workspace's concurrent sessions (${other.sessions.mkString(", ")}) run $theirs " +
            s"${CommandLine.GitWriteValue}, and sessions under the FUSE backend share one mount. Launch once they " +
            s"end, or with $option among the --workspace values.",
        )
      case Some(other) if !prompted =>
        Left(
          s"error: this workspace's concurrent sessions (${other.sessions.mkString(", ")}) run under other " +
            "file rules than .ko-agent-sandbox/file/rule gives, and joining them needs the start " +
            "prompt's consent. Launch from a terminal without --session-start=immediate, or once they end.",
        )
      case joined => Right(joined)

  /** The warning a joining launch prints, on one line the launcher does not wrap. */
  def joinWarning(running: RunningMount): String =
    "your edits to .ko-agent-sandbox/file/rule do not take effect until this workspace's concurrent sessions end " +
      s"(${running.sessions.mkString(", ")}); this session runs under the file rules they started with"

  /**
   * prepareKoAgentFs's read-only checks as one script. Where the daemon runs in the podman machine, the
   * checks cost one `podman machine ssh`, and the launch can start the script before its own checks
   * finish. The script prints:
   *
   *   - the daemon user's home: the base every relative lifecycle path resolves against, and the
   *     prefix that turns the mountpoint into an absolute `--volume` source. On native Linux, the
   *     home is `home`, the JVM's `user.home` as installKoAgentFs uses it; the working directory
   *     there is the workspace root;
   *   - the installed daemon's `--version` output on one line (oneLineCommand), which checkedKoAgentFs reads as the
   *     version and nothing else; or, for a `--version` that failed, ChecksVersionFailed, then its exit status and
   *     output;
   *   - only when that version names `sourceId`: ChecksSelfTestMarker, then the self-test in podman's
   *     namespaces (inPodmanNamespaces), whose status is the script's.
   *
   * `podman` is koAgentFsScriptPodman's.
   */
  def koAgentFsChecksScript(podman: String, home: Option[String], sourceId: String): String =
    val homeLine = home match
      case Some(path) =>
        s"""${assigningCommand("home", path)}"""
      case None => """home="$(pwd)""""
    val checkedFuseBinary = s"\"$$home/$KoAgentFsFuseBinary\""
    withScriptPath(
      s"""set -u
       |$homeLine
       |printf '%s\\n' "$$home"
       |if version="$$($checkedFuseBinary --version 2>&1)"; then :; else
       |  status=$$?
       |  echo "$ChecksVersionFailed"
       |  echo "ko-agent-fs-fuse --version exited with status $$status"
       |  [ -z "$$version" ] || printf '%s\\n' "$$version"
       |  exit 0
       |fi
       |${oneLineCommand("", "\"$version\"")}
       |case "$$version" in
       |  *" source $sourceId") ;;
       |  *) exit 0 ;;
       |esac
       |echo "$ChecksSelfTestMarker"
       |${assigningCommand("podman", podman)}
       |exec "$$podman" unshare "$$home/$KoAgentFsFuseBinary" --self-test""".stripMargin,
    )

  /** The line koAgentFsChecksScript prints once the version matched, before the self-test runs. */
  val ChecksSelfTestMarker = "self-test:"

  /** The line koAgentFsChecksScript prints, before the error, when ko-agent-fs-fuse --version fails. */
  val ChecksVersionFailed = "ko-agent-fs-fuse --version failed:"

  /** Runs koAgentFsChecksScript where the daemon runs; on native Linux, with the JVM's home. */
  def koAgentFsChecks(podman: String, os: Os, sourceId: String): HostCommands.Run =
    val home = Option.when(os == Os.Linux)(sys.props("user.home"))
    val script = koAgentFsChecksScript(koAgentFsScriptPodman(podman, os), home, sourceId)
    run(koAgentFsScriptCommand(podman, os, script)*)

  /**
   * The checks before each session, before anything of the run exists. Every failure aborts the
   * launch; there is no fallback to a plain bind mount.
   *
   *   - `checks` is koAgentFsChecks's answer, which the caller runs. The answer shows that the
   *     installed daemon is this launcher's build, that the daemon can mount, and that the policy
   *     refuses (self-test).
   *   - koAgentFsPrepareScript makes the mountpoint one a `podman create` can bind.
   *
   * mountKoAgentFs makes the mount itself once the sandbox container exists. That method's script
   * repeats the build check beside the daemon start, and only that check decides; this one refuses
   * earlier, before the launch has made anything of the run.
   */
  def prepareKoAgentFs(
    podman: String,
    os: Os,
    workspaceId: String,
    expected: String,
    checks: HostCommands.Run,
  ): KoAgentFsPrepared =
    val home = checkedKoAgentFs(checks, expected) match
      case KoAgentFsChecked.Ready(home)            => home
      case KoAgentFsChecked.Refused(message, exit) => fail(message, exit)
    val prepared = runInPodmanNamespaces(podman, os, koAgentFsPrepareScript(workspaceId, expected))
    if !prepared.ok then
      fail(
        s"error: preparing the FUSE backend's mountpoint with ${koAgentFsLabel(os)} failed:\n${prepared.err}\n" +
          TroubleshootingPointer,
        prepared.exit,
      )
    KoAgentFsPrepared(expected, s"$home/${koAgentFsMountDir(workspaceId)}/workspace", runningMountOf(prepared.text))

  /** The refusals' pointer to what a user does about the FUSE backend's failures at launch. */
  val TroubleshootingPointer =
    s"${RepositoryDocument.at("ko-agent-fs/fuse/doc/troubleshooting.md")}, \"The launch refuses to start\", " +
      "says what to do."

  /** How the line begins when the workspace policy's guard refuses the tree (rulefile.rs, `resolve`): ko-agent-fs
    * prints it for the BPF backend and a read-only resolve, ko-agent-fs-fuse for a live FUSE mount. */
  val GuardRefusalStarts: Vector[String] =
    Vector("ko-agent-fs", "ko-agent-fs-fuse").map(program => s"$program: refusing to serve ")

  /** Whether `error`, a failure's stderr, holds a guard refusal, which ends with its own remedy. */
  def isGuardRefusal(error: String): Boolean =
    error.linesIterator.exists(line => GuardRefusalStarts.exists(line.startsWith))

  /** The lines that end a failure whose stderr is `error`: TroubleshootingPointer, or nothing after a guard refusal,
    * since troubleshooting.md only says to follow its remedy. */
  def troubleshootingAfter(error: String): Vector[String] =
    if isGuardRefusal(error) then Vector.empty else Vector(TroubleshootingPointer)

  /** What a koAgentFsChecks answer calls for. */
  enum KoAgentFsChecked:
    /** The daemon's home, for a build that passed its self-test. */
    case Ready(home: String)
    case Refused(message: String, exit: Int)

  def checkedKoAgentFs(checks: HostCommands.Run, expected: String): KoAgentFsChecked =
    val lines = checks.text.linesIterator.toVector
    val home = lines.headOption.getOrElse("")
    val version = lines.lift(1)
    val reported = version.flatMap(koAgentFsReportedSourceId)
    // The marker counts only after a version of this build, on the lines after the version's: the script prints none
    // otherwise.
    val selfTested = reported.contains(expected) && lines.indexOf(ChecksSelfTestMarker, 2) >= 0
    val stopped = KoAgentFsChecked.Refused(
      HostCommands.stepFailure("the FUSE backend's checks stopped before they finished", checks.err),
      1,
    )
    if home.isEmpty then
      KoAgentFsChecked.Refused(
        s"error: cannot determine the FUSE backend daemon's home directory\n" +
          (if checks.err.trim.nonEmpty then s"${checks.err.trim}\nFix the error above, then launch again."
           else "The checks printed nothing; launch again, and report it if it recurs."),
        1,
      )
    else if lines.lift(1).contains(ChecksVersionFailed) then
      KoAgentFsChecked.Refused(
        "error: " + HostCommands.failedStep(
          "could not run the installed ko-agent-fs-fuse --version",
          lines.drop(2).mkString("\n"),
          "Run --build if the program is missing; otherwise fix the error above, then launch again.",
        ),
        1,
      )
    // A version of this build without a marker, a missing version line, or any answer of a script that did not end
    // well is a check that stopped.
    else if !selfTested && (!checks.ok || version.isEmpty || reported.contains(expected)) then stopped
    else if !selfTested then
      KoAgentFsChecked.Refused(
        s"""error: the installed ko-agent-fs-fuse is not this launcher's build
           |  (${version.mkString})
           |
           |Run --build first.""".stripMargin,
        1,
      )
    else if !checks.ok then
      KoAgentFsChecked.Refused(
        s"error: ko-agent-fs-fuse self-test failed; not launching:\n${checks.err}\n$TroubleshootingPointer",
        checks.exit,
      )
    else KoAgentFsChecked.Ready(home)

  /** What prepareKoAgentFs proved and where: the installed build's source id, the absolute
    * mountpoint to bind at the workspace's mount path, and the live mount there a launch would join. */
  final case class KoAgentFsPrepared(sourceId: String, mountpoint: String, running: Option[RunningMount])

  /**
   * Mounts the workspace, or joins its mount. The result says whether this session reused a mount
   * another session holds, and contains the resolved file rules the script printed.
   * - `backing` is the workspace root as the daemon's filesystem spells it
   *   (SandboxWorkspace.mountPathOf).
   * - The caller runs this method once `sandboxContainer` exists, so the marker the script writes
   *   first is never found without its container (koAgentFsReapScript).
   * - The script runs under the image-build lock, which installKoAgentFs holds while it replaces the
   *   binary. The script's build check and its daemon start are then one step against a concurrent
   *   --build, and a build in progress makes the mount wait for the build.
   */
  def mountKoAgentFs(
    podman: String,
    os: Os,
    prepared: KoAgentFsPrepared,
    workspaceId: String,
    backing: String,
    sandboxContainer: String,
    fileRules: String,
  ): (Boolean, FileRules.Resolved) =
    val script = koAgentFsMountScript(backing, workspaceId, prepared.sourceId, sandboxContainer, fileRules)
    val mount = withFileLock(ImageBuilds.imageBuildLockFile(os)):
      runInPodmanNamespaces(podman, os, script, exportBackingIdentity(backing))
    if !mount.ok then
      fail(
        (s"error: the FUSE backend's mount with ${koAgentFsLabel(os)} failed:" +: mount.err.stripLineEnd +:
          troubleshootingAfter(mount.err)).mkString("\n"),
        mount.exit,
      )
    (mount.text.linesIterator.contains("reusing the existing mount"), resolvedAfterMarker(mount.text))

  /** The resolved file rules a script printed after FileRules.ResolvedMarker. */
  def resolvedAfterMarker(output: String): FileRules.Resolved =
    val lines = output.linesIterator.toVector
    lines.indexOf(FileRules.ResolvedMarker) match
      case -1 =>
        fail(
          "error: ko-agent-fs printed no resolved file rules, so the installed one is not this " +
            "launcher's. Run --build.",
        )
      case at => FileRules.parseResolved(lines.drop(at + 1).mkString("\n")).fold(fail(_), identity)

  /**
   * The resolved file rules without a mount. The script runs `ko-agent-fs --resolve` over the workspace root as the
   * daemon's filesystem spells it, through the channel the mount uses, under the same build check. It serves:
   * - `--workspace=read-only` with `--run-on-host`, where host commands write the workspace while no daemon runs;
   * - the start prompt of a live launch, which shows what the guard protects. The backend's own step after the prompt
   *   resolves again, and only that answer is enforced.
   */
  def koAgentFsResolveScript(backing: String, sourceId: String, fileRules: String): String =
    withScriptPath(
      s"""set -eu
       |${assigningCommand("backing", backing)}
       |${HostCommands.versionCheck(installedFsBinary, "ko-agent-fs", sourceId, KoAgentBpf.StaleKoAgentFs)}
       |rules="$$(mktemp)"
       |${printingCommand(fileRules)} > "$$rules"
       |echo "${FileRules.ResolvedMarker}"
       |status=0
       |"$$HOME/$KoAgentFsBinary" --source "$$backing" --resolve --file-rules "$$rules" || status=$$?
       |rm -f "$$rules"
       |exit $$status""".stripMargin,
    )

  def resolveFileRules(
    podman: String,
    os: Os,
    backing: String,
    fileRules: String,
  ): FileRules.Resolved =
    val script = koAgentFsResolveScript(backing, bundledKoAgentFsSourceId(), fileRules)
    resolvedBy(os, withFileLock(ImageBuilds.imageBuildLockFile(os))(runScript(podman, os, script)))

  /** What a run of koAgentFsResolveScript resolved, or the refusal of its failure. */
  def resolvedBy(os: Os, resolved: Run): FileRules.Resolved =
    if !resolved.ok then
      fail(
        (s"error: resolving the file rules with ${koAgentFsLabel(os)} failed:" +: resolved.err.stripLineEnd +:
          troubleshootingAfter(resolved.err)).mkString("\n"),
        resolved.exit,
      )
    resolvedAfterMarker(resolved.text)

  /** Both steps at once, for a mount that no session's reap counts: the share self-test's scratch
    * workspace (SelfTestShare). Returns the mountpoint to bind. */
  def ensureKoAgentFsMounted(
    podman: String,
    os: Os,
    workspaceId: String,
    backing: String,
    sandboxContainer: String,
  ): String =
    val expected = bundledKoAgentFsSourceId()
    val checks = koAgentFsChecks(podman, os, expected)
    val prepared = prepareKoAgentFs(podman, os, workspaceId, expected, checks)
    val noRules = FileRules.ruleFileText(Vector.empty, Vector("/"))
    mountKoAgentFs(podman, os, prepared, workspaceId, backing, sandboxContainer, noRules)
    prepared.mountpoint
