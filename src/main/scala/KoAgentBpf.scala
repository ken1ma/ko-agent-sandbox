// The BPF cgroup-LSM backend of ko-agent-fs/bpf/doc/architecture.md, as the launcher drives it on the podman
// machines:
// - the build and install of the backend's binaries (ko-agent-fs/bpf/);
// - the capability probe;
// - the launch's steps 1 to 3: the attach cgroup, the controller, the read-back and the proof ("Lifecycle");
// - the teardown, and the reconcile at every launcher start;
// - the labels and the launch lock, by which the launcher refuses a launch beside a live session of the
//   other backend or socket setting ("The hooks", `file_receive`).
//
// The FUSE backend's module, KoAgentFs.scala, is the model: this file uses the same install directory, the same
// `podman machine ssh` channel and the same base64 transport for user-controlled values.

package agentsandbox.launcher

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.util.Base64
import scala.jdk.CollectionConverters.*
import scala.util.Using

import CommandLine.WorkspaceSettings
import HostCommands.*
import KoAgentFs.{koAgentFsScriptCommand, KoAgentFsBinary, KoAgentFsInstallDir}
import LauncherImages.{bundleIndex, bundleResource, bundleSourceId, KoAgentBpfBuildImage, KoAgentBpfImage}

object KoAgentBpf:

  /** Where the backend is installed, relative to the podman machine user's home, beside the FUSE backend. */
  val InstallDir = s"$KoAgentFsInstallDir/bpf"

  /** Where the sessions' links and programs are pinned, and where the preloaded set is pinned ("Lifecycle"). */
  val PinRoot = "/sys/fs/bpf/ko-agent-bpf"
  val PreloadedPinDir = s"$PinRoot/preloaded"

  /** A session's pin directory. bpffs refuses a name holding a `.` (`EPERM` at the lookup), and a
    * container name carries the workspace directory's name. The dot therefore becomes `_` here and in
    * the controller's reconcile (`pin_name`); the session's record, cgroup and unit keep the name. */
  def pinDir(session: String): String = s"$PinRoot/${session.replace('.', '_')}"

  /** The eight hooks of every session, and the ninth under `unix-socket` ("The hooks"). */
  val Hooks: Vector[String] = Vector(
    "file_open", "inode_create", "inode_mknod", "inode_symlink", "inode_link", "inode_rename", "inode_unlink",
    "inode_setattr",
  )
  val ReceiveHook = "file_receive"
  def hooks(unixSocket: Boolean): Vector[String] = if unixSocket then Hooks :+ ReceiveHook else Hooks

  /** Why the backend cannot serve a session on this host or under this nesting mode, or None. The first version
    * serves the podman machines under `--nesting=none` alone (doc/TODO.md, "The BPF backend's later versions"):
    * - native Linux has no machine;
    * - the other nesting modes keep podman's default profile, under which a session mounts and creates user
    *   namespaces, routes the hooks do not judge yet ("Mounts"). */
  def placementRefusal(settings: WorkspaceSettings, os: Os, nesting: String): Option[String] =
    val reason =
      if !settings.bpf then None
      else if os == Os.Linux then Some("runs only on the podman machines of macOS and Windows")
      else if nesting != CommandLine.DefaultNestingMode then
        Some(
          s"needs --nesting=none; under --nesting=$nesting the session can mount and create user namespaces, " +
            "which the BPF backend does not check yet",
        )
      else None
    reason.map(why =>
      s"error: --workspace=${settings.spelled} $why. " +
        fuseRemedy(settings, os),
    )

  /** Where the backend cannot serve a session: the same mode under the FUSE backend. The command line's parts replace
    * the options file's, so the options file serves only a command line that states neither part. */
  def fuseRemedy(settings: WorkspaceSettings, os: Os): String = fuseAdvice(settings, os).capitalize

  private def fuseAdvice(settings: WorkspaceSettings, os: Os): String =
    s"launch with ${settingsOption(settings.mode, "fuse", unixSocket = false)} in place of any --workspace on the " +
      "command line, or put that option in the options file when the command line states no backend or socket " +
      s"setting.${fuseOnWsl(os, settings.mode)}"

  /** The caution beside a live FUSE alternative on Windows: on a WSL podman machine under systemd, a container does
    * not see the FUSE backend's mount, so a live session works in the empty mountpoint (ko-agent-fs/fuse/doc/TODO.md,
    * "ko-agent-fs-fuse's mount, unseen by containers on a WSL podman machine under systemd"). A read-only FUSE
    * session binds the workspace directly, and the Hyper-V podman machine is not measured. */
  private def fuseOnWsl(
    os: Os,
    mode: String,
    instead: String = "fix what keeps the BPF backend from the session",
  ): String =
    if os != Os.Windows || mode != CommandLine.DefaultWorkspaceMode then ""
    else
      " On a WSL podman machine under systemd, where `podman machine ssh uname -r` contains WSL and " +
        "`podman machine ssh cat /proc/1/comm` prints systemd, a live FUSE session works in an empty directory of " +
        s"the machine instead of the workspace; there, $instead."

  /** The `--workspace` option for `mode`, `backend` and a socket setting. The option always states the socket setting:
    * it replaces a command line's `--workspace`, and a socket setting it left out would come from the options file
    * (CommandLine.WorkspaceValue.over). */
  private def settingsOption(mode: String, backend: String, unixSocket: Boolean): String =
    val socket = if unixSocket then CommandLine.UnixSocketValue else CommandLine.NoUnixSocketValue
    s"--workspace=$mode,$backend,$socket"

  /** What a podman machine without the backend still starts, after the build's error below. */
  private def fuseMeanwhile(os: Os): String =
    "Without this launcher's backend, a live session starts only with --workspace=fuse, and a read-only session " +
      s"runs under only podman's read-only bind.${fuseOnWsl(os, CommandLine.DefaultWorkspaceMode)}"

  /**
   * The option of `--build` and `--self-test` by which the user accepts a podman machine without the BPF backend, for
   * one run. Without it, a build that cannot build or install the backend fails, and the self-test fails without an
   * installed backend: `bpf` is the default backend, and a run that left it out unasked would report success for a
   * machine whose default launches are refused.
   */
  val NoBpfOption = "--no-bpf"

  /** The share types the suites measured. Any other share type refuses the launch ("The launcher's side"). */
  val MeasuredShareTypes: Set[String] = Set("virtiofs", "9p")

  // ---------------------------------------------------------------------------
  // Labels: what every sandbox container says about itself, for the next launch's comparison
  // ---------------------------------------------------------------------------

  /** The workspace settings, in WorkspaceSettings.spelled's spelling. */
  val SettingsLabel = "ko-agent-sandbox.workspace"
  /** The persistent volume the container mounts. */
  val VolumeLabel = "ko-agent-sandbox.volume"
  /** The raw mounts: the workspace tree and a linked worktree's main gitdir, each as `identity:base64(path)`
    * and separated by spaces. The identity is `stat -c %d:%i` in the podman machine (identScript). */
  val MountsLabel = "ko-agent-sandbox.raw-mounts"
  /** The attach cgroup's path in the podman machine, for the reconcile. A FUSE backend session has no such label. */
  val CgroupLabel = "ko-agent-sandbox.bpf-cgroup"

  final case class RawMount(path: String, identity: String):
    def encoded: String = s"$identity:${Base64.getEncoder.encodeToString(path.getBytes(StandardCharsets.UTF_8))}"

  object RawMount:
    def decode(entry: String): Option[RawMount] =
      entry.split(":", 3) match
        case Array(dev, ino, path) =>
          try Some(RawMount(String(Base64.getDecoder.decode(path), StandardCharsets.UTF_8), s"$dev:$ino"))
          catch case _: IllegalArgumentException => None
        case _ => None

  def labelArguments(
    settings: WorkspaceSettings,
    volume: String,
    mounts: Vector[RawMount],
    cgroup: Option[String],
  ): Vector[String] =
    Vector(
      s"--label=$SettingsLabel=${settings.spelled}",
      s"--label=$VolumeLabel=$volume",
      s"--label=$MountsLabel=${mounts.map(_.encoded).mkString(" ")}",
    ) ++ cgroup.map(path => s"--label=$CgroupLabel=$path")

  /** What a listed sandbox container says of itself. `settings` is None for a container of a launcher
    * that predates the labels; refusalBeside says when a launch is refused beside such a container. */
  final case class LiveSession(
    name: String,
    settings: Option[WorkspaceSettings],
    volume: String,
    mounts: Vector[RawMount],
    cgroup: Option[String],
  )

  /**
   * The inspect format that reads the four labels, one per line. The format is a host argument, so it
   * is free of double quotes (LauncherImages.labelTemplate).
   */
  val LabelsFormat: String =
    Vector(SettingsLabel, VolumeLabel, MountsLabel, CgroupLabel)
      .map(LauncherImages.labelTemplate).mkString("{{println}}")

  /** A container's labels out of its LabelsFormat answer. */
  def liveSessionOf(name: String, inspected: String): LiveSession =
    val lines = inspected.linesIterator.toVector.padTo(4, "")
    LiveSession(
      name,
      Option(lines(0)).filter(_.nonEmpty).flatMap(CommandLine.parseWorkspace(_).toOption).map(_.settings),
      lines(1),
      lines(2).split(" ").toVector.filter(_.nonEmpty).flatMap(RawMount.decode),
      Option(lines(3)).filter(_.nonEmpty),
    )

  /**
   * Why this launch is refused beside the live sessions, or None ("The hooks", `file_receive`).
   * `reread` gives identLine's answer for each recorded path in the podman machine now, or None where it gave none.
   * - A live session under another backend or socket setting refuses the launch when the two sessions
   *   share. Two sessions share when their volumes are equal, when a raw mount of each has the same
   *   identity, or when a path of one is the other's path or lies below it.
   * - Such a session also refuses the launch when its recorded path no longer names its recorded
   *   identity. A host rename happened in between, and the paths cannot be compared. A path that the
   *   machine could not inspect shows no rename, so its refusal gives stat's error instead.
   * - A container without the labels belongs to an earlier launcher, which ran the FUSE backend and no
   *   socket setting, and whose volume and mounts are unknown. A launch under any other backend or
   *   setting is refused beside such a container. A FUSE backend launch equals the container's settings
   *   and need not consider it.
   */
  def refusalBeside(
    os: Os,
    mine: WorkspaceSettings,
    nesting: String,
    myVolume: String,
    myMounts: Vector[RawMount],
    live: Vector[LiveSession],
    reread: String => Option[String],
  ): Option[String] =
    def beneath(above: String, below: String): Boolean =
      below == above || below.startsWith(above.stripSuffix("/") + "/")
    def shares(other: LiveSession): Boolean =
      other.volume == myVolume ||
        other.mounts.exists(theirs => myMounts.exists(_.identity == theirs.identity)) ||
        other.mounts.exists(theirs =>
          myMounts.exists(ours => beneath(theirs.path, ours.path) || beneath(ours.path, theirs.path)),
        )
    // The BPF backend serves only --nesting=none (placementRefusal), so its alternative names that mode too.
    def sameAs(backend: String, unixSocket: Boolean): String =
      val nestingOption =
        if backend == "bpf" && nesting != CommandLine.DefaultNestingMode then " --nesting=none" else ""
      s"End that session first, or launch with ${settingsOption(mine.mode, backend, unixSocket)}$nestingOption." +
        (if backend == "fuse" then fuseOnWsl(os, mine.mode, "end that session instead") else "")
    live.iterator.map { other =>
      other.settings match
        case None if mine.bpf || mine.unixSocket =>
          Some(
            s"error: ${other.name} is a live session of an earlier launcher, which ran the FUSE backend and " +
              "recorded no labels, so this launch cannot tell whether that session shares this workspace's volume " +
              s"or tree. ${sameAs("fuse", unixSocket = false)}",
          )
        case None => None
        case Some(theirs) =>
          val differs = theirs.backend != mine.backend || theirs.unixSocket != mine.unixSocket
          val unread = other.mounts.iterator
            .flatMap(mount => reread(mount.path).flatMap(identityError).map(mount.path -> _))
            .nextOption()
          val renamed = other.mounts.filter(mount => !reread(mount.path).contains(mount.identity))
          if differs && unread.nonEmpty then
            unread.map: (path, error) =>
              s"error: the podman machine could not inspect $path, which ${other.name} mounts, so this launch cannot " +
                s"tell whether that session shares this workspace's tree:\n${error.strip}\nFix what the error names, " +
                "then launch again."
          else if renamed.nonEmpty && differs then
            Some(
              s"error: ${other.name} runs under --workspace=${theirs.spelled}, and its recorded path " +
                s"${renamed.head.path} no longer names the directory it was launched on, so this launch cannot " +
                s"tell whether that session shares this workspace's tree. ${sameAs(theirs.backend, theirs.unixSocket)}",
            )
          else if differs && shares(other) then
            Some(
              s"error: ${other.name} runs under --workspace=${theirs.spelled} and shares this workspace's volume or " +
                s"tree; a session under --workspace=${mine.spelled} beside it would apply another policy to " +
                s"the shared files. ${sameAs(theirs.backend, theirs.unixSocket)}",
            )
          else None
    }.collectFirst { case Some(reason) => reason }

  // ---------------------------------------------------------------------------
  // Build and install
  // ---------------------------------------------------------------------------

  /** The bundled files the backend is built from: the directory, the classifier and the records header. */
  val SourcePaths: Vector[String] = Vector("ko-agent-fs/bpf/policy.bpf.c", "ko-agent-fs/policy/include/records.h")
  val SourceDir = "ko-agent-fs/bpf"

  /** The backend's source id out of an unpacked context, over exactly what the Containerfile copies. */
  def sourceId(context: Path): String =
    val dir = context.resolve(SourceDir)
    val own = Using.resource(Files.list(dir))(_.iterator().asScala.toVector)
      .filter(Files.isRegularFile(_))
      .map(file => s"$SourceDir/${file.getFileName}" -> Files.readAllBytes(file))
    val shared = SourcePaths.map(path => path -> Files.readAllBytes(context.resolve(path)))
    bundleSourceId(own ++ shared)

  /** The same id out of the jar, for a launch's check of the installation. The id covers the directory's own
    * files, not `test/host/`, the classifier's host build that the self-test image compiles; the self-test's
    * id covers that build. */
  def bundledSourceId(): String =
    val own = bundleIndex()
      .filter(entry => entry.startsWith(s"$SourceDir/") && !entry.drop(SourceDir.length + 1).contains('/'))
      .map(entry => entry -> bundleResource(entry))
    bundleSourceId(own ++ SourcePaths.map(path => path -> bundleResource(path)))

  /** The build from the unpacked bundle's ko-agent-fs/ (ko-agent-fs/bpf/Containerfile explains why): the compile
    * stage under its cache tag, then the image that the install extracts. `kernel` is the podman machine's kernel
    * release. */
  def buildCommands(podman: String, kernel: String, sourceId: String): Vector[Vector[String]] =
    Vector(
      Vector(
        podman, "build", ImageBuilds.NoRegistryLookup, "--target", "build",
        "--build-arg", s"BUILD_KERNEL=$kernel", "--build-arg", s"KO_AGENT_BPF_SOURCE_ID=$sourceId",
        "-f", s"$SourceDir/Containerfile", "-t", KoAgentBpfBuildImage, "ko-agent-fs",
      ),
      Vector(
        podman, "build", ImageBuilds.NoRegistryLookup,
        "--build-arg", s"BUILD_KERNEL=$kernel", "--build-arg", s"KO_AGENT_BPF_SOURCE_ID=$sourceId",
        "-f", s"$SourceDir/Containerfile", "-t", KoAgentBpfImage, "ko-agent-fs",
      ),
    )

  /** `podman info`'s kernel, which is the podman machine's kernel, since the server answers. */
  def machineKernel(podman: String): String =
    val answered = run(podman, "info", "--format", "{{.Host.Kernel}}")
    if !answered.ok || answered.text.trim.isEmpty then
      fail(stepFailure("podman info did not answer the podman machine's kernel release", answered.err))
    answered.text.trim

  /** The pseudo filesystems that the controller and the read-back need, mounted where the podman machine does not
    * mount them. The WSL machine mounts neither ("Environment evidence"). The command tries both mounts and fails
    * when either fails, so the facts keep a failed mount's error. */
  val MountPseudoFilesystems: String =
    """sudo -n sh -c 'failed=0
      |  findmnt -n /sys/kernel/security >/dev/null || mount -t securityfs securityfs /sys/kernel/security || failed=1
      |  findmnt -n /sys/fs/bpf >/dev/null || mount -t bpf bpf /sys/fs/bpf || failed=1
      |  exit $failed'""".stripMargin

  /**
   * The install, in the podman machine:
   * - the image's /out goes into the install directory, and the script checks the source id;
   * - the script records the installed object's tags under the running kernel ("Lifecycle", 3);
   * - the script writes a new `install-id`, so the launch script's proof marker (launchScript) names the install that
   *   it proved: reinstalling the same object on the same kernel writes the same `tags.txt`;
   * - the script prepares the preloaded set afresh, since the set of an earlier build fails the tag
   *   check.
   */
  def installScript(sourceId: String): String =
    withScriptPath(
      s"""set -eu
         |dir="$$HOME/$InstallDir"
         |mkdir -p "$$dir"
         |podman create --replace --name ko-agent-bpf-extract $KoAgentBpfImage >/dev/null
         |podman cp ko-agent-bpf-extract:/out/. "$$dir/"
         |podman rm ko-agent-bpf-extract >/dev/null
         |installed="$$(cat "$$dir/source-id")"
         |if [ "$$installed" != "$sourceId" ]; then
         |  echo "the extracted backend reports source $$installed, expected $sourceId" >&2
         |  exit 1
         |fi
         |$MountPseudoFilesystems
         |sudo -n "$$dir/readback" tags policy.bpf.o "$$dir/tags.txt"
         |cat /proc/sys/kernel/random/uuid > "$$dir/install-id"
         |sudo -n "$$dir/controller" unpin $PreloadedPinDir >/dev/null 2>&1 || true
         |sudo -n "$$dir/controller" preload $PreloadedPinDir
         |cat "$$dir/clang-version.txt" "$$dir/build-kernel.txt" "$$dir/objects.sha256\"""".stripMargin,
    )

  def installedLine(installOutput: String): String =
    val lines = installOutput.linesIterator.toVector
    val tags = lines.find(_.startsWith("tags ")).map(line => field("programs", line).getOrElse("?")).getOrElse("?")
    val preloaded =
      lines.find(_.startsWith("preloaded ")).map(line => field("load_ms", line).getOrElse("?")).getOrElse("?")
    s"BPF backend installed: $tags programs verified; a program set for the next launch loaded in ${preloaded}ms"

  /** Installs the freshly built backend into the podman machine and preloads a program set. Linux has no machine
    * and has only the FUSE backend (doc/TODO.md, "The BPF backend's later versions"), so no caller calls this method
    * on Linux. */
  def installKoAgentBpf(podman: String, os: Os, sourceId: String): Either[String, Unit] =
    val command = koAgentFsScriptCommand(podman, os, installScript(sourceId))
    announceScript("installing the BPF backend in the podman machine")
    val installed = run(command*)
    if !installed.ok then Left(s"install failed:\n${installed.err.trim}")
    else
      System.err.println(installedLine(installed.text))
      removeRetiredUnit(podman, os)
      Right(())

  // ---------------------------------------------------------------------------
  // The boot unit of the builds a839d14 and ee8793c
  //
  // doc/TODO.md says when this code goes ("The retired boot unit's removal").
  // ---------------------------------------------------------------------------

  /** The unit those builds installed with the user's consent. The unit runs `controller prepare-spare`,
    * a command the controller lacks, so the unit fails at every podman machine boot. */
  val RetiredUnit = "ko-agent-bpf-spare.service"
  val RetiredUnitPath = s"/etc/systemd/system/$RetiredUnit"
  /** The SHA-256 of the unit's text as those builds wrote it, the podman machine user's home as `@HOME@`. */
  val RetiredUnitSha256 = "3eed605caf1ee3b8789331c809b715be3d350415194f09487830cba730b8df88"

  /** Disables and deletes the unit while its text is the one those builds wrote, which makes the unit the
    * launcher's own file. A unit with changed text is not the launcher's to remove (SECURITY.md, "Silent
    * changes to what you own"). The script prints `removed`, `failed` or `changed`, and nothing where
    * there is no unit. */
  def retiredUnitScript(path: String = RetiredUnitPath): String =
    s"""set -u
       |[ -e $path ] || exit 0
       |if [ "$$(sed "s|$$HOME|@HOME@|g" $path | sha256sum | cut -d' ' -f1)" != $RetiredUnitSha256 ]; then
       |  echo changed; exit 0
       |fi
       |sudo -n systemctl disable --now $RetiredUnit >/dev/null 2>&1 && sudo -n rm -f $path \\
       |  && sudo -n systemctl daemon-reload && echo removed || echo failed""".stripMargin

  def removeRetiredUnit(podman: String, os: Os): Unit =
    val removal = s"podman machine ssh 'sudo systemctl disable --now $RetiredUnit && sudo rm $RetiredUnitPath'"
    val answered = run(koAgentFsScriptCommand(podman, os, retiredUnitScript())*)
    if !answered.ok then
      warn(s"checking the podman machine for $RetiredUnitPath failed: ${answered.err.trim}")
    else answered.text.trim match
      case "removed" =>
        System.err.println(
          s"removed the podman machine's $RetiredUnitPath, which an earlier --build installed: it runs a controller " +
            "command this build no longer has",
        )
      case "changed" =>
        System.err.println(
          s"note: the podman machine's $RetiredUnitPath differs from what an earlier --build wrote, so it is " +
            s"left in place; it fails at every boot. To remove it: $removal",
        )
      case "" => ()
      case _ => warn(s"removing the podman machine's $RetiredUnitPath failed. To remove it: $removal")

  // ---------------------------------------------------------------------------
  // The capability probe, at every launch
  // ---------------------------------------------------------------------------

  /** What the probe reads in the podman machine, one `key=value` line each (parseFacts). */
  def checksScript(backing: String): String =
    withScriptPath(
      s"""set -u
         |${assigningCommand("backing", backing)}
         |dir="$$HOME/$InstallDir"
         |echo "home=$$HOME"
         |echo "uid=$$(id -u)"
         |echo "kernel=$$(uname -r)"
         |echo "manager=$$(podman info --format '{{.Host.CgroupManager}}' 2>/dev/null || echo unknown)"
         |echo "cgroup2=$$(stat -f -c %T /sys/fs/cgroup 2>/dev/null || echo none)"
         |echo "user_manager=$$(systemctl --user is-system-running 2>/dev/null || echo none)"
         |if sudo -n true 2>/dev/null; then echo sudo=1; else echo sudo=0; fi
         |if mount_error="$$($MountPseudoFilesystems 2>&1)"
         |then echo mounted=1; else echo mounted=0; ${oneLineCommand("mount_error=", "\"$mount_error\"")}; fi
         |echo "lsm=$$(sudo -n cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)"
         |if [ -r /sys/kernel/btf/vmlinux ]; then echo btf=1; else echo btf=0; fi
         |echo "share_type=$$(findmnt -n -o FSTYPE -T "$$backing" 2>/dev/null || echo unknown)"
         |echo "installed_source=$$(cat "$$dir/source-id" 2>/dev/null || echo none)"
         |if [ -x "$$dir/controller" ] && [ -x "$$dir/readback" ] && [ -x "$$dir/fixture" ] \\
         |    && [ -r "$$dir/policy.bpf.o" ] && [ -r "$$dir/tags.txt" ]; then echo binaries=1; else echo binaries=0; fi
         |echo "tags_kernel=$$(sed -n 's/^kernel=\\([^ ]*\\).*/\\1/p' "$$dir/tags.txt" 2>/dev/null)"
         |if fs_version="$$(${KoAgentFs.installedFsBinary} --version 2>&1)"; then
         |  ${oneLineCommand("fs_version=", "\"$fs_version\"")}
         |else
         |  echo "fs_version_status=$$?"
         |  ${oneLineCommand("fs_version_failed=", "\"$fs_version\"")}
         |fi""".stripMargin,
    )

  /** The probe's answer. */
  final case class Facts(values: Map[String, String]):
    def apply(key: String): String = values.getOrElse(key, "")
    def home: String = apply("home")
    def uid: String = apply("uid")
    def manager: String = apply("manager")
    def shareType: String = apply("share_type")

  def parseFacts(text: String): Facts =
    Facts(text.linesIterator.flatMap { line =>
      line.indexOf('=') match
        case -1 => None
        case at => Some(line.take(at) -> line.drop(at + 1).trim)
    }.toMap)

  /** The upgrade that brings the podman machine's kernel forward, per provider, which the machine's kernel release
    * `kernel` tells on Windows: the WSL provider's kernel is WSL's and ends in `-microsoft-standard-WSL2`, which
    * `wsl --update` replaces and the machine's `dnf upgrade` does not; the Hyper-V provider's is the machine OS's. */
  def upgradeRemedy(os: Os, kernel: String): String =
    if os == Os.Windows && kernel.contains("WSL") then WslUpgrade
    else if os == Os.Windows && kernel.isEmpty then
      s"on the WSL provider, ${Wsl.UpdateCommands}; on Hyper-V, `$MachineOsUpgrade`"
    else s"upgrade the podman machine's OS: `$MachineOsUpgrade`"

  val WslUpgrade = s"update WSL, whose kernel the podman machine runs: ${Wsl.UpdateCommands}"

  /** The upgrade on every provider but WSL's, which has no `podman machine os`. */
  val MachineOsUpgrade = "podman machine os upgrade --restart"

  /**
   * What the podman machine lacks for the backend, each with what to do, or nothing. `bpfSourceId` and
   * `fsSourceId` name this launcher's bundled builds, which the installed backend and the guard must
   * match.
   */
  def requirementFailures(facts: Facts, os: Os, bpfSourceId: String, fsSourceId: String): Vector[String] =
    val manager = facts("user_manager")
    val managerState = if Set("", "none").contains(manager) then "does not answer" else s"is $manager"
    val managerRemedy =
      if Set("initializing", "starting").contains(manager) then "launch again once it has started"
      else "restart the podman machine with `podman machine stop`, then `podman machine start`"
    // The BPF backend is installed from this build when both hold. Otherwise the install's line names --build, and the
    // tags' kernel says nothing more.
    val installed = facts("binaries") == "1" && facts("installed_source") == bpfSourceId
    val tagsKernel = facts("tags_kernel")
    val checks: Vector[(Boolean, String)] = kernelChecks(facts, os) ++ Vector(
      (
        Set("running", "degraded").contains(manager),
        s"the podman machine user's systemd manager $managerState, and the BPF backend makes the attach cgroup under " +
          s"it; $managerRemedy",
      ),
      (
        MeasuredShareTypes.contains(facts.shareType),
        s"the workspace's share is ${facts.shareType}, not one the policy was measured on " +
          s"(${MeasuredShareTypes.mkString(", ")})",
      ),
      (installed, "the BPF backend is not installed from this launcher's build; run --build"),
      (
        !installed || tagsKernel == facts("kernel"),
        if tagsKernel.isEmpty then "the installed policy's tags name no kernel; run --build"
        else
          s"the installed policy's tags were recorded under kernel $tagsKernel, the podman machine runs " +
            s"${facts("kernel")}; run --build",
      ),
      fsVersionCheck(facts, fsSourceId),
    )
    checks.collect { case (false, reason) => reason }

  /** The requirement on the installed ko-agent-fs, whose guard compiles the policy's records. A run that failed says
    * nothing of the build, so it names its own failure. */
  private def fsVersionCheck(facts: Facts, fsSourceId: String): (Boolean, String) =
    val reported = KoAgentFs.koAgentFsReportedSourceId(facts("fs_version"))
    if facts.values.contains("fs_version_status") then
      val output = Option(facts("fs_version_failed")).filter(_.nonEmpty).fold("")(printed => s" ($printed)")
      (false, s"ko-agent-fs --version exited with status ${facts("fs_version_status")}$output; run --build if the " +
        "program is missing, otherwise fix that error")
    else
      (reported.contains(fsSourceId), "the installed ko-agent-fs, whose guard compiles the policy's records, is not " +
        s"this launcher's build (${facts("fs_version")}); run --build")

  /** The podman machine's own prerequisites, which the build needs as a launch does.
    * - The probe mounts bpffs and securityfs and reads the LSM list through `sudo -n`, so a failed `sudo -n` fails
    *   both readings too; only the sudo line then names the cause.
    * - A failed mount of securityfs leaves the LSM list unread, and only the mount line then names the cause. */
  private def kernelChecks(facts: Facts, os: Os): Vector[(Boolean, String)] =
    val remedy = upgradeRemedy(os, facts("kernel"))
    val sudo = facts("sudo") == "1"
    val mounted = facts("mounted") == "1"
    val lsm = facts("lsm")
    val mountError = Option(facts("mount_error")).filter(_.nonEmpty).fold("")(error => s" ($error)")
    Vector(
      (
        sudo,
        "the podman machine's `sudo -n true` fails, and the controller loads the policy as root through it; give the " +
          "machine user passwordless sudo, then check with `podman machine ssh sudo -n true`",
      ),
      (!sudo || mounted, s"the podman machine could not mount bpffs or securityfs$mountError; $remedy"),
      (
        if lsm == "unknown" then !sudo || !mounted else lsm.split(",").contains("bpf"),
        if lsm == "unknown" then
          s"the podman machine could not read /sys/kernel/security/lsm, the kernel's LSM list; $remedy"
        else s"the podman machine's kernel lists no `bpf` LSM (/sys/kernel/security/lsm: $lsm); $remedy",
      ),
      (
        facts("cgroup2") == "cgroup2fs",
        s"the podman machine's /sys/fs/cgroup is ${facts("cgroup2")}, not cgroup v2; $remedy",
      ),
    )

  /**
   * What keeps `--build` from building the backend on this host: the kernel prerequisites and the
   * kernel's BTF, which the compile reads.
   * - On any failure, the build refuses before building anything (buildRefusal), unless NoBpfOption is given.
   * - On none, the build tries the backend after the rest. A failure of the backend's build or install fails the
   *   build once the rest is built and installed (buildFailedError).
   */
  def buildFailures(facts: Facts, os: Os): Vector[String] =
    val noBtf = "the podman machine's kernel has no BTF (/sys/kernel/btf/vmlinux), which the policy is compiled " +
      s"against; ${upgradeRemedy(os, facts("kernel"))}"
    (kernelChecks(facts, os) :+ (facts("btf") == "1", noBtf)).collect {
      case (false, reason) => reason
    }

  private val WithoutBpf =
    s"To build the rest without the BPF backend, run --build $NoBpfOption."

  /** The build's refusal on a podman machine that fails buildFailures. */
  def buildRefusal(failures: Vector[String]): String =
    val heading = "error: the BPF backend, which launches use by default, cannot be built on this host:"
    ((heading +: failures.map(reason => s"  - $reason")) :+
      s"Resolve these and run --build again. $WithoutBpf").mkString("\n")

  /** The build's error when the backend's build or install failed on a podman machine that passed the checks. */
  def buildFailedError(reason: String, os: Os, kernel: String): String =
    s"""error: the BPF backend could not be built on this host; the rest of the build is complete.
       |The backend's ${reason.strip}
       |An error from the compiler or the BPF verifier points to a podman machine kernel without a BPF feature the
       |policy uses, which kernels 6.18 and 7.2 have: ${upgradeRemedy(os, kernel)}. Otherwise, fix the error and
       |run --build again.
       |${fuseMeanwhile(os)} $WithoutBpf""".stripMargin

  /** The build's note under NoBpfOption, which leaves the backend out. */
  def noBpfNote(os: Os): String =
    s"note: $NoBpfOption: this build skips the BPF backend. A live session under the default backend, bpf, starts " +
      "only if a --build of this launcher installed that backend; a session with --workspace=fuse starts without " +
      s"it.${fuseOnWsl(os, CommandLine.DefaultWorkspaceMode)}"

  // ---------------------------------------------------------------------------
  // The launch: steps 1 to 3, in one script in the podman machine
  // ---------------------------------------------------------------------------

  /** The attach cgroup's names for a session under each manager ("Lifecycle", 1). */
  def holdUnit(session: String): String = s"ko-agent-bpf-hold-$session"
  def slice(session: String): String = s"ko-agent-bpf-$session.slice"
  def cgroupfsParent(uid: String, session: String): String =
    s"/user.slice/user-$uid.slice/user@$uid.service/app.slice/ko-agent-bpf-$session"

  /** `--cgroup-parent`'s value: the slice's name under systemd, the absolute path under cgroupfs. */
  def cgroupParent(facts: Facts, session: String): String =
    if facts.manager == "systemd" then slice(session) else cgroupfsParent(facts.uid, session)

  /** The policy's flags: `short-names` on Windows, where the share is NTFS and a generated short name
    * such as `VSCODE~1` is a second name of a guarded entry ("The policy"); `unix-socket` when that
    * setting is on. */
  def policyFlags(settings: WorkspaceSettings, os: Os): String =
    val names = Vector(Option.when(os == Os.Windows)("short-names"), Option.when(settings.unixSocket)("unix-socket"))
      .flatten
    if names.isEmpty then "" else s"--flags ${names.mkString(",")}"

  val StepMarker = "step="
  val IdentMarker = "ident "

  /** The launch script's marker before a step, with the podman machine's clock, so the run's log can say
    * what each step took (machineStepsLogLine). */
  def stepLine(step: String): String = s"""echo "$StepMarker$step at_ms=$$(date +%s%3N)""""

  /**
   * Step 1 of "Lifecycle" as script lines: the session's attach cgroup made under the manager, its path in `$cg`,
   * and its record at `$sess/cgroup`, which the teardown and the reconcile read. The caller's script sets `sess`.
   */
  def attachCgroupStep(facts: Facts, session: String): String =
    val made =
      if facts.manager == "systemd" then
        s"""systemctl --user stop ${holdUnit(session)} >/dev/null 2>&1 || true
           |systemctl --user reset-failed >/dev/null 2>&1 || true
           |systemd-run --user --unit=${holdUnit(session)} --slice=${slice(session)} -q \\
           |  /usr/bin/sleep infinity >/dev/null
           |cg="$$(find /sys/fs/cgroup/user.slice -type d -name ${slice(session)} 2>/dev/null | head -1)"
           |[ -n "$$cg" ] || { echo "the attach slice ${slice(session)} was not created" >&2; exit 1; }""".stripMargin
      else
        s"""cg=/sys/fs/cgroup${cgroupParent(facts, session)}
           |mkdir -p "$$cg\"""".stripMargin
    s"""$made
       |echo "cgroup=$$cg cgroup_id=$$(stat -c %i "$$cg")" > "$$sess/cgroup\"""".stripMargin

  /**
   * Steps 1 to 3 of "Lifecycle" for one session, and the readings the labels need.
   * - The script is fixed text except for the names, which are podman-safe by construction. The
   *   backing path, the fixture root, the rule text and the other sessions' paths travel
   *   base64-encoded.
   * - Each step prints a `step=<name>` line before it runs, so a failure names the step reached.
   * - The fixture's tree is `fixture`, and its markers lie in the directory above it (fixtureRoot), where no rule
   *   entry that `fixture make` lays out can take their names.
   *   - A directory holding a `.git` holds the earlier layout, which laid the tree out in the directory itself, its
   *     `.git` included; the script empties it first, `.git` last, so an interrupted cleanup is taken up again. The
   *     current layout keeps `.git` inside `tree`.
   *   - A missing tree, as an interrupted removal leaves, invalidates both markers, so the script lays the tree out
   *     and proves it again.
   * - A mismatch in the proof ends the script with status 4 after `rm` of the stamp FixtureStamp, so the next launch
   *   lays the fixture out again ("Lifecycle", 3).
   * - The proof's fixture part runs on the first launch after a boot, after `--build`, after a change of the rules or
   *   of the hooks' settings, and after a failed proof. Otherwise the marker ProofMarker holds the passed proof's
   *   installed tags and install id, stamp, settings and boot id, and the script prints ProofSkippedLine. A boot id
   *   or an install id that cannot be read proves every launch; each value is read on its own, since `sh` in the
   *   podman machine runs a command substitution under `set -e` and would end a joint read at its first failure.
   *   - The script removes the marker before the attach and writes it once the proof passed or was skipped, so a
   *     failure at any step between, the read-back's included, leaves no marker.
   *   - The read-back runs at every launch. "Lifecycle", 3, has why and what a skipped proof leaves uncaught.
   * - The caller holds the launch lock across this script and its `podman create`. Otherwise the
   *   reconcile of another launcher, under the same lock, would take the session's record without its
   *   container for an orphan's ("Lifecycle", 7).
   * - The file rules the guard resolved follow FileRules.ResolvedMarker.
   * - The identities of `backing`, the gitdir bind and the other sessions' recorded paths follow
   *   IdentMarker, each as `stat -c %d:%i` or `gone`.
   * - Once the proof passed, PlacementWatcher waits in the background for the session's container,
   *   whose name is `session`, and reports at `placement` (placementVerdict).
   */
  def launchScript(
    session: String,
    settings: WorkspaceSettings,
    facts: Facts,
    backing: String,
    fixture: String,
    placement: String,
    fileRules: String,
    volume: String,
    gitdirSource: Option[String],
    otherPaths: Vector[String],
    fsSourceId: String,
    bpfSourceId: String,
    os: Os,
  ): String =
    val noRoot = settings.readOnly
    val hookList = hooks(settings.unixSocket).mkString(" ")
    val flags = policyFlags(settings, os)
    val noRootFlag = if noRoot then "--no-root" else ""
    val proofFlags = Vector(Option.when(settings.unixSocket)("--unix-socket"), Option.when(noRoot)("--no-root"))
      .flatten.mkString(" ")
    val recordsOption = if noRoot then "" else "--records \"$sess/records.bin\""
    // A read-only session's proof expects every write refused, whatever the rules, so an empty rule
    // file lays out the fixture's fixed entries alone.
    val proofRules = if noRoot then "\"$sess/proof-rules\"" else "\"$sess/records.bin\""
    val parent = cgroupParent(facts, session)
    val proofStep =
      if facts.manager == "systemd" then
        s"""systemd-run --user --scope --slice=$parent -q "$$dir/fixture" run "$$fixture" $proofRules $proofFlags"""
      else
        s"""mkdir -p "$$cg/proof"
           |systemd-run --user --scope -q "$$dir/fixture" join "$$cg/proof" \\
           |  "$$dir/fixture" run "$$fixture" $proofRules $proofFlags
           |rmdir "$$cg/proof" 2>/dev/null || true""".stripMargin
    val identities = (Vector(backing) ++ gitdirSource ++ otherPaths).map(identLine)
    // What the proof judges besides the installed tags and the stamp's rules: the hooks and the expectations they set.
    val proofKey = s"$hookList $flags $proofFlags"
    val proofFailedLine = "the proof fixture found a mismatch or did not run; report the lines above"
    withScriptPath(
      s"""set -eu
         |dir="$$HOME/$InstallDir"
         |sess="$$dir/sessions/$session"
         |${assigningCommand("backing", backing)}
         |${assigningCommand("fixture", fixture)}
         |marks="$$(dirname "$$fixture")"
         |if [ -d "$$marks/.git" ]; then
         |  find "$$marks" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
         |  rm -rf "$$marks/.git"
         |fi
         |[ -d "$$fixture" ] || rm -rf "$$marks/$FixtureStamp" "$$marks/$ProofMarker"
         |mkdir -p "$$sess" "$$fixture"
         |${stepLine("checks")}
         |${versionCheck(KoAgentFs.installedFsBinary, "ko-agent-fs", fsSourceId, StaleKoAgentFs)}
         |[ "$$(cat "$$dir/source-id" 2>/dev/null || true)" = "$bpfSourceId" ] \\
         |  || { echo "the installed BPF backend is not this launcher's build; run --build" >&2; exit 1; }
         |podman volume exists $volume >/dev/null 2>&1 || podman volume create $volume >/dev/null
         |volmp="$$(podman volume inspect --format '{{.Mountpoint}}' $volume)"
         |${stepLine("records")}
         |${printingCommand(fileRules)} > "$$sess/rules"
         |${if noRoot then ": > \"$sess/resolved\"; : > \"$sess/proof-rules\""
         else "\"$HOME/" + KoAgentFsBinary + "\" --source \"$backing\" --resolve --file-rules \"$sess/rules\" " +
           "--bpf-records \"$sess/records.bin\" > \"$sess/resolved\""}
         |${stepLine("fixture")}
         |stamp="$$({ echo $bpfSourceId; cat "$$sess/rules" $proofRules 2>/dev/null; } | sha256sum | cut -d' ' -f1)"
         |if [ "$$(cat "$$marks/$FixtureStamp" 2>/dev/null || true)" != "$$stamp" ]; then
         |  rm -rf "$$marks/$FixtureStamp"
         |  find "$$fixture" -mindepth 1 -delete
         |  "$$dir/fixture" make "$$fixture" $proofRules >/dev/null
         |  printf %s "$$stamp" > "$$marks/$FixtureStamp"
         |fi
         |boot="$$(cat $BootIdFile 2>/dev/null || true)"
         |installed="$$(cat "$$dir/install-id" 2>/dev/null || true)"
         |tags="$$(cat "$$dir/tags.txt")"
         |proved="$$(printf '%s\\n' "$$tags" "$$installed" "$$stamp $proofKey" | sha256sum)"
         |proved="$${proved%% *} $$boot"
         |earlier="$$(cat "$$marks/$ProofMarker" 2>/dev/null || true)"
         |rm -rf "$$marks/$ProofMarker"
         |${stepLine("cgroup")}
         |${attachCgroupStep(facts, session)}
         |echo "cgroup path=$$cg id=$$(stat -c %i "$$cg") parent=$parent"
         |${stepLine("attach")}
         |pins=${pinDir(session)}
         |preloaded=""
         |if sudo -n "$$dir/readback" check-preloaded $PreloadedPinDir --tags "$$dir/tags.txt" \\
         |    ${hooks(true).mkString(" ")} 2>/dev/null | grep -q ' ok=1'; then preloaded="--preloaded $PreloadedPinDir"
         |else sudo -n "$$dir/controller" unpin $PreloadedPinDir >/dev/null 2>&1 || true; fi
         |sudo -n "$$dir/controller" attach "$$cg" "$$pins" $recordsOption --workspace "$$backing" \\
         |  --fixture "$$fixture" --volume "$$volmp" --bind-source "$$backing" $flags $noRootFlag $$preloaded $hookList
         |${stepLine("verify")}
         |sudo -n "$$dir/readback" verify "$$cg" --tags "$$dir/tags.txt" $recordsOption --workspace "$$backing" \\
         |  --fixture "$$fixture" --volume "$$volmp" $flags $noRootFlag $hookList
         |${stepLine("proof")}
         |if [ -n "$$boot" ] && [ -n "$$installed" ] && [ "$$earlier" = "$$proved" ]; then
         |  echo "$ProofSkippedLine"
         |else
         |  proof="$$($proofStep)" || true
         |  printf '%s\\n' "$$proof" | grep -e mismatch -e '^fixture ops' || true
         |  case "$$proof" in
         |    *" mismatches=0 "*) ;;
         |    *) rm -f "$$marks/$FixtureStamp"; echo "$proofFailedLine" >&2; exit 4 ;;
         |  esac
         |fi
         |printf %s "$$proved" > "$$marks/$ProofMarker"
         |${stepLine("placement")}
         |${assigningCommand("placement", placement)}
         |rm -f "$$placement"
         |${printingCommand(PlacementWatcher)} > "$$sess/watch-placement"
         |(nohup sh "$$sess/watch-placement" "$$placement" $session >/dev/null 2>&1 &)
         |if [ -n "$$preloaded" ]; then
         |  (nohup sudo -n "$$dir/controller" preload $PreloadedPinDir >/dev/null 2>&1 &)
         |fi
         |${stepLine("done")}
         |${identities.mkString("\n")}
         |echo "${FileRules.ResolvedMarker}"
         |cat "$$sess/resolved\"""".stripMargin,
    )

  /** How long PlacementWatcher waits for the container to be initialized, in its 0.2s polls. */
  val PlacementPolls = 300

  /**
   * Step 4's check of "Lifecycle". Once the launcher's `podman init` has made the container, the
   * watcher reads the cgroup of the process that `State.Pid` names, `crun` waiting to start the
   * command, as `/proc` gives it.
   * - `podman inspect`'s `State.CgroupPath` stays empty until the container runs (podman's
   *   `cGroupPath`), and `HostConfig.CgroupParent` is the request, not the placement.
   * - The watcher reports and does not judge: placementVerdict decides on the host.
   * - The watcher writes the report aside, then renames it, so the launcher never reads half a report.
   * - Arguments: the report's path and the container's name.
   */
  val PlacementWatcher: String =
    s"""out=$$1 name=$$2 i=0 state=
       |while [ "$$i" -lt $PlacementPolls ]; do
       |  state=$$(podman inspect --format '{{.State.Status}} {{.State.Pid}}' "$$name" 2>/dev/null || true)
       |  case $$state in "initialized "*) break ;; esac
       |  i=$$((i + 1))
       |  sleep 0.2
       |done
       |case $$state in
       |  "initialized "*) pid=$${state#* }
       |    line=$$(sed -n 's/^0:://p' "/proc/$$pid/cgroup" 2>/dev/null || true)
       |    report="status=initialized pid=$$pid cgroup=$$line" ;;
       |  *) report="status=timeout" ;;
       |esac
       |printf '%s waited_ms=%s\n' "$$report" "$$((i * 200))" > "$$out.tmp"
       |mv "$$out.tmp" "$$out"
       |""".stripMargin

  /**
   * Where PlacementWatcher reports: in the run's directory, which the podman machine shares.
   * - A launch that ends before it reads the report leaves the report to whatever removes the directory: the run's
   *   cleanup, the workspace's next launch or a reset.
   * - Neither the launch script nor the watcher makes the directory, so a watcher that outlasts the directory
   *   writes nothing.
   */
  def placementFile(runFiles: Path): Path = runFiles.resolve("placement")

  /**
   * PlacementWatcher's report once it is there, removed as it is read; None after `seconds`, which
   * outlast the watcher's own wait.
   */
  def awaitPlacement(file: Path, seconds: Int = PlacementPolls / 5 + 10): Option[String] =
    val deadline = System.nanoTime() + seconds * 1_000_000_000L
    while !Files.exists(file) && System.nanoTime() < deadline do Thread.sleep(50)
    Option.when(Files.exists(file)):
      val report = Files.readString(file)
      Files.deleteIfExists(file)
      report

  /**
   * The container's placement out of PlacementWatcher's report: Right when the cgroup lies below the
   * attach cgroup, Left naming what was found otherwise, a missing or unreadable cgroup included.
   */
  def placementVerdict(attachCgroup: String, report: String): Either[String, String] =
    val reported = (key: String) => field(key, report.linesIterator.nextOption().getOrElse(""))
    reported("status") match
      case Some("initialized") =>
        reported("cgroup").filter(_.nonEmpty).map(path => s"/sys/fs/cgroup$path") match
          case Some(found) if found.startsWith(attachCgroup.stripSuffix("/") + "/") => Right(found)
          case Some(found) => Left(s"the container lies in $found, not below the attach cgroup $attachCgroup")
          case None => Left(s"the podman machine could not read the cgroup of the container's process (${report.trim})")
      // The init succeeded before the watcher's report is read (confirmPlacement), so what ran out is the watch.
      case Some("timeout") =>
        Left(s"the podman machine's watcher did not see the container initialized in $PlacementPolls inspections")
      case _ => Left(s"the podman machine's placement report is unreadable: ${report.trim}")

  /**
   * Step 4's decision of "Lifecycle": the launcher's own `podman init` succeeded, and then the
   * watcher's report places the container below the attach cgroup. After a failed init, the method
   * does not await the report.
   */
  def confirmPlacement(initialized: Run, report: => Option[String], attachCgroup: String): Either[String, String] =
    if !initialized.ok then Left(s"could not initialize the sandbox container: ${initialized.err.trim}")
    else report.toRight("the podman machine reported no placement").flatMap(placementVerdict(attachCgroup, _))

  /** The podman machine's boot id, which changes at each boot (proc(5), `/proc/sys/kernel/random/boot_id`). */
  val BootIdFile = "/proc/sys/kernel/random/boot_id"

  /** The launch script's line in place of the proof's when the marker shows a passed proof (launchScript). */
  val ProofSkippedLine = "fixture skipped: passed on this boot for the installed tags, rules and settings"

  /** What the launch script established. */
  final case class Launched(
    cgroup: String,
    cgroupId: String,
    parent: String,
    identities: Map[String, String],
    resolved: FileRules.Resolved,
    preloaded: Boolean,
    attachLine: String,
    verifyLine: String,
    proofLine: String,
    stepMillis: Vector[(String, Long)],
  )

  /** A `key=value` field of one line. */
  def field(key: String, line: String): Option[String] =
    s"(?:^| )$key=(\\S*)".r.findFirstMatchIn(line).map(_.group(1))

  /** The step the script reached, out of its output: the last `step=` line. */
  def stepReached(output: String): String =
    output.linesIterator.filter(_.startsWith(StepMarker)).map(stepName).toVector.lastOption.getOrElse("start")

  private def stepName(markerLine: String): String = markerLine.stripPrefix(StepMarker).takeWhile(_ != ' ')

  /** The prefix of every error that ko-agent-fs prints (`main.rs`). */
  private val KoAgentFsProgram = "ko-agent-fs"

  /** The launch script's error at its checks step when the installed ko-agent-fs is another build's. */
  val StaleKoAgentFs = "the installed ko-agent-fs is not this launcher's build; run --build"

  /**
   * The launch's error after the launch script failed, out of the script's stdout and stderr: the step reached, the
   * lines that say why, what they mean with the next step, and how to launch under the FUSE backend instead.
   * - The controller and the read-back print a refusal (`refused reason=`, backend.h, `refuse`) and the read-back
   *   prints a difference (`verify ok=0 reason=`, readback.c, `differ`) on stdout. The proof's lines that the script
   *   passes on hold `mismatch`.
   * - The FUSE backend runs the same guard and needs the same ko-agent-fs build, so the error names that backend
   *   neither after a guard refusal nor after StaleKoAgentFs or a failed `ko-agent-fs --version`
   *   (HostCommands.versionUnrun). Each ends with its own remedy, and counts only at the
   *   step that prints it, and the refusal only as ko-agent-fs's first line, since another program's error, such as
   *   the controller's, can print a path holding a line that starts the same.
   * - The lines carry paths of the workspace, which the sandbox names. The C programs escape a report's control bytes
   *   (backend.h, `vprint_escaped`), so a path cannot split its line; each line is shown decoded, with its control
   *   characters spelled out again (HostCommands.shown).
   */
  def launchFailure(settings: WorkspaceSettings, os: Os, output: String, err: String): String =
    val reports = output.linesIterator.toVector.filter: line =>
      isReport(line) || line.contains("mismatch")
    val error = err.strip
    val ownRemedy = stepReached(output) match
      case "records" =>
        error.linesIterator.find(_.startsWith(s"$KoAgentFsProgram: ")).exists(KoAgentFs.isGuardRefusal)
      case "checks" =>
        error.linesIterator.toVector.lastOption.exists(Set(StaleKoAgentFs, versionUnrun(KoAgentFsProgram)))
      case _        => false
    val ending =
      if ownRemedy then None
      else
        Some(
          s"To start this session under the FUSE backend instead, ${fuseAdvice(settings, os)}",
        )
    val stderrLines = if error.isEmpty then Vector.empty else error.linesIterator.toVector
    (s"error: the BPF backend's launch failed at its ${shown(stepReached(output))} step; nothing is bound writable" +:
      ((reports.map(line => if isReport(line) then decodedReport(line) else line) ++ stderrLines ++
        reports.flatMap(reportMeaning(_, os))).map(shown) ++ ending))
      .mkString("\n")

  /**
   * What a refusal or a difference line of the launch script means, with the next step, or None for the proof's
   * lines, which the script's own error line explains. The reasons are those that the controller's `attach` and the
   * read-back's `verify` can print at a launch; the others name fixed paths that the launch script builds.
   * - A meaning refers to a field by its name, never by its value: a path may hold ` error=`, ` first=` or ` type=`,
   *   so a value's bounds cannot be told from the line, which the error shows above the meaning.
   */
  def reportMeaning(line: String, os: Os): Option[String] =
    val reason = field("reason", line).getOrElse("")
    val again = "launch again, and report these lines if it recurs"
    if line.startsWith("refused ") then
      Some(reason match
        case "mount-under-bind-source" =>
          "The podman machine shows a mount inside the workspace, at the path that first= names above, which the BPF " +
            "backend does not check. Find it with `findmnt` in a shell that `podman machine ssh` opens, unmount it " +
            "where it was made, in the machine or on the host, then launch again."
        case "guarded-path" =>
          "The BPF backend could not open the path that path= names above, which the workspace policy guards, " +
            "without passing a symlink or a mount; error= gives the cause. If the host changed the tree during the " +
            "launch, launch again; otherwise replace that symlink with a directory, or remove that mount."
        case "fixture-fs-type" =>
          val stateVariable = if os == Os.Windows then "LOCALAPPDATA" else "XDG_STATE_HOME"
          "The proof fixture under the launcher's state root lies in the podman machine on the filesystem type that " +
            "type= names above, and the workspace on the type that workspace_type= names; the proof must run on the " +
            s"workspace's filesystem type. Keep the workspace and the launcher's state root ($stateVariable) on one " +
            "disk, then launch again."
        case "cgroup-outside-slice" | "cgroup-open" =>
          s"The controller refused the attach cgroup that the launch made; $again."
        case _ => s"The BPF backend refused the launch; $again."
      )
    else if line.startsWith("verify ok=0 ") then
      Some(reason match
        case "tags-kernel" =>
          "The installed policy's tags were recorded under another kernel than the podman machine runs; run --build."
        case "map-contents" =>
          "The read-back found other records in the attached policy than the guard produced for this launch, as a " +
            s"host change to the workspace's guarded objects during the launch causes; $again."
        case _ =>
          "The read-back found the attached policy other than this launch intended. Run --build, then launch " +
            "again, and report these lines if the difference recurs."
      )
    else None

  /** Whether the line is a controller's refusal or a read-back's difference, whose fields the C programs escape. */
  private def isReport(line: String): Boolean = line.startsWith("refused reason=") || line.startsWith("verify ok=0 ")

  /** A report's text with each `\xNN` that `vprint_escaped` (backend.h) wrote back as its byte. The C side escapes
    * every backslash too, so every `\x` is an escape, and only ASCII bytes are escaped. */
  def decodedReport(text: String): String =
    """\\x([0-9a-f]{2})""".r.replaceAllIn(
      text, escape => scala.util.matching.Regex.quoteReplacement(Integer.parseInt(escape.group(1), 16).toChar.toString),
    )

  /** What each step took in the podman machine: the time from its marker to the next one (stepLine). */
  def stepMillis(output: String): Vector[(String, Long)] =
    val marks = output.linesIterator.filter(_.startsWith(StepMarker)).toVector
      .flatMap(line => field("at_ms", line).flatMap(_.toLongOption).map(stepName(line) -> _))
    marks.zip(marks.drop(1)).map { case ((step, at), (_, next)) => step -> (next - at) }

  def parseLaunched(output: String): Either[String, Launched] =
    val lines = output.linesIterator.toVector
    val cgroupLine = lines.find(_.startsWith("cgroup path=")).toRight("the launch script printed no cgroup line")
    val identities = parseIdentities(output)
    val marker = lines.indexOf(FileRules.ResolvedMarker)
    for
      cgroup <- cgroupLine
      resolved <-
        if marker < 0 then Left("the launch script printed no resolved file rules")
        else FileRules.parseResolved(lines.drop(marker + 1).mkString("\n"))
      attach <- lines.find(_.startsWith("attach ")).toRight("the controller printed no attach line")
    yield Launched(
      field("path", cgroup).getOrElse(""),
      field("id", cgroup).getOrElse(""),
      field("parent", cgroup).getOrElse(""),
      identities,
      resolved,
      field("preloaded", attach).contains("1"),
      attach,
      lines.find(_.startsWith("verify ")).getOrElse(""),
      lines.find(line => line.startsWith("fixture ops") || line == ProofSkippedLine).getOrElse(""),
      stepMillis(output),
    )

  /** What each of steps 1 to 3 cost, for the run's log. */
  def stepsLogLine(launched: Launched): String =
    val hooksAttached = field("hooks", launched.attachLine).getOrElse("?")
    val load = field("load_ms", launched.attachLine).getOrElse("?")
    val verify = field("ms", launched.verifyLine).getOrElse("?")
    val proof =
      if launched.proofLine == ProofSkippedLine then "proof skipped, passed earlier on this boot"
      else s"tested in ${field("ms", launched.proofLine).getOrElse("?")}ms"
    val how = if launched.preloaded then "the program set verified ahead" else "programs verified now"
    s"attached $hooksAttached hooks in ${load}ms from $how; read back in ${verify}ms; $proof"

  /** What each step of the launch script took in the podman machine. The run's `launch.log` (LaunchTimings)
    * has the script's round trip, which adds `podman machine ssh`. */
  def machineStepsLogLine(launched: Launched): String =
    val steps = launched.stepMillis.map((step, millis) => s"$step ${millis}ms")
    s"the launch script's steps in the podman machine: ${steps.mkString(", ")}"

  /** The run's log of the backend's steps, which `log dir` names. A failed write loses only the line. */
  def appendLog(file: Path, line: String): Unit =
    try
      Files.writeString(
        file, s"$line\n", StandardCharsets.UTF_8,
        java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND,
      )
    catch case _: java.io.IOException => ()

  // ---------------------------------------------------------------------------
  // Teardown and the reconcile
  // ---------------------------------------------------------------------------

  /**
   * Step 6 of "Lifecycle" for one session: the script removes the pins, the cgroup and the session's
   * record once podman's own answer says the container is gone. That answer is exit 1 of `container
   * exists`, the answer on which the FUSE backend's reap prunes a marker.
   * - A container still there, or a podman that cannot answer, keeps all three. Unpinning would
   *   detach the policy from a live session, and stopping the slice would end the session. The
   *   reconcile at the next launch removes an orphan ("Lifecycle", 7).
   * - Each step after the check runs on its own, so a step that fails costs none of the others.
   */
  def teardownScript(session: String, manager: String): String =
    val cgroup =
      if manager == "systemd" then
        s"systemctl --user stop ${holdUnit(session)} ${slice(session)} >/dev/null 2>&1 || true"
      else
        s"""cg="$$(sed -n 's/^cgroup=\\([^ ]*\\).*/\\1/p' "$$HOME/$InstallDir/sessions/$session/cgroup" 2>/dev/null)"
           |[ -n "$$cg" ] && { rmdir "$$cg/proof" 2>/dev/null; rmdir "$$cg" 2>/dev/null; } || true""".stripMargin
    withScriptPath(
      s"""dir="$$HOME/$InstallDir"
         |gone=0
         |podman container exists $session >/dev/null 2>&1 || gone=$$?
         |if [ "$$gone" -ne 1 ]; then
         |  echo "session $session is not gone (podman container exists: $$gone); its policy, pins and record stay"
         |  exit 0
         |fi
         |sudo -n "$$dir/controller" unpin ${pinDir(session)} >/dev/null 2>&1 || true
         |$cgroup
         |rm -rf "$$dir/sessions/$session\"""".stripMargin,
    )

  /**
   * Step 7 of "Lifecycle": the script sets the recorded sessions beside podman's containers, and the
   * controller decides, under the launch lock the caller holds.
   * - A session's record names its cgroup and the cgroup's identity. A container's label names the
   *   cgroup the container was created under.
   * - A listing or a label that cannot be read is reported to the controller, which then removes
   *   nothing.
   * - Under systemd, a session without a container has its hold unit stopped first, so that the hold
   *   does not count as populated. The slices the controller names are stopped after the controller
   *   runs.
   * - The preloaded set is kept while its tags are the installed object's, and unpinned otherwise.
   *   Where there is no preloaded set, the script prepares one in the background.
   * - A preparer's staging directory, `preloaded-<pid>`, is unpinned once that process is gone, as
   *   after a failed pin or a killed preparation.
   * - Every test of the pin root runs as root, because the controller makes the pin root 0700.
   */
  def reconcileScript(manager: String): String =
    val release =
      if manager == "systemd" then "systemctl --user stop ko-agent-bpf-hold-$name >/dev/null 2>&1 || true" else ":"
    withScriptPath(
      s"""set -u
         |dir="$$HOME/$InstallDir"
         |[ -d "$$dir/sessions" ] || mkdir -p "$$dir/sessions"
         |listing_failed=no
         |labels="$$(ids=$$(podman ps -aq --filter name=ko-agent-sandbox-run- 2>/dev/null) || exit 9
         |  for id in $$ids; do
         |    podman inspect --format '{{.Name}} {{index .Config.Labels "$CgroupLabel"}}' "$$id" || exit 9
         |  done
         |  echo LISTING_OK)" || listing_failed=yes
         |case "$$labels" in *LISTING_OK*) ;; *) listing_failed=yes ;; esac
         |args="--manager $manager"
         |[ "$$listing_failed" = yes ] && args="$$args --listing-failed"
         |for record in "$$dir/sessions"/*/cgroup; do
         |  [ -f "$$record" ] || continue
         |  name="$$(basename "$$(dirname "$$record")")"
         |  cg="$$(sed -n 's/^cgroup=\\([^ ]*\\).*/\\1/p' "$$record")"
         |  id="$$(sed -n 's/.*cgroup_id=\\([^ ]*\\).*/\\1/p' "$$record")"
         |  named="$$(printf '%s\\n' "$$labels" \\
         |    | awk -v n="$$name" -v m="/$$name" '$$1 == n || $$1 == m { print $$2 }')"
         |  # A session the podman machine no longer has, as after a restart cut it off: no container, no cgroup
         |  # and no pins leave nothing to judge but the record, so the controller is not run for it.
         |  if [ -z "$$named" ] && [ "$$listing_failed" = no ] && [ -n "$$cg" ] && [ ! -e "$$cg" ] \\
         |      && ! sudo -n test -e "$PinRoot/$$(printf %s "$$name" | tr . _)"; then
         |    rm -rf "$$dir/sessions/$$name"
         |    echo "reconcile session=$$name action=removed reason=gone"
         |    continue
         |  fi
         |  if [ -z "$$named" ]; then
         |    [ "$$listing_failed" = no ] && $release
         |  elif [ "$$named" = "$$cg" ]; then args="$$args --named $$name"
         |  else args="$$args --hold $$name"; fi
         |  args="$$args --session $$name $$cg $$id"
         |done
         |sleep 1
         |out="$$(sudo -n "$$dir/controller" reconcile $PinRoot $$args 2>&1)" || true
         |printf '%s\\n' "$$out"
         |printf '%s\\n' "$$out" | sed -n 's/.*cgroup=stop-slice slice=\\(.*\\)/\\1/p' | while read -r s; do
         |  systemctl --user stop "$$s" >/dev/null 2>&1 || true
         |done
         |printf '%s\\n' "$$out" | sed -n 's/^reconcile session=\\([^ ]*\\) action=removed.*/\\1/p' \\
         |    | while read -r n; do
         |  rm -rf "$$dir/sessions/$$n"
         |done
         |if sudo -n test -d $PreloadedPinDir; then
         |  sudo -n "$$dir/readback" check-preloaded $PreloadedPinDir --tags "$$dir/tags.txt" \\
         |    ${hooks(true).mkString(" ")} 2>/dev/null | grep -q ' ok=1' \\
         |    || { sudo -n "$$dir/controller" unpin $PreloadedPinDir >/dev/null 2>&1; echo "preloaded stale=1"; }
         |fi
         |sudo -n sh -c 'for d in $PreloadedPinDir-*; do [ -d "$$d" ] || continue; \\
         |  kill -0 "$${d##*-}" 2>/dev/null && continue; \\
         |  "$$1" unpin "$$d" >/dev/null 2>&1; echo "preloaded abandoned=$$d"; done' sh "$$dir/controller"
         |sudo -n test -d $PreloadedPinDir \\
         |  || (nohup sudo -n "$$dir/controller" preload $PreloadedPinDir >/dev/null 2>&1 &)
         |exit 0""".stripMargin,
    )

  /**
   * What a reconcile reports in the launch lines: a line for each session that it removed or refused, and why it did
   * not finish.
   * - The controller prints one line for each session that it removes or refuses, and the script one for each record
   *   that it drops itself after a podman machine restart. The summary therefore counts lines; the controller's own
   *   summary leaves the script's records out.
   * - A reconcile finished only when the controller printed its `reconcile sessions=` summary. A failed listing prints
   *   `reconcile listing=failed` and exits 0, and the script ignores the controller's exit status (reconcileScript).
   * - No reset removes a refused session's pins or cgroup. A machine restart clears both, and the next reconcile then
   *   drops the record (reconcileScript).
   */
  final case class ReconcileNotes(sessionLines: Vector[String], failure: Option[String]):
    def isEmpty: Boolean = sessionLines.isEmpty && failure.isEmpty

    /** These notes over `earlier`, which a launch saved unshown.
      * - A session that these notes name takes this reconcile's line.
      * - An earlier removal stays, since no reconcile reports it again.
      * - An earlier refusal stays only when this reconcile did not finish. A reconcile that finished names every
      *   refusal that remains.
      * - An earlier failure goes, since this reconcile finished or has its own failure. */
    def over(earlier: ReconcileNotes): ReconcileNotes =
      val named = sessionLines.flatMap(field("session", _)).toSet
      val kept = earlier.sessionLines.filter: line =>
        !field("session", line).exists(named) && (failure.nonEmpty || line.contains(" action=removed"))
      ReconcileNotes(sessionLines ++ kept, failure)

    /** The lines that the launch prints. */
    def printed: Vector[String] =
      val removed = sessionLines.count(_.contains(" action=removed"))
      val refused = sessionLines.count(_.contains(" action=refused"))
      val parts = Vector(
        Option.when(removed > 0)(s"removed the leftovers of $removed ended session(s)"),
        Option.when(refused > 0)(
          s"could not safely remove the leftovers of $refused ended session(s), named above; this session does not " +
            "use them, and a restart of the podman machine clears them",
        ),
      ).flatten
      val failureNote = failure.map: err =>
        "note: the BPF backend's reconcile did not finish; ended sessions' leftovers stay until a later launch's " +
          s"reconcile${if err.isBlank then "" else s"\n${err.stripTrailing}"}"
      val summary = Option.when(parts.nonEmpty)(parts.mkString("BPF backend: ", "; ", ""))
      failureNote.toVector ++ sessionLines.map(line => s"  $line") ++ summary.toVector

    /** The text that ReconcileNotes.parse reads back. */
    def saved: String =
      val failureLines = failure.toVector.flatMap(err => ReconcileNotes.FailureLine +: err.linesIterator.map(line =>
        s"${ReconcileNotes.FailureLine} $line",
      ).toVector)
      (sessionLines ++ failureLines).mkString("", "\n", "\n")

  object ReconcileNotes:
    val empty: ReconcileNotes = ReconcileNotes(Vector.empty, None)
    private val FailureLine = "failure"

    def of(reconciled: Run): ReconcileNotes =
      val (sessionLines, otherLines) =
        reconciled.text.linesIterator.toVector.partition(_.startsWith("reconcile session="))
      val finished = reconciled.ok && otherLines.exists(_.startsWith("reconcile sessions="))
      ReconcileNotes(
        sessionLines.filter(line => line.contains(" action=removed") || line.contains(" action=refused")),
        Option.when(!finished):
          (otherLines.filterNot(_.startsWith("preloaded ")) :+ reconciled.err).filter(_.nonEmpty).mkString("\n"),
      )

    def parse(text: String): ReconcileNotes =
      val (failureLines, sessionLines) = text.linesIterator.toVector.partition: line =>
        line == FailureLine || line.startsWith(s"$FailureLine ")
      ReconcileNotes(
        sessionLines.filter(_.startsWith("reconcile session=")),
        Option.when(failureLines.nonEmpty)(failureLines.drop(1).map(_.stripPrefix(s"$FailureLine ")).mkString("\n")),
      )

  /** The notes of reconciles that ended after their launch's start prompt appeared, which the next launch prints
    * before its own prompt. The agent's TUI would clear a note printed after Enter. */
  def reconcileNotesFile(stateRoot: Path): Path = stateRoot.resolve("bpf").resolve("reconcile-notes")

  private def reconcileNotesLock(stateRoot: Path): Path = stateRoot.resolve("bpf").resolve("reconcile-notes.lock")

  /** Serializes this JVM's threads before they take the file lock: the prompt's take and the reconcile's save can
    * overlap, and `FileChannel.lock` throws OverlappingFileLockException for a second holder in one JVM. */
  private val reconcileNotesMonitor = Object()

  /** The saved notes, which the call removes. */
  def takeReconcileNotes(stateRoot: Path): ReconcileNotes = reconcileNotesMonitor.synchronized:
    FileHelper.withFileLock(reconcileNotesLock(stateRoot)):
      val file = reconcileNotesFile(stateRoot)
      val saved = FileHelper.readIfPresent(file).fold(ReconcileNotes.empty)(ReconcileNotes.parse)
      Files.deleteIfExists(file)
      saved

  /** Saves `notes` over the saved notes (ReconcileNotes.over), such as another launch's. */
  def saveReconcileNotes(stateRoot: Path, notes: ReconcileNotes): Unit = reconcileNotesMonitor.synchronized:
    FileHelper.withFileLock(reconcileNotesLock(stateRoot)):
      val file = reconcileNotesFile(stateRoot)
      val merged = notes.over(FileHelper.readIfPresent(file).fold(ReconcileNotes.empty)(ReconcileNotes.parse))
      if merged.isEmpty then Files.deleteIfExists(file) else FileHelper.writePrivate(file, merged.saved)

  /** The identities of paths in the podman machine, for a FUSE backend session's labels (identScript's
    * output parses as the launch script's IdentMarker lines). */
  def identScript(paths: Vector[String]): String =
    withScriptPath(paths.map(identLine).mkString("set -u\n", "\n", ""))

  /** One path's identity line, then the path encoded: `stat`'s device and inode; IdentityGone where stat finds no
    * entry; or IdentityUnreadPrefix and stat's error encoded, for an entry stat could not inspect. stat runs under the
    * C locale, so its errors read as the patterns expect. */
  private def identLine(path: String): String =
    s"""${assigningCommand("p", path)}
       |if ! ident="$$(LC_ALL=C stat -c %d:%i "$$p" 2>&1)"; then
       |  case "$$ident" in
       |    *"No such file or directory" | *"Not a directory") ident=$IdentityGone ;;
       |    *) ident="$IdentityUnreadPrefix$$(printf %s "$$ident" | base64 | tr -d '\\n')" ;;
       |  esac
       |fi
       |echo "$IdentMarker$$ident $$(printf %s "$$p" | base64 | tr -d '\\n')"""".stripMargin

  /** identLine's answer for a path where the podman machine finds no entry. */
  val IdentityGone = "gone"

  private val IdentityUnreadPrefix = "unread:"

  /** stat's error, for an identity that identLine could not read. */
  def identityError(identity: String): Option[String] =
    Option.when(identity.startsWith(IdentityUnreadPrefix)):
      val encoded = identity.stripPrefix(IdentityUnreadPrefix)
      try String(Base64.getDecoder.decode(encoded), StandardCharsets.UTF_8)
      catch case _: IllegalArgumentException => encoded

  def parseIdentities(output: String): Map[String, String] =
    output.linesIterator.filter(_.startsWith(IdentMarker)).flatMap { line =>
      line.stripPrefix(IdentMarker).split(" ", 2) match
        case Array(identity, encoded) =>
          try Some(String(Base64.getDecoder.decode(encoded.trim), StandardCharsets.UTF_8) -> identity)
          catch case _: IllegalArgumentException => None
        case _ => None
    }.toMap

  /** The lock every launch holds from its listing of the live sessions until its container exists. */
  def launchLockFile(stateRoot: Path): Path = stateRoot.resolve("bpf").resolve("launch.lock")

  /** The directory of a workspace's proof fixture, under the launcher's state root, which the podman machine
    * shares ("Lifecycle", 3): the fixture's tree (fixtureRoot) and the launch script's markers. */
  def fixtureDir(stateRoot: Path, workspaceId: String): Path = fixturesRoot(stateRoot).resolve(workspaceId)

  /** Every workspace's fixtureDir. */
  def fixturesRoot(stateRoot: Path): Path = stateRoot.resolve("bpf").resolve("proof")

  /** The launch script's markers in fixtureDir: the stamp of the laid-out tree, and the passed proof's key. */
  val FixtureStamp = "laid"
  val ProofMarker = "proved"

  /** The proof fixture's tree for a workspace, the root that the policy records beside the workspace's. */
  def fixtureRoot(stateRoot: Path, workspaceId: String): Path = fixtureDir(stateRoot, workspaceId).resolve("tree")

  /** The note after a `podman create` that failed under the backend on Windows: on a podman machine that
    * podman older than 6.2.0 created, the placement below the attach cgroup needs a WSL setting
    * ("Environment evidence"). */
  def createFailureNote(os: Os, error: String): Option[String] =
    Option.when(os == Os.Windows && (error.contains("controller pids") || error.contains("cgroup")))(
      "A podman machine that podman older than 6.2.0 created places a container below the attach cgroup only " +
        "with this WSL setting.\n" +
        AgentSandboxLauncher.WslCgroupSetting,
    )
