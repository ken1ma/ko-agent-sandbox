// What the host-side drivers of the suites of ko-agent-fs/bpf/doc/evidence.md ("Suites") share. This is
// not a program of its own. Each driver pulls it in with `//> using file ../PodmanTestHelper.scala`,
// and also pulls in src/main/scala/SourceDigest.scala and src/test/scala/HostDriver.scala, which this
// file calls, because Scala CLI does not follow a `using file` from a file that was itself pulled in.
// HostDriver.scala holds the transcript and the host commands, which the run-on-host suites share.
//
// It holds:
//
// - the hosts whose podman machines the drivers measure, and the path at which the podman machine serves a host
//   path;
// - running a command in the podman machine over `podman machine ssh`;
// - the readers of the binaries' `key=value` lines;
// - the run with its cleanup, and the environment and build steps;
// - the attach cgroup and the proof of "Lifecycle", steps 1 and 3.
//
// Each driver keeps what is its own: its rows, its readers of its own binaries' lines, and what its
// cleanup removes.

import agentsandbox.launcher.SourceDigest
import agentsandbox.launcher.HostDriver.*

import scala.util.Properties
import scala.util.matching.Regex
import scala.util.Using

import java.lang.ProcessBuilder.Redirect
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, StandardCopyOption}
import java.security.MessageDigest
import java.util.Comparator
import java.util.concurrent.atomic.AtomicBoolean
import java.util.jar.JarFile

object PodmanTestHelper:

  /** Where the suites lie, from the repository root. */
  val SuitesPath = "ko-agent-fs/bpf/test/podman"

  /** The hosts whose podman machine the suites measure, each with the name the output uses for it; that
    * name also names its output directory. A native Linux host has no podman machine. Such a host has
    * only the FUSE backend until a later version of the backend runs on its own kernel (doc/TODO.md,
    * "The BPF backend's later versions"; doc/bpf-lsm-cgroup.md, "Native Linux"). The host joins this list
    * when that version's suites measure it, with the controller run under the host's `sudo -n` instead
    * of the podman machine's. */
  enum Platform(val label: String):
    case Mac     extends Platform("macOS")
    case Windows extends Platform("WSL podman")
    def outDir: String = s"out-${label.toLowerCase.replace(' ', '-')}"

  object Platform:
    def detect: Either[String, Platform] =
      if Properties.isWin then Right(Windows)
      else if Properties.isMac then Right(Mac)
      else
        Left(
          s"the suites measure the podman machines of macOS and Windows; a ${Properties.osName} host keeps the " +
            "FUSE backend until a later version admits it (doc/TODO.md, \"The BPF backend's later versions\")",
        )

    /** The value of `--platform`, which makes the driver act as that platform where the detection must be
      * overridden. */
    def named(name: String): Either[String, Platform] = name match
      case "mac" => Right(Mac)
      case "windows" => Right(Windows)
      case other => Left(s"--platform takes mac or windows: $other")

    def resolve(chosen: Option[Platform]): Either[String, Platform] = chosen.fold(detect)(Right(_))

  /** The path at which the podman machine serves a host path (SandboxWorkspace.mountPathOf). */
  def vmPath(platform: Platform, path: String): String = platform match
    case Platform.Mac => path
    case Platform.Windows => s"/mnt/${path.head.toLower}/${path.drop(3).replace('\\', '/')}"

  /** The hooks a session's policy attaches, and the ninth hook, which the `unix-socket` value of
    * `--workspace` adds. */
  val Hooks8 = Seq("file_open", "inode_create", "inode_mknod", "inode_symlink", "inode_link", "inode_rename",
    "inode_unlink", "inode_setattr")
  val Hooks9 = Hooks8 :+ "file_receive"

  val AppSliceGlob = "/sys/fs/cgroup/user.slice/user-*.slice/user@*.service/app.slice"

  /** The launcher's rule defaults, relative to the repository root. */
  val RuleDefaults: Path = Path.of("src", "main", "resources", "agentsandbox", "file-rule-defaults")

  /** The guarded names that `fixture records` records beside the rules, as the guard does for a session. */
  val GuardedOptions = "--guarded workspace= --guarded guarded-git=.git --guarded guarded-sandbox=.ko-agent-sandbox"

  // --- The pure parts: what the transcript's figures are read with -----------------------------------------

  /** The value of KEY in the first line holding `KEY=`, as the binaries print `key=value`. */
  def field(key: String, text: String): String =
    raw"(?m)(?:^|(?<=\s))${Regex.quote(key)}=(\S*)".r.findFirstMatchIn(text).map(_.group(1)).getOrElse("")

  /** KEY's value as a number, 0 when absent. */
  def number(key: String, text: String): Long = field(key, text).toLongOption.getOrElse(0L)

  /** The lines matching the pattern, as the transcript quotes a binary's own lines. */
  def lines(text: String, pattern: Regex): Seq[String] =
    text.linesIterator.filter(pattern.findFirstIn(_).isDefined).toSeq

  /** The rule file's lines without comments: `kind path`, as `fixture.c` reads them. */
  def stripRules(text: String): Seq[String] =
    text.linesIterator
      .map(_.replaceAll("#.*", "").trim.split("\\s+").toSeq)
      .collect:
        case Seq(kind, path) => s"$kind $path"
      .toSeq

  /** The files a suite's sources.txt lists, relative to its directory, in the order the digest takes them. */
  def suiteSources(suiteDir: Path): Seq[Path] =
    Files.readString(suiteDir / "sources.txt").linesIterator.filter(_.nonEmpty).map(Path.of(_)).toSeq

  /** The digest the evidence sections name for a suite's sources (src/main/scala/SourceDigest.scala). */
  def sourcesDigest(suiteDir: Path): String =
    SourceDigest.ofList(suiteDir / "sources.txt")

  def sha256(contents: Seq[Array[Byte]]): String =
    val digest = MessageDigest.getInstance("SHA-256")
    contents.foreach(digest.update)
    digest.digest().map(byte => f"$byte%02x").mkString

  // --- The run ---------------------------------------------------------------------------------------------

  /** Cleans up what a run leaves on the host and in the podman machine. It is closed once, by the `Using` block
    * of `runMeasured` or by the shutdown hook. It then removes the containers labelled `label`, then what
    * `removeRest` removes, and prints the tally. */
  class Cleanup(transcript: Transcript, label: String, removeRest: () => Unit) extends AutoCloseable:
    private val closed = AtomicBoolean(false)
    def close(): Unit = if closed.compareAndSet(false, true) then
      transcript.step("cleanup")
      val containers =
        host(transcript, Seq("podman", "ps", "-aq", "--filter", s"label=$label"), timeoutSeconds = Some(120)).text.trim
      if containers.nonEmpty then
        host(transcript, Seq("podman", "rm", "-f", "-v") ++ containers.linesIterator.toSeq, timeoutSeconds = Some(120))
      removeRest()
      transcript.log("")
      transcript.log(s"passed=${transcript.passed} failed=${transcript.failed} transcript=${transcript.path}")

  /** The longest a driver's podman command may take. A podman machine whose container storage had become
    * read-only did not answer a `podman rm` within hours. */
  val PodmanSeconds = 120

  def podman(transcript: Transcript, arguments: Seq[String], record: Boolean = true,
      seconds: Int = PodmanSeconds): Output =
    host(transcript, "podman" +: arguments, record = record, timeoutSeconds = Some(seconds.max(1)))

  /** One shell command of several statements, for `Vm`. */
  def sh(statements: String*): String = statements.mkString("; ")

  /** A path as one word of a podman machine command, whatever it holds; the worktree's path is the user's. */
  def quoted(path: String): String = "'" + path.replace("'", "'\\''") + "'"

  /** A command in the podman machine, as the podman machine's user, over `podman machine ssh`. */
  /** With `timeoutSeconds`, every command is killed once it runs longer. A driver whose podman machine commands
    * are all short passes PodmanSeconds; one with long workloads in the podman machine passes none. */
  class Vm(transcript: Transcript, timeoutSeconds: Option[Int] = None):
    def apply(command: String): Output =
      host(transcript, Seq("podman", "machine", "ssh", command), timeoutSeconds = timeoutSeconds)
    /** The command without recording its output, for a poll that records only its last answer. */
    def unrecorded(command: String): Output =
      host(transcript, Seq("podman", "machine", "ssh", command), record = false, timeoutSeconds = timeoutSeconds)
    def line(command: String): String = apply(command).text.trim
    /** Whether root sees PATH. None when the inspection itself failed, for example by a refused sudo or a
      * lost ssh, so that a failure never reads as absence. The podman machine user's own test sees no pin,
      * since the controller makes each session's pin directory with mode 0700. */
    def rootSees(path: String): Option[Boolean] =
      val answer = apply(s"sudo -n sh -c 'if [ -e $$1 ]; then echo PRESENT; else echo ABSENT; fi' sh $path")
      answer.text.trim match
        case "PRESENT" if answer.ok => Some(true)
        case "ABSENT" if answer.ok => Some(false)
        case _ => None

  def removeTree(platform: Platform, path: Path): Unit =
    if Files.exists(path) then
      platform match
        // Git's pack files are read-only, which Java's delete refuses on Windows and rmdir does not.
        case Platform.Windows =>
          val process = ProcessBuilder("cmd", "/c", "rmdir", "/s", "/q", path.toString)
            .redirectOutput(Redirect.DISCARD).redirectErrorStream(true).start()
          process.getOutputStream.close()
          process.waitFor()
        case Platform.Mac =>
          Using.resource(Files.walk(path))(_.sorted(Comparator.reverseOrder()).forEach(Files.delete(_)))

  // --- The launcher -----------------------------------------------------------------------------------------

  /** The sandbox image the launcher's `--build` makes, which the sessions and the stacks run. */
  val SandboxImage = "ko-agent-sandbox:latest"

  /** Where the INDEX lists the assembled ko-review plugin (build.sbt, `pluginFiles`). */
  val AssembledKoReviewPlugin = "ko-agent-sandbox/claude-code/plugins/ko-review/"

  /** The worktree's file that an INDEX entry of the assembled ko-review plugin copies, and how to undo the change that
    * ko-review/build.sbt's `pluginAssembly` makes to the copy: the task renames `claude-plugin/` to `.claude-plugin/`
    * and adds a version line to the manifest. None for `lib/`, which the task generates and no file in the worktree
    * holds. */
  def assembledPluginSource(repoDir: Path, listed: String): Option[(Path, Array[Byte] => Array[Byte])] =
    val relative = listed.stripPrefix(AssembledKoReviewPlugin)
    Option.unless(relative.startsWith("lib/")):
      val source = repoDir / "ko-review" / "plugin" / relative.replaceFirst("^\\.claude-plugin/", "claude-plugin/")
      val unversioned: Array[Byte] => Array[Byte] =
        if relative != ".claude-plugin/plugin.json" then identity
        else bytes =>
          String(bytes, java.nio.charset.StandardCharsets.UTF_8).replaceFirst("\n  \"version\": \"[^\"]*\",", "")
            .getBytes(java.nio.charset.StandardCharsets.UTF_8)
      (source, unversioned)

  /** Where a bundled build context's entry lies in the worktree: build.sbt stores each relative to its
    * context's parent, the root for ko-agent-fs/ and ko-agent-egress-proxy/ and container/ for the images. The
    * context's directory at the root decides, so that moving a context needs no change here. */
  def worktreeFile(repoDir: Path, bundled: String): Path =
    val context = bundled.takeWhile(_ != '/')
    if Files.isDirectory(repoDir / context) then repoDir / bundled
    else repoDir / "container" / bundled

  /** Compares the jar's bundled build context with the worktree. Returns the first file in the bundle's
    * INDEX (the launcher's own listing, LauncherImages.bundleIndex) whose entry differs from the
    * worktree's file or is missing, or None. The jar can hold more under `sandbox-build/`: sbt 2 leaves
    * files an earlier bundle copied into its classes directory, and the launcher reads none of them.
    *
    * The INDEX also lists the assembled ko-review plugin. Its copied files are compared with their sources
    * (assembledPluginSource), and its generated files need only be in the jar. */
  def staleEntry(jar: Path, repoDir: Path): Option[String] =
    Using.resource(JarFile(jar.toFile)): opened =>
      def read(name: String): Option[Array[Byte]] =
        Option(opened.getJarEntry(name)).map(entry => Using.resource(opened.getInputStream(entry))(_.readAllBytes()))
      read("sandbox-build/INDEX") match
        case None => Some("sandbox-build/INDEX")
        case Some(index) =>
          String(index, java.nio.charset.StandardCharsets.UTF_8).linesIterator.map(_.trim).filter(_.nonEmpty)
            .find: listed =>
              val bundled = read(s"sandbox-build/$listed")
              val source: Option[(Path, Array[Byte] => Array[Byte])] =
                if !listed.startsWith(AssembledKoReviewPlugin) then Some((worktreeFile(repoDir, listed), identity))
                else assembledPluginSource(repoDir, listed)
              source match
                case None => bundled.isEmpty
                case Some((file, asCopied)) =>
                  !Files.isRegularFile(file)
                    || !bundled.exists(bytes => java.util.Arrays.equals(Files.readAllBytes(file), asCopied(bytes)))
            .map("sandbox-build/" + _)

  /** Where the jar holds a copy of the compiled source at REPO_PATH, relative to the repository root. build.sbt
    * copies it there, because the jar holds only its classes otherwise. */
  def compiledSourceCopy(repoPath: String): String = s"launcher-sources/$repoPath"

  /** Compares the code of each source in `sources.txt` with the jar's copy, without comments
    * (SourceDigest.content). A bundled source is read from `sandbox-build/`, a compiled one from its copy.
    * Returns the first source whose copy differs or is missing, with the reason, or None. */
  def staleSource(jar: Path, repoDir: Path, suiteDir: Path): Option[String] =
    Using.resource(JarFile(jar.toFile)): opened =>
      suiteSources(suiteDir).iterator.map: source =>
        val repoPath = repoDir.relativize(suiteDir.resolve(source).normalize).toString.replace('\\', '/')
        val entryName =
          if repoPath.startsWith("ko-agent-fs/") then s"sandbox-build/$repoPath" else compiledSourceCopy(repoPath)
        val name = Path.of(repoPath).getFileName.toString
        Option(opened.getJarEntry(entryName)) match
          case None =>
            val unlisted = Option.when(!entryName.startsWith("sandbox-build/"))(
              "; if `sbt dist` does not add it, build.sbt's launcherSources lacks it").getOrElse("")
            Some(s"$repoPath: the jar has no $entryName$unlisted")
          case Some(entry) =>
            val copy = Using.resource(opened.getInputStream(entry))(_.readAllBytes())
            val inWorktree = Files.readAllBytes(repoDir.resolve(repoPath))
            Option.when(!java.util.Arrays.equals(SourceDigest.content(name, copy), SourceDigest.content(name,
              inWorktree)))(s"$repoPath: its code differs from the jar's $entryName")
      .collectFirst { case Some(reason) => reason }

  // --- The environment and the build -----------------------------------------------------------------------

  /** The podman machine as the environment step reads it, and the type of the share that holds the scratch
    * directory. */
  case class VmFacts(
      uid: String,
      kernel: String,
      manager: String,
      runtime: String,
      podmanVersion: String,
      fsType: String,
      cpus: String,
      memory: String,
  )

  /** Mounts the pseudo filesystems the controller and the read-back need, where the podman machine does not. A
    * podman machine restart unmounts them. */
  def mountPseudoFilesystems(vm: Vm): Unit =
    vm(sh(
      "sudo -n sh -c 'findmnt -n /sys/kernel/security >/dev/null || " +
        "mount -t securityfs securityfs /sys/kernel/security'",
      "sudo -n sh -c 'findmnt -n /sys/fs/bpf >/dev/null || mount -t bpf bpf /sys/fs/bpf'",
    ))

  /** The free space a run needs on the host drive that holds the user's home (where podman keeps the
    * podman machine's disk by default), and in the podman machine. On Windows, a full host drive
    * stopped that disk from growing mid-run, and the podman machine's container storage turned
    * read-only. */
  val MinFreeGiB = 10L

  /** Free GiB on the host drive that holds the user's home, and in the podman machine's home; -1 where
    * unreadable. Both count. WSL's podman machine reports free space against its disk's maximum size, which the
    * host drive holding the disk limits. macOS's podman machine disk has a maximum size of its own. */
  case class FreeSpace(hostGiB: Long, machineGiB: Long):
    def enough: Boolean = hostGiB >= MinFreeGiB && machineGiB >= MinFreeGiB
    /** What is short, and where, for a refusal. */
    def shortfall: String =
      val home = sys.props("user.home")
      Seq(
        Option.when(hostGiB < MinFreeGiB)(
          s"only $hostGiB GiB free on the drive holding $home, which holds the podman machine's disk by default"),
        Option.when(machineGiB < MinFreeGiB)(
          s"only $machineGiB GiB free in the podman machine's home (podman system df shows what holds it)"),
      ).flatten.mkString("; ") + s"; free $MinFreeGiB GiB or more first"
    override def toString: String = s"$hostGiB GiB on the host's home drive, $machineGiB GiB in the podman machine"

  def freeSpace(vm: Vm): FreeSpace =
    FreeSpace(
      Files.getFileStore(Path.of(sys.props("user.home"))).getUsableSpace / (1L << 30),
      vm.line("df -Pk ~ | awk 'NR == 2 { print int($4 / 1048576) }'").toLongOption.getOrElse(-1L),
    )

  /** The environment step. It refuses to run without a default podman machine, without sudo in it, or with less
    * than MinFreeGiB free on the host's home drive or in the podman machine. It records the podman machine's user,
    * kernel, podman, cgroup manager, runtime and size. It sets up the pseudo filesystems; the scratch
    * directory, made afresh on the share, whose mount is written to OUT/findmnt.txt; and the pin root. */
  def readVmFacts(transcript: Transcript, vm: Vm, out: Path, scratchDir: Path, scratchDirVm: String,
      pinRoot: String): Either[Int, VmFacts] =
    transcript.step("environment")
    for
      _ <- transcript.refuse(podman(transcript, Seq("machine", "inspect", "--format", "{{.State}}")).ok,
        "no default podman machine")
      _ <- transcript.refuse(vm("sudo -n true").ok, "sudo -n fails in the podman machine")
      free = freeSpace(vm)
      _ <- transcript.refuse(free.enough, free.shortfall)
    yield
      transcript.info(s"free: $free")
      val uid = vm.line("id -u")
      val kernel = vm.line("uname -r")
      val manager = vm.line("podman info --format '{{.Host.CgroupManager}}'")
      val runtime = vm.line("podman info --format '{{.Host.OCIRuntime.Name}} {{.Host.OCIRuntime.Version}}'")
        .linesIterator.nextOption().getOrElse("")
      val podmanVersion = host(transcript, Seq("podman", "--version")).text.trim
      transcript.info(
        s"podman machine user uid=$uid kernel=$kernel podman=$podmanVersion cgroup manager=$manager runtime=$runtime",
      )
      val cpus = vm.line("nproc")
      val memory = vm.line("awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo")
      transcript.info(s"podman machine cpus=$cpus memory=$memory MiB")
      mountPseudoFilesystems(vm)
      transcript.info(s"lsm=${vm.line("sudo -n cat /sys/kernel/security/lsm")}")
      vm(s"rm -rf ${quoted(scratchDirVm)}")
      Files.createDirectories(scratchDir)
      val findmnt = vm(s"findmnt -T ${quoted(scratchDirVm)} -o TARGET,SOURCE,FSTYPE,OPTIONS").text
      Files.writeString(out / "findmnt.txt", findmnt)
      val fsType = vm.line(s"findmnt -T ${quoted(scratchDirVm)} -n -o FSTYPE")
      transcript.info(s"share: ${findmnt.linesIterator.drop(1).nextOption().getOrElse("?")}, type $fsType")
      vm(s"sudo -n mkdir -p $pinRoot")
      VmFacts(uid, kernel, manager, runtime, podmanVersion, fsType, cpus, memory)

  /** Builds the suite image on the host, for the podman machine's kernel, from a context of the files that
    * SUITE_DIR/sources.txt lists, copied under the scratch directory. Returns their digest
    * (sourcesDigest), which the evidence document's sections name and ../SourceDigestCheck.scala
    * recomputes, or Left 2 when the build fails. */
  def buildSuiteImage(transcript: Transcript, suiteDir: Path, scratchDir: Path, image: String, kernel: String)
      : Either[Int, String] =
    val sources = suiteSources(suiteDir)
    val context = scratchDir / "build-context"
    Files.createDirectories(context)
    sources.foreach: source =>
      Files.copy(suiteDir / source, context / source.getFileName.toString, StandardCopyOption.REPLACE_EXISTING)
    val digest = sourcesDigest(suiteDir)
    transcript.info(s"sources digest=$digest over ${sources.mkString(" ")}")
    val build = host(
      transcript,
      Seq("podman", "build", "--build-arg", s"BUILD_KERNEL=$kernel", "-t", image, "-f",
        (context / "Containerfile").toString, context.toString),
    )
    for _ <- transcript.refuse(build.ok, s"the suite image failed to build; the build log is in ${transcript.path}")
    yield digest

  /** The procedure's digest, over the driver and what it runs. It says which measurement ran. No check
    * reads it, since the evidence document's sections name only the compiled sources' digest. */
  def procedureSha(transcript: Transcript, files: Seq[Path]): String =
    val digest = sha256(files.map(Files.readAllBytes))
    transcript.info(s"procedure sha256=$digest over ${files.map(_.getFileName).mkString(" ")}")
    digest

  /** Extracts the image's /out into VM_DIR in the podman machine, through a container named
    * `<prefix>-extract`. Succeeds when each of the binaries is executable there. */
  def installSuite(vm: Vm, image: String, vmDir: String, prefix: String, binaries: Seq[String]): Output =
    vm(sh(
      Seq(
        "set -eu",
        s"mkdir -p $vmDir",
        s"podman create --replace --name $prefix-extract $image >/dev/null",
        s"podman cp $prefix-extract:/out/. $vmDir/",
        s"podman rm $prefix-extract >/dev/null",
      ) ++ binaries.map(binary => s"test -x $vmDir/$binary")*,
    ))

  /** Writes OUT/build.txt: the digests given, then the compiler, the build's kernel and the objects'
    * hashes that the image recorded. Also printed as one INFO line. */
  def recordBuild(transcript: Transcript, vm: Vm, out: Path, vmDir: String, digests: Seq[String]): Unit =
    val buildText = digests.map(_ + "\n").mkString +
      vm(s"cat $vmDir/clang-version.txt $vmDir/build-kernel.txt $vmDir/objects.sha256").text
    Files.writeString(out / "build.txt", buildText)
    transcript.info(buildText.linesIterator.mkString(" "))

  /** The installation's record of the installed object's tags, made once under the running kernel. Making it
    * runs the same verifier pass as the launcher's --build (ko-agent-fs/bpf/doc/architecture.md,
    * "Lifecycle", 3). */
  def recordTags(transcript: Transcript, vm: Vm, readback: String, tagsFile: String): Output =
    val tags = vm(s"sudo -n $readback tags policy.bpf.o $tagsFile")
    lines(tags.text, "^tags ".r).foreach(transcript.info)
    transcript.check("the installed object's nine tags are recorded", field("programs", tags.text) == "9")
    tags

  // --- The launch ------------------------------------------------------------------------------------------

  /** A podman machine command that unpins every session's pins under the pin root, run as root. On macOS the
    * podman machine mounts bpffs with mode 0700, so the podman machine user's glob of the pin root matches
    * nothing. */
  def unpinEvery(controller: String, pinRoot: String): String =
    s"sudo -n sh -c 'for d in $pinRoot/*; do [ -e $$d ] && $controller unpin $$d; done'"

  /** An attach cgroup's sysfs path and the `--cgroup-parent` value that puts a container in it. */
  case class Cgroup(path: String, parent: String)

  /** The `app.slice` of the podman machine user's manager, under which cgroupfs drivers make their cgroups. */
  def appSlice(uid: String): String = s"/user.slice/user-$uid.slice/user@$uid.service/app.slice"

  /** Step 1 of "Lifecycle" for one session. Under systemd it is a transient slice held by a unit; under
    * cgroupfs, a directory in the user's delegated subtree. The unit is `<prefix>-hold-<session>`, holding
    * `<prefix>-<session>.slice`; the directory is `<prefix>-<session>` under the app slice. */
  def attachCgroup(vm: Vm, manager: String, uid: String, prefix: String, session: String): Cgroup =
    if manager == "systemd" then
      vm(sh(
        s"systemctl --user stop $prefix-hold-$session 2>/dev/null",
        "systemctl --user reset-failed 2>/dev/null",
        s"systemd-run --user --unit=$prefix-hold-$session --slice=$prefix-$session.slice /usr/bin/sleep infinity",
      ))
      val path = vm.line(s"find /sys/fs/cgroup/user.slice -type d -name $prefix-$session.slice 2>/dev/null | head -1")
      Cgroup(path, s"$prefix-$session.slice")
    else
      val parent = s"${appSlice(uid)}/$prefix-$session"
      vm(s"mkdir -p /sys/fs/cgroup$parent")
      Cgroup(s"/sys/fs/cgroup$parent", parent)

  /** Stops the hold unit under systemd, so that the hold by itself does not keep the slice populated. */
  def releaseHold(vm: Vm, manager: String, prefix: String, session: String): Unit =
    if manager == "systemd" then vm(s"systemctl --user stop $prefix-hold-$session")

  /** What teardown does to the attach cgroup of `attachCgroup` under each manager. */
  def removeCgroup(vm: Vm, manager: String, uid: String, prefix: String, session: String): Unit =
    if manager == "systemd" then
      vm(sh(s"systemctl --user stop $prefix-hold-$session $prefix-$session.slice 2>/dev/null", "true"))
    else
      val path = s"/sys/fs/cgroup${appSlice(uid)}/$prefix-$session"
      vm(sh(s"rmdir $path/proof 2>/dev/null", s"rmdir $path"))

  /** Step 3's proof: `fixture run` over the proof fixture, run by a process of the launcher's own below
    * the attach cgroup.
    *
    *   - Under systemd, the process runs in a scope under the slice.
    *   - Under cgroupfs, it joins a leaf below the directory, because a cgroup with controllers enabled
    *     for its children cannot hold a process of its own.
    *   - The join needs write access to the common ancestor's cgroup.procs. An ssh session's cgroup has no
    *     user-owned ancestor in common with the delegated subtree, so a transient scope of the user
    *     manager runs first and prints the cgroup it joins from ("Lifecycle on WSL podman"). */
  def runProof(vm: Vm, manager: String, cgroup: Cgroup, fixture: String, proofVm: String, rulesVm: String,
      flags: Seq[String] = Seq.empty): Output =
    val run = (Seq(fixture, "run", quoted(proofVm), quoted(rulesVm)) ++ flags).mkString(" ")
    if manager == "systemd" then vm(s"systemd-run --user --scope --slice=${cgroup.parent} -q $run")
    else
      val leaf = quoted(s"${cgroup.path}/proof")
      val joined = s"echo join from=$$(cat /proc/self/cgroup) to=$leaf; exec $fixture join $leaf $run"
      vm(sh(s"mkdir -p $leaf && systemd-run --user --scope -q sh -c ${quoted(joined)}", s"rmdir $leaf"))
