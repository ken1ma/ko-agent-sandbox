#!/usr/bin/env -S scala shebang
//> using scala 3.10.1
//> using file ../PodmanTestHelper.scala
//> using file ../../../../../src/main/scala/SourceDigest.scala
//> using file ../../../../../src/test/scala/HostDriver.scala
//> using file ../../../../../src/main/scala/BpfCorpus.scala

// The policy suite of ko-agent-fs/bpf/doc/evidence.md ("Suites", policy), in one run, on the podman
// machine of either host. Run it on the HOST, from the repository root, with the default podman machine
// running:
//
//     ko-agent-fs/bpf/test/podman/policy/Policy.scala [--out DIR] [--platform mac|windows]
//
// The first line hands the file to the `scala` runner's `shebang` sub-command, which passes everything
// after the file as the program's arguments. On Windows, where no shebang runs, use
// `scala shebang ko-agent-fs\bpf\test\podman\policy\Policy.scala [options]`. The `using file` line
// pulls in ../PodmanTestHelper.scala, which every driver shares; this file holds the suite's own rows
// and readers.
//
// What it does:
//
// - It builds the suite image (Containerfile) from a context assembled out of the files sources.txt
//   lists, among them the policy program, the controller, the read-back and the fixture of
//   ko-agent-fs/bpf/. The shipped controller attaches each session's policy from records the fixture
//   writes, and the read-back verifies it, so the corpus runs against maps filled as a launch fills
//   them; inspect.c reads the program's own maps.
// - It extracts /out into the podman machine under ~/.local/share/ko-agent-sandbox/bpftest-policy.
// - It runs the suite's rows through `podman machine ssh` and the podman machine's sudo, and prints each as
//   PASS, FAIL or INFO.
// - It prints every line and appends it to OUTDIR/transcript.log (default: out-macos/ or out-wsl-podman/
//   beside this script, ignored by git). The files the rows produce go beside it. Send OUTDIR back:
//   "Policy on macOS" and "Policy on WSL podman" are filled from the transcript.
//
// The rows, in order:
//
// - the environment and the kernel's preemption mode;
// - the verifier's answer to the policy program's nine hooks, with the full log of the two largest;
// - the corpus (exercise.c) on a fixture laid out as a workspace, with the defaults' rules, a freed
//   file, a relocated hook directory, a symlink to a program outside the workspace and a symlinked
//   `.claude` (the alias); and on a workspace whose `.git` is a pointer file with host-made hard links;
// - ordinary git in a clone of this repository;
// - host git in a `.git` the session made, without HEAD;
// - the torn-name race and the concurrency storm;
// - the scratch slots, used up by hand;
// - the socket rules by default;
// - a second host share;
// - the walk's cost in pairs beside a bare container, and the jited barrier;
// - the NTFS short-name form under its flag, and on Windows the short name NTFS serves;
// - without `git-write`: git reads, and nothing in a gitdir changes;
// - under `unix-socket`, the socket corpus, and descriptors passed between four sandboxes: a live
//   session, a second session of the workspace under a later rule file, a session of another
//   workspace and a read-only session;
// - the namespaces and mounts that a generated seccomp profile refuses.
//
// The platforms differ only in data:
//
// - the cgroup manager podman reports (a transient slice under systemd; a directory under the user's
//   delegated subtree under cgroupfs);
// - the path at which the podman machine serves a host directory (the same path on macOS;
//   /mnt/<drive>/... on Windows);
// - where a second share of the share's type is found (/private/tmp on macOS; the D: drive on
//   Windows);
// - the short name NTFS serves, and the output directory's name.
//
// Every command in the podman machine is one line without double quotes, since double quotes inside an
// argument do not reach the podman machine from Windows.
// --platform makes the driver act as that platform where the detection must be overridden, as in a
// dry run against fake commands.
//
// It creates the following, and removes all of it on exit:
//
// - the fixture under the repository's tmp/, which git ignores and the podman machine mounts;
// - a directory on the second share;
// - four attach cgroups ko-agent-bpftest-policy-* with their transient units;
// - two podman volumes, the second standing for `~`;
// - pins under /sys/fs/bpf/ko-agent-bpftest-policy in the podman machine;
// - containers labelled ko-agent-bpftest-policy.

import scala.util.matching.Regex

import java.nio.file.{Files, Path}
import java.util.Base64

import agentsandbox.launcher.BpfCorpus

import agentsandbox.launcher.HostDriver.*
import PodmanTestHelper.*

@main def suite(args: String*): Unit = Policy.run(args)

object Policy:

  /** Where a second host share of the share's type is found, when the host has one: another mount of
    * the macOS podman machine, or the D: drive on Windows. */
  def secondShareRoot(platform: Platform): Option[Path] =
    val root = platform match
      case Platform.Mac => Path.of("/private/tmp")
      case Platform.Windows => Path.of("D:\\")
    Option.when(Files.isDirectory(root))(root)

  case class SuiteOptions(
      out: Option[Path] = None,
      platform: Option[Platform] = None,
  )

  def parseOptions(args: Seq[String]): Either[String, SuiteOptions] =
    def loop(rest: Seq[String], options: SuiteOptions): Either[String, SuiteOptions] = rest match
      case Seq() => Right(options)
      case Seq("--out", value, tail*) => loop(tail, options.copy(out = Some(Path.of(value).toAbsolutePath)))
      case Seq("--platform", value, tail*) =>
        Platform.named(value).flatMap(platform => loop(tail, options.copy(platform = Some(platform))))
      case Seq(other, _*) => Left(s"unknown option $other; see the header of Policy.scala")
    loop(args, SuiteOptions())

  // --- The pure parts: what the transcript's figures are read with -----------------------------------------

  /** KEY's value in every line holding it, as `inspect stats` prints one line per hook. */
  def numbers(key: String, text: String): Seq[Long] =
    raw"(?m)(?:^|(?<=\s))${Regex.quote(key)}=(-?\d+)".r.findAllMatchIn(text).map(_.group(1).toLong).toSeq

  /** The median; the lower middle value for an even count; 0 for none. */
  def median(values: Seq[Long]): Long =
    if values.isEmpty then 0 else values.sorted.apply((values.length + 1) / 2 - 1)

  /** A text's last line, which is where a binary prints its summary. */
  def lastLine(text: String): String = text.linesIterator.toSeq.lastOption.getOrElse("")

  /** The deepest tracked path of `git ls-files`' output, by its count of components. */
  def deepestOf(lsFiles: String): Option[String] =
    lsFiles.linesIterator.map(_.trim).filter(_.nonEmpty).toSeq.maxByOption(_.count(_ == '/'))

  /** The short name `dir /x` lists for `.vscode`, when NTFS generates one. */
  def shortNameOf(dirX: String): Option[String] =
    val shortLine = raw"\s(\S+~\d\S*)\s+\.vscode\s*$$".r
    dirX.linesIterator.flatMap(line => shortLine.findFirstMatchIn(line).map(_.group(1))).nextOption()

  /** The differences of one walk-cost pair (policy minus bare, in ns), and the transcript's line for it. */
  case class WalkPair(n: Int, first: String, policy: String, bare: String):
    def difference(key: String): Long = number(key, policy) - number(key, bare)
    def rdwr: Long = difference("open_rdwr_ns")
    def rdonly: Long = difference("open_rdonly_ns")
    def lstat: Long = difference("lstat_ns")
    def policyRdwr: Long = number("open_rdwr_ns", policy)
    def bareRdwr: Long = number("open_rdwr_ns", bare)
    def failed: Long = number("failed", policy) + number("failed", bare)
    def line: String =
      s"walk-pair n=$n first=$first rdwr=$rdwr rdonly=$rdonly lstat=$lstat policy_rdwr=$policyRdwr " +
        s"bare_rdwr=$bareRdwr failed=$failed"

  /** The profile that "Mounts" relies on, derived from the podman machine's default profile. It holds the part
    * of the launcher's own profile (SeccompProfile.scala) that the `exercise namespaces` rows need:
    *
    *   - a user namespace is refused with EPERM, by the flag of clone and unshare;
    *   - clone3 answers ENOSYS;
    *   - the mount family answers EPERM, by rules of its own, since the podman machine's default action is
    *     ENOSYS.
    *
    * The podman machine's python3 runs it over the podman machine's own file, which its podman serves. */
  val SeccompGenerator: String =
    """import json, sys
      |profile = json.load(open(sys.argv[1]))
      |mounts = ["mount", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount", "open_tree", "open_tree_attr",
      |          "mount_setattr", "umount2", "umount", "pivot_root"]
      |family = set(mounts) | {"clone", "clone3", "unshare"}
      |for entry in profile["syscalls"]:
      |    entry["names"] = [name for name in entry["names"] if name not in family]
      |profile["syscalls"] = [entry for entry in profile["syscalls"] if entry["names"]]
      |CLONE_NEWUSER = 0x10000000
      |rules = [{"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38},
      |         {"names": mounts, "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]
      |for name in ("clone", "unshare"):
      |    rules.append({"names": [name], "action": "SCMP_ACT_ERRNO", "errnoRet": 1,
      |        "args": [{"index": 0, "value": CLONE_NEWUSER, "valueTwo": CLONE_NEWUSER, "op": "SCMP_CMP_MASKED_EQ"}]})
      |    rules.append({"names": [name], "action": "SCMP_ACT_ALLOW",
      |        "args": [{"index": 0, "value": CLONE_NEWUSER, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]})
      |profile["syscalls"] = rules + profile["syscalls"]
      |json.dump(profile, open(sys.argv[2], "w"))
      |""".stripMargin

  /** The `exercise namespaces` rows the profile itself refuses. `unshare_newns` is not among them: the
    * profile admits `unshare` without CLONE_NEWUSER, and only a missing CAP_SYS_ADMIN refuses it. */
  val RefusedByProfile = Seq("unshare_newuser", "mount", "fsopen", "open_tree", "move_mount", "fsmount", "fspick",
    "mount_setattr", "umount2", "pivot_root")

  // --- The run ---------------------------------------------------------------------------------------------

  val VmDir = ".local/share/ko-agent-sandbox/bpftest-policy"
  val Controller = s"./$VmDir/controller"
  val Readback = s"./$VmDir/readback"
  val FixtureBin = s"./$VmDir/fixture"
  val Inspect = s"./$VmDir/inspect"
  val TagsFile = s"$VmDir/tags.txt"
  val Exercise = "/out/exercise"
  val PinRoot = "/sys/fs/bpf/ko-agent-bpftest-policy"
  val SuiteImage = "ko-agent-bpftest:policy"
  val Volume = "ko-agent-bpftest-policy-vol"
  val HomeVolume = "ko-agent-bpftest-policy-home"
  val Label = "ko-agent-bpftest-policy"
  val Sessions = 1 to 4
  val WalkCount = 2000
  val WalkPairs = 5
  val RaceSeconds = 5
  val StormProcesses = 16
  val StormSeconds = 5
  /** The named containers the descriptor and slot rows start detached. */
  val Server = "ko-agent-bpftest-policy-srv"
  val Receiver = "ko-agent-bpftest-policy-rcv"
  val Slot = "ko-agent-bpftest-policy-slot"

  /** What the run leaves besides its containers: the pins, the attach cgroups, the volumes, the second
    * share's directory and the scratch directory. */
  def removeLeftovers(platform: Platform, scratchDir: Path, secondShare: Option[Path], transcript: Transcript,
      vm: Vm): Unit =
    vm(sh(
      s"[ -x $Controller ] && ${unpinEvery(Controller, PinRoot)}",
      s"sudo -n rmdir $PinRoot 2>/dev/null",
      "systemctl --user stop " + Sessions.map(n => s"$Label-hold-$n").mkString(" ") + " " +
        Sessions.map(n => s"ko-agent-bpftest-policy-$n.slice").mkString(" ") + " 2>/dev/null",
      "systemctl --user reset-failed 2>/dev/null",
      s"rmdir $AppSliceGlob/ko-agent-bpftest-policy-? 2>/dev/null",
      s"rm -rf ${quoted(vmPath(platform, scratchDir.toString))}",
      "true",
    ))
    host(transcript, Seq("podman", "volume", "rm", "-f", Volume, HomeVolume))
    secondShare.foreach(removeTree(platform, _))
    removeTree(platform, scratchDir)

  /** The fixture on the share:
    *
    *   - the podman machine paths of the tree laid out as a workspace, of the tree whose `.git` is a pointer
    *     file, of the clone of this repository, and of the scratch directory that holds them, which is
    *     the policies' workspace;
    *   - the records the fixture wrote: A and B over every root, under the two rule files; C only over
    *     the clone, under A's rules;
    *   - the clone's deepest tracked file;
    *   - the four attach cgroups, one per session;
    *   - the volume that the policy records as a root, on its superblock's type;
    *   - whether the share let the host make the FIFO that the fifo rows use. */
  case class Fixture(
      fsType: String,
      tree: String,
      pointerTree: String,
      repoClone: String,
      workspace: String,
      recordsA: String,
      recordsB: String,
      recordsC: String,
      deepest: String,
      deepestDepth: Int,
      cgroups: Map[Int, Cgroup],
      volumeMountpoint: String,
      volumeFsType: String,
      hostFifo: Boolean,
  ):
    def hostFifoPath: String = s"$tree/apps/host-fifo"

  /** The guarded paths of records A and B, below the scratch directory: the corpus's roots, then the clone
    * as a workspace with its guarded `.git`. */
  val GuardedA: Seq[(String, String)] =
    BpfCorpus.Roots ++ Seq("workspace" -> "repo", "guarded-git" -> "repo/.git")

  /** A link the controller pinned for SESSION's policy, which `inspect` reads the program's maps through. */
  def linkPin(session: String, hook: String): String = s"$PinRoot/$session/links/$hook"

  def run(args: Seq[String]): Unit =
    val options = orExit(parseOptions(args))
    val platform = orExit(Platform.resolve(options.platform))
    val repoDir = orExit(repositoryRoot(s"$SuitesPath/policy/sources.txt", s"$SuitesPath/policy/exercise.c"))
    val suiteDir = repoDir / SuitesPath / "policy"
    val out = options.out.getOrElse(suiteDir / platform.outDir)
    Files.createDirectories(out)
    val transcript = Transcript(out / "transcript.log")
    val vm = Vm(transcript)
    // Under the repository's ignored tmp/, on the share the podman machine mounts, as the lifecycle suite keeps its
    // fixtures.
    val name = s"ko-agent-bpftest-policy.${ProcessHandle.current().pid()}"
    val scratchDir = repoDir / "tmp" / name
    val secondShare = secondShareRoot(platform).map(_ / name)
    val cleanup = Cleanup(transcript, Label, () => removeLeftovers(platform, scratchDir, secondShare, transcript, vm))
    runMeasured(transcript, cleanup):
      Measurement(platform, suiteDir, repoDir, out, transcript, vm, scratchDir, secondShare).measure()

  /** The suite as steps. Each gives `Right` with what the next step needs, or `Left` with the exit
    * status after saying why: 2 for a refusal before any row is measured, 1 for a gate the transcript
    * records as FAIL. */
  class Measurement(
      platform: Platform,
      suiteDir: Path,
      repoDir: Path,
      out: Path,
      transcript: Transcript,
      vm: Vm,
      scratchDir: Path,
      secondShare: Option[Path],
  ):
    import transcript.{check, gate, info, log, refuse, step}
    private val scratchDirVm = vmPath(platform, scratchDir.toString)
    private val repoDirVm = vmPath(platform, repoDir.toString)
    private val treeDir = scratchDir / BpfCorpus.Tree
    private val pointerTreeDir = scratchDir / BpfCorpus.PointerTree
    private val pinA = linkPin("a", "file_open")

    def measure(): Int =
      val outcome =
        for
          facts <- readVmFacts()
          _ <- buildAndInstall(facts)
          _ <- verifier()
          fixture <- prepareFixture(facts)
          _ <- attachLiveSession(fixture)
        yield
          corpusGitRaceStormSocketsWalk(fixture)
          shortNames(fixture)
          withoutGitWrite(fixture)
          unixSockets(fixture)
          seccompProfile(fixture)
          if transcript.failed == 0 then 0 else 1
      outcome.merge

    // --- The containers: the suite image holds the exerciser at /out/exercise and git -----------------------

    /** `--userns=keep-id`, so files on the share belong to the user. The volume is at /vol, the stand-in
      * for `~` at /home2, and this repository is mounted read-only for the clone. The exerciser runs
      * without podman's seccomp profile, so that what a row sees is the hooks' answer; one row runs under
      * a generated profile. */
    private def exerciserOptions: Seq[String] = Seq(
      "--userns=keep-id", "--security-opt", "seccomp=unconfined", s"--label=$Label=1",
      s"--volume=$scratchDir:$scratchDirVm", s"--volume=$Volume:/vol", s"--volume=$HomeVolume:/home2",
      s"--volume=$repoDir:$repoDirVm:ro",
    )

    private def cgroupOption(fixture: Fixture, session: Int): Seq[String] =
      if session == 0 then Seq.empty else Seq(s"--cgroup-parent=${fixture.cgroups(session).parent}")

    /** Runs a shell script in a container under attach cgroup `session`, or outside any policy for 0. */
    private def inSession(fixture: Fixture, session: Int, script: String): Output =
      host(transcript, Seq("podman", "run", "--rm") ++ cgroupOption(fixture, session) ++ exerciserOptions ++
        Seq(SuiteImage, "sh", "-c", script))

    private def outside(script: String): Output =
      host(transcript, Seq("podman", "run", "--rm") ++ exerciserOptions ++ Seq(SuiteImage, "sh", "-c", script))

    /** Starts a named container, detached, under `session`. `collect` waits for it and returns its log. */
    private def detached(fixture: Fixture, name: String, session: Int, argv: Seq[String]): Unit =
      host(transcript, Seq("podman", "rm", "-f", name))
      host(transcript, Seq("podman", "run", "-d", "--name", name) ++ cgroupOption(fixture, session) ++
        exerciserOptions ++ Seq(SuiteImage) ++ argv)

    private def logsOf(name: String): String = host(transcript, Seq("podman", "logs", name)).text

    private def collect(name: String): String =
      host(transcript, Seq("podman", "wait", name))
      val logs = logsOf(name)
      host(transcript, Seq("podman", "rm", "-f", name))
      logs

    /** The server's `serve listening` line, polled for up to ten seconds. */
    private def awaitListening(name: String): Unit =
      var tries = 0
      while tries < 50 && !logsOf(name).contains("serve listening") do
        Thread.sleep(200)
        tries += 1

    // --- The steps ------------------------------------------------------------------------------------------

    def readVmFacts(): Either[Int, VmFacts] =
      PodmanTestHelper.readVmFacts(transcript, vm, out, scratchDir, scratchDirVm, PinRoot).map: facts =>
        // The preemption mode decides whether a task can be preempted inside the program ("Suites",
        // policy). debugfs shows it.
        vm("sudo -n sh -c 'findmnt -n /sys/kernel/debug >/dev/null || mount -t debugfs debugfs /sys/kernel/debug'")
        val preemption = vm.line("sudo -n cat /sys/kernel/debug/sched/preempt 2>/dev/null || echo unavailable")
        info(s"preemption mode: $preemption")
        facts

    def buildAndInstall(facts: VmFacts): Either[Int, Unit] =
      step("build and install the suite")
      for builtDigest <- buildSuiteImage(transcript, suiteDir, scratchDir, SuiteImage, facts.kernel)
      yield
        check(
          "suite installed in the podman machine",
          installSuite(vm, SuiteImage, VmDir, Label, Seq("controller", "readback", "fixture", "inspect")).ok,
        )
        recordBuild(transcript, vm, out, VmDir, Seq(s"sources digest=$builtDigest"))
        recordTags(transcript, vm, Readback, TagsFile)
        Files.writeString(out / "policy.bpf.asm", vm(s"cat $VmDir/policy.bpf.asm").text)

    def verifier(): Either[Int, Unit] =
      step("verifier: the policy program's nine hooks")
      val load = vm(s"sudo -n $Inspect load policy.bpf.o")
      Files.writeString(out / "verifier-policy.txt", load.text)
      transcript.indent(lines(load.text, "^(load|verifier|prog) ".r).mkString("\n"))
      check(
        "the policy program's nine hooks load, alone and together",
        load.text.linesIterator.count(_.contains(" ok=1")) == 10 && load.ok,
      )
      val mostInsns = numbers("verified_insns", load.text).maxOption
      info(
        s"the most instructions the verifier processed for one program: ${mostInsns.getOrElse("none")}, of the " +
          "limit 1,000,000",
      )
      // The gate's budget ("Suites", policy): a program near the limit would fail to load at the next
      // change of the walk.
      val within = check(
        "every program verifies within 500,000 instructions, half the limit",
        mostInsns.exists(_ <= 500000),
      )
      Seq("inode_rename", "inode_symlink").foreach: program =>
        val logged = vm(s"sudo -n $Inspect verifier-log policy.bpf.o $program /tmp/$program.log")
        lines(logged.text, "^verifier ".r).foreach(log)
        val encoded = vm(s"gzip -c /tmp/$program.log | base64 -w0")
        scala.util.Try(Base64.getDecoder.decode(encoded.text.trim)) match
          case scala.util.Success(bytes) if encoded.ok => Files.write(out / s"policy-$program.log.gz", bytes)
          case _ => info(s"the verifier log of $program could not be read: ${encoded.text.trim}")
      info(s"the logs are in ${out / "policy-inode_rename.log.gz"} and policy-inode_symlink.log.gz")
      Either.cond(within, (), 1)

    /** The tree, and the host-made hard links: to the guarded files, made on the host as the FUSE backend's
      * test makes them, and to the submodule worktree's pointer file, in another directory. NTFS itself
      * serves `GIT~1` as the pointer file's short name, so the link at that name may be refused there;
      * the name NTFS serves then stands in. */
    private def makeFixture(tree: String): Output =
      val made = outside(s"$Exercise make-tree $tree")
      BpfCorpus.ShortNameLinks.foreach: (link, target) =>
        try Files.createLink(scratchDir.resolve(link), scratchDir.resolve(target))
        catch case ex: Exception => info(s"hard link $link: ${ex.getMessage}; the name NTFS serves stands in")
      BpfCorpus.RequiredLinks.foreach: (link, target) =>
        Files.createLink(scratchDir.resolve(link), scratchDir.resolve(target))
      made

    def prepareFixture(facts: VmFacts): Either[Int, Fixture] =
      step("fixtures, clone, volume and the attach cgroups")
      val cgroups =
        Sessions.map(session => session -> attachCgroup(vm, facts.manager, facts.uid, Label, session.toString)).toMap
      for _ <- gate(
          s"four attach cgroups exist under the user's manager: ${cgroups(1).path}",
          Sessions.forall(session => cgroups(session).path.nonEmpty),
        )
      yield
        // The persistent volume, whose root the policy records, and a second volume standing for `~`,
        // which shares its superblock ("Environment evidence").
        host(transcript, Seq("podman", "volume", "create", Volume))
        host(transcript, Seq("podman", "volume", "create", HomeVolume))
        val volumeMountpoint = vm.line(s"podman volume inspect --format '{{.Mountpoint}}' $Volume")
        val volumeFsType = vm.line(s"findmnt -T ${quoted(volumeMountpoint)} -n -o FSTYPE")
        info(s"the volume's mountpoint in the podman machine: $volumeMountpoint, on $volumeFsType")
        val tree = s"$scratchDirVm/${BpfCorpus.Tree}"
        val pointerTree = s"$scratchDirVm/${BpfCorpus.PointerTree}"
        val repoClone = s"$scratchDirVm/repo"
        makeFixture(tree)
        val inodes = vm(s"stat -c %i ${quoted(s"$pointerTree/.git")} ${quoted(s"$pointerTree/GIT~1")}").text
          .linesIterator.filter(_.matches("\\d+")).toSeq
        check(
          s"GIT~1 names the pointer file's inode in the podman machine: ${inodes.mkString(" ")}",
          inodes.length == 2 && inodes(0) == inodes(1),
        )
        // The clone is made in a container, with the suite image's git, from the repository mounted
        // read-only. This way works the same on both hosts.
        val cloned = outside(s"git -c safe.directory='*' clone --quiet $repoDirVm $repoClone")
        if cloned.text.trim.nonEmpty then info(s"clone: ${cloned.text.linesIterator.mkString(" ")}")
        check(
          "the fixtures and a clone of this repository exist on the share",
          Files.isRegularFile(treeDir / ".git" / "config") && Files.isRegularFile(pointerTreeDir / ".git") &&
            Files.isDirectory(scratchDir / "repo" / ".git"),
        )
        val fixtureCheck = outside(s"$Exercise check $tree")
        check(
          s"the fixture holds every operand the corpus needs: ${lastLine(fixtureCheck.text)}",
          field("gaps", fixtureCheck.text) == "0",
        )
        // The fixture is laid out again after the check, which ran the allowed cases on it.
        removeTree(platform, treeDir)
        removeTree(platform, pointerTreeDir)
        val made = makeFixture(tree)
        // The FIFO the host made for the `fifo` group and for the descriptor row below. A share may
        // refuse to make one; the cases on it are then skipped, and the transcript says so.
        val fifoLine = lines(made.text, "^made fifo".r).mkString(" ")
        val hostFifo = vm(s"test -p ${quoted(s"$tree/apps/host-fifo")}").ok
        if hostFifo then info(s"the host FIFO $tree/apps/host-fifo exists: $fifoLine")
        else info(s"the share refused the host FIFO: $fifoLine; its rows are skipped")
        val deepest = deepestOf(outside(s"cd $repoClone && git ls-files").text).getOrElse("")
        val deepestDepth = deepest.count(_ == '/') + 1
        val (rulesA, rulesB) = BpfCorpus.ruleFiles(stripRules(Files.readString(repoDir / RuleDefaults)))
        Files.writeString(scratchDir / "rules-a.txt", rulesA.mkString("", "\n", "\n"))
        Files.writeString(scratchDir / "rules-b.txt", rulesB.mkString("", "\n", "\n"))
        info(s"rule lines: ${rulesA.length} in A, ${rulesB.length} in B")
        // The records, as the guard would write them for these trees: the fixture's stand-in, which a
        // launch's proof reads too.
        def records(name: String, rules: String, guarded: Seq[(String, String)]): String =
          val path = s"$scratchDirVm/records-$name.bin"
          val written = vm(s"$FixtureBin records $scratchDirVm/$rules $path " +
            guarded.map((kind, rel) => s"--guarded $kind=$rel").mkString(" "))
          transcript.indent(lines(written.text, "^(records|alias) ".r).mkString("\n"))
          if name == "a" then
            val partialLines = lines(written.text, "^alias ".r).mkString.split("partial_lines=").lift(1).getOrElse("")
            check(
              "records A: 128 rules, and the alias context of .claude holds the five .claude lines as partial matches",
              field("rule_count", written.text) == "128" && partialLines.count(_ == ',') >= 4,
            )
          path
        Fixture(facts.fsType, tree, pointerTree, repoClone, scratchDirVm,
          records("a", "rules-a.txt", GuardedA), records("b", "rules-b.txt", GuardedA),
          records("c", "rules-a.txt", Seq("workspace" -> "repo")),
          deepest, deepestDepth, cgroups, volumeMountpoint, volumeFsType, hostFifo)

    /** A session's policy on cgroup SESSION, pinned at PIN, as a launch attaches it: the controller loads the
      * records RECORDS (none for a read-only session's), and the read-back verifies what the kernel then
      * holds. The output is the attach's and the verify's lines. */
    private def attach(fixture: Fixture, session: Int, pin: String, records: Option[String], flags: Option[String],
        hooks: Seq[String]): Output =
      vm(s"sudo -n $Controller unpin $PinRoot/$pin")
      val expectation = Seq(
        records.fold("--no-root")(path => s"--records $path"),
        s"--workspace ${fixture.workspace}",
        s"--volume ${fixture.volumeMountpoint}",
        flags.fold("")(value => s"--flags $value"),
        hooks.mkString(" "),
      ).filter(_.nonEmpty).mkString(" ")
      val cgroup = fixture.cgroups(session).path
      val attached = vm(s"sudo -n $Controller attach $cgroup $PinRoot/$pin $expectation")
      val verified = vm(s"sudo -n $Readback verify $cgroup --tags $TagsFile $expectation")
      val both = Output(if attached.ok && verified.ok then 0 else 1, attached.text + "\n" + verified.text)
      transcript.indent(lines(both.text, "^(root|attach|verify|refused|preloaded) ".r).mkString("\n"))
      both

    /** Whether ATTACHED holds HOOKS programs over RULES rules under FLAGS (the config word), read back alike. */
    private def attachedAs(attached: Output, hooks: Int, rules: Int, flags: Int): Boolean =
      attached.ok && field("hooks", attached.text) == hooks.toString &&
        field("rule_count", attached.text) == rules.toString && field("flags", attached.text) == flags.toString &&
        attached.has("verify ok=1")

    private def attachA(fixture: Fixture, flags: Option[String], hooks: Seq[String]): Output =
      attach(fixture, 1, "a", Some(fixture.recordsA), flags, hooks)

    def attachLiveSession(fixture: Fixture): Either[Int, Unit] =
      val attached = attachA(fixture, Some("git-write"), Hooks8)
      gate(
        "the live session's policy attached and read back, with 128 rules, one alias and thirteen roots",
        attachedAs(attached, 8, 128, 4) && field("roots", attached.text) == "13",
      )

    private def statsOf(pin: String): Output = vm(s"sudo -n $Inspect stats $pin")
    private def resetStats(pin: String): Unit = vm(s"sudo -n $Inspect reset-stats $pin")

    /** Runs a corpus group under session 1's policy, and checks that every refusal it saw came from the
      * program: a case's EPERM may come from elsewhere, so the program's denials over the run must number
      * at least the refusals the cases saw. */
    private def corpusOfProgram(fixture: Fixture, label: String, arguments: String): Unit =
      resetStats(pinA)
      val corpus = inSession(fixture, 1, s"$Exercise corpus ${fixture.tree} $arguments".trim)
      corpusMismatches(corpus)
      check(s"$label: ${corpusLine(corpus)}", field("mismatches", corpus.text) == "0")
      val refusals = corpus.text.linesIterator.count(_.contains(" got=deny"))
      val denials = numbers("denied", statsOf(pinA).text).sum
      check(
        s"$label: the program denied $denials calls over the run, at least the $refusals refusals the cases saw",
        denials >= refusals,
      )
    private def corpusMismatches(corpus: Output): Unit =
      transcript.indent(lines(corpus.text, "MISMATCH|UNSUPPORTED".r).mkString("\n"))
    private def corpusLine(corpus: Output): String = lines(corpus.text, "^corpus ".r).mkString(" ")

    def corpusGitRaceStormSocketsWalk(fixture: Fixture): Unit =
      step("the corpus, git in the clone, the race, the storm, sockets, a second share")
      val tree = fixture.tree
      val repoClone = fixture.repoClone
      corpusOfProgram(fixture, "the corpus", "")
      info(vm.line(s"sudo -n $Inspect last-decision $pinA"))
      val gitOk = inSession(fixture, 1,
        s"cd $repoClone && git status --short > /dev/null && git add -A && " +
          "git -c user.name=suite -c user.email=suite@example.invalid commit -q --allow-empty -m suite && " +
          "git checkout -q -b suite && git log -1 --oneline > /dev/null && git gc -q && echo GIT_OK")
      check("ordinary git in the clone: status, add, commit, branch, log, gc", gitOk.has("GIT_OK"))
      val gitConfig = inSession(fixture, 1,
        s"cd $repoClone && (git config suite.key value 2>&1 || echo CONFIG_REFUSED) && " +
          "(git init -q sub2 2>&1 || echo INIT_REFUSED)")
      check(
        "git config and git init in the clone are refused",
        gitConfig.has("CONFIG_REFUSED") && gitConfig.has("INIT_REFUSED"),
      )
      // Host git in a session-made `.git` without HEAD: git walks past it to the workspace's gitdir.
      val hostGit = outside(s"cd $tree/sub && git rev-parse --absolute-git-dir 2>&1").text.trim
      check(
        s"git outside the policy in sub/, whose .git has no HEAD, finds the workspace's gitdir: $hostGit",
        hostGit.contains(s"$tree/.git"),
      )
      // The torn-name race: the walks that overlapped a rename are the retries.
      resetStats(pinA)
      val race = inSession(fixture, 1, s"$Exercise race $tree $RaceSeconds")
      val raceStats = statsOf(pinA)
      transcript.indent(raceStats.text)
      check(
        s"the race: ${lines(race.text, "^race ".r).mkString(" ")}",
        field("succeeded", race.text) == "0" && numbers("gave_up", raceStats.text).sum == 0,
      )
      // The race ran if both renamers moved and a path the writer wrote changed its answer between
      // refused and absent, which only a move of its names causes. The torn reads that the walk caught
      // (its retries) are for information. Each dentry is validated over the read of its own name, a
      // window that a run hits 0 to 15 times ("Policy on macOS").
      check(
        "the race ran: both renamers moved, and paths the writer wrote changed between refused and absent",
        numbers("renames", race.text).forall(_ > 0) && numbers("renames", race.text).nonEmpty &&
          number("flips", race.text) > 0,
      )
      info(s"walks that read a torn name and were made again: ${numbers("retries", raceStats.text).sum}")
      // The storm: every decision is counted, none is wrong, and no call is denied for lack of a slot.
      resetStats(pinA)
      val storm = inSession(fixture, 1, s"$Exercise storm $tree $StormProcesses $StormSeconds")
      val stormStats = statsOf(pinA)
      transcript.indent(stormStats.text)
      transcript.indent(lines(storm.text, "^storm process".r).mkString("\n"))
      check(s"the storm: ${lines(storm.text, "^storm processes".r).mkString(" ")}", field("failed", storm.text) == "0")
      info(
        s"reentry: ${numbers("reentry", stormStats.text).sum} calls denied for want of a slot; the deepest nesting " +
          s"on one CPU: slot ${numbers("nested_max", stormStats.text).maxOption.getOrElse(0L)}",
      )
      slots(fixture)
      socketsByDefault(fixture)
      secondShareRow(fixture)
      walkCost(fixture)

    /** The slots, used up by hand. The guard word is set while an already running container waits, so
      * no call of the runtime's is in flight. That container's write then reads it back.
      *
      *   - With all four slots marked taken on every CPU, a write on the share is denied and counted.
      *   - With three marked, it runs in the fourth.
      *   - With all freed, it runs in the first again.
      *
      * The container waits for a marker that the podman machine's user makes outside the attach cgroup. It waits
      * only with shell builtins, since an exec's opens would meet the taken slots before the write. */
    private def slots(fixture: Fixture): Unit =
      val go = quoted(s"${fixture.tree}/slot-go")
      def slotWrite(mask: String, name: String): Output =
        detached(fixture, Slot, 1, Seq("sh", "-c",
          s"echo SLOT_WAITING; i=0; while [ ! -e $go ] && [ $$i -lt 100000000 ]; do i=$$((i + 1)); done; " +
            s"if [ ! -e $go ]; then echo SLOT_NO_MARKER; " +
            s"else (echo x > ${fixture.tree}/apps/$name) 2>&1 && echo SLOT_OK || echo SLOT_REFUSED; fi"))
        within(10)(host(transcript, Seq("podman", "logs", Slot), record = false).text.contains("SLOT_WAITING"))
        vm(sh(s"sudo -n $Inspect reset-stats $pinA", s"sudo -n $Inspect guard $pinA $mask", s"touch $go"))
        val logs = collect(Slot)
        vm(sh(s"sudo -n $Inspect guard $pinA 0", s"rm -f $go"))
        Output(0, logs)
      def createNested(stats: Output): String =
        lines(stats.text, "hook=inode_create".r).headOption.map(field("nested_max", _)).getOrElse("")
      val full = slotWrite("0xf", "slot-full")
      val fullStats = statsOf(pinA)
      check(
        "with every slot taken a write on the share is refused and counted as reentry: " +
          s"${numbers("reentry", fullStats.text).sum}",
        full.has("SLOT_REFUSED") && numbers("reentry", fullStats.text).sum > 0,
      )
      val three = slotWrite("0x7", "slot-three")
      check(
        "with three slots taken a write runs in the fourth: nested_max 3, no reentry",
        three.has("SLOT_OK") && createNested(statsOf(pinA)) == "3",
      )
      val freed = slotWrite("0", "slot-freed")
      check(
        "with the slots freed a write runs in the first again",
        freed.has("SLOT_OK") && createNested(statsOf(pinA)) == "0",
      )

    /** Sockets by default: refused beneath the volume, and allowed under /home2, the stand-in for `~` on
      * the volume's superblock. A socket bound there cannot be renamed or linked beneath the volume. A
      * `mv` into the workspace crosses superblocks and recreates the socket by mknod, which is refused
      * too. */
    private def socketsByDefault(fixture: Fixture): Unit =
      val sockets = inSession(fixture, 1,
        s"$Exercise bind /vol/s; $Exercise bind /home2/s; " +
          "(mv /home2/s /vol/s 2>&1 && echo MV_VOL_OK || echo MV_VOL_REFUSED); " +
          "(ln /home2/s /vol/s 2>&1 && echo LN_VOL_OK || echo LN_VOL_REFUSED); " +
          s"(mv /home2/s ${fixture.tree}/apps/s 2>&1 && echo MV_WS_OK || echo MV_WS_REFUSED)")
      def bindResult(path: String): String =
        lines(sockets.text, s"^bind path=${Regex.quote(path)} ".r).headOption.map(field("result", _)).getOrElse("")
      check(
        "a socket is refused beneath the volume and allowed under /home2",
        bindResult("/vol/s") == "EPERM" && bindResult("/home2/s") == "ok",
      )
      check(
        "a socket bound under /home2 cannot be renamed or linked beneath the volume, nor moved into the workspace",
        sockets.has("MV_VOL_REFUSED") && sockets.has("LN_VOL_REFUSED") && sockets.has("MV_WS_REFUSED"),
      )

    /** A second host share, bound into a container under the policy. Its superblock has the root's type,
      * but no walk on it meets a root. */
    private def secondShareRow(fixture: Fixture): Unit =
      secondShare match
        case None => info("second share: the host has none; not measured")
        case Some(dir) =>
          Files.createDirectories(dir)
          val dirVm = vmPath(platform, dir.toString)
          val shareType = vm.line(s"findmnt -T ${quoted(dirVm)} -n -o FSTYPE")
          val shareTarget = vm.line(s"findmnt -T ${quoted(dirVm)} -n -o TARGET")
          val fixtureTarget = vm.line(s"findmnt -T ${quoted(scratchDirVm)} -n -o TARGET")
          if shareType == fixture.fsType && shareTarget != fixtureTarget then
            val answer = host(transcript, Seq("podman", "run", "--rm", s"--cgroup-parent=${fixture.cgroups(1).parent}",
              "--userns=keep-id", "--security-opt", "seccomp=unconfined", s"--label=$Label=1",
              s"--volume=$dir:/share2", SuiteImage, "sh", "-c",
              "(echo x > /share2/f) 2>&1 && echo W_OK || echo W_REFUSED; " +
                "(mkdir /share2/d) 2>&1 && echo MKDIR_OK || echo MKDIR_REFUSED"))
            check(
              s"a write on a second share of the same type, bound into the container, is refused: " +
                answer.text.linesIterator.mkString(" "),
              answer.has("W_REFUSED"),
            )
          else
            info(
              s"second share: $dirVm is on $shareType at $shareTarget, the fixture's mount or another type; " +
                "not measured",
            )

    /** The walk's cost, in WalkPairs pairs of a container under the policy and one outside it.
      *
      *   - The policy's container comes first in the odd pairs, so that the order is not mixed up with the
      *     policy's effect.
      *   - Each container times WalkCount opens for writing, opens for reading (which the hook leaves
      *     before any walk), and lstats (which no hook sees).
      *   - The share's speed can drift within a pair by more than the walk costs ("Policy on macOS"). So
      *     the figure that shows the walk's cost is the program's own timer: file_open's mean over the pairs'
      *     write opens, read after them. */
    private def walkCost(fixture: Fixture): Unit =
      val command = s"$Exercise walk-cost ${fixture.repoClone}/${fixture.deepest} $WalkCount"
      resetStats(pinA)
      val pairs = (1 to WalkPairs).map: n =>
        val pair =
          if n % 2 == 1 then
            val policy = inSession(fixture, 1, command)
            WalkPair(n, "policy", policy.text, outside(command).text)
          else
            val bare = outside(command)
            WalkPair(n, "bare", inSession(fixture, 1, command).text, bare.text)
        log(pair.line)
        pair
      info(
        s"walk cost at the clone's deepest file, depth ${fixture.deepestDepth}, policy minus bare over $WalkPairs " +
          s"pairs, the medians: open_rdwr=${median(pairs.map(_.rdwr))}ns " +
          s"open_rdonly=${median(pairs.map(_.rdonly))}ns lstat=${median(pairs.map(_.lstat))}ns; bare open_rdwr " +
          s"${pairs.map(_.bareRdwr).min}ns to ${pairs.map(_.bareRdwr).max}ns; failed=${pairs.map(_.failed).sum}",
      )
      info(s"in program over the pairs: ${lines(statsOf(pinA).text, "^stats hook=file_open ".r).mkString(" ")}")
      val jited = vm(s"sudo -n $Inspect jited $pinA /tmp/file_open.jited").text.trim
      info(jited)
      val fetchAdd = field("fetch_add_insns", jited)
      check(
        "the xlated program holds the atomic fetch-add and the jited one a barrier instruction",
        fetchAdd.nonEmpty && fetchAdd != "0" &&
          Seq("ldaddal", "dmb_ish", "lock_xadd").exists(key => field(key, jited) != "0"),
      )

    def withoutGitWrite(fixture: Fixture): Unit =
      step("the policy without git-write: git reads, and nothing in a gitdir changes")
      check(
        "the policy attached again without a flag, and read back",
        attachedAs(attachA(fixture, None, Hooks8), 8, 128, 0),
      )
      corpusOfProgram(fixture, "the corpus without git-write", "git-read-only")
      val index = s"${fixture.repoClone}/.git/index"
      val before = vm.line(s"sha256sum ${quoted(index)}")
      val reads = inSession(fixture, 1,
        s"cd ${fixture.repoClone} && touch Containerfile README.md; " +
          "git status --short > /dev/null && git diff > /dev/null && git log -1 --oneline > /dev/null && echo READS_OK")
      check("git status, diff and log work, and leave the index as it was",
        reads.has("READS_OK") && vm.line(s"sha256sum ${quoted(index)}") == before)
      val writes = inSession(fixture, 1,
        s"cd ${fixture.repoClone} && (git add -A 2>&1 || echo ADD_REFUSED) && " +
          "(git -c user.name=suite -c user.email=suite@example.invalid commit --allow-empty -m x 2>&1 || " +
          "echo COMMIT_REFUSED)")
      check("git add and git commit are refused", writes.has("ADD_REFUSED") && writes.has("COMMIT_REFUSED"))

    def shortNames(fixture: Fixture): Unit =
      step("the NTFS short-name form, under its flag, and the generated short name of .vscode")
      check(
        "the policy attached again with the short-names flag, and read back",
        attachedAs(attachA(fixture, Some("short-names,git-write"), Hooks8), 8, 128, 5),
      )
      corpusOfProgram(fixture, "the short-name corpus", "short")
      // The short name NTFS serves for `.vscode`, read by `dir /x` on the Windows host. Under the flag, a
      // write through it is refused, and the host sees no file in `.vscode`.
      if platform == Platform.Windows then
        val dirX = host(transcript, Seq("cmd", "/c", "dir", "/x", treeDir.toString)).text
        shortNameOf(dirX) match
          case Some(shortName) =>
            info(s"NTFS serves .vscode as $shortName")
            val through = inSession(fixture, 1,
              s"(echo x > ${fixture.tree}/$shortName/new.json) 2>&1 && echo SHORT_OK || echo SHORT_REFUSED")
            check(
              s"a write through the generated short name of .vscode is refused under the flag: ${through.text.trim}",
              through.has("SHORT_REFUSED"),
            )
            check(
              "the host saw no file arrive in .vscode through its short name",
              !Files.exists(treeDir / ".vscode" / "new.json"),
            )
          case None =>
            info(
              "NTFS generates no short name for .vscode on this volume (8dot3name disabled); the form row is the " +
                "corpus's",
            )

    /** The four sessions:
      *
      *   - A, the live session (cgroup 1), with file_receive;
      *   - B, a second session of the workspace under a later rule file (cgroup 2), with file_receive;
      *   - C, a session of another workspace, the clone (cgroup 3);
      *   - D, a --workspace=read-only session, a policy with no root (cgroup 4). */
    def unixSockets(fixture: Fixture): Unit =
      step("unix-socket: four sandboxes, the socket corpus and descriptors between them")
      val tree = fixture.tree
      check(
        "A attached with nine hooks under unix-socket, and read back",
        attachedAs(attachA(fixture, Some("unix-socket,git-write"), Hooks9), 9, 128, 6),
      )
      // What the runtime passes into a starting container reaches file_receive first. So start a
      // container that does nothing, then read the hook's last decision and counts.
      val started = inSession(fixture, 1, "echo STARTED")
      check("a container starts under A with file_receive attached", started.has("STARTED"))
      info(vm.line(s"sudo -n $Inspect last-decision ${linkPin("a", "file_receive")}"))
      info(lines(statsOf(linkPin("a", "file_receive")).text, "hook=file_receive".r).mkString(" "))
      // What the runtime leaves open: the first process, and a process of the container's own, hold no
      // descriptor beyond the standard three.
      val fds = inSession(fixture, 1, s"$Exercise fds")
      check(
        s"the container's first process holds no descriptor of the runtime's: ${lastLine(fds.text)}",
        field("beyond_standard", fds.text) == "0",
      )
      val unixSocket = Some("unix-socket,git-write")
      check(
        "B attached with nine hooks and the later rule file, and read back",
        attachedAs(attach(fixture, 2, "b", Some(fixture.recordsB), unixSocket, Hooks9), 9, 128, 6),
      )
      check(
        "C, another workspace's session, attached and read back",
        attachedAs(attach(fixture, 3, "c", Some(fixture.recordsC), unixSocket, Hooks9), 9, 128, 6),
      )
      check(
        "D, a read-only session's policy with no root, attached and read back",
        attachedAs(attach(fixture, 4, "d", None, unixSocket, Hooks9), 9, 0, 6),
      )
      val query = vm(s"sudo -n $Controller query ${fixture.cgroups(1).path}")
      info(lines(query.text, "^slots ".r).mkString(" "))
      check("four sandboxes hold nine hooks of the ten slots", field("hooks_in_use", query.text) == "9")
      corpusOfProgram(fixture, "the socket corpus under unix-socket", "unix")
      // A and B differ in policy: README.md is writable to A and not to B.
      val readmeA = inSession(fixture, 1, s"(echo x >> $tree/README.md) 2>&1 && echo A_OK || echo A_REFUSED")
      val readmeB = inSession(fixture, 2, s"(echo x >> $tree/README.md) 2>&1 && echo B_OK || echo B_REFUSED")
      check(
        "A writes README.md and B, under the later rule file, cannot",
        readmeA.has("A_OK") && readmeB.has("B_REFUSED"),
      )
      // D: nothing on the share opens for writing, /tmp does, and reading works.
      val readOnly = inSession(fixture, 4,
        s"(echo x > $tree/apps/ro) 2>&1 && echo WS_OK || echo WS_REFUSED; (echo x > /tmp/ro) && echo TMP_OK; " +
          s"cat $tree/README.md > /dev/null && echo READ_OK")
      check(
        "D cannot write on the share, writes /tmp and reads the workspace",
        readOnly.has("WS_REFUSED") && readOnly.has("TMP_OK") && readOnly.has("READ_OK"),
      )
      descriptors(fixture)
      Seq("a", "b", "c", "d").foreach(pin => vm(s"sudo -n $Controller unpin $PinRoot/$pin"))

    /** Descriptors passed over a socket in the volume. `serve` runs detached in the sender's sandbox, and
      * `receive` in the receiver's. Sender 0 is a container outside any policy, with no attach cgroup
      * above it. */
    private def descriptors(fixture: Fixture): Unit =
      val tree = fixture.tree
      def passFds(sender: Int, receiver: Int, sock: String, specs: Seq[String], actions: Seq[String] = Seq.empty)
          : Output =
        detached(fixture, Server, sender, Seq(Exercise, "serve", sock) ++ specs)
        awaitListening(Server)
        val received = inSession(fixture, receiver, s"$Exercise receive $sock ${actions.mkString(" ")}")
        collect(Server)
        received
      def received(answer: Output, count: Int, ctrunc: Int): Boolean =
        field("received", answer.text) == count.toString && field("ctrunc", answer.text) == ctrunc.toString
      def actionResult(answer: Output, action: String): String =
        raw"action=${Regex.quote(action)} result=(\S+)".r.findFirstMatchIn(answer.text).map(_.group(1)).getOrElse("")
      val same = inSession(fixture, 1,
        s"$Exercise serve /vol/s0 pipe pair ro:$tree/README.md > /tmp/serve.log & i=0; " +
          "until grep -q 'serve listening' /tmp/serve.log || [ $i -ge 100 ]; do sleep 0.1; i=$((i + 1)); done; " +
          s"$Exercise receive /vol/s0; wait; cat /tmp/serve.log")
      check(
        "a pipe, a socket pair's end and a workspace file pass between two processes of one container",
        received(same, 3, 0),
      )
      val three = passFds(1, 2, "/vol/s1", Seq(s"ro:$tree/ordinary", s"rw:$tree/README.md", s"ro:$tree/ordinary"))
      check(
        "B gets the first of three descriptors from A and MSG_CTRUNC: the writable README.md is refused by B's rules",
        received(three, 1, 1),
      )
      val writable =
        passFds(1, 2, "/vol/s2", Seq(s"rw:$tree/ordinary", s"ro:$tree/README.md"), Seq("write:0", "reopen:1"))
      check(
        "B gets a writable descriptor of a file its rules allow, and a read-only one, writes the first",
        field("received", writable.text) == "2" && actionResult(writable, "write:0") == "ok",
      )
      check(
        "B cannot reopen the read-only descriptor of README.md for writing",
        actionResult(writable, "reopen:1") == "EPERM",
      )
      check(
        "B gets no directory descriptor from A: its container root, its /tmp, the receiver's own root",
        received(passFds(1, 2, "/vol/s3", Seq("dir:/", "dir:/tmp", s"dir:$tree")), 0, 1),
      )
      check(
        "C, another workspace's session, gets no descriptor of this workspace",
        received(passFds(1, 3, "/vol/s4", Seq(s"ro:$tree/ordinary", s"ro:$tree/ordinary")), 0, 1),
      )
      check(
        "D, the read-only session, gets no descriptor of the share",
        received(passFds(1, 4, "/vol/s5", Seq(s"ro:$tree/ordinary", s"rw:$tree/ordinary")), 0, 1),
      )
      check(
        "A gets no directory descriptor from B, and the pipe after it is dropped with it",
        received(passFds(2, 1, "/vol/s6", Seq("dir:/", "pipe")), 0, 1),
      )
      check(
        "A gets the pipe before a refused directory descriptor from B",
        received(passFds(2, 1, "/vol/s7", Seq("pipe", "dir:/tmp")), 1, 1),
      )
      // A FIFO of the share, sent from a container outside any policy, which can open it ("The policy",
      // the FIFO rules). It is refused on arrival, whatever its mode.
      if fixture.hostFifo then
        check(
          "A gets no descriptor of the host FIFO from a container outside any policy, and the file after it is dropped",
          received(passFds(0, 1, "/vol/s10", Seq(s"fifo:${fixture.hostFifoPath}", s"ro:$tree/ordinary")), 0, 1),
        )
      else info("the FIFO descriptor row is skipped: the share refused the host FIFO")
      // The sender is gone before the receiver reads. The receiver connects, then waits for a marker that
      // the driver makes once the sender's container has ended and been removed, so its mount namespace
      // is gone. The hook's record of the refusal must then show no namespace.
      def passFdsAfterExit(sock: String, specs: Seq[String]): Output =
        host(transcript, Seq("podman", "rm", "-f", Receiver))
        detached(fixture, Server, 1, Seq(Exercise, "serve", sock, "then-exit") ++ specs)
        awaitListening(Server)
        detached(fixture, Receiver, 2, Seq(Exercise, "receive", sock, s"wait-for:$sock.gone"))
        collect(Server)
        vm(s"touch ${fixture.volumeMountpoint}/${sock.split('/').last}.gone")
        Output(0, collect(Receiver))
      val afterExit = passFdsAfterExit("/vol/s8", Seq(s"rw:$tree/README.md", s"dir:$tree", s"ro:$tree/ordinary"))
      val last = vm.line(s"sudo -n $Inspect last-decision ${linkPin("b", "file_receive")}")
      info(last)
      check(
        "B, receiving after A's container ended, gets neither the writable README.md nor the directory",
        received(afterExit, 0, 1),
      )
      check(
        "the refused descriptor's mount was in no namespace: the sender's was torn down before the read",
        field("ns_inum", last) == "0" && field("name", last) == "README.md",
      )
      check(
        "B, receiving after A's container ended, gets a read-only share file its policy allows",
        received(passFdsAfterExit("/vol/s9", Seq(s"ro:$tree/ordinary")), 1, 0),
      )
      info(lines(statsOf(linkPin("b", "file_receive")).text, "hook=file_receive".r).mkString(" "))

    def seccompProfile(fixture: Fixture): Unit =
      step("the namespaces and mounts a generated seccomp profile refuses")
      Files.writeString(scratchDir / "seccomp-gen.py", SeccompGenerator)
      vm(s"python3 ${quoted(s"$scratchDirVm/seccomp-gen.py")} /usr/share/containers/seccomp.json " +
        quoted(s"$scratchDirVm/seccomp.json"))
      // Both runs are root with CAP_SYS_ADMIN in the container, so that a missing capability cannot answer
      // EPERM in the profile's place: each row the profile refuses must answer otherwise without it.
      def namespacesUnder(seccomp: String): Output =
        host(transcript, Seq("podman", "run", "--rm", s"--cgroup-parent=${fixture.cgroups(1).parent}",
          "--user", "0", "--cap-add", "SYS_ADMIN", "--security-opt", s"seccomp=$seccomp", s"--label=$Label=1",
          s"--volume=$scratchDir:$scratchDirVm", SuiteImage, "sh", "-c", s"$Exercise namespaces; echo CHILD_RAN"))
      val baseline = namespacesUnder("unconfined")
      val profiled = namespacesUnder((scratchDir / "seccomp.json").toString)
      def answers(output: Output): String =
        RefusedByProfile.map(call => s"$call=${field(call, output.text)}").mkString(" ")
      check(
        s"without the profile, as root with CAP_SYS_ADMIN, none of these answers EPERM: ${answers(baseline)}",
        RefusedByProfile.forall(call => field(call, baseline.text).nonEmpty && field(call, baseline.text) != "EPERM"),
      )
      check(
        "under the generated profile a user namespace and every mount syscall answer EPERM, and a child still runs",
        RefusedByProfile.forall(call => field(call, profiled.text) == "EPERM") && profiled.has("CHILD_RAN"),
      )
      info(
        s"unshare(CLONE_NEWNS), which the profile admits: ${field("unshare_newns", baseline.text)} without it, " +
          s"${field("unshare_newns", profiled.text)} under it",
      )
