// Tests the BPF backend as the launcher drives it: the scripts' fixed text and transport, the probe's
// verdicts, the labels and the comparison with the live sessions, and the launch script's parse.

package agentsandbox.launcher

import java.nio.file.Files

import CommandLine.{parseWorkspace, WorkspaceSettings}
import HostCommands.Os
import KoAgentBpf.*

class KoAgentBpfTest extends munit.FunSuite:

  private def settings(value: String): WorkspaceSettings = parseWorkspace(value).fold(fail(_), _.settings)

  test("the hooks are the eight of every session, and the ninth under unix-socket"):
    assertEquals(hooks(unixSocket = false).size, 8)
    assertEquals(hooks(unixSocket = true), Hooks :+ "file_receive")
    assert(!Hooks.contains("file_receive"))

  test("the build runs from the bundle's ko-agent-fs/ against the podman machine's kernel, the cache stage first"):
    val commands = buildCommands("podman", "7.2.5-200.fc44.aarch64", "abc")
    assertEquals(commands.size, 2)
    assert(commands.head.contains("--target") && commands.head.contains("build"))
    commands.foreach: command =>
      assertEquals(command.last, "ko-agent-fs")
      assert(command.containsSlice(Vector("-f", "ko-agent-fs/bpf/Containerfile")), command.mkString(" "))
      assert(command.contains("BUILD_KERNEL=7.2.5-200.fc44.aarch64"))
      assert(command.contains("KO_AGENT_BPF_SOURCE_ID=abc"))
      assert(command.contains(ImageBuilds.NoRegistryLookup))
    assertEquals(commands.last(commands.last.indexOf("-t") + 1), LauncherImages.KoAgentBpfImage)

  test("the install extracts the image, checks the source id, records the tags and prepares the preloaded set"):
    val script = installScript("abc")
    Vector(
      "podman create --replace", "podman cp ko-agent-bpf-extract:/out/.", "podman rm", "expected abc",
      "readback\" tags policy.bpf.o", "preload /sys/fs/bpf/ko-agent-bpf/preloaded", "mount -t bpf",
    ).foreach(step => assert(script.contains(step), s"missing '$step':\n$script"))
    // The script gets root only through the podman machine's sudo, for the controller and the read-back.
    assert(script.linesIterator.filter(_.contains("sudo")).forall(line => line.contains("sudo -n")), script)
    val installed =
      "tags object=policy.bpf.o programs=9 kernel=x out=y ms=500.1\npreloaded pindir=p programs=9 load_ms=410"
    assertEquals(
      installedLine(installed),
      "BPF backend installed: 9 programs verified; a program set for the next launch loaded in 410ms",
    )

  /** The retired unit's text as a839d14 and ee8793c wrote it, with the home as `@HOME@`. RetiredUnitSha256
    * stands for this text. */
  private val retiredUnitText = Vector(
    "[Unit]",
    "Description=ko-agent-sandbox: load and verify the workspace policy's BPF programs ahead of the first launch",
    "# Written by ko-agent-sandbox --build with your consent (KoAgentBpf.scala); remove with",
    "# `sudo systemctl disable --now ko-agent-bpf-spare.service && " +
      "sudo rm /etc/systemd/system/ko-agent-bpf-spare.service`.",
    "",
    "[Service]",
    "Type=oneshot",
    "ExecStartPre=/bin/sh -c 'findmnt -n /sys/kernel/security >/dev/null \\",
    "  || mount -t securityfs securityfs /sys/kernel/security'",
    "ExecStartPre=/bin/sh -c 'findmnt -n /sys/fs/bpf >/dev/null || mount -t bpf bpf /sys/fs/bpf'",
    "ExecStart=@HOME@/.local/share/ko-agent-sandbox/bpf/controller prepare-spare /sys/fs/bpf/ko-agent-bpf/spare",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
  ).mkString("", "\n", "\n")

  test("the pseudo filesystem mount fails when either mount fails, whichever comes first"):
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "the stubs are /bin/sh scripts")
    val dir = Files.createTempDirectory("pseudo-mounts").toRealPath()
    try
      def stub(name: String, body: String): Unit =
        Files.writeString(dir.resolve(name), s"#!/bin/sh\n$body\n")
        dir.resolve(name).toFile.setExecutable(true)
      stub("sudo", "[ \"$1\" = -n ] && shift\nexec \"$@\"")
      stub("findmnt", "exit 1")
      def exitOf(failing: String): Int =
        stub("mount", s"[ \"$$2\" = $failing ] && { echo \"cannot mount $$2\" >&2; exit 32; }\nexit 0")
        val builder = ProcessBuilder("/bin/sh", "-c", MountPseudoFilesystems).redirectErrorStream(true)
        builder.environment().put("PATH", s"$dir:${System.getenv("PATH")}")
        val process = builder.start()
        process.getInputStream.readAllBytes()
        process.waitFor()
      assertEquals(exitOf("securityfs"), 1)
      assertEquals(exitOf("bpf"), 1)
      assertEquals(exitOf("none"), 0)
    finally FileHelper.deleteRecursively(dir)

  test("the retired boot unit is removed while its text is the one written, and kept once changed"):
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "the stubs are /bin/sh scripts")
    val digest = java.security.MessageDigest.getInstance("SHA-256").digest(retiredUnitText.getBytes("UTF-8"))
    assertEquals(digest.map("%02x".format(_)).mkString, RetiredUnitSha256)
    val dir = Files.createTempDirectory("retired-unit").toRealPath()
    try
      val log = dir.resolve("systemctl.log")
      def stub(name: String, body: String): Unit =
        Files.writeString(dir.resolve(name), s"#!/bin/sh\n$body\n")
        dir.resolve(name).toFile.setExecutable(true)
      stub("sudo", "[ \"$1\" = -n ] && shift\nexec \"$@\"")
      stub("systemctl", s"echo \"$$*\" >> $log")
      // macOS, where the host's suite runs, has shasum where the podman machine has sha256sum.
      if HostCommands.findOnPath("sha256sum", Os.Linux).isEmpty then stub("sha256sum", "exec shasum -a 256")
      val unit = dir.resolve("ko-agent-bpf-spare.service")
      def answer(): String =
        val builder = ProcessBuilder("/bin/sh", "-c", retiredUnitScript(unit.toString)).redirectErrorStream(true)
        builder.environment().put("HOME", dir.toString)
        builder.environment().put("PATH", s"$dir:${System.getenv("PATH")}")
        val process = builder.start()
        val text = String(process.getInputStream.readAllBytes()).trim
        process.waitFor()
        text
      assertEquals(answer(), "", "no unit")
      Files.writeString(unit, retiredUnitText.replace("@HOME@", dir.toString) + "# edited\n")
      assertEquals(answer(), "changed")
      assert(Files.exists(unit) && !Files.exists(log), "a changed unit is left alone")
      Files.writeString(unit, retiredUnitText.replace("@HOME@", dir.toString))
      assertEquals(answer(), "removed")
      assert(!Files.exists(unit))
      assertEquals(
        Files.readAllLines(log).toArray.toVector,
        Vector[Object](s"disable --now $RetiredUnit", "daemon-reload"),
      )
    finally FileHelper.deleteRecursively(dir)

  test("a build refuses a podman machine without the kernel prerequisites unless --no-bpf, and builds it otherwise"):
    val capable = parseFacts("sudo=1\nlsm=lockdown,capability,bpf\ncgroup2=cgroup2fs\nmounted=1\nbtf=1")
    // The build does not require what a launch needs beyond the kernel, the install included.
    assertEquals(buildFailures(capable, Os.Mac), Vector.empty)
    val noLsm = parseFacts("sudo=1\nlsm=lockdown,capability\ncgroup2=cgroup2fs\nmounted=1\nbtf=1")
    val wsl = Facts(noLsm.values + ("kernel" -> "6.6.87.2-microsoft-standard-WSL2"))
    assert(buildFailures(wsl, Os.Windows).exists(_.contains("wsl --update")), buildFailures(wsl, Os.Windows))
    // The Hyper-V provider runs the podman machine OS's kernel, which WSL's update does not replace.
    val hyperV = Facts(noLsm.values + ("kernel" -> "6.17.1-300.fc43.x86_64"))
    assert(buildFailures(hyperV, Os.Windows).forall(!_.contains("wsl --update")), buildFailures(hyperV, Os.Windows))
    assert(buildFailures(hyperV, Os.Windows).exists(_.contains(MachineOsUpgrade)), buildFailures(hyperV, Os.Windows))
    // An unread kernel gets both providers' upgrades.
    assert(buildFailures(noLsm, Os.Windows).exists(text => text.contains("wsl --update") &&
      text.contains(MachineOsUpgrade)), buildFailures(noLsm, Os.Windows))
    val noBtf = parseFacts("sudo=1\nlsm=bpf\ncgroup2=cgroup2fs\nmounted=1\nbtf=0")
    assert(buildFailures(noBtf, Os.Mac).exists(_.contains("/sys/kernel/btf/vmlinux")), buildFailures(noBtf, Os.Mac))
    val refusal = buildRefusal(buildFailures(noBtf, Os.Mac))
    assert(refusal.startsWith("error: ") && refusal.contains("/sys/kernel/btf/vmlinux"), refusal)
    assert(refusal.endsWith(s"run --build $NoBpfOption."), "the refusal names the consent")
    assert(checksScript("/").contains("btf="), "the probe reports the kernel's BTF")
    // A kernel that passes these checks and still lacks a feature that the program uses fails the
    // backend's own build or install. The build then completes the rest and fails, naming the upgrade.
    val failed = buildFailedError(
      "build failed: podman build -f ko-agent-fs/bpf/Containerfile ko-agent-fs", Os.Windows,
      "6.6.87.2-microsoft-standard-WSL2",
    )
    assert(failed.startsWith("error: ") && failed.contains("rest of the build is complete"), failed)
    assert(failed.contains("wsl --update"), failed)
    assert(
      failed.contains("\nThe backend's build failed: podman build -f ko-agent-fs/bpf/Containerfile ko-agent-fs\n"),
      failed,
    )
    // An install's multi-line error stands on lines of its own.
    val installFailed =
      buildFailedError("install failed:\nreadback: load policy.bpf.o: Invalid argument\n", Os.Mac, "7.2.5")
    assert(installFailed.contains("\nThe backend's install failed:\nreadback: load policy.bpf.o: Invalid argument\n"),
      installFailed)
    assert(failed.contains("a live session starts only with --workspace=fuse, and a read-only session"), failed)
    assert(failed.endsWith(s"run --build $NoBpfOption."), failed)
    assert(noBpfNote(Os.Mac).endsWith("a session with --workspace=fuse starts without it."), noBpfNote(Os.Mac))
    // On Windows, every live FUSE alternative carries the caution about WSL podman machines under systemd.
    assert(noBpfNote(Os.Windows).contains("prints systemd, a live FUSE session works in an empty directory"))

  test("the probe reads every requirement, and each failure names what to do"):
    val answer =
      """home=/var/home/core
        |uid=501
        |kernel=7.2.5-200.fc44.aarch64
        |manager=systemd
        |cgroup2=cgroup2fs
        |user_manager=running
        |sudo=1
        |mounted=1
        |lsm=lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm
        |share_type=virtiofs
        |installed_source=bpf-id
        |binaries=1
        |tags_kernel=7.2.5-200.fc44.aarch64
        |fs_version=ko-agent-fs 0.1.0 source fs-id
        |""".stripMargin
    val facts = parseFacts(answer)
    assertEquals(facts.home, "/var/home/core")
    assertEquals(facts.manager, "systemd")
    assertEquals(requirementFailures(facts, Os.Mac, "bpf-id", "fs-id"), Vector.empty)
    def failing(key: String, value: String): Vector[String] =
      requirementFailures(parseFacts(answer.replaceAll(s"(?m)^$key=.*$$", s"$key=$value")), Os.Mac, "bpf-id", "fs-id")
    assert(failing("lsm", "capability,yama").exists(_.contains("podman machine os upgrade --restart")))
    val windowsFacts = parseFacts(
      answer.replace("lsm=lockdown,capability,yama,selinux,bpf", "lsm=capability")
        .replaceAll("(?m)^kernel=.*$", "kernel=6.6.87.2-microsoft-standard-WSL2"),
    )
    assertEquals(requirementFailures(windowsFacts, Os.Windows, "bpf-id", "fs-id").count(_.contains("wsl --update")), 1)
    assert(failing("cgroup2", "tmpfs").exists(_.contains("not cgroup v2")))
    assert(failing("user_manager", "none").exists(_.contains("systemd manager")))
    assert(failing("sudo", "0").exists(_.contains("sudo -n")))
    assert(failing("mounted", "0").exists(_.contains("bpffs")))
    assert(failing("share_type", "nfs").exists(_.contains("not one the policy was measured on")))
    assert(failing("installed_source", "other").exists(_.contains("run --build")))
    assert(failing("binaries", "0").exists(_.contains("run --build")))
    assert(failing("tags_kernel", "7.1.8-300.fc44.aarch64").exists(_.contains("recorded under kernel 7.1.8")))
    assert(failing("fs_version", "ko-agent-fs 0.1.0 source other").exists(_.contains("is not this launcher's build")))
    // Only a version that ran and names another build is another build.
    def unrunWith(failure: String): Vector[String] =
      requirementFailures(parseFacts(answer.replaceAll("(?m)^fs_version=.*$", failure)), Os.Mac, "bpf-id", "fs-id")
    val unrun = unrunWith("fs_version_status=126\nfs_version_failed=sh: ko-agent-fs: Permission denied")
    assert(
      unrun.exists(_.startsWith("ko-agent-fs --version exited with status 126 (sh: ko-agent-fs: Permission denied);")),
      unrun,
    )
    assert(!unrun.exists(_.contains("is not this launcher's build")), unrun)
    // A failure that printed nothing is still a failure.
    val silent = unrunWith("fs_version_status=1\nfs_version_failed=")
    assert(silent.exists(_.startsWith("ko-agent-fs --version exited with status 1; run --build")), silent)
    assert(!silent.exists(_.contains("is not this launcher's build")), silent)
    val unnamed = failing("fs_version", "ko-agent-fs")
    assert(unnamed.exists(_.contains("is not this launcher's build (ko-agent-fs); run --build")), unnamed)
    assertEquals(requirementFailures(parseFacts(""), Os.Mac, "bpf-id", "fs-id").size, 7)
    // A failed `sudo -n` also fails the mount and the LSM list's read; only the sudo line names the cause.
    def failingWith(changes: (String, String)*): Vector[String] =
      val changed = changes.foldLeft(answer): (text, change) =>
        val (key, value) = change
        if text.linesIterator.exists(_.startsWith(s"$key=")) then text.replaceAll(s"(?m)^$key=.*$$", s"$key=$value")
        else s"$text$key=$value\n"
      requirementFailures(parseFacts(changed), Os.Mac, "bpf-id", "fs-id")
    assertEquals(failingWith("sudo" -> "0", "mounted" -> "0", "lsm" -> "unknown").size, 1)
    assert(failingWith("sudo" -> "0", "mounted" -> "0", "lsm" -> "unknown").head.contains("sudo -n true"))
    // A failed mount shows its error, and leaves an unread LSM list to that line.
    val unmounted = failingWith("mounted" -> "0", "mount_error" -> "mount: unknown filesystem type 'bpf'", "lsm" ->
      "unknown")
    assertEquals(unmounted.size, 1, unmounted)
    assert(unmounted.head.contains("(mount: unknown filesystem type 'bpf')"), unmounted)
    assert(failingWith("lsm" -> "unknown").exists(_.contains("could not read /sys/kernel/security/lsm")))
    // The tags' kernel counts only for an installation from this build, and a tags file without a kernel says so.
    assert(!failingWith("binaries" -> "0", "tags_kernel" -> "").exists(_.contains("tags")))
    assert(failingWith("tags_kernel" -> "").exists(_.contains("tags name no kernel")))
    assert(failingWith("user_manager" -> "none").exists(_.contains("systemd manager does not answer")))
    assert(failingWith("user_manager" -> "starting").exists(_.contains("launch again once it has started")))
    assert(failingWith("user_manager" -> "maintenance").exists(_.contains("podman machine stop")))
    // The probe reads the share's type for the backing path, which travels encoded.
    val script = checksScript("/Users/me/My Project")
    assert(!script.contains("My Project") && script.contains("base64 -d"), script)
    assert(script.contains("findmnt -n -o FSTYPE -T"), script)
    assert(
      script.contains(HostCommands.oneLineCommand("mount_error=", "\"$mount_error\"")),
      "a failed mount's error reaches the requirement's line",
    )

  /**
   * The launch script under cgroupfs, run against stubs of the podman machine's programs. `run` takes the workspace
   * setting, the rule text and the names of the stubs' failure switches, and answers the exit status and the output.
   * - The fixture stub appends a line to `proofRuns` for each proof it runs.
   * - `bootId` stands for the machine's BootIdFile, and `tags` for the installed tags.
   * - `run` returns once the PlacementWatcher that the script started has reported, so no process writes below
   *   `dir` when the next run or withLaunchScriptRig removes entries there.
   */
  private final class LaunchScriptRig(dir: java.nio.file.Path):
    val home: java.nio.file.Path = dir.resolve("home")
    val install: java.nio.file.Path = Files.createDirectories(home.resolve(InstallDir))
    val proofRuns: java.nio.file.Path = dir.resolve("proof-runs")
    val bootId: java.nio.file.Path = dir.resolve("boot_id")
    val tags: java.nio.file.Path = install.resolve("tags.txt")
    val installId: java.nio.file.Path = install.resolve("install-id")
    /** The workspace's fixture directory (fixtureDir), whose `tree` the script gets. */
    val fixtureDir: java.nio.file.Path = dir.resolve("proof").resolve("app-0123456789ab")
    private val bin = Files.createDirectories(dir.resolve("bin"))

    private def stub(file: java.nio.file.Path, body: String): Unit =
      Files.writeString(file, s"#!/bin/sh\n$body\n")
      file.toFile.setExecutable(true)

    Files.writeString(install.resolve("source-id"), "bpf-id")
    Files.writeString(bootId, "boot-1\n")
    Files.writeString(tags, "kernel=k tag=t1\n")
    Files.writeString(installId, "install-1\n")
    stub(home.resolve(KoAgentFs.KoAgentFsBinary), "case $1 in --version) echo 'ko-agent-fs 0.1.0 source fs-id' ;; esac")
    stub(install.resolve("controller"), "[ \"$1\" = attach ] && echo 'attach preloaded=0 hooks=8 load_ms=1'; true")
    stub(install.resolve("readback"),
      "[ \"$1\" = verify ] && { [ -n \"$STUB_VERIFY_FAILS\" ] && exit 3; echo 'verify ok=1'; }; true")
    // The proof's two ways to fail on WSL: the user manager's scope, and the move into the leaf.
    stub(install.resolve("fixture"),
      s"""case $$1 in
        |  join) [ -n "$$STUB_JOIN_FAILS" ] && { echo 'join: Permission denied' >&2; exit 2; }; shift 2; exec "$$@" ;;
        |  make) mkdir -p "$$2/proved/settings" "$$2/laid" ;;
        |  run) echo run >> "$proofRuns"
        |    if [ -n "$$STUB_MISMATCH" ]; then echo 'fixture ops=68 mismatches=1 share_answered=0 ms=1.0'
        |    else echo 'fixture ops=68 mismatches=0 share_answered=0 ms=1.0'; fi ;;
        |esac""".stripMargin)
    stub(bin.resolve("systemd-run"),
      """[ -n "$STUB_SCOPE_FAILS" ] && { echo 'Failed to start transient scope unit' >&2; exit 1; }
        |while [ "$1" != -q ]; do shift; done; shift; exec "$@"""".stripMargin)
    stub(bin.resolve("sudo"), "[ \"$1\" = -n ] && shift\nexec \"$@\"")
    stub(bin.resolve("podman"),
      "case \"$1 $2\" in 'volume inspect') echo /vol ;; inspect*) echo 'initialized 1' ;; esac")
    stub(bin.resolve("stat"), "echo 1")
    // macOS's nohup fails under ko-sandbox-run-on-host ("can't detach from console"), and the watcher never starts.
    stub(bin.resolve("nohup"), "exec \"$@\"")
    if HostCommands.findOnPath("sha256sum", Os.Linux).isEmpty then
      stub(bin.resolve("sha256sum"), "exec shasum -a 256")

    def proofCount: Int = if Files.exists(proofRuns) then Files.readAllLines(proofRuns).size else 0

    def run(
      workspace: String = "live,bpf", rules: String = "", failures: Vector[String] = Vector.empty,
    ): (Int, String) =
      val placement = dir.resolve("placement")
      val script = launchScript(
        "s1", settings(workspace), parseFacts("manager=cgroupfs\nuid=1000"), dir.toString,
        fixtureDir.resolve("tree").toString, placement.toString, rules, "vol", None, Vector.empty,
        "fs-id", "bpf-id", Os.Windows,
      ).linesIterator.drop(1).mkString("\n")
        .replace("/sys/fs/cgroup", dir.resolve("cgroup").toString).replace(BootIdFile, bootId.toString)
      val builder = ProcessBuilder("/bin/sh", "-c", script).redirectErrorStream(true)
      builder.environment().put("HOME", home.toString)
      builder.environment().put("PATH", s"$bin:${System.getenv("PATH")}")
      failures.foreach(name => builder.environment().put(name, "1"))
      val process = builder.start()
      val output = String(process.getInputStream.readAllBytes())
      val status = process.waitFor()
      if output.contains("step=placement") then
        assert(awaitPlacement(placement).isDefined, s"the placement watcher reported nothing:\n$output")
      (status, output)

  private def withLaunchScriptRig(body: LaunchScriptRig => Unit): Unit =
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "the stubs are /bin/sh scripts")
    val dir = Files.createTempDirectory("launch-script").toRealPath()
    try body(LaunchScriptRig(dir))
    finally FileHelper.deleteRecursively(dir)

  test("under cgroupfs a proof whose scope or join fails ends the launch script before the container's steps"):
    withLaunchScriptRig: rig =>
      val (passed, passedOutput) = rig.run()
      assertEquals(passed, 0, passedOutput)
      assert(passedOutput.contains("step=done"), passedOutput)
      // A boot id the script cannot read proves every launch, so the passed run above leaves no skip behind.
      Files.delete(rig.bootId)
      for failure <- Vector("STUB_SCOPE_FAILS", "STUB_JOIN_FAILS") do
        val (status, output) = rig.run(failures = Vector(failure))
        assertEquals(status, 4, s"$failure:\n$output")
        assert(output.contains("step=proof") && !output.contains("step=placement"), s"$failure:\n$output")

  test("the proof runs after a boot, a build, a rule or setting change and a failed proof, and is skipped otherwise"):
    withLaunchScriptRig: rig =>
      // The earlier layout laid the tree out in the fixture directory itself, rule entries named `tree` and
      // `proved` included; the first launch empties it.
      Vector(".git", "tree/entry", "proved/entry")
        .foreach(entry => Files.createDirectories(rig.fixtureDir.resolve(entry)))
      def proved(expected: Int, workspace: String = "live,bpf", rules: String = "")(using munit.Location): String =
        val (status, output) = rig.run(workspace, rules)
        assertEquals(status, 0, output)
        assert(output.contains("step=done"), output)
        assertEquals(rig.proofCount, expected, output)
        output
      proved(1)
      Vector(".git", "tree/entry", "proved/entry")
        .foreach(entry => assert(!Files.exists(rig.fixtureDir.resolve(entry)), entry))
      val skipped = proved(1)
      assert(skipped.linesIterator.contains(ProofSkippedLine), skipped)
      assertEquals(parseLaunched(skipped).map(_.proofLine), Right(ProofSkippedLine))
      proved(2, rules = "read-only .vscode\n")
      proved(2, rules = "read-only .vscode\n")
      proved(3, workspace = "live,bpf,unix-socket")
      proved(4)
      Files.writeString(rig.bootId, "boot-2\n")
      proved(5)
      Files.writeString(rig.tags, "kernel=k tag=t2\n") // what --build installs
      proved(6)
      proved(6)
      Files.writeString(rig.installId, "install-2\n") // a --build that installs the same object again
      proved(7)
      proved(7)
      Files.writeString(rig.bootId, "boot-3\n")
      val (failed, output) = rig.run(failures = Vector("STUB_MISMATCH"))
      assertEquals(failed, 4, output)
      assertEquals(rig.proofCount, 8)
      proved(9)
      // A failed read-back after a passed proof leaves no marker, so the next launch proves again.
      val (unverified, verifyOutput) = rig.run(failures = Vector("STUB_VERIFY_FAILS"))
      assertNotEquals(unverified, 0, verifyOutput)
      assertEquals(rig.proofCount, 9)
      proved(10)
      proved(10)
      // A marker in another form, as an interrupted cleanup of the earlier layout can leave, is removed.
      Files.delete(rig.fixtureDir.resolve(ProofMarker))
      Files.createDirectories(rig.fixtureDir.resolve(ProofMarker).resolve("entry"))
      proved(11)
      proved(11)
      // A tree that a reset removed before its markers is laid out and proved again.
      FileHelper.deleteRecursively(rig.fixtureDir.resolve("tree"))
      proved(12)
      proved(12)
      // An install from before install-id: every launch proves, a rule change included.
      Files.delete(rig.installId)
      proved(13)
      proved(14, rules = "read-only .idea\n")
      proved(15)
      Files.writeString(rig.installId, "install-3\n")
      Files.delete(rig.bootId)
      proved(16)
      proved(17)

  test("the attach cgroup is a slice under systemd and a directory under the user's delegated subtree under cgroupfs"):
    val systemd = parseFacts("manager=systemd\nuid=501")
    val cgroupfs = parseFacts("manager=cgroupfs\nuid=1000")
    assertEquals(cgroupParent(systemd, "ko-agent-sandbox-run-app-0123456789ab-deadbeef"),
      "ko-agent-bpf-ko-agent-sandbox-run-app-0123456789ab-deadbeef.slice")
    assertEquals(
      cgroupParent(cgroupfs, "s1"), "/user.slice/user-1000.slice/user@1000.service/app.slice/ko-agent-bpf-s1",
    )

  test("the launch script runs the steps in order, with every user value encoded and root through sudo -n alone"):
    val facts = parseFacts("manager=systemd\nuid=501")
    val script = launchScript(
      "s1", settings("live,bpf"), facts, "/Users/me/My Project",
      "/Users/me/.local/state/ko-agent-sandbox/bpf/proof/id",
      "/Users/me/.local/state/ko-agent-sandbox/tls/id/run-1a2b3c4d/placement",
      "host-view /Users\nread-only .vscode\n", "ko-agent-sandbox-persistent-id", Some("/Users/me/main/.git"),
      Vector("/Users/me/other"), "fs-id", "bpf-id", Os.Mac,
    )
    val markers = script.linesIterator.filter(_.startsWith("echo \"step=")).toVector
    assertEquals(
      markers.map(_.stripPrefix("echo \"step=").takeWhile(_ != ' ')),
      Vector("checks", "records", "fixture", "cgroup", "attach", "verify", "proof", "placement", "done"),
    )
    assert(markers.forall(_.endsWith(" at_ms=$(date +%s%3N)\"")), "each step's time comes from its marker")
    // The watcher waits for this session's container, which starts once the proof passed.
    assert(
      script.contains("(nohup sh \"$sess/watch-placement\" \"$placement\" s1 >/dev/null 2>&1 &)"), script,
    )
    Vector("My Project", "read-only .vscode", "/Users/me/other").foreach: value =>
      assert(!script.contains(value), s"'$value' travels in clear:\n$script")
    assert(script.linesIterator.filter(_.contains("sudo")).forall(_.contains("sudo -n")), script)
    assert(script.contains("--resolve --file-rules") && script.contains("--bpf-records"), "the guard writes them")
    assert(script.contains("systemd-run --user --unit=ko-agent-bpf-hold-s1 --slice=ko-agent-bpf-s1.slice"), script)
    assert(
      script.contains("check-preloaded /sys/fs/bpf/ko-agent-bpf/preloaded"),
      "the preloaded set is checked before it is taken",
    )
    assert(script.contains("--bind-source \"$backing\""), "a mount under the bind source refuses the launch")
    assert(script.contains("--preloaded $PreloadedPinDir") || script.contains("$preloaded"), script)
    assert(script.contains("systemd-run --user --scope --slice=ko-agent-bpf-s1.slice -q"), "the proof below the slice")
    assert(!script.contains("--no-root") && !script.contains("unix-socket"), script)
    assert(script.contains(Hooks.mkString(" ")), script)
    assert(script.contains(FileRules.ResolvedMarker))
    assert(
      script.contains(s"controller\" preload $PreloadedPinDir"),
      "the next preloaded set is prepared after a launch took one",
    )
    assert(script.contains("pins=/sys/fs/bpf/ko-agent-bpf/s1\n"), script)
    assert(script.contains("stamp=\"$({ echo bpf-id; cat \"$sess/rules\" "), "a backend upgrade lays the fixture again")

  test("a read-only session's launch records no root, writes no records, and proves every write refused"):
    val facts = parseFacts("manager=cgroupfs\nuid=1000")
    val script = launchScript(
      "s2", settings("read-only,bpf,unix-socket"), facts, "/mnt/c/work/app", "/mnt/c/Users/me/AppData/proof",
      "/mnt/c/Users/me/AppData/placement/s2", "host-view /mnt/c\n", "vol", None, Vector.empty, "fs-id", "bpf-id",
      Os.Windows,
    )
    assert(script.contains("--no-root"), script)
    assert(!script.contains("--bpf-records"), "a no-root policy needs no records")
    // On Windows the share is NTFS, so both the attach and the read-back refuse the short-name form.
    val flagged = script.linesIterator.filter(_.contains("--flags short-names,unix-socket")).toVector
    assertEquals(flagged.count(line => line.contains("--bind-source") || line.contains("--fixture")), 2, script)
    assert(script.contains("run \"$fixture\" \"$sess/proof-rules\" --unix-socket --no-root"), script)
    assertEquals(policyFlags(settings("live,bpf"), Os.Mac), "")
    assertEquals(policyFlags(settings("live,bpf"), Os.Windows), "--flags short-names")
    assertEquals(policyFlags(settings("live,bpf,unix-socket"), Os.Mac), "--flags unix-socket")
    assert(script.contains(": > \"$sess/proof-rules\""), "an empty rule file lays out the fixed entries alone")
    assert(script.contains(" file_receive"), "the ninth hook")
    assert(script.contains("mkdir -p \"$cg/proof\"") && script.contains("fixture\" join \"$cg/proof\""), "a leaf")
    assert(script.contains("cg=/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/ko-agent-bpf-s2"))

  test("the launch script's output parses to the cgroup, the identities, the resolved rules and the costs"):
    val deniedError = java.util.Base64.getEncoder.encodeToString(
      "stat: cannot statx '/Users/me/locked/p': Permission denied".getBytes,
    )
    val attachRest = "preloaded=1 hooks=8 rule_count=56 aliases=0 roots=5 fs_type=virtiofs vol_fs_type=xfs flags=0 " +
      "no_root=0 runtime_mnt_ns=1 load_ms=0.9 fill_ms=0.1 attach_ms=8.5 total_ms=9.5"
    val output =
      s"""step=checks at_ms=1000
         |step=records at_ms=1100
         |step=fixture at_ms=1300
         |step=cgroup at_ms=61300
         |cgroup path=/sys/fs/cgroup/user.slice/x/ko-agent-bpf-s1.slice id=4711 parent=ko-agent-bpf-s1.slice
         |step=attach at_ms=61400
         |preloaded taken=1 preloaded=/sys/fs/bpf/ko-agent-bpf/preloaded
         |root kind=workspace path=/w mkdev=1 ino=2
         |attach cgroup=/sys/fs/cgroup/x pindir=/sys/fs/bpf/ko-agent-bpf/s1 object=policy.bpf.o $attachRest
         |step=verify at_ms=61410
         |verify ok=1 programs=8 maps=9 roots=5 rule_count=56 aliases=0 fs_type=virtiofs ms=14.2
         |step=proof at_ms=61425
         |fixture ops=68 mismatches=0 share_answered=0 ms=40.3
         |step=placement at_ms=61470
         |step=done at_ms=61480
         |ident 36:1234 ${java.util.Base64.getEncoder.encodeToString("/Users/me/My Project".getBytes)}
         |ident gone ${java.util.Base64.getEncoder.encodeToString("/Users/me/gone".getBytes)}
         |ident unread:$deniedError ${java.util.Base64.getEncoder.encodeToString("/Users/me/locked/p".getBytes)}
         |${FileRules.ResolvedMarker}
         |read-only .vscode
         |read-only-path /Users/me/project/.husky/_
         |""".stripMargin
    val launched = parseLaunched(output).fold(fail(_), identity)
    assertEquals(launched.cgroup, "/sys/fs/cgroup/user.slice/x/ko-agent-bpf-s1.slice")
    assertEquals(launched.cgroupId, "4711")
    assertEquals(launched.parent, "ko-agent-bpf-s1.slice")
    assertEquals(
      launched.identities,
      Map(
        "/Users/me/My Project" -> "36:1234",
        "/Users/me/gone" -> "gone",
        "/Users/me/locked/p" -> s"unread:$deniedError",
      ),
    )
    // An entry stat could not inspect keeps stat's error.
    assertEquals(
      launched.identities.values.flatMap(identityError).toVector,
      Vector("stat: cannot statx '/Users/me/locked/p': Permission denied"),
    )
    assertEquals(launched.resolved.readOnlyPaths, Vector("/Users/me/project/.husky/_"))
    assert(launched.preloaded)
    assertEquals(
      stepsLogLine(launched),
      "attached 8 hooks in 0.9ms from the program set verified ahead; read back in 14.2ms; tested in 40.3ms",
    )
    assert(
      stepsLogLine(launched.copy(proofLine = ProofSkippedLine))
        .endsWith("; proof skipped, passed earlier on this boot"),
    )
    assertEquals(
      machineStepsLogLine(launched),
      "the launch script's steps in the podman machine: checks 100ms, records 200ms, fixture 60000ms, cgroup 100ms, " +
        "attach 10ms, verify 15ms, proof 45ms, placement 10ms",
    )
    assertEquals(stepReached(output), "done")
    assertEquals(stepReached("step=checks at_ms=1\nstep=records at_ms=2\nerror"), "records")
    assertEquals(stepMillis("step=checks\nstep=records"), Vector.empty, "a marker without a time adds no step time")
    assert(parseLaunched("step=checks").isLeft)

  test("a failed launch script's error shows the step, the refusal and its meaning, then the FUSE backend's option"):
    val live = settings("live,bpf,unix-socket")
    val fuse = "To start this session under the FUSE backend instead, launch with " +
      "--workspace=live,fuse,no-unix-socket in place of any --workspace on the command line, or put that option in " +
      "the options file when the command line states no backend or socket setting."
    // A controller's refusal goes to stdout, with spaces in its values.
    val attach =
      """step=checks at_ms=1
        |step=attach at_ms=2
        |refused reason=mount-under-bind-source bind_source=/Users/me/My App mounts=1 first=/Users/me/My App/vendor
        |""".stripMargin
    assertEquals(
      launchFailure(live, Os.Mac, attach, ""),
      """error: the BPF backend's launch failed at its attach step; nothing is bound writable
        |refused reason=mount-under-bind-source bind_source=/Users/me/My App mounts=1 first=/Users/me/My App/vendor
        |The podman machine shows a mount inside the workspace, at the path that first= names above, which the BPF """
        .stripMargin + "backend does not check. Find it with `findmnt` in a shell that `podman machine ssh` opens, " +
        "unmount it where it was made, in the machine or on the host, then launch again.\n" + fuse,
    )
    // The controller escapes a path's control bytes and backslashes (vprint_escaped), so a newline cannot split the
    // report or fake a step marker. The launcher decodes the path, then spells its control characters out again.
    val escaped = "step=attach at_ms=2\nrefused reason=mount-under-bind-source bind_source=/w mounts=1 " +
      "first=/w/a\\x0astep=proof b\\x5cc\\x1b[2J\n"
    val shownFailure = launchFailure(live, Os.Mac, escaped, "ko-agent-fs: a\u001bb\n")
    assert(shownFailure.startsWith("error: the BPF backend's launch failed at its attach step;"), shownFailure)
    assert(!shownFailure.contains('\u001b') && !shownFailure.contains("a\nstep"), shownFailure)
    assert(shownFailure.contains("\nrefused reason=mount-under-bind-source bind_source=/w mounts=1 " +
      "first=/w/a\\nstep=proof b\\c\\x1b[2J\n"), shownFailure)
    assertEquals(decodedReport("a\\x0ab\\x5c\\x7f"), "a\nb\\\u007f")
    // A path may hold a field's delimiter, so a meaning names the field rather than a value cut at the delimiter.
    val guarded = "refused reason=guarded-path path=/w/a error=b/.git error=Too many levels of symbolic links"
    assert(
      reportMeaning(guarded, Os.Mac).exists(text =>
        text.startsWith("The BPF backend could not open the path that path= names above") && !text.contains("/w/a"),
      ),
      reportMeaning(guarded, Os.Mac),
    )
    val fixture =
      "refused reason=fixture-fs-type fixture=/mnt/c/a type=ext4 workspace_type=b type=9p workspace_type=virtiofs"
    assert(reportMeaning(fixture, Os.Windows).exists(text =>
      text.contains("on the filesystem type that type= names above") && text.contains("(LOCALAPPDATA)") &&
        Seq("ext4", "9p", "virtiofs").forall(!text.contains(_)),
    ), reportMeaning(fixture, Os.Windows))
    assert(reportMeaning("verify ok=0 reason=tags-kernel tags recorded on a, running b", Os.Mac).exists(
      _.endsWith("run --build."),
    ))
    assert(reportMeaning("verify ok=0 reason=map-contents map=roots count=3 expected=4", Os.Mac).exists(
      _.contains("launch again"),
    ))
    assert(reportMeaning("verify ok=0 reason=hook-set attached=7 expected=8", Os.Mac).exists(_.contains("Run --build")))
    assertEquals(reportMeaning("fixture op=open path=x expect=EPERM got=0 verdict=mismatch", Os.Mac), None)
    // The proof's lines and the script's error stand on lines of their own.
    val proof = "step=proof at_ms=3\nfixture op=open path=x expect=EPERM got=0 verdict=mismatch\n" +
      "fixture ops=68 mismatches=1 share_answered=0 ms=1.0\n"
    assertEquals(
      launchFailure(settings("live,bpf"), Os.Mac, proof, "the proof fixture found a mismatch or did not run\n"),
      Vector(
        "error: the BPF backend's launch failed at its proof step; nothing is bound writable",
        "fixture op=open path=x expect=EPERM got=0 verdict=mismatch",
        "fixture ops=68 mismatches=1 share_answered=0 ms=1.0",
        "the proof fixture found a mismatch or did not run",
        "To start this session under the FUSE backend instead, launch with --workspace=live,fuse,no-unix-socket in " +
          "place of any --workspace on the command line, or put that option in the options file when the command " +
          "line states no backend or socket setting.",
      ).mkString("\n"),
    )
    // The FUSE backend runs the same guard and needs the same ko-agent-fs, so neither failure names it.
    val refusedTree = launchFailure(
      live, Os.Mac, "step=records at_ms=2\n", "ko-agent-fs: refusing to serve \"/w\"\nthe reason\nthe remedy\n",
    )
    assert(refusedTree.endsWith("the reason\nthe remedy"), refusedTree)
    val stale = launchFailure(live, Os.Mac, "step=checks at_ms=1\n", StaleKoAgentFs)
    assert(stale.endsWith(s"step; nothing is bound writable\n$StaleKoAgentFs"), stale)
    // A ko-agent-fs --version that failed says nothing of the build: its error stands, then the line naming --build,
    // and no FUSE option, which needs the same ko-agent-fs.
    val unrun = HostCommands.versionUnrun("ko-agent-fs")
    val notRun = launchFailure(live, Os.Mac, "step=checks at_ms=1\n", s"sh: ko-agent-fs: not found\n$unrun\n")
    assert(notRun.endsWith(s"sh: ko-agent-fs: not found\n$unrun"), notRun)
    // On Windows, the FUSE option carries the caution about a WSL podman machine under systemd.
    val onWindows = launchFailure(settings("live,bpf"), Os.Windows, proof, "the proof fixture found a mismatch\n")
    assert(onWindows.endsWith("there, fix what keeps the BPF backend from the session."), onWindows)
    assert(onWindows.contains("`podman machine ssh cat /proc/1/comm` prints systemd"), onWindows)
    assert(!launchFailure(settings("live,bpf"), Os.Mac, proof, "x\n").contains("/proc/1/comm"))
    // A path in another program's error can hold either line; the failure keeps the FUSE remedy.
    val fuseRemedy = "To start this session under the FUSE backend instead"
    val forged = Vector(
      "step=attach at_ms=3\n" -> "controller: realpath /w/a\nko-agent-fs: refusing to serve \"/w\"\n: No such file",
      "step=attach at_ms=3\n" -> s"controller: realpath /w/a\n$StaleKoAgentFs\n: No such file",
      "step=records at_ms=2\n" -> "ko-agent-fs: cannot read /w/a\nko-agent-fs: refusing to serve \"/w\"\n",
    )
    for (output, err) <- forged do
      assert(launchFailure(live, Os.Mac, output, err).contains(fuseRemedy), err)

  test("the container starts only from a cgroup below the attach cgroup, in the shape each manager gives"):
    val slice = "/sys/fs/cgroup/user.slice/user-501.slice/user@501.service/ko.slice/ko-agent.slice/" +
      "ko-agent-bpf.slice/ko-agent-bpf-s1.slice"
    val systemdLine = "/user.slice/user-501.slice/user@501.service/ko.slice/ko-agent.slice/ko-agent-bpf.slice/" +
      "ko-agent-bpf-s1.slice/libpod-4923f693.scope/container"
    assertEquals(
      placementVerdict(slice, s"status=initialized pid=54063 cgroup=$systemdLine waited_ms=200\n"),
      Right(s"/sys/fs/cgroup$systemdLine"),
    )
    val directory = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/ko-agent-bpf-s1"
    val cgroupfsLine = "/user.slice/user-1000.slice/user@1000.service/app.slice/ko-agent-bpf-s1/libpod-dcb70e4a"
    assert(placementVerdict(directory, s"status=initialized pid=1196 cgroup=$cgroupfsLine waited_ms=0").isRight)
    // A sibling whose name extends the attach cgroup's name, the attach cgroup itself, and the user's slice
    // are not below the attach cgroup.
    val sibling = "/user.slice/user-1000.slice/user@1000.service/app.slice/ko-agent-bpf-s10/libpod-dcb70e4a"
    Vector(sibling, directory.stripPrefix("/sys/fs/cgroup"), "/user.slice/user-1000.slice").foreach: line =>
      assert(placementVerdict(directory, s"status=initialized pid=1 cgroup=$line").isLeft, line)
    assert(placementVerdict(directory, "status=initialized pid=0 cgroup= waited_ms=0").isLeft)
    assertEquals(
      placementVerdict(directory, "status=timeout waited_ms=60000"),
      Left(s"the podman machine's watcher did not see the container initialized in $PlacementPolls inspections"),
    )
    assert(placementVerdict(directory, "").isLeft)
    // The launcher's own init decides first: a failed init ends the launch whatever a report says,
    // and the launcher does not await the report.
    val good = s"status=initialized pid=1196 cgroup=$cgroupfsLine waited_ms=0"
    val failedInit = HostCommands.Run(125, Array.emptyByteArray, "Error: no such container")
    assertEquals(
      confirmPlacement(failedInit, fail("the report is awaited after a failed init"), directory),
      Left("could not initialize the sandbox container: Error: no such container"),
    )
    val initialized = HostCommands.Run(0, Array.emptyByteArray, "")
    assert(confirmPlacement(initialized, Some(good), directory).isRight)
    assert(confirmPlacement(initialized, None, directory).isLeft)

  test("the placement watcher reports the initialized container's process and its cgroup line, written whole"):
    assume(!scala.util.Properties.isWin, "the watcher is a /bin/sh script")
    val dir = Files.createTempDirectory("placement").toRealPath()
    try
      Files.createDirectory(dir.resolve("bin"))
      // The fake podman reports the container as initialized, with the fake's own shell as the
      // container's process.
      Files.writeString(dir.resolve("bin/podman"), "#!/bin/sh\necho \"initialized $$\"\n")
      dir.resolve("bin/podman").toFile.setExecutable(true)
      Files.writeString(dir.resolve("watch"), PlacementWatcher)
      val report = dir.resolve("report")
      val watcher = ProcessBuilder("/bin/sh", dir.resolve("watch").toString, report.toString, "s1")
      watcher.environment.put("PATH", s"${dir.resolve("bin")}:/usr/bin:/bin")
      assertEquals(watcher.redirectErrorStream(true).start().waitFor(), 0)
      val written = Files.readString(report)
      assert(written.matches("status=initialized pid=\\d+ cgroup=\\S* waited_ms=0\n"), written)
      assert(!Files.exists(dir.resolve("report.tmp")), "renamed into place")
      assertEquals(awaitPlacement(report, seconds = 1), Some(written))
      assert(!Files.exists(report), "removed as it is read")
      assertEquals(awaitPlacement(report, seconds = 0), None)
      // A watcher that outlasts its run's directory, as after a launch that failed and cleaned up, leaves nothing.
      val removed = dir.resolve("removed")
      val late = ProcessBuilder("/bin/sh", dir.resolve("watch").toString, placementFile(removed).toString, "s1")
      late.environment.put("PATH", s"${dir.resolve("bin")}:/usr/bin:/bin")
      assertNotEquals(late.redirectErrorStream(true).start().waitFor(), 0)
      assert(!Files.exists(removed), "the watcher makes no directory")
    finally FileHelper.deleteRecursively(dir)

  test("the labels carry the settings, the volume, the raw mounts by identity and encoded path, and the cgroup"):
    val mounts = Vector(RawMount("/Users/me/My Project", "36:1234"), RawMount("/Users/me/main/.git", "36:99"))
    val labels = labelArguments(settings("live,bpf,unix-socket"), "vol-a", mounts, Some("/sys/fs/cgroup/x"))
    assert(labels.contains(s"--label=$SettingsLabel=live,bpf,unix-socket"), labels)
    assert(labels.contains(s"--label=$VolumeLabel=vol-a"))
    assert(labels.contains(s"--label=$CgroupLabel=/sys/fs/cgroup/x"))
    val mountsLabel = labels.find(_.startsWith(s"--label=$MountsLabel=")).get.stripPrefix(s"--label=$MountsLabel=")
    assert(!mountsLabel.contains(" Project"), mountsLabel)
    assertEquals(mountsLabel.split(" ").toVector.flatMap(RawMount.decode), mounts)
    assertEquals(labelArguments(settings("live,fuse"), "v", Vector.empty, None).size, 3)
    val inspected = s"live,fuse\nvol-a\n$mountsLabel\n"
    val live = liveSessionOf("ko-agent-sandbox-run-a-0123456789ab-deadbeef", inspected)
    assertEquals(live.settings, Some(settings("live,fuse")))
    assertEquals(live.volume, "vol-a")
    assertEquals(live.mounts, mounts)
    assertEquals(live.cgroup, None)
    assertEquals(liveSessionOf("old", "\n\n\n").settings, None)
    // The launcher passes the format to `podman inspect` on the host, where Windows argument encoding
    // passes a double quote through unescaped (LauncherImages.labelTemplate).
    assert(!LabelsFormat.contains('"') && !LabelsFormat.contains('\n'), LabelsFormat)

  test("a launch is refused beside a live session of another backend or socket setting that shares a volume or mount"):
    val tree = RawMount("/Users/me/app", "36:1")
    val gitdir = RawMount("/Users/me/main/.git", "36:2")
    val fuseLive = LiveSession("s-fuse", Some(settings("live,fuse")), "vol-app", Vector(tree), None)
    val bpfLive = LiveSession("s-bpf", Some(settings("live,bpf")), "vol-app", Vector(tree), Some("/cg"))
    val socketLive = LiveSession("s-sock", Some(settings("live,bpf,unix-socket")), "vol-app", Vector(tree), Some("/cg"))
    val unlabelled = LiveSession("s-old", None, "", Vector.empty, None)
    val reread: String => Option[String] =
      Map("/Users/me/app" -> "36:1", "/Users/me/main/.git" -> "36:2", "/Users/me/main" -> "36:9").get
    def refusal(mine: String, volume: String, mounts: Vector[RawMount], live: LiveSession*) =
      refusalBeside(Os.Mac, settings(mine), "none", volume, mounts, live.toVector, reread)
    // With the same settings, the launch refuses nothing, whichever session launched first.
    assertEquals(refusal("live,bpf", "vol-app", Vector(tree), bpfLive), None)
    assertEquals(refusal("live,fuse", "vol-app", Vector(tree), fuseLive), None)
    // The launch is refused when the other backend shares the volume, the tree by identity, or the tree
    // by ancestry.
    assert(refusal("live,bpf", "vol-app", Vector(tree), fuseLive).exists(_.contains("s-fuse")))
    assert(refusal("live,fuse", "vol-app", Vector(tree), bpfLive).exists(_.contains("--workspace=live,bpf")))
    assert(refusal("live,bpf", "vol-other", Vector(RawMount("/Users/me/app-renamed", "36:1")), fuseLive).isDefined)
    assert(refusal("live,bpf", "vol-other", Vector(RawMount("/Users/me/app/sub", "36:7")), fuseLive).isDefined)
    assert(refusal("live,bpf", "vol-other", Vector(RawMount("/Users/me", "36:8")), fuseLive).isDefined)
    // The launch is refused too when the socket setting alone differs.
    assert(refusal("live,bpf", "vol-app", Vector(tree), socketLive).isDefined)
    assert(refusal("read-only,bpf,unix-socket", "vol-app", Vector(tree), bpfLive).isDefined)
    // A linked worktree's main gitdir is a raw mount under the main worktree's root.
    val worktree = Vector(RawMount("/Users/me/wt", "36:5"), gitdir)
    val mainLive =
      LiveSession("s-main", Some(settings("live,fuse")), "vol-main", Vector(RawMount("/Users/me/main", "36:9")), None)
    assert(refusal("live,bpf", "vol-wt", worktree, mainLive).exists(_.contains("s-main")))
    // With nothing shared, another workspace under the other backend is no concern.
    assertEquals(refusal("live,bpf", "vol-other", Vector(RawMount("/Users/me/elsewhere", "36:3")), fuseLive), None)
    // A session that a launcher started before the labels existed ran the FUSE backend with no socket
    // setting, and what that session shares is unknown. A launch beside such a session is refused under
    // any other backend or setting; a FUSE backend launch beside the session is no concern.
    assert(refusal("live,bpf", "vol-app", Vector(tree), unlabelled).exists(_.contains("earlier launcher")))
    // On Windows, the live FUSE alternative beside such a session carries the caution, with ending the session as the
    // other step; a read-only FUSE session binds the workspace directly and carries none.
    val besideOnWindows =
      refusalBeside(Os.Windows, settings("live,bpf"), "none", "vol-app", Vector(tree), Vector(unlabelled), reread)
    assert(besideOnWindows.exists(_.endsWith("there, end that session instead.")), besideOnWindows)
    assert(!fuseRemedy(settings("read-only,bpf"), Os.Windows).contains("/proc/1/comm"))
    assert(fuseRemedy(settings("live,bpf"), Os.Windows).contains("`podman machine ssh uname -r` contains WSL"))
    // Each refusal names the option that launches beside the session.
    assert(
      refusal("live,bpf,unix-socket", "vol-app", Vector(tree), unlabelled)
        .exists(_.endsWith("or launch with --workspace=live,fuse,no-unix-socket.")),
    )
    assert(refusal("read-only,fuse", "vol-app", Vector(tree), socketLive)
      .exists(_.endsWith("or launch with --workspace=read-only,bpf,unix-socket.")))
    assert(refusal("read-only,bpf,unix-socket", "vol-other", Vector.empty, unlabelled).isDefined)
    // The BPF backend serves only --nesting=none, so a FUSE launch under another mode is told to change it too.
    assert(refusalBeside(Os.Mac, settings("live,fuse"), "same-uid", "vol-app", Vector(tree), Vector(bpfLive), reread)
      .exists(_.endsWith("or launch with --workspace=live,bpf,no-unix-socket --nesting=none.")))
    assertEquals(refusal("live,fuse", "vol-app", Vector(tree), unlabelled), None)
    assertEquals(refusal("read-only,fuse", "vol-app", Vector(tree), unlabelled), None)
    // A recorded path that no longer names its identity, because of a host rename in between.
    val renamed: String => Option[String] = path => if path == "/Users/me/app" then Some("36:77") else reread(path)
    val elsewhere = Vector(RawMount("/Users/me/x", "36:4"))
    assert(refusalBeside(Os.Mac, settings("live,bpf"), "none", "vol-other", elsewhere, Vector(fuseLive), renamed)
      .exists(_.contains("no longer names")))
    assertEquals(
      refusalBeside(Os.Mac, settings("live,fuse"), "none", "vol-other", elsewhere, Vector(fuseLive), renamed),
      None,
    )
    // A recorded path the podman machine could not inspect shows no rename, so the refusal gives stat's error.
    val denied = "stat: cannot statx '/Users/me/app': Permission denied"
    val unread: String => Option[String] = path =>
      if path == "/Users/me/app" then Some("unread:" + java.util.Base64.getEncoder.encodeToString(denied.getBytes))
      else reread(path)
    val blocked = refusalBeside(Os.Mac, settings("live,bpf"), "none", "vol-other", elsewhere, Vector(fuseLive), unread)
    assert(blocked.exists(_.startsWith("error: the podman machine could not inspect /Users/me/app, which ")), blocked)
    assert(blocked.exists(reason => reason.contains(s"\n$denied\n") && !reason.contains("no longer names")), blocked)
    assertEquals(
      refusalBeside(Os.Mac, settings("live,fuse"), "none", "vol-other", elsewhere, Vector(fuseLive), unread),
      None,
    )

  test("the BPF backend needs a podman machine and --nesting=none, and its refusal names the FUSE backend"):
    assertEquals(placementRefusal(settings("live,bpf"), Os.Mac, "none"), None)
    assertEquals(placementRefusal(settings("live,fuse"), Os.Windows, "same-uid"), None)
    assertEquals(placementRefusal(settings("live,fuse"), Os.Linux, "none"), None)
    val nested = placementRefusal(settings("live,bpf"), Os.Mac, "user-namespace")
    assert(nested.exists(_.contains("--nesting=user-namespace")), nested)
    // Every refusal names the same mode under the FUSE backend, the default backend's and read-only's included.
    val readOnly = placementRefusal(settings("read-only,bpf,unix-socket"), Os.Windows, "same-uid")
    assert(readOnly.exists(_.contains("needs --nesting=none")), readOnly)
    // A unix-socket would hold over a bare fuse and refuse again, so the remedy turns it off.
    assert(readOnly.exists(_.contains("--workspace=read-only,fuse,no-unix-socket in place of")), readOnly)
    val linux = placementRefusal(settings("live"), Os.Linux, "none")
    assert(
      linux.exists(_.contains("runs only on the podman machines of macOS and Windows")) &&
        linux.exists(_.contains("--workspace=live,fuse,no-unix-socket in place of")),
      linux,
    )
    // Native Linux is refused first, whatever the nesting mode.
    assertEquals(placementRefusal(settings("live"), Os.Linux, "same-uid"), linux)

  test("the teardown unpins, ends the cgroup under each manager and removes the session's record, step by step"):
    // A dot in a workspace directory's name reaches the container name, and bpffs refuses a dot in a
    // pin path.
    val dotted = teardownScript("ko-agent-sandbox-my.app-0123456789ab-01234567", "systemd")
    assert(dotted.contains("unpin /sys/fs/bpf/ko-agent-bpf/ko-agent-sandbox-my_app-0123456789ab-01234567"), dotted)
    assert(dotted.contains("container exists ko-agent-sandbox-my.app-0123456789ab-01234567"), dotted)
    assert(dotted.contains("sessions/ko-agent-sandbox-my.app-0123456789ab-01234567"), dotted)
    assertEquals(pinDir("a.b.c"), "/sys/fs/bpf/ko-agent-bpf/a_b_c")
    val systemd = teardownScript("s1", "systemd")
    assert(systemd.contains("unpin /sys/fs/bpf/ko-agent-bpf/s1"), systemd)
    assert(systemd.contains("systemctl --user stop ko-agent-bpf-hold-s1 ko-agent-bpf-s1.slice"), systemd)
    assert(systemd.contains("rm -rf \"$dir/sessions/s1\""), systemd)
    val cgroupfs = teardownScript("s1", "cgroupfs")
    assert(cgroupfs.contains("rmdir \"$cg\"") && !cgroupfs.contains("systemctl"), cgroupfs)
    assert(!systemd.contains("set -e"), "a failed step must not cost the later ones")
    // Only podman's own "no such container" answer, exit 1, lets the policy go. A container that is
    // still there, or a podman that cannot answer, keeps the pins, the cgroup and the record.
    Vector(systemd, cgroupfs).foreach: script =>
      val check = script.indexOf("podman container exists s1")
      val unpin = script.indexOf("unpin")
      assert(check >= 0 && check < unpin, script)
      assert(script.contains("[ \"$gone\" -ne 1 ]") && script.contains("exit 0"), script)

  test("the reconcile drops the record of a session with no container, cgroup or pins, and passes on the rest"):
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "the stubs are /bin/sh scripts")
    val dir = Files.createTempDirectory("reconcile-script").toRealPath()
    try
      val bin = Files.createDirectories(dir.resolve("bin"))
      val home = dir.resolve("home")
      val install = Files.createDirectories(home.resolve(InstallDir))
      val handed = dir.resolve("handed")
      def stub(file: java.nio.file.Path, body: String): Unit =
        Files.writeString(file, s"#!/bin/sh\n$body\n")
        file.toFile.setExecutable(true)
      stub(install.resolve("controller"), s"[ \"$$1\" = reconcile ] && echo \"$$*\" > $handed; true")
      stub(install.resolve("readback"), "echo 'check-preloaded ok=1'")
      stub(bin.resolve("sudo"), "[ \"$1\" = -n ] && shift\nexec \"$@\"")
      stub(bin.resolve("podman"), "true")
      stub(bin.resolve("systemctl"), "true")
      // The live session's cgroup exists. The gone session's cgroup does not, and no pin exists on this
      // host.
      val liveCgroup = Files.createDirectories(dir.resolve("cgroup-live"))
      def record(name: String, cgroup: String): java.nio.file.Path =
        val session = Files.createDirectories(install.resolve("sessions").resolve(name))
        Files.writeString(session.resolve("cgroup"), s"cgroup=$cgroup cgroup_id=7\n")
        session
      val gone = record("ko-agent-sandbox-run-gone-0123456789ab-deadbeef", dir.resolve("cgroup-gone").toString)
      val live = record("ko-agent-sandbox-run-live-0123456789ab-feedface", liveCgroup.toString)
      val script = reconcileScript("cgroupfs").linesIterator.drop(1).mkString("\n")
      val builder = ProcessBuilder("/bin/sh", "-c", script).redirectErrorStream(true)
      builder.environment().put("HOME", home.toString)
      builder.environment().put("PATH", s"$bin:${System.getenv("PATH")}")
      val process = builder.start()
      val output = String(process.getInputStream.readAllBytes())
      assertEquals(process.waitFor(), 0, output)
      assert(output.contains(s"session=${gone.getFileName} action=removed reason=gone"), output)
      assert(!Files.exists(gone), "the gone session's record is removed")
      assert(Files.exists(live), "a session whose cgroup exists is the controller's to judge")
      val arguments = Files.readString(handed)
      assert(arguments.contains(s"--session ${live.getFileName} $liveCgroup 7"), arguments)
      assert(!arguments.contains(gone.getFileName.toString), arguments)
    finally FileHelper.deleteRecursively(dir)

  test("the reconcile hands the controller the sessions beside the containers' labels and refreshes the preloaded set"):
    val script = reconcileScript("systemd")
    Vector(
      "podman ps -aq --filter name=ko-agent-sandbox-run-", s"""{{index .Config.Labels "$CgroupLabel"}}""",
      "--listing-failed", "--named $name", "--hold $name", "--session $name $cg $id",
      "controller\" reconcile /sys/fs/bpf/ko-agent-bpf", "cgroup=stop-slice", "check-preloaded",
      "controller\" preload ",
    ).foreach(part => assert(script.contains(part), s"missing '$part':\n$script"))
    assert(script.contains("systemctl --user stop ko-agent-bpf-hold-$name"), "a sessionless hold is released first")
    // The controller makes the pin root 0700, so the script runs every check on the pin root as root.
    // A preparer's staging directory is unpinned once that process is gone.
    assert(
      script.linesIterator.filter(_.contains(PreloadedPinDir)).forall(line => line.contains("sudo -n")),
      s"a test of the pin root as the podman machine user:\n$script",
    )
    assert(script.contains(s"for d in $PreloadedPinDir-*") && script.contains("kill -0"), script)
    if !scala.util.Properties.isWin then
      Vector("systemd", "cgroupfs").foreach: manager =>
        val checked = ProcessBuilder("/bin/sh", "-n", "-c", reconcileScript(manager)).redirectErrorStream(true).start()
        val said = String(checked.getInputStream.readAllBytes())
        assertEquals(checked.waitFor(), 0, said)
    assert(!reconcileScript("cgroupfs").contains("ko-agent-bpf-hold-$name"), "cgroupfs has no hold unit")

  private def reconciled(exit: Int, text: String, err: String = ""): HostCommands.Run =
    HostCommands.Run(exit, text.getBytes(java.nio.charset.StandardCharsets.UTF_8), err)

  private val removedA = "reconcile session=run-a action=removed links=8 progs=8 cgroup=removed"
  private val goneB = "reconcile session=run-b action=removed reason=gone"
  private val refusedC = "reconcile session=run-c action=refused reason=pin-attached path=links/x pin_cgroup_id=7"

  test("a reconcile's notes count its removed and refused sessions' lines, the script's dropped records included"):
    val notes = ReconcileNotes.of(reconciled(
      0,
      Vector(goneB, removedA, "reconcile session=run-d action=kept reason=populated cgroup=/x", refusedC,
        "reconcile sessions=3 removed=1 kept=1 refused=1", "preloaded stale=1").mkString("\n"),
    ))
    assertEquals(notes, ReconcileNotes(Vector(goneB, removedA, refusedC), None))
    assertEquals(notes.printed.take(3), Vector(goneB, removedA, refusedC).map(line => s"  $line"))
    assertEquals(
      notes.printed.last,
      "BPF backend: removed the leftovers of 2 ended session(s); could not safely remove the leftovers of 1 ended " +
        "session(s), named above; this session does not use them, and a restart of the podman machine clears them",
    )
    assert(ReconcileNotes.of(reconciled(0, "reconcile sessions=3 removed=0 kept=3 refused=0")).isEmpty)
    assertEquals(
      ReconcileNotes.of(reconciled(0, s"$removedA\nreconcile sessions=1 removed=1 kept=0 refused=0")).printed,
      Vector(s"  $removedA", "BPF backend: removed the leftovers of 1 ended session(s)"),
    )

  test("a reconcile that did not finish says so first, with its error"):
    val failed = ReconcileNotes.of(reconciled(255, "", "ssh: connect refused\n"))
    assertEquals(
      failed.printed,
      Vector("note: the BPF backend's reconcile did not finish; ended sessions' leftovers stay until a later " +
        "launch's reconcile\nssh: connect refused"),
    )
    assert(!ReconcileNotes.of(reconciled(1, "")).printed.head.contains("\n"))

  test("a reconcile without the controller's summary did not finish, though the script exits 0"):
    // The controller's own output for a failed listing (controller.c, `reconcile`), and a controller that sudo
    // refused, which the script runs with `|| true`.
    val listingFailed = ReconcileNotes.of(reconciled(0, s"$goneB\nreconcile listing=failed sessions=2 removed=0 " +
      "kept=2 refused=0\npreloaded stale=1"))
    assertEquals(listingFailed.sessionLines, Vector(goneB))
    assertEquals(listingFailed.failure, Some("reconcile listing=failed sessions=2 removed=0 kept=2 refused=0"))
    assertEquals(
      ReconcileNotes.of(reconciled(0, "sudo: a password is required")).failure,
      Some("sudo: a password is required"),
    )
    // An unshown refusal therefore survives the failed listing.
    assertEquals(
      listingFailed.over(ReconcileNotes(Vector(refusedC), None)),
      ReconcileNotes(Vector(goneB, refusedC), listingFailed.failure),
    )

  test("saved notes survive their text, an empty or multi-line error included"):
    Vector(
      ReconcileNotes(Vector(removedA, refusedC), None),
      ReconcileNotes(Vector(goneB), Some("first\nsecond")),
      ReconcileNotes(Vector.empty, Some("")),
    ).foreach(notes => assertEquals(ReconcileNotes.parse(notes.saved), notes))

  test("a reconcile's notes over unshown ones keep what no later reconcile reports again"):
    val earlier = ReconcileNotes(Vector(removedA, refusedC, "reconcile session=run-e action=refused reason=name"),
      Some("earlier failure"))
    // A reconcile that finished names every remaining refusal, and takes the line of a session both name.
    val refusedE = "reconcile session=run-e action=refused reason=cgroup-identity cgroup=/x recorded=1 found=2"
    assertEquals(
      ReconcileNotes(Vector(goneB, refusedE), None).over(earlier),
      ReconcileNotes(Vector(goneB, refusedE, removedA), None),
    )
    // A reconcile that did not finish keeps the earlier refusals, and replaces the earlier failure.
    assertEquals(
      ReconcileNotes(Vector.empty, Some("now")).over(earlier),
      ReconcileNotes(earlier.sessionLines, Some("now")),
    )

  test("the saved notes are taken once, and a save merges into what another launch saved"):
    val root = Files.createTempDirectory("reconcile-notes")
    assert(takeReconcileNotes(root).isEmpty)
    saveReconcileNotes(root, ReconcileNotes(Vector(removedA, refusedC), None))
    saveReconcileNotes(root, ReconcileNotes(Vector(goneB), None))
    assertEquals(takeReconcileNotes(root), ReconcileNotes(Vector(goneB, removedA), None))
    assert(takeReconcileNotes(root).isEmpty)
    assert(!Files.exists(reconcileNotesFile(root)))
    // A finished reconcile with nothing to report still clears a refusal saved before it.
    saveReconcileNotes(root, ReconcileNotes(Vector(refusedC), None))
    saveReconcileNotes(root, ReconcileNotes.empty)
    assert(!Files.exists(reconcileNotesFile(root)))

  test("a take and a save that overlap in one JVM wait for each other"):
    val root = Files.createTempDirectory("reconcile-notes-race")
    val saving = Thread: () =>
      (1 to 200).foreach(_ => saveReconcileNotes(root, ReconcileNotes(Vector(removedA), None)))
    var thrown: Option[Throwable] = None
    saving.setUncaughtExceptionHandler((_, ex) => thrown = Some(ex))
    saving.start()
    (1 to 200).foreach(_ => takeReconcileNotes(root))
    saving.join()
    assertEquals(thrown, None)

  test("the identities of paths travel encoded both ways"):
    val script = identScript(Vector("/Users/me/My Project", "/mnt/c/work"))
    assert(!script.contains("My Project"), script)
    assertEquals(
      parseIdentities(s"ident 36:1 ${java.util.Base64.getEncoder.encodeToString("/Users/me/My Project".getBytes)}\n" +
        "ident gone x"),
      Map("/Users/me/My Project" -> "36:1"),
    )

  test("the proof fixture and launch lock lie under the state root, and the placement report in the run's directory"):
    val root = Files.createTempDirectory("ko-agent-bpf-test")
    assertEquals(fixtureDir(root, "app-0123456789ab"), root.resolve("bpf").resolve("proof").resolve("app-0123456789ab"))
    assertEquals(fixtureRoot(root, "app-0123456789ab"), fixtureDir(root, "app-0123456789ab").resolve("tree"))
    assertEquals(launchLockFile(root), root.resolve("bpf").resolve("launch.lock"))
    val runFiles = root.resolve("tls").resolve("app-0123456789ab").resolve("run-1a2b3c4d")
    assertEquals(placementFile(runFiles).getParent, runFiles, "whatever removes the run's directory removes the report")

  test("a create that fails under the backend on Windows names the WSL setting"):
    val note = createFailureNote(Os.Windows, "crun: controller pids is not available")
    assert(note.exists(_.contains("isolateDistroCgroup=false")), note)
    assertEquals(createFailureNote(Os.Mac, "crun: controller pids is not available"), None)
    assertEquals(createFailureNote(Os.Windows, "no such image"), None)

  test("the bundled source id covers the backend's directory, the classifier and the records header"):
    val id = bundledSourceId()
    assert(id.matches("[0-9a-f]{64}"), id)
    val context = Files.createTempDirectory("ko-agent-bpf-context")
    try
      LauncherImages.bundleIndex()
        .filter(entry => entry.startsWith("ko-agent-fs/bpf/") || entry.startsWith("ko-agent-fs/policy/include/"))
        .foreach: entry =>
          val target = context.resolve(entry)
          Files.createDirectories(target.getParent)
          Files.write(target, LauncherImages.bundleResource(entry))
      assertEquals(sourceId(context), id)
      // The host build under test/host/ is the self-test's input, not the backend's, so a change there leaves
      // the id unchanged.
      Files.write(context.resolve("ko-agent-fs/bpf/test/host/policy_host.c"), "// changed\n".getBytes)
      assertEquals(sourceId(context), id)
      Files.write(context.resolve("ko-agent-fs/bpf/backend.h"), "// changed\n".getBytes)
      assertNotEquals(sourceId(context), id)
    finally FileHelper.deleteRecursively(context)
