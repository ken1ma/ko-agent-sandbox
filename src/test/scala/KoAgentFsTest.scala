// Tests the FUSE backend as the launcher drives it: source identity, install commands, and
// the mount, unmount and reap scripts.

package agentsandbox.launcher

import java.nio.file.{Files, Path, Paths}
import java.nio.file.attribute.{FileTime, PosixFilePermissions}
import java.time.Instant

import HostCommands.Os
import FileHelper.deleteRecursively
import KoAgentFs.*
import LauncherImages.bundleSourceId

class KoAgentFsTest extends munit.FunSuite:

  private val isWindows = System.getProperty("os.name").toLowerCase.contains("win")

  /** A podman in `directory` whose `unshare` runs the command outside any namespace, and which refuses all else. */
  private def unsharingPodman(directory: Path): Path =
    val stub = Files.writeString(
      directory.resolve("unsharing podman"),
      "#!/bin/sh\n[ \"$1\" = unshare ] || exit 125\nshift\nUNSHARED=yes exec \"$@\"\n",
    )
    Files.setPosixFilePermissions(stub, PosixFilePermissions.fromString("rwx------"))

  test("ko-agent-fs installs inside the podman machine, and on the host on Linux"):
    val vm = koAgentFsInstallCommands("podman", Os.Mac, "/Users/me")
    assertEquals(vm.length, 1)
    assertEquals(vm.head.take(3), Vector("podman", "machine", "ssh"))
    val script = vm.head(3)
    assert(script.startsWith("set -eu"), script)
    Vector("mkdir -p", "podman create --replace", "podman cp", "podman rm").foreach: step =>
      assert(script.contains(step), s"script missing '$step':\n$script")
    // The install changes nothing of the podman machine that needs root (SECURITY.md, "Silent changes to what you
    // own").
    assert(!script.contains("sudo"), script)
    // The host home must not leak into a script that runs in the home of the podman machine's user.
    assert(!script.contains("/Users/me"), script)
    assertEquals(koAgentFsInstallCommands("podman", Os.Windows, "C:\\Users\\me"), vm)

    val linux = koAgentFsInstallCommands("podman", Os.Linux, "/home/me")
    assertEquals(linux.map(_.head).distinct, Vector("podman"))
    assert(linux.exists(_.contains("ko-agent-fs-extract:/ko-agent-fs")))
    assert(linux.exists(_.contains("ko-agent-fs-extract:/ko-agent-fs-fuse")))
    KoAgentFsBinaries.foreach: binary =>
      assert(linux.exists(_.contains(s"/home/me/$binary")), binary)
      assert(script.contains(s" $binary\n"), s"the podman machine's script does not install $binary:\n$script")
    assert(!linux.exists(_.contains("machine")), "native Linux has no podman machine to ssh into")
    assert(!linux.exists(_.exists(_.contains("sudo"))), "the launcher must never sudo on the host")

  test("the installed binaries are asked for their versions, and the FUSE backend for its self-test, where they run"):
    assertEquals(
      koAgentFsVersionCommand("podman", Os.Linux, "/home/me", KoAgentFsBinary),
      Vector(s"/home/me/$KoAgentFsBinary", "--version"),
    )
    assertEquals(
      koAgentFsVersionCommand("podman", Os.Mac, "/Users/me", KoAgentFsFuseBinary),
      Vector("podman", "machine", "ssh", s"./$KoAgentFsFuseBinary --version"),
    )
    assertEquals(
      koAgentFsSelfTestCommand("/usr/bin/podman", Os.Linux, "/home/me"),
      Vector("/usr/bin/podman", "unshare", s"/home/me/$KoAgentFsFuseBinary", "--self-test"),
    )
    assertEquals(
      koAgentFsSelfTestCommand("podman", Os.Windows, "C:\\Users\\me"),
      Vector("podman", "machine", "ssh", s"podman unshare ./$KoAgentFsFuseBinary --self-test"),
    )

  test("a launch's FUSE backend checks are one script: home, version, then the self-test of this build"):
    assume(!isWindows, "the stub ko-agent-fs-fuse is a /bin/sh script")
    val home = Files.createTempDirectory("ko-agent-fs-checks").toRealPath()
    try
      val selfTested = home.resolve("self-tested")
      Files.createDirectories(home.resolve(KoAgentFsFuseBinary).getParent)
      def stub(reported: String, selfTestExit: Int): Unit =
        val binary = Files.writeString(
          home.resolve(KoAgentFsFuseBinary),
          s"""#!/bin/sh
             |case "$$1" in
             |  --version) echo '$reported' ;;
             |  --self-test) touch '$selfTested'; echo 'self-test failed: no fusermount3' >&2; exit $selfTestExit ;;
             |esac
             |""".stripMargin,
        )
        binary.toFile.setExecutable(true)
      val podman = unsharingPodman(home)
      // The podman machine's form of the script finds the home as its working directory; native Linux gets the
      // home passed in.
      def checks(knownHome: Option[String]): HostCommands.Run =
        val script = koAgentFsChecksScript(podman.toString, knownHome, "abc")
        val process = ProcessBuilder(koAgentFsScriptCommand("podman", Os.Linux, script)*)
          .directory(home.toFile)
          .start()
        val out = process.getInputStream.readAllBytes()
        val err = String(process.getErrorStream.readAllBytes()).stripLineEnd
        HostCommands.Run(process.waitFor(), out, err)

      stub("ko-agent-fs-fuse 0.1.0 source abc", selfTestExit = 0)
      for knownHome <- Vector(None, Some(home.toString)) do
        assertEquals(checkedKoAgentFs(checks(knownHome), "abc"), KoAgentFsChecked.Ready(home.toString))
      stub("ko-agent-fs-fuse 0.1.0 source abc", selfTestExit = 3)
      assertEquals(
        checkedKoAgentFs(checks(Some(home.toString)), "abc"),
        KoAgentFsChecked.Refused(
          "error: ko-agent-fs-fuse self-test failed; not launching:\nself-test failed: no fusermount3\n" +
            TroubleshootingPointer,
          3,
        ),
      )

      Files.delete(selfTested)
      stub("ko-agent-fs-fuse 0.1.0 source other", selfTestExit = 0)
      def refusedWith(checked: KoAgentFsChecked, text: String): Boolean = checked match
        case KoAgentFsChecked.Refused(message, _) => message.contains(text)
        case _                                     => false
      val foreign = checkedKoAgentFs(checks(Some(home.toString)), "abc")
      assert(refusedWith(foreign, "not this launcher's build\n  (ko-agent-fs-fuse 0.1.0 source other)"), foreign)

      // When the version cannot be read, the refusal says so, with the error, rather than claiming another build.
      Files.delete(home.resolve(KoAgentFsFuseBinary))
      val missing = checkedKoAgentFs(checks(Some(home.toString)), "abc")
      assert(refusedWith(missing, "could not run the installed ko-agent-fs-fuse --version"), missing)
      assert(refusedWith(missing, "ko-agent-fs-fuse --version exited with status 127"), missing)
      assert(refusedWith(missing, KoAgentFsFuseBinary) && !refusedWith(missing, "not this launcher's build"), missing)
      assert(!Files.exists(selfTested))
    finally deleteRecursively(home)

    // A check cut short is an interrupted check, whatever it printed: after the version of this build, or inside a
    // version.
    val stopped = KoAgentFsChecked.Refused(
      "error: the FUSE backend's checks stopped before they finished\nclient_loop: send disconnect\n" +
        HostCommands.FixAndRunAgain,
      1,
    )
    for answer <- Vector(
        "/home/me\nko-agent-fs-fuse 0.1.0 source abc\n",
        "/home/me\nko-agent-fs-fuse 0.1.0 sou",
      )
    do
      assertEquals(
        checkedKoAgentFs(HostCommands.Run(255, answer.getBytes, "client_loop: send disconnect"), "abc"),
        stopped,
        answer,
      )
    // A version that names no build is not this launcher's, with the same remedy as another build.
    val unnamed = checkedKoAgentFs(HostCommands.Run(0, "/home/me\nko-agent-fs-fuse\n".getBytes, ""), "abc")
    assert(unnamed.toString.contains("is not this launcher's build\n  (ko-agent-fs-fuse)"), unnamed.toString)
    // A marker in a version's output is part of that output, not the script's marker: the script reached no check.
    for output <- Vector(
        ChecksSelfTestMarker,
        s"ko-agent-fs-fuse 0.1.0 source other\n$ChecksSelfTestMarker",
        s"ko-agent-fs-fuse 0.1.0 source abc\r$ChecksSelfTestMarker",
        s"ko-agent-fs-fuse 0.1.0 source abc\\n$ChecksSelfTestMarker",
      )
    do
      val shell = koAgentFsChecksScript("podman", Some("/home/me"), "abc").replace(
        "\"$home/" + KoAgentFsFuseBinary + "\" --version",
        s"printf '%s\\n' '$output'",
      )
      val answer = ProcessBuilder("/bin/sh", "-c", shell).start()
      val text = answer.getInputStream.readAllBytes()
      val checked = checkedKoAgentFs(HostCommands.Run(answer.waitFor(), text, ""), "abc")
      assert(checked.isInstanceOf[KoAgentFsChecked.Refused], checked.toString)

    val unanswered = checkedKoAgentFs(HostCommands.Run(255, Array.emptyByteArray, "ssh: connect refused"), "abc")
    assertEquals(
      unanswered,
      KoAgentFsChecked.Refused(
        "error: cannot determine the FUSE backend daemon's home directory\nssh: connect refused\n" +
          "Fix the error above, then launch again.",
        1,
      ),
    )
    // Without an error to fix, the refusal still names a next step.
    val silent = checkedKoAgentFs(HostCommands.Run(1, Array.emptyByteArray, ""), "abc")
    assert(silent.toString.contains("The checks printed nothing; launch again"), silent.toString)

  test("the mount script has the backing path only base64-encoded, and every lifecycle step"):
    val backing = "/Users/some one's ~dir/proj; rm -rf $HOME"
    val script = koAgentFsMountScript(backing, "app-abc123def456", "d" * 64, "run-container-1", "host-view /\n")
    // The build check runs under the workspace lock and right before the daemon start. The
    // image-build lock that mountKoAgentFs holds around the whole script keeps a --build out.
    val check = script.indexOf(s"""*" source ${"d" * 64}") ;;""")
    assert(check > script.indexOf("flock 9"), script)
    assert(check < script.indexOf("nohup"), script)
    // A user-controlled path must never be spliced into shell text.
    assert(!script.contains(backing))
    assert(!script.contains("rm -rf $HOME"))
    val encoded = java.util.Base64.getEncoder.encodeToString(backing.getBytes("UTF-8"))
    assert(script.contains(s"printf %s $encoded | base64 -d"))

    Vector(
      "mountpoint -q",
      "fusermount3 -uz",
      "is not empty; refusing",
      "--source \"$backing\" --mount \"$mnt\"",
      "--file-rules \"$dir/file-rules\" --foreground",
      "echo \"mounted\"",
      "mounts/app-abc123def456",
      "d" * 64,
      // The user must not have to infer "reused" from silence.
      "echo \"reusing the existing mount\"",
      // The previous daemon's log is what explains its crash, so the script rotates the log and never
      // deletes it.
      "mv -f \"$dir/daemon.log\" \"$dir/daemon.log.1\"",
    ).foreach(step => assert(script.contains(step), s"script missing '$step':\n$script"))
    val marker = script.indexOf(": > \"$dir/sessions/run-container-1\"")
    assert(marker >= 0, script)
    assert(marker < script.indexOf("if mountpoint -q"), "marker written after the adopt check")
    val lock = script.indexOf("flock 9")
    assert(script.contains("exec 9>\"$dir/lock\""), script)
    assert(marker < lock && lock < script.indexOf("if mountpoint -q"), script)
    assert(script.contains("9>&- >>\"$dir/daemon.log\""), script)
    // PATH comes first (see below), then fail-fast before anything that can fail.
    assertEquals(script.linesIterator.drop(1).next(), "set -eu")

  test("the mount script joins a live mount only under the same file rules, and prints the resolved set"):
    val rules = "host-view /Users /private /var/folders\nread-only .vscode\n"
    val script = koAgentFsMountScript("/Users/u/proj", "app-abc123def456", "d" * 64, "run-container-1", rules)
    val encoded = java.util.Base64.getEncoder.encodeToString(rules.getBytes("UTF-8"))
    // The rules are user-controlled, like the backing path, so the script contains them only as base64.
    assert(!script.contains("read-only .vscode"), script)
    assert(script.contains(s"printf %s $encoded | base64 -d > \"$$dir/file-rules.new\""), script)
    // The script compares the rules under the workspace lock, inside the reuse branch, before the
    // launch joins.
    val compare = script.indexOf(
      "[ \"$(grep -v '^repository ' \"$dir/file-rules.new\")\" != \\\n        " +
        "\"$(grep -v '^repository ' \"$dir/file-rules\" 2>/dev/null || true)\" ]",
    )
    assert(compare > script.indexOf("flock 9"), script)
    assert(compare < script.indexOf("echo \"reusing the existing mount\""), script)
    assert(script.contains("mounted for sessions under other file rules"), script)
    // The refusal names the other sessions, never this launch's own marker.
    assert(script.contains("[ \"$(basename \"$marker\")\" = \"run-container-1\" ] ||"), script)
    // A fresh mount's rules are this launch's; the daemon writes the resolved set beside them.
    assert(script.indexOf("mv -f \"$dir/file-rules.new\" \"$dir/file-rules\"") < script.indexOf("nohup"), script)
    assert(script.indexOf("rm -f \"$dir/file-rules.resolved\"") < script.indexOf("nohup"), script)
    // Both branches end with the marker and the set.
    assertEquals(script.split(s"echo \"${FileRules.ResolvedMarker}\"", -1).length, 3, script)

  test("the prepare step describes a live mount of this build, its sessions and its rules, under the lock"):
    val script = koAgentFsPrepareScript("app-abc123def456", "d" * 64)
    val running = script.indexOf(s"echo \"$RunningMountMarker\"")
    assert(script.indexOf("flock 9") < running, script)
    assert(script.contains("[ \"$(cat \"$dir/source-id\" 2>/dev/null || true)\" = \"" + "d" * 64 + "\" ]"), script)
    assert(script.indexOf(s"echo \"$RunningRulesMarker\"") < script.indexOf("cat \"$dir/file-rules\""), script)
    val rules = "host-view /\nread-only .vscode\n"
    val described = s"$RunningMountMarker\nsession run-a\nsession run-b\n$RunningRulesMarker\n$rules" +
      s"$RunningResolvedMarker\n"
    val sessions = Vector("run-a", "run-b")
    assertEquals(runningMountOf(described), Some(RunningMount(sessions, rules)))
    val resolved = FileRules.Resolved(
      Vector(FileRules.Line(FileRules.Word.ReadOnly, ".vscode")), Vector("tmp/bare"), Vector.empty,
    )
    assertEquals(runningMountOf(described + resolved.text), Some(RunningMount(sessions, rules, Some(resolved))))
    assertEquals(runningMountOf(""), None)

  test("a launch under other rules joins a running mount only when the start prompt asks, and says so on one line"):
    val running = RunningMount(Vector("run-a", "run-b"), "host-view /\nread-only .vscode\n")
    assertEquals(joinUnderOtherRules(None, "host-view /\n", prompted = false), Right(None))
    assertEquals(joinUnderOtherRules(Some(running), running.rules, prompted = false), Right(None))
    assertEquals(joinUnderOtherRules(Some(running), "host-view /\n", prompted = true), Right(Some(running)))
    val refusal = joinUnderOtherRules(Some(running), "host-view /\n", prompted = false).swap.getOrElse(fail("joined"))
    assert(refusal.contains("run-a, run-b") && refusal.contains("without --session-start=immediate"), refusal)
    // The launches of one tree can find other repositories, which is no difference in the rules.
    val found = FileRules.withRepositories(running.rules, Vector("apps/web"))
    assertEquals(joinUnderOtherRules(Some(running), found, prompted = false), Right(None))
    assertEquals(joinUnderOtherRules(Some(running.copy(rules = found)), running.rules, prompted = false), Right(None))
    // A mount with another Git setting is refused in either order, also with a prompt.
    val gitWrite = running.copy(rules = "host-view /\ngit-write\nread-only .vscode\n")
    for (mounted, wanted, option) <- Vector(
        (running, gitWrite.rules, "no-git-write"), (gitWrite, running.rules, "git-write"),
      )
    do
      val refused = joinUnderOtherRules(Some(mounted), wanted, prompted = true).swap.getOrElse(fail("joined"))
      assert(refused.contains("run-a, run-b") && refused.contains(s"or with $option among"), refused)
    val warning = joinWarning(running)
    assert(!warning.contains("\n"), warning)
    assert(warning.indexOf("do not take effect") < warning.indexOf("until"), warning)

  test("the resolved set is read after the marker, and output of another format is refused"):
    val output =
      s"reusing the existing mount\n${FileRules.ResolvedMarker}\nread-only .vscode\nread-only-path .husky/_\n"
    assertEquals(
      resolvedAfterMarker(output),
      FileRules.Resolved(Vector(FileRules.Line(FileRules.Word.ReadOnly, ".vscode")), Vector(".husky/_"), Vector.empty),
    )
    assert(FileRules.parseResolved("read-only .vscode\nignore x\n").isLeft)
    // What the profile writes into its regexes stays in the grammar, whatever the workspace policy answers.
    for line <- Vector(
        "read-only ../x",
        "writable a//b",
        "read-only-under shared/claude",
        "read-only-under shared/claude a b",
        "read-only-under shared/claude ../x",
        "read-only-under shared/claude a\"b",
      )
    do assert(FileRules.parseResolved(s"$line\n").isLeft, line)

  test("--resolve runs the build check before ko-agent-fs, and removes its rule file either way"):
    val script = koAgentFsResolveScript("/Users/u/proj", "d" * 64, "host-view /\n")
    val check = script.indexOf(s"""*" source ${"d" * 64}") ;;""")
    assert(check >= 0 && check < script.indexOf("--resolve"), script)
    assert(script.contains("--source \"$backing\" --resolve --file-rules \"$rules\" || status=$?"), script)
    assert(script.indexOf("rm -f \"$rules\"\nexit $status") > script.indexOf("--resolve"), script)

  test("--resolve passes the rules and the root, prints the answer after the marker, and leaves no file"):
    assume(!isWindows, "the script runs under /bin/sh")
    val home = Files.createTempDirectory("ko-agent-fs-resolve-run")
    try
      val binary = home.resolve(KoAgentFsBinary)
      Files.createDirectories(binary.getParent)
      // `--source ROOT --resolve --file-rules FILE`: the answer names the root and repeats the rule line.
      Files.writeString(
        binary,
        "#!/bin/sh\n[ \"$1\" = --version ] && { echo 'ko-agent-fs 0.1.0 source abc'; exit; }\n" +
          "grep read-only \"$5\"; echo \"read-only-path ${2#/}\"\n",
      )
      binary.toFile.setExecutable(true)
      val scratch = Files.createDirectories(home.resolve("scratch"))
      val process = ProcessBuilder(
        "/bin/sh", "-c", koAgentFsResolveScript("/w", "abc", "host-view /\nread-only .vscode\n"),
      )
      process.environment.put("HOME", home.toString)
      process.environment.put("TMPDIR", scratch.toString)
      val started = process.start()
      val out = started.getInputStream.readAllBytes()
      val exit = started.waitFor()
      assertEquals(
        resolvedBy(Os.Linux, HostCommands.Run(exit, out, "")),
        FileRules.Resolved(
          Vector(FileRules.Line(FileRules.Word.ReadOnly, ".vscode")), Vector("w"), Vector.empty,
        ),
      )
      assertEquals(Files.list(scratch).count(), 0L)
    finally deleteRecursively(home)

  test("--resolve reports a ko-agent-fs --version that failed as failed, not as another build"):
    assume(!isWindows, "the script runs under /bin/sh")
    val home = Files.createTempDirectory("ko-agent-fs-resolve")
    try
      // The right build, but not executable.
      val binary = home.resolve(KoAgentFsBinary)
      Files.createDirectories(binary.getParent)
      Files.writeString(binary, "#!/bin/sh\necho 'ko-agent-fs 0.1.0 source abc'\n")
      val process = ProcessBuilder(
        "/bin/sh", "-c", koAgentFsResolveScript("/w", "abc", "host-view /\n"),
      )
      process.environment.put("HOME", home.toString)
      val started = process.start()
      val err = String(started.getErrorStream.readAllBytes())
      assertEquals(started.waitFor(), 1)
      assert(err.endsWith(HostCommands.versionUnrun("ko-agent-fs") + "\n"), err)
      assert(err.contains("ko-agent-fs --version exited with status"), err)
      assert(!err.contains("not this launcher's build"), err)
      // The check runs before the rule file is written, so none stays behind.
      val left = Files.walk(home).filter(_.getFileName.toString.startsWith("file-rules")).count()
      assertEquals(left, 0L)
    finally deleteRecursively(home)

  test("lifecycle scripts run in the podman machine, and locally on Linux"):
    val script = "if mountpoint -q \"$mnt\"; then exit 0; fi"
    val vm = koAgentFsScriptCommand("podman", Os.Mac, script)
    assertEquals(vm.take(3), Vector("podman", "machine", "ssh"))
    assert(!vm(3).contains('"'), vm(3))
    val encoded = vm(3).stripPrefix("printf %s ").stripSuffix(" | base64 -d | sh")
    assertEquals(String(java.util.Base64.getDecoder.decode(encoded), "UTF-8"), script)
    assertEquals(koAgentFsScriptCommand("podman", Os.Windows, script), vm)
    // The command runs /bin/sh, never a PATH-resolved `sh` (findOnPath).
    assertEquals(
      koAgentFsScriptCommand("podman", Os.Linux, "script"),
      Vector("/bin/sh", "-c", "script"),
    )

  test("all of a script in podman's namespaces runs under podman unshare, and its status is the command's"):
    val quoted = "echo \"$UNSHARED $outside it's \\\"quoted\\\" `echo $((1 + 1))`\"; echo to-stderr >&2; exit 3"
    assume(!isWindows, "the script runs under /bin/sh")
    val directory = Files.createTempDirectory("podman-namespaces")
    try
      // A path that the shell would expand or end a quote at, were it spliced into the script.
      val odd = Files.createDirectory(directory.resolve("a $HOME `id` \"b' \\c"))
      val ran = runInPodmanNamespaces(unsharingPodman(odd).toString, Os.Linux, quoted, "export outside=from-outside")
      assertEquals((ran.exit, ran.text, ran.err), (3, "yes from-outside it's \"quoted\" 2", "to-stderr"))
      // A podman that enters no namespace runs none of the script outside them.
      val refusing = Files.writeString(directory.resolve("refusing"), "#!/bin/sh\necho no-unshare >&2\nexit 125\n")
      Files.setPosixFilePermissions(refusing, PosixFilePermissions.fromString("rwx------"))
      val refused = runInPodmanNamespaces(refusing.toString, Os.Linux, s"touch '$directory/ran'")
      assertEquals((refused.exit, refused.err), (125, "no-unshare"))
      assert(!Files.exists(directory.resolve("ran")))
    finally deleteRecursively(directory)

  test("entering podman's namespaces lengthens a script only by its wrapper, however long its file rules are"):
    // The script is one argument, whose length the host limits.
    def added(rules: String): Int =
      val script = koAgentFsMountScript("/w", "app-abc123def456", "d" * 64, "run-1", rules)
      inPodmanNamespaces("podman", script).length - script.length
    assertEquals(added("read-only x\n" * 5000), added(""))

  test("the mount script refuses a workspace root that is another directory in podman's mount namespace"):
    assume(HostCommands.currentOs == Os.Linux, "the script, run by the podman machine or a Linux host, needs GNU stat")
    val home = Files.createTempDirectory("ko-agent-fs-backing")
    try
      val backing = Files.createDirectory(home.resolve("work space"))
      val script = koAgentFsMountScript(backing.toString, "app-abc123def456", "d" * 64, "run-1", "host-view /\n")
      val podman = unsharingPodman(home)
      def mount(between: String): (Int, String) =
        val outside = s"${exportBackingIdentity(backing.toString)}\n$between"
        val builder = ProcessBuilder("/bin/sh", "-c", inPodmanNamespaces(podman.toString, script, outside))
        builder.environment().put("HOME", home.toString)
        val process = builder.start()
        val err = String(process.getErrorStream.readAllBytes())
        (process.waitFor(), err)
      // The same directory passes on to the next check, which finds no installed program in this home.
      val (sameExit, same) = mount("")
      assert(sameExit != 0 && !same.contains("podman's mount namespace") && same.contains("ko-agent-fs-fuse"), same)
      deleteRecursively(home.resolve(KoAgentFsInstallDir))
      // First the path has another directory inside than outside, then none. Only the second has an error of stat's to
      // show, which names the path in any language.
      for (between, refusal, reason) <- Vector(
          (s"mv '$backing' '$home/moved'; mkdir '$backing'", OtherBacking, ""),
          (s"rmdir '$backing'", UnreadBacking, backing.toString),
        )
      do
        val (exit, err) = mount(between)
        assertEquals(exit, 1)
        assert(err.endsWith(s"$refusal\n") && err.contains(reason), err)
        assert(!Files.exists(home.resolve(koAgentFsMountDir("app-abc123def456"))), "the refused launch left a marker")
        Files.createDirectories(backing)
    finally deleteRecursively(home)

  test("a podman machine shell runs its whole first script through the shell started ahead, and the rest cold"):
    assume(!isWindows, "the podman machine side runs under /bin/sh here")
    var cold = Vector.empty[String]
    val shell = MachineShell(
      Some(Vector("/bin/sh", "-c", EarlyShellCommand)),
      script =>
        cold :+= script
        HostCommands.Run(0, Array.emptyByteArray, ""),
    )
    val first = shell.run("""echo "it's \"quoted\" ü $$"; echo to-stderr >&2; exit 3""")
    assertEquals((first.exit, first.err, cold), (3, "to-stderr", Vector.empty))
    assert(first.text.startsWith("it's \"quoted\" ü "), first.text)
    shell.run("second")
    assertEquals(cold, Vector("second"))
    // Without a podman machine, the scripts run on the host, as koAgentFsScriptCommand runs them.
    assertEquals(MachineShell.start("podman", Os.Linux).run("echo here").text, "here")

  test("a script too long for a command-line argument runs through stdin"):
    assume(!isWindows, "the script runs under /bin/sh here")
    // Linux allows an argument of 128 KiB and macOS 1 MiB in all.
    val ran = runScript("podman", Os.Linux, s"wc -c <<'END'\n${"x" * (2 << 20)}\nEND\nexit 3")
    assertEquals((ran.exit, ran.text.trim, ran.err), (3, ((2 << 20) + 1).toString, ""))
    // An ssh that passes no input leaves only the argument.
    for (os, length) <- Vector(Os.Windows -> 30_000, Os.Mac -> 120_000) do
      val refused = runAsArgument("/nonexistent/podman", os, "x" * length)
      assert(refused.exit == 1 && refused.err.contains("`StdinNull yes`"), refused.err)

  test("a podman machine shell started ahead gives way to the cold run once it has ended or been closed"):
    assume(!isWindows, "the podman machine side runs under /bin/sh here")
    def coldShell(early: Vector[String]) =
      MachineShell(Some(early), script => HostCommands.Run(0, s"cold $script".getBytes, ""))
    val before = ProcessHandle.current().children().toList
    val ended = coldShell(Vector("/bin/sh", "-c", "exit 0"))
    ProcessHandle.current().children().filter(child => !before.contains(child)).forEach(_.onExit().get())
    assertEquals(ended.run("a").text, "cold a")
    val closed = coldShell(Vector("/bin/sh", "-c", EarlyShellCommand))
    closed.close()
    assertEquals(closed.run("b").text, "cold b")
    val unstartable = coldShell(Vector("/nonexistent/podman"))
    assertEquals(unstartable.run("c").text, "cold c")
    // An ssh that passes no input, as under `StdinNull yes`: the podman machine side refuses before running anything.
    val inputless = coldShell(Vector("/bin/sh", "-c", s"exec </dev/null; $EarlyShellCommand"))
    assertEquals(inputless.run("d").text, "cold d")
    // A script that prints the refusal's own line and exits 2 ran, and runs once, also after ssh's own output
    // without a newline.
    val state = Files.createTempFile("early-shell", ".log")
    try
      val failing = coldShell(Vector("/bin/sh", "-c", s"printf 'from ssh'; $EarlyShellCommand"))
      val ran = failing.run(
        s"echo ran >> '$state'; echo 'ko-agent-sandbox: the launcher sent no complete script' >&2; echo own; exit 2",
      )
      assertEquals((ran.exit, ran.text, Files.readString(state)), (2, "from sshown", "ran\n"))
    finally Files.deleteIfExists(state)

  test("the early shell's podman machine side runs nothing that arrived incomplete, and has no double quote"):
    assume(!isWindows, "the podman machine side runs under /bin/sh here")
    assert(!EarlyShellCommand.contains('"'), EarlyShellCommand)
    val encoded = java.util.Base64.getEncoder.encodeToString("echo ran\necho rest\n".getBytes("UTF-8"))
    Vector("", "12", s"${encoded.length}", s"${encoded.length}\n${encoded.take(12)}", s"999\n$encoded").foreach:
      input =>
        val process = ProcessBuilder("/bin/sh", "-c", EarlyShellCommand).start()
        process.getOutputStream.write(input.getBytes("US-ASCII"))
        process.getOutputStream.close()
        val out = String(process.getInputStream.readAllBytes(), "UTF-8")
        assertEquals((process.waitFor(), out), (2, ""), input)

  test("the reap script counts sessions by marker, prunes dead ones, and unmounts only at zero"):
    val script = koAgentFsReapScript("/usr/bin/podman", "app-abc123def456", "run-container-1")
    assert(script.contains("rm -f \"$dir/sessions/run-container-1\""))
    assert(script.contains("\"$podman\" container exists \"$(basename \"$marker\")\""))
    assert(script.contains("mounts/app-abc123def456"))
    val emptiness = "if sessions=\"$(ls -A \"$dir/sessions\" 2>/dev/null)\" || [ ! -e \"$dir/sessions\" ]"
    assert(script.contains(emptiness), script)
    assert(script.contains("fusermount3 -uz \"$dir/workspace\""))
    val lock = script.indexOf("flock 9")
    assert(script.contains("exec 9>\"$dir/lock\""), script)
    assert(lock >= 0 && lock < script.indexOf(emptiness), script)

  /**
   * Runs the reap script the way the reaper does, with /bin/sh and `HOME` pointing at a scratch
   * tree, and returns the markers that survived. Nothing here needs podman, a container or a mount.
   * The script takes its podman as an argument, so a stub that exits with `podmanExit` decides
   * what `container exists` reports for every marker. `markers` holds (name, age in seconds) pairs.
   */
  private def survivingMarkers(podmanExit: Int, markers: Seq[(String, Long)]): Set[String] =
    val home = Files.createTempDirectory("ko-agent-fs-reap")
    try
      val sessions = home.resolve(koAgentFsMountDir("app-abc123def456")).resolve("sessions")
      Files.createDirectories(sessions)
      markers.foreach: (name, age) =>
        val marker = Files.writeString(sessions.resolve(name), "")
        Files.setLastModifiedTime(marker, FileTime.from(Instant.now.minusSeconds(age)))
      val stub = Files.writeString(home.resolve("podman-stub"), s"#!/bin/sh\nexit $podmanExit\n")
      Files.setPosixFilePermissions(stub, PosixFilePermissions.fromString("rwx------"))

      val builder =
        ProcessBuilder("/bin/sh", "-c", koAgentFsReapScript(stub.toString, "app-abc123def456", "run-1"))
      builder.environment().put("HOME", home.toString)
      builder.redirectErrorStream(true)
      assertEquals(builder.start().waitFor(), 0, "the reap script failed")

      Option(sessions.toFile.list()).map(_.toSet).getOrElse(Set.empty)
    finally deleteRecursively(home)

  test("a reap prunes every marker whose container does not exist, whatever its age"):
    // A session creates its container before its marker is written, so a marker without a container
    // belongs to a session that is gone. A launch in progress has already created the container that
    // `container exists` finds. The test is deterministic because the stub podman answers "no such
    // container" for every marker.
    assume(!isWindows, "the stub podman is a /bin/sh script")
    assertEquals(
      survivingMarkers(podmanExit = 1, Seq("fresh" -> 5L, "crashed" -> 3600L)),
      Set(),
    )
    // The reap removes its own marker by name, and never touches a marker whose container exists.
    assertEquals(
      survivingMarkers(podmanExit = 0, Seq("run-1" -> 5L, "live" -> 3600L)),
      Set("live"),
    )

  test("a reap after a reset leaves the workspace's FUSE backend directory gone"):
    // The reaper of a session that has just ended can run after a --reset removed the directory.
    assume(!isWindows, "the reap script runs under /bin/sh")
    val home = Files.createTempDirectory("ko-agent-fs-reap-reset")
    try
      val builder = ProcessBuilder("/bin/sh", "-c", koAgentFsReapScript("podman-unused", "app-abc123def456", "run-1"))
      builder.environment().put("HOME", home.toString)
      builder.redirectErrorStream(true)
      assertEquals(builder.start().waitFor(), 0, "the reap script failed")
      assert(!Files.exists(home.resolve(koAgentFsMountDir("app-abc123def456"))), "the reap recreated the directory")
    finally deleteRecursively(home)

  test("a reap prunes only on podman's own not-exists answer, never on a broken podman"):
    assume(!isWindows, "the stub podman is a /bin/sh script")
    assertEquals(
      survivingMarkers(podmanExit = 125, Seq("crashed" -> 3600L, "fresh" -> 5L)),
      Set("crashed", "fresh"),
    )
    assertEquals(
      survivingMarkers(podmanExit = 127, Seq("crashed" -> 3600L)),
      Set("crashed"),
    )

  /** Whether the reap asked to unmount. The script's fusermount3 is a stub that leaves a file behind,
    * put first on the PATH that the script exports for itself; this is the one edit made to the script
    * text. `readable` false makes the sessions directory unlistable, which is the unknown-liveness
    * edge; the test restores the directory before deleting the scratch tree. */
  private def unmountRequested(readable: Boolean, markers: Seq[String]): Boolean =
    val home = Files.createTempDirectory("ko-agent-fs-reap-unmount")
    val sessions = home.resolve(koAgentFsMountDir("app-abc123def456")).resolve("sessions")
    try
      Files.createDirectories(sessions)
      markers.foreach(name => Files.writeString(sessions.resolve(name), ""))
      val bin = Files.createDirectories(home.resolve("bin"))
      val stub = Files.writeString(home.resolve("podman-stub"), "#!/bin/sh\nexit 0\n")
      val fusermount = Files.writeString(bin.resolve("fusermount3"), s"#!/bin/sh\ntouch \"$home/unmounted\"\n")
      Seq(stub, fusermount).foreach(Files.setPosixFilePermissions(_, PosixFilePermissions.fromString("rwx------")))
      if !readable then Files.setPosixFilePermissions(sessions, PosixFilePermissions.fromString("---------"))

      val script = koAgentFsReapScript(stub.toString, "app-abc123def456", "run-1")
      assert(script.startsWith("export PATH="), script)
      val builder = ProcessBuilder("/bin/sh", "-c", script.replaceFirst("^export PATH=", s"export PATH=$bin:"))
      builder.environment().put("HOME", home.toString)
      builder.redirectErrorStream(true)
      assertEquals(builder.start().waitFor(), 0, "the reap script failed")
      Files.exists(home.resolve("unmounted"))
    finally
      if Files.exists(sessions) then
        Files.setPosixFilePermissions(sessions, PosixFilePermissions.fromString("rwx------"))
      deleteRecursively(home)

  test("a reap unmounts at zero sessions, and never when it cannot tell how many there are"):
    assume(!isWindows, "the stub podman is a /bin/sh script")
    assume(System.getProperty("user.name") != "root", "root reads an unreadable directory fine")
    assert(unmountRequested(readable = true, Seq.empty), "no sessions left, yet no unmount")
    assert(!unmountRequested(readable = true, Seq("live")), "unmounted under a live session")
    assert(!unmountRequested(readable = false, Seq.empty), "unmounted on an unlistable sessions directory")

  test("the reap script runs in the podman machine, and on this host on Linux"):
    assertEquals(koAgentFsTeardownMode(Os.Mac), "machine")
    assertEquals(koAgentFsTeardownMode(Os.Linux), "local")

  test("the reap script's podman is resolved on the host and bare only inside the podman machine"):
    assertEquals(koAgentFsScriptPodman("/usr/bin/podman", Os.Linux), "/usr/bin/podman")
    assertEquals(koAgentFsScriptPodman("/usr/bin/podman", Os.Mac), "podman")
    assertEquals(koAgentFsScriptPodman("C:\\podman.exe", Os.Windows), "podman")

    val onHost = koAgentFsReapScript(
      koAgentFsScriptPodman("/usr/bin/podman", Os.Linux), "app-abc123def456", "run-container-1",
    )
    // The script assigns the resolved path, byte for byte. With the variable struck out, no executable line may mention
    // podman, but comments may.
    assert(onHost.contains(HostCommands.assigningCommand("podman", "/usr/bin/podman")), onHost)
    assert(
      onHost.replace(HostCommands.assigningCommand("podman", "/usr/bin/podman"), "").replace("\"$podman\"", "")
        .linesIterator.forall: line =>
          line.trim.startsWith("#") || !line.contains("podman")
      ,
      s"a bare podman invocation crept in:\n$onHost",
    )

  test("the unmount scripts release the mount lazily"):
    val one = koAgentFsUnmountScript("app-abc123def456")
    assert(one.contains("fusermount3 -uz"))
    assert(koAgentFsUnmountAllScript.contains("fusermount3 -uz"))

  test("the unmount scripts remove only their own state, print what they removed, and nothing else"):
    // A reset relays these lines. Nothing is mounted here, so fusermount3 fails for every directory
    // and no "unmounted" line may appear: the state directory that a resolve leaves is not a mount.
    assume(!isWindows, "the scripts run under /bin/sh")
    val home = Files.createTempDirectory("ko-agent-fs-unmount")
    def unmount(script: String): (Int, String) =
      val builder = ProcessBuilder("/bin/sh", "-c", script)
      builder.environment().put("HOME", home.toString)
      val process = builder.start()
      val out = String(process.getInputStream.readAllBytes()).trim
      (process.waitFor(), out)
    try
      val one = koAgentFsUnmountScript("app-abc123def456")
      val all = koAgentFsUnmountAllScript
      assertEquals(unmount(one), (0, ""))
      assertEquals(unmount(all), (0, ""))

      val mounts = home.resolve(KoAgentFsInstallDir).resolve("mounts")
      val kept = Files.createDirectories(mounts.resolve("other-abc123def456/workspace"))
      val state = Files.createDirectories(home.resolve(koAgentFsMountDir("app-abc123def456")).resolve("workspace"))
      assertEquals(unmount(one), (0, s"removed ${state.getParent}"))
      assert(!Files.exists(state.getParent) && Files.exists(kept))
      assertEquals(unmount(one), (0, ""))

      // A dangling link is state too, and the script removes it as a link.
      val link = Files.createSymbolicLink(state.getParent, home.resolve("gone"))
      assertEquals(unmount(one), (0, s"removed $link"))
      assert(!Files.exists(link, java.nio.file.LinkOption.NOFOLLOW_LINKS))

      assertEquals(unmount(all), (0, s"removed ${kept.getParent}"))
      assert(!Files.exists(mounts))
    finally deleteRecursively(home)

  test("a reset enters podman's namespaces only where the FUSE backend has state"):
    // A rootful podman, with which the resets must work too, refuses `podman unshare`.
    assume(!isWindows, "the script runs under /bin/sh")
    val home = Files.createTempDirectory("ko-agent-fs-reset-rootful")
    try
      val rootful =
        Files.writeString(home.resolve("podman"), "#!/bin/sh\necho 'use unshare with rootless' >&2\nexit 125\n")
      Files.setPosixFilePermissions(rootful, PosixFilePermissions.fromString("rwx------"))
      def reset(): (Int, String) =
        val script = inPodmanNamespaces(rootful.toString, koAgentFsUnmountAllScript, WhereFuseStateExists)
        val builder = ProcessBuilder("/bin/sh", "-c", script)
        builder.environment().put("HOME", home.toString)
        val process = builder.start()
        val err = String(process.getErrorStream.readAllBytes()).trim
        (process.waitFor(), err)
      assertEquals(reset(), (0, ""))
      Files.createDirectories(home.resolve(koAgentFsMountDir("app-abc123def456")))
      assertEquals(reset(), (125, "use unshare with rootless"))
    finally deleteRecursively(home)

  /** Runs each unmount script over a fresh state directory, with `programs` as stubs first on its PATH. Gives the
    * script's status and error, and the state directory, to `check`. */
  private def unmounting(programs: (String, String)*)(prepare: Path => Unit)(check: (Int, String, Path) => Unit): Unit =
    for script <- Vector(koAgentFsUnmountScript("app-abc123def456"), koAgentFsUnmountAllScript) do
      val home = Files.createTempDirectory("ko-agent-fs-unmounting")
      try
        val state = home.resolve(koAgentFsMountDir("app-abc123def456"))
        Files.createDirectories(state.resolve("workspace"))
        Files.createDirectories(state.resolve("sessions"))
        Files.writeString(state.resolve("lock"), "")
        prepare(state)
        val bin = Files.createDirectories(home.resolve("bin"))
        for (name, text) <- programs do
          val stub = Files.writeString(bin.resolve(name), s"#!/bin/sh\n$text\n")
          Files.setPosixFilePermissions(stub, PosixFilePermissions.fromString("rwx------"))
        val stubbed = script.replaceFirst("^export PATH=", s"export PATH=$bin:")
        val builder = ProcessBuilder("/bin/sh", "-c", stubbed)
        builder.environment().put("HOME", home.toString)
        val process = builder.start()
        val err = String(process.getErrorStream.readAllBytes())
        check(process.waitFor(), err, state)
      finally deleteRecursively(home)

  test("no unmount script removes what a mountpoint holds, mounted or not"):
    assume(!isWindows, "the scripts run under /bin/sh")
    // A mount that stayed, or a session's work in the bare mountpoint: rmdir refuses both.
    def occupied(state: Path): Unit =
      Files.writeString(state.resolve("workspace/file"), "the user's")
      ()
    unmounting("fusermount3" -> "exit 1")(occupied): (exit, err, state) =>
      assertEquals(exit, 1)
      assert(err.contains(s"$state/workspace is still mounted or not empty; not removing $state"), err)
      assertEquals(Files.readString(state.resolve("workspace/file")), "the user's")
      assert(Files.exists(state.resolve("lock")), "the state went, although its mountpoint stayed")
    // A mountpoint that rmdir(2) refuses though it looks empty, like a mountpoint whose daemon is gone.
    unmounting("rmdir" -> "exit 1")(_ => ()): (exit, err, state) =>
      assertEquals(exit, 1)
      assert(err.contains("still mounted or not empty") && Files.exists(state.resolve("workspace")), err)
    // A launch that makes and mounts the mountpoint again once it is gone: the removal leaves it alone.
    val remounting = "mkdir \"$1/workspace\"; printf %s \"the user's\" > \"$1/workspace/file\""
    unmounting("find" -> s"$remounting; exec /usr/bin/find \"$$@\"")(_ => ()): (exit, _, state) =>
      assertEquals(exit, 1)
      assertEquals(Files.readString(state.resolve("workspace/file")), "the user's")

  test("the bundled ko-agent-fs source id is computable from this classpath and well-formed"):
    // The per-session check compares the installed binary's --version against this digest. The digest
    // must agree with what --build stamps, which hashes the same entries under the same relative paths.
    val id = bundledKoAgentFsSourceId()
    assertEquals(id.length, 64)
    assert(id.forall(c => c.isDigit || ('a' to 'f').contains(c)))
    assertEquals(bundledKoAgentFsSourceId(), id)

    // The decisive property: the jar-side digest equals the unpacked-context digest that --build stamps.
    // A skew here would fail every launch with "Run --build first", however often the user ran --build.
    val context = Files.createTempDirectory("bundled-id-check")
    try
      BundledBuildContext.resource("INDEX").linesIterator
        .filter(_.startsWith("ko-agent-fs/"))
        .foreach: entry =>
          val target = context.resolve(entry)
          Files.createDirectories(target.getParent)
          val stream = getClass.getResourceAsStream(s"/sandbox-build/$entry")
          try Files.copy(stream, target)
          finally stream.close()
      assertEquals(koAgentFsSourceId(context), id)
    finally deleteRecursively(context)

  test("a reset relays every unmount and removal the script made, a failure after them included"):
    def ran(exit: Int, out: String) = Some(HostCommands.Run(exit, out.getBytes, ""))
    val label = "ko-agent-fs on the host"
    assertEquals(unmountReport(label, ran(0, "")), Vector.empty)
    assertEquals(unmountReport(label, ran(0, "removed /m/a\n")), Vector(s"$label: removed /m/a"))
    // The unmount went through and only what followed it failed, so the note must not deny the unmount.
    assertEquals(
      unmountReport(label, ran(1, "unmounted /m/a/workspace\n")),
      Vector(
        s"$label: unmounted /m/a/workspace",
        "note: the FUSE backend's unmount script failed after the actions above",
      ),
    )
    val skipped = Vector("note: FUSE backend unmount skipped: the unmount script reported no action")
    assertEquals(unmountReport(label, ran(255, "")), skipped)
    assertEquals(
      unmountReport(label, Some(HostCommands.Run(1, Array.emptyByteArray, "/m/a is still mounted\n"))),
      skipped.map(_ + ":\n/m/a is still mounted"),
    )
    assertEquals(unmountReport(label, None), skipped)

  test("the --version line parses to its source id, and to nothing on any other format"):
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs 0.1.0 source probe"), Some("probe"))
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs 1.2.3 source " + "a" * 64), Some("a" * 64))
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs 0.1.0 source unstamped"), Some("unstamped"))
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs-fuse 0.1.0 source probe"), Some("probe"))
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs-bpf 0.1.0 source probe"), None)
    assertEquals(koAgentFsReportedSourceId(""), None)
    assertEquals(koAgentFsReportedSourceId("bash: ./ko-agent-fs: No such file or directory"), None)
    assertEquals(koAgentFsReportedSourceId("ko-agent-fs 0.1.0"), None)

  test("the install line names the binary once, then its version and source"):
    assertEquals(
      koAgentFsInstalledLine("ko-agent-fs 0.1.0 source " + "a" * 64 + "\n"),
      "ko-agent-fs installed: 0.1.0 source " + "a" * 64,
    )
    assertEquals(
      koAgentFsInstalledLine("ko-agent-fs-fuse 0.1.0 source " + "a" * 64 + "\n"),
      "ko-agent-fs-fuse installed: 0.1.0 source " + "a" * 64,
    )

  test("the ko-agent-fs source id keys on code, name and file set — nothing else"):
    def bytes(text: String) = text.getBytes("UTF-8")
    val base = Seq("src/lib.rs" -> bytes("pub mod policy;"), "Cargo.toml" -> bytes("[package]"))
    val id = bundleSourceId(base)
    assertEquals(id.length, 64)
    assert(id.forall(c => c.isDigit || ('a' to 'f').contains(c)))

    // Neither the bundling order nor a comment in a syntax that SourceDigest knows changes the identity.
    assertEquals(bundleSourceId(base.reverse), id)
    assertEquals(bundleSourceId(Seq("src/lib.rs" -> bytes("// The policy.\npub mod policy;"), base(1))), id)
    assertNotEquals(bundleSourceId(Seq("src/lib.rs" -> bytes("pub mod rules;"), base(1))), id)
    // Content, a rename, and an added file each change the identity.
    assertNotEquals(bundleSourceId(Seq(base(0), "Cargo.toml" -> bytes("[patch]"))), id)
    assertNotEquals(bundleSourceId(Seq(base(0), "Cargo.lock" -> bytes("[package]"))), id)
    assertNotEquals(bundleSourceId(base :+ ("build.rs" -> bytes(""))), id)
    // File boundaries cannot shift: a name that eats into its content gives a different identity.
    assertNotEquals(
      bundleSourceId(Seq("ab" -> bytes("c"))),
      bundleSourceId(Seq("a" -> bytes("bc"))),
    )

  test("the ko-agent-fs source id of a build context digests exactly its files"):
    // The Path overload must agree with the pure function, because the tests above check the pure
    // function and --build runs the Path overload.
    val context = Files.createTempDirectory("ko-agent-fs-id-test")
    try
      val root = context.resolve("ko-agent-fs")
      Files.createDirectories(root.resolve("policy/src"))
      Files.write(root.resolve("policy/src/lib.rs"), "pub mod policy;".getBytes("UTF-8"))
      Files.write(root.resolve("Cargo.toml"), "[workspace]".getBytes("UTF-8"))
      // A sibling image's files are not part of this identity, and neither are the BPF backend's files
      // beside the packages.
      Files.createDirectories(context.resolve("ko-agent-sandbox"))
      Files.write(context.resolve("ko-agent-sandbox/Containerfile"), "FROM scratch".getBytes("UTF-8"))
      Files.createDirectories(root.resolve("bpf"))
      Files.write(root.resolve("bpf/Containerfile"), "FROM scratch".getBytes("UTF-8"))

      assertEquals(
        koAgentFsSourceId(context),
        bundleSourceId(Seq(
          "policy/src/lib.rs" -> "pub mod policy;".getBytes("UTF-8"),
          "Cargo.toml" -> "[workspace]".getBytes("UTF-8"),
        )),
      )
    finally deleteRecursively(context)

  test("the setup exit code matches in the FUSE backend and launcher"):
    // Two spellings of one number: drift makes the launcher retry a defect as root, or report a
    // setup failure as a bug.
    val declared = """(?m)^const SELF_TEST_SETUP_EXIT: u8 = (\d+);$""".r
      .findFirstMatchIn(Files.readString(Paths.get("ko-agent-fs/fuse/src/main.rs")))
      .map(_.group(1).toInt)
      .getOrElse(fail("fuse/src/main.rs declares no SELF_TEST_SETUP_EXIT"))
    assertEquals(declared, ImageBuilds.SelfTestSetupExit)

  test("the rig's container script parses under the bash that runs it"):
    // The script sits inside rig.sh as a quoted heredoc and runs only in the privileged container,
    // so nothing else parses it. `sh -n` over rig.sh itself is no check, because the heredoc makes
    // the outer file parse whatever the inner text says.
    assume(!isWindows, "no /bin/bash to parse with")
    val rig = Files.readString(Paths.get("ko-agent-fs/fuse/probe/rig.sh"))
    val body = """(?s)<<'INNER'\n(.*?)\nINNER\n""".r
      .findFirstMatchIn(rig)
      .map(_.group(1))
      .getOrElse(fail("probe/rig.sh holds no quoted heredoc INNER"))
    assert(body.contains("cargo test"), body)
    val parsed = ProcessBuilder("/bin/bash", "-n", "-c", body).redirectErrorStream(true).start()
    val output = String(parsed.getInputStream.readAllBytes())
    assertEquals(parsed.waitFor(), 0, s"the rig's container script does not parse:\n$output")

  test("a build cache is emptied unless its marker is younger than any cleanup's age"):
    import scala.jdk.CollectionConverters.*
    assume(!isWindows, "no /bin/sh to run expire-build-cache.sh with")
    def expire(cache: Path): Unit =
      val ran = ProcessBuilder("/bin/sh", "ko-agent-fs/expire-build-cache.sh", cache.toString)
        .redirectErrorStream(true).start()
      val output = String(ran.getInputStream.readAllBytes())
      assertEquals(ran.waitFor(), 0, output)
    def entries(cache: Path): Set[String] =
      val walk = Files.walk(cache)
      try walk.iterator.asScala.filter(_ != cache).map(cache.relativize(_).toString).toSet
      finally walk.close()
    def daysAgo(days: Int): FileTime = FileTime.from(Instant.now().minusSeconds(days * 86400L))
    val cache = Files.createTempDirectory("ko-agent-fs-build-cache")
    val marker = cache.resolve(".ko-agent-cache-created")
    try
      // No marker, as in a cache that this script never ran on or was interrupted while emptying.
      // The entries are what a cleanup left of a crate that cargo never compiles: the two files that
      // cargo reads at every build.
      val crate = Files.createDirectories(cache.resolve("src/winapi-0.3.9/src")).getParent
      Files.writeString(crate.resolve("Cargo.toml"), "[package]")
      Files.writeString(crate.resolve(".cargo-ok"), "ok")
      expire(cache)
      assertEquals(entries(cache), Set(".ko-agent-cache-created"))

      // A marker younger than systemd's ages means that no cleanup has deleted from the cache.
      Files.writeString(cache.resolve("kept.rlib"), "")
      Files.setLastModifiedTime(marker, daysAgo(6))
      expire(cache)
      assertEquals(entries(cache), Set(".ko-agent-cache-created", "kept.rlib"))
      assert(Files.getLastModifiedTime(marker).compareTo(daysAgo(5)) < 0, "a kept cache's marker was rewritten")

      // A marker that a cleanup could have deleted, with whatever the cleanup left beside it.
      Files.setLastModifiedTime(marker, daysAgo(8))
      expire(cache)
      assertEquals(entries(cache), Set(".ko-agent-cache-created"))
      assert(Files.getLastModifiedTime(marker).compareTo(daysAgo(1)) > 0, "an emptied cache kept its old marker")
    finally deleteRecursively(cache)

  test("everything that compiles ko-agent-fs derives its toolchain instead of repeating it"):
    // probe/rig.sh reads the pin out of the Containerfile, and the self-test image takes the pin as
    // an ARG with no default (pinnedRustVersion gives the reason). The test reads rig.sh from the
    // worktree, because rig.sh is not bundled into the jar; the SECURITY.md test does the same, for
    // the same reason.
    val pinned = """(?m)^ARG RUST_VERSION=(\S+)$""".r
      .findFirstMatchIn(Files.readString(Paths.get("ko-agent-fs/Containerfile")))
      .map(_.group(1))
      .getOrElse(fail("ko-agent-fs's Containerfile pins no RUST_VERSION"))
    val rig = Files.readString(Paths.get("ko-agent-fs/fuse/probe/rig.sh"))
    assert(rig.contains("ARG RUST_VERSION="), "probe/rig.sh does not read the Containerfile's pin")
    assert(rig.contains("docker.io/library/rust:"), "probe/rig.sh names no rust image")
    assert(
      !rig.contains(pinned),
      s"probe/rig.sh hardcodes rust $pinned rather than reading the pin",
    )

    val selfTest = Files.readString(Paths.get("container/ko-agent-self-test/Containerfile"))
    assert(
      selfTest.contains("ARG RUST_VERSION\n") || selfTest.contains("ARG RUST_VERSION\r\n"),
      "the self-test image declares no bare ARG RUST_VERSION for the launcher to supply",
    )
    assert(
      !selfTest.contains(pinned),
      s"container/ko-agent-self-test/Containerfile hardcodes rust $pinned rather than taking the pin",
    )

  test("a failure ends with the troubleshooting pointer, except after a guard refusal, whose remedy is the next step"):
    assertEquals(troubleshootingAfter("mountpoint /m is not empty; refusing\n"), Vector(TroubleshootingPointer))
    assertEquals(troubleshootingAfter(""), Vector(TroubleshootingPointer))
    // ko-agent-fs prints the policy's refusal; ko-agent-fs-fuse prints the live FUSE mount's, which the mount copies.
    Vector("ko-agent-fs", "ko-agent-fs-fuse").foreach: program =>
      val refusal = s"note: retrying\n$program: refusing to serve \"/w\"\nthe reason\nthe remedy\n"
      assertEquals(troubleshootingAfter(refusal), Vector(), refusal)
