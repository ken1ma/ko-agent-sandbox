// Tests the seccomp profile of a --nesting=none session: what it takes from podman's default, what it
// adds, and how the build reads the default out of the podman host.

package agentsandbox.launcher

import java.nio.file.{FileSystems, Files, Paths}

import JsonText.Json
import JsonText.Json.*
import SeccompProfile.*

class SeccompProfileTest extends munit.FunSuite:

  private def parsed(text: String): Json = JsonText.parse(text).fold(reason => fail(reason), identity)

  /** The default's shape: an unconditional refusal, the unconditional allow list that names every
    * refused syscall, a conditional rule, capability-gated rules, and the format's older `name`. Podman's
    * own default names no io_uring syscall; the allow list here does, as a `containers.conf` default may. */
  private val Default = parsed(
    """{
      |  "defaultAction": "SCMP_ACT_ERRNO",
      |  "defaultErrnoRet": 38,
      |  "defaultErrno": "ENOSYS",
      |  "archMap": [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"]}],
      |  "syscalls": [
      |    {"names": ["kexec_load", "vm86"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [], "comment": "",
      |     "includes": {}, "excludes": {}},
      |    {"names": ["accept", "clone", "clone3", "fsconfig", "fsmount", "fsopen", "fspick", "fsetxattr", "ioctl",
      |               "io_uring_enter", "io_uring_register", "io_uring_setup", "lremovexattr", "lsetxattr", "mount",
      |               "mount_setattr", "move_mount", "open_tree", "pivot_root", "read", "removexattr", "setns",
      |               "setxattr", "umount", "umount2", "unshare", "write"],
      |     "action": "SCMP_ACT_ALLOW", "args": [], "comment": "", "includes": {}, "excludes": {}},
      |    {"names": ["personality"], "action": "SCMP_ACT_ALLOW",
      |     "args": [{"index": 0, "value": 0, "valueTwo": 0, "op": "SCMP_CMP_EQ"}], "comment": "", "includes": {},
      |     "excludes": {}},
      |    {"names": ["setns"], "action": "SCMP_ACT_ALLOW", "args": [], "comment": "",
      |     "includes": {"caps": ["CAP_SYS_ADMIN"]}, "excludes": {}},
      |    {"names": ["setns"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [], "comment": "", "includes": {},
      |     "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
      |    {"name": "mount", "action": "SCMP_ACT_ALLOW", "args": [], "comment": "", "includes": {}, "excludes": {}},
      |    {"names": ["chroot"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [], "comment": "", "includes": {},
      |     "excludes": {"caps": ["CAP_SYS_CHROOT"]}}
      |  ]
      |}""".stripMargin,
  )

  private def rules(profile: Json): Vector[Json] =
    profile.field("syscalls") match
      case Some(Arr(items)) => items
      case other            => fail(s"no syscalls array: $other")

  private def names(rule: Json): Vector[String] =
    rule.field("names") match
      case Some(Arr(items)) => items.collect { case Str(name) => name }
      case _                => rule.field("name").collect { case Str(name) => name }.toVector

  test("the derived profile is the default with the refused names taken out and the launcher's rules appended"):
    val derived = SeccompProfile.derived(Default).fold(reason => fail(reason), identity)
    val expected = parsed(
      """{
        |  "defaultAction": "SCMP_ACT_ERRNO",
        |  "defaultErrnoRet": 38,
        |  "defaultErrno": "ENOSYS",
        |  "archMap": [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"]}],
        |  "syscalls": [
        |    {"names": ["kexec_load", "vm86"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [], "comment": "",
        |     "includes": {}, "excludes": {}},
        |    {"names": ["accept", "ioctl", "read", "write"],
        |     "action": "SCMP_ACT_ALLOW", "args": [], "comment": "", "includes": {}, "excludes": {}},
        |    {"names": ["personality"], "action": "SCMP_ACT_ALLOW",
        |     "args": [{"index": 0, "value": 0, "valueTwo": 0, "op": "SCMP_CMP_EQ"}], "comment": "", "includes": {},
        |     "excludes": {}},
        |    {"names": ["chroot"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1, "args": [], "comment": "", "includes": {},
        |     "excludes": {"caps": ["CAP_SYS_CHROOT"]}}
        |  ]
        |}""".stripMargin,
    )
    val expectedRules = rules(expected) ++ AddedRules
    assertEquals(derived, Obj(expected.asInstanceOf[Obj].fields.map {
      case ("syscalls", _) => "syscalls" -> Arr(expectedRules)
      case other           => other
    }))
    // Rendered and read back, the derived profile stays the same.
    assertEquals(JsonText.parse(JsonText.render(derived)), Right(derived))

  test("every refused syscall is decided by the launcher's rules alone, and no other syscall by them"):
    val derived = SeccompProfile.derived(Default).fold(reason => fail(reason), identity)
    val (added, kept) = rules(derived).partition(AddedRules.contains)
    assertEquals(added, AddedRules)
    assertEquals(kept.flatMap(names).filter(RefusedNames.contains), Vector.empty)
    assertEquals(AddedRules.flatMap(names).filterNot(RefusedNames.contains), Vector.empty)
    assertEquals(AddedRules.flatMap(names).toSet, RefusedNames.toSet)

  test("the added rules refuse the attribute syscalls with ENOTSUP, and name no ioctl command"):
    def rule(index: Int, field: String): Option[Json] = AddedRules(index).field(field)
    assertEquals(AddedRules.size, 6)
    assertEquals(names(AddedRules(4)), AttributeSyscalls)
    assertEquals((rule(4, "action"), rule(4, "errnoRet")), (Some(Str("SCMP_ACT_ERRNO")), Some(Num("95"))))
    assertEquals(rule(4, "args"), Some(Arr(Vector.empty)))
    assert(AttributeSyscalls.contains("setxattrat") && AttributeSyscalls.contains("file_setattr"))
    // libseccomp clears a syscall's argument rules when an unconditional rule for it arrives, so
    // `ioctl` stays in the default's allow list untouched (SeccompProfile.AddedRules has the source).
    assert(!RefusedNames.contains("ioctl"))
    val derived = SeccompProfile.derived(Default).fold(reason => fail(reason), identity)
    assert(rules(derived).exists(rule => names(rule).contains("ioctl")), "ioctl is kept as the default has it")

  test("the added rules refuse CLONE_NEWUSER with EPERM, clone3 with ENOSYS, and joining or mounting with EPERM"):
    def rule(index: Int, field: String): Option[Json] = AddedRules(index).field(field)
    val mask = Num(0x10000000L.toString)
    def flagTest(expected: Json): Json =
      Arr(Vector(Obj(Vector(
        "index" -> Num("0"), "value" -> mask, "valueTwo" -> expected, "op" -> Str("SCMP_CMP_MASKED_EQ"),
      ))))
    assertEquals(names(AddedRules(0)), Vector("clone", "unshare"))
    assertEquals(rule(0, "action"), Some(Str("SCMP_ACT_ALLOW")))
    assertEquals(rule(0, "args"), Some(flagTest(Num("0"))))
    assertEquals(names(AddedRules(1)), Vector("clone", "unshare"))
    assertEquals((rule(1, "action"), rule(1, "errnoRet")), (Some(Str("SCMP_ACT_ERRNO")), Some(Num("1"))))
    assertEquals(rule(1, "args"), Some(flagTest(mask)))
    assertEquals(names(AddedRules(2)), Vector("clone3"))
    assertEquals((rule(2, "action"), rule(2, "errnoRet")), (Some(Str("SCMP_ACT_ERRNO")), Some(Num("38"))))
    assertEquals(names(AddedRules(3)), "setns" +: MountSyscalls)
    assertEquals((rule(3, "action"), rule(3, "errnoRet")), (Some(Str("SCMP_ACT_ERRNO")), Some(Num("1"))))
    assertEquals(rule(3, "args"), Some(Arr(Vector.empty)))

  test("a default that allows io_uring loses that allowance, and the added rule answers ENOSYS"):
    def rule(index: Int, field: String): Option[Json] = AddedRules(index).field(field)
    assertEquals(IoUringSyscalls, Vector("io_uring_setup", "io_uring_enter", "io_uring_register"))
    assertEquals(names(AddedRules(5)), IoUringSyscalls)
    assertEquals((rule(5, "action"), rule(5, "errnoRet")), (Some(Str("SCMP_ACT_ERRNO")), Some(Num("38"))))
    assertEquals(rule(5, "args"), Some(Arr(Vector.empty)))
    val derived = SeccompProfile.derived(Default).fold(reason => fail(reason), identity)
    val allowing = rules(derived).filter(rule => rule.field("action") == Some(Str("SCMP_ACT_ALLOW")))
    assert(allowing.nonEmpty && allowing.exists(rule => names(rule).contains("read")), "the allow list survives")
    assertEquals(allowing.flatMap(names).filter(IoUringSyscalls.contains), Vector.empty)

  test("a profile is stale without this build's rules: a launch refuses it, and the derived one passes"):
    val derived = SeccompProfile.derived(Default).fold(reason => fail(reason), identity)
    assertEquals(staleReason(Some(derived)), None)
    assertEquals(staleReason(None), Some("is not a JSON profile"))
    assert(staleReason(Some(Default)).exists(_.contains("lacks the rules")))
    // An earlier build's profile has the namespace and mount rules without the attribute rule.
    val earlier = Obj(derived.asInstanceOf[Obj].fields.map {
      case ("syscalls", Arr(rules)) => "syscalls" -> Arr(rules.filterNot(_ == AddedRules(4)))
      case other                    => other
    })
    assert(staleReason(Some(earlier)).exists(_.contains("lacks the rules")))
    // The build before the io_uring rule.
    val withoutIoUring = Obj(derived.asInstanceOf[Obj].fields.map {
      case ("syscalls", Arr(rules)) => "syscalls" -> Arr(rules.filterNot(_ == AddedRules(5)))
      case other                    => other
    })
    assert(staleReason(Some(withoutIoUring)).exists(_.contains("lacks the rules")))
    assert(staleReason(Some(parsed("{\"defaultAction\": \"SCMP_ACT_ERRNO\"}"))).exists(_.contains("syscalls")))
    val dir = Files.createTempDirectory("ko-agent-seccomp-test")
    try
      assert(missingReason(dir).exists(_.contains("not built")))
      val file = profileFile(dir)
      Files.createDirectories(file.getParent)
      Files.writeString(file, JsonText.render(earlier))
      assert(missingReason(dir).exists(_.contains("lacks the rules")), missingReason(dir))
      Files.writeString(file, JsonText.render(derived))
      assertEquals(missingReason(dir), None)
    finally FileHelper.deleteRecursively(dir)

  test("a default without a syscalls array, or not an object, is refused"):
    assertEquals(SeccompProfile.derived(parsed("""{"defaultAction": "SCMP_ACT_ERRNO"}""")).isLeft, true)
    assertEquals(SeccompProfile.derived(parsed("[]")).isLeft, true)

  test("a default whose unnamed syscalls are permitted is refused, since the runtime skips a name libseccomp lacks"):
    def withDefault(action: Option[String]): Json =
      Obj(Default.asInstanceOf[Obj].fields.flatMap {
        case ("defaultAction", _) => action.map("defaultAction" -> Str(_))
        case other                => Some(other)
      })
    Vector("SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_NOTIFY", "SCMP_ACT_TRACE").foreach: action =>
      val refusal = SeccompProfile.derived(withDefault(Some(action)))
      assert(refusal.left.exists(_.startsWith(s"its defaultAction is $action, which permits")), s"$action: $refusal")
    assert(SeccompProfile.derived(withDefault(None)).left.exists(_.contains("absent")))
    RefusingDefaultActions.foreach: action =>
      assert(SeccompProfile.derived(withDefault(Some(action))).isRight, action)

  test("the default is read where podman reports it, else where podman looks, each directory bound read-only"):
    assertEquals(candidatePaths("/usr/share/containers/seccomp.json\n"), Vector("/usr/share/containers/seccomp.json"))
    assertEquals(candidatePaths("/etc/containers/mine.json"), Vector("/etc/containers/mine.json"))
    Vector("", "unconfined", "<no value>").foreach: reported =>
      assertEquals(candidatePaths(reported), DefaultProfilePaths, reported)
    val command = readDefaultCommand("podman", "ko-agent-sandbox:latest", DefaultProfilePaths)
    val (before, afterImage) = command.span(_ != "ko-agent-sandbox:latest")
    assertEquals(
      before,
      Vector(
        "podman", "run", "--rm", "--pull=never", "--network=none", "--security-opt=label=disable", "--entrypoint=",
        "--volume=/etc/containers:/mnt/seccomp/0:ro", "--volume=/usr/share/containers:/mnt/seccomp/1:ro",
      ),
    )
    assertEquals(afterImage.takeRight(2), Vector("/mnt/seccomp/0/seccomp.json", "/mnt/seccomp/1/seccomp.json"))
    // The errors name the server's path of the file read, not the container's.
    assertEquals(serverPath(DefaultProfilePaths, "/mnt/seccomp/1/seccomp.json"), "/usr/share/containers/seccomp.json")
    assertEquals(serverPath(DefaultProfilePaths, "/elsewhere/seccomp.json"), "/elsewhere/seccomp.json")
    assert(command.forall(word => !word.contains('"') && !word.contains('\n')), "a word a Windows launcher cannot pass")

  test("the read's answer is the path on the first line and the profile after it"):
    val path = "/usr/share/containers/seccomp.json"
    val text = s"$path\n{\n\t\"defaultAction\": \"SCMP_ACT_ERRNO\",\n\t\"syscalls\": []\n}\n"
    val profile = Obj(Vector("defaultAction" -> Str("SCMP_ACT_ERRNO"), "syscalls" -> Arr(Vector.empty)))
    assertEquals(readAnswer(text), Right((path, profile)))
    assert(readAnswer("/usr/share/containers/seccomp.json").isLeft)
    assert(readAnswer("/etc/containers/seccomp.json\nnot json").isLeft)

  test("the profile is one file under the state root, named to podman create by its path, built or refused"):
    val state = Paths.get("/state")
    assertEquals(profileFile(state), Paths.get("/state/seccomp/nesting-none.json"))
    assertEquals(createArgument(state), s"--security-opt=seccomp=${profileFile(state)}")
    val root = Files.createTempDirectory("ko-agent-sandbox-seccomp")
    assert(missingReason(root).exists(_.startsWith(s"error: the seccomp profile for --nesting=none is not built: ")))
    assert(missingReason(root).exists(_.contains("Run --build, or --update")))
    Files.createDirectories(profileFile(root).getParent)
    Files.writeString(profileFile(root), "{}")
    assert(missingReason(root).exists(_.contains("has no \"syscalls\" array")))
    val current = JsonText.render(derived(Default).fold(reason => fail(reason), identity))
    Files.writeString(profileFile(root), current)
    assertEquals(missingReason(root), None)
    // A bad byte inside a string of an otherwise current profile: a decode with replacement would accept it.
    val quoted = current.indexOf('"') + 1
    val bytes = current.getBytes(java.nio.charset.StandardCharsets.UTF_8)
    Files.write(profileFile(root), bytes.take(quoted) ++ Array(0xff.toByte) ++ bytes.drop(quoted))
    assert(missingReason(root).exists(_.contains("is not UTF-8 text")), missingReason(root))

  test("a profile the launcher cannot read is reported as unreadable, not as one that holds no JSON profile"):
    assume(FileSystems.getDefault.supportedFileAttributeViews.contains("posix"), "the test removes POSIX permissions")
    val root = Files.createTempDirectory("ko-agent-sandbox-seccomp")
    try
      Files.createDirectories(profileFile(root).getParent)
      Files.writeString(profileFile(root), "{}")
      Files.setPosixFilePermissions(profileFile(root), java.util.Set.of())
      assume(!Files.isReadable(profileFile(root)), "this user reads a file without read permission")
      val unreadable = missingReason(root)
      assert(unreadable.exists(_.startsWith("error: cannot read the seccomp profile for --nesting=none: ")), unreadable)
      assert(unreadable.exists(_.contains("Make the file readable")), unreadable)
      // A directory that cannot be searched is not a profile that was never built, which --build would not repair.
      val directory = profileFile(root).getParent
      Files.setPosixFilePermissions(directory, java.util.Set.of())
      val unsearchable = missingReason(root)
      assert(unsearchable.exists(_.startsWith("error: cannot inspect the seccomp profile")), unsearchable)
      assert(unsearchable.exists(_.contains("Make the directories above it searchable")), unsearchable)
      Files.setPosixFilePermissions(directory, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
    finally FileHelper.deleteRecursively(root)

  test("a directory in the profile's place is refused as such, not as a profile that was never built"):
    val root = Files.createTempDirectory("ko-agent-sandbox-seccomp")
    try
      Files.createDirectories(profileFile(root))
      val occupied = missingReason(root)
      assert(occupied.exists(_.contains("is not a regular file")), occupied)
      assert(occupied.exists(_.contains("Remove what is in its place")), occupied)
    finally FileHelper.deleteRecursively(root)

  test("a file in the place of the profile's directory is refused as such, which neither --build nor a chmod repairs"):
    val root = Files.createTempDirectory("ko-agent-sandbox-seccomp")
    try
      Files.writeString(profileFile(root).getParent, "")
      val occupied = missingReason(root)
      assert(occupied.exists(_.startsWith("error: the seccomp profile's directory, ")), occupied)
      assert(occupied.exists(_.contains("Remove what is in its place")), occupied)
      assert(!occupied.exists(_.contains("searchable")), occupied)
      // A dangling symlink, which Files.createDirectories does not replace, is refused the same way.
      if !scala.util.Properties.isWin then
        Files.delete(profileFile(root).getParent)
        Files.createSymbolicLink(profileFile(root).getParent, root.resolve("absent"))
        val dangling = missingReason(root)
        assert(dangling.exists(_.startsWith("error: the seccomp profile's directory, ")), dangling)
    finally FileHelper.deleteRecursively(root)

  test("the read of podman's default profile fails with cat's status when the read fails after the check"):
    assume(!scala.util.Properties.isWin, "the script and the stub are /bin/sh")
    val dir = Files.createTempDirectory("seccomp-read")
    try
      val profile = Files.writeString(dir.resolve("seccomp.json"), "{}")
      val bin = Files.createDirectory(dir.resolve("bin"))
      Files.writeString(bin.resolve("cat"), "#!/bin/sh\necho 'cat: read error' >&2\nexit 1\n")
      bin.resolve("cat").toFile.setExecutable(true)
      val builder = ProcessBuilder("/bin/sh", "-c", ReadScript, "sh", profile.toString).redirectErrorStream(true)
      builder.environment().put("PATH", s"$bin:${System.getenv("PATH")}")
      val process = builder.start()
      val output = String(process.getInputStream.readAllBytes())
      assertEquals(process.waitFor(), 1, output)
      assert(output.contains("cat: read error"), output)
    finally FileHelper.deleteRecursively(dir)
