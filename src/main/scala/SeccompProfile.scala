// The seccomp profile that a `--nesting=none` session runs under: podman's installed default profile,
// with these syscalls refused:
// - creating a user namespace, joining a namespace, and every mount syscall;
// - the syscalls that change a file's extended attributes, ACLs or flags. The BPF backend has no hook
//   for them, and the FUSE backend refuses them by not implementing them (ko-agent-fs/bpf/doc/architecture.md,
//   "Attributes, flags and ioctls");
// - the io_uring syscalls, on which the attribute rule and the `file_receive` hook rely (IoUringSyscalls).
//
// --build and --update derive the profile from the default that the podman server applies, and keep the
// profile under the launcher's state root. A launch names the profile to `podman create` by path, which
// the server reads (SECURITY.md, "No containers inside the sandbox by default").

package agentsandbox.launcher

import java.nio.file.{Files, Path}

import HostCommands.*
import Podman.*
import FileHelper.*
import JsonText.Json
import JsonText.Json.*
import LauncherState.*

object SeccompProfile:

  /** `CLONE_NEWUSER` (linux/sched.h). `clone` and `unshare` carry their flags in their first argument on
    * x86_64 and aarch64, the architectures the images build for, so the filter reads that argument. s390
    * orders `clone`'s arguments differently and is not supported. */
  val CloneNewUser = 0x10000000L

  private val EPERM = 1
  private val ENOSYS = 38
  private val EOPNOTSUPP = 95

  /** The syscalls that create, attach, alter or remove a mount (Linux v7.1, `scripts/syscall.tbl`).
    * `umount` exists on the 32-bit sub-architectures that the default's archMap covers.
    *
    * The list holds the whole family, not only `mount` and `fsopen`. A mount that `fsmount`, or
    * `open_tree` with `OPEN_TREE_CLONE`, returns is usable through its descriptor before `move_mount`
    * attaches it. Measured 2026-10-17: a file created through such a detached clone lands in the cloned
    * directory. */
  val MountSyscalls: Vector[String] = Vector(
    "mount", "umount", "umount2", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount", "open_tree",
    "open_tree_attr", "mount_setattr", "pivot_root",
  )

  /** `clone3` carries its flags in a `struct clone_args`, which a seccomp filter cannot read because a
    * filter sees register values only. The profile therefore answers `clone3` with `ENOSYS`, from which
    * callers fall back:
    * - glibc 2.41, the image's, retries with `clone` (`sysdeps/unix/sysv/linux/clone-internal.c`).
    *   `posix_spawn` falls back too, except with `POSIX_SPAWN_SETCGROUP`, which then fails with
    *   `ENOTSUP`;
    * - Go calls `clone3` with no fallback only for a launch that sets `SysProcAttr.UseCgroupFD` or
    *   `CLONE_NEWTIME` (`src/syscall/exec_linux.go`, `forkAndExecInChild1`). */
  val NamespaceSyscalls: Vector[String] = Vector("clone", "clone3", "unshare", "setns")

  /** The syscalls that set or remove an extended attribute, POSIX ACLs among them, and the syscall that
    * sets a file's flags:
    * - `fs/xattr.c` routes the `system.posix_acl_*` names through the xattr syscalls;
    * - `setxattrat` and `removexattrat` (Linux 6.13) are included;
    * - `file_setattr` (Linux 6.17) sets a file's flags and `fsxattr` fields.
    *
    * The profile answers those syscalls with `ENOTSUP`, the answer the FUSE mount gives, so
    * that `cp -a` drops the attributes silently as it does there (ko-agent-fs/bpf/doc/architecture.md,
    * "Attributes, flags and ioctls"). */
  val AttributeSyscalls: Vector[String] = Vector(
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat", "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
    "file_setattr",
  )

  /** The io_uring syscalls. Two protections depend on a session having no ring:
    * - `IORING_OP_SETXATTR` and `IORING_OP_FSETXATTR` would set an attribute past the AttributeSyscalls
    *   rule, which sees syscalls only;
    * - a descriptor moved into another ring's fixed-file table by `IORING_OP_MSG_RING` was reported to skip
    *   the BPF backend's `file_receive` hook (ko-agent-fs/bpf/doc/architecture.md, "The hooks", `file_receive`).
    *
    * Podman's default profile names none of them, so its default action answers them with `ENOSYS`. The rule
    * exists because `derived` keeps a default's allow rule unless the name is listed here: a `containers.conf`
    * default that allows io_uring would otherwise pass into the session unnoticed. */
  val IoUringSyscalls: Vector[String] = Vector("io_uring_setup", "io_uring_enter", "io_uring_register")

  /** Every name that the derived profile decides itself: removed from the default's rules, then ruled
    * below. */
  val RefusedNames: Vector[String] = NamespaceSyscalls ++ MountSyscalls ++ AttributeSyscalls ++ IoUringSyscalls

  private def rule(names: Vector[String], action: String, args: Vector[Json], comment: String, errno: Option[Int])
    : Json =
    Obj(
      Vector("names" -> Arr(names.map(Str(_))), "action" -> Str(action))
        ++ errno.map(code => "errnoRet" -> Num(code.toString))
        ++ Vector("args" -> Arr(args), "comment" -> Str(comment)),
    )

  /** `(arg0 & CLONE_NEWUSER) == expected`: `value` is the mask and `valueTwo` the expected value,
    * as `SCMP_CMP_MASKED_EQ` reads them. */
  private def userNamespaceFlag(expected: Long): Json =
    Obj(Vector(
      "index" -> Num("0"), "value" -> Num(CloneNewUser.toString), "valueTwo" -> Num(expected.toString),
      "op" -> Str("SCMP_CMP_MASKED_EQ"),
    ))

  /** The rules added after the default's.
    * - `clone` and `unshare` without `CLONE_NEWUSER` are allowed. With it, they are refused with `EPERM`,
    *   the refusal that `unshare -Ur` and bubblewrap print as "Operation not permitted".
    * - `setns` joins a namespace only with `CAP_SYS_ADMIN` over the namespace's owner, which the session
    *   holds in no namespace but one it created. `setns` is refused anyway, so that a mistake in the two
    *   rules above reopens nothing.
    * - The attribute syscalls are refused whatever their arguments.
    * - The io_uring syscalls are refused with `ENOSYS`, the answer of a kernel built without io_uring, which
    *   podman's default action gives too.
    * - The filesystem ioctls that change a file have no rule. The ioctls are `FS_IOC_SETFLAGS` and
    *   `FS_IOC_FSSETXATTR` (the row "file_setattr, 2 ioctls"), and the ext4, fscrypt, verity and btrfs
    *   commands (the row "other ioctl commands"), both rows of ko-agent-fs/bpf/doc/architecture.md's
    *   "Inventory".
    *   - libseccomp refuses some commands of a syscall, and allows the rest, only when the allowed
    *     commands are spelled as masked prefixes. An unconditional rule for a syscall clears its argument
    *     rules (`src/db.c`, `db_rule_add`), and a rule holds one comparison per argument
    *     (`db_col_rule_add`). The 19 commands would need 255 allow rules.
    *   - The podman machines' shares answer those commands with `ENOTTY` themselves
    *     (ko-agent-fs/bpf/doc/evidence.md, "Every hook on macOS" and "Every hook on WSL podman", `share`).
    *   - The rules stay unbuilt for the first version by the user's decision (doc/TODO.md, "Attribute
    *     routes as `--workspace` values, spending the free hook slots", says what reopens it). */
  val AddedRules: Vector[Json] = Vector(
    rule(
      Vector("clone", "unshare"), "SCMP_ACT_ALLOW", Vector(userNamespaceFlag(0)),
      "ko-agent-sandbox: without CLONE_NEWUSER", None,
    ),
    rule(
      Vector("clone", "unshare"), "SCMP_ACT_ERRNO", Vector(userNamespaceFlag(CloneNewUser)),
      "ko-agent-sandbox: --nesting=none creates no user namespace", Some(EPERM),
    ),
    rule(
      Vector("clone3"), "SCMP_ACT_ERRNO", Vector.empty,
      "ko-agent-sandbox: flags in memory the filter cannot read; callers fall back to clone", Some(ENOSYS),
    ),
    rule(
      "setns" +: MountSyscalls, "SCMP_ACT_ERRNO", Vector.empty,
      "ko-agent-sandbox: --nesting=none joins no namespace and mounts nothing", Some(EPERM),
    ),
    rule(
      AttributeSyscalls, "SCMP_ACT_ERRNO", Vector.empty,
      "ko-agent-sandbox: no xattr, ACL, flag or fsxattr change in a session (SECURITY.md, the seccomp profile)",
      Some(EOPNOTSUPP),
    ),
    rule(
      IoUringSyscalls, "SCMP_ACT_ERRNO", Vector.empty,
      "ko-agent-sandbox: no io_uring; the attribute rule and the file_receive hook rely on it (SECURITY.md)",
      Some(ENOSYS),
    ),
  )

  /** The default actions under which a syscall that no rule names is refused. The runtime skips a name
    * that the host's libseccomp does not know, such as `open_tree_attr` on a libseccomp older than Linux
    * 6.15 (crun, `libcrun/seccomp.c`, unless `LIBCRUN_SECCOMP_FAIL_UNKNOWN_SYSCALL`). The default action
    * then decides that syscall, and a permitting default would let it through. */
  val RefusingDefaultActions: Set[String] =
    Set("SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_KILL_THREAD", "SCMP_ACT_TRAP")

  /**
   * The default profile with every refused name taken out of its rules, a rule left without names
   * dropped, and AddedRules appended.
   * - A default whose `defaultAction` permits an unnamed syscall is refused (RefusingDefaultActions
   *   explains why), and so is a default without the field, since a `containers.conf` can name any profile.
   * - The names are taken out rather than overruled by a later rule. libseccomp keeps a syscall's
   *   first unconditional rule and silently drops every later rule for that syscall, with arguments or
   *   without (`src/db.c`, `db_rule_add`, "existing filter is at least as large as the new entry").
   *   The default lists each refused name in its unconditional allow rule.
   * - Measured in a default session 2026-10-26: libseccomp drops the default's own later `setns`
   *   refusal that way, and `setns(-1, 0)` answers with the kernel's `EBADF`.
   */
  def derived(default: Json): Either[String, Json] =
    default match
      case Obj(fields) =>
        val action = default.field("defaultAction").collect { case Str(action) => action }
        fields.collectFirst { case ("syscalls", Arr(rules)) => rules } match
          case _ if !action.exists(RefusingDefaultActions.contains) =>
            Left(
              s"its defaultAction is ${action.getOrElse("absent")}, which permits a syscall the host's " +
                s"libseccomp does not know by name; the launcher derives from " +
                RefusingDefaultActions.toVector.sorted.mkString(", "),
            )
          case None => Left("the default profile has no \"syscalls\" array")
          case Some(rules) =>
            val kept = rules.flatMap(withoutRefusedNames)
            Right(Obj(fields.map {
              case ("syscalls", _) => "syscalls" -> Arr(kept ++ AddedRules)
              case other           => other
            }))
      case _ => Left("the default profile is not a JSON object")

  /** The rule without the refused names, or None when nothing is left. A rule that names one syscall
    * through the format's older `name` field counts the same. */
  private def withoutRefusedNames(rule: Json): Option[Json] =
    rule match
      case Obj(fields) =>
        val withoutName = fields.filterNot:
          case ("name", Str(name)) => RefusedNames.contains(name)
          case _                   => false
        val filtered = withoutName.map:
          case ("names", Arr(names)) =>
            "names" -> Arr(names.filterNot { case Str(name) => RefusedNames.contains(name); case _ => false })
          case other => other
        val namesLeft = filtered.exists:
          case ("names", Arr(names)) => names.nonEmpty
          case ("name", Str(_))      => true
          case _                     => false
        Option.when(namesLeft)(Obj(filtered))
      case other => Some(other)

  // ---------------------------------------------------------------------------
  // Reading podman's default and keeping the derived profile
  // ---------------------------------------------------------------------------

  /** Where the derived profile lives under the launcher's state root. A launch names the profile to the
    * server by this path, which podman's Windows client spells as the podman machine sees it, as the client
    * does a volume's source (`specgenutil`, `ConvertWinMountPath`). The profile is not per workspace,
    * because it depends only on the podman host. */
  def profileFile(stateRoot: Path): Path = stateRoot.resolve("seccomp").resolve("nesting-none.json")

  /** What `podman info` reports as the default profile's path: `containers.conf`'s `seccomp_profile`
    * when set, which may be `unconfined`; otherwise the first of DefaultProfilePaths that exists;
    * otherwise nothing (podman, `libpod/util.go`, `DefaultSeccompPath`). */
  val ReportedPathFormat = "{{.Host.Security.SECCOMPProfilePath}}"

  /** The paths the server tries in this order when `containers.conf` names none. */
  val DefaultProfilePaths: Vector[String] = Vector("/etc/containers/seccomp.json", "/usr/share/containers/seccomp.json")

  /** The files to read, in order: the reported file when it is a path, else the server's defaults.
    * A reported `unconfined` turns the filter off for podman's own default. The session's explicit
    * profile is applied regardless, derived from the installed default. */
  def candidatePaths(reported: String): Vector[String] =
    val path = reported.trim
    if path.startsWith("/") then Vector(path) else DefaultProfilePaths

  /** ReadScript's exit status when no candidate is a readable file. The paths it read are the container's, so the
    * launcher's error names the server's paths instead. */
  val NoReadableProfile = 3

  /** The first readable candidate: its path on the first line, its content after. The script ends with `cat`'s
    * status, so a read that fails after the check reports its own error rather than an empty profile.
    * - The paths are the server's, so each path's directory is bound into a throwaway container of the
    *   image, and the script reads the file there.
    * - `label=disable` makes the read independent of what the container type may read of the host's
    *   `/etc` and `/usr/share` under SELinux, whose system labels the launcher never changes.
    * - The container has no network and reads one file. */
  val ReadScript: String =
    s"""for p; do
      |  if [ -f "$$p" ] && [ -r "$$p" ]; then echo "$$p"; exec cat "$$p"; fi
      |done
      |exit $NoReadableProfile""".stripMargin

  /** Where the read's container mounts the candidates' directories, the first at `<root>/0`. */
  val CandidateMountRoot = "/mnt/seccomp"

  /** The server's path of the file that a ReadScript answer names by its path in the container. */
  def serverPath(candidates: Vector[String], readPath: String): String =
    readPath.stripPrefix(s"$CandidateMountRoot/").takeWhile(_ != '/').toIntOption.flatMap(candidates.lift)
      .getOrElse(readPath)

  def readDefaultCommand(podman: String, image: String, candidates: Vector[String]): Vector[String] =
    val mountpoints = candidates.indices.map(index => s"$CandidateMountRoot/$index")
    val directories = candidates.map(path => Path.of(path).getParent.toString.replace('\\', '/'))
    val binds = directories.zip(mountpoints).map((directory, at) => s"--volume=$directory:$at:ro")
    val files = candidates.zip(mountpoints).map((path, at) => s"$at/${Path.of(path).getFileName}")
    Vector(podman, "run", "--rm", "--pull=never", "--network=none", "--security-opt=label=disable", "--entrypoint=")
      ++ binds ++ Vector(image) ++ quoteFreeSh(ReadScript, files*)

  /** The path read and the profile it held, from a ReadScript answer. */
  def readAnswer(text: String): Either[String, (String, Json)] =
    text.indexOf('\n') match
      case -1 => Left("the read printed no profile after the path")
      case newline =>
        JsonText.parse(text.substring(newline + 1)).map(json => (text.substring(0, newline), json))

  /** Derives and writes the profile; run by --build and --update once the image exists. */
  def install(podman: String, os: Os, image: String): Unit =
    val reported = run(podman, "info", "--format", ReportedPathFormat)
    if !reported.ok then
      fail(stepFailure("podman info did not report the default seccomp profile's path", reported.err))
    val candidates = candidatePaths(reported.text)
    val command = readDefaultCommand(podman, image, candidates)
    announceScript("reading podman's default seccomp profile")
    val read = run(command*)
    val again = "run --build or --update again"
    def refused(reason: String): Nothing =
      fail(
        s"error: podman's default seccomp profile$reason\nPoint seccomp_profile in podman's containers.conf at a " +
          "readable profile whose defaultAction refuses, such as the one that the containers-common package " +
          s"installs, then $again.",
      )
    if read.exit == NoReadableProfile then
      refused(s" is not a readable file at ${candidates.mkString(" or ")}")
    if !read.ok then
      fail(
        "error: " +
          failedStep("could not read podman's default seccomp profile", read.err, s"Fix the error above, then $again."),
        read.exit,
      )
    val (readPath, default) = readAnswer(read.text).fold(reason => refused(s": $reason"), identity)
    val source = serverPath(candidates, readPath)
    val profile = derived(default).fold(reason => refused(s", $source: $reason"), identity)
    val file = profileFile(stateRoot(os))
    createPrivateDirectories(file.getParent)
    writePrivate(file, JsonText.render(profile) + "\n")
    System.err.println(s"seccomp profile for --nesting=none: $file, derived from $source")

  /** Why a `--nesting=none` launch cannot proceed, or None.
    * - The build actions derive the profile, and a launch without the profile would run under podman's
    *   default, the weaker boundary.
    * - A profile that an earlier build derived lacks the rules this build adds (AddedRules), on which
    *   the BPF backend's protections depend, so such a profile is refused too. */
  def missingReason(stateRoot: Path): Option[String] =
    val file = profileFile(stateRoot)
    // Files.isRegularFile answers false for an entry it cannot inspect too, which --build does not repair.
    def attributesOf(path: Path, options: java.nio.file.LinkOption*) =
      try Right(Some(Files.readAttributes(path, classOf[java.nio.file.attribute.BasicFileAttributes], options*)))
      catch
        case _: java.nio.file.NoSuchFileException => Right(None)
        case ex: java.io.IOException                => Left(ex)
    // A file or a dangling symlink in the directory's place fails the profile's inspection as missing, or on Linux as
    // another error for a file, and --build cannot make the directory over either.
    val directoryOccupied =
      attributesOf(file.getParent, java.nio.file.LinkOption.NOFOLLOW_LINKS).exists(_.isDefined)
        && attributesOf(file.getParent).exists(_.forall(!_.isDirectory))
    attributesOf(file) match
      case _ if directoryOccupied =>
        Some(
          s"""error: the seccomp profile's directory, ${file.getParent}, is not a directory
             |Remove what is in its place, then run --build or --update, which derive the profile.""".stripMargin,
        )
      case Right(None) =>
        Some(
          s"""error: the seccomp profile for --nesting=none is not built: $file
             |Run --build, or --update, which derive it from podman's default profile.""".stripMargin,
        )
      case Left(ex) =>
        Some(
          s"""error: cannot inspect the seccomp profile for --nesting=none: $ex
             |${FileHelper.inspectionRemedy(ex)}, then launch again.""".stripMargin,
        )
      case Right(Some(attributes)) if !attributes.isRegularFile =>
        Some(
          s"""error: the seccomp profile for --nesting=none, $file, is not a regular file
             |Remove what is in its place, then run --build or --update, which derive the profile.""".stripMargin,
        )
      case Right(Some(_)) => readReason(file)

  private def readReason(file: Path): Option[String] =
    def stale(reason: String) =
      s"""error: the seccomp profile for --nesting=none, $file, $reason
         |Run --build, or --update, which derive it again.""".stripMargin
    // A strict decode: a decode with replacement could turn a bad byte inside a string into a profile that parses.
    try staleReason(JsonText.parse(Files.readString(file)).toOption).map(stale)
    catch
      case _: java.nio.charset.CharacterCodingException => Some(stale("is not UTF-8 text"))
      case ex: java.io.IOException =>
        Some(
          s"""error: cannot read the seccomp profile for --nesting=none: $ex
             |Make the file readable, or delete it and run --build or --update, which derive it again.""".stripMargin,
        )

  /** Why a profile is not this build's, or None: every rule of AddedRules must be among the profile's
    * rules, in their order, as `derived` appends them. */
  def staleReason(profile: Option[Json]): Option[String] =
    profile match
      case None => Some("is not a JSON profile")
      case Some(json) =>
        json.field("syscalls") match
          case Some(Arr(rules)) =>
            Option.when(!rules.containsSlice(AddedRules))("lacks the rules this launcher's build adds")
          case _ => Some("has no \"syscalls\" array")

  /** The `podman create` argument naming the profile. */
  def createArgument(stateRoot: Path): String = s"--security-opt=seccomp=${profileFile(stateRoot)}"
