// The workspace root, the directory the container mounts at its own path, and what the launcher
// decides about the root before it creates any resource:
// - the real path the root resolves to;
// - the directories refused as workspace roots outright;
// - the identity the root's path hashes to, which names every per-workspace resource;
// - the path the container mounts the root at;
// - the mount guards that protect or refuse the root's .git and .ko-agent-sandbox layouts.
//
// The session's configuration variables are deliberately not here: they describe a launch, not the
// workspace, and they sit beside the --help text they must stay in step with.

package agentsandbox.launcher

import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.{
  Files,
  InvalidPathException,
  LinkOption,
  NoSuchFileException,
  Path,
  Paths,
}
import java.nio.file.attribute.BasicFileAttributes
import scala.jdk.CollectionConverters.*
import scala.util.Using

import agentsandbox.egress.LogHelper.sha256Hex

import HostCommands.*
import FileHelper.*

object SandboxWorkspace:

  /**
   * The current directory with symlinks resolved, like `pwd -P`. The container mounts this path,
   * and every per-workspace resource is named after it.
   *
   * A directory that cannot be canonicalized fails the command, for two reasons:
   * - the symbolic spelling would hash to a different workspace id than the launches that resolved
   *   the directory;
   * - the symlink guards assume a real path.
   */
  def resolveWorkspaceRoot(os: Os): Path =
    try canonicalWorkspaceRoot(Paths.get("").toAbsolutePath.toRealPath(), os)
    catch
      case ex: IOException =>
        fail(
          s"error: cannot resolve the current directory to a real path\n$ex\n" +
            "cd into an existing directory that your user can read, then launch again.",
        )

  /**
   * Gives each directory one spelling. macOS exposes the data volume at / and at
   * /System/Volumes/Data, and toRealPath keeps whichever spelling the user typed
   * (withMacDataVolumeAliases explains why). A launch from the alias would therefore:
   * - hash to a second workspace id;
   * - back the FUSE backend and the raw bind by a path the podman machine does not share, since the
   *   machine's default share is the home at the home's own spelling;
   * - mount the workspace root at a path the host does not name.
   *
   * Only this method strips the alias.
   */
  def canonicalWorkspaceRoot(realPath: Path, os: Os): Path =
    val text = realPath.toString
    if os == Os.Mac && text.startsWith(MacDataVolumePrefix + "/") then Paths.get(text.stripPrefix(MacDataVolumePrefix))
    else realPath

  /**
   * The path the container mounts the workspace root at: the path the host has the root at, or on
   * Windows the path the podman machine has it at. A path that an agent prints or an IDE passes in
   * then needs no translation. design.md records what the sandboxes doing the same ran into
   * ("Prior-art references worth retaining").
   *
   * This path is also the one host path that reaches the FUSE backend's daemon without podman:
   * - podman's own client translates every `--volume` source, but the mount script passes the backing
   *   path to the daemon (KoAgentFs);
   * - on Linux, the daemon runs on this host;
   * - the macOS podman machine mounts the host shares at their host paths;
   * - under the WSL provider, the Windows podman machine is a WSL distro, which serves host drives at
   *   `/mnt/<drive>`, the same translation podman's client applies to volume sources.
   *
   * Docker Sandboxes and Gemini CLI spell a drive `/c/...`, Git Bash's form. This method follows the
   * podman machine's spelling, which a launch from inside WSL shares.
   *
   * A path with no drive letter (UNC) refuses the launch in every workspace mode. The refusal limits
   * scope; the podman machine itself does not prevent shares:
   * - a share reaches the WSL distro only through an explicit DrvFs mount there
   *   (`mount -t drvfs //server/share /mnt/share`), which the launcher neither arranges nor checks;
   * - a drive letter assigned to the share does not help, since WSL automounts fixed drives only;
   * - supporting shares would need a UNC-to-machine-path mapping, that mount arranged or checked,
   *   and the FUSE backend tested on it.
   *
   * A POSIX path with a `:` refuses the launch too. podman reads `:` in a `--volume` value as the
   * field separator, and the launcher binds the workspace root and its gitdir with that
   * option. A Windows path has only the drive's `:`, which podman's own client translates.
   *
   * The launcher spells the other host paths that reach the podman machine in the same way, and `mounted` says what
   * the path is, which decides the refusal's next step.
   */
  def mountPathOf(
    os: Os,
    path: Path,
    mounted: MountedPath = MountedPath.WorkspaceRoot,
  ): Either[String, String] =
    val text = path.toString
    os match
      case Os.Linux | Os.Mac =>
        if text.contains(':') then
          Left(
            s"error: cannot mount $text, ${mounted.named}\n" +
              "podman reads a `:` in a --volume value as the field separator, so the path may not contain " +
              s"one. ${mounted.colonStep}",
          )
        else Right(text)
      case Os.Windows =>
        if text.length >= 3 && text(0).isLetter && text(1) == ':'
          && (text(2) == '\\' || text(2) == '/')
        then Right(s"$MachineDrives/${text(0).toLower}/${text.drop(3).replace('\\', '/')}")
        else
          Left(
            s"error: cannot map $text, ${mounted.named}, into the podman machine\n" +
              "The machine reaches host paths at /mnt/<drive>/..., which only drive-letter paths (C:\\...) have. " +
              mounted.driveStep,
          )

  /** Where the Windows podman machine, a WSL distribution, has each drive, under the drive's lowercase letter. */
  val MachineDrives = "/mnt"

  /** What a path that mountPathOf spells is, and the next steps of its refusals: for a POSIX path
    * with a `:` and for a Windows path without a drive letter. */
  enum MountedPath(val named: String, val colonStep: String, val driveStep: String):
    case WorkspaceRoot extends MountedPath(
      "the workspace root",
      "Launch from a directory whose path has no `:`.",
      "Launch from a directory on a fixed drive.",
    )
    // linkedGitdirBind binds no gitdir that mountPathOf refuses, so a launch shows this refusal only through a
    // launcher defect.
    case MainGitdir extends MountedPath(
      "the main worktree's gitdir",
      "Move the main worktree to a path without `:`.",
      "Move the main worktree to a fixed drive.",
    )
    // unbindableStateRootReason refuses a POSIX state root with a `:` before the launch spells a path under it.
    case StateEntry extends MountedPath(
      "a path under the launcher's state root",
      "Point XDG_STATE_HOME at a directory whose path has no `:`.",
      "Point LOCALAPPDATA at a directory on a fixed drive.",
    )

  /** The container user's home. The anonymous home volume, the persistent volume and the agents'
    * state are mounted there (AgentSandboxLauncher's create command), so no workspace root may lie
    * there. */
  val ContainerHome = "/home/nonroot"

  /** Where a session keeps what lasts as long as its container: the agents' instruction file, which the entrypoint
    * writes, and the directories of the run-on-host, clipboard and microphone relays.
    * - The home is the container's own, so concurrent launches do not share the directory.
    * - The directory is not under `/tmp`, which an agent clears as scratch space. A relay's reader blocks for good
    *   on a request FIFO that was removed (ClipboardRelayTest's header). */
  val SessionStateDir = s"$ContainerHome/.local/state/ko-agent-sandbox"

  private def normalizedAndCanonical(path: Path): Seq[Path] =
    val normalized = path.normalize()
    try Seq(normalized, normalized.toRealPath()).distinct
    catch case _: IOException => Seq(normalized)

  /**
   * The outcome of home discovery:
   * - `paths` are the directories refused as workspace roots;
   * - `containers` are those of them that hold homes rather than being homes. The containers'
   *   direct children are refused too, because a child of /home is somebody's home and exposes that
   *   account's credentials as this account's home would;
   * - `warnings` say what the user should hear about how the set was derived, such as a home
   *   variable that was dropped, could not be canonicalized or was never set.
   *
   * A problem becomes a warning while the well-known roots or a valid home variable still guard. This
   * guard catches accidents, and a degraded guard that says so beats a refused launch in an environment
   * without HOME. Where home variables are set and none is valid, the launch is refused
   * (protectedHomeDirectories).
   */
  final case class HomeProtection(paths: Seq[Path], containers: Seq[Path], warnings: Seq[String])

  /**
   * Reads one home variable: Left when the value cannot name a directory at all, Right with the
   * normalized and, best-effort, canonical spellings.
   *
   * A value that fails toRealPath is still protected by its exact spelling, with a warning. The
   * candidate workspace root is always canonical, so silently keeping only the symbolic form would
   * disable the comparison.
   */
  private def parseHomeVariable(name: String, value: String): Either[String, (Seq[Path], Seq[String])] =
    try
      val candidate = Paths.get(value)
      if !candidate.isAbsolute then Left(s"$name must name an absolute directory")
      else
        val normalized = candidate.normalize()
        try Right((Seq(normalized, normalized.toRealPath()).distinct, Seq.empty))
        catch
          case _: IOException =>
            Right(
              (
                Seq(normalized),
                Seq(
                  s"$name ($value) does not resolve to a real path; " +
                    "only this exact spelling is refused as a workspace root",
                ),
              ),
            )
    catch case _: InvalidPathException => Left(s"$name is not a valid path")

  /**
   * The directories operating systems keep user homes in. These directories are refused whether or
   * not a configured home lies beneath them, so a relocated or unset HOME never leaves /home or
   * /Users mountable.
   * - The result is (containers, homes): `/home` and `/Users` hold homes, while `/root` and
   *   `/var/root` are homes. The split matters because only a container's direct children are
   *   refused.
   * - The Windows profiles root comes from SystemDrive rather than from USERPROFILE's parent, so the
   *   root stays protected when the current profile is on another drive.
   * - Without SystemDrive, the profiles root falls back to `C:`, which keeps the boundary
   *   SECURITY.md states.
   * - The roots are canonicalized best-effort. A root absent on this host is kept as spelled and
   *   protects nothing that exists.
   */
  private def wellKnownHomeRoots(os: Os, env: String => Option[String]): (Seq[Path], Seq[Path]) =
    os match
      case Os.Linux | Os.Mac =>
        (
          Seq("/home", "/Users").map(Paths.get(_)).flatMap(normalizedAndCanonical),
          Seq("/root", "/var/root").map(Paths.get(_)).flatMap(normalizedAndCanonical),
        )
      case Os.Windows =>
        val drive = env("SystemDrive").filter(_.nonEmpty).getOrElse("C:")
        val profiles =
          try normalizedAndCanonical(Paths.get(drive + java.io.File.separator + "Users"))
          catch case _: InvalidPathException => Seq.empty
        (profiles, Seq.empty)

  /**
   * macOS exposes the writable data volume both at / and at /System/Volumes/Data. The second path is
   * a firmlink, which toRealPath does not collapse because a firmlink is not a symlink. Every
   * protected path therefore also gets its other spelling, so `cd /System/Volumes/Data/Users/me`
   * cannot mount the home the guard refuses as /Users/me.
   */
  val MacDataVolumePrefix = "/System/Volumes/Data"
  /** Not private, because RunOnHostSbtServer.reachableThroughCommandWritable, which runs only on
    * macOS, compares the same spellings. */
  def withMacDataVolumeAliases(paths: Seq[Path]): Seq[Path] =
    paths.flatMap: path =>
      val text = path.toString
      val alias =
        if text.startsWith(MacDataVolumePrefix + "/") then Some(Paths.get(text.stripPrefix(MacDataVolumePrefix)))
        else if text.startsWith("/") && text != MacDataVolumePrefix then Some(Paths.get(MacDataVolumePrefix + text))
        else None
      path +: alias.toSeq

  /** The paths plus their other data-volume spellings on macOS; elsewhere, the paths unchanged. */
  def dataVolumeSpellings(os: Os, paths: Seq[Path]): Seq[Path] =
    if os == Os.Mac then withMacDataVolumeAliases(paths) else paths

  /** Whether either path holds the other in any of their spellings (dataVolumeSpellings). The
    * comparison is exact, not case-folded, so both paths must be canonical: folding would also match
    * a case-different sibling that a case-sensitive volume keeps distinct. */
  def overlapsInAnySpelling(os: Os, left: Path, right: Path): Boolean =
    dataVolumeSpellings(os, Seq(left)).exists: one =>
      dataVolumeSpellings(os, Seq(right)).exists(other => one.startsWith(other) || other.startsWith(one))

  /**
   * The directories whose contents must never become a workspace mount, and the warnings that
   * describe any degradation in deriving them.
   * - PUBLIC is the shared Windows profile.
   * - A home variable that is set but invalid refuses the launch on POSIX.
   * - On Windows, an invalid home variable is dropped with a warning as long as another home
   *   variable resolved. Git Bash and MSYS2 export a POSIX-style HOME (/c/Users/me) beside a valid
   *   USERPROFILE.
   * - With no home variable at all, the guard degrades to the well-known roots with a warning, so
   *   environments without HOME (cron, CI, env -i) stay launchable under the static guard.
   */
  def protectedHomeDirectories(
    os: Os,
    env: String => Option[String],
  ): Either[String, HomeProtection] =
    val homeVariables = os match
      case Os.Linux | Os.Mac => Seq("HOME")
      case Os.Windows        => Seq("USERPROFILE", "HOME")

    val configured = homeVariables.flatMap: name =>
      env(name).filter(_.nonEmpty).map(name -> _)
    val parsed = configured.map((name, value) => (name, value, parseHomeVariable(name, value)))
    val resolved = parsed.collect { case (_, _, Right(result)) => result }

    if configured.nonEmpty && resolved.isEmpty then
      val (name, problem) = parsed.collectFirst { case (name, _, Left(problem)) => (name, problem) }.get
      Left(
        s"""error: $problem
           |Cannot determine which directories are safe to mount as a workspace.
           |Set $name to your home directory, an absolute path, then launch again.""".stripMargin,
      )
    else
      val unsetWarnings =
        if configured.isEmpty then
          val missing = os match
            case Os.Linux | Os.Mac => "HOME is not set"
            case Os.Windows        => "neither USERPROFILE nor HOME is set"
          Seq(s"$missing; only the well-known home directories are refused as workspace roots")
        else Seq.empty
      val droppedWarnings = parsed.collect { case (_, _, Left(problem)) =>
        s"$problem; dropped, since the remaining home variables cover the boundary"
      }

      val public = os match
        case Os.Windows =>
          env("PUBLIC").filter(_.nonEmpty).toSeq.map(value => (value, parseHomeVariable("PUBLIC", value)))
        case Os.Linux | Os.Mac => Seq.empty
      val publicPaths = public.collect { case (_, Right((paths, _))) => paths }.flatten
      val publicWarnings = public.flatMap {
        case (_, Right((_, warnings))) => warnings
        case (_, Left(problem))        => Seq(s"$problem; dropped")
      }

      val (containers, wellKnownHomes) = wellKnownHomeRoots(os, env)
      val paths = resolved.flatMap(_._1) ++ publicPaths ++ containers ++ wellKnownHomes
      Right(
        HomeProtection(
          dataVolumeSpellings(os, paths).distinct,
          dataVolumeSpellings(os, containers).distinct,
          unsetWarnings ++ droppedWarnings ++ resolved.flatMap(_._2) ++ publicWarnings,
        ),
      )

  /** Whether `dir` is a home directory, holds one, or sits directly in a directory of homes such as /home, where it is
    * another user's home. */
  def homeOrHolder(dir: Path, homes: HomeProtection): Boolean =
    homes.paths.exists(_.startsWith(dir)) || Option(dir.getParent).exists(homes.containers.contains)

  /**
   * Why dir must not be mounted as the workspace root, or None if it may.
   * - The reason is user-facing and names the rule that fired. Telling someone inside ~/.config to
   *   "change into a directory to use as the workspace" would send them deeper into a tree the dot
   *   rule refuses everywhere.
   * - A workspace root at <home>/project remains valid (HomeProtection says what is refused).
   * - The container's own home is refused at any depth. Mounted at its own path, a workspace there
   *   would sit among the session's home, the persistent volume and the agents' state.
   * - Only a POSIX host can spell the container's home; a Windows path never starts with it.
   */
  def forbiddenWorkspaceRootReason(dir: Path, homes: HomeProtection): Option[String] =
    val candidate = dir.normalize()
    val dotDirectory = candidate.iterator().asScala.map(_.toString).find(_.startsWith("."))

    if candidate.getRoot == candidate || candidate.toString.isEmpty then
      Some(
        "It is a filesystem root: the whole system would be exposed to the agent.\n" +
          "Change into a directory to use as the workspace and run this again.",
      )
    else
      dotDirectory match
        case Some(name) =>
          Some(
            s"The resolved path contains the dot-prefixed directory '$name'. Dot directories hold\n" +
              "configuration and credentials (~/.ssh, ~/.aws, ~/.config), so nothing beneath one is\n" +
              "mounted; symlinks are resolved first, so the dot directory may come from where a link\n" +
              "leads rather than from the path as typed. Move the workspace outside dot-prefixed\n" +
              "directories and run this again.",
          )
        case None =>
          if homeOrHolder(candidate, homes) then
            Some(
              "It is a home directory, or a directory containing one: anything like .aws, .ssh or\n" +
                ".config beneath it would be exposed to the agent.\n" +
                "Change into a directory to use as the workspace and run this again.",
            )
          else if candidate.startsWith(Paths.get(ContainerHome)) then
            Some(
              s"It is inside $ContainerHome, the sandbox user's home in the container, where the session's\n" +
                "home, the persistent volume and the agents' state are mounted; the workspace root is mounted at\n" +
                "its own path and would sit among them. Move the workspace elsewhere and run this again.",
            )
          else None

  /**
   * podman accepts only names of the form [a-zA-Z0-9][a-zA-Z0-9_.-]*, so the slug folds every
   * other character to `-`.
   */
  def slugOf(directoryName: String): String =
    val folded = directoryName.map: c =>
      if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
        || c == '.' || c == '_' || c == '-'
      then c
      else '-'
    folded.take(32)

  /**
   * Windows paths are lowercased before hashing, because Windows paths are case-insensitive:
   * C:\Src\App and C:\src\app are one workspace and must produce one set of resources. POSIX paths
   * are hashed as spelled.
   *
   * The fold uses Locale.ROOT, because the host's locale must not decide identity. The Turkish
   * fold of I to dotless ı would hash the same path differently, and a locale change would orphan
   * every workspace's volume and the logins it holds.
   */
  def workspaceHash(absolutePath: String, os: Os): String =
    val canonical =
      if os == Os.Windows then absolutePath.toLowerCase(java.util.Locale.ROOT) else absolutePath
    sha256Hex(canonical).take(12)

  def workspaceIdOf(dir: Path, os: Os): String =
    s"${slugOf(dir.getFileName.toString)}-${workspaceHash(dir.toString, os)}"

  /** What [[workspaceIdOf]] generates, and the one definition of a workspace id's pattern. `--stats`
    * lists a name under a state or cache root only when the name matches, and `--reset <id>` accepts
    * only what matches, so `--reset` accepts every id that `--stats` prints. */
  val WorkspaceIdPattern = "[A-Za-z0-9._-]{1,32}-[0-9a-f]{12}"

  def isWorkspaceId(name: String): Boolean = name.matches(WorkspaceIdPattern)

  /** A workspace's persistent volume. The prefix, followed by WorkspaceIdPattern for the id, forms
    * the pattern `--reset-all` removes (LauncherState.persistentVolumes). */
  def persistentVolumeName(workspaceId: String): String = s"$PersistentVolumePrefix$workspaceId"
  val PersistentVolumePrefix = "ko-agent-sandbox-persistent-"

  /**
   * Why git does not work in a session on this workspace, while the host directory the user
   * launched from is part of a repository.
   *
   * The container has the workspace and nothing above or beside it. Git works there only when the
   * repository's gitdir is inside the workspace: a `.git` directory, or a pointer file whose
   * relative target stays within the workspace. Every other form leaves the workspace root's `.git`
   * naming a path the container does not have. Every git command then fails with `not a git
   * repository`, which an agent reads as breakage. Those forms are:
   * - a submodule (`gitdir: ../.git/modules/<name>`);
   * - a linked worktree;
   * - a `--separate-git-dir` repository;
   * - an absolute pointer, or a symlink wherever it leads;
   * - a launch from a subdirectory of the repository.
   *
   * A linked worktree is the one form the launch can serve. The launch binds the main worktree's Git
   * directory read-only beside the workspace (linkedGitdirBind). Lack of Git access does not by itself
   * require refusal; the launch-time guard still checks whether the host's configuration or hooks
   * are exposed.
   *
   * The launcher says this at launch and in the agent's instructions, as a warning and never a
   * refusal: the host's git is untouched, and a session that only edits files is legitimate.
   *
   * One resolution (repositoryAt) answers two questions:
   * - whether the host has a repository rooted at a directory. A nested worktree or submodule is
   *   one, with its gitdir elsewhere;
   * - whether the container can follow `.git` to that gitdir from a given base.
   *
   * A `launchFrom` is the nearest directory holding the workspace from which the repository git
   * uses there is reachable. The warning's "that whole tree is then the workspace" is therefore
   * true of the `launchFrom`:
   * - the superproject over a submodule;
   * - the repository root over a subdirectory;
   * - a directory holding both the workspace and the gitdir that an absolute pointer names,
   *   as for a linked worktree or a separate gitdir.
   *
   * A form has no `launchFrom` when no directory the launcher accepts as a workspace root lets the
   * container follow the `.git` pointer. An absolute pointer on Windows is one: the container spells
   * drives under /mnt.
   *
   * The launcher says nothing where host git fails too:
   * - a `.git` naming a gitdir that git rejects ends git's search where it ends this one;
   * - another check refuses a `.git` that cannot be read or parsed (the workspace policy's own guard,
   *   `guard.rs`).
   *
   * This check never fails a launch.
   */
  enum NoGit:
    def launchFrom: Option[Path]
    case Gitdir(named: String, resolved: Path, launchFrom: Option[Path])
    case Above(repository: Path, launchFrom: Option[Path])

  def noGit(workspaceRoot: Path, homes: HomeProtection, os: Os): Option[NoGit] =
    repositoryAt(workspaceRoot, os) match
      case Some(gitdir) if gitdir.reachable => None
      case Some(gitdir) => Some(NoGit.Gitdir(gitdir.named, gitdir.resolved, launchWithGit(workspaceRoot, homes, os)))
      // git searches further up from a directory whose `.git` directory it rejects, or that has no `.git`, and the
      // container cannot follow git there. A pointer file git rejects ends the search instead, here
      // as at any ancestor the search would otherwise pass (searched).
      case None if Files.isRegularFile(workspaceRoot.resolve(".git")) => None
      case None =>
        searched(workspaceRoot, os)
          .find(dir => repositoryAt(dir, os).isDefined)
          .map(repository => NoGit.Above(repository, launchWithGit(repository, homes, os)))

  /**
   * The repository rooted at a directory, as the host has it, and whether the container would
   * reach its gitdir with `base` as the workspace root it mounts.
   *
   * The test checks form and deliberately differs from git's own discovery: the gitdir must exist
   * and hold a `HEAD`, the one entry every gitdir form has. git's `is_git_directory` reads `HEAD`,
   * `objects` and `refs`, the last two through a linked worktree's `commondir` (setup.c).
   * - Reproducing the rest would add exactness this test does not need. The test decides a warning
   *   and a suggested launch, never a refusal, and host git states the authoritative failure in its
   *   own words.
   * - The full cost: a `.git` that git would reject and search past counts as a repository here. A
   *   session under such a `.git` gets no warning, and the directory holding it can be the launch the
   *   warning names.
   */
  private def repositoryAt(dir: Path, os: Os): Option[Gitdir] = repositoryAt(dir, base = dir, os)

  private def repositoryAt(dir: Path, base: Path, os: Os): Option[Gitdir] =
    gitdirOf(dir, base, os).filter(gitdir => Files.exists(gitdir.resolved.resolve("HEAD")))

  /** `named` is what `.git` names, as written, and the warning shows it. `reachable` says whether
    * the container can take every step there, and it decides whether the session has git. */
  private case class Gitdir(named: String, resolved: Path, reachable: Boolean)

  /**
   * Where `.git` leads, in at most two steps from one base (`read_gitfile_gently`):
   * - the OS follows a symlink when git opens the path;
   * - a pointer file's relative `gitdir:` resolves against the directory holding the `.git`
   *   pathname, never against the symlink's own directory;
   * - a pointer file names a gitdir, never a second pointer file.
   *
   * `reachable` is the container's side of those steps, and it is deliberately approximate. Each
   * step must never climb above `base`, the directory that would be the workspace root, and must
   * resolve inside it.
   * - The container has the workspace at its own path and nothing above or beside it. A step that
   *   leaves the base and re-enters the host's path by name (`../foo/x` under `/root/foo`) leads
   *   nowhere there.
   * - An absolute step counts only where the container spells the base as the host does
   *   (mountPathOf). Windows never qualifies, since the container has `C:\...` at `/mnt/c/...`.
   * - A step through a symlinked component is judged where the host's link really resolves.
   */
  private def gitdirOf(dir: Path, base: Path, os: Os): Option[Gitdir] =
    val dotGit = dir.resolve(".git")
    val link =
      if !Files.isSymbolicLink(dotGit) then None
      else
        try gitdirNamed(dir, base, Files.readSymbolicLink(dotGit).toString, os)
        catch case _: IOException => None
    if Files.isSymbolicLink(dotGit) && link.isEmpty then None
    else if Files.isDirectory(dotGit) then Some(link.getOrElse(Gitdir(".git", dotGit, reachable = true)))
    else if !Files.isRegularFile(dotGit) then None
    else
      gitfileTarget(dotGit)
        .flatMap(gitdirNamed(dir, base, _, os))
        .map(gitdir => gitdir.copy(reachable = gitdir.reachable && link.forall(_.reachable)))

  /** The gitdir one step names, resolved against the directory holding `.git`, and whether the
    * container can take that step under `base` (gitdirOf). */
  private def gitdirNamed(dir: Path, base: Path, target: String, os: Os): Option[Gitdir] =
    try
      val path = dir.getFileSystem.getPath(target)
      val resolved = dir.resolve(path).toAbsolutePath.normalize
      val under = base.toAbsolutePath.normalize.relativize(dir.toAbsolutePath.normalize)
      val stays = (!path.isAbsolute || mountPathOf(os, base).contains(base.toString))
        && !under.resolve(path).normalize.startsWith("..")
        && realized(resolved).startsWith(realized(base))
      Some(Gitdir(target, resolved, stays))
    catch case _: InvalidPathException => None

  /** `text` less its trailing CR and LF, as git reads a `.git` pointer and a `commondir` file (setup.c,
    * `read_gitfile_gently` and `get_common_dir_noenv`). Trimming more would name another directory than git uses. */
  private def withoutLineEnd(text: String): String =
    text.substring(0, text.lastIndexWhere(char => char != '\n' && char != '\r') + 1)

  /** A pointer file's path, read as git's `read_gitfile_gently` reads it (setup.c):
    * - the file holds at most 1 MiB and begins with `gitdir: `, in that spelling;
    * - the path is the rest of the file, less trailing CR and LF.
    * A file of another form is no pointer to git, and a later line naming a gitdir is no pointer
    * either. */
  private[launcher] def gitfileTarget(gitfile: Path): Option[String] =
    boundedText(gitfile).flatMap: text =>
      Option
        .when(text.startsWith("gitdir: "))(withoutLineEnd(text.substring("gitdir: ".length)))
        .filter(_.nonEmpty)

  /** The path that a gitdir's `commondir` file names, if it has one. */
  private[launcher] def commondirTarget(gitdir: Path): Option[String] =
    boundedText(gitdir.resolve("commondir")).map(withoutLineEnd).filter(_.nonEmpty)

  /** A metadata file of at most 1 MiB, or None for a larger or unreadable one. The bound applies to
    * the read itself, which takes one byte past the bound and no more. A file of any size, or a file
    * growing while it is read, therefore costs the launcher nothing. */
  private def boundedText(file: Path): Option[String] =
    val bound = 1 << 20
    try
      val bytes = Using.resource(Files.newInputStream(file))(_.readNBytes(bound + 1))
      Option.when(bytes.length <= bound)(String(bytes, StandardCharsets.UTF_8))
    catch case _: IOException => None

  /**
   * The main worktree whose agent-state volume a launch from this linked worktree may share, or
   * None. The answer comes from the worktree's own Git metadata, never from a remote URL, as git's
   * `get_main_worktree` names the main worktree (worktree.c). The metadata of a linked worktree of a
   * main worktree meets four conditions:
   *
   *   - The gitdir that the worktree's `.git` names holds a `commondir`, whose content, excluding
   *     trailing CR and LF, resolves against the gitdir. `git worktree add` writes `../..`, and the
   *     workspace policy's guard reads the file the same way (`common_of` in guard.rs).
   *   - The `commondir` names a directory called `.git`, and the gitdir is one component under that
   *     directory's `worktrees` (ko-agent-fs/policy/doc/git-metadata.md, P1).
   *   - That directory's `config` is readable, and neither that file nor the gitdir's
   *     `config.worktree` sets `bare` true or leaves the question open (scanBare):
   *       - git in a linked worktree reads `core.bare` from these two files, not from the main
   *         worktree's `config.worktree` (`do_git_config_sequence`, config.c);
   *       - the gitdir's file counts even without `extensions.worktreeConfig`, which git needs to
   *         read the file: git writes the file only while the extension is set, and keeps the file
   *         once the extension is unset.
   *   - The directory holding that `.git`, resolved as a launch from that directory resolves it, is
   *     one the launcher accepts as a workspace root.
   *
   * A bare common gitdir, a main worktree with `--separate-git-dir`, and a missing, unreadable or
   * malformed `commondir` name no main worktree: the linked worktree's metadata does not say
   * where the main worktree is.
   *
   * The result is spelled as resolveWorkspaceRoot spells a launch from it, so that workspaceIdOf
   * names the volume that launch uses. Any other spelling hashes to a different id and silently
   * creates an empty volume under the main worktree's slug.
   */
  def mainWorktreeOf(workspaceRoot: Path, homes: HomeProtection, os: Os): Option[Path] =
    for
      gitdir <- repositoryAt(workspaceRoot, os).map(_.resolved)
      commondir <- commondirTarget(gitdir).flatMap: text =>
        try Some(gitdir.resolve(text).normalize)
        catch case _: InvalidPathException => None
      if Option(commondir.getFileName).exists(_.toString == ".git") && Files.isDirectory(commondir)
      worktrees <- Option(gitdir.getParent)
      if Option(worktrees.getFileName).exists(_.toString == "worktrees")
      common <- Option(worktrees.getParent)
      if realized(common) == realized(commondir)
      config <- boundedText(commondir.resolve("config"))
      configWorktree <- optionalText(gitdir.resolve("config.worktree"))
      if (config +: configWorktree.toSeq).forall(text => scanBare(text).contains(false))
      main <- Option(commondir.getParent)
      canonical <-
        try Some(canonicalWorkspaceRoot(main.toRealPath(), os))
        catch case _: IOException => None
      if forbiddenWorkspaceRootReason(canonical, homes).isEmpty
    yield canonical

  /** A metadata file that may be absent: Some(None) when it is absent, Some(Some(text)) when read,
    * and None when it exists but cannot be read within boundedText's limit. A file whose content is
    * unknown differs from a file that says nothing. */
  private def optionalText(file: Path): Option[Option[String]] =
    if !Files.exists(file) then Some(None) else boundedText(file).map(Some(_))

  /**
   * Whether a config file sets `bare` true (Some(true)), does not (Some(false)), or leaves the
   * question open (None).
   *
   * This method is a scanner in the manner of the guard's `scan_hooks_path`, not a git config
   * parser. The scanner is conservative in the same direction: every doubt resolves to None, and
   * the caller then names no main worktree. The scanner reads the forms that occur in a
   * repository's own config as git's `git_parse_source` reads them:
   * - a leading BOM is skipped;
   * - `#` and `;` begin a comment outside double quotes;
   * - a backslash escapes the character after it;
   * - a variable may follow one or more section headers on its line (`[core] bare = true`), and a
   *   header's quoted subsection may hold `]`;
   * - a quoted value is read without its quotes;
   * - a key without `=` is true, and a key with an empty value is false
   *   (`git_parse_maybe_bool_text`, parse.c).
   *
   * Sections are otherwise not tracked, so any section's `bare` counts. These forms are doubts:
   * - a `path` key, which under `include` or `includeIf` names a file this scanner does not follow;
   * - an unclosed quote;
   * - an unclosed section header;
   * - a key that is no git variable name;
   * - a `bare` value that git would not read as a boolean.
   */
  def scanBare(config: String): Option[Boolean] =
    scanSettings(config).flatMap: settings =>
      val bare = settings.collect { case ("bare", value) => value }.map:
        case None => Some(true)
        case Some(text) =>
          text.stripPrefix("\"").stripSuffix("\"").toLowerCase(java.util.Locale.ROOT) match
            case word if BareTrue(word)  => Some(true)
            case word if BareFalse(word) => Some(false)
            case _                       => None
      if bare.contains(None) then None else Some(bare.flatten.contains(true))

  /** Every variable a config file states, its key lowercased and its value as written, or None
    * on the doubts scanBare lists that concern the file rather than one value. */
  private def scanSettings(config: String): Option[Seq[(String, Option[String])]] =
    val settings = config.stripPrefix("\uFEFF").linesIterator.map(withoutComment).toSeq
    if settings.contains(None) then None
    else
      val lines = settings.flatten.map(_.trim).map(afterSectionHeaders)
      if lines.contains(None) then None
      else
        val parsed = lines.flatten.filter(_.nonEmpty).map: line =>
          val (key, value) = line.split("=", 2) match
            case Array(key, value) => (key.trim.toLowerCase(java.util.Locale.ROOT), Some(value.trim))
            case Array(key)        => (key.trim.toLowerCase(java.util.Locale.ROOT), None)
          Option.when(VariableName.matches(key) && key != "path")((key, value))
        if parsed.contains(None) then None else Some(parsed.flatten)

  /**
   * Whether the common gitdir's config names `relativeWorktrees`, or cannot be read.
   * `git worktree add --relative-paths` sets that extension (git 2.48 or later).
   * - The image's git does not know the extension and refuses the whole repository over it, so a
   *   bind would promise git that the session does not have.
   * - The config is read as scanBare reads `bare`, in any section, and a doubt counts as set.
   * - This check can be removed once the image's git is upgraded (doc/TODO.md, "Deferred — a linked worktree made with
   *   `--relative-paths`").
   */
  def setsRelativeWorktrees(commonGitdir: Path): Boolean =
    boundedText(commonGitdir.resolve("config")).flatMap(scanSettings).forall(_.exists(_._1 == "relativeworktrees"))

  /** The line past every section header it begins with, as git reads `[a][b] key = value`, or
    * None when a header is left open. */
  private def afterSectionHeaders(line: String): Option[String] =
    if !line.startsWith("[") then Some(line)
    else sectionEnd(line).flatMap(end => afterSectionHeaders(line.substring(end + 1).trim))

  /** git's variable names (`git-config`, "Syntax"): alphanumeric and `-`, starting with a letter. */
  private val VariableName = "[a-z][a-z0-9-]*".r

  /** Where a section header's `]` is, outside its double-quoted subsection, or None. */
  private def sectionEnd(line: String): Option[Int] =
    var quoted = false
    var at = 0
    var found = -1
    while found < 0 && at < line.length do
      line.charAt(at) match
        case '\\'            => at += 1
        case '"'             => quoted = !quoted
        case ']' if !quoted  => found = at
        case _               => ()
      at += 1
    Option.when(found >= 0)(found)

  /** The line without a comment begun outside double quotes, or None when a quote is left open. A
    * backslash escapes the character after it, inside quotes and out, as git reads both. */
  private def withoutComment(line: String): Option[String] =
    var quoted = false
    var end = line.length
    var at = 0
    while at < end do
      line.charAt(at) match
        case '\\'                     => at += 1
        case '"'                     => quoted = !quoted
        case '#' | ';' if !quoted    => end = at
        case _                       => ()
      at += 1
    Option.when(!quoted)(line.substring(0, end))

  /** git's boolean spellings, lowercased: the words `git_parse_maybe_bool_text` reads, the empty
    * value it reads as false, and the two integers whose reading needs no arithmetic. */
  private val BareTrue = Set("true", "yes", "on", "1")
  private val BareFalse = Set("false", "no", "off", "0", "")

  /** The nearest directory holding the workspace from which the repository git uses there is
    * reachable.
    * - The method judges that repository's own `.git` chain, never the candidate's. A parent whose
    *   own `.git` is fine leaves a nested absolute pointer as absolute as before, and a parent with
    *   no repository of its own still serves a pointer into a sibling.
    * - A directory the launcher would refuse as the workspace root (forbiddenWorkspaceRootReason) is
    *   passed over, not stopped at: it is no launch at all, and a directory above it may still be
    *   one. */
  private def launchWithGit(repository: Path, homes: HomeProtection, os: Os): Option[Path] =
    (Iterator(repository.toAbsolutePath.normalize) ++ ancestors(repository))
      .filter(base => forbiddenWorkspaceRootReason(base, homes).isEmpty)
      .find(base => repositoryAt(repository, base, os).exists(_.reachable))

  /** The ancestors that host git's search from this directory reaches. A `.git` file that git
    * rejects is a failure there, not a step passed over, so the search and every answer drawn from it
    * end at that directory (`setup_git_directory_gently_1`). A repository whose gitdir the
    * container cannot reach does not stop the search: git works there, and a launch above that
    * repository still holds the workspace. */
  private def searched(workspaceRoot: Path, os: Os): Iterator[Path] =
    ancestors(workspaceRoot).takeWhile: dir =>
      repositoryAt(dir, os).isDefined || !Files.isRegularFile(dir.resolve(".git"))

  private[launcher] def ancestors(dir: Path): Iterator[Path] =
    Iterator.iterate(dir.toAbsolutePath.normalize.getParent)(_.getParent).takeWhile(_ != null)

  /** The launch's warning: what is wrong, and the launch that would have git. */
  def noGitWarning(noGit: NoGit, os: Os = currentOs): String =
    val (cause, launchFrom) = noGit match
      case NoGit.Gitdir(named, resolved, launchFrom) =>
        // A relative pointer or a symlink is quoted as written, with where it leads. An absolute
        // pointer is the path itself, shown as every other host path is.
        val isThePath =
          try Paths.get(named).isAbsolute && Paths.get(named).normalize == resolved
          catch case _: InvalidPathException => false
        val gitdir = if isThePath then pathInline(resolved, os) else s"$named (${pathInline(resolved, os)})"
        (s".git names $gitdir, a gitdir the container does not have", launchFrom)
      case NoGit.Above(repository, launchFrom) =>
        (s"the repository at ${pathInline(repository, os)} is above the workspace, which is all the " +
          "container has", launchFrom)
    s"git will not work in this session: $cause." +
      launchFrom.fold(" Git operations stay on the host.")(path =>
        s" To have git, launch from ${pathInline(path, os)}, which holds this directory; " +
          "that whole tree is then the workspace.",
      )

  /** The same fact in the container's words, for the agent's instructions. */
  def noGitInstruction(noGit: NoGit, mountPath: String): String =
    val cause = noGit match
      case NoGit.Gitdir(named, _, _) =>
        s"`$mountPath/.git` names `$named`, a gitdir the sandbox does not have"
      case NoGit.Above(_, _) =>
        "the repository's `.git` lies above the workspace, which is all the sandbox has"
    s"""Git does not work in this session: $cause. Do not `git init` or clone in place; leave
       |the work as uncommitted changes and tell the user, whose git runs on the host.""".stripMargin

  /**
   * The main worktree's gitdir, which a launch from a linked worktree binds read-only into
   * the container at the path the container resolves the worktree's `.git` pointer to. git there
   * reads the repository: `status`, `log` and `diff` work, and every write to the directory fails on
   * the lock file git cannot create.
   *
   * linkedGitdirBind returns None where the container could not follow git's two steps to the
   * target, the pointer and then the gitdir's `commondir`:
   * - a `.git` symlink, a form the workspace policy's guard refuses at mount (guard.rs) and this bind does not
   *   serve;
   * - a pointer whose common gitdir is not `main`'s `.git`. The method checks this rather than
   *   taking it from the caller, since source and target must be one directory;
   * - an absolute `commondir` on Windows, where the container spells drives under /mnt;
   * - a `commondir` that the container's git reads otherwise on Windows (readAsWritten);
   * - a relative step that climbs past the drive root, which the two spellings resolve differently;
   * - an absolute `commondir` in another spelling than the pointer's, at which the container has
   *   nothing. git uses the value as written (`get_common_dir_noenv` in setup.c);
   * - a target inside the workspace mount, or holding it, which the bind would cover;
   * - a source or target with a `:`, which a `--volume` value cannot contain (mountPathOf).
   *
   * The target is the pointer's own spelling of the common gitdir; through a symlink alias of the
   * main worktree, the target is the alias's spelling. The source is the real directory. The bind
   * is therefore at the path where git looks, and shows the directory that git looks for.
   *
   * An absolute pointer that the container cannot follow, as `git worktree add` writes it on Windows
   * (`C:/...`), gets a `pointer`: the gitdir in the container's spelling, which the launch writes
   * into a `.git` file of its own and binds read-only over the workspace's `.git`. So does a relative
   * pointer that the container's git reads otherwise on Windows (readAsWritten).
   * - Only the container sees that file; the host's git keeps reading the host's pointer.
   * - The file is bound rather than named in `GIT_DIR` and `GIT_WORK_TREE`, which would redirect git in
   *   every other repository the agent uses, such as a clone under `~`.
   * - The gitdir's own `gitdir` file keeps the host's `C:/` spelling of the worktree. In the session,
   *   `git worktree list` shows that spelling, and `git worktree prune` would remove the entry as
   *   missing but fails on the read-only bind.
   */
  final case class GitdirBind(source: Path, target: String, pointer: Option[String] = None)

  def linkedGitdirBind(workspaceRoot: Path, main: Path, os: Os): Option[GitdirBind] =
    val dotGit = workspaceRoot.resolve(".git")
    val normalizedRoot = workspaceRoot.toAbsolutePath.normalize
    for
      _ <- Option.when(Files.isRegularFile(dotGit) && !Files.isSymbolicLink(dotGit))(())
      gitdir <- repositoryAt(workspaceRoot, os)
      pointer <- try Some(workspaceRoot.getFileSystem.getPath(gitdir.named)) catch case _: InvalidPathException => None
      common <- Option(gitdir.resolved.getParent).flatMap(worktrees => Option(worktrees.getParent))
      if realized(common) == realized(main.resolve(".git"))
      if !common.startsWith(normalizedRoot) && !normalizedRoot.startsWith(common)
      containerPointer <-
        val lands = followable(pointer, from = normalizedRoot, os)
        if lands && readAsWritten(gitdir.named, os) then Some(None)
        else if pointer.isAbsolute || lands then mountPathOf(os, gitdir.resolved).toOption.map(Some(_))
        else None
      commondirText <- boundedText(gitdir.resolved.resolve("commondir")).map(withoutLineEnd)
      if readAsWritten(commondirText, os)
      commondir <-
        try Some(gitdir.resolved.getFileSystem.getPath(commondirText)) catch case _: InvalidPathException => None
      if followable(commondir, from = gitdir.resolved, os) && gitdir.resolved.resolve(commondir).normalize == common
      source = main.resolve(".git")
      if mountPathOf(os, source).isRight  // its own spelling, which an alias without a `:` may hide
      target <- mountPathOf(os, common).toOption
    yield GitdirBind(source, target, containerPointer)

  /** Whether the container's git reads a step's text as the host's does. On Windows it does not:
    * - for a backslash, which Git for Windows reads as a separator, and the container's git as part of a name;
    * - for a `..` after a name, which Windows cancels with the name as text (`GetFullPathNameW`), while the
    *   container's git looks the name up and fails where it does not exist. */
  private def readAsWritten(step: String, os: Os): Boolean =
    os != Os.Windows || !step.contains('\\')
      && !step.split('/').iterator.filter(name => name.nonEmpty && name != ".").dropWhile(_ == "..").contains("..")

  /** Whether `step`, which the container resolves from its own spelling of `from`, leads to the path that
    * the host reaches.
    * - An absolute step leads there only where the container spells host paths as the host does.
    * - A relative step leads there only while its `..` steps stay under the root, since a drive's
    *   root and `/mnt/<drive>` diverge above it. */
  private def followable(step: Path, from: Path, os: Os): Boolean =
    if step.isAbsolute then mountPathOf(os, from).contains(from.toString)
    else step.getRoot == null && step.normalize.iterator.asScala.takeWhile(_.toString == "..").size <= from.getNameCount

  /** The launch's warning where the main worktree's gitdir is mounted read-only. */
  def readOnlyGitWarning(bind: GitdirBind, os: Os = currentOs): String =
    s"git is read-only in this session: the main worktree's gitdir ${pathInline(bind.source, os)} is " +
      "mounted read-only. status, log and diff work; add, commit and switch stay on the host."

  /** The same fact in the container's words, for the agent's instructions. */
  def readOnlyGitInstruction(bind: GitdirBind, mountPath: String): String =
    s"""Git is read-only in this session: `$mountPath/.git` names a gitdir under `${bind.target}`, the
       |main worktree's gitdir, which is mounted read-only. `status`, `log`, `diff` and `blame`
       |work; `add`, `commit`, `switch` and every other write to that directory fail, while `clean`
       |and a plain `apply`, which write only the working tree, run where the workspace is writable.
       |Do not `git init` or clone in place; leave the work as uncommitted changes and tell the
       |user, whose git runs on the host.""".stripMargin

  /**
   * Why .ko-agent-sandbox cannot serve as this workspace's boundary directory, or None. The launcher
   * checks the directory in every workspace mode before it reads the rules, because the read is a
   * host-side read either way. Refused forms:
   * - a symlink at the directory or at an entry, because the host read would follow a link the
   *   repository controls to rules outside the workspace;
   * - anything that is not a directory;
   * - an entry that is no configuration of this launcher's. Only recognized configuration entries
   *   are accepted, so a typo'd `egres/` refuses the launch instead of becoming ignored config. Each
   *   entry applies the same rule inside itself.
   *
   * The files inside egress/ and file/ are vetted where they are read (readBoundaryRuleFiles).
   * run-on-host/ is vetted where the launch and the host command supervisor read it
   * (RunOnHostPrereqs.readProgramRules). An absent directory is empty configuration, never a
   * directory to create.
   */
  def boundaryDirRefusal(boundaryDir: Path): Option[String] =
    def symlinkRefusal(path: Path): String =
      s"error: ${shown(path.toString)} must not be a symlink\n" +
        "Refusing to read this workspace's boundary configuration through one.\n" +
        "Replace the symlink with the directory or file it names, then launch again."

    def entryRefusal(listed: Set[Path])(entry: Path): Option[String] =
      inspectedEntry(entry) match
        case Left(refusal)                                       => Some(refusal)
        case Right(Some(attributes)) if attributes.isSymbolicLink => Some(symlinkRefusal(entry))
        case Right(None) if listed(entry)                        => Some(listedThenMissing(entry))
        case Right(_)                                            => None

    inspectedEntry(boundaryDir) match
      case Left(refusal)                                       => Some(refusal)
      case Right(None)                                         => None
      case Right(Some(attributes)) if attributes.isSymbolicLink => Some(symlinkRefusal(boundaryDir))
      case Right(Some(attributes)) if !attributes.isDirectory =>
        Some(
          s"error: ${shown(boundaryDir.toString)} must be a directory\n" +
            "Remove what is in its place; the directory holds this workspace's boundary configuration.",
        )
      case Right(Some(_)) =>
        listedBoundaryDir(boundaryDir) match
          case Left(refusal) => Some(refusal)
          case Right(listed) =>
            BoundaryDirEntries.toVector.sorted.map(boundaryDir.resolve).view.flatMap(entryRefusal(listed.toSet))
              .headOption
              .orElse:
                val stray = strayBoundaryEntries(listed)
                Option.when(stray.nonEmpty):
                  val named = shown(stray.mkString(", "))
                  s"""error: ${shown(boundaryDir.toString)} contains $named, which this launcher does not read
                     |The directory is boundary configuration and holds only:
                     |${BoundaryDirEntries.toVector.sorted.mkString(", ")}. A stray name must fail the
                     |launch, never be ignored: it is either a typo or a boundary file a
                     |newer launcher reads, so check the spelling or update the launcher and image.""".stripMargin

  val BoundaryDirEntries: Set[String] = Set("egress", "file", "run-on-host")

  /** The entry's attributes, read without following a symlink; None when nothing is at `path`; Left the refusal when
    * the entry cannot be inspected. Files.exists and Files.isRegularFile answer false for such an entry, and a
    * directory that its owner can list but not search would then read configuration it holds as absent. */
  def inspectedEntry(path: Path): Either[String, Option[BasicFileAttributes]] =
    try Right(Some(Files.readAttributes(path, classOf[BasicFileAttributes], LinkOption.NOFOLLOW_LINKS)))
    catch
      case _: NoSuchFileException => Right(None)
      case ex: IOException =>
        Left(
          s"error: cannot inspect ${shown(path.toString)}: ${shown(ex.toString)}\n${inspectionRemedy(ex)}, then " +
            "launch again.",
        )

  /** The entries of a directory of the boundary configuration, or the refusal when it cannot be listed: a directory
    * that its owner made unreadable passes the directory checks and fails only at the listing. */
  def listedBoundaryDir(dir: Path): Either[String, Vector[Path]] =
    try Right(directoryEntries(dir))
    catch
      case ex: (IOException | java.io.UncheckedIOException) =>
        Left(
          s"error: cannot list ${shown(dir.toString)}: ${shown(ex.toString)}\n" +
            "Make the directory readable and searchable by your user, then launch again.",
        )

  /** The workspace's boundary configuration directory, whose entries are BoundaryDirEntries. */
  def boundaryDirOf(workspaceRoot: Path): Path = workspaceRoot.resolve(BoundaryDirName)

  val BoundaryDirName = ".ko-agent-sandbox"

  /**
   * One boundary configuration directory's rule files, as (name, normalized text) in `names`
   * order: egress/ (EgressRules.readRuleFiles), file/ (FileRules.readRuleFile) and each
   * run-on-host program's egress/ (RunOnHostPrereqs.readProgramRules). A file with no rule line,
   * empty or comments only, reads as absent. Refused forms, each of which could hide or misread
   * configuration:
   * - A file, or any other entry that is not a directory, in the directory's place would leave its
   *   rules unread because the reader expects a directory.
   * - An unknown filename could be a typo that leaves intended rules unread.
   * - A symlink at the directory or a rule file could redirect the host read. Podman resolves
   *   mount sources on the host, so this read must see the bytes the mounted directory would show.
   * - An entry with a rule filename that is not a regular file would be skipped by the reader,
   *   and a FIFO would block the read forever.
   * - A directory that cannot be listed, or an entry that cannot be inspected, would read as absent
   *   (listedBoundaryDir, inspectedEntry).
   * Entries follow isMetadataEntry's metadata exemption. `grammar` is where the refusal sends the
   * reader. A file that cannot be read, or is not UTF-8, is refused by name. Every path in a
   * refusal is shown as `shown` spells it: the repository chose its names.
   */
  def readBoundaryRuleFiles(
    dir: Path,
    names: Vector[String],
    grammar: String,
    normalize: String => String,
  ): Either[String, Vector[(String, String)]] =
    validatedRuleFiles(dir, names, grammar).flatMap: validated =>
      names.flatMap(name => validated.find(_.getFileName.toString == name))
        .foldLeft(Right(Vector.empty): Either[String, Vector[(String, String)]]): (read, file) =>
          read.flatMap: files =>
            // The validated entry is read without a second type check, which would answer false for an entry that
            // became uninspectable, and so drop its rules; a file gone since the listing fails the read.
            try
              val text = normalize(Files.readString(file))
              Right(if text.isEmpty then files else files :+ (file.getFileName.toString -> text))
            catch
              case _: java.nio.charset.CharacterCodingException =>
                Left(s"error: ${shown(file.toString)} is not UTF-8 text; save it as UTF-8")
              case ex: IOException =>
                val remedy = ex match
                  case _: java.nio.file.AccessDeniedException =>
                    "Make the file readable, and its directory searchable, by your user"
                  case _ => "Fix what the exception reports"
                Left(s"error: cannot read ${shown(file.toString)}: ${shown(ex.toString)}\n$remedy, then launch again.")

  /** Why `dir` cannot be read as a boundary rule directory holding `names`, or None; the forms
    * readBoundaryRuleFiles lists, checked without reading a rule file. */
  def ruleDirectoryRefusal(dir: Path, names: Vector[String], grammar: String): Option[String] =
    validatedRuleFiles(dir, names, grammar).left.toOption

  /** The rule files that `dir` holds, each a regular file named in `names`, or the refusal ruleDirectoryRefusal
    * gives. */
  private def validatedRuleFiles(dir: Path, names: Vector[String], grammar: String): Either[String, Vector[Path]] =
    val kind = dir.getFileName.toString
    def symlinkRefusal(path: Path): String =
      s"error: ${shown(path.toString)} must not be a symlink\n" +
        s"Refusing to read this workspace's $kind rules through one.\n" +
        "Replace the symlink with the directory or file it names, then launch again."

    inspectedEntry(dir) match
      case Left(refusal)                                       => Left(refusal)
      case Right(None)                                         => Right(Vector.empty)
      case Right(Some(attributes)) if attributes.isSymbolicLink => Left(symlinkRefusal(dir))
      case Right(Some(attributes)) if attributes.isRegularFile =>
        Left(
          s"""error: ${shown(dir.toString)} is a file
             |$kind is a directory holding the rule file ${names.mkString(", ")}. Move the
             |lines there and remove the file; $grammar has the grammar.""".stripMargin,
        )
      case Right(Some(attributes)) if !attributes.isDirectory =>
        Left(
          s"""error: ${shown(dir.toString)} is not a directory
             |$kind is a directory holding the rule file ${names.mkString(", ")}. Remove what
             |is in its place.""".stripMargin,
        )
      case Right(Some(_)) =>
        listedBoundaryDir(dir).flatMap: listed =>
          listed.filterNot(entry => isMetadataEntry(entry.getFileName.toString)).sortBy(_.getFileName.toString)
            .foldLeft[Either[String, Vector[Path]]](Right(Vector.empty)): (found, entry) =>
              found.flatMap: files =>
                if !names.contains(entry.getFileName.toString) then
                  Left(
                    s"error: ${shown(entry.toString)} is not a rule file\n$kind/ holds only " +
                      s"${names.mkString(", ")}; an entry of another name would be ignored. Rename the entry to the " +
                      "rule file it was meant to be, or remove it.",
                  )
                else
                  inspectedEntry(entry) match
                    case Left(refusal)                                       => Left(refusal)
                    case Right(Some(attributes)) if attributes.isSymbolicLink => Left(symlinkRefusal(entry))
                    case Right(Some(attributes)) if !attributes.isRegularFile =>
                      Left(
                        s"error: ${shown(entry.toString)} is not a regular file\n$kind/ holds a text file per " +
                          "rule file; anything else would leave this file silently unread.",
                      )
                    case Right(Some(_)) => Right(files :+ entry)
                    // Accepted, the listed rule would be dropped from this launch.
                    case Right(None) => Left(listedThenMissing(entry))

  /** The refusal for an entry of boundary configuration that a directory listing named and the inspection after it
    * found missing. Accepted as absent, the entry's rules would be dropped from the launch. */
  def listedThenMissing(entry: Path): String =
    s"error: ${shown(entry.toString)} was listed, then missing when inspected\n" +
      "Launch again once nothing changes the directory during the launch."

  /**
   * Dot-named entries are reserved for editor and OS metadata (.DS_Store, .gitkeep), never
   * configuration. The boundary directory and its configuration subdirectories ignore them so
   * editor or OS metadata cannot make a launch fail the unknown-name check.
   */
  def isMetadataEntry(name: String): Boolean = name.startsWith(".")

  private def strayBoundaryEntries(entries: Vector[Path]): Vector[String] =
    entries
      .map(_.getFileName.toString)
      .filterNot(isMetadataEntry)
      .filterNot(BoundaryDirEntries)
      .sorted
