// What a host command is allowed to touch, decided before any of it runs:
//
// - where this workspace's disposable run-on-host caches are stored;
// - which JDK, executable and distribution a command of each program runs from;
// - which directory a request from inside the sandbox may name as a working directory.
//
// run-on-host-internals.md is the reference. This file decides the prerequisites, and applies no sandbox itself.
//
// - Everything here is pure over (Os, environment, filesystem layout), except readProgramRules, which reads the
//   workspace's run-on-host/ tree, and writtenCacheDirectories, which lists the cache tree. The macOS answers are
//   therefore testable on any host, as LauncherState.stateRootOf's are.
// - A refusal is a value rather than an exit, because the same classification serves the launch's provisioning
//   (RunOnHostProvisioning), a channel request, and the tests that prove unsupported layouts stay unsupported.

package agentsandbox.launcher

import java.io.{IOException, StringReader}
import java.math.BigInteger
import java.net.{URI, URISyntaxException}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, InvalidPathException, NoSuchFileException, NotDirectoryException, Path, Paths}
import java.security.MessageDigest
import java.util.{Locale, Properties}
import scala.util.matching.Regex
import agentsandbox.egress.RepositoryDocument

import HostCommands.Os

object RunOnHostPrereqs:

  enum Program:
    case Sbt, Mill, Gradle, Mvn

    /** The name that a launch, a request, the rule file and the shim use for the program: the executable's name. */
    def name: String = toString.toLowerCase(Locale.ROOT)

    /** Whether each command starts its own proxy (RunOnHostSandbox.ownRuntime), where the runner keeps one proxy for
      * the other programs' commands in a build directory. */
    def proxyPerCommand: Boolean = this == Mvn

  object Program:
    def named(name: String): Option[Program] = values.find(_.name == name)

  /**
   * Why a command cannot run, one case per category (run-on-host-internals.md, "Refusals"). The refusal is a value, not
   * a message, because the supervisor prints one wording and the channel another.
   */
  enum Refusal:
    case PrereqJvmNotCoursier(found: String)
    case PrereqSbtNotCoursier(found: Path)
    case PrereqMillBootstrapMissing
    case PrereqMillVersionUnset
    case PrereqMillExecutableMissing(launcherVersion: String, downloadDir: Path)
    case PrereqMillNativeLauncher(millVersion: String)
    case PrereqMillJvmUnreadable(found: String)
    case PrereqMillJvmUnset(launcherVersion: String)
    /** `jvmId` is None under an unset `mill-jvm-version`, here and in [[PrereqMillJdkNotCoursier]]. */
    case PrereqMillJdkMissing(jvmId: Option[String], launcherVersion: String)
    case PrereqMillJdkNotCoursier(jvmId: Option[String], launcherVersion: String, unpacked: CoursierUnpacked)
    case PrereqGradleWrapperMissing
    case PrereqGradleWrapperUnreadable(reason: String)
    case PrereqGradleDistributionMissing(distributionUrl: String, directory: Path)
    case PrereqMvnWrapperMissing
    case PrereqMvnWrapperNotOnlyScript
    case PrereqMvnWrapperUnreadable(reason: String)
    case PrereqMvnDistributionIsMvnd(distributionUrl: String)
    case PrereqMvnDistributionMissing(distributionUrl: String, home: Path)
    case PrerequisiteFileUnreadable(path: Path, reason: String)
    case CacheRootUnusable(reason: String)
    /** Kept apart from [[CacheRootUnusable]] because only this case proves that the workspace's commands never wrote
      * under this root: the commands refuse the root by this same check. */
    case CacheRootInsideWorkspace(root: Path, workspaceRoot: Path)
    case CachePathOverlapsStateRoot(path: Path, stateRoot: Path)
    case WorkingDirectoryOutsideWorkspace(requested: String)
    case SessionTmpTooLong(path: Path, max: Int)
    case RuleOutsideProgramGrammar(line: String)
    case RuleRefusedByProxy(reason: String)

  /**
   * The refusal as the blocked reader sees it: what stopped the command, and what to do next.
   *
   *   - Every case is worded here. A case that the supervisor would print through its enum spelling is therefore a
   *     compile error, not a message with a class name in it.
   *   - `shown` spells each host path: HostCommands.displayPath for the launcher's terminal, and the absolute path for
   *     the agent, whose `~` is the container's home.
   */
  def wording(refusal: Refusal, shown: Path => String = _.toString): String = refusal match
    case Refusal.PrereqJvmNotCoursier(found) =>
      s"JAVA_HOME must name a JDK Coursier installed (`cs java --jvm <name> --setup`); found $found"
    case Refusal.PrereqSbtNotCoursier(found) =>
      s"sbt must be the one `cs install sbt` produces; ${shown(found)} is another one or is missing"
    case Refusal.PrereqMillBootstrapMissing =>
      "the build directory has no executable `mill` bootstrap script; a global mill is not used"
    case Refusal.PrereqMillVersionUnset =>
      "the build directory gives no usable mill version: checked .mill-version, .config/mill-version, " +
        "build.mill.yaml, the build script's header and the bootstrap script's default"
    case Refusal.PrereqMillExecutableMissing(launcherVersion, downloadDir) =>
      s"mill's JVM launcher $launcherVersion is not provisioned under ${shown(downloadDir)}; run " +
        s"`MILL_VERSION=$launcherVersion ./mill version` once on the host"
    case Refusal.PrereqMillNativeLauncher(millVersion) =>
      s"the build directory's mill version $millVersion names the native launcher, which the launch does not run: " +
        "that launcher ignores _JAVA_OPTIONS, which set the command's proxy, trust store and " +
        "java.net.preferIPv4Stack settings; " +
        s"set the mill version to `${millVersion.stripSuffix("-native")}` or " +
        s"`${millVersion.stripSuffix("-native")}-jvm`"
    case Refusal.PrereqMillJvmUnreadable(found) =>
      s"mill-jvm-version must be `system`, one JVM id such as `temurin:25`, or unset; found " +
        (if found.isEmpty then "an empty value" else found)
    case Refusal.PrereqMillJvmUnset(launcherVersion) =>
      val (major, minor) = MillResolvesUnsetJvmSince
      s"mill-jvm-version is unset and the launcher is $launcherVersion: before mill $major.$minor.0, set it to " +
        "`system` or, from mill 1.0.0, one JVM id such as `temurin:25`"
    case Refusal.PrereqMillJdkMissing(jvmId, launcherVersion) =>
      val jdk = jvmId.fold("the JDK that mill runs on while mill-jvm-version is unset")(id =>
        s"the JDK for mill-jvm-version $id")
      millLauncherCache(launcherVersion) match
        case Some(cache) =>
          s"$jdk is not provisioned: ${cache.javaHomeFile} does not record it; run " +
            s"`MILL_VERSION=$launcherVersion ./mill version` once on the host"
        case None =>
          s"$jdk cannot be granted: mill $launcherVersion records no JDK that it resolves, and resolves one at every " +
            "start, which a command may not fetch; set mill-jvm-version to `system`"
    case Refusal.PrereqMillJdkNotCoursier(jvmId, launcherVersion, unpacked) =>
      val version = jvmId.fold("an unset mill-jvm-version")(id => s"mill-jvm-version $id")
      s"${millLauncherCache(launcherVersion).fold("mill's java-home file")(_.javaHomeFile)} records no JDK inside " +
        s"the Coursier archive cache " +
        s"${shown(unpacked.archive)} or JVM cache " +
        s"${shown(unpacked.jvm)} for $version; delete that file, then run " +
        s"`MILL_VERSION=$launcherVersion ./mill version` once on the host"
    case Refusal.PrereqGradleWrapperMissing =>
      "the build directory has no gradle/wrapper/gradle-wrapper.properties; a global gradle is not used"
    case Refusal.PrereqGradleWrapperUnreadable(reason) => reason
    case Refusal.PrereqGradleDistributionMissing(url, directory) =>
      s"Gradle from $url is not unpacked at ${shown(directory)}; run `./gradlew --version` once on the host"
    case Refusal.PrereqMvnWrapperMissing =>
      "the workspace root has no executable `mvnw` wrapper script; a global mvn is not used"
    case Refusal.PrereqMvnWrapperNotOnlyScript =>
      "the mvnw wrapper is not the only-script type; run `./mvnw wrapper:wrapper -Dtype=only-script` on the host"
    case Refusal.PrereqMvnWrapperUnreadable(reason) => reason
    case Refusal.PrereqMvnDistributionIsMvnd(url) =>
      s"distributionUrl in .mvn/wrapper/maven-wrapper.properties names mvnd, a daemon: '$url'; " +
        "point it at an apache-maven-<version>-bin.zip URL"
    case Refusal.PrereqMvnDistributionMissing(url, home) =>
      s"Maven from $url is not unpacked at ${shown(home)}; run `./mvnw --version` once on the host"
    case Refusal.PrerequisiteFileUnreadable(path, reason) => s"${shown(path)} cannot be read: $reason"
    case Refusal.CacheRootUnusable(reason) =>
      s"cache root: $reason; point XDG_CACHE_HOME (or LOCALAPPDATA) at an absolute directory that you can write"
    case Refusal.CacheRootInsideWorkspace(root, workspaceRoot) =>
      s"cache root ${shown(root)} overlaps the workspace root ${shown(workspaceRoot)}; point XDG_CACHE_HOME (or " +
        "LOCALAPPDATA) at a directory outside the workspace"
    case Refusal.CachePathOverlapsStateRoot(path, stateRoot) =>
      s"the run-on-host cache path ${shown(path)} overlaps the launcher's state root ${shown(stateRoot)}; " +
        "the cache root must be the state root itself or a directory outside it: point XDG_CACHE_HOME or " +
        "XDG_STATE_HOME accordingly"
    case Refusal.WorkingDirectoryOutsideWorkspace(requested) =>
      s"the working directory $requested is not inside the workspace"
    case Refusal.SessionTmpTooLong(path, max) =>
      s"the command's temporary directory ${shown(path)} is longer than $max characters, sbt's socket path budget"
    case Refusal.RuleOutsideProgramGrammar(line) =>
      s"'$line' is outside the program's rule grammar: one `$ProgramRuleForm` per line"
    case Refusal.RuleRefusedByProxy(reason) => RunOnHostInspection.proxyRulesRefusal(reason)

  /** What the assembly settles before a command runs (RunOnHostSandbox.assemble). Every path is canonical. */
  case class CommandPrereqs(
    workspaceRoot: Path,
    jdkHome: Path,
    coursierV1: Path,
    program: Program,
    executable: Path,
  )

  // ---------------------------------------------------------------------------
  // Roots
  // ---------------------------------------------------------------------------

  /**
   * The run-on-host cache root: under XDG_CACHE_HOME when set, otherwise under $HOME/.cache, and on Windows under
   * LOCALAPPDATA. A relative value is refused.
   *
   *   - The root is found exactly as [[LauncherState.stateRootOf]] finds the state root, so that the two agree on one
   *     host.
   *   - On macOS, an unset XDG_CACHE_HOME is the ordinary case rather than the exception, and mill's own bootstrap
   *     takes the same fallback there. The fallback is therefore the path most runs use.
   */
  def cacheRootOf(os: Os, env: String => Option[String]): Either[Refusal, Path] =
    // The refusals show the variable's own value, so a root under HOME is resolved only after the checks.
    val (variable, configured, subdirectory) = os match
      case Os.Windows => ("LOCALAPPDATA", env("LOCALAPPDATA"), None)
      case _ =>
        env("XDG_CACHE_HOME").filter(_.nonEmpty) match
          case Some(value) => ("XDG_CACHE_HOME", Some(value), None)
          case None        => ("HOME", env("HOME"), Some(".cache"))
    configured.filter(_.nonEmpty) match
      case None => Left(Refusal.CacheRootUnusable(s"$variable is not set"))
      case Some(value) =>
        parsePath(value) match
          case None => Left(Refusal.CacheRootUnusable(s"$variable is not a valid path: '$value'"))
          case Some(path) if !path.isAbsolute =>
            // The same refusal that stateRootOf makes, for the same reason: a relative value resolves against the
            // current directory, which is the repository being sandboxed.
            Left(Refusal.CacheRootUnusable(
              s"$variable is '$value', which is not an absolute path",
            ))
          case Some(path) => Right(subdirectory.fold(path)(path.resolve).resolve("ko-agent-sandbox").normalize())

  /**
   * This workspace's run-on-host caches, under one directory. `--reset-run-on-host` for a workspace is thus a single
   * removal, and a further cache kind can join without moving anything.
   *
   * The caches are Coursier's, sbt's global base and Ivy home, Gradle's user home and Maven's local repository.
   * mill's executable is provisioned by the user rather than fetched here, so it has no writable home
   * (RunOnHostPrereqs.millExecutable).
   */
  def runOnHostCacheDir(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCachesOf(cacheRoot).resolve(workspaceId)

  /**
   * Every workspace's run-on-host caches: the one tree under the cache root that the launcher owns.
   *
   *   - `--reset-all` removes the whole tree.
   *   - The cache root itself is shared. On Windows it is the state root, `%LOCALAPPDATA%\ko-agent-sandbox`. On
   *     POSIX, `XDG_CACHE_HOME` and `XDG_STATE_HOME` can name one directory. The built images' journal and the
   *     workspace records beside this tree therefore never belong to this tree.
   *   - [[cachePathClearOfStateRoot]] says where the tree may lie.
   */
  def runOnHostCachesOf(cacheRoot: Path): Path = cacheRoot.resolve("run-on-host")

  /**
   * Checks a path under the run-on-host tree that host commands write or a reset removes.
   *
   *   - The path is refused unless it is disjoint from the launcher's state root, or lies under the state root's own
   *     run-on-host tree, which is the shared-root layout.
   *   - A path that holds the state root, which `XDG_STATE_HOME` can place there, would hand the running sessions' leaf
   *     keys, the built images' journal and the workspace records to the commands and to `--reset-all`.
   *   - A path under a state subtree would go with that subtree's reset. `XDG_CACHE_HOME=<state root>/tls/A` puts
   *     every workspace's caches under workspace A's TLS directory, which `--reset A` removes.
   *   - `path` must be canonical. A symlinked `run-on-host` or per-workspace directory places the path wherever the
   *     link points, which the spelling never shows.
   *   - `path` is compared in each of its spellings (SandboxWorkspace.dataVolumeSpellings).
   */
  def cachePathClearOfStateRoot(path: Path, stateRoot: Path, os: Os): Either[Refusal, Path] =
    val clear = SandboxWorkspace.dataVolumeSpellings(os, Seq(path)).forall: candidate =>
      SandboxWorkspace.dataVolumeSpellings(os, Seq(stateRoot)).forall: state =>
        candidate.startsWith(runOnHostCachesOf(state)) ||
          (!candidate.startsWith(state) && !state.startsWith(candidate))
    if clear then Right(path) else Left(Refusal.CachePathOverlapsStateRoot(path, stateRoot))

  def coursierV1Of(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCacheDir(cacheRoot, workspaceId).resolve("coursier").resolve("v1")

  /**
   * The confined command's `sbt.global.base`.
   *
   *   - The base is persistent and workspace-scoped on purpose, not in the command's temporary directory. sbt 2 writes
   *     a content-addressed store under its global base (`cache/v2/{cas,ac}`), and leaves `target/` outputs as
   *     symlinks into it (measured on this host). A build against a temporary base would have its own outputs dangle
   *     the moment the command's directory is removed.
   *   - The base lies beside the Coursier cache, in the workspace's own cache directory, which `--reset-run-on-host`
   *     removes. SECURITY.md, "Cache poisoning stops at the workspace", says who can run what a command writes there.
   */
  def sbtGlobalOf(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCacheDir(cacheRoot, workspaceId).resolve("sbt-global")

  /**
   * The confined command's `sbt.ivy.home`, which the launcher otherwise derives as `~/.ivy2`, a path the profile
   * denies.
   *
   *   - run-on-host-internals.md, "sbt", says what sbt writes there, and when the redirect may be retired.
   *   - The Ivy home lies beside the global base, for the same reasons the global base lies where it does.
   */
  def ivyHomeOf(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCacheDir(cacheRoot, workspaceId).resolve("ivy-home")

  /** The confined command's `GRADLE_USER_HOME`, otherwise `~/.gradle`, a path the profile denies.
    *
    *   - Gradle keeps its caches here.
    *   - The daemon registry is the launch's own (RunOnHostSandbox.gradleCommand).
    *   - The wrapper's distribution store is the user's own (gradleUserHome). The command is granted one distribution
    *     there, read-only. */
  def gradleUserHomeOf(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCacheDir(cacheRoot, workspaceId).resolve("gradle-user-home")

  /** The confined command's `maven.repo.local`, otherwise `~/.m2/repository`, a path the profile denies. Maven stores
    * every artifact and plugin it resolves here. */
  def m2RepositoryOf(cacheRoot: Path, workspaceId: String): Path =
    runOnHostCacheDir(cacheRoot, workspaceId).resolve("m2").resolve("repository")

  /** The workspace's caches that host commands write, as laid out. [[writtenCacheDirectories]] says where each lies. */
  def cacheDirectoriesOf(cacheRoot: Path, workspaceId: String): Vector[Path] =
    Vector(
      coursierV1Of(cacheRoot, workspaceId), sbtGlobalOf(cacheRoot, workspaceId), ivyHomeOf(cacheRoot, workspaceId),
      gradleUserHomeOf(cacheRoot, workspaceId), m2RepositoryOf(cacheRoot, workspaceId),
    )

  /**
   * Where every workspace's caches under the cache root lie, each canonicalized as the runner grants it
   * (RunOnHostSandbox.assemble).
   *
   *   - A symlink at the cache, at the workspace's directory or at `run-on-host` places a cache wherever the link
   *     points, outside the cache root.
   *   - A launch uses the result to refuse a plugin that host commands could write. The result covers every
   *     workspace's caches, because another workspace's session writes its own.
   *   - A tree not yet created has no caches.
   *   - A tree that cannot be listed, or a cache that cannot be canonicalized, gives Left. The runner grants a cache
   *     without listing the tree, so an unreadable tree says nothing about where the caches lie. Each Left ends with
   *     what the user does about that failure.
   */
  def writtenCacheDirectories(cacheRoot: Path): Either[String, Vector[Path]] =
    val tree = runOnHostCachesOf(cacheRoot)
    val workspaces =
      try Right(FileHelper.directoryEntries(tree).filter(Files.isDirectory(_)))
      catch
        case _: NoSuchFileException => Right(Vector.empty)
        case _: NotDirectoryException =>
          Left(s"the run-on-host caches $tree are not a directory; remove what is in their place")
        case ex: IOException =>
          Left(s"the run-on-host caches $tree cannot be listed: ${ex.getMessage}; make that directory readable")
    workspaces.flatMap: dirs =>
      dirs.flatMap(workspace => cacheDirectoriesOf(cacheRoot, workspace.getFileName.toString))
        .foldLeft[Either[String, Vector[Path]]](Right(Vector.empty)): (found, dir) =>
          found.flatMap: caches =>
            FileHelper.canonicalizedFuturePath(dir)
              .left.map(reason => s"the run-on-host cache $dir has no real path: $reason; repair or remove it")
              .map(caches :+ _)
        .map(_.distinct)

  /**
   * Refuses a cache root inside the workspace, the check that [[LauncherState.requireStateRootOutside]] makes for the
   * state root. The sandbox could rewrite a cache inside the workspace between commands.
   */
  def cacheRootOutsideWorkspace(
    cacheRoot: Path,
    workspaceRoot: Path,
    os: Os,
    canonicalize: Path => Either[String, Path],
  ): Either[Refusal, Path] =
    // Canonicalized before the overlap check. XDG_CACHE_HOME can be a symlink whose text is outside the workspace and
    // whose target is inside it, and a comparison of the text would pass it. The result is the canonical root, and
    // every path under the root must be derived from that result, not from cacheRoot as given.
    canonicalize(cacheRoot) match
      case Left(reason) => Left(Refusal.CacheRootUnusable(reason))
      case Right(root) =>
        if SandboxWorkspace.overlapsInAnySpelling(os, root, workspaceRoot) then
          Left(Refusal.CacheRootInsideWorkspace(root, workspaceRoot))
        else Right(root)

  /**
   * The user's Coursier directories that hold unpacked archives. The launcher reads them for the JDK and the sbt
   * distribution, and never grants a whole directory (run-on-host-internals.md, "The JVM", "sbt", "The run-on-host
   * cache").
   *
   * @param archive where Coursier unpacks archives, the sbt distribution and a current Coursier's JDKs among them
   * @param jvm where a Coursier before its archive cache unpacked JDKs
   */
  case class CoursierUnpacked(archive: Path, jvm: Path)

  /**
   * Each directory as Coursier locates it (`CoursierPaths.computeCacheDirectoryFrom`): its own variable, else a
   * subdirectory of the platform's Coursier cache directory.
   *
   *   - `COURSIER_CACHE` names the download cache itself, the `v1` directory, so it moves neither.
   *   - Coursier uses a set variable as it is, an empty one included. A relative value resolves against the current
   *     directory of whichever program runs Coursier, so it is refused rather than guessed.
   */
  def coursierUnpacked(os: Os, env: String => Option[String]): Either[String, CoursierUnpacked] =
    def located(variable: String, subdirectory: String): Either[String, Path] =
      env(variable) match
        case Some(value) => absolute(variable, value)
        case None        => coursierCacheBase(os, env).map(_.resolve(subdirectory))
    for
      archive <- located("COURSIER_ARCHIVE_CACHE", "arc")
      jvm <- located("COURSIER_JVM_CACHE", "jvm")
    yield CoursierUnpacked(archive, jvm)

  /** The platform's Coursier cache directory, which holds `v1`, `arc` and `jvm` unless a variable moves them. On Linux,
    * Coursier takes any non-empty `XDG_CACHE_HOME` (directories-jvm's `ProjectDirectories`). The Windows directory is
    * the one https://get-coursier.io/docs/cache gives. */
  def coursierCacheBase(os: Os, env: String => Option[String]): Either[String, Path] =
    def home = env("HOME").filter(_.nonEmpty).toRight("HOME is not set").flatMap(absolute("HOME", _))
    os match
      case Os.Mac => home.map(_.resolve("Library/Caches/Coursier"))
      case Os.Windows =>
        env("LOCALAPPDATA").filter(_.nonEmpty).toRight("LOCALAPPDATA is not set")
          .flatMap(absolute("LOCALAPPDATA", _)).map(_.resolve("Coursier").resolve("Cache"))
      case Os.Linux =>
        env("XDG_CACHE_HOME").filter(_.nonEmpty) match
          case Some(value) => absolute("XDG_CACHE_HOME", value).map(_.resolve("coursier"))
          case None        => home.map(_.resolve(".cache/coursier"))

  /** `value` as an absolute path, spelled as given. Normalizing would drop a `..` after a symbolic link as text, where
    * Coursier's file system lookup follows the link first, so the path would name another directory. */
  private[launcher] def absolute(variable: String, value: String): Either[String, Path] =
    parsePath(value).filter(_.isAbsolute).toRight(s"$variable is not an absolute path: '$value'")

  /** Where `cs install` puts what it installs. The macOS spelling contains a space. */
  def coursierInstallDir(os: Os, env: String => Option[String]): Option[Path] =
    env("COURSIER_BIN_DIR").filter(_.nonEmpty).flatMap(parsePath).map(_.normalize()).orElse:
      env("HOME").filter(_.nonEmpty).flatMap(parsePath).map: home =>
        os match
          case Os.Mac => home.resolve("Library/Application Support/Coursier/bin")
          case _      => home.resolve(".local/share/coursier/bin")

  // ---------------------------------------------------------------------------
  // Prerequisites
  // ---------------------------------------------------------------------------

  /**
   * The JDK the command runs on, taken only from JAVA_HOME.
   *
   *   - `java` on PATH is not a second source. It is `/usr/bin/java`, a stub that resolves through JAVA_HOME
   *     or java_home, and so reports the right JVM at the wrong path. Validating the binary establishes nothing about
   *     what it redirects to.
   *   - The answer is one canonical home, never a root holding JDKs. A current Coursier unpacks a JDK into its archive
   *     cache under a URL-derived path, so the enclosing directory is the general `arc` tree. Granting `arc` would
   *     hand the command every archive Coursier ever extracted.
   *   - `canonicalize` resolves symlinks. None means that the path does not exist, which is itself a refusal rather
   *     than a reason to fall back.
   *   - With both sides canonical, the comparison is exact. Canonicalization returns the on-disk spelling on a folding
   *     volume. On a case-sensitive volume, `coursier` and `Coursier` are different directories that folding would
   *     conflate.
   *   - Lying inside `arc` or `jvm` is necessary, not sufficient. A JDK home is what holds `bin/java`.
   *   - `arc`'s own entries, such as `arc/https`, hold many archives, so an `arc` home lies at least two levels down.
   *     Each `jvm` entry is one JDK, and is itself the home unless it holds macOS's `Contents/Home` (Coursier 2.0.16,
   *     `JvmCache.finalDirectory`).
   */
  def resolveJdkHome(
    env: String => Option[String],
    unpacked: CoursierUnpacked,
    canonicalize: Path => Option[Path],
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    env("JAVA_HOME").filter(_.nonEmpty) match
      case None => Left(Refusal.PrereqJvmNotCoursier("JAVA_HOME is not set"))
      case Some(value) =>
        jdkHomeInside(value, unpacked, canonicalize, isExecutableFile).toRight(Refusal.PrereqJvmNotCoursier(value))

  /** The canonical home `value` names, when it is a JDK home inside a directory where Coursier unpacks JDKs. */
  private def jdkHomeInside(
    value: String,
    unpacked: CoursierUnpacked,
    canonicalize: Path => Option[Path],
    isExecutableFile: Path => Boolean,
  ): Option[Path] =
    parsePath(value).flatMap(canonicalize).filter: home =>
      // bin/java must be canonical and still under the home. A symlink out of the home would run a JVM that the
      // profile never granted.
      val java = canonicalize(home.resolve("bin").resolve("java"))
      val inArchive = canonicalize(unpacked.archive)
        .exists(root => home.startsWith(root) && home != root && home.getParent != root)
      val inJvm = canonicalize(unpacked.jvm).exists(root => home.startsWith(root) && home != root)
      (inArchive || inJvm) && java.exists(binary => binary.startsWith(home) && isExecutableFile(binary))

  /**
   * The `sbt` that the command runs, which must be the one `cs install sbt` produced. The assembly passes the `sbt` in
   * the Coursier install directory and never looks on PATH (RunOnHostSandbox.assembled). The candidate is accepted only
   * when it canonicalizes into that directory. A symlink into the directory therefore works, and a symlink pointing
   * anywhere else does not.
   */
  def validateSbtExecutable(
    candidate: Path,
    installDir: Path,
    canonicalize: Path => Option[Path],
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    (canonicalize(candidate), canonicalize(installDir)) match
      case (Some(executable), Some(dir)) if executable.startsWith(dir) && isExecutableFile(executable) =>
        Right(executable)
      case (Some(executable), _) => Left(Refusal.PrereqSbtNotCoursier(executable))
      case _                   => Left(Refusal.PrereqSbtNotCoursier(candidate))

  /**
   * The second half of the cs-installed `sbt`: the script execs an unpacked distribution inside the Coursier archive
   * cache.
   *
   *   - The distribution's path encodes the download URL of whichever sbt Coursier installed. The path is therefore
   *     read out of the script rather than derived.
   *   - The path is read rather than obtained by running the script, because running the script is executing on the
   *     host, unconfined.
   *   - The answer is the longest cache path the script names. A shorter path is a prefix of the real answer, and a
   *     grant on a prefix is wider than it should be.
   *   - A path that escapes the archive cache is refused.
   */
  def sbtDistribution(scriptText: String, archiveCache: Path): Option[Path] =
    val prefix = archiveCache.toString
    val candidates =
      for
        line <- scriptText.linesIterator
        start <- indexesOf(line, prefix)
        raw = line.drop(start).takeWhile(ch => ch != '"' && ch != '\'' && ch != ';' && ch != '\n')
        trimmed = raw.trim
        if trimmed.length > prefix.length
      yield trimmed
    candidates.toSeq.sortBy(-_.length).headOption
      .map(text => Path.of(text).normalize())
      .filter(_.startsWith(archiveCache))

  private def indexesOf(line: String, needle: String): Seq[Int] =
    Iterator
      .unfold(0): from =>
        line.indexOf(needle, from) match
          case -1    => None
          case index => Some((index, index + 1))
      .toSeq

  /**
   * The sbt distribution home to grant, from the distribution's `sbt` that the cs-installed script execs
   * (sbtDistribution names it).
   *
   *   - The distribution's `sbt` is checked as the script itself is: canonical, an executable file, and still inside
   *     the archive cache once symlinks are followed.
   *   - The distribution's layout is checked too: `<home>/bin/sbt`, with the home strictly inside the archive cache.
   *   - The grant is the home, so `arc/bin/sbt` would grant the whole archive cache. The layout check keeps the grant
   *     to one distribution.
   */
  def validateSbtDistribution(
    inner: Path,
    archiveCache: Path,
    canonicalize: Path => Option[Path],
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    (canonicalize(inner), canonicalize(archiveCache)) match
      case (Some(executable), Some(arc)) if isExecutableFile(executable) =>
        val home = Option(executable.getParent).flatMap(bin => Option(bin.getParent))
          .filter(_ => executable.getFileName.toString == "sbt" && executable.getParent.getFileName.toString == "bin")
          .filter(home => home.startsWith(arc) && home != arc)
        home.toRight(Refusal.PrereqSbtNotCoursier(executable))
      case (Some(executable), _) => Left(Refusal.PrereqSbtNotCoursier(executable))
      case _                     => Left(Refusal.PrereqSbtNotCoursier(inner))

  /**
   * mill's bootstrap, which is the workspace's own file rather than an installed command. A global mill is not
   * supported, so the bootstrap's absence is a prerequisite failure, not a reason to look elsewhere.
   */
  def validateMillBootstrap(
    buildDirectory: Path,
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    val bootstrap = buildDirectory.resolve("mill")
    if isExecutableFile(bootstrap) then Right(bootstrap)
    else Left(Refusal.PrereqMillBootstrapMissing)

  /**
   * The directory containing a provisioned mill executable, as the bootstrap computes it:
   * `MILL_FINAL_DOWNLOAD_FOLDER` if set, else `${XDG_CACHE_HOME:-$HOME/.cache}/mill/download`.
   *
   *   - `MILL_USER_CACHE_DIR` is not an input. The script assigns it and never reads it.
   *   - There is no platform branch. The bootstrap spells the fallback the same everywhere, which is why a macOS host
   *     keeps mill's cache under ~/.cache while Coursier's cache is under ~/Library.
   */
  def millDownloadDir(env: String => Option[String]): Option[Path] =
    def fromEnv(name: String) = env(name).filter(_.nonEmpty).flatMap(parsePath).map(_.normalize())
    fromEnv("MILL_FINAL_DOWNLOAD_FOLDER").orElse:
      val base = fromEnv("XDG_CACHE_HOME")
        .orElse(fromEnv("HOME").map(_.resolve(".cache")))
      base.map(_.resolve("mill").resolve("download"))

  /**
   * The directory where the launcher `<v>-jvm` keeps JLine's native library on macOS, as its `JLineNativeLoader`
   * computes it. The launcher loads the library from a subdirectory named after the JLine version, and writes the
   * library there first when it is absent, which a command may not do. The host run that provisions the launcher
   * therefore provisions the library too.
   *
   *   - Mill 0 uses `$HOME/.cache/mill/jline`, whatever `XDG_CACHE_HOME` says (`user.home`, read at 0.12.17 and
   *     0.13.0-M2).
   *   - From 1.0.0-M1 the launcher uses `${XDG_CACHE_HOME:-$HOME/.cache}/mill/jline` (read at 1.0.0-M1, 1.0.6 and
   *     1.1.0-RC1). The command's environment then carries an absolute `XDG_CACHE_HOME` (millJLineXdgCacheHome), so
   *     the command's launcher opens the directory that the host run wrote.
   */
  def millJLineNativeDir(launcherVersion: String, env: String => Option[String]): Option[Path] =
    val home = env("HOME").filter(_.nonEmpty).flatMap(parsePath).map(_.normalize().resolve(".cache"))
    millJLineXdgCacheHome(launcherVersion, env).map(Paths.get(_).normalize()).orElse(home)
      .map(_.resolve("mill").resolve("jline"))

  /**
   * The canonical JLine directory that a command is granted to read, or None when the workspace reaches it.
   *
   *   - The workspace reaches the directory when the canonical directory overlaps the workspace, or when the canonical
   *     path of any ancestor lies inside it. A command could put a link at the next name below such an ancestor
   *     between commands, and the next command's canonical directory would then be wherever the links lead.
   *   - An ancestor that holds the workspace passes: the names below it on the way to the directory are outside the
   *     workspace.
   *   - A cache root gets the same refusal (cacheRootOutsideWorkspace). Without the grant, the launcher fails on
   *     JLine's library.
   */
  def millJLineGrant(dir: Path, workspaceRoot: Path, os: Os, canonicalize: Path => Option[Path]): Option[Path] =
    val workspaceSpellings = SandboxWorkspace.dataVolumeSpellings(os, Seq(workspaceRoot))
    def inside(path: Path) =
      SandboxWorkspace.dataVolumeSpellings(os, Seq(path)).exists(one => workspaceSpellings.exists(one.startsWith))
    val ancestors = Iterator.iterate(dir.getParent)(_.getParent).takeWhile(_ != null)
    if ancestors.flatMap(canonicalize).exists(inside) then None
    else canonicalize(dir).filterNot(SandboxWorkspace.overlapsInAnySpelling(os, _, workspaceRoot))

  /** The `XDG_CACHE_HOME` that a launcher which honors it for JLine's library gets in the command's environment:
    * the host's, when absolute (millJLineNativeDir). */
  def millJLineXdgCacheHome(launcherVersion: String, env: String => Option[String]): Option[String] =
    Option.when(millJLineHonorsXdgCacheHome(launcherVersion))(env("XDG_CACHE_HOME")).flatten
      .filter(value => parsePath(value).exists(_.isAbsolute))

  /** Whether the launcher loads JLine's library at start from under `XDG_CACHE_HOME` (millJLineNativeDir). */
  def millJLineHonorsXdgCacheHome(launcherVersion: String): Boolean =
    launcherVersion match
      case MajorMinor("0", _) => false
      case _                  => millLoadsJLineAtStart(launcherVersion)

  /**
   * Whether a launcher loads JLine's native library at every start, from `MillProcessLauncher`'s static initializer
   * (read at 0.12.15, 1.0.6 and 1.1.0-RC4).
   *
   *   - These launchers are 0.12.15 to 0.12.17, 0.13.0-M2, 1.0.0 to 1.0.6, and the milestones and release candidates of
   *     1.0.0 and 1.1.0. Such a launcher needs millJLineNativeDir.
   *   - Before 0.12.15 the launcher has no loader. From 1.1.0 the launcher loads the library only with a console
   *     (`getNativeTerminalSize`), which a host command lacks.
   *   - A version that does not start with three numbers is not known to load it.
   */
  def millLoadsJLineAtStart(launcherVersion: String): Boolean =
    releasedBefore(launcherVersion, (0, 12, 15)).contains(false) &&
      releasedBefore(launcherVersion, (1, 1, 0)).contains(true) &&
      !MillWithoutJLineLoader.contains(launcherVersion.stripSuffix("-jvm"))

  /** Milestones inside millLoadsJLineAtStart's range whose launcher has no `JLineNativeLoader` (their tagged trees);
    * 0.13.0-M2 has one. */
  private val MillWithoutJLineLoader = Set("0.13.0-M0", "0.13.0-M1")

  /** Whether `version` comes before `release`. A milestone or release candidate (`1.1.0-RC4`) comes before its
    * release, and a `-jvm` suffix is ignored. None for a version that does not start with three numbers. */
  def releasedBefore(version: String, release: (Int, Int, Int)): Option[Boolean] =
    version.stripSuffix("-jvm") match
      case ReleaseAndQualifier(major, minor, patch, qualifier) =>
        (major.toIntOption, minor.toIntOption, patch.toIntOption) match
          case (Some(major), Some(minor), Some(patch)) =>
            val prerelease = Option(qualifier).exists(q => q.startsWith("M") || q.startsWith("RC"))
            Some(Ordering[(Int, Int, Int)].lt((major, minor, patch), release) ||
              (major, minor, patch) == release && prerelease)
          case _ => None
      case _ => None

  private val ReleaseAndQualifier = raw"""(\d+)\.(\d+)\.(\d+)(?:-(.*))?""".r

  /** The first sbt whose server records the options that it was started with, and whose thin client ends a server
    * that recorded an option the client lacks (run-on-host.md, "Under sbt"). */
  val SbtClientRestartsServerSince = (2, 1, 0)

  /** The first mill whose client ends a daemon that was started with other JVM options (run-on-host.md,
    * "Under `mill`"). */
  val MillClientEndsDaemonSince = (1, 1, 0)

  /** The `sbt.version` of a `project/build.properties` text, read as the sbt launcher reads the file. */
  def sbtBuildVersion(buildProperties: String): Option[String] =
    val properties = Properties()
    // A malformed \uXXXX escape anywhere leaves the version unknown.
    try
      properties.load(StringReader(buildProperties))
      Option(properties.getProperty("sbt.version")).map(_.trim).filter(_.nonEmpty)
    catch case _: IllegalArgumentException => None

  /** Whether a terminal's sbt in a build directory can run on the runner's server there: the build's sbt comes before
    * SbtClientRestartsServerSince and is none of its pre-releases that record the marker, or its version cannot be
    * read. A JVM client and an IDE's BSP connection attach
    * under every version (run-on-host.md, "Under sbt"). */
  def sbtServerAdmitsTerminalClient(buildVersion: Option[String]): Boolean =
    !buildVersion.flatMap(releasedBefore(_, SbtClientRestartsServerSince)).contains(false) &&
      !buildVersion.exists(SbtPrereleasesThatRecordMarker)

  /** sbt 2.1.0's milestones and release candidates, whose server records the marker and whose thin client checks it
    * as 2.1.0's do, with the same variables and encoding (`Server.scala`, `NetworkClient.scala`, read at each tag). */
  private val SbtPrereleasesThatRecordMarker =
    Set("2.1.0-M1", "2.1.0-M2", "2.1.0-M3", "2.1.0-RC1", "2.1.0-RC2", "2.1.0-RC3")

  /** Whether a terminal's `./mill` in a build directory can run on the runner's daemon there: the launcher runs a
    * daemon, and comes before MillClientEndsDaemonSince or has a version that cannot be read. */
  def millDaemonAdmitsTerminalClient(launcherVersion: String): Boolean =
    !millRunsWithoutDaemon(launcherVersion) &&
      !releasedBefore(launcherVersion, MillClientEndsDaemonSince).contains(false)

  /**
   * The mill version, read the way the bootstrap reads it, and only *read*.
   *
   *   - The script's own dry-run mode would report the executable's path exactly. Running the workspace's script,
   *     however, is executing agent-authored shell on the host, which is what the sandbox exists to prevent.
   *   - The fallback is the assignment at the top of the script, which mill documents as the recommended way to manage
   *     the version (`./mill updateMillScripts`).
   *   - The script also honours `MILL_VERSION` and `DEFAULT_MILL_VERSION` from its environment, and this method
   *     deliberately does not. The command's environment is a closed set (RunOnHostSandbox.commandEnvironment): it
   *     holds neither variable from the user's environment, and sets `MILL_VERSION` to the launcher of the version that
   *     this method returns. Reading the user's variables here would grant an executable that the script then does not
   *     run.
   */
  def millVersion(
    buildDirectory: Path,
    readLines: Path => Option[Seq[String]],
  ): Either[Refusal, String] =
    // The script's `elif` chain:
    //
    // - The first file that *exists* decides, and what it yields is the answer even when empty. There is no
    //   fall-through to the next file.
    // - A version file gives its first line as is.
    // - A marker file gives every matching line, trimmed. Two markers therefore give a value with a newline in it,
    //   which is no version.
    def lines(name: String): Option[Seq[String]] = readLines(buildDirectory.resolve(name))
    def versionFile(name: String): Option[Option[String]] = lines(name).map(_.headOption)
    def markerFile(name: String, marker: String => Boolean): Option[Option[String]] =
      lines(name).map(all => Some(all.filter(marker).map(trimValue).mkString("\n")))
    // Read only when the files before it in the chain are absent, as the script reads it.
    lazy val buildScript = Seq("build.mill", "build.mill.scala", "build.sc").find(name => lines(name).isDefined)

    def scriptDefault: Option[String] =
      lines("mill").flatMap(_.collectFirst { case DefaultAssignment(version) => version })

    val found: Option[String] =
      versionFile(".mill-version")
        .orElse(versionFile(".config/mill-version"))
        .orElse(markerFile("build.mill.yaml", _.contains("mill-version:")))
        .orElse(buildScript.flatMap(markerFile(_, ScriptMarker.matches)))
        .flatten
        .filter(_.nonEmpty)
        .orElse(scriptDefault)
    found.filter(plausibleVersion) match
      case Some(version) => Right(version)
      case None          => Left(Refusal.PrereqMillVersionUnset)

  /**
   * The launcher that the supervisor runs for the version that the build directory names: the JVM launcher, `<v>-jvm`
   * as the bootstrap spells it. A version `<v>` with no suffix and a version `<v>-jvm` give the same launcher.
   *
   *   - The bootstrap would run the native image for `<v>`, and that image cannot be the launch's client.
   *   - The native image ignores `_JAVA_OPTIONS`, which set the command's proxy, trust store and `preferIPv4Stack`
   *     properties (run-on-host-internals.md, "`mill`").
   *   - A version `<v>-native` asks for that one launcher by name, and is refused.
   */
  def millLauncherVersion(version: String): Either[Refusal, String] =
    if version.endsWith("-native") then Left(Refusal.PrereqMillNativeLauncher(version))
    else if version.endsWith("-jvm") then Right(version)
    else Right(version + "-jvm")

  /** The JVM a build directory's `mill-jvm-version` selects. */
  enum MillJvm:
    /** `system`: `java` from the PATH that the supervisor sets, which is the JDK that `JAVA_HOME` names. */
    case System
    /** A Coursier JVM id, such as `temurin:25`: the JDK that a host run provisioned (millRecordedJdk). */
    case Id(id: String)
    /** Unset: the id built into mill's launcher, which the supervisor does not read. The JDK is the one a host run
      * provisioned for that id (millRecordedJdk), under the launchers that millUnsetJvmAccepted admits. */
    case Unset

  /**
   * `mill-jvm-version` must be `system`, one JVM id, or unset. mill resolves an id through Coursier's index into a JDK
   * it downloads, which a command may not do. The JDK is therefore the one a host run provisioned (millRecordedJdk).
   *
   * The value is read as mill reads it (`MillProcessLauncher.loadMillConfig`, `mill.constants.Util.
   * readBuildHeader`):
   *
   *   - `.mill-jvm-version`, else `.config/mill-jvm-version`. The value is the first line that is not blank or a `#`
   *     comment, compared as written, so `" system "` is not `system`.
   *   - Otherwise, the header of the first root build file that exists: `build.mill.yaml`, where the whole file is
   *     YAML, then `build.mill`, where only the initial run of `//| ` lines counts. The key there is a top-level YAML
   *     key.
   *   - The first source that exists is authoritative. When it holds no value, or no source exists, the version is
   *     unset.
   *   - A value that is neither `system` nor an id is a refusal.
   *
   * A key in a spelling that this method does not recognize, such as `"mill-jvm-version": system`, reads as unset
   * here while mill reads its value.
   *
   *   - Nothing more is granted for such a key than for an id, since the grant under either is the JDK that the
   *     java-home file records.
   *   - A `system` so spelled is refused, because no host run records a JDK for it.
   *   - An id so spelled runs as an unset version does: the id is not compared with the java-home file's key.
   */
  def millJvm(
    buildDirectory: Path,
    readLines: Path => Option[Seq[String]],
  ): Either[Refusal, MillJvm] =
    def lines(name: String): Option[Seq[String]] = readLines(buildDirectory.resolve(name))
    // This method does not interpolate environment variables, though mill's reader does. A value that needs the
    // environment to become `system` is not literally `system`, and refusing it fails closed.
    def optsFile(name: String): Option[Option[String]] =
      lines(name).map(_.find(line => line.trim.nonEmpty && !line.trim.startsWith("#")))
    // A recognizer, not a YAML parser. The only question is "is this exactly `system` or one id?", so the accepted
    // spellings are enumerated: plain or quoted, with an optional comment after whitespace, as YAML requires. Every
    // other value, `system#x` and an unmatched quote included, is returned as found and refused below. Refusing a valid
    // spelling fails closed, and a parser that guessed would fail open.
    def topLevel(all: Seq[String]): Option[String] =
      // mill parses one YAML document. A `---` or `...` marker starts a part that mill never reads, and a key there
      // would be recognized here and ignored by mill. Such a file is refused, and the refusal is the value.
      if all.exists(line => DocumentMarker.matches(line)) then Some("multi-document YAML")
      else all.collect { case TopLevelJvmKey(value) => value } match
        case Seq()      => None
        case Seq(ScalarSpelling(plain, double, single)) => Option(plain).orElse(Option(double)).orElse(Option(single))
        case Seq(value) => Some(value.trim)
        // Which key mill's parsed map keeps depends on its parser, so two keys never count as `system`.
        case _ => Some("duplicate mill-jvm-version keys")
    // The //| lines as readBuildHeader takes them:
    //
    // - A bare `//|` is an empty line, and `//| ...` is data.
    // - Anything else starting with `//|` is an error.
    // - A `//|` line after the initial run is an error too, because readBuildHeader scans the whole file.
    // - An error there is a refusal here, returned as the value.
    def header(name: String): Option[Option[String]] =
      lines(name).map: all =>
        val run = if name.endsWith(".yaml") then Right(all)
          else
            val (initial, rest) = all.span(_.startsWith("//|"))
            if initial.exists(line => line != "//|" && !line.startsWith("//| ")) then Left("malformed //| header")
            else if rest.exists(_.startsWith("//|")) then Left("stray //| line after the header")
            else Right(initial.map(line => if line == "//|" then "" else line.drop(4)))
        run.fold(reason => Some(reason), topLevel)
    val found: Option[String] =
      optsFile(".mill-jvm-version")
        .orElse(optsFile(".config/mill-jvm-version"))
        .orElse(header("build.mill.yaml"))
        .orElse(header("build.mill"))
        .flatten
    found match
      case None                           => Right(MillJvm.Unset)
      case Some("system")                 => Right(MillJvm.System)
      case Some(id) if JvmId.matches(id) => Right(MillJvm.Id(id))
      case Some(other)                    => Left(Refusal.PrereqMillJvmUnreadable(other))

  /** The major and minor version of the first mill whose launcher resolves an unset `mill-jvm-version` as it resolves
    * an id (millUnsetJvmAccepted). */
  private val MillResolvesUnsetJvmSince = (1, 1)

  private val MajorMinor = raw"""(\d+)\.(\d+)(?:\D.*)?""".r

  /**
   * Accepts an unset `mill-jvm-version` under a launcher that resolves it as it resolves an id, to the id built into
   * the launcher. The grant is then millRecordedJdk's. An earlier launcher, and a launcher whose version does not
   * start with two numbers, is refused. run-on-host-internals.md, "An unset `mill-jvm-version`", says what each
   * launcher does.
   */
  def millUnsetJvmAccepted(jvm: MillJvm, launcherVersion: String): Either[Refusal, Unit] =
    def resolvesUnsetAsAnId = launcherVersion match
      case MajorMinor(major, minor) =>
        major.toIntOption.zip(minor.toIntOption).exists(Ordering[(Int, Int)].gteq(_, MillResolvesUnsetJvmSince))
      case _ => false
    if jvm == MillJvm.Unset && !resolvesUnsetAsAnId then Left(Refusal.PrereqMillJvmUnset(launcherVersion))
    else Right(())

  /** The major and minor version of the first mill whose daemon reads each launcher's start time
    * (millRunsWithoutDaemon). The reader is `LauncherOutFilesRecordStore`, present from 1.2.0-RC1 and absent from
    * 1.1.10. */
  val MillDaemonReadsLauncherSince = (1, 2)

  /**
   * Whether a mill command runs its build without the runner's daemon, with `--no-daemon`.
   *
   *   - The build runs without a daemon under a launcher whose daemon reads each launcher's start time with
   *     `ProcessHandle.info()`.
   *   - That call throws when the profile refuses `kern.procargs2.<pid>` (doc/upstream-issues.md,
   *     openjdk/jdk). The daemon's profile cannot name a launcher's pid, which is unknown when the daemon starts.
   *   - Without a daemon, the build runs as the launcher's child, inside the launcher's own sandbox, where the read is
   *     allowed.
   *   - A version that does not start with two numbers keeps the daemon.
   */
  def millRunsWithoutDaemon(launcherVersion: String): Boolean = launcherVersion match
    case MajorMinor(major, minor) =>
      major.toIntOption.zip(minor.toIntOption).exists(Ordering[(Int, Int)].gteq(_, MillDaemonReadsLauncherSince))
    case _ => false

  /** `---` or `...` at line start, bare or followed by whitespace and anything. Both markers start a part of the file
    * that mill's single-document parse never reads. */
  private val DocumentMarker = raw"""(?:---|\.\.\.)(?:\s.*)?""".r

  /** The colon must be followed by whitespace or end the line. YAML's `key:value` is one scalar, not a mapping, and
    * mill would not see the key. */
  private val TopLevelJvmKey = raw"""mill-jvm-version:((?:\s.*)?)""".r
  /** One scalar of the id's characters, plain or in either quote, then an optional comment. */
  private val ScalarSpelling =
    raw"""\s*(?:([A-Za-z0-9.:+_-]+)|"([A-Za-z0-9.:+_-]+)"|'([A-Za-z0-9.:+_-]+)')(?:\s+#.*)?\s*""".r

  /** A Coursier JVM id as `mill-jvm-version` takes one: a version, or a name, a colon and a version. The id must start
    * with a letter, since a plain scalar of digits and dots is a number to YAML, and what mill makes of a number
    * depends on its parser. */
  private val JvmId = raw"""[A-Za-z][A-Za-z0-9.+_-]*(?::[A-Za-z0-9.+_-]+)?""".r

  /**
   * Where mill's launcher caches, under the build directory, the daemon's classpath and the JDK home that it resolved
   * for a `mill-jvm-version` other than `system`. The launcher reuses either file while its key matches and every path
   * it names exists.
   */
  enum MillLauncherCache(val classpathFile: String, val javaHomeFile: String):
    /** 1.0.0-M1 through 1.1.0-RC4: one quoted string per line, the key first, each string escaped as JSON escapes it
      * (`MillProcessLauncher.cachedComputedValue0`, `Escaping`, 1.0.6). The JDK home's key is the `mill-jvm-version`
      * id, followed from 1.1.0-RC1 by `:<index version>` when the build sets one. Each file is `<prefix>resolve-runner`
      * and `<prefix>java-home`: the prefix is `out/mill-` through 1.0.0-RC2 and `out/mill-launcher/` from 1.0.0-RC3
      * (read at 1.0.0-M1, RC1, RC2 and RC3). */
    case Lines(prefix: String) extends MillLauncherCache(s"${prefix}resolve-runner", s"${prefix}java-home")
    /** From 1.1.0: a JSON pair, the key then the value (`CoursierClient.cached`, 1.1.10). The JDK home's key is
      * `<id>:<index version>:<repositories>`. */
    case Json
        extends MillLauncherCache("out/mill-daemon/cache/mill-daemon-classpath", "out/mill-daemon/cache/java-home")

  /** The cache layout of the launcher `<v>-jvm`, or None for a launcher that caches neither: Mill 0 (read at 0.12.17
    * and 0.13.0-M0). A version that cannot be read gets the 1.1.0 layout. */
  def millLauncherCache(launcherVersion: String): Option[MillLauncherCache] =
    launcherVersion match
      case MajorMinor("0", _) => None
      case _ if MillCacheInOut(launcherVersion.stripSuffix("-jvm")) => Some(MillLauncherCache.Lines("out/mill-"))
      case _ if releasedBefore(launcherVersion, (1, 1, 0)).contains(true) =>
        Some(MillLauncherCache.Lines("out/mill-launcher/"))
      case _ => Some(MillLauncherCache.Json)

  /** The Mill 1 releases that keep their launcher cache directly in `out/` (MillLauncherCache.Lines). */
  private val MillCacheInOut = Set("1.0.0-M1", "1.0.0-RC1", "1.0.0-RC2")

  /** One quoted line of the `Lines` layout, decoded: Mill's `Escaping` writes a JSON string literal, non-ASCII as
    * `\uXXXX`. None for any other text. */
  def millQuotedString(line: String): Option[String] =
    JsonText.parse(line).toOption.collect { case JsonText.Json.Str(value) if line.startsWith("\"") => value }

  /** The lock that each Mill command takes on the build directory's `out/` for its build. The lock is a file lock,
    * whoever runs the build, daemon or not (`SharedOutLockManager`, `MillNoDaemonMain`, 1.3.0). */
  val MillOutLockFile = "out/mill-out-lock"

  /** The file's whole text under `MillLauncherCache.Json`: a JSON pair of strings without escapes, the key then the
    * home. mill writes no escape for the paths this pattern accepts, and a refused escape fails closed. */
  private val RecordedJavaHome = raw"""\["([^"\\]*)","([^"\\]*)"\]""".r
  /** The file's whole text under `MillLauncherCache.Lines`: two quoted lines, the key then the home. */
  private val RecordedJavaHomeLines = raw"""("[^\n]*")\n("[^\n]*")""".r

  /**
   * The JDK that the daemon runs on under a `mill-jvm-version` that names an id or is unset: the home that mill's
   * launcher recorded in its `MillLauncherCache.javaHomeFile` when a host run resolved the id. The home is accepted
   * when it passes the checks that `JAVA_HOME` passes (resolveJdkHome).
   *
   *   - `id` is the JVM id that `mill-jvm-version` names, or None when unset.
   *   - `recorded` is that file's text, or None when absent.
   *
   * Mill uses the recorded home while the file's key matches and the home is a directory. Otherwise mill resolves the
   * id again, fetching the index and the JDK (measured, src/probe/MillJvmId.scala). From 1.1.0 the key is
   * `<id>:<index version>:<repositories>`; before 1.1.0, the id, then `:<index version>` from 1.1.0-RC1 when set.
   *
   *   - A file recording another id than `id` is therefore refused here as not provisioned.
   *   - None of the other parts of a 1.1.0 key is compared. The index version is mill's own default unless the build
   *     sets one, the repositories are a YAML list, and the id of an unset version is built into the launcher. A file
   *     that mill itself rejects on those parts fails the command at mill's fetch.
   *
   * Mill runs whatever directory the file names (the same probe), and a command can write the file. Only the checks
   * here therefore ensure that the grant is a JDK the user provisioned.
   */
  def millRecordedJdk(
    id: Option[String],
    launcherVersion: String,
    recorded: Option[String],
    unpacked: CoursierUnpacked,
    canonicalize: Path => Option[Path],
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    // The 1.1.0 milestones and release candidates append `:<index version>` when the build sets one (read at
    // 1.1.0-RC1 and RC4). A release before them compares the whole key with the id, and resolves again otherwise.
    val indexed = launcherVersion.stripSuffix("-jvm").startsWith("1.1.0-")
    val recordedHome = millLauncherCache(launcherVersion) match
      case Some(MillLauncherCache.Lines(_)) =>
        recorded
          .collect { case RecordedJavaHomeLines(key, home) => millQuotedString(key).zip(millQuotedString(home)) }
          .flatten
          .collect:
            case (key, home) if id.forall(jvmId => key == jvmId || indexed && key.startsWith(s"$jvmId:")) => home
      case Some(MillLauncherCache.Json) =>
        recorded.collect { case RecordedJavaHome(key, home) if id.forall(jvmId => key.startsWith(s"$jvmId:")) => home }
      case None => None
    recordedHome match
      case Some(home) =>
        Some(home).filter(_.startsWith("/")).flatMap(jdkHomeInside(_, unpacked, canonicalize, isExecutableFile))
          .toRight(Refusal.PrereqMillJdkNotCoursier(id, launcherVersion, unpacked))
      case None => Left(Refusal.PrereqMillJdkMissing(id, launcherVersion))

  /** The JVM launcher's file, provisioned, present and executable, or a refusal naming the host command that
    * provisions it.
    *
    *   - The file is `<download folder>/<v>` for the launcher version `<v>-jvm`, as the bootstrap derives it.
    *   - The bootstrap's `case "$MILL_VERSION"` block strips the suffix and applies no platform suffix. */
  def millExecutable(
    downloadDir: Path,
    launcherVersion: String,
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    val executable = downloadDir.resolve(launcherVersion.stripSuffix("-jvm"))
    if isExecutableFile(executable) then Right(executable)
    else Left(Refusal.PrereqMillExecutableMissing(launcherVersion, downloadDir))

  /**
   * The inputs whose change makes Mill's launcher restart the daemon (`ServerLauncher.DaemonConfig`, 1.1.10).
   *
   *   - The inputs are the launcher's version, the resolved JVM, `mill-jvm-opts` and `mill-repositories`.
   *   - Each of the last three comes from the source that `MillProcessLauncher.loadMillConfig` selects: `.<key>`, else
   *     `.config/<key>`, else the header of the first root build file. That file is `build.mill.yaml`, whose whole
   *     text counts, then `build.mill`, whose `//|` lines count.
   *   - The launcher's other inputs, `JAVA_OPTS` and `JDK_JAVA_OPTIONS`, stay fixed for the launch: `JAVA_OPTS` is a
   *     forwarded value, if any, and the runner's marker (RunOnHostSandbox.millJavaOpts), and `JDK_JAVA_OPTIONS`
   *     requires explicit forwarding.
   *   - The runner compares this value before each command, and replaces the daemon when it differs, so that the
   *     client never meets the mismatch itself. Mill's launcher would end the daemon and start a replacement from the
   *     client's own profile, which cannot bind, and the command would fail.
   *
   * The value holds the sources' text, not their parsed values, and the whole header.
   *
   *   - Mill parses the header as YAML, where a key has more spellings than a recognizer can enumerate. Any header edit
   *     therefore restarts the daemon, so that no key edit goes unnoticed. An unneeded restart is the cheaper error,
   *     since an edit to `build.mill.yaml` changes the build anyway.
   *   - Each source is named with its text. An empty file, which Mill selects like any other, then differs from an
   *     absent one, and one file's lines never read as another's.
   *   - The version is read as the bootstrap reads it (millVersion), and the JVM version as Mill reads it.
   *   - `javaHome` is the text of the launcher's `MillLauncherCache.javaHomeFile`, included for a `mill-jvm-version`
   *     that names an id or is unset, and not for `system`. The text names the JDK that the daemon runs on and
   *     that its profile grants, so a daemon started from another text is replaced.
   */
  def millDaemonConfig(
    buildDirectory: Path, readLines: Path => Option[Seq[String]], javaHome: Option[String] = None,
  ): String =
    def lines(name: String): Option[Seq[String]] = readLines(buildDirectory.resolve(name))
    def named(name: String, content: Option[Seq[String]]): Option[Seq[String]] = content.map(s"$name:" +: _)
    val header: Seq[String] =
      named("build.mill.yaml", lines("build.mill.yaml"))
        .orElse(named("build.mill", lines("build.mill").map(_.takeWhile(_.startsWith("//|")))))
        .getOrElse(Seq("no header"))
    def selected(key: String): Seq[String] =
      named(s".$key", lines(s".$key")).orElse(named(s".config/$key", lines(s".config/$key")))
        .getOrElse(Seq(s"$key from the header"))
    val version = millVersion(buildDirectory, readLines).fold(_ => "", identity)
    val recordedHome = millJvm(buildDirectory, readLines) match
      case Right(MillJvm.Id(_) | MillJvm.Unset)     => Seq("recorded java-home:", javaHome.getOrElse("absent"))
      case _                                        => Seq.empty
    (version +: (Seq("mill-jvm-version", "mill-jvm-opts", "mill-repositories").flatMap(selected) ++ header
      ++ recordedHome)).mkString("\n")

  /** `DEFAULT_MILL_VERSION="1.1.8"` as the bootstrap spells it, inside its `if [ -z … ]` guard. */
  private val DefaultAssignment = raw""".*\bDEFAULT_MILL_VERSION="([^"]+)".*""".r

  /** The bootstrap's `grep -E "//\\|.*mill-version"`: the marker, then the key, in that order. */
  private val ScriptMarker = raw".*//\|.*mill-version.*".r

  /** The bootstrap's own trim: everything past the last colon, with comments and quotes removed. */
  private def trimValue(line: String): String =
    val afterColon = line.lastIndexOf(':') match
      case -1    => line
      case index => line.substring(index + 1)
    afterColon.takeWhile(_ != '#').filter(ch => ch != '\'' && ch != '"').trim

  /** A version names a directory entry, so anything with a separator or space is not a version. */
  private def plausibleVersion(value: String): Boolean =
    value.nonEmpty && !value.exists(ch => ch == '/' || ch == '\\' || ch.isWhitespace)

  /**
   * The wrapper's distribution as Gradle's wrapper takes it (9.8.2: `WrapperExecutor`,
   * `WrapperDistributionUrlConverter`, `GradleWrapperMain`).
   *
   *   - The properties are loaded as `java.util.Properties` loads them, so `https\://` and `https://` are one URL.
   *   - `distributionUrl` is required.
   *   - A URL without a scheme is a file relative to the properties file's directory.
   *   - `distributionBase` and `distributionPath` must be the wrapper's defaults, `GRADLE_USER_HOME` and
   *     `wrapper/dists`. `PROJECT` as the base puts the distribution in the workspace, where the command writes, and
   *     the user provisions the executable that the profile grants (run-on-host.md, "Program prerequisites").
   *   - `systemProp.gradle.user.home` in the build directory's `gradle.properties` moves the wrapper's home the same
   *     way, and is refused too.
   *   - A refusal quotes a value only once the value is printable ASCII, so a refusal never quotes a control
   *     character.
   */
  def gradleDistributionUrl(
    propertiesText: String,
    propertiesDir: Path,
    projectPropertiesText: Option[String],
  ): Either[Refusal, URI] =
    def unreadable(reason: String) = Left(Refusal.PrereqGradleWrapperUnreadable(reason))
    def load(name: String, text: String): Either[Refusal, Properties] =
      val properties = Properties()
      try
        properties.load(StringReader(text))
        Right(properties)
      catch case ex: IllegalArgumentException => unreadable(s"$name is malformed: ${ex.getMessage}")
    def setting(properties: Properties, key: String, default: String): Either[Refusal, String] =
      val value = Option(properties.getProperty(key)).getOrElse(default)
      if isPrintableAscii(value) then Right(value) else unreadable(s"$key contains a character outside printable ASCII")
    def defaultOnly(properties: Properties, key: String, default: String): Either[Refusal, Unit] =
      setting(properties, key, default).flatMap: value =>
        if value == default then Right(())
        else unreadable(s"$key is '$value'; only the wrapper's default, $default, is supported")
    for
      properties <- load("gradle/wrapper/gradle-wrapper.properties", propertiesText)
      project <- load("gradle.properties", projectPropertiesText.getOrElse(""))
      _ <- defaultOnly(properties, "distributionBase", "GRADLE_USER_HOME")
      _ <- defaultOnly(properties, "distributionPath", "wrapper/dists")
      _ <-
        if project.getProperty("systemProp.gradle.user.home") == null then Right(())
        else unreadable("gradle.properties sets systemProp.gradle.user.home, which moves the wrapper's distributions")
      raw <- Option(properties.getProperty("distributionUrl"))
        .toRight(Refusal.PrereqGradleWrapperUnreadable(
          "no distributionUrl in gradle/wrapper/gradle-wrapper.properties",
        ))
      url <-
        if isPrintableAscii(raw) then Right(raw)
        else unreadable("distributionUrl contains a character outside printable ASCII")
      parsed <-
        try Right(URI(url))
        catch case ex: URISyntaxException => unreadable(s"distributionUrl '$url' is not a URI: ${ex.getReason}")
      uri =
        if parsed.getScheme == null then java.io.File(propertiesDir.toFile, parsed.getSchemeSpecificPart).toURI
        else parsed
      _ <-
        if uri.isOpaque || uri.getPath == null || uri.getPath.drop(uri.getPath.lastIndexOf('/') + 1).isEmpty
        then unreadable(s"distributionUrl '$url' names no file")
        else Right(())
    yield uri

  /** The wrapper's home as `GradleUserHomeLookup` takes it: `GRADLE_USER_HOME`, else `~/.gradle`. A
    * `-Dgradle.user.home` in the launching shell's `GRADLE_OPTS` or `JAVA_OPTS` is not read, just as only
    * `MAVEN_USER_HOME` is read for Maven. The refusal then names the directory derived here. */
  def gradleUserHome(env: String => Option[String]): Option[Path] =
    def fromEnv(name: String) = env(name).filter(_.nonEmpty).flatMap(parsePath).map(_.normalize())
    fromEnv("GRADLE_USER_HOME").orElse(fromEnv("HOME").map(_.resolve(".gradle")))

  /**
   * The distribution's directory as `PathAssembler` computes it under `<user home>/wrapper/dists`: the URL's file
   * name without its extension, then the MD5 of the URL as a base-36 number. The URL is stripped of its user
   * information first (`Download.safeUri`). Gradle's home is the one directory inside.
   */
  def gradleDistributionDir(userHome: Path, distribution: URI): Path =
    val path = distribution.getPath
    val fileName = path.drop(path.lastIndexOf('/') + 1)
    val name = fileName.lastIndexOf('.') match
      case -1    => fileName
      case index => fileName.take(index)
    val safe = URI(
      distribution.getScheme, null, distribution.getHost, distribution.getPort, distribution.getPath,
      distribution.getQuery, distribution.getFragment,
    )
    val digest = MessageDigest.getInstance("MD5").digest(safe.toASCIIString.getBytes(UTF_8))
    userHome.resolve("wrapper").resolve("dists").resolve(name).resolve(BigInteger(1, digest).toString(36))

  /** Gradle's home inside that directory, provisioned, or a refusal naming what `./gradlew` would fix. The home is the
    * one directory there, as `Install.verifyDistributionRoot` requires, with `bin/gradle` present and executable. */
  def gradleDistributionHome(
    distributionDir: Path,
    distribution: URI,
    directories: Path => Seq[Path],
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    directories(distributionDir) match
      case Seq(home) if isExecutableFile(home.resolve("bin").resolve("gradle")) => Right(home)
      case _ => Left(Refusal.PrereqGradleDistributionMissing(distribution.toString, distributionDir))

  /** Maven's wrapper, the workspace's own `mvnw`, under the rule that mill's bootstrap follows (run-on-host.md,
    * "Maven"). A `mvn` from PATH is not a fallback. */
  def validateMvnWrapper(workspaceRoot: Path, isExecutableFile: Path => Boolean): Either[Refusal, Path] =
    val wrapper = workspaceRoot.resolve("mvnw")
    if isExecutableFile(wrapper) then Right(wrapper) else Left(Refusal.PrereqMvnWrapperMissing)

  /** How the workspace's `mvnw` reads `maven-wrapper.properties` and applies `MVNW_REPOURL` (mvnDistributionUrl). */
  enum MvnWrapperReading:
    case Before34, From34

  private val MvnWrapperVersionLine =
    raw"# Apache Maven Wrapper startup batch script, version (\d{1,9})\.(\d{1,9})\b.*".r

  /**
   * Accepts only a script that computes the distribution directory in shell, recognized by its `hash_string` function,
   * and says how that script reads its settings. run-on-host-internals.md, "Maven", says which wrappers have such a
   * script and why the others are refused.
   *
   *   - The script that runs decides, not the `distributionType` and `wrapperVersion` that the wrapper plugin recorded
   *     beside it.
   *   - A version after 3.4.0, the latest release read, is taken to read its settings as 3.4.0 does. A script without
   *     its version line is taken for one before 3.4.0.
   */
  def validateMvnWrapperScript(scriptLines: Seq[String]): Either[Refusal, MvnWrapperReading] =
    if !scriptLines.exists(_.startsWith("hash_string()")) then Left(Refusal.PrereqMvnWrapperNotOnlyScript)
    else
      val version = scriptLines.collectFirst { case MvnWrapperVersionLine(major, minor) => (major.toInt, minor.toInt) }
      Right(
        if version.exists((major, minor) => major > 3 || major == 3 && minor >= 4) then MvnWrapperReading.From34
        else MvnWrapperReading.Before34,
      )

  /**
   * The distribution URL as the script takes it. The scripts read are those of Maven Wrapper 3.3.2 to 3.4.0. The
   * scripts of 3.2.0 to 3.3.1 keep the whitespace in the value, which this function removes.
   *
   *   - The URL is `distributionUrl` from `.mvn/wrapper/maven-wrapper.properties`, read as
   *     `while IFS="=" read -r key value` reads it:
   *     - A line is what a newline terminates, so a last line without a newline ends the loop unread.
   *     - The key is everything before the line's first `=`, and the value is everything after. A line without `=`
   *       is a key with an empty value.
   *     - The last matching line wins.
   *     - `tr -d '[:space:]'` removes the six ASCII whitespace characters from the value, also inside it.
   *     - From 3.4.0, `sed` then replaces each backslash and the character after it with that character, as in
   *       `https\://`. The key loses its whitespace and backslashes the same way. An earlier script matches the key
   *       exactly.
   *   - Then `MVNW_REPOURL`, when set, replaces everything up to and including the first `/org/apache/maven/`. That
   *     replacement is the documented mirror override, applied before hashing.
   *     - An earlier script puts the mirror before a value without that path too. From 3.4.0, such a value stays as it
   *       is, and so does a file path.
   *   - From 3.4.0, a value that is neither a URL nor an absolute path names a file relative to `.mvn/wrapper/`. The
   *     value is refused, because the script hashes the absolute path that `pwd` prints. That path keeps any symlink
   *     through which the user entered the workspace, and the supervisor cannot know it.
   *   - The script requires a name that ends in `-bin.zip`, and from 3.4.0 in `.zip`.
   *   - A name that makes `..` the distribution's directory name is refused, because the directory would lie outside
   *     `wrapper/dists/`.
   *   - A `maven-mvnd-*` distribution is refused, because mvnd is a daemon.
   *   - The value and the effective URL must be printable ASCII. The shell hashes bytes and Java hashes chars, and
   *     only ASCII keeps the two the same.
   *   - A non-ASCII value is refused before `tr`'s removal, whose character class the locale may widen.
   */
  def mvnDistributionUrl(
    propertiesText: String,
    repoUrl: Option[String],
    reading: MvnWrapperReading,
  ): Either[Refusal, String] =
    val from34 = reading == MvnWrapperReading.From34
    val cSpace = Set(' ', '\t', '\n', '\u000b', '\f', '\r')
    def trimmed(text: String) =
      val spaceless = text.filterNot(cSpace)
      if from34 then raw"\\(.)".r.replaceAllIn(spaceless, found => Regex.quoteReplacement(found.group(1)))
      else spaceless
    def keyOf(line: String) =
      val key = line.takeWhile(_ != '=')
      if from34 then trimmed(key) else key
    val found = propertiesText.split("\n", -1).dropRight(1).toSeq.collect:
      case line if keyOf(line) == "distributionUrl" => line.dropWhile(_ != '=').drop(1)
    val pattern = "/org/apache/maven/"
    def noUrl = Left(Refusal.PrereqMvnWrapperUnreadable("no distributionUrl in .mvn/wrapper/maven-wrapper.properties"))
    // A refusal quotes a URL only once the URL is printable ASCII, so a refusal never quotes a control character.
    found.lastOption match
      case None => noUrl
      case Some(raw) if !isPrintableAscii(raw.filterNot(cSpace)) =>
        Left(Refusal.PrereqMvnWrapperUnreadable("distributionUrl contains a character outside printable ASCII"))
      case Some(raw) =>
        val url = trimmed(raw)
        val isUrl = url.contains("://") || url.startsWith("file:")
        val mirrored = !from34 || isUrl && url.contains(pattern)
        val effective = repoUrl.filter(repo => repo.nonEmpty && mirrored).fold(url): repo =>
          repo + pattern + (url.indexOf(pattern) match
            case -1    => url
            case index => url.drop(index + pattern.length))
        val suffix = if from34 then ".zip" else "-bin.zip"
        if url.isEmpty then noUrl
        else if !isPrintableAscii(effective) then
          Left(Refusal.PrereqMvnWrapperUnreadable("MVNW_REPOURL contains a character outside printable ASCII"))
        else if url.drop(url.lastIndexOf('/') + 1).startsWith("maven-mvnd-") then
          Left(Refusal.PrereqMvnDistributionIsMvnd(url))
        else if from34 && !isUrl && !url.startsWith("/") then
          Left(Refusal.PrereqMvnWrapperUnreadable(
            s"distributionUrl '$url' is a relative path; make it a URL or an absolute path",
          ))
        else if !effective.endsWith(suffix) then
          Left(Refusal.PrereqMvnWrapperUnreadable(
            s"distributionUrl '$effective' does not end in $suffix, which the script requires",
          ))
        else if mvnDistributionName(effective) == ".." then
          Left(Refusal.PrereqMvnWrapperUnreadable(
            s"distributionUrl '$effective' names a directory outside wrapper/dists/; point it at an " +
              "apache-maven-<version>-bin.zip URL",
          ))
        else Right(effective)

  /** The wrapper's base directory as the script takes it from Maven Wrapper 3.3.2: `MAVEN_USER_HOME`, else `~/.m2`.
    * The scripts of 3.2.0 to 3.3.1 ignore `MAVEN_USER_HOME`. */
  def mvnUserHome(env: String => Option[String]): Option[Path] =
    def fromEnv(name: String) = env(name).filter(_.nonEmpty).flatMap(parsePath).map(_.normalize())
    fromEnv("MAVEN_USER_HOME").orElse(fromEnv("HOME").map(_.resolve(".m2")))

  /**
   * The distribution's directory as the script computes it under `<user home>/wrapper/dists`: the distribution's
   * name, then the URL's `String.hashCode` in hex. The script's `hash_string` is that function over bytes. Maven's
   * `bin/` is directly inside.
   */
  def mvnDistributionDir(userHome: Path, distributionUrl: String): Path =
    userHome.resolve("wrapper").resolve("dists").resolve(mvnDistributionName(distributionUrl))
      .resolve(Integer.toHexString(distributionUrl.hashCode))

  /** The URL's file name without its extension and without the trailing `-bin`. */
  private def mvnDistributionName(distributionUrl: String): String =
    val fileName = distributionUrl.drop(distributionUrl.lastIndexOf('/') + 1)
    fileName.take(fileName.lastIndexOf('.')).stripSuffix("-bin")

  /** That directory, provisioned with `bin/mvn` present and executable, or a refusal naming what `./mvnw` would
    * fix. */
  def mvnDistributionHome(
    derived: Path,
    distributionUrl: String,
    isExecutableFile: Path => Boolean,
  ): Either[Refusal, Path] =
    if isExecutableFile(derived.resolve("bin").resolve("mvn")) then Right(derived)
    else Left(Refusal.PrereqMvnDistributionMissing(distributionUrl, derived))

  // ---------------------------------------------------------------------------
  // The command's temporary directory
  // ---------------------------------------------------------------------------

  /**
   * How long SESSION_TMP may be.
   *
   *   - sbt's boot socket is at `<XDG_RUNTIME_DIR or java.io.tmpdir>/.sbt/sbt-socket<farmHash>/sbt-load.sock` (sbt's
   *     BootServerSocket.java). The socket name takes 50 characters past the directory once the hash is a signed 64-bit
   *     value.
   *   - A macOS UNIX-domain socket allows a 104-byte `sun_path`, NUL included.
   *   - The server side refuses a longer path with a message. The client's JNI connect has no such check, and dies in
   *     memcpy with `Trace/BPT trap: 5`. Measured: 52 runs, 56 traps.
   *   - The supervisor points `XDG_RUNTIME_DIR`, `SBT_GLOBAL_SERVER_DIR` and `java.io.tmpdir` at a session's `tmp/`,
   *     the command's or the runner's (RunOnHostSandbox.temporaryDirectories), so every session's `tmp/` must fit
   *     this budget.
   */
  val SessionTmpMaxLength: Int = 104 - 1 - "/.sbt/sbt-socket".length - "-9223372036854775808".length -
    "/sbt-load.sock".length

  def sessionTmpFits(path: Path): Either[Refusal, Path] =
    if path.toString.length <= SessionTmpMaxLength then Right(path)
    else Left(Refusal.SessionTmpTooLong(path, SessionTmpMaxLength))

  // ---------------------------------------------------------------------------
  // The program's egress rules
  // ---------------------------------------------------------------------------

  /**
   * The program's default artifact repository, the one host that every command's proxy allows on its own. All of
   * them are Maven Central. Coursier, which sbt and mill resolve through, names `repo1.maven.org`. Gradle's
   * `mavenCentral()` and Maven's super POM name `repo.maven.apache.org`.
   */
  def centralHost(program: Program): String = program match
    case Program.Sbt | Program.Mill   => "repo1.maven.org"
    case Program.Gradle | Program.Mvn => "repo.maven.apache.org"

  def programRulePath(workspaceRoot: Path, program: Program): Path =
    SandboxWorkspace.boundaryDirOf(workspaceRoot).resolve(programRuleFile(program.name))

  /** The program's rule file relative to the boundary directory, joined with `/` as messages name it. */
  def programRuleFile(program: String): String = s"run-on-host/$program/egress/rule"

  def programRuleFileShown(program: String): String = s"${SandboxWorkspace.BoundaryDirName}/${programRuleFile(program)}"

  /**
   * The hosts of the program's rule file, validated to the program's rule grammar (run-on-host.md, "Configuration").
   *
   *   - The whole run-on-host/ tree is checked first. Every program's egress/ is checked as egress/ and file/ are
   *     (SandboxWorkspace.readBoundaryRuleFiles).
   *   - Only the selected program's rule file is read. An absent file contributes nothing.
   *   - A host that the proxy refuses, such as an IP literal or a name that is no hostname, is refused here with the
   *     proxy's reason. The resolution that the proxy's start runs (RunOnHostInspection.leafNames) runs here first,
   *     so the launch reports the host.
   */
  def readProgramRules(workspaceRoot: Path, program: Program): Either[String, Vector[String]] =
    def egressDir(each: Program) = programRulePath(workspaceRoot, each).getParent
    val grammar = RepositoryDocument.at("doc/run-on-host.md")
    for
      _ <- programDirectoryRefusal(workspaceRoot).toLeft(())
      _ <- Program.values.iterator
        .flatMap(each => SandboxWorkspace.ruleDirectoryRefusal(egressDir(each), Vector("rule"), grammar))
        .nextOption().toLeft(())
      files <- SandboxWorkspace
        .readBoundaryRuleFiles(egressDir(program), Vector("rule"), grammar, EgressRules.normalizeRuleText)
      hosts <- files.headOption.fold(Right(Vector.empty)): (_, text) =>
        programRuleHosts(text).left.map(wording(_))
          .flatMap(hosts => RunOnHostInspection.leafNames(egressRuleText(program, hosts)).map(_ => hosts))
          .left.map(reason => s"error: ${HostCommands.shown(s"${programRulePath(workspaceRoot, program)}: $reason")}")
    yield hosts

  /**
   * run-on-host/ accepts only recognized configuration entries, as its parent directory does
   * (SandboxWorkspace.boundaryDirRefusal): a directory per Program, and egress/ inside each.
   *
   *   - A stray name, a symlinked component, or a file where a directory belongs refuses the command, rather than
   *     staying as ignored configuration.
   *   - A file where a directory belongs would otherwise read as absent configuration.
   */
  private def programDirectoryRefusal(workspaceRoot: Path): Option[String] =
    val dir = SandboxWorkspace.boundaryDirOf(workspaceRoot).resolve("run-on-host")
    val programs = Program.values.toVector.map(_.name)
    def shown(path: Path) = HostCommands.shown(path.toString)
    def directoryPresent(path: Path): Either[String, Boolean] =
      SandboxWorkspace.inspectedEntry(path).flatMap:
        case None => Right(false)
        case Some(attributes) if attributes.isSymbolicLink =>
          Left(
            s"error: ${shown(path)} must not be a symlink\n" +
              "Refusing to read this workspace's boundary configuration through one.\n" +
              "Replace the symlink with the directory or file it names, then launch again.",
          )
        case Some(attributes) if !attributes.isDirectory =>
          Left(
            s"error: ${shown(path)} must be a directory\n" +
              "Remove what is in its place; the directory holds this workspace's boundary configuration.",
          )
        case Some(_) => Right(true)
    def strays(path: Path, listed: Vector[Path]): Vector[String] =
      val allowed = if path == dir then programs.toSet else Set("egress")
      listed.map(_.getFileName.toString).filterNot(SandboxWorkspace.isMetadataEntry).filterNot(allowed).sorted
        .map(name => HostCommands.shown(s"$path/$name"))
    // run-on-host comes first, so that a file in its place is refused as a file, before the inspection of its programs'
    // entries fails. The program directories come next. A directory that run-on-host's listing shows and the inspection
    // after it does not find is a refusal: reading the directory as absent would drop its rules.
    val stray =
      directoryPresent(dir).flatMap: present =>
        if !present then Right(Vector.empty)
        else
          SandboxWorkspace.listedBoundaryDir(dir).flatMap: listed =>
            val programDirs = programs.map(dir.resolve)
              .foldLeft[Either[String, Vector[Path]]](Right(Vector.empty)): (found, path) =>
                found.flatMap: dirs =>
                  directoryPresent(path).flatMap: present =>
                    if present then Right(dirs :+ path)
                    else if listed.contains(path) then Left(SandboxWorkspace.listedThenMissing(path))
                    else Right(dirs)
            // A program directory's `egress` that its listing shows must be there when inspected, as above.
            def egressListed(path: Path, entries: Vector[Path]): Either[String, Unit] =
              val egress = path.resolve("egress")
              if !entries.contains(egress) then Right(())
              else
                SandboxWorkspace.inspectedEntry(egress).flatMap:
                  case None    => Left(SandboxWorkspace.listedThenMissing(egress))
                  case Some(_) => Right(())
            programDirs.flatMap: dirs =>
              dirs.foldLeft[Either[String, Vector[String]]](Right(strays(dir, listed))): (found, path) =>
                found.flatMap: names =>
                  SandboxWorkspace.listedBoundaryDir(path).flatMap: entries =>
                    egressListed(path, entries).map(_ => names ++ strays(path, entries))
    stray match
      case Left(refusal) => Some(refusal)
      case Right(names) =>
        Option.when(names.nonEmpty):
          s"error: ${names.mkString(", ")}: not configuration this launcher reads (a typo, or a newer " +
            "launcher's file); check the spelling or update the launcher"

  /** The one line form the program's rule file holds, as the refusal spells it. */
  val ProgramRuleForm = agentsandbox.egress.RulesetHelper.hostReadLine("<host>")

  /**
   * The program's rule file grammar: `allow https://<host>/ read` lines and `#` comments, and nothing else. The
   * grammar has no other grant, no path, no preset and no deny.
   *
   *   - The proxy's full grammar would let one `allow preset` line expand into endpoints that are no artifact
   *     repository. A `tunnel` or `method=` word would let a host command write to a destination.
   *   - Anything outside the subset is refused here, never passed through for the proxy to interpret.
   *   - The proxy's parser reads each line, so the hosts come back in the proxy's spelling, and two spellings of one
   *     host count once. A line of the form whose URL the proxy refuses, such as one with a port or an IP literal, is
   *     refused with the proxy's reason.
   */
  def programRuleHosts(text: String): Either[Refusal, Vector[String]] =
    import agentsandbox.egress.{RulePath, RulesetHelper}
    import RulesetHelper.{Grant, Rule}
    def hostOf(tokens: Vector[String]): Either[Refusal, String] =
      val line = tokens.mkString(" ")
      val programForm = tokens.size == 3 && line.startsWith(RulesetHelper.AllowLineHead) && tokens(2) == Grant.Read
      try
        RulesetHelper.parseRules(RulesetHelper.RuleFile, line).map(_.rule) match
          case Vector(Rule.Allow(host, RulePath.Root, grants)) if grants == Set(Grant.Read) => Right(host)
          case _ => Left(Refusal.RuleOutsideProgramGrammar(line))
      catch
        case ex: IllegalArgumentException =>
          Left(
            if programForm then Refusal.RuleRefusedByProxy(ex.getMessage) else Refusal.RuleOutsideProgramGrammar(line),
          )
    text.linesIterator.map(RulesetHelper.ruleTokens).filter(_.nonEmpty).toVector
      .foldLeft[Either[Refusal, Vector[String]]](Right(Vector.empty)): (hosts, tokens) =>
        hosts.flatMap(found => hostOf(tokens).map(host => if found.contains(host) then found else found :+ host))

  /**
   * The proxy's rule input for a command: `deny defaults`, then the program's Maven Central host, then the file's
   * lines.
   *
   *   - The input states the whole ruleset, so the container's catalog contributes nothing.
   *   - The hosts are deduplicated, so that the proxy does not warn of a redundant grant at every command when the file
   *     restates the program's host.
   */
  def egressRuleText(program: Program, fileHosts: Vector[String]): String =
    val lines = programHosts(program, fileHosts).map(agentsandbox.egress.RulesetHelper.hostReadLine)
    ("deny defaults" +: lines).mkString("\n")

  /** The hosts that a program's proxy allows, every one of them inspected (egressRuleText): its Maven Central host,
    * then the rule file's hosts as the file spells them. A brokered credential's host is compared with the proxy's
    * resolution of these hosts (RunOnHostSandbox.credentialHosts). */
  def programHosts(program: Program, fileHosts: Vector[String]): Vector[String] =
    (centralHost(program) +: fileHosts).distinct

  // ---------------------------------------------------------------------------
  // The channel's working directory
  // ---------------------------------------------------------------------------

  /**
   * Translates a working directory that the sandbox supplied into a host path.
   *
   *   - The working directory is the one part of a request from the container that becomes a host path in the launcher,
   *     so it is validated rather than trusted.
   *   - The value never becomes the workspace that the profile grants, which is always the launcher's canonical
   *     workspace root. The value selects the child's working directory and the build whose prerequisites are granted
   *     (RunOnHostSandbox.assemble).
   *   - Validating the value also turns a request from another directory into one refusal instead of many denials.
   *
   * `mount` is the path at which the workspace root is mounted inside the container (SandboxWorkspace.mountPathOf):
   * the root's own path on macOS and Linux, and its `/mnt/<drive>/` spelling on Windows.
   *
   *   - A request that is not under `mount`, that climbs out with `..`, or whose canonical form leaves the workspace,
   *     is refused. Nothing is clamped back to the root.
   */
  def workingDirectory(
    requested: String,
    mount: String,
    workspaceRoot: Path,
    canonicalize: Path => Option[Path],
    os: Os,
  ): Either[Refusal, Path] =
    def refuse = Left(Refusal.WorkingDirectoryOutsideWorkspace(requested))
    val relative =
      if requested == mount then Some("")
      else if requested.startsWith(mount + "/") then Some(requested.drop(mount.length + 1))
      else None
    relative match
      case None => refuse
      case Some(suffix) =>
        parsePath(suffix) match
          // An absolute suffix would resolve away from the workspace entirely. `..` is normalized first, so that a
          // textual prefix test cannot be fooled. The canonical form is then checked again, because a symlink inside
          // the workspace can still leave it.
          case Some(part) if part.isAbsolute => refuse
          case Some(part) =>
            val joined = workspaceRoot.resolve(part).normalize()
            if !startsWith(joined, workspaceRoot, os) then refuse
            else
              canonicalize(joined) match
                // Exact: `real` and `workspaceRoot` are both canonical, so their spellings are the volume's own.
                // Folding would allow a case-different sibling on a case-sensitive volume.
                case Some(real) if real.startsWith(workspaceRoot) => Right(real)
                case _                                                 => refuse
          case None => refuse

  // ---------------------------------------------------------------------------
  // Path comparison
  // ---------------------------------------------------------------------------

  /**
   * Containment, folding case where the platform's filesystem does. APFS is case-insensitive by default, so a
   * comparison that does not fold gives false for a path that the filesystem finds under the ancestor. `policy.rs`'s
   * `folds_to` exists to prevent the same disagreement on the workspace policy's side.
   */
  def startsWith(path: Path, ancestor: Path, os: Os): Boolean =
    val (child, parent) = (path.normalize(), ancestor.normalize())
    if !foldsCase(os) then child.startsWith(parent)
    else
      // Locale.ROOT, because a Turkish default locale folds 'I' to a dotless 'ı', and two paths that the filesystem
      // calls the same would stop comparing equal.
      def parts(path: Path): IndexedSeq[String] =
        (0 until path.getNameCount).map(i => path.getName(i).toString.toLowerCase(Locale.ROOT))
      val childParts = parts(child)
      val parentParts = parts(parent)
      child.getRoot == parent.getRoot
        && childParts.length >= parentParts.length
        && childParts.take(parentParts.length) == parentParts

  /** macOS and Windows default to case-insensitive volumes; Linux does not. */
  def foldsCase(os: Os): Boolean = os != Os.Linux

  private def isPrintableAscii(text: String): Boolean = text.forall(ch => ch >= ' ' && ch <= '~')

  /** A string that is not a path at all is a refusal, never an exception thrown at a caller. */
  private def parsePath(value: String): Option[Path] =
    try Some(Paths.get(value))
    catch case _: InvalidPathException => None
