// Tests that the prerequisite validator classifies supported and unsupported layouts correctly. The fixtures come from
// a real macOS host. They contain exactly the input that a quoting or regex bug mishandles:
// - the Coursier JDK home contains a percent-encoded '+', a literal '+' and a directory named like an archive;
// - the install directory contains a space.
// The tests read the run-on-host rule files from temporary workspaces.

package agentsandbox.launcher

import java.net.URI
import java.nio.file.{Files, Path, Paths}

import RunOnHostPrereqs.*
import HostCommands.Os

class RunOnHostPrereqsTest extends munit.FunSuite:

  private val home = "/Users/kenichi"
  private val workspace = Paths.get(s"$home/ko-agent-sandbox")

  private val jdkHome = Paths.get(
    s"$home/Library/Caches/Coursier/arc/https/github.com/adoptium/temurin25-binaries/releases/" +
      "download/jdk-25.0.4%252B7/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.4_7.tar.gz/" +
      "jdk-25.0.4+7/Contents/Home",
  )
  private val coursierBase = Paths.get(s"$home/Library/Caches/Coursier")
  private val archiveCache = coursierBase.resolve("arc")
  private val unpacked = CoursierUnpacked(archiveCache, coursierBase.resolve("jvm"))
  private val installDir = Paths.get(s"$home/Library/Application Support/Coursier/bin")

  private def env(pairs: (String, String)*): String => Option[String] =
    val map = pairs.toMap
    name => map.get(name)

  /** Canonicalization for paths that do not exist on the test host. The function returns the path itself for the
    * paths that the fixture declares real and None for the others, so "does not exist" stays a distinct outcome. */
  private def exists(paths: Path*): Path => Option[Path] =
    val set = paths.map(_.normalize()).toSet
    path => Option.when(set.contains(path.normalize()))(path.normalize())

  // --------------------------------------------------------------------------
  // Cache root
  // --------------------------------------------------------------------------

  test("cache root falls back to $HOME/.cache when XDG_CACHE_HOME is unset"):
    PosixPaths.assume()
    // An unset XDG_CACHE_HOME is the ordinary case on macOS, not the exception. Mill's own bootstrap uses the same
    // fallback.
    assertEquals(
      cacheRootOf(Os.Mac, env("HOME" -> home)),
      Right(Paths.get(s"$home/.cache/ko-agent-sandbox")),
    )

  test("cache root honours an absolute XDG_CACHE_HOME"):
    PosixPaths.assume()
    assertEquals(
      cacheRootOf(Os.Mac, env("HOME" -> home, "XDG_CACHE_HOME" -> "/var/cache/mine")),
      Right(Paths.get("/var/cache/mine/ko-agent-sandbox")),
    )

  test("an empty XDG_CACHE_HOME is treated as unset, not as a relative path"):
    PosixPaths.assume()
    assertEquals(
      cacheRootOf(Os.Mac, env("HOME" -> home, "XDG_CACHE_HOME" -> "")),
      Right(Paths.get(s"$home/.cache/ko-agent-sandbox")),
    )

  test("a relative XDG_CACHE_HOME is refused, as stateRootOf refuses one"):
    val refused = cacheRootOf(Os.Mac, env("HOME" -> home, "XDG_CACHE_HOME" -> "cache"))
    assert(clue(refused).isLeft)

  test("no HOME and no XDG_CACHE_HOME is a refusal, not a path relative to nowhere"):
    assert(cacheRootOf(Os.Mac, env()).isLeft)

  test("a refused HOME is shown as its own value, and the refusal names the variable that fixes it"):
    assertEquals(
      cacheRootOf(Os.Mac, env("HOME" -> "relative/home")),
      Left(Refusal.CacheRootUnusable("HOME is 'relative/home', which is not an absolute path")),
    )
    assert(wording(Refusal.CacheRootUnusable("HOME is not set")).contains("point XDG_CACHE_HOME"))
    assert(wording(Refusal.CacheRootInsideWorkspace(workspace, workspace)).contains("outside the workspace"))

  test("a cache root inside the workspace is refused"):
    val inside = workspace.resolve(".cache/ko-agent-sandbox")
    assert(cacheRootOutsideWorkspace(inside, workspace, Os.Mac, Right(_)).isLeft)

  test("a cache root containing the workspace is refused"):
    assert(cacheRootOutsideWorkspace(Paths.get(home), workspace, Os.Mac, Right(_)).isLeft)

  test("the ordinary cache root is accepted beside the workspace"):
    val root = Paths.get(s"$home/.cache/ko-agent-sandbox")
    assertEquals(cacheRootOutsideWorkspace(root, workspace, Os.Mac, Right(_)), Right(root))

  test("the workspace's caches are stored under one removable directory"):
    val root = Paths.get(s"$home/.cache/ko-agent-sandbox")
    assertEquals(coursierV1Of(root, "abc123"), Paths.get(s"$root/run-on-host/abc123/coursier/v1"))
    // One removal deletes all of the workspace's caches, and --reset-run-on-host relies on that.
    assert(coursierV1Of(root, "abc123").startsWith(runOnHostCacheDir(root, "abc123")))

  // --------------------------------------------------------------------------
  // Discovery
  // --------------------------------------------------------------------------

  test("the macOS Coursier archive and JVM caches and install directory are the Library spellings"):
    PosixPaths.assume()
    assertEquals(coursierUnpacked(Os.Mac, env("HOME" -> home)), Right(unpacked))
    assertEquals(coursierInstallDir(Os.Mac, env("HOME" -> home)), Some(installDir))
    // The install directory contains a space, and nothing downstream may split on it.
    assert(clue(installDir.toString).contains(" "))

  test("the Linux spellings differ, and are testable from either host"):
    PosixPaths.assume()
    val coursierLinux = Paths.get(s"$home/.cache/coursier")
    assertEquals(coursierCacheBase(Os.Linux, env("HOME" -> home)), Right(coursierLinux))
    assertEquals(
      coursierCacheBase(Os.Linux, env("HOME" -> home, "XDG_CACHE_HOME" -> "/var/cache/mine")),
      Right(Paths.get("/var/cache/mine/coursier")),
    )
    assertEquals(coursierCacheBase(Os.Linux, env("HOME" -> home, "XDG_CACHE_HOME" -> "")), Right(coursierLinux))
    assert(coursierCacheBase(Os.Linux, env("HOME" -> home, "XDG_CACHE_HOME" -> "cache")).isLeft)
    assertEquals(
      coursierInstallDir(Os.Linux, env("HOME" -> home)),
      Some(Paths.get(s"$home/.local/share/coursier/bin")),
    )

  test("COURSIER_ARCHIVE_CACHE, COURSIER_JVM_CACHE and COURSIER_BIN_DIR override discovery"):
    PosixPaths.assume()
    assertEquals(
      coursierUnpacked(
        Os.Mac,
        env("HOME" -> home, "COURSIER_ARCHIVE_CACHE" -> "/opt/cs/arc", "COURSIER_JVM_CACHE" -> "/opt/cs/jvm"),
      ),
      Right(CoursierUnpacked(Paths.get("/opt/cs/arc"), Paths.get("/opt/cs/jvm"))),
    )
    // Coursier uses a set variable as it is, so an empty or relative one names a directory under each program's
    // current directory.
    for value <- Seq("", "arc") do
      val refused = coursierUnpacked(Os.Mac, env("HOME" -> home, "COURSIER_ARCHIVE_CACHE" -> value))
      assertEquals(refused, Left(s"COURSIER_ARCHIVE_CACHE is not an absolute path: '$value'"))
      assert(coursierUnpacked(Os.Mac, env("HOME" -> home, "COURSIER_JVM_CACHE" -> value)).isLeft, clue(value))
    assertEquals(
      coursierInstallDir(Os.Mac, env("HOME" -> home, "COURSIER_BIN_DIR" -> "/opt/cs/bin")),
      Some(Paths.get("/opt/cs/bin")),
    )

  test("a cache root whose symlink resolves inside the workspace is refused on its canonical path"):
    val alias = Paths.get("/opt/cache/ko-agent-sandbox")
    val canonical: Path => Either[String, Path] =
      path => Right(if path == alias then workspace.resolve(".cache") else path)
    assert(cacheRootOutsideWorkspace(alias, workspace, Os.Mac, canonical).isLeft)
    assert(cacheRootOutsideWorkspace(alias, workspace, Os.Mac, _ => Left("cannot inspect")).isLeft)

  test("the data-volume spelling of the workspace is the workspace"):
    PosixPaths.assume()
    val inside = Paths.get("/System/Volumes/Data" + workspace.toString + "/.cache/ko-agent-sandbox")
    assert(cacheRootOutsideWorkspace(inside, workspace, Os.Mac, Right(_)).isLeft)

  test("a cache path overlapping the state root is refused, unless under the state root's own tree"):
    PosixPaths.assume()
    val state = Paths.get(s"$home/.local/state/ko-agent-sandbox")
    val tree = runOnHostCachesOf(Paths.get(s"$home/.cache/ko-agent-sandbox"))
    assertEquals(cachePathClearOfStateRoot(tree, state, Os.Mac), Right(tree))
    assertEquals(cachePathClearOfStateRoot(tree.resolve("a-0123456789ab"), state, Os.Mac).isRight, true)
    // A cache path that holds the state root is refused. The case arises when XDG_STATE_HOME lies under the tree, or
    // when a symlinked tree resolves above the state root.
    val holding = state.getParent.getParent
    assertEquals(
      cachePathClearOfStateRoot(holding, state, Os.Mac), Left(Refusal.CachePathOverlapsStateRoot(holding, state)),
    )
    assert(cachePathClearOfStateRoot(Paths.get("/System/Volumes/Data" + holding.toString), state, Os.Mac).isLeft)
    // A cache path under a state subtree is refused, because every workspace's caches would go with that workspace's
    // --reset.
    assert(cachePathClearOfStateRoot(runOnHostCachesOf(state.resolve("tls/a-0123456789ab")), state, Os.Mac).isLeft)
    assert(cachePathClearOfStateRoot(state.resolve("image-build/x"), state, Os.Mac).isLeft)
    // The shared-root layout uses %LOCALAPPDATA%\ko-agent-sandbox for both roots and puts the tree beside the subtrees.
    assertEquals(cachePathClearOfStateRoot(runOnHostCachesOf(state), state, Os.Windows).isRight, true)
    val sharedWorkspace = runOnHostCachesOf(state).resolve("b-0123456789ab")
    assertEquals(cachePathClearOfStateRoot(sharedWorkspace, state, Os.Mac), Right(sharedWorkspace))

  // --------------------------------------------------------------------------
  // JDK
  // --------------------------------------------------------------------------

  private val javaBinary = jdkHome.resolve("bin/java")

  test("a set COURSIER_CACHE names only v1, so the JDK and the sbt distribution are still found in arc"):
    PosixPaths.assume()
    val found = coursierUnpacked(Os.Mac, env("HOME" -> home, "COURSIER_CACHE" -> coursierBase.resolve("v1").toString))
    assertEquals(found, Right(unpacked))
    val known = exists(jdkHome, javaBinary, archiveCache)
    assertEquals(
      found.map(resolveJdkHome(env("JAVA_HOME" -> jdkHome.toString), _, known, _ == javaBinary)),
      Right(Right(jdkHome)),
    )
    val script = s"""exec "$distributionExec" "$$@""""
    assertEquals(found.map(cache => sbtDistribution(script, cache.archive)), Right(Some(distributionExec)))

  test("a Coursier-unpacked JDK home is accepted through its URL-derived path"):
    assertEquals(
      resolveJdkHome(
        env("JAVA_HOME" -> jdkHome.toString),
        unpacked,
        exists(jdkHome, javaBinary, archiveCache),
        _ == javaBinary,
      ),
      Right(jdkHome),
    )

  test("bin/java must be an executable file under the home, not a symlink out of it"):
    val elsewhere = Paths.get("/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home/bin/java")
    val escaping: Path => Option[Path] =
      path => if path == javaBinary then Some(elsewhere) else exists(jdkHome, archiveCache, elsewhere)(path)
    assert(resolveJdkHome(env("JAVA_HOME" -> jdkHome.toString), unpacked, escaping, _ => true).isLeft)
    assert(
      resolveJdkHome(
        env("JAVA_HOME" -> jdkHome.toString),
        unpacked,
        exists(jdkHome, javaBinary, archiveCache),
        _ => false,
      ).isLeft,
    )

  test("a JDK home unpacked by an older Coursier into its JVM cache is accepted, as the entry or its Contents/Home"):
    for legacy <- Seq(unpacked.jvm.resolve("temurin@21/Contents/Home"), unpacked.jvm.resolve("adopt@1.11")) do
      val known = exists(legacy, legacy.resolve("bin/java"), unpacked.jvm)
      assertEquals(resolveJdkHome(env("JAVA_HOME" -> legacy.toString), unpacked, known, _ => true), Right(legacy))

  test("inside arc or jvm is not enough: the directories, arc's entries, v1 and a home without bin/java are refused"):
    val withJava = Seq(
      coursierBase, archiveCache, unpacked.jvm, archiveCache.resolve("https"),
      coursierBase.resolve("v1/https/example.com/jdk"),
    )
    val known = exists((withJava ++ withJava.map(_.resolve("bin/java")) :+ jdkHome)*)
    for candidate <- withJava :+ jdkHome do
      assert(
        resolveJdkHome(env("JAVA_HOME" -> candidate.toString), unpacked, known, _ => true).isLeft,
        clue(candidate),
      )

  test("/usr/bin/java is refused: the stub is a redirector, not a JDK"):
    val stub = Paths.get("/usr/bin/java")
    val known = exists(stub, archiveCache)
    assert(resolveJdkHome(env("JAVA_HOME" -> stub.toString), unpacked, known, _ => true).isLeft)

  test("a system or Homebrew JDK is refused"):
    for candidate <- Seq(
        "/Library/Java/JavaVirtualMachines/temurin-25.jdk/Contents/Home",
        "/opt/homebrew/opt/openjdk/libexec/openjdk.jdk/Contents/Home",
        s"$home/.sdkman/candidates/java/current",
      )
    do
      val path = Paths.get(candidate)
      assert(
        resolveJdkHome(env("JAVA_HOME" -> candidate), unpacked, exists(path, archiveCache), _ => true)
          .isLeft,
        clue(candidate),
      )

  test("JAVA_HOME unset is a prerequisite refusal, not a fallback to PATH"):
    assert(resolveJdkHome(env(), unpacked, exists(archiveCache), _ => true).isLeft)

  test("a JAVA_HOME that does not exist is refused rather than assumed"):
    val absent = archiveCache.resolve("gone/Contents/Home")
    val known = exists(archiveCache)
    assert(resolveJdkHome(env("JAVA_HOME" -> absent.toString), unpacked, known, _ => true).isLeft)

  // --------------------------------------------------------------------------
  // sbt and mill
  // --------------------------------------------------------------------------

  test("an sbt executable inside the install directory is accepted"):
    val executable = installDir.resolve("sbt")
    val known = exists(executable, installDir)
    assertEquals(validateSbtExecutable(executable, installDir, known, _ => true), Right(executable))
    assert(validateSbtExecutable(executable, installDir, exists(executable, installDir), _ => false).isLeft)

  test("a PATH symlink resolving into the install directory is accepted"):
    val linked = Paths.get("/usr/local/bin/sbt")
    val real = installDir.resolve("sbt")
    val canonical: Path => Option[Path] =
      path => if path == linked then Some(real) else exists(real, installDir)(path)
    assertEquals(validateSbtExecutable(linked, installDir, canonical, _ => true), Right(real))

  test("an sbt from anywhere else is refused"):
    val other = Paths.get("/usr/local/bin/sbt")
    assert(validateSbtExecutable(other, installDir, exists(other, installDir), _ => true).isLeft)

  private val distributionExec =
    archiveCache.resolve("https/github.com/sbt/sbt/releases/download/v2.0.4/sbt-2.0.4.zip/sbt/bin/sbt")

  test("the distribution is read out of the script, not derived from a convention"):
    val script =
      s"""#!/usr/bin/env sh
         |exec "$distributionExec" "$$@"
         |""".stripMargin
    assertEquals(sbtDistribution(script, archiveCache), Some(distributionExec))

  test("the longest cache path wins, so a grant never applies to a prefix"):
    val script =
      s"""CACHE="$archiveCache"
         |exec "$distributionExec" "$$@"
         |""".stripMargin
    assertEquals(sbtDistribution(script, archiveCache), Some(distributionExec))

  test("a path escaping the archive cache is not accepted"):
    val escaping = s"$archiveCache/../../../etc/passwd"
    assertEquals(sbtDistribution(s"""exec "$escaping"""", archiveCache), None)

  test("a script naming no cache path yields nothing rather than a guess"):
    assertEquals(sbtDistribution("#!/bin/sh\nexec /usr/local/bin/sbt \"$@\"\n", archiveCache), None)

  test("the distribution's sbt yields its home: <home>/bin/sbt, strictly inside arc"):
    val home = archiveCache.resolve("sbt-2.0.4.zip/sbt")
    val inner = home.resolve("bin/sbt")
    val known = exists(inner, archiveCache)
    assertEquals(validateSbtDistribution(inner, archiveCache, known, _ => true), Right(home))
    assert(validateSbtDistribution(inner, archiveCache, known, _ => false).isLeft)
    val escaping: Path => Option[Path] =
      path => if path == inner then Some(Paths.get("/opt/sbt/bin/sbt")) else known(path)
    assert(validateSbtDistribution(inner, archiveCache, escaping, _ => true).isLeft)

  test("an executable whose home would be the archive cache, outside it or a non-bin path is refused"):
    for bad <- Seq("bin/sbt", "arc/bin/sbt", "v1/x/bin/sbt", "arc/sbt-2.0.4.zip/sbt/sbt", "arc/x/bin/sbtn") do
      val inner = coursierBase.resolve(bad)
      assert(validateSbtDistribution(inner, archiveCache, exists(inner, archiveCache), _ => true).isLeft, clue(bad))

  test("mill needs the workspace's own bootstrap; a global mill is not a fallback"):
    val bootstrap = workspace.resolve("mill")
    assertEquals(validateMillBootstrap(workspace, _ == bootstrap), Right(bootstrap))
    assertEquals(validateMillBootstrap(workspace, _ => false), Left(Refusal.PrereqMillBootstrapMissing))

  private val millDownload = Paths.get(s"$home/.cache/mill/download")

  private def files(pairs: (String, Seq[String])*): Path => Option[Seq[String]] =
    val map = pairs.toMap
    path => map.get(workspace.relativize(path).toString)

  test("the mill download folder follows the bootstrap's own fallback"):
    assertEquals(millDownloadDir(env("HOME" -> home)), Some(millDownload))

  test("MILL_FINAL_DOWNLOAD_FOLDER overrides it; MILL_USER_CACHE_DIR is assigned by the script, never read"):
    assertEquals(
      millDownloadDir(env("HOME" -> home, "MILL_FINAL_DOWNLOAD_FOLDER" -> "/opt/mill/dl")),
      Some(Paths.get("/opt/mill/dl")),
    )
    assertEquals(millDownloadDir(env("HOME" -> home, "MILL_USER_CACHE_DIR" -> "/opt/mill")), Some(millDownload))
    assertEquals(
      millDownloadDir(env("HOME" -> home, "XDG_CACHE_HOME" -> "/opt/xdg")),
      Some(Paths.get("/opt/xdg/mill/download")),
    )

  test("mill's JLine directory is granted canonical, and not when the workspace reaches it or an ancestor"):
    PosixPaths.assume()
    val workspace = Paths.get("/Users/u/ws")
    val jline = Paths.get("/Users/u/.cache/mill/jline")
    def grant(dir: Path, links: Map[Path, Path]) =
      millJLineGrant(dir, workspace, Os.Mac, path => Some(links.getOrElse(path, path)))
    assertEquals(grant(jline, Map.empty), Some(jline))
    // A link the user made outside the workspace is followed.
    assertEquals(grant(jline, Map(jline -> Paths.get("/opt/jline"))), Some(Paths.get("/opt/jline")))
    // Inside the workspace, or below a parent that resolves into it, a command could swap the directory for a link.
    assertEquals(grant(workspace.resolve("cache/mill/jline"), Map.empty), None)
    val inWorkspace = Map(jline.getParent -> workspace.resolve("cache/mill"), jline -> Paths.get("/Users/u/.ssh"))
    assertEquals(grant(jline, inWorkspace), None)
    assertEquals(grant(jline, Map(jline -> workspace.resolve("jline"))), None)
    // In a workspace that contains ~/.cache, a command can link ~/.cache/mill to a directory that it writes, and link
    // jline there to any directory.
    val cacheWorkspace = Paths.get("/Users/u/.cache")
    val chain = Map(jline.getParent -> Paths.get("/Users/u/rohc/mill"), jline -> Paths.get("/Users/u/.ssh"))
    assertEquals(millJLineGrant(jline, cacheWorkspace, Os.Mac, path => Some(chain.getOrElse(path, path))), None)
    // A directory that does not resolve is not granted.
    assertEquals(millJLineGrant(jline, workspace, Os.Mac, _ => None), None)

  test("mill's JLine library directory is the one each launcher's JLineNativeLoader opens in the command"):
    PosixPaths.assume()
    val xdg = env("HOME" -> home, "XDG_CACHE_HOME" -> "/opt/xdg")
    for version <- Seq("1.0.0-M1-jvm", "1.0.6-jvm", "1.1.0-RC4-jvm") do
      assertEquals(millJLineNativeDir(version, env("HOME" -> home)), Some(Paths.get(s"$home/.cache/mill/jline")))
      assertEquals(millJLineXdgCacheHome(version, env("HOME" -> home)), None)
      // The command gets the same XDG_CACHE_HOME, so its launcher opens the granted directory.
      assertEquals(millJLineNativeDir(version, xdg), Some(Paths.get("/opt/xdg/mill/jline")), version)
      assertEquals(millJLineXdgCacheHome(version, xdg), Some("/opt/xdg"), version)
      // A relative XDG_CACHE_HOME would resolve against the launcher's working directory: neither is passed.
      val relative = env("HOME" -> home, "XDG_CACHE_HOME" -> "xdg")
      assertEquals(millJLineNativeDir(version, relative), Some(Paths.get(s"$home/.cache/mill/jline")))
      assertEquals(millJLineXdgCacheHome(version, relative), None)
    // Mill 0 uses user.home whatever XDG_CACHE_HOME says, and a launcher that loads no JLine at start gets nothing.
    for version <- Seq("0.12.15-jvm", "0.12.17-jvm", "1.1.10-jvm") do
      assertEquals(millJLineNativeDir(version, xdg), Some(Paths.get(s"$home/.cache/mill/jline")), version)
      assertEquals(millJLineXdgCacheHome(version, xdg), None, version)
    // The bootstrap's download folder is not an input.
    assertEquals(
      millJLineNativeDir("1.0.6-jvm", env("HOME" -> home, "MILL_FINAL_DOWNLOAD_FOLDER" -> "/opt/mill/dl")),
      Some(Paths.get(s"$home/.cache/mill/jline")),
    )

  test("a version file decides the mill version without the build script being read"):
    val read = scala.collection.mutable.ListBuffer.empty[String]
    val lines: Path => Option[Seq[String]] = path =>
      read += workspace.relativize(path).toString
      path.getFileName.toString match
        case ".mill-version" => Some(Seq("1.0.6"))
        case "build.mill"    => throw RunOnHostSandbox.Unreadable(Refusal.PrerequisiteFileUnreadable(path, "too large"))
        case _               => None
    assertEquals(millVersion(workspace, lines), Right("1.0.6"))
    assertEquals(read.toList, List(".mill-version"))

  test("a mill launcher from 0.12.15 through 1.1.0-RC4 loads JLine at every start; no other does"):
    val loading = Seq(
      "0.12.15-jvm", "0.12.17-jvm", "0.13.0-M2-jvm", "1.0.0-M1-jvm", "1.0.0-RC3-jvm", "1.0.0-jvm", "1.0.6-jvm",
      "1.1.0-RC1-jvm", "1.1.0-RC4-jvm", "1.0.6",
    )
    for version <- loading do assert(millLoadsJLineAtStart(version), version)
    // A version that does not start with three numbers is not known to load it.
    val notLoading = Seq(
      "0.12.14-jvm", "0.11.13-jvm", "0.13.0-M0-jvm", "0.13.0-M1-jvm", "1.1.0-jvm", "1.1.10-jvm", "1.3.0-M0-jvm",
      "2.0.0-jvm", "main-jvm", "1.0-jvm", "",
    )
    for version <- notLoading do assert(!millLoadsJLineAtStart(version), version)

  test("a version comes before a release when its numbers do, or it is that release's milestone or candidate"):
    val release = (2, 1, 0)
    for before <- Seq("2.0.9", "1.10.11", "2.1.0-M1", "2.1.0-RC2", "2.0.11-jvm") do
      assertEquals(releasedBefore(before, release), Some(true), before)
    for after <- Seq("2.1.0", "2.1.1", "2.1.0-jvm", "3.0.0-M1", "2.1.0-12-abcdef") do
      assertEquals(releasedBefore(after, release), Some(false), after)
    for unreadable <- Seq("2.1", "main", "", "x.y.z") do assertEquals(releasedBefore(unreadable, release), None)

  test("a terminal's client attaches to the runner's server before sbt 2.1.0 and its daemon before mill 1.1.0"):
    assertEquals(sbtBuildVersion("sbt.version = 2.0.9\n# comment\n"), Some("2.0.9"))
    assertEquals(sbtBuildVersion("other=1\n"), None)
    assert(sbtServerAdmitsTerminalClient(Some("2.0.9")))
    // 2.1.0's milestones and release candidates record and check the marker as 2.1.0 does.
    assert(!sbtServerAdmitsTerminalClient(Some("2.1.0-M1")))
    assert(!sbtServerAdmitsTerminalClient(Some("2.1.0-RC3")))
    assert(!sbtServerAdmitsTerminalClient(Some("2.1.0")))
    assert(!sbtServerAdmitsTerminalClient(Some("2.1.1")))
    // A version the comparison cannot read may attach, so it gets the note.
    assert(sbtServerAdmitsTerminalClient(None))
    assert(sbtServerAdmitsTerminalClient(Some("main")))
    for attaches <- Seq("0.12.17-jvm", "1.0.6-jvm", "1.1.0-RC4-jvm", "main-jvm") do
      assert(millDaemonAdmitsTerminalClient(attaches), attaches)
    // 1.1 ends the daemon instead, and from 1.2 no daemon runs.
    for ends <- Seq("1.1.0-jvm", "1.1.10-jvm", "1.2.0-RC1-jvm", "1.3.0-jvm") do
      assert(!millDaemonAdmitsTerminalClient(ends), ends)

  test("the mill version is read from each place the bootstrap reads, in its order"):
    PosixPaths.assume()
    assertEquals(millVersion(workspace, files(".mill-version" -> Seq("1.1.8"))), Right("1.1.8"))
    assertEquals(
      millVersion(workspace, files(".config/mill-version" -> Seq("1.1.8"))),
      Right("1.1.8"),
    )
    assertEquals(
      millVersion(workspace, files("build.mill.yaml" -> Seq("mill-version: 1.1.8"))),
      Right("1.1.8"),
    )
    assertEquals(
      millVersion(workspace, files("build.mill" -> Seq("//| mill-version: 1.1.8", "package build"))),
      Right("1.1.8"),
    )

  test("the bootstrap's own trimming is reproduced: quotes and trailing comments"):
    assertEquals(
      millVersion(workspace, files("build.mill.yaml" -> Seq("  mill-version: \"1.1.8\"  # comment"))),
      Right("1.1.8"),
    )

  test("mill-jvm-version is system, one JVM id or unset, wherever mill would read it"):
    assertEquals(millJvm(workspace, files("build.mill.yaml" -> Seq("mill-jvm-version: system"))), Right(MillJvm.System))
    assertEquals(millJvm(workspace, files("build.mill" -> Seq("//| mill-jvm-version: system"))), Right(MillJvm.System))
    assertEquals(millJvm(workspace, files(".mill-jvm-version" -> Seq("system"))), Right(MillJvm.System))
    val temurin25 = Right(MillJvm.Id("temurin:25"))
    assertEquals(millJvm(workspace, files("build.mill.yaml" -> Seq("mill-jvm-version: temurin:25"))), temurin25)
    assertEquals(millJvm(workspace, files("build.mill" -> Seq("//| mill-jvm-version: 'temurin:25' # LTS"))), temurin25)
    assertEquals(millJvm(workspace, files(".mill-jvm-version" -> Seq("temurin:25"))), temurin25)
    assertEquals(
      millJvm(workspace, files(".mill-jvm-version" -> Seq("graalvm-community:25.0.1"))),
      Right(MillJvm.Id("graalvm-community:25.0.1")),
    )
    assertEquals(millJvm(workspace, files("build.mill.yaml" -> Seq("extends: ScalaModule"))), Right(MillJvm.Unset))
    assertEquals(millJvm(workspace, files("build.mill" -> Seq("//| mill-version: 1.1.10", "package build"))),
      Right(MillJvm.Unset))
    assertEquals(millJvm(workspace, files()), Right(MillJvm.Unset))

  test("an unset mill-jvm-version is accepted under the launchers that resolve it to an id"):
    for accepted <- Seq("1.1.0-jvm", "1.1.10-jvm", "1.1.10", "1.2.0-RC1-jvm", "1.10.0-jvm", "2.0.0-jvm") do
      assertEquals(millUnsetJvmAccepted(MillJvm.Unset, accepted), Right(()), accepted)
    // Mill 1.0 takes `java` from PATH or from its built-in id, as its `which java` decides. A version that does not
    // start with two numbers is not known to be 1.1.0 or later.
    for refused <- Seq("1.0.6-jvm", "1.0.0", "0.12.14-jvm", "0.13.0-M2-jvm", "main-jvm", "1-jvm", "1.x-jvm", "") do
      assertEquals(
        millUnsetJvmAccepted(MillJvm.Unset, refused), Left(Refusal.PrereqMillJvmUnset(refused)), refused,
      )
      // Mill reads a set version the same way under every launcher.
      assertEquals(millUnsetJvmAccepted(MillJvm.System, refused), Right(()), refused)
      assertEquals(millUnsetJvmAccepted(MillJvm.Id("temurin:25"), refused), Right(()), refused)
    val worded = wording(Refusal.PrereqMillJvmUnset("1.0.6-jvm"))
    assert(clue(worded).contains("1.0.6-jvm") && worded.contains("before mill 1.1.0") && worded.contains("`system`"))

  test("a mill launcher whose daemon reads each launcher's start time runs without a daemon; an earlier one with"):
    for without <- Seq("1.2.0-RC1-jvm", "1.3.0-jvm", "1.3.0-M0-jvm", "1.10.0-jvm", "2.0.0-M2-jvm", "1.3.0") do
      assert(millRunsWithoutDaemon(without), without)
    // A version that does not start with two numbers is not known to be 1.2 or later.
    for daemon <- Seq("1.1.10-jvm", "1.1.0-jvm", "1.0.6-jvm", "0.12.14-jvm", "main-jvm", "1-jvm", "1.x-jvm", "") do
      assert(!millRunsWithoutDaemon(daemon), daemon)

  test("a mill-jvm-version that is neither system nor one id is refused as found"):
    // YAML reads a value of only digits as a number. A `|` chain, a list and an interpolation are not one id.
    for value <- Seq("25", "17.0.6", "system|temurin:25", "temurin:25:1", "[temurin:25]", "${JVM}", "temurin 25") do
      assertEquals(
        millJvm(workspace, files("build.mill.yaml" -> Seq(s"mill-jvm-version: $value"))),
        Left(Refusal.PrereqMillJvmUnreadable(value)),
      )
      assertEquals(millJvm(workspace, files(".mill-jvm-version" -> Seq(value))),
        Left(Refusal.PrereqMillJvmUnreadable(value)))

  test("the JVM source is mill's loadMillConfig order, the first existing file authoritative"):
    PosixPaths.assume()
    assertEquals(millJvm(workspace, files(".config/mill-jvm-version" -> Seq("system"))), Right(MillJvm.System))
    // .mill-jvm-version beats .config, which beats the header. An empty first file is the answer, and mill reads no
    // line of it as unset.
    val dotBeatsConfig = files(".mill-jvm-version" -> Seq("temurin:25"), ".config/mill-jvm-version" -> Seq("system"))
    assertEquals(millJvm(workspace, dotBeatsConfig), Right(MillJvm.Id("temurin:25")))
    val emptyFirst = files(".mill-jvm-version" -> Seq(""), "build.mill.yaml" -> Seq("mill-jvm-version: system"))
    assertEquals(millJvm(workspace, emptyFirst), Right(MillJvm.Unset))
    // The value is compared as written, because mill keeps the opts-file line untrimmed and tests equality.
    assertEquals(millJvm(workspace, files(".mill-jvm-version" -> Seq(" system "))),
      Left(Refusal.PrereqMillJvmUnreadable(" system ")))
    // A key with no value is not unset. Only mill's parser decides what the key means.
    val noValue = millJvm(workspace, files("build.mill.yaml" -> Seq("mill-jvm-version:")))
    assertEquals(noValue, Left(Refusal.PrereqMillJvmUnreadable("")))
    assert(clue(wording(Refusal.PrereqMillJvmUnreadable(""))).endsWith("found an empty value"))
    assertEquals(
      millJvm(workspace, files(".mill-jvm-version" -> Seq("# comment", "", "system"))),
      Right(MillJvm.System),
    )
    // A nested YAML key is not the key, and a //| line after the header is not the header.
    assertEquals(
      millJvm(workspace, files("build.mill.yaml" -> Seq("mill-build:", "  mill-jvm-version: system"))),
      Right(MillJvm.Unset),
    )
    // A stray //| line is refused, because readBuildHeader scans the whole file and errors on it.
    assert(millJvm(workspace, files("build.mill" -> Seq("package build", "//| mill-jvm-version: system"))).isLeft)
    val quoted = files("build.mill.yaml" -> Seq("mill-jvm-version: \"system\" # x"))
    assertEquals(millJvm(workspace, quoted), Right(MillJvm.System))
    // These values are not system, whatever a lax reader would strip. A YAML comment needs whitespace before its #, and
    // an unmatched quote does not make the plain scalar.
    for bad <- Seq("mill-jvm-version: system#other", "mill-jvm-version: \"system", "mill-jvm-version: system'") do
      assert(millJvm(workspace, files("build.mill.yaml" -> Seq(bad))).isLeft, clue(bad))
    // YAML reads `key:value` as one scalar, not as a mapping, so mill never sees the key.
    assertEquals(millJvm(workspace, files("build.mill.yaml" -> Seq("mill-jvm-version:system"))), Right(MillJvm.Unset))
    // Mill's readBuildHeader errors on each of these, and the validator refuses each:
    // - a malformed //| line;
    // - a stray //| after the header;
    // - two keys, whichever of them mill's map would keep.
    assert(millJvm(workspace, files("build.mill" -> Seq("//|mill-jvm-version: system"))).isLeft)
    val stray = files("build.mill" -> Seq("//| mill-jvm-version: system", "package build", "//| x"))
    assert(millJvm(workspace, stray).isLeft)
    // Mill never reads a second YAML document, so the validator refuses a document marker anywhere.
    val secondDoc = files("build.mill.yaml" -> Seq("extends: ScalaModule", "---", "mill-jvm-version: system"))
    assertEquals(millJvm(workspace, secondDoc), Left(Refusal.PrereqMillJvmUnreadable("multi-document YAML")))
    val headerDoc = files("build.mill" -> Seq("//| mill-jvm-version: system", "//| ..."))
    assert(millJvm(workspace, headerDoc).isLeft)
    // A marker followed by a comment is still a marker. An indented or embedded marker is not.
    val commented = files("build.mill.yaml" -> Seq("--- # next", "mill-jvm-version: system"))
    assertEquals(millJvm(workspace, commented), Left(Refusal.PrereqMillJvmUnreadable("multi-document YAML")))
    val dashesInValue = files("build.mill.yaml" -> Seq("mill-jvm-version: system", "x: --- y"))
    assertEquals(millJvm(workspace, dashesInValue), Right(MillJvm.System))
    val doubled = files("build.mill.yaml" -> Seq("mill-jvm-version: system", "mill-jvm-version: temurin:25"))
    assertEquals(millJvm(workspace, doubled),
      Left(Refusal.PrereqMillJvmUnreadable("duplicate mill-jvm-version keys")))
    // The validator consults build.mill.yaml before build.mill, and one existing root file ends the search.
    val yamlFirst =
      files("build.mill.yaml" -> Seq("extends: ScalaModule"), "build.mill" -> Seq("//| mill-jvm-version: system"))
    assertEquals(millJvm(workspace, yamlFirst), Right(MillJvm.Unset))

  test("no version anywhere is a refusal"):
    assertEquals(millVersion(workspace, files()), Left(Refusal.PrereqMillVersionUnset))
    assertEquals(
      millVersion(workspace, files(".mill-version" -> Seq(""))),
      Left(Refusal.PrereqMillVersionUnset),
    )

  private val bootstrap = Seq(
    "#!/usr/bin/env sh",
    """if [ -z "${DEFAULT_MILL_VERSION}" ] ; then DEFAULT_MILL_VERSION="1.1.8"; fi""",
  )

  test("when no file names a version, the version is the bootstrap's own DEFAULT_MILL_VERSION"):
    assertEquals(millVersion(workspace, files("mill" -> bootstrap)), Right("1.1.8"))
    // A version anywhere in the chain wins over the default, as it does in the script.
    val named = files("mill" -> bootstrap, ".mill-version" -> Seq("1.1.7"))
    assertEquals(millVersion(workspace, named), Right("1.1.7"))
    val noDefault = files("mill" -> Seq("#!/bin/sh"))
    assertEquals(millVersion(workspace, noDefault), Left(Refusal.PrereqMillVersionUnset))

  test("the first existing file decides, empty or not: the bootstrap's elif chain has no fall-through"):
    assertEquals(
      millVersion(workspace, files(".mill-version" -> Seq(""), "build.mill.yaml" -> Seq("mill-version: 1.1.8"))),
      Left(Refusal.PrereqMillVersionUnset),
    )
    // An empty chain result falls back to the default, as the script's `if [ -z "$MILL_VERSION" ]` does.
    assertEquals(
      millVersion(workspace, files(".mill-version" -> Seq(""), "mill" -> bootstrap)),
      Right("1.1.8"),
    )
    // build.mill exists and has no marker, so the validator never consults build.mill.scala.
    assertEquals(
      millVersion(
        workspace,
        files("build.mill" -> Seq("package build"), "build.mill.scala" -> Seq("//| mill-version: 1.1.8")),
      ),
      Left(Refusal.PrereqMillVersionUnset),
    )
    assertEquals(millVersion(workspace, files("build.sc" -> Seq("//| mill-version: 0.11.5"))), Right("0.11.5"))
    // The script's grep `//\|.*mill-version` matches the marker only before the key.
    assertEquals(
      millVersion(workspace, files("build.mill" -> Seq("mill-version//|: 1.1.8"))),
      Left(Refusal.PrereqMillVersionUnset),
    )

  test("canonical paths compare exactly: a case-sensitive volume keeps coursier and Coursier apart"):
    PosixPaths.assume()
    val sibling = Paths.get(s"$home/Library/Caches/coursier/arc/jdk/Contents/Home")
    val binary = sibling.resolve("bin/java")
    val known = exists(sibling, binary, archiveCache)
    assert(resolveJdkHome(env("JAVA_HOME" -> sibling.toString), unpacked, known, _ => true).isLeft)

  test("two markers are no version, and a version file's whitespace is kept as the script keeps it"):
    assertEquals(
      millVersion(workspace, files("build.mill.yaml" -> Seq("mill-version: 1.1.8", "mill-version: 1.1.9"))),
      Left(Refusal.PrereqMillVersionUnset),
    )
    assertEquals(
      millVersion(workspace, files(".mill-version" -> Seq("1.1.8 "))),
      Left(Refusal.PrereqMillVersionUnset),
    )

  test("a version that could name a path other than a directory entry is refused"):
    for bad <- Seq("../../etc", "a/b", "1.1.8 --flag") do
      assertEquals(
        millVersion(workspace, files(".mill-version" -> Seq(bad))),
        Left(Refusal.PrereqMillVersionUnset),
        clue(bad),
      )

  test("the launcher is the JVM one for a bare or -jvm version; a -native version is refused by name"):
    assertEquals(millLauncherVersion("1.1.9"), Right("1.1.9-jvm"))
    assertEquals(millLauncherVersion("1.1.9-jvm"), Right("1.1.9-jvm"))
    assertEquals(millLauncherVersion("1.1.9-native"), Left(Refusal.PrereqMillNativeLauncher("1.1.9-native")))
    val worded = wording(Refusal.PrereqMillNativeLauncher("1.1.9-native"))
    assert(worded.contains("`1.1.9`") && worded.contains("`1.1.9-jvm`"), worded)

  test("a provisioned launcher is the bootstrap's file for a -jvm version, present and executable"):
    val executable = millDownload.resolve("1.1.9")
    assertEquals(millExecutable(millDownload, "1.1.9-jvm", _ == executable), Right(executable))
    // A neighbour with a similar prefix is not the executable.
    assertEquals(
      millExecutable(millDownload, "1.1.9-jvm", _ == millDownload.resolve("1.1.9-native-mac-aarch64")),
      Left(Refusal.PrereqMillExecutableMissing("1.1.9-jvm", millDownload)),
    )

  test("an unprovisioned launcher is a refusal naming the host command that provisions it"):
    val refusal = millExecutable(millDownload, "1.2.0-jvm", _ => false)
    assertEquals(refusal, Left(Refusal.PrereqMillExecutableMissing("1.2.0-jvm", millDownload)))
    assert(wording(refusal.swap.toOption.get).contains("MILL_VERSION=1.2.0-jvm ./mill version"))

  test("a refusal spells host paths absolute for the agent, and as the launcher's terminal shows them on request"):
    PosixPaths.assume()
    val refusal = Refusal.PrereqMillExecutableMissing("1.2.0-jvm", Paths.get("/home/me/.cache/mill/download"))
    assert(clue(wording(refusal)).contains("under /home/me/.cache/mill/download;"))
    val shown = HostCommands.displayPath(_, Os.Linux, Map("HOME" -> "/home/me").get)
    assert(clue(wording(refusal, shown)).contains("under ~/.cache/mill/download;"))

  test("an id or unset mill-jvm-version runs on the JDK mill's java-home file records, checked as JAVA_HOME is"):
    PosixPaths.assume()
    val present = exists(jdkHome, javaBinary, archiveCache)
    def recordedJdk(id: Option[String], recorded: Option[String], canonicalize: Path => Option[Path]) =
      millRecordedJdk(id, "1.1.10-jvm", recorded, unpacked, canonicalize, _ == javaBinary)
    def jvmIdJdk(recorded: Option[String], canonicalize: Path => Option[Path] = present) =
      recordedJdk(Some("temurin:25"), recorded, canonicalize)
    def unsetJdk(recorded: Option[String], canonicalize: Path => Option[Path] = present) =
      recordedJdk(None, recorded, canonicalize)
    def recorded(key: String, home: Any) = Some(s"""["$key","$home"]""")
    val key = "temurin:25:0.0.4-162-4be9be:"
    assertEquals(jvmIdJdk(recorded(key, jdkHome)), Right(jdkHome))
    assertEquals(jvmIdJdk(recorded("temurin:25:0.0.4-162-4be9be:https://r.example", jdkHome)), Right(jdkHome))
    // The host run provisions the JDK when the file is absent, records another id, or is not the pair mill writes.
    val missing = Left(Refusal.PrereqMillJdkMissing(Some("temurin:25"), "1.1.10-jvm"))
    val unsetMissing = Left(Refusal.PrereqMillJdkMissing(None, "1.1.10-jvm"))
    assertEquals(jvmIdJdk(None), missing)
    assertEquals(unsetJdk(None), unsetMissing)
    assertEquals(jvmIdJdk(recorded("temurin:21:0.0.4-162-4be9be:", jdkHome)), missing)
    assertEquals(jvmIdJdk(recorded("temurin:251:0.0.4-162-4be9be:", jdkHome)), missing)
    // The id of an unset version is the launcher's own, so the validator accepts the home under any key.
    for anyKey <- Seq("zulu:21:0.0.4-162-4be9be:", "zulu:21:0.0.4-125-77e06d", key) do
      assertEquals(unsetJdk(recorded(anyKey, jdkHome)), Right(jdkHome), anyKey)
    for malformed <- Seq("", "{}", s"""["$key"]""", s"""["$key","$jdkHome"]\n""", s"""["$key","$jdkHome","x"]""",
        s"""["$key","/a\\u002fb"]""")
    do
      assertEquals(jvmIdJdk(Some(malformed)), missing, malformed)
      assertEquals(unsetJdk(Some(malformed)), unsetMissing, malformed)
    // A command can write the file, so the validator does not grant these homes:
    // - a home outside the Coursier cache;
    // - a relative home;
    // - the cache's own directories;
    // - a home whose bin/java leads out of the cache.
    val notCoursier = Left(Refusal.PrereqMillJdkNotCoursier(Some("temurin:25"), "1.1.10-jvm", unpacked))
    val unsetNotCoursier = Left(Refusal.PrereqMillJdkNotCoursier(None, "1.1.10-jvm", unpacked))
    val planted = workspace.resolve("jdk")
    val everything: Path => Option[Path] = path => Some(path.normalize())
    assertEquals(jvmIdJdk(recorded(key, planted), everything), notCoursier)
    assertEquals(unsetJdk(recorded(key, planted), everything), unsetNotCoursier)
    assertEquals(jvmIdJdk(recorded(key, "Library/Caches/Coursier/arc/jdk"), everything), notCoursier)
    assertEquals(jvmIdJdk(recorded(key, archiveCache), everything), notCoursier)
    assertEquals(jvmIdJdk(recorded(key, jdkHome), exists(archiveCache)), notCoursier)
    val escaping: Path => Option[Path] =
      path => if path == javaBinary then Some(planted.resolve("bin/java")) else Some(path.normalize())
    assertEquals(jvmIdJdk(recorded(key, jdkHome), escaping), notCoursier)
    assertEquals(unsetJdk(recorded(key, jdkHome), escaping), unsetNotCoursier)

  test("a launcher before 1.1.0 caches under out/, one quoted string per line, with the JDK keyed by its id"):
    PosixPaths.assume()
    val inOut = MillLauncherCache.Lines("out/mill-")
    val inLauncherDir = MillLauncherCache.Lines("out/mill-launcher/")
    for version <- Seq("1.0.0-M1-jvm", "1.0.0-RC1-jvm", "1.0.0-RC2-jvm") do
      assertEquals(millLauncherCache(version), Some(inOut), version)
    for version <- Seq("1.0.0-RC3-jvm", "1.0.0-jvm", "1.0.6-jvm", "1.1.0-RC4-jvm") do
      assertEquals(millLauncherCache(version), Some(inLauncherDir), version)
    for version <- Seq("1.1.0-jvm", "1.1.10-jvm", "1.3.1-jvm", "unreadable") do
      assertEquals(millLauncherCache(version), Some(MillLauncherCache.Json), version)
    // Mill 0 caches neither file, so nothing it left in out/ is read or deleted.
    for version <- Seq("0.12.17-jvm", "0.13.0-M2-jvm") do assertEquals(millLauncherCache(version), None, version)
    assertEquals(inOut.classpathFile, "out/mill-resolve-runner")
    assertEquals(inOut.javaHomeFile, "out/mill-java-home")
    assertEquals(inLauncherDir.classpathFile, "out/mill-launcher/resolve-runner")
    assertEquals(inLauncherDir.javaHomeFile, "out/mill-launcher/java-home")
    val present = exists(jdkHome, javaBinary, archiveCache)
    def jvmIdJdk(recorded: String, launcher: String = "1.0.6-jvm") =
      millRecordedJdk(Some("temurin:21"), launcher, Some(recorded), unpacked, present, _ == javaBinary)
    assertEquals(jvmIdJdk(s""""temurin:21"\n"$jdkHome""""), Right(jdkHome))
    // From 1.1.0-RC1 the key contains the build's JVM index version.
    assertEquals(jvmIdJdk(s""""temurin:21:0.0.4-162"\n"$jdkHome"""", "1.1.0-RC4-jvm"), Right(jdkHome))
    // Mill escapes as JSON does, non-ASCII as \uXXXX, so an escaped home is decoded before it is checked.
    val escaped = jdkHome.toString.replaceFirst("/", "\\\\u002f")
    assertEquals(jvmIdJdk(s""""temurin:21"\n"$escaped""""), Right(jdkHome))
    // Another id, the 1.1.0 pair, a trailing line and a broken escape record no JDK for this launcher.
    val missing = Left(Refusal.PrereqMillJdkMissing(Some("temurin:21"), "1.0.6-jvm"))
    for other <- Seq(s""""temurin:17"\n"$jdkHome"""", s""""temurin:211"\n"$jdkHome"""",
        // Mill 1.0.6 compares the whole key, so a key a release candidate wrote records another JDK for it.
        s""""temurin:21:0.0.4-162"\n"$jdkHome"""",
        s"""["temurin:21:0.0.4:","$jdkHome"]""", s""""temurin:21"\n"$jdkHome"\n"""", s""""temurin:21"\n"/a\\u00"""")
    do assertEquals(jvmIdJdk(other), missing, other)
    val refusal = wording(missing.value: Refusal)
    assert(refusal.contains("out/mill-launcher/java-home does not record it"), refusal)
    val earlyRefusal = wording(jvmIdJdk(s""""temurin:17"\n"$jdkHome"""", "1.0.0-RC2-jvm").swap.toOption.get)
    assert(earlyRefusal.contains("out/mill-java-home does not record it"), earlyRefusal)
    // Mill 0 resolves the JDK for a JVM id at every start, and records none to grant.
    val unrecorded = jvmIdJdk(s""""temurin:21"\n"$jdkHome"""", "0.12.17-jvm")
    assertEquals(unrecorded, Left(Refusal.PrereqMillJdkMissing(Some("temurin:21"), "0.12.17-jvm")))
    assert(wording(unrecorded.swap.toOption.get).contains("set mill-jvm-version to `system`"))

  test("the daemon configuration changes with what Mill restarts on, from the source Mill selects"):
    PosixPaths.assume()
    val versions = Seq("mill-version: 1.1.9", "mill-jvm-version: system")
    def yaml(extra: String*) = files("build.mill.yaml" -> (versions ++ extra))
    def yamlAnd(extra: (String, Seq[String])*) = files(("build.mill.yaml" -> versions) +: extra*)
    val baseConfig = millDaemonConfig(workspace, yaml("extends: ScalaModule"))
    assertEquals(baseConfig, millDaemonConfig(workspace, yaml("extends: ScalaModule")), "deterministic")
    // The configuration includes the whole header. An edit outside the keys restarts the daemon too, which is the
    // cheaper error.
    assertNotEquals(millDaemonConfig(workspace, yaml("extends: JavaModule")), baseConfig)
    // Each key changes the configuration from each of its sources.
    assertNotEquals(millDaemonConfig(workspace, yaml("mill-jvm-opts:", "  - -Xmx1g")), baseConfig)
    val dotOpts = millDaemonConfig(workspace, yamlAnd(".mill-jvm-opts" -> Seq("-Xmx1g")))
    val configOpts = millDaemonConfig(workspace, yamlAnd(".config/mill-jvm-opts" -> Seq("-Xmx1g")))
    assertNotEquals(dotOpts, baseConfig)
    assertNotEquals(configOpts, baseConfig)
    // Mill selects an empty file as a source, over the header. Creating an empty file in either place changes the
    // configuration, and so does removing it.
    val headerOpts = yaml("mill-jvm-opts: [-Xmx1g]")
    for empty <- Seq(".mill-jvm-opts", ".config/mill-jvm-opts", ".mill-repositories", ".config/mill-repositories") do
      val withEmpty = files(("build.mill.yaml" -> (versions :+ "mill-jvm-opts: [-Xmx1g]")) , empty -> Seq.empty)
      assertNotEquals(millDaemonConfig(workspace, withEmpty), millDaemonConfig(workspace, headerOpts), empty)
    // One file's lines never read as another file's lines.
    assertNotEquals(
      millDaemonConfig(workspace, yamlAnd(".mill-jvm-opts" -> Seq("-Xmx1g", "-Xss1m"))),
      millDaemonConfig(workspace, yamlAnd(".mill-jvm-opts" -> Seq("-Xmx1g"), ".mill-repositories" -> Seq("-Xss1m"))),
    )
    assertNotEquals(millDaemonConfig(workspace, yaml("mill-repositories: [https://r.example]")), baseConfig)
    val version = files("build.mill.yaml" -> Seq("mill-version: 1.1.8", "mill-jvm-version: system"))
    assertNotEquals(millDaemonConfig(workspace, version), baseConfig)
    val jvm = files("build.mill.yaml" -> Seq("mill-version: 1.1.9", "mill-jvm-version: temurin:25"))
    assertNotEquals(millDaemonConfig(workspace, jvm), baseConfig)
    // Under a mill-jvm-version that names an id or is unset, the java-home file's text names the JDK that the daemon
    // runs on. Under system, mill does not read the file.
    val recordedHome = Some("""["temurin:25:0.0.4:","/jdk-25"]""")
    assertNotEquals(millDaemonConfig(workspace, jvm, recordedHome), millDaemonConfig(workspace, jvm))
    assertNotEquals(
      millDaemonConfig(workspace, jvm, recordedHome),
      millDaemonConfig(workspace, jvm, Some("""["temurin:25:0.0.4:","/jdk-21"]""")),
    )
    assertEquals(millDaemonConfig(workspace, yaml("extends: ScalaModule"), recordedHome), baseConfig)
    val unset = files("build.mill.yaml" -> Seq("mill-version: 1.1.9"))
    assertNotEquals(millDaemonConfig(workspace, unset, recordedHome), millDaemonConfig(workspace, unset))
    assertNotEquals(
      millDaemonConfig(workspace, unset, recordedHome),
      millDaemonConfig(workspace, unset, Some("""["zulu:21:0.0.4:","/jdk-21"]""")),
    )
    // A key in a spelling that only a YAML parser recognizes changes the configuration all the same.
    assertNotEquals(
      millDaemonConfig(workspace, yaml("\"mill-jvm-\\u006fpts\": [-Xmx1g]")),
      millDaemonConfig(workspace, yaml("\"mill-jvm-\\u006fpts\": [-Xmx2g]")),
    )
    // The header of build.mill consists of its //| lines, and the body is not part of the header.
    def header(opt: String, body: String*) =
      val lines = Seq("//| mill-version: 1.1.9", "//| mill-jvm-opts:", s"//| - $opt", "package build")
      files("build.mill" -> (lines ++ body))
    assertNotEquals(millDaemonConfig(workspace, header("-Xmx1g")), millDaemonConfig(workspace, header("-Xmx2g")))
    assertEquals(
      millDaemonConfig(workspace, header("-Xmx1g")),
      millDaemonConfig(workspace, header("-Xmx1g", "object x")),
    )

  // --------------------------------------------------------------------------
  // The channel's working directory
  // --------------------------------------------------------------------------

  // The workspace root is mounted at its own path, so the mount path is the root's path. The value still arrives from
  // inside the container, and the validator treats it as such.
  private def cwd(requested: String, canonical: Path => Option[Path] = path => Some(path.normalize())) =
    workingDirectory(requested, workspace.toString, workspace, canonical, Os.Mac)

  test("the mount root translates to the workspace root"):
    assertEquals(cwd(workspace.toString), Right(workspace))

  test("a subdirectory translates beneath the workspace"):
    assertEquals(cwd(s"$workspace/modules/a"), Right(workspace.resolve("modules/a")))

  test("climbing out of the mount is refused, not clamped"):
    for requested <- Seq(s"$workspace/../..", s"$workspace/../../etc", s"$workspace/a/../../..") do
      assert(cwd(requested).isLeft, clue(requested))

  test("a path outside the mount is refused"):
    for requested <- Seq("/etc", "/Users/kenichi", s"${workspace}x", workspace.getFileName.toString + "/a", "") do
      assert(cwd(requested).isLeft, clue(requested))

  test("a symlink inside the workspace that leaves it is refused"):
    // The textual check passes and the canonical check does not, which is why both checks run.
    val escaping = workspace.resolve("link")
    val canonical: Path => Option[Path] =
      path => if path == escaping then Some(Paths.get("/etc")) else Some(path.normalize())
    assert(cwd(s"$workspace/link", canonical).isLeft)

  test("a canonical case-different sibling is outside the workspace; a lexical one still folds"):
    PosixPaths.assume()
    // Canonical spellings are the volume's own: on a case-sensitive volume, `Ko-Agent-Sandbox` is another directory.
    // The lexical check before canonicalization keeps folding case, since a request on a folding volume may arrive in
    // either case.
    val sibling = Paths.get(s"$home/Ko-Agent-Sandbox/sub")
    assert(cwd(s"$workspace/sub", _ => Some(sibling)).isLeft)
    // Lexically, this is a case-different spelling of the workspace root itself, which the real filesystem folds.
    val folded = cwd(s"$workspace/../KO-AGENT-SANDBOX/sub", _ => Some(workspace.resolve("sub")))
    assertEquals(folded, Right(workspace.resolve("sub")))

  test("a canonical case-different sibling of the workspace is a safe cache root"):
    PosixPaths.assume()
    val sibling = Paths.get(s"$home/Ko-Agent-Sandbox/.cache")
    assertEquals(cacheRootOutsideWorkspace(sibling, workspace, Os.Mac, Right(_)), Right(sibling))

  test("a working directory that does not exist is refused"):
    assert(cwd(s"$workspace/gone", _ => None).isLeft)

  test("a refusal names what was requested, so the diagnostic can quote it"):
    assertEquals(cwd("/etc/passwd"), Left(Refusal.WorkingDirectoryOutsideWorkspace("/etc/passwd")))

  // --------------------------------------------------------------------------
  // The command's temporary directory
  // --------------------------------------------------------------------------

  test("the command's temporary path budget is what sbt's boot socket leaves of sun_path"):
    assertEquals(SessionTmpMaxLength, 53)
    val fits = Paths.get("/private/tmp/" + "y" * 40)
    val traps = Paths.get("/private/tmp/" + "y" * 43)
    assertEquals(sessionTmpFits(fits), Right(fits))
    assertEquals(sessionTmpFits(traps), Left(Refusal.SessionTmpTooLong(traps, 53)))
    // The macOS per-user temporary directory is 49 characters long before anything is added to it, so a command
    // directory under it can never fit. The supervisor's root is therefore elsewhere.
    assert(sessionTmpFits(Paths.get("/var/folders/w6/grf54s4d7bz6j0fypwdxvmq40000gn/T/ko-agent")).isLeft)

  // --------------------------------------------------------------------------
  // Case folding
  // --------------------------------------------------------------------------

  test("containment folds case where the filesystem does"):
    PosixPaths.assume()
    // A workspace's volume on macOS can be case-insensitive. A comparison that does not fold would call the two paths
    // unrelated, although the filesystem treats one as inside the other.
    assert(startsWith(Paths.get("/Users/K/P/.GIT/config"), Paths.get("/Users/k/p/.git"), Os.Mac))
    assert(!startsWith(Paths.get("/Users/K/P/.GIT/config"), Paths.get("/Users/k/p/.git"), Os.Linux))

  test("folding does not make unrelated siblings overlap"):
    assert(!startsWith(Paths.get("/a/bc"), Paths.get("/a/b"), Os.Mac))

  // --------------------------------------------------------------------------
  // The program's egress rule file
  // --------------------------------------------------------------------------

  test("the program's rule file accepts read lines, comments and blank lines, in file order, once each"):
    val text =
      """# artifact repositories this workspace resolves from
        |allow https://repo.example.org/ read
        |
        |allow https://mirror.example.org/ read  # inline comment
        |allow https://repo.example.org/ read
        |""".stripMargin
    assertEquals(
      programRuleHosts(text),
      Right(Vector("repo.example.org", "mirror.example.org")),
    )

  test("an empty or comment-only rule file is valid and contributes nothing"):
    for text <- Seq("", "\n\n", "# nothing yet\n") do
      assertEquals(programRuleHosts(text), Right(Vector.empty))

  test("every line of the proxy's wider grammar is outside the file's"):
    for
      line <- Seq(
        "deny defaults",
        "allow preset openai",
        "deny preset openai",
        "allow https://repo.example.org/ read git-fetch",
        "allow https://repo.example.org/ git-fetch",
        "allow https://repo.example.org/ tunnel",
        "allow https://repo.example.org/ method=POST",
        "allow https://repo.example.org/",
        "allow https://repo.example.org/maven2/ read",
        "allow https://repo.example.org/ read#typo",
        "allow#x https://repo.example.org/ read",
        "deny https://repo.example.org/",
        "+host repo.example.org",
        "repo.example.org",
        "allow",
      )
    do
      programRuleHosts(line) match
        case Left(Refusal.RuleOutsideProgramGrammar(seen)) => assertEquals(seen, line)
        case other => fail(s"'$line' -> $other")

  test("a line of the file's form whose URL the proxy refuses gets the proxy's reason"):
    for (line, reason) <- Seq(
        "allow https://repo.example.org read" -> "has no / after its host",
        "allow https://**.example.org/ read" -> "names a pattern",
        "allow https://repo.example.org/#x read" -> "a token with '#' inside it",
        "allow https:///read read" -> "names no host",
        "allow https://repo.example.org:8443/ read" -> "carries a port",
        "allow https://192.0.2.1/ read" -> "IP literal",
      )
    do
      programRuleHosts(line) match
        case Left(refusal @ Refusal.RuleRefusedByProxy(said)) =>
          assert(said.contains(reason), said)
          assert(wording(refusal).startsWith("the proxy's rules: "), wording(refusal))
        case other => fail(s"'$line' -> $other")

  test("hosts come back in the proxy's spelling, and two spellings of one host count once"):
    assertEquals(
      programRuleHosts("allow https://Repo.Example.org./ read\nallow https://repo.example.org/ read\n"),
      Right(Vector("repo.example.org")),
    )

  test("a refusal quotes the refused line without its comment"):
    assertEquals(
      programRuleHosts("deny https://x/ # a removal\n"),
      Left(Refusal.RuleOutsideProgramGrammar("deny https://x/")),
    )
    // A comment starts at a token, as in the proxy. A `#` inside a token belongs to the line, not to a comment.
    assertEquals(
      programRuleHosts("allow https://repo.example.org/ read#comment\n"),
      Left(Refusal.RuleOutsideProgramGrammar("allow https://repo.example.org/ read#comment")),
    )
    assertEquals(programRuleHosts("allow https://repo.example.org/ read #comment\n"), Right(Vector("repo.example.org")))

  test("the composed rule input is the whole ruleset: deny defaults, Maven Central, then the file"):
    assertEquals(
      egressRuleText(Program.Sbt, Vector("repo.example.org")),
      "deny defaults\nallow https://repo1.maven.org/ read\nallow https://repo.example.org/ read",
    )

  test("a file restating Maven Central composes it once"):
    assertEquals(
      egressRuleText(Program.Sbt, Vector("repo1.maven.org")),
      "deny defaults\nallow https://repo1.maven.org/ read",
    )

  test("the sbt global base and Ivy home sit beside the workspace's Coursier cache, one --reset-run-on-host removal"):
    val cacheRoot = Paths.get("/Users/u/.cache/ko-agent-sandbox")
    assertEquals(
      sbtGlobalOf(cacheRoot, "proj-abc123"),
      Paths.get("/Users/u/.cache/ko-agent-sandbox/run-on-host/proj-abc123/sbt-global"),
    )
    assertEquals(
      ivyHomeOf(cacheRoot, "proj-abc123"),
      Paths.get("/Users/u/.cache/ko-agent-sandbox/run-on-host/proj-abc123/ivy-home"),
    )
    assertEquals(
      m2RepositoryOf(cacheRoot, "proj-abc123"),
      Paths.get("/Users/u/.cache/ko-agent-sandbox/run-on-host/proj-abc123/m2/repository"),
    )
    for cache <- Seq(sbtGlobalOf(cacheRoot, "proj-abc123"), ivyHomeOf(cacheRoot, "proj-abc123"),
        m2RepositoryOf(cacheRoot, "proj-abc123").getParent)
    do assertEquals(cache.getParent, coursierV1Of(cacheRoot, "proj-abc123").getParent.getParent)

  test("the central host is the program's own: Coursier's for sbt and mill, the alias for gradle and mvn"):
    assertEquals(centralHost(Program.Sbt), "repo1.maven.org")
    assertEquals(centralHost(Program.Mill), "repo1.maven.org")
    assertEquals(centralHost(Program.Gradle), "repo.maven.apache.org")
    assertEquals(centralHost(Program.Mvn), "repo.maven.apache.org")
    assertEquals(egressRuleText(Program.Mvn, Vector.empty), "deny defaults\nallow https://repo.maven.apache.org/ read")

  // --------------------------------------------------------------------------
  // Gradle
  // --------------------------------------------------------------------------

  private val gradleUrl = "https://services.gradle.org/distributions/gradle-9.7.1-bin.zip"
  private val wrapperDir = workspace.resolve("gradle/wrapper")

  test("the distribution URL is read as the wrapper reads it: Properties escapes, defaults, relative files"):
    def read(text: String, projectProperties: Option[String] = None) =
      gradleDistributionUrl(text, wrapperDir, projectProperties)
    assertEquals(read(s"distributionUrl=$gradleUrl\n"), Right(URI(gradleUrl)))
    assertEquals(read("distributionBase=GRADLE_USER_HOME\ndistributionPath=wrapper/dists\n" +
      "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.7.1-bin.zip\n"), Right(URI(gradleUrl)))
    // Properties' grammar allows a `!` comment line, a key with spaces around `=` and a value continued over a line.
    assertEquals(
      read("! wrapper\ndistributionUrl = https://services.gradle.org/\\\n    distributions/gradle-9.7.1-bin.zip\n"),
      Right(URI(gradleUrl)),
    )
    // A URL without a scheme is a file relative to the properties file's directory, spelled as File.toURI spells it.
    assertEquals(
      read("distributionUrl=../../dist/gradle-9.7.1-bin.zip"),
      Right(java.io.File(wrapperDir.toFile, "../../dist/gradle-9.7.1-bin.zip").toURI),
    )
    assertEquals(read("distributionSha256Sum=abc\n"),
      Left(Refusal.PrereqGradleWrapperUnreadable("no distributionUrl in gradle/wrapper/gradle-wrapper.properties")))
    assert(read(s"distributionUrl=$gradleUrl\ndistributionBase=PROJECT\n").swap.exists(wording(_).contains("PROJECT")))
    assert(read(s"distributionUrl=$gradleUrl\ndistributionPath=dists\n").swap.exists(wording(_).contains("dists")))
    assert(read(s"distributionUrl=$gradleUrl\n", Some("systemProp.gradle.user.home=/elsewhere\n")).swap
      .exists(wording(_).contains("systemProp.gradle.user.home")))
    assertEquals(read(s"distributionUrl=$gradleUrl\n", Some("org.gradle.jvmargs=-Xmx1g\n")), Right(URI(gradleUrl)))
    assert(read("distributionUrl=mailto:x@example.org\n").swap.exists(wording(_).contains("names no file")))
    assert(read("distributionUrl=https://example.org/\n").swap.exists(wording(_).contains("names no file")))
    assert(read("distributionUrl=https://example.org/a b.zip\n").swap.exists(wording(_).contains("not a URI")))
    // A control character never reaches the terminal through a refusal, whichever branch quotes the value.
    for
      text <- Seq(
        "distributionUrl=https://x.example/\u001b[31ma.zip\n",
        s"distributionUrl=$gradleUrl\ndistributionBase=\u001b[31mX\n",
      )
    do
      val refused = read(text)
      assert(refused.swap.exists(refusal => !wording(refusal).contains("\u001b")), refused.toString)
    assert(read("distributionUrl=\\u12\n").swap.exists(wording(_).contains("malformed")))

  test("the Gradle user home is GRADLE_USER_HOME, else ~/.gradle, as the wrapper takes it"):
    assertEquals(gradleUserHome(env("HOME" -> home)), Some(Paths.get(s"$home/.gradle")))
    assertEquals(
      gradleUserHome(env("HOME" -> home, "GRADLE_USER_HOME" -> "/opt/gradle")),
      Some(Paths.get("/opt/gradle")),
    )

  test("the distribution directory is the wrapper's: the name without its extension, then the URL's MD5 in base 36"):
    val userHome = Paths.get(s"$home/.gradle")
    val dists = userHome.resolve("wrapper/dists")
    val bin = dists.resolve("gradle-9.7.1-bin/1w1c7tv4s851m17nbqdsro2tv")
    assertEquals(gradleDistributionDir(userHome, URI(gradleUrl)), bin)
    // The hash covers the URL without its user information (Download.safeUri), so a credential in the URL changes
    // nothing.
    val withCredential = URI("https://user:pw@services.gradle.org/distributions/gradle-9.7.1-bin.zip")
    assertEquals(gradleDistributionDir(userHome, withCredential), bin)
    val all = URI("https://services.gradle.org/distributions/gradle-9.7.1-all.zip")
    assertEquals(gradleDistributionDir(userHome, all), dists.resolve("gradle-9.7.1-all/62v79ucs7za836kmh1huc3s8x"))

  test("the home is the one directory inside, provisioned; else a refusal naming what ./gradlew would fix"):
    val dir = Paths.get(s"$home/.gradle/wrapper/dists/gradle-9.7.1-bin/1w1c7tv4s851m17nbqdsro2tv")
    val gradleHome = dir.resolve("gradle-9.7.1")
    val executable = gradleHome.resolve("bin/gradle")
    assertEquals(gradleDistributionHome(dir, URI(gradleUrl), _ => Seq(gradleHome), _ == executable), Right(gradleHome))
    val missing = Refusal.PrereqGradleDistributionMissing(gradleUrl, dir)
    assertEquals(gradleDistributionHome(dir, URI(gradleUrl), _ => Seq.empty, _ == executable), Left(missing))
    assertEquals(gradleDistributionHome(dir, URI(gradleUrl), _ => Seq(gradleHome), _ => false), Left(missing))
    assertEquals(
      gradleDistributionHome(dir, URI(gradleUrl), _ => Seq(gradleHome, dir.resolve("other")), _ == executable),
      Left(missing),
    )
    assert(wording(missing).contains("./gradlew --version"))

  // --------------------------------------------------------------------------
  // Maven
  // --------------------------------------------------------------------------

  private val mvnUrl =
    "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip"

  test("mvn needs the workspace's own wrapper; a global mvn is not a fallback"):
    val wrapper = workspace.resolve("mvnw")
    assertEquals(validateMvnWrapper(workspace, _ == wrapper), Right(wrapper))
    assertEquals(validateMvnWrapper(workspace, _ => false), Left(Refusal.PrereqMvnWrapperMissing))

  test("a wrapper script that computes the directory in shell is read by its version; any other is refused"):
    def script(version: String) =
      Seq("#!/bin/sh", s"# Apache Maven Wrapper startup batch script, version $version", "hash_string() {", "}")
    for version <- Seq("3.3.4", "3.2.0", "2.9") do
      assertEquals(validateMvnWrapperScript(script(version)), Right(MvnWrapperReading.Before34), version)
    for version <- Seq("3.4.0", "3.4.0-SNAPSHOT", "3.10.1", "4.0.0") do
      assertEquals(validateMvnWrapperScript(script(version)), Right(MvnWrapperReading.From34), version)
    assertEquals(
      validateMvnWrapperScript(Seq("#!/bin/sh", "hash_string() {", "}")), Right(MvnWrapperReading.Before34),
    )
    assertEquals(
      validateMvnWrapperScript(Seq("#!/bin/sh", "exec java -classpath .mvn/wrapper/maven-wrapper.jar")),
      Left(Refusal.PrereqMvnWrapperNotOnlyScript),
    )

  test("the distribution URL is read as the 3.3.2 to 3.3.4 scripts read it, MVNW_REPOURL applied"):
    def mvnDistributionUrl(text: String, repoUrl: Option[String]) =
      RunOnHostPrereqs.mvnDistributionUrl(text, repoUrl, MvnWrapperReading.Before34)
    def read(lines: String*) = mvnDistributionUrl(lines.mkString("", "\n", "\n"), None)
    assertEquals(read("wrapperVersion=3.3.4", s"distributionUrl= $mvnUrl "), Right(mvnUrl))
    // - The reader matches the key exactly.
    // - The value loses every whitespace character, including those inside it.
    // - The last line wins.
    // - The reader never reads a last line without a newline.
    assert(read(s" distributionUrl=$mvnUrl").isLeft)
    assertEquals(
      read("distributionUrl=https://x.example/apache -\tmaven-3.9.16-bin.zip"),
      Right("https://x.example/apache-maven-3.9.16-bin.zip"),
    )
    assertEquals(read("distributionUrl=https://first.example/a-bin.zip", s"distributionUrl=$mvnUrl"), Right(mvnUrl))
    assert(mvnDistributionUrl(s"distributionUrl=$mvnUrl", None).isLeft)
    assertEquals(mvnDistributionUrl(s"distributionUrl=$mvnUrl\r\n", None), Right(mvnUrl))
    // The shell takes the line as it is, escapes included, and hashes it as it is.
    val escaped = mvnUrl.replace(":", "\\:")
    assertEquals(read(s"distributionUrl=$escaped"), Right(escaped))
    assertEquals(
      mvnDistributionUrl(s"distributionUrl=$mvnUrl\n", Some("https://mirror.example/repo")),
      Right("https://mirror.example/repo/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip"),
    )
    // The script's `${distributionUrl#*"$pattern"}` strips nothing when the pattern is absent.
    assertEquals(
      mvnDistributionUrl("distributionUrl=https://x.example/apache-maven-3.9.16-bin.zip\n", Some("https://m.example")),
      Right("https://m.example/org/apache/maven/https://x.example/apache-maven-3.9.16-bin.zip"),
    )
    assertEquals(mvnDistributionUrl(s"distributionUrl=$mvnUrl\n", Some("")), Right(mvnUrl))
    assert(read("wrapperVersion=3.3.4").isLeft)
    assert(read(s"distributionUrl=$mvnUrl", "distributionUrl").isLeft)
    assert(read("distributionUrl=https://example.org/..-bin.zip").isLeft)
    assert(read("distributionUrl=https://example.org/apache-maven-3.9.16.zip").isLeft)
    assert(read("distributionUrl=https://example.org/mavén-bin.zip").isLeft)
    // tr's [:space:] covers six ASCII characters, so a control character stays. Java's wider notion of whitespace must
    // not remove what tr keeps.
    assert(read("distributionUrl=https://example.org/apache\u001c-maven-3.9.16-bin.zip").isLeft)
    assertEquals(
      read("distributionUrl=https://example.org/apache\u000b-maven-3.9.16-bin.zip"),
      Right("https://example.org/apache-maven-3.9.16-bin.zip"),
    )
    // The reader checks the effective URL, so it refuses a mirror that breaks the URL.
    assert(mvnDistributionUrl(s"distributionUrl=$mvnUrl\n", Some("https://mirrör.example")).isLeft)
    val mvnd = "https://example.org/maven/mvnd/1.0.2/maven-mvnd-1.0.2-bin.zip"
    assertEquals(read(s"distributionUrl=$mvnd"), Left(Refusal.PrereqMvnDistributionIsMvnd(mvnd)))
    // A refusal quotes a URL only when the URL is printable ASCII, so no control character reaches the terminal through
    // the refusal. The rule holds for the mvnd branch, the -bin.zip branch and MVNW_REPOURL.
    for value <- Seq(s"https://x.example/\u001b[31mmaven-mvnd-1.0.2-bin.zip", "https://x.example/\u001b[31ma.zip") do
      val refused = read(s"distributionUrl=$value")
      assert(refused.left.exists(refusal => !wording(refusal).contains('\u001b')), refused.toString)
    val badMirror = mvnDistributionUrl(s"distributionUrl=$mvnUrl\n", Some("https://\u001b[31mm.example"))
    assert(badMirror.left.exists(refusal => !wording(refusal).contains('\u001b')), badMirror.toString)

  private def from34(lines: Seq[String], repoUrl: Option[String] = None) =
    mvnDistributionUrl(lines.mkString("", "\n", "\n"), repoUrl, MvnWrapperReading.From34)

  /** Settings that the 3.4.0 script accepts, with the mirror override, and the distribution URL that it derives. */
  private val mvnw34Settings =
    val escaped = mvnUrl.replace(":", "\\:")
    val elsewhere = "https://x.example/apache-maven-3.9.16-bin.zip"
    val mirror = "https://mirror.example/repo"
    Seq(
      (Seq("wrapperVersion=3.4.0", s"distributionUrl=$mvnUrl"), None, mvnUrl),
      (Seq(s"distributionUrl=$escaped"), None, mvnUrl),
      (Seq(s" distributionUrl = $mvnUrl \r"), None, mvnUrl),
      (Seq(s"distribution\\Url=$mvnUrl"), None, mvnUrl),
      (Seq(s"distributionUrl=$elsewhere", s"distributionUrl =$escaped"), None, mvnUrl),
      (Seq("distributionUrl=https://x.example/apache-maven-3.9.16.zip"), None,
        "https://x.example/apache-maven-3.9.16.zip"),
      (Seq("distributionUrl=/opt/dist/apache-maven-3.9.16-bin.zip"), Some(mirror),
        "/opt/dist/apache-maven-3.9.16-bin.zip"),
      (Seq(s"distributionUrl=$escaped"), Some(mirror),
        s"$mirror/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip"),
      (Seq(s"distributionUrl=$elsewhere"), Some(mirror), elsewhere),
      (Seq(s"distributionUrl=$mvnUrl"), Some(""), mvnUrl),
    )

  test("from 3.4.0, the distribution URL is read without its escapes, and a mirror replaces only a repository's URL"):
    for (lines, repoUrl, expected) <- mvnw34Settings do
      assertEquals(from34(lines, repoUrl), Right(expected), s"$lines $repoUrl")
    val relative = from34(Seq("distributionUrl=dist/apache-maven-3.9.16-bin.zip"))
    assert(clue(relative).left.exists(refusal => wording(refusal).contains("a relative path")))
    assert(from34(Seq("distributionUrl=https://example.org/apache-maven-3.9.16.tar.gz")).isLeft)
    assert(from34(Seq("distributionUrl=")).isLeft)
    // A key without `=` clears the URL that an earlier line gave.
    assert(from34(Seq(s"distributionUrl=$mvnUrl", " distributionUrl ")).isLeft)
    // The directory name would be `..`.
    for name <- Seq("...zip", "..-bin.zip") do
      val outside = from34(Seq(s"distributionUrl=https://example.org/$name"))
      assert(clue(outside).left.exists(refusal => wording(refusal).contains("outside wrapper/dists/")))
    assert(from34(Seq("distributionUrl=https://example.org/mavén-bin.zip")).isLeft)
    val mvnd = "https://example.org/maven/mvnd/1.0.2/maven-mvnd-1.0.2-bin.zip"
    assertEquals(
      from34(Seq(s"distributionUrl=${mvnd.replace(":", "\\:")}")), Left(Refusal.PrereqMvnDistributionIsMvnd(mvnd)),
    )

  test("the fixture's own mvnw runs the Maven in the directory that the supervisor derives"):
    PosixPaths.assume()
    val fixture = Paths.get("src/test/run-on-host/fixtures/mvn/mvnw").toAbsolutePath
    assertEquals(
      validateMvnWrapperScript(Files.readAllLines(fixture).toArray(Array.empty[String]).toSeq),
      Right(MvnWrapperReading.From34),
    )
    for (lines, repoUrl, _) <- mvnw34Settings do
      val root = Files.createTempDirectory("mvnw-directory")
      try
        val project = Files.createDirectories(root.resolve("project"))
        Files.copy(fixture, project.resolve("mvnw"))
        val wrapper = Files.createDirectories(project.resolve(".mvn/wrapper"))
        Files.writeString(wrapper.resolve("maven-wrapper.properties"), lines.mkString("", "\n", "\n"))
        val userHome = root.resolve("m2")
        val derived = from34(lines, repoUrl).map(mvnDistributionDir(userHome, _))
          .fold(refusal => fail(refusal.toString), identity)
        val maven = Files.createDirectories(derived.resolve("bin")).resolve("mvn")
        Files.writeString(maven, "#!/bin/sh\necho the derived Maven\n")
        assert(maven.toFile.setExecutable(true))
        // A script that looks in another directory would download. Without a JDK it fails first.
        val builder = ProcessBuilder("/bin/sh", "./mvnw", "--version").directory(project.toFile)
          .redirectErrorStream(true)
        builder.environment().put("MAVEN_USER_HOME", userHome.toString)
        builder.environment().put("JAVA_HOME", root.resolve("no-jdk").toString)
        builder.environment().remove("MVNW_VERBOSE")
        builder.environment().remove("MVNW_REPOURL")
        repoUrl.foreach(builder.environment().put("MVNW_REPOURL", _))
        val process = builder.start()
        val output = String(process.getInputStream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)
        assertEquals((process.waitFor(), output.trim), (0, "the derived Maven"), s"$lines $repoUrl")
      finally FileHelper.deleteRecursively(root)

  test("the distribution directory is the script's own derivation, hash function included"):
    val m2 = Paths.get("/Users/kenichi/.m2")
    // The expected value is String.hashCode computed with Java 25, which the script's hash_string reproduces.
    assertEquals(mvnDistributionDir(m2, mvnUrl), m2.resolve("wrapper/dists/apache-maven-3.9.16/56ba1f9f"))

  test("the home is that directory, provisioned; else a refusal naming what ./mvnw would fix"):
    val derived = Paths.get("/Users/kenichi/.m2/wrapper/dists/apache-maven-3.9.16/56ba1f9f")
    assertEquals(mvnDistributionHome(derived, mvnUrl, _ == derived.resolve("bin/mvn")), Right(derived))
    assertEquals(
      mvnDistributionHome(derived, mvnUrl, _ => false),
      Left(Refusal.PrereqMvnDistributionMissing(mvnUrl, derived)),
    )
    assert(wording(Refusal.PrereqMvnDistributionMissing(mvnUrl, derived)).contains("./mvnw --version"))

  test("every refusal is worded for the blocked reader, never through its enum spelling"):
    val cases = Seq(
      Refusal.PrereqJvmNotCoursier("/usr/bin/java"), Refusal.PrereqSbtNotCoursier(Paths.get("/usr/local/bin/sbt")),
      Refusal.PrereqMillBootstrapMissing, Refusal.PrereqMillVersionUnset,
      Refusal.PrereqMillExecutableMissing("1.1.8", millDownload), Refusal.PrereqMillJvmUnreadable("25"),
      Refusal.PrereqMillJvmUnset("1.0.6-jvm"),
      Refusal.PrereqMillJdkMissing(Some("temurin:25"), "1.1.8-jvm"), Refusal.PrereqMillJdkMissing(None, "1.1.8-jvm"),
      Refusal.PrereqMillJdkNotCoursier(Some("temurin:25"), "1.1.8-jvm", unpacked),
      Refusal.PrereqMillJdkNotCoursier(None, "1.1.8-jvm", unpacked),
      Refusal.PrereqMillNativeLauncher("1.1.8-native"),
      Refusal.PrereqGradleWrapperMissing, Refusal.PrereqGradleWrapperUnreadable("no distributionUrl"),
      Refusal.PrereqGradleDistributionMissing(gradleUrl, workspace),
      Refusal.PrereqMvnWrapperMissing, Refusal.PrereqMvnWrapperNotOnlyScript,
      Refusal.PrereqMvnDistributionIsMvnd(mvnUrl),
      Refusal.PrereqMvnWrapperUnreadable("no distributionUrl"), Refusal.PrereqMvnDistributionMissing(mvnUrl, workspace),
      Refusal.PrerequisiteFileUnreadable(workspace.resolve("mvnw"), "not valid UTF-8"),
      Refusal.CacheRootUnusable("HOME is not set"), Refusal.CacheRootInsideWorkspace(workspace, workspace),
      Refusal.CachePathOverlapsStateRoot(workspace, workspace),
      Refusal.WorkingDirectoryOutsideWorkspace("/elsewhere"), Refusal.SessionTmpTooLong(workspace, 60),
      Refusal.RuleOutsideProgramGrammar("allow x tunnel"), Refusal.RuleRefusedByProxy("rule: 'x' names no host"),
    )
    for refusal <- cases do
      assert(!clue(wording(refusal)).contains("Prereq") && !wording(refusal).contains("Refusal"), refusal.toString)
    // A refusal that a host command fixes names that command.
    assert(wording(Refusal.PrereqMillExecutableMissing("1.1.8-jvm", millDownload))
      .contains("MILL_VERSION=1.1.8-jvm ./mill version"))
    for fixedByMillRun <- Seq(
        Refusal.PrereqMillJdkMissing(Some("temurin:25"), "1.1.8-jvm"),
        Refusal.PrereqMillJdkMissing(None, "1.1.8-jvm"),
        Refusal.PrereqMillJdkNotCoursier(Some("temurin:25"), "1.1.8-jvm", unpacked),
        Refusal.PrereqMillJdkNotCoursier(None, "1.1.8-jvm", unpacked),
      )
    do assert(clue(wording(fixedByMillRun)).contains("`MILL_VERSION=1.1.8-jvm ./mill version`"))
    assert(wording(Refusal.PrereqMvnWrapperNotOnlyScript).contains("./mvnw wrapper:wrapper -Dtype=only-script"))
    val mvndWording = wording(Refusal.PrereqMvnDistributionIsMvnd(mvnUrl))
    assert(mvndWording.contains(".mvn/wrapper/maven-wrapper.properties"))
    assert(mvndWording.contains("apache-maven-<version>-bin.zip URL"))

  test("the Maven user home is MAVEN_USER_HOME, else ~/.m2, as the script takes it"):
    assertEquals(mvnUserHome(env("HOME" -> home)), Some(Paths.get(s"$home/.m2")))
    assertEquals(mvnUserHome(env("HOME" -> home, "MAVEN_USER_HOME" -> "/opt/m2")), Some(Paths.get("/opt/m2")))

  test("the rule file path is per program under the frozen boundary directory"):
    val workspace = Paths.get("/Users/u/proj")
    assertEquals(
      programRulePath(workspace, Program.Sbt),
      Paths.get("/Users/u/proj/.ko-agent-sandbox/run-on-host/sbt/egress/rule"),
    )
    assertEquals(
      programRulePath(workspace, Program.Mill),
      Paths.get("/Users/u/proj/.ko-agent-sandbox/run-on-host/mill/egress/rule"),
    )

  // --------------------------------------------------------------------------
  // run-on-host/ refuses unrecognized configuration entries
  // --------------------------------------------------------------------------

  private def workspaceWith(paths: String*): Path =
    val workspace = Files.createTempDirectory("run-on-host")
    paths.foreach: path =>
      val full = workspace.resolve(path)
      Files.createDirectories(full.getParent)
      Files.writeString(full, "allow https://repo.example.org/ read\n")
    workspace

  test("readProgramRules reads the program's file and defaults to nothing"):
    assertEquals(readProgramRules(Files.createTempDirectory("empty"), Program.Sbt), Right(Vector.empty))
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    assertEquals(readProgramRules(workspace, Program.Sbt), Right(Vector("repo.example.org")))
    assertEquals(readProgramRules(workspace, Program.Mill), Right(Vector.empty), "mill has no file here")

  test("a program rule file with no rule line reads as absent"):
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val rule = workspace.resolve(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    for text <- Seq("", "# allow https://repo.example.org/ read\n", "\n  \n") do
      Files.writeString(rule, text)
      assertEquals(readProgramRules(workspace, Program.Sbt), Right(Vector.empty), clue(text))

  test("a line outside the program's grammar is refused, quoted with what a terminal acts on spelled out"):
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val rule = workspace.resolve(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    Files.writeString(rule, "allow preset openai\n")
    val refused = readProgramRules(workspace, Program.Sbt)
    assert(refused.swap.exists(_.contains("allow preset openai")), refused.toString)
    assert(refused.swap.exists(_.contains(ProgramRuleForm)), refused.toString)
    Files.writeString(rule, "allow https://a.example/ read now‮\n")
    val escaped = readProgramRules(workspace, Program.Sbt)
    assert(escaped.swap.exists(reason => reason.contains("now\\u202e") && !reason.contains("‮")), escaped.toString)

  test("a host the proxy refuses is refused when the file is read, naming the file and the proxy's reason"):
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val rule = workspace.resolve(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val refusals = Seq(
      "192.0.2.1" -> "names the IP literal '192.0.2.1'",
      "repo_a.example" -> "names 'repo_a.example', which is not a hostname",
      "repo.example:8443" -> "carries a port in its host",
    )
    for (host, said) <- refusals do
      Files.writeString(rule, s"allow https://repo.example.org/ read\nallow https://$host/ read\n")
      val refused = readProgramRules(workspace, Program.Sbt)
      assert(refused.swap.exists(reason => reason.contains(rule.toString) && reason.contains(said)), refused.toString)
      assertEquals(
        readProgramRules(workspace, Program.Mill), Right(Vector.empty), "mill's proxy does not read this file",
      )
    // The reader gives a host in the proxy's spelling.
    Files.writeString(rule, "allow https://Repo.Example.ORG./ read\n")
    assertEquals(readProgramRules(workspace, Program.Sbt), Right(Vector("repo.example.org")))

  test("a stray name at any level refuses another program's command too; metadata does not"):
    for
      stray <- Seq(
        ".ko-agent-sandbox/run-on-host/ant/egress/rule",
        ".ko-agent-sandbox/run-on-host/sbt/egres/rule",
        ".ko-agent-sandbox/run-on-host/sbt/egress/rules",
      )
    do
      val refused = readProgramRules(workspaceWith(stray), Program.Mill)
      assert(
        refused.swap.exists(reason => reason.contains("update the launcher") || reason.contains("not a rule file")),
        s"$stray: $refused",
      )
    val metadata = workspaceWith(
      ".ko-agent-sandbox/run-on-host/.DS_Store",
      ".ko-agent-sandbox/run-on-host/sbt/egress/.DS_Store",
      ".ko-agent-sandbox/run-on-host/sbt/egress/rule",
    )
    assertEquals(readProgramRules(metadata, Program.Sbt), Right(Vector("repo.example.org")))

  test("a symlinked component refuses"):
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    Files.createSymbolicLink(
      workspace.resolve(".ko-agent-sandbox/run-on-host/mill"),
      workspace.resolve(".ko-agent-sandbox/run-on-host/sbt"),
    )
    val refused = readProgramRules(workspace, Program.Sbt)
    assert(refused.swap.exists(_.contains("symlink")), refused.toString)
    val linkedRule = workspaceWith("elsewhere")
    val elsewhere = linkedRule.resolve("elsewhere")
    val egress = Files.createDirectories(linkedRule.resolve(".ko-agent-sandbox/run-on-host/sbt/egress"))
    Files.createSymbolicLink(egress.resolve("rule"), elsewhere)
    val linked = readProgramRules(linkedRule, Program.Sbt)
    assert(linked.swap.exists(_.contains("symlink")), linked.toString)

  test("a file where a directory belongs refuses instead of reading as absent config"):
    for directory <- Seq("sbt", "sbt/egress") do
      val workspace = Files.createTempDirectory("run-on-host")
      val path = workspace.resolve(s".ko-agent-sandbox/run-on-host/$directory")
      Files.createDirectories(path.getParent)
      Files.writeString(path, "")
      val refused = readProgramRules(workspace, Program.Mill)
      assert(refused.isLeft, s"$directory: $refused")

  test("a run-on-host directory the launcher can list but not search refuses instead of reading as absent config"):
    assume(!scala.util.Properties.isWin, "POSIX permissions only")
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val runOnHost = workspace.resolve(".ko-agent-sandbox/run-on-host")
    Files.setPosixFilePermissions(runOnHost, java.nio.file.attribute.PosixFilePermissions.fromString("r--------"))
    try
      assume(!Files.exists(runOnHost.resolve("sbt")), "this user inspects an entry without search permission")
      val refused = readProgramRules(workspace, Program.Mill)
      assert(refused.swap.exists(_.startsWith(s"error: cannot inspect $runOnHost/")), refused)
    finally
      Files.setPosixFilePermissions(runOnHost, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))

  test("a non-regular file where rule belongs refuses instead of being read"):
    val workspace = Files.createTempDirectory("run-on-host")
    val egress = workspace.resolve(".ko-agent-sandbox/run-on-host/sbt/egress")
    Files.createDirectories(egress.resolve("rule")) // a directory; a FIFO would block a read
    val refused = readProgramRules(workspace, Program.Sbt)
    assert(refused.swap.exists(r => r.contains("rule") && r.contains("not a regular file")), refused.toString)

  test("only the selected program's rule file is read; another's is checked only for its name and file type"):
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val millRule = workspace.resolve(".ko-agent-sandbox/run-on-host/mill/egress/rule")
    Files.createDirectories(millRule.getParent)
    Files.write(millRule, Array[Byte](0xff.toByte, 0xfe.toByte))
    assertEquals(readProgramRules(workspace, Program.Sbt), Right(Vector("repo.example.org")))
    val malformed = readProgramRules(workspace, Program.Mill)
    assert(malformed.swap.exists(reason => reason.contains("not UTF-8") && reason.contains("mill")), malformed.toString)

  test("an unreadable rule file is refused by name, not thrown"):
    assume(!scala.util.Properties.isWin, "POSIX permissions only")
    val workspace = workspaceWith(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    val rule = workspace.resolve(".ko-agent-sandbox/run-on-host/sbt/egress/rule")
    Files.setPosixFilePermissions(rule, java.nio.file.attribute.PosixFilePermissions.fromString("---------"))
    assume(!Files.isReadable(rule), "a user who reads any file (root) cannot test an unreadable one")
    val refused = readProgramRules(workspace, Program.Sbt)
    assert(refused.swap.exists(reason => reason.contains("cannot read") && reason.contains("sbt")), refused.toString)

  test("every path a refusal names is spelled out where a terminal would act on it"):
    assume(!scala.util.Properties.isWin, "a Windows path refuses the escape and the carriage return in the name")
    val parent = Files.createTempDirectory("run-on-host")
    def workspaceNamed(paths: String*): Path =
      val workspace = Files.createDirectory(parent.resolve(s"proj\u001b[2K\r${paths.size}"))
      paths.foreach: path =>
        val full = workspace.resolve(path)
        Files.createDirectories(full.getParent)
        Files.writeString(full, "allow preset openai\n")
      workspace
    val grammar = readProgramRules(workspaceNamed(".ko-agent-sandbox/run-on-host/sbt/egress/rule"), Program.Sbt)
    val stray = readProgramRules(workspaceNamed(".ko-agent-sandbox/run-on-host/sbt/egress/rules", "x"), Program.Sbt)
    val wrongType = readProgramRules(workspaceNamed(".ko-agent-sandbox/run-on-host/sbt", "x", "y"), Program.Sbt)
    for refused <- Seq(grammar, stray, wrongType) do
      assert(
        refused.swap.exists: reason =>
          reason.contains("proj\\x1b[2K\\r") && !reason.exists(ch => ch == '\u001b' || ch == '\r'),
        refused.toString,
      )
