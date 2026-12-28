// Runs ko-sandbox-apt-get's unpack loop as the shell script that it is. The suite checks which cached
// archives an install unpacks, and what a package upgrade leaves in $HOME/.local/deb and in the wrappers
// beside it. The suite stubs apt: the archives placed in the cache stand in for what apt would download,
// and the stub's simulation names them as apt's simulation would. The test therefore exercises the
// unpack, not the fetch.

package agentsandbox.launcher

import java.nio.file.{Files, Path, StandardCopyOption}
import java.nio.file.attribute.PosixFilePermissions

import scala.jdk.CollectionConverters.*
import scala.util.Using

class SandboxAptGetTest extends munit.FunSuite:

  private val script = Path.of("container/ko-agent-sandbox/ko-sandbox-apt-get").toAbsolutePath
  private val sh = Path.of("/bin/sh")

  // dpkg builds and lists the archives. The script runs only in the Debian image, and this suite runs
  // only there too. A host without these tools, such as a developer's macOS or Fedora, skips.
  private def tooling: Boolean =
    Files.isExecutable(sh) && Vector("dpkg-deb", "dpkg", "tar").forall(onPath)
  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(":").exists(dir => Files.isExecutable(Path.of(dir, program)))

  private def executable(path: Path, body: String): Unit =
    Files.writeString(path, body)
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rwxr-xr-x"))

  /** A .deb of `pkg` at `version` that holds the given paths, each a script that prints its package
    * and version. The paths under usr/bin are the commands that the script wraps. */
  private def buildDeb(into: Path, pkg: String, version: String, architecture: String, paths: String*): Path =
    val stage = Files.createDirectories(into.resolve(s"stage-$pkg-$version-$architecture"))
    Files.createDirectories(stage.resolve("DEBIAN"))
    Files.writeString(
      stage.resolve("DEBIAN/control"),
      s"""Package: $pkg
         |Version: $version
         |Architecture: $architecture
         |Maintainer: fixture <fixture@example.invalid>
         |Description: ko-sandbox-apt-get fixture
         |""".stripMargin,
    )
    paths.foreach: path =>
      val file = stage.resolve(path)
      Files.createDirectories(file.getParent)
      executable(file, s"#!/bin/sh\necho $pkg ${file.getFileName} $version\n")
    val deb = into.resolve(s"${pkg}_${version}_$architecture.deb")
    val build = ProcessBuilder("dpkg-deb", "--build", "--root-owner-group", stage.toString, deb.toString)
      .redirectOutput(ProcessBuilder.Redirect.DISCARD)
      .redirectError(ProcessBuilder.Redirect.DISCARD)
      .start()
    assertEquals(build.waitFor(), 0, s"dpkg-deb built $pkg $version")
    deb

  private def run(program: Path, args: String*): String =
    val process = ProcessBuilder((program.toString +: args)*).redirectErrorStream(true).start()
    val out = String(process.getInputStream.readAllBytes())
    process.waitFor()
    out

  private def deleteRecursively(path: Path): Unit =
    Using.resource(Files.walk(path)): entries =>
      entries.iterator().asScala.toVector.reverse.foreach(Files.deleteIfExists)

  /**
   * A HOME with the package lists that an install requires, a cache to place archives in, and the
   * script bound to them. apt is not on the path, and the stub stands in for it:
   *
   *  - `update` seeds the list;
   *  - `install` downloads nothing, and fails while `apt-get.failing` exists;
   *  - `install -s` prints the `Inst` lines in `apt-get.resolved`, and fails while
   *    `apt-get.failing-simulation` exists.
   */
  private final class Fixture(root: Path):
    val home: Path = Files.createDirectories(root.resolve("home"))
    private val debs = Files.createDirectories(root.resolve("debs"))
    val usrBin: Path = home.resolve(".local/deb/usr/bin")
    val localBin: Path = Files.createDirectories(home.resolve(".local/bin"))
    private val stubBin = Files.createDirectories(root.resolve("stub"))
    private val failing = stubBin.resolve("apt-get.failing")
    private val failingSimulation = stubBin.resolve("apt-get.failing-simulation")
    /** An architecture that apt qualifies the package name with: neither dpkg's native one nor `all`. */
    private val foreign = if run(Path.of("dpkg"), "--print-architecture").trim == "amd64" then "arm64" else "amd64"
    private val resolved = Files.createFile(stubBin.resolve("apt-get.resolved"))
    private var resolvedVersions = Map.empty[String, String]
    executable(
      stubBin.resolve("apt-get"),
      """#!/bin/sh
        |lists= simulate=
        |for a in "$@"; do case "$a" in
        |  Dir::State::Lists=*) lists=${a#*=} ;;
        |  -s) simulate=yes ;;
        |esac; done
        |for a in "$@"; do case "$a" in
        |  update) mkdir -p "$lists"; : > "$lists/deb_Packages"; exit 0 ;;
        |  install)
        |    [ ! -e "$0.failing" ] || { echo "E: Failed to fetch"; exit 100; }
        |    [ -z "$simulate" ] || [ ! -e "$0.failing-simulation" ] || { echo "E: Broken packages"; exit 100; }
        |    if [ -n "$simulate" ]; then cat "$0.resolved"; else echo "1 newly installed"; fi
        |    exit 0 ;;
        |esac; done
        |exit 0
        |""".stripMargin,
    )
    assertEquals(sandboxAptGet("update"), 0)
    private val cache = Files.createDirectories(home.resolve(".local/deb/apt/cache/archives"))

    def sandboxAptGet(args: String*): Int = sandboxAptGetOutput(args*)(0)

    /** Runs the script and returns the exit status, and stdout and stderr together. */
    def sandboxAptGetOutput(args: String*): (Int, String) =
      val builder = ProcessBuilder((sh.toString +: script.toString +: args)*).redirectErrorStream(true)
      builder.environment().put("HOME", home.toString)
      builder.environment().put("PATH", s"$stubBin:${sys.env.getOrElse("PATH", "")}")
      val process = builder.start()
      val out = String(process.getInputStream.readAllBytes())
      (process.waitFor(), out)

    /** Places the archive in the cache as apt would after a download, and makes the following installs
      * resolve `pkg` to the archive. The stub uses apt's upgrade form when an earlier install resolved
      * `pkg` to a version. */
    def place(pkg: String, version: String, paths: String*): Unit =
      cached(pkg, version, "all", paths*)
      resolvesTo(pkg, version)

    /** Like `place`, for an archive of the foreign architecture, which apt names `pkg:architecture`. */
    def placeForeign(pkg: String, version: String, paths: String*): Unit =
      cached(pkg, version, foreign, paths*)
      resolvesTo(s"$pkg:$foreign", version)

    /** Places a foreign-architecture archive in the cache that no install resolves to. */
    def strandForeign(pkg: String, version: String, paths: String*): Unit =
      cached(pkg, version, foreign, paths*)

    private def resolvesTo(name: String, version: String): Unit =
      val upgrade = resolvedVersions.contains(name)
      resolvedVersions = resolvedVersions.updated(name, version)
      val lines = resolvedVersions.toVector.sorted.map: (resolvedName, resolvedVersion) =>
        val upgraded = if resolvedName == name && upgrade then "[0] " else ""
        s"Inst $resolvedName $upgraded($resolvedVersion Debian:13/stable [arch])\n"
      Files.writeString(resolved, lines.mkString)
      ()

    private def cached(pkg: String, version: String, architecture: String, paths: String*): Unit =
      val deb = buildDeb(debs, pkg, version, architecture, paths*)
      Files.copy(deb, cache.resolve(deb.getFileName), StandardCopyOption.REPLACE_EXISTING)
      ()

    /** Runs an install whose download fails after this archive reached the cache. */
    def failedInstall(pkg: String, version: String, paths: String*): Unit =
      cached(pkg, version, "all", paths*)
      Files.createFile(failing)
      try assertNotEquals(sandboxAptGet("install", pkg), 0, s"failed install of $pkg $version")
      finally Files.delete(failing)

    /** Runs an install whose download succeeds and whose simulation then fails. */
    def installFailingSimulation(pkg: String): (Int, String) =
      Files.createFile(failingSimulation)
      try sandboxAptGetOutput("install", pkg)
      finally Files.delete(failingSimulation)

    def install(pkg: String, version: String, paths: String*): Unit =
      place(pkg, version, paths*)
      assertEquals(sandboxAptGet("install", pkg), 0, s"install $pkg $version")

  private def fixture(check: Fixture => Unit): Unit =
    assume(tooling, "runs ko-sandbox-apt-get under /bin/sh with dpkg and tar")
    val root = Files.createTempDirectory("ko-sandbox-apt-get")
    try check(Fixture(root))
    finally deleteRecursively(root)

  test("an upgrade removes files the superseded version owned and the wrappers for its commands"):
    fixture: f =>
      f.install("demo", "1.9", "usr/bin/common", "usr/bin/old-only")
      assert(Files.exists(f.usrBin.resolve("old-only")), "1.9 shipped old-only")
      assert(Files.exists(f.localBin.resolve("old-only")), "old-only was wrapped")

      // 1.10 arrives beside 1.9 in the cache, as a mid-session `update` then `install` leaves it,
      // and sorts before 1.9 by filename. The install resolves only to 1.10.
      f.install("demo", "1.10", "usr/bin/common")
      assert(!Files.exists(f.usrBin.resolve("old-only")), "the upgrade removed old-only")
      assert(!Files.exists(f.localBin.resolve("old-only")), "the upgrade swept old-only's wrapper")
      assert(Files.exists(f.localBin.resolve("common")), "common stays wrapped")
      assertEquals(run(f.usrBin.resolve("common")), "demo common 1.10\n", "common is the newer version")

      // A rerun with the same cache extracts nothing new and fails nothing.
      assertEquals(f.sandboxAptGet("install", "demo"), 0)
      assert(!Files.exists(f.usrBin.resolve("old-only")), "the rerun kept old-only gone")

  test("an install resolving to an older version than the one extracted replaces it"):
    fixture: f =>
      f.install("demo", "2.0", "usr/bin/common", "usr/bin/new-only")
      // `install demo=1.0`: neither version is in the image's dpkg status, which is apt's baseline, so
      // apt resolves to 1.0 as a new install and reports no downgrade.
      f.install("demo", "1.0", "usr/bin/common", "usr/bin/old-only")
      assertEquals(run(f.usrBin.resolve("common")), "demo common 1.0\n", "common is the selected version")
      assert(Files.exists(f.localBin.resolve("old-only")), "1.0's own command is wrapped")
      assert(!Files.exists(f.usrBin.resolve("new-only")), "the command that only 2.0 shipped is removed")
      assert(!Files.exists(f.localBin.resolve("new-only")), "and so is its wrapper")

  test("a command of the same name another installer put in ~/.local/bin is left alone"):
    fixture: f =>
      val own = f.localBin.resolve("taken")
      executable(own, "#!/bin/sh\necho uv tool\n")
      f.place("demo", "1.0", "usr/bin/taken", "usr/bin/demo-unclaimed")
      val (status, output) = f.sandboxAptGetOutput("install", "demo")
      assertEquals(status, 0, output)
      assertEquals(run(own), "uv tool\n", "the other installer's command is untouched")
      assert(output.contains("left alone: taken"), output)
      val unclaimed = run(f.localBin.resolve("demo-unclaimed"))
      assertEquals(unclaimed, "demo demo-unclaimed 1.0\n", "an unclaimed name is wrapped")

  test("a file that moved to another package survives the upgrade that stopped shipping it"):
    fixture: f =>
      f.install("demo", "1.0", "usr/bin/moved")
      // The upgrade and the package that takes the file over arrive in one download. `demo-data`
      // sorts before `demo_2.0` by filename, so the script extracts demo-data's copy before demo's
      // cleanup runs.
      f.place("demo-data", "1.0", "usr/bin/moved")
      f.place("demo", "2.0")
      assertEquals(f.sandboxAptGet("install", "demo"), 0)
      assertEquals(run(f.usrBin.resolve("moved")), "demo-data moved 1.0\n", "demo-data's copy stays")
      assert(Files.exists(f.localBin.resolve("moved")), "and so does its wrapper")
      assertEquals(f.sandboxAptGet("install", "demo"), 0)
      assert(Files.exists(f.usrBin.resolve("moved")), "the rerun leaves the file alone")

  test("a deletion the upgrade could not make is retried, not recorded as done"):
    fixture: f =>
      val obsolete = f.home.resolve(".local/deb/usr/share/demo")
      f.install("demo", "1.9", "usr/bin/common", "usr/share/demo/old-only")
      // The obsolete file's directory refuses the deletion. 1.10 ships nothing under that directory,
      // so the extraction itself succeeds and only the cleanup fails.
      Files.setPosixFilePermissions(obsolete, PosixFilePermissions.fromString("r-xr-xr-x"))
      assume(!Files.isWritable(obsolete), "a directory this user cannot write to; root can")
      try
        f.place("demo", "1.10", "usr/bin/common")
        assertNotEquals(f.sandboxAptGet("install", "demo"), 0, "the refused deletion fails the install")
        assert(Files.exists(obsolete.resolve("old-only")), "old-only is still there")
      finally Files.setPosixFilePermissions(obsolete, PosixFilePermissions.fromString("rwxr-xr-x"))
      assertEquals(f.sandboxAptGet("install", "demo"), 0, "the retry")
      assert(!Files.exists(obsolete.resolve("old-only")), "the retry removed old-only")
      assert(!Files.exists(f.home.resolve(".local/deb/.unpacked/demo.new")), "the manifest is committed")

  test("an archive a failed download left in the cache is not unpacked by a later install"):
    fixture: f =>
      f.failedInstall("stale", "1.0", "usr/bin/stale-cmd")
      assert(!Files.exists(f.usrBin.resolve("stale-cmd")), "the failed install unpacked nothing")
      f.install("wanted", "1.0", "usr/bin/wanted-cmd")
      assert(Files.exists(f.localBin.resolve("wanted-cmd")), "the requested package is unpacked")
      assert(!Files.exists(f.usrBin.resolve("stale-cmd")), "the stranded archive stays unopened")
      assert(!Files.exists(f.localBin.resolve("stale-cmd")), "and gets no wrapper")
      // The install that does resolve to the archive unpacks the archive from the cache.
      f.install("stale", "1.0", "usr/bin/stale-cmd")
      assert(Files.exists(f.localBin.resolve("stale-cmd")), "a successful install of it unpacks it")

  test("an archive of a foreign architecture is unpacked under the qualified name apt resolves to"):
    fixture: f =>
      // The same package and version that the native install resolves to, stranded in the cache.
      f.strandForeign("demo", "1.0", "usr/bin/foreign-only")
      f.install("demo", "1.0", "usr/bin/native-only")
      assert(Files.exists(f.usrBin.resolve("native-only")), "the native archive is unpacked")
      assert(!Files.exists(f.usrBin.resolve("foreign-only")), "the bare name does not match the foreign archive")
      f.placeForeign("demo", "1.0", "usr/bin/foreign-only")
      assertEquals(f.sandboxAptGet("install", "demo"), 0)
      assert(Files.exists(f.usrBin.resolve("foreign-only")), "the qualified name does")
      assert(Files.exists(f.usrBin.resolve("native-only")), "and the native package keeps its own manifest")

  test("a failed simulation fails the install, saying why and where apt's output is"):
    fixture: f =>
      f.place("demo", "1.0", "usr/bin/demo-cmd")
      val (status, output) = f.installFailingSimulation("demo")
      assertNotEquals(status, 0)
      assert(output.contains("E: Broken packages"), output)
      assert(output.contains(".local/deb/apt/simulate.log"), output)
      assert(!Files.exists(f.usrBin.resolve("demo-cmd")), "nothing is unpacked")
