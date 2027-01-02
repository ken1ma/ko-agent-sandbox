package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.nio.file.attribute.PosixFilePermissions.fromString as permissions

import AgentSandboxLauncher.Reader
import RunOnHostProvisioning.*
import RunOnHostPrereqs.Program

class RunOnHostProvisioningTest extends UnixHostSuite:

  def unixHostClue = "--run-on-host runs only on macOS, and the fixtures are POSIX files"

  private def executable(path: Path): Path =
    Files.createDirectories(path.getParent)
    Files.setPosixFilePermissions(Files.createFile(path), permissions("rwxr-xr-x"))
    path

  /** A build directory whose build.mill.yaml names Mill `version` and the JVM `jvm`, `system` by default. */
  private def millBuild(dir: Path, version: String = "1.1.9", jvm: String = "system"): Path =
    executable(dir.resolve("mill"))
    Files.writeString(dir.resolve("build.mill.yaml"), s"mill-version: $version\nmill-jvm-version: $jvm\n")
    dir

  /** A build directory whose wrapper names Gradle 9.7.1, with or without the script beside it. */
  private def gradleBuild(dir: Path, withScript: Boolean = true): Path =
    val properties = Files.createDirectories(dir.resolve("gradle/wrapper")).resolve("gradle-wrapper.properties")
    Files.writeString(properties, "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.7.1-bin.zip\n")
    if withScript then executable(dir.resolve("gradlew"))
    dir

  private val GradleDistributionDir = ".gradle/wrapper/dists/gradle-9.7.1-bin/1w1c7tv4s851m17nbqdsro2tv"

  private val MvnDistributionUrl =
    "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip"

  /** A workspace whose only-script wrapper names Maven 3.9.16. */
  private def mvnProject(dir: Path): Path =
    Files.writeString(executable(dir.resolve("mvnw")), "#!/bin/sh\nhash_string() {\n}\n")
    val properties = Files.createDirectories(dir.resolve(".mvn/wrapper")).resolve("maven-wrapper.properties")
    Files.writeString(properties, s"distributionUrl=$MvnDistributionUrl\n")
    dir

  test("the scan finds every build directory of the programs, the workspace first, entering no link, .git or boundary"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")))
    gradleBuild(workspace)
    mvnProject(workspace)
    gradleBuild(workspace.resolve("services/api"))
    mvnProject(Files.createDirectories(workspace.resolve("services/legacy")))
    millBuild(workspace.resolve("lib/b"))
    millBuild(workspace.resolve("lib/a"))
    millBuild(workspace.resolve(".git/hooks"))
    gradleBuild(workspace.resolve(".ko-agent-sandbox/run-on-host"))
    millBuild(workspace.resolve("out/nested/.git/tricky"))
    val elsewhere = millBuild(Files.createDirectories(root.resolve("elsewhere")))
    Files.createSymbolicLink(workspace.resolve("linked"), elsewhere)
    Files.createSymbolicLink(workspace.resolve("mill-link"), elsewhere.resolve("mill"))
    Files.createFile(Files.createDirectories(workspace.resolve("plain")).resolve("mill"))

    assertEquals(
      buildDirectories(workspace, Set(Program.Mill, Program.Gradle, Program.Mvn)),
      Vector(
        BuildDirectory(Program.Mvn, workspace),
        BuildDirectory(Program.Mill, workspace),
        BuildDirectory(Program.Gradle, workspace),
        BuildDirectory(Program.Mill, workspace.resolve("lib/a")),
        BuildDirectory(Program.Mill, workspace.resolve("lib/b")),
        BuildDirectory(Program.Gradle, workspace.resolve("services/api")),
      ),
    )
    assertEquals(
      buildDirectories(workspace, Set(Program.Gradle)),
      Vector(
        BuildDirectory(Program.Gradle, workspace),
        BuildDirectory(Program.Gradle, workspace.resolve("services/api")),
      ),
    )
    assertEquals(buildDirectories(workspace, Set(Program.Sbt)), Vector.empty)

    assume(System.getProperty("user.name") != "root", "root lists everything")
    val unlistable = millBuild(Files.createDirectories(workspace.resolve("closed/inner"))).getParent
    Files.setPosixFilePermissions(unlistable, permissions("---------"))
    try
      val names = buildDirectories(workspace, Set(Program.Mill)).map(_.path.getFileName.toString)
      assertEquals(names, Vector("project", "a", "b"))
    finally Files.setPosixFilePermissions(unlistable, permissions("rwxr-xr-x"))
    assertEquals(buildDirectories(workspace.resolve("lib"), Set(Program.Mvn)), Vector.empty)

  test("a missing mill launcher is provisionable by the bootstrap under MILL_VERSION; other refusals are notices"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")))
    val env = Map("HOME" -> root.toString)
    val build = BuildDirectory(Program.Mill, workspace)
    val downloads = root.resolve(".cache/mill/download")

    val missing = finding(build, env.get)
    assertEquals(
      missing,
      Some(Finding.Provisionable(
        Program.Mill, workspace,
        "mill executable: mill's JVM launcher 1.1.9-jvm is not provisioned under ~/.cache/mill/download; run " +
          "`MILL_VERSION=1.1.9-jvm ./mill version` once on the host",
        Vector("./mill", "version"), Map("MILL_VERSION" -> "1.1.9-jvm"),
      )),
    )
    assertEquals(
      missing.map(_.asInstanceOf[Finding.Provisionable]).map(rendered), Some("MILL_VERSION=1.1.9-jvm ./mill version"),
    )

    executable(downloads.resolve("1.1.9"))
    assertEquals(finding(build, env.get), None)

    val native = millBuild(Files.createDirectories(root.resolve("native")), version = "1.1.9-native")
    assertEquals(
      finding(BuildDirectory(Program.Mill, native), env.get).map(_.wording).exists(_.contains("native launcher")),
      true,
    )
    val unnamed = Files.createDirectories(root.resolve("unnamed"))
    executable(unnamed.resolve("mill"))
    val notice = finding(BuildDirectory(Program.Mill, unnamed), env.get)
    assert(clue(notice).exists(_.isInstanceOf[Finding.Notice]))

  test("a JDK for a JVM id that mill's java-home file does not record is provisionable by the same run"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")), jvm = "temurin:25")
    val env = Map("HOME" -> root.toString)
    val build = BuildDirectory(Program.Mill, workspace)
    val downloads = root.resolve(".cache/mill/download")
    val coursier = root.resolve("Library/Caches/Coursier")
    val jdk = coursier.resolve("arc/https/github.com/adoptium/jdk-25/Contents/Home")
    executable(jdk.resolve("bin/java"))
    val javaHome = workspace.resolve("out/mill-daemon/cache/java-home")
    def record(home: Path): Unit =
      Files.createDirectories(javaHome.getParent)
      Files.writeString(javaHome, s"""["temurin:25:0.0.4-162-4be9be:","$home"]""")

    // The check asks for the launcher first, because the run that downloads the launcher also resolves the id.
    assert(clue(finding(build, env.get)).exists(_.wording.startsWith("mill executable: ")))
    executable(downloads.resolve("1.1.9"))
    val unprovisioned = Some(Finding.Provisionable(
      Program.Mill, workspace,
      "mill jvm: the JDK for mill-jvm-version temurin:25 is not provisioned: " +
        "out/mill-daemon/cache/java-home does not record it; run `MILL_VERSION=1.1.9-jvm ./mill version` once " +
        "on the host",
      Vector("./mill", "version"), Map("MILL_VERSION" -> "1.1.9-jvm"),
    ))
    assertEquals(finding(build, env.get), unprovisioned)

    record(jdk)
    assertEquals(finding(build, env.get), None)

    // No run fixes a home that a command planted: the user deletes the file.
    val planted = workspace.resolve("jdk")
    executable(planted.resolve("bin/java"))
    record(planted)
    val notCoursier = finding(build, env.get)
    assert(clue(notCoursier).exists(_.isInstanceOf[Finding.Notice]))
    val inArchiveCache = "no JDK inside the Coursier archive cache ~/Library/Caches/Coursier/arc "
    assert(notCoursier.exists(_.wording.contains(inArchiveCache)))

    // The check reads the cache only as the build's own file: through a link, the file counts as absent.
    record(jdk)
    val elsewhere = Files.move(workspace.resolve("out/mill-daemon/cache"), root.resolve("cache-elsewhere"))
    Files.createSymbolicLink(workspace.resolve("out/mill-daemon/cache"), elsewhere)
    assertEquals(finding(build, env.get), unprovisioned)
    Files.delete(workspace.resolve("out/mill-daemon/cache"))
    Files.move(elsewhere, workspace.resolve("out/mill-daemon/cache"))
    Files.move(javaHome, root.resolve("java-home-elsewhere"))
    Files.createSymbolicLink(javaHome, root.resolve("java-home-elsewhere"))
    assertEquals(finding(build, env.get), unprovisioned)

  test("a JDK for a JVM id under Mill 0 is a notice: no host run records one"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")), version = "0.12.17", jvm = "temurin:25")
    executable(root.resolve(".cache/mill/download/0.12.17"))
    val found = finding(BuildDirectory(Program.Mill, workspace), Map("HOME" -> root.toString).get)
    assert(clue(found).exists(_.isInstanceOf[Finding.Notice]))
    assert(found.exists(_.wording.contains("set mill-jvm-version to `system`")))

  test("an unset mill-jvm-version is provisionable by the same run from mill 1.1.0 on, and a notice before"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")))
    def nameMillVersion(version: String): Unit =
      Files.writeString(workspace.resolve("build.mill.yaml"), s"mill-version: $version\n")
    nameMillVersion("1.1.9")
    val env = Map("HOME" -> root.toString)
    val build = BuildDirectory(Program.Mill, workspace)
    val downloads = root.resolve(".cache/mill/download")
    val jdk = root.resolve("Library/Caches/Coursier/arc/https/cdn.azul.com/zulu21/zulu-21.jdk/Contents/Home")
    executable(jdk.resolve("bin/java"))

    assert(clue(finding(build, env.get)).exists(_.wording.startsWith("mill executable: ")))
    executable(downloads.resolve("1.1.9"))
    assertEquals(
      finding(build, env.get),
      Some(Finding.Provisionable(
        Program.Mill, workspace,
        "mill jvm: the JDK that mill runs on while mill-jvm-version is unset is not provisioned: " +
          "out/mill-daemon/cache/java-home does not record it; run `MILL_VERSION=1.1.9-jvm ./mill version` once " +
          "on the host",
        Vector("./mill", "version"), Map("MILL_VERSION" -> "1.1.9-jvm"),
      )),
    )
    val javaHome = Files.createDirectories(workspace.resolve("out/mill-daemon/cache")).resolve("java-home")
    Files.writeString(javaHome, s"""["zulu:21:0.0.4-162-4be9be:","$jdk"]""")
    assertEquals(finding(build, env.get), None)

    // No run provisions the JVM before Mill 1.1.0, and the notice comes before the check asks for the launcher.
    nameMillVersion("1.0.6")
    val unset = finding(build, env.get)
    assert(clue(unset).exists(_.isInstanceOf[Finding.Notice]))
    assert(unset.exists(_.wording.startsWith("mill jvm: mill-jvm-version is unset")))

  test("a missing Gradle distribution is provisionable by gradlew, and a notice without one"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = gradleBuild(Files.createDirectories(root.resolve("project")))
    val env = Map("HOME" -> root.toString)
    val build = BuildDirectory(Program.Gradle, workspace)

    val missing = finding(build, env.get)
    assertEquals(
      missing,
      Some(Finding.Provisionable(
        Program.Gradle, workspace,
        "gradle distribution: Gradle from https://services.gradle.org/distributions/gradle-9.7.1-bin.zip is not " +
          s"unpacked at ~/$GradleDistributionDir; run `./gradlew --version` once on the host",
        Vector("./gradlew", "--version"), Map.empty,
      )),
    )

    val scriptless = gradleBuild(Files.createDirectories(root.resolve("scriptless")), withScript = false)
    val notice = finding(BuildDirectory(Program.Gradle, scriptless), env.get)
    assert(clue(notice).exists(_.isInstanceOf[Finding.Notice]))
    assert(notice.exists(_.wording.endsWith("and the build directory has no executable `gradlew` to run")))

    executable(root.resolve(GradleDistributionDir).resolve("gradle-9.7.1/bin/gradle"))
    assertEquals(finding(build, env.get), None)

  test("a missing Maven distribution is provisionable by the workspace's mvnw"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = mvnProject(Files.createDirectories(root.resolve("project")))
    val env = Map("HOME" -> root.toString)
    val build = BuildDirectory(Program.Mvn, workspace)
    val distribution = RunOnHostPrereqs.mvnDistributionDir(root.resolve(".m2"), MvnDistributionUrl)

    assertEquals(
      finding(build, env.get),
      Some(Finding.Provisionable(
        Program.Mvn, workspace,
        s"mvn distribution: Maven from $MvnDistributionUrl is not unpacked at ~/${root.relativize(distribution)}; " +
          "run `./mvnw --version` once on the host",
        Vector("./mvnw", "--version"), Map.empty,
      )),
    )
    executable(distribution.resolve("bin/mvn"))
    assertEquals(finding(build, env.get), None)

    Files.writeString(workspace.resolve("mvnw"), "#!/bin/sh\nexec java -jar .mvn/wrapper/maven-wrapper.jar\n")
    val notice = finding(build, env.get)
    assert(clue(notice).exists(_.isInstanceOf[Finding.Notice]))
    assert(notice.exists(_.wording.contains("only-script")))

  test("provisioning reports every finding, runs only on an explicit yes, and rechecks after the run"):
    val workspace = Path.of("/Users/u/project")
    val provisionable: Finding.Provisionable = Finding.Provisionable(
      Program.Mill, workspace, "mill executable: not provisioned", Vector("./mill", "version"),
      Map("MILL_VERSION" -> "1.1.9-jvm"),
    )
    val notice = Finding.Notice(Program.Gradle, workspace.resolve("api"), "gradle wrapper: unreadable")
    val builds =
      Vector(BuildDirectory(Program.Gradle, workspace.resolve("api")), BuildDirectory(Program.Mill, workspace))
    def provisioned(
      reader: Option[Reader], exit: Either[String, Int], after: Option[Finding],
    ): (Vector[String], Vector[Finding.Provisionable]) =
      val reports = Vector.newBuilder[String]
      val runs = Vector.newBuilder[Finding.Provisionable]
      var ran = false
      val finding: BuildDirectory => Option[Finding] = build =>
        if build.program == Program.Gradle then Some(notice)
        else if ran then after
        else Some(provisionable)
      provision(
        builds, finding, reader,
        run = provisionable => { runs += provisionable; ran = true; exit }, report = reports += _,
      )
      (reports.result(), runs.result())

    def answering(answers: String*): (Reader, () => Vector[String]) =
      val prompts = Vector.newBuilder[String]
      val remaining = answers.iterator
      (Reader(prompts += _, () => if remaining.hasNext then Some(remaining.next()) else None), () => prompts.result())

    val expectedReports = Vector(
      "run-on-host gradle in /Users/u/project/api: gradle wrapper: unreadable",
      "run-on-host mill in /Users/u/project: mill executable: not provisioned",
    )
    assertEquals(provisioned(None, Right(0), None), (expectedReports, Vector.empty))

    val (declining, declinedPrompts) = answering("n")
    assertEquals(provisioned(Some(declining), Right(0), None), (expectedReports, Vector.empty))
    assertEquals(
      declinedPrompts(),
      Vector("run `MILL_VERSION=1.1.9-jvm ./mill version` in /Users/u/project now, unconfined on the host? [y/N] "),
    )
    // The question appears in the color of a weakened boundary, and the answer after it appears in the terminal's own
    // color.
    val (tinted, tintedPrompts) = answering("n")
    provision(
      builds.drop(1), _ => Some(provisionable), Some(tinted.copy(color = true)), run = _ => Right(0),
      report = _ => (),
    )
    assertEquals(
      tintedPrompts(),
      Vector(
        "\u001b[38;5;208mrun `MILL_VERSION=1.1.9-jvm ./mill version` in /Users/u/project now, unconfined on the " +
          "host?\u001b[0m [y/N] ",
      ),
    )
    val (silent, _) = answering()
    assertEquals(provisioned(Some(silent), Right(0), None)._2, Vector.empty)

    val (agreeing, _) = answering("y")
    assertEquals(provisioned(Some(agreeing), Right(0), None), (expectedReports, Vector(provisionable)))

    val (agreeingToFailure, _) = answering("yes")
    assertEquals(
      provisioned(Some(agreeingToFailure), Right(3), None)._1,
      expectedReports :+ "`MILL_VERSION=1.1.9-jvm ./mill version` in /Users/u/project exited 3",
    )
    val (agreeingToNoStart, _) = answering("y")
    assertEquals(
      provisioned(Some(agreeingToNoStart), Left("No such file"), None)._1,
      expectedReports :+ "`MILL_VERSION=1.1.9-jvm ./mill version` could not start: No such file",
    )
    val (agreeingInVain, _) = answering("y")
    assertEquals(
      provisioned(Some(agreeingInVain), Right(0), Some(provisionable))._1,
      expectedReports :+ "after the run, mill in /Users/u/project: mill executable: not provisioned",
    )

  test("a build directory is checked when its turn comes, so the user is asked once for a run that provisions two"):
    val root = Files.createTempDirectory("provisioning").toRealPath()
    val workspace = millBuild(Files.createDirectories(root.resolve("project")))
    millBuild(workspace.resolve("lib"))
    val env = Map("HOME" -> root.toString)
    val prompts = Vector.newBuilder[String]
    val reports = Vector.newBuilder[String]
    val reader = Reader(prompts += _, () => Some("y"))
    provision(
      buildDirectories(workspace, Set(Program.Mill)), finding(_, env.get), Some(reader),
      run = _ =>
        executable(root.resolve(".cache/mill/download/1.1.9"))
        Right(0),
      report = reports += _,
    )
    assertEquals(prompts.result().size, 1)
    assertEquals(reports.result().size, 1)

  test("what the workspace supplies is shown spelled out, never acted on by the terminal"):
    val workspace = Path.of("/Users/u/project/a\u001b[2Kb\rc")
    val provisionable: Finding.Provisionable = Finding.Provisionable(
      Program.Mill, workspace, "mill executable: 1.1.9\u001b[2K-jvm is not provisioned", Vector("./mill", "version"),
      Map("MILL_VERSION" -> "1.1.9\u001b[2K-jvm"),
    )
    val prompts = Vector.newBuilder[String]
    val reports = Vector.newBuilder[String]
    provision(
      Vector(BuildDirectory(Program.Mill, workspace)), _ => Some(provisionable),
      Some(Reader(prompts += _, () => Some("n"))), run = _ => Right(0), report = reports += _,
    )
    assertEquals(
      reports.result(),
      Vector(
        // displayPath spells the directory as $'...', which a shell reads back as the same path, and the finding
        // follows, spelled out.
        "run-on-host mill in $'/Users/u/project/a\\x1b[2Kb\\rc': mill executable: 1.1.9\\x1b[2K-jvm is not provisioned",
      ),
    )
    assertEquals(
      prompts.result(),
      Vector(
        "run `MILL_VERSION=$'1.1.9\\x1b[2K-jvm' ./mill version` in $'/Users/u/project/a\\x1b[2Kb\\rc' now, " +
          "unconfined on the host? [y/N] ",
      ),
    )

  test("the run happens in the build directory with the variables added to the launcher's environment"):
    val build = Files.createTempDirectory("provisioning").toRealPath()
    val script = build.resolve("mill")
    Files.writeString(script, "#!/bin/sh\nprintf '%s %s' \"$MILL_VERSION\" \"$PWD\" > witness\nexit 4\n")
    Files.setPosixFilePermissions(script, permissions("rwxr-xr-x"))
    val provisionable: Finding.Provisionable = Finding.Provisionable(
      Program.Mill, build, "", Vector("./mill", "version"), Map("MILL_VERSION" -> "1.1.9-jvm"),
    )
    assertEquals(runInBuildDirectory(provisionable), Right(4))
    assertEquals(Files.readString(build.resolve("witness")), s"1.1.9-jvm $build")
    assert(runInBuildDirectory(provisionable.copy(command = Vector("./absent"))).isLeft)
