package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.util.concurrent.TimeUnit
import scala.jdk.CollectionConverters.*
import scala.util.matching.Regex

class KoReviewTest extends munit.FunSuite:

  private def run(timeoutSeconds: Long, command: String*): (Int, String) = runIn(timeoutSeconds, Map.empty, command*)

  private def runIn(timeoutSeconds: Long, environment: Map[String, String], command: String*): (Int, String) =
    // The output goes into a file, which nothing has to read while the process runs. A pipe that is read
    // only after the wait stalls a process that writes more than the pipe holds (doc/limitations.md,
    // "Pipes as small as 8 KiB").
    val output = Files.createTempFile("ko-review-test", ".log")
    val builder = ProcessBuilder(command*).redirectErrorStream(true).redirectOutput(output.toFile)
    environment.foreach((name, value) => builder.environment().put(name, value))
    val process = builder.start()
    try
      assert(process.waitFor(timeoutSeconds, TimeUnit.SECONDS), s"${command.head} exceeded $timeoutSeconds seconds")
      (process.exitValue(), Files.readString(output))
    finally
      process.destroyForcibly()
      Files.deleteIfExists(output)

  // ko-review's bin/ joins only the PATH of Claude's Bash tool, so a plain shell in the session, where
  // `sbt testFull` runs, cannot check that PATH entry. This test checks what the image sets instead: that the
  // plugins are readable, that Codex's copies equal theirs, and the helper's mode and link.
  test("the image's copies of the plugins are readable and ko-review's helper executable"):
    assume(Files.isRegularFile(Path.of("/etc/claude-code/managed-settings.json")), "runs inside the sandbox image")
    val plugins = Path.of("/etc/claude-code/plugins")
    for name <- ClaudePlugins.ImagePluginNames do
      val installed = plugins.resolve(name)
      assert(Files.isDirectory(installed), s"the image has no copy of the $name plugin")
      val unreadable = Files.walk(installed).filter(path => !Files.isReadable(path) ||
        (Files.isDirectory(path) && !Files.isExecutable(path))).map(_.toString).toList
      assertEquals(unreadable, java.util.List.of[String](), "paths the plugin loader cannot read")
      assertEquals(
        Files.readString(Path.of(s"/etc/codex/skills/$name/SKILL.md")),
        Files.readString(installed.resolve(s"skills/$name/SKILL.md")),
        s"Codex's copy of $name differs from the plugin's",
      )
    val helper = plugins.resolve("ko-review/bin/ko-review")
    assert(Files.isExecutable(helper), "bin/ko-review is not executable")
    assertEquals(Path.of("/usr/local/bin/ko-review").toRealPath(), helper.toRealPath())

  private val koCheck = Path.of("container/ko-agent-sandbox/claude-code/plugins/ko-check")

  // `/ko-re` must complete only to ko-review. Claude Code's menu also matches words of a skill's description
  // (ko-review/doc/design.md, "Who starts a review, and how").
  test("the ko-check skill's name and description leave `/ko-re` to ko-review"):
    val frontmatter = Files.readString(koCheck.resolve("skills/ko-check/SKILL.md")).split("(?m)^---$")(1)
    assert(frontmatter.contains("name: ko-check\n"), frontmatter)
    assert(!frontmatter.contains("ko-review"), frontmatter)

  // This test and the next copy PluginTest's, because the ko-review subproject shares no code with the launcher.
  test("the ko-check plugin validates"):
    val claude = HostDriver.onPath("claude")
    assume(claude.isDefined, "needs claude on PATH")
    val (status, output) = run(60, claude.get.toString, "plugin", "validate", koCheck.toString)
    assertEquals(status, 0, output)
    assert(output.contains("Validation passed"), output)

  // The test copies the skill, as the image installs it; the image's Containerfile gives the reason. In the image,
  // Codex also lists the installed copy, so the test looks for the path of its own. Codex can write a path with a label
  // for the skills directory, which it defines as "`r0` = `<directory>`".
  test("Codex loads a copy of the ko-check skill under its name"):
    val codex = HostDriver.onPath("codex")
    assume(codex.isDefined, "needs codex on PATH")
    val home = Files.createTempDirectory("ko-check-codex-home").toRealPath()
    try
      val skills = home.resolve(".agents/skills")
      val skill = skills.resolve("ko-check/SKILL.md")
      Files.createDirectories(skill.getParent)
      Files.copy(koCheck.resolve("skills/ko-check/SKILL.md"), skill)
      val codexHome = Files.createDirectories(home.resolve(".codex"))
      val (status, output) = runIn(60, Map("HOME" -> home.toString, "CODEX_HOME" -> codexHome.toString),
        codex.get.toString, "debug", "prompt-input")
      assertEquals(status, 0, output)
      val label = (raw"`(r\d+)` = `" + Regex.quote(skills.toString) + "`").r.findFirstMatchIn(output).map(_.group(1))
      val listed = s"(file: ${label.getOrElse(skills)}/ko-check/SKILL.md)"
      assert(output.split(raw"\\n").exists(line => line.startsWith("- ko-check: ") && line.contains(listed)), output)
    finally FileHelper.deleteRecursively(home)

  // The image fetches the helper's dependencies at build time (the Containerfile), so a jar missing from lib/ shows
  // only when the helper runs.
  test("the image's helper runs with the jars that the image fetched"):
    assume(Files.isRegularFile(Path.of("/etc/claude-code/managed-settings.json")), "runs inside the sandbox image")
    val (status, output) = run(20, "/usr/local/bin/ko-review", "digest")
    assertEquals(status, 0, output)
    assert(output.contains("\"contentDigest\""), output)
    // The fetch is intransitive, so lib/ holds the helper's jar and one jar per listed module, nothing more.
    val lib = Path.of("/etc/claude-code/plugins/ko-review/lib")
    val listed = Files.readAllLines(lib.resolve("dependencies.txt")).asScala.toVector.filter(_.nonEmpty)
      .map(_.split(':') match { case Array(_, name, version) => s"$name-$version.jar" })
    val jars = Files.list(lib).iterator().asScala.map(_.getFileName.toString).filter(_.endsWith(".jar")).toVector
    assertEquals(jars.sorted, ("ko-review.jar" +: listed).sorted)
