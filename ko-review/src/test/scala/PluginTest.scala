package koreview

import java.nio.file.{Files, Path}
import scala.jdk.CollectionConverters.*
import scala.util.Using
import scala.util.matching.Regex
import HelperFixture.{json, run}

/** The plugin's files: the manifest, the skill, the prompts and the schema agree with the helper, and the assembled
  * plugin is what Claude Code and Codex install. */
class PluginTest extends munit.FunSuite:

  private val plugin = HelperFixture.PluginRoot
  private val assembled = Path.of(System.getProperty("ko-review.assembled-plugin"))

  private val Skills = Vector("ko-review")

  private def onPath(program: String): Option[Path] =
    sys.env.getOrElse("PATH", "").split(java.io.File.pathSeparator).map(Path.of(_, program)).find(Files.isExecutable)

  test("the manifest and the skill agree on names, and the skill names the helper's commands"):
    assertEquals(json(Files.readString(plugin.resolve("claude-plugin/plugin.json"))).hcursor.get[String]("name"),
      Right("ko-review"))
    val skillDirectories = Using.resource(Files.list(plugin.resolve("skills")))(_.iterator.asScala.toVector)
    assertEquals(skillDirectories.map(_.getFileName.toString).sorted, Skills)
    for name <- Skills do
      assert(Files.readString(plugin.resolve(s"skills/$name/SKILL.md")).contains(s"name: $name\n"), name)
    val skill = Files.readString(plugin.resolve("skills/ko-review/SKILL.md"))
    assert(skill.contains("Run the `ko-check` skill"))
    assert(skill.contains("`## Suggestions`")) // the author answers every suggestion, the prompt says
    assert(skill.contains("ko-review start REVIEWER --message-file"))
    assert(skill.contains("ko-review defaults REVIEWER"))
    assert(skill.contains("ko-review transcript REVIEW_ID --turn N"))
    for command <- Seq("continue", "escalate", "check-approval") do
      assert(skill.contains(s"ko-review $command REVIEW_ID"), command)
    for name <- Reviewer.all.map(_.name) do assert(skill.contains(s"`$name`"), name) // the reviewer question offers it
    assert(Files.isExecutable(plugin.resolve("bin/ko-review")))

  test("the schema, the prompts and the helper agree on the result's shape"):
    val schema = json(Files.readString(plugin.resolve("schemas/review-result.schema.json"))).hcursor
    def strings(cursor: io.circe.ACursor) = cursor.as[Vector[String]].toOption.get.toSet
    import ResultValidation.*
    assertEquals(strings(schema.downField("required")), ResultKeys)
    assertEquals(strings(schema.downField("properties").downField("disposition").downField("enum")), Dispositions)
    val findings = schema.downField("properties").downField("findings").downField("items")
    assertEquals(strings(findings.downField("required")), FindingKeys)
    assertEquals(strings(findings.downField("properties").downField("severity").downField("enum")), Severities)
    val suggestions = schema.downField("properties").downField("suggestions").downField("items")
    assertEquals(strings(suggestions.downField("required")), SuggestionKeys)
    assertEquals(strings(suggestions.downField("properties").downField("kind").downField("enum")), SuggestionKinds)
    assertEquals(strings(schema.downField("properties").downField("userDecision").downField("anyOf").downN(1)
      .downField("required")), UserDecisionKeys)
    val prompt = Files.readString(plugin.resolve("prompts/reviewer.md"))
    for word <- Seq("`findings`", "`suggestions`", "`userDecision`") ++ Dispositions do assert(prompt.contains(word))
    assert(Files.readString(plugin.resolve("prompts/continue.md")).contains("suggestion"))
    // The reviewer and the author escalate on one condition, in the same words (ko-review/doc/design.md, "The cycle").
    val userDecides = "what the user owns, the task's scope, ownership of the work, a recorded decision, a product " +
      "requirement or a risk acceptance, or a disagreement evidence cannot settle"
    def words(text: String) = text.split("\\s+").mkString(" ")
    assert(words(prompt).contains(userDecides))
    assert(words(Files.readString(plugin.resolve("skills/ko-review/SKILL.md"))).contains(userDecides))

  test("the assembly renames the manifest's directory, adds the version and the jar, and lists the dependencies"):
    val manifest = json(Files.readString(assembled.resolve(".claude-plugin/plugin.json"))).hcursor
    assertEquals(manifest.get[String]("name"), Right("ko-review"))
    assert(manifest.get[String]("version").isRight)
    assert(!Files.exists(assembled.resolve("claude-plugin")))
    assert(Files.isRegularFile(assembled.resolve("lib/ko-review.jar")))
    val dependencies = Files.readAllLines(assembled.resolve("lib/dependencies.txt")).asScala.toVector
    assert(dependencies.exists(_.startsWith("io.circe:circe-core_3:")), dependencies.toString)
    assert(dependencies.forall(_.split(':').length == 3), dependencies.toString)
    assert(!dependencies.exists(_.contains("munit")), "test dependencies stay out")
    assert(Files.isExecutable(assembled.resolve("bin/ko-review")))
    for name <- Skills do
      assertEquals(Files.readString(assembled.resolve(s"skills/$name/SKILL.md")),
        Files.readString(plugin.resolve(s"skills/$name/SKILL.md")))

  // Main.javaCommand gives the reason. The warning itself needs another JVM's startup at the right moment.
  test("the helper's JVM and the JVMs it starts keep no perf data file"):
    assume(!scala.util.Properties.isWin, "bin/ko-review is a /bin/sh script")
    // The JVM prints its flags before it loads the main class, which fails here: the assembly's lib/ lacks the
    // dependencies.
    val helper = Seq(assembled.resolve("bin/ko-review").toString, "--help")
    for command <- Seq(helper, HelperFixture.JavaCommand :+ "-version") do
      val (_, out, err) =
        run(Path.of("").toAbsolutePath, Map("JDK_JAVA_OPTIONS" -> "-XX:+PrintFlagsFinal"), command)
      assert(out.linesIterator.exists(_.matches(raw"\s*bool UsePerfData\s*= false\s.*")), s"$command: $err")

  test("the assembled plugin validates"):
    val claude = onPath("claude")
    assume(claude.isDefined, "needs claude on PATH")
    val (status, out, err) = run(Path.of("").toAbsolutePath, Map.empty,
      Seq(claude.get.toString, "plugin", "validate", assembled.toString))
    assertEquals(status, 0, out + err)
    assert(out.contains("Validation passed"), out)

  // The test copies the skills, as the image installs them; the image's Containerfile gives the reason. In the image,
  // Codex also lists the installed copies, so the test looks for the paths of its own. Codex can write a path with a
  // label for the skills directory, which it defines as "`r0` = `<directory>`".
  test("Codex loads a copy of each skill under its name"):
    val codex = onPath("codex")
    assume(codex.isDefined, "needs codex on PATH")
    val home = Files.createTempDirectory("ko-review-codex-home").toRealPath()
    try
      val skills = home.resolve(".agents/skills")
      for name <- Skills do
        val skill = skills.resolve(s"$name/SKILL.md")
        Files.createDirectories(skill.getParent)
        Files.copy(plugin.resolve(s"skills/$name/SKILL.md"), skill)
      val codexHome = Files.createDirectories(home.resolve(".codex"))
      val (status, out, err) = run(home, Map("HOME" -> home.toString, "CODEX_HOME" -> codexHome.toString),
        Seq(codex.get.toString, "debug", "prompt-input"))
      assertEquals(status, 0, out + err)
      val label = (raw"`(r\d+)` = `" + Regex.quote(skills.toString) + "`").r.findFirstMatchIn(out).map(_.group(1))
      for name <- Skills do
        val listed = s"(file: ${label.getOrElse(skills)}/$name/SKILL.md)"
        assert(out.split(raw"\\n").exists(line => line.startsWith(s"- $name: ") && line.contains(listed)), out)
    finally HelperFixture.deleteTree(home)
