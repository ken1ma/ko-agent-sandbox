// The launcher's side of the file rules: the grammar and its refusals, the defaults, the workspace's
// file as read, and the text the workspace policy exchanges.

package agentsandbox.launcher

import java.nio.file.Files

import FileRules.*

class FileRulesTest extends munit.FunSuite:

  private def lines(text: String): Vector[Line] =
    parse(text, "rule").fold(why => fail(why), identity)

  private def refused(text: String, token: String)(using munit.Location): Unit =
    parse(text, "rule") match
      case Right(parsed) => fail(s"$text was accepted as $parsed")
      case Left(why)     => assert(why.contains(token), why)

  test("a line is a word and a name, comments and blank lines as in egress/rule"):
    assertEquals(
      lines("# editor\nread-only .vscode   # tasks\n\nwritable .vscode/settings.json\nread-only *.code-workspace\n"),
      Vector(
        Line(Word.ReadOnly, ".vscode"),
        Line(Word.Writable, ".vscode/settings.json"),
        Line(Word.ReadOnly, "*.code-workspace"),
      ),
    )

  test("every ambiguous line is refused, and the refusal says what a line may contain"):
    refused("allow .vscode\n", "neither read-only nor writable")
    refused("read-only\n", "one word and one name")
    refused("read-only .vscode .idea\n", "one word and one name")
    refused("read-only /.vscode\n", "leading, trailing or doubled")
    refused("read-only .vscode/\n", "leading, trailing or doubled")
    refused("read-only a//b\n", "leading, trailing or doubled")
    refused("read-only ../x\n", "`.` or `..`")
    refused("read-only ./x\n", "`.` or `..`")
    refused("read-only .VSCode\n", "lowercase")
    refused("read-only .vs#code\n", "only a-z")
    refused("read-only naïve\n", "only a-z")
    refused("read-only [ab]\n", "only a-z")
    refused("writable .git/hooks\n", "`.git` is protected by the workspace policy itself")
    refused("read-only apps/.ko-agent-sandbox\n", "`.ko-agent-sandbox` is protected by the workspace policy itself")

  test("the defaults parse, protect the agents' and editors' files, and end with the dependency directory"):
    val names = Defaults.map(_.name)
    Vector(
      ".claude/settings.json", ".mcp.json", ".codex/config.toml", ".gemini/settings.json", ".agents/hooks.json",
      ".kiro/hooks", ".github/hooks", ".opencode", ".husky", ".pre-commit-config.yaml", ".repo/repo", ".vscode",
      ".hg/hgrc", ".hg/hgrc-not-shared", ".hg/sharedpath", ".idea", ".devcontainer", "mise.toml", ".tool-versions",
      ".miserc.toml", ".lfsconfig",
    ).foreach(name => assert(names.contains(name), name))
    assertEquals(Defaults.last, Line(Word.Writable, "node_modules"))
    assertEquals(Defaults.count(_.word == Word.Writable), 1)
    // A file that a model reads and no host program runs stays writable, and so does direnv's
    // .envrc, which direnv blocks once it changes.
    Vector("CLAUDE.md", "AGENTS.md", ".cursor/rules", ".agents/skills", ".envrc")
      .foreach(name => assert(!names.contains(name), name))

  test("a session gets the defaults, then the workspace's lines, and the launch lists every line once"):
    val written = lines("writable .claude/skills\nwritable .vscode/settings.json\n")
    assertEquals(resolve(written), Defaults ++ written)
    val workspaceFile = Some(("writable .claude/skills\nwritable .vscode/settings.json", written))
    assertEquals(
      launchLines(workspaceFile, color = false),
      Vector(
        ".ko-agent-sandbox/file/rule: 2 widening lines",
        "  writable: .claude/skills, .vscode/settings.json",
      ),
    )
    val narrowing = lines("read-only .envrc\n")
    assertEquals(
      launchLines(Some(("read-only .envrc", narrowing)), color = false),
      Vector(".ko-agent-sandbox/file/rule: read-only .envrc"),
    )
    assertEquals(launchLines(None, color = false), Vector.empty)

  test("a joined mount's rules are described beyond the defaults, and read back from the daemon's text"):
    val extra = lines("writable .claude/skills\nread-only .envrc\n")
    val text = ruleFileText(Defaults ++ extra, Vector("/mnt/c"), hostDrives(HostCommands.Os.Windows))
    assertEquals(parseRuleFileText(text), Right(Defaults ++ extra))
    assertEquals(
      runningLaunchLines(Defaults ++ extra, color = false),
      Vector(
        "the running mount's file rules: 1 widening line",
        "  writable .claude/skills",
        "the running mount's file rules, other lines: read-only .envrc",
      ),
    )
    assertEquals(
      runningLaunchLines(Defaults, color = false),
      Vector("the running mount's file rules: the launcher-owned defaults"),
    )
    // The launch describes in full a mount that a launcher with other defaults started.
    val otherDefaults = lines("read-only .vscode\n")
    assertEquals(
      runningLaunchLines(otherDefaults, color = false),
      Vector("the running mount's file rules: read-only .vscode"),
    )
    assert(parseRuleFileText("host-view /\nallow .vscode\n").swap.exists(_.contains("allow .vscode")))

  test("a command without a launch's set reads the workspace's lines, and a launch's set reads back from its file"):
    val dir = Files.createTempDirectory("file-rules-workspace")
    try
      assertEquals(ofWorkspace(dir), Right(Resolved(Defaults, Vector.empty, Vector.empty)))
      Files.createDirectories(dir.resolve(".ko-agent-sandbox/file"))
      Files.writeString(dir.resolve(".ko-agent-sandbox/file/rule"), "read-only .envrc\n")
      assertEquals(ofWorkspace(dir).map(_.lines.last), Right(Line(Word.ReadOnly, ".envrc")))
      val resolved = Resolved(Vector(Line(Word.ReadOnly, ".vscode")), Vector(".husky/_"), Vector("tools"))
      val file = dir.resolve("file-rules.resolved")
      Files.writeString(file, resolved.text)
      assertEquals(readResolved(file), Right(resolved))
      assert(readResolved(dir.resolve("absent")).swap.exists(_.contains("cannot read the file rules")))
    finally FileHelper.deleteRecursively(dir)

  test("the workspace's file is read under the boundary directory's refusals"):
    val dir = Files.createTempDirectory("file-rules-test")
    try
      val fileDir = dir.resolve("file")
      assertEquals(readRuleFile(fileDir), Right(None))
      Files.createDirectories(fileDir)
      Files.writeString(fileDir.resolve("rule"), "read-only .envrc\n")
      assertEquals(readRuleFile(fileDir), Right(Some(("read-only .envrc", Vector(Line(Word.ReadOnly, ".envrc"))))))
      Files.writeString(fileDir.resolve("rule"), "# nothing yet\n")
      assertEquals(readRuleFile(fileDir), Right(None))
      Files.writeString(fileDir.resolve("rule"), "read-only .Envrc\n")
      assert(readRuleFile(fileDir).swap.exists(_.contains(".ko-agent-sandbox/file/rule")))
      Files.writeString(fileDir.resolve("rule"), "read-only .envrc\n")
      Files.writeString(fileDir.resolve("rules"), "read-only .envrc\n")
      assert(readRuleFile(fileDir).swap.exists(_.contains("not a rule file")))
    finally FileHelper.deleteRecursively(dir)

  test("the daemon's text starts with the host view, and the resolved set reads back"):
    assertEquals(
      ruleFileText(Vector(Line(Word.ReadOnly, ".vscode")), hostView(HostCommands.Os.Mac, "/Users/u/p")),
      "host-view /Users /private /var/folders\nread-only .vscode\n",
    )
    assertEquals(hostView(HostCommands.Os.Linux, "/home/u/p"), Vector("/"))
    assertEquals(hostView(HostCommands.Os.Windows, "/mnt/d/src/p"), Vector("/mnt/d"))
    assertEquals(
      ruleFileText(Vector.empty, Vector("/mnt/d"), hostDrives(HostCommands.Os.Windows)),
      "host-view /mnt/d\nhost-drives /mnt\n",
    )
    assertEquals(hostDrives(HostCommands.Os.Mac), None)
    val resolved = Resolved(
      Vector(Line(Word.Writable, "node_modules")),
      Vector(".husky/_"),
      Vector("tools"),
      Vector("shared/claude" -> "settings.json"),
    )
    assertEquals(parseResolved(resolved.text), Right(resolved))
    assertEquals(
      guardLines(resolved),
      Vector("file rules: read-only by the workspace policy's guard: .husky/_, shared/claude/settings.json"),
    )

  test("every file rule example is a complete rule file the launcher accepts"):
    val root = java.nio.file.Paths.get("doc/file-rule-example")
    val examples = FileHelper.directoryEntries(root).filter(Files.isDirectory(_)).sortBy(_.getFileName.toString)
    assert(examples.nonEmpty, "no file rule examples found")
    examples.foreach: directory =>
      val names = FileHelper.directoryEntries(directory).map(_.getFileName.toString)
      assertEquals(names, Vector("rule"), directory.toString)
      assert(readRuleFile(directory).exists(_.nonEmpty), directory.toString)
