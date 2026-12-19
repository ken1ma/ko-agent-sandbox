// Tests the launcher's side of the egress proxy: rule normalization (what the proxy is handed), the
// launch banner's format, command classification, and audit-log retention.

package agentsandbox.launcher

import java.nio.file.{Files, Paths}
import agentsandbox.egress.AgentEgressProxy

import EgressRules.*
import HostCommands.{Run, ValueSource}

class EgressRulesTest extends munit.FunSuite:

  test("rule normalization strips comments and collapses whitespace but keeps lines"):
    val text =
      """# Reads public Python documentation.
        |allow https://docs.python.org/ read
        |
        |deny   https://pypi.org/
        |allow preset anthropic  # trailing comment
        |""".stripMargin
    assertEquals(
      normalizeRuleText(text),
      "allow https://docs.python.org/ read\ndeny https://pypi.org/\nallow preset anthropic",
    )

  test("a rule file of only comments and blanks normalizes to empty"):
    assertEquals(normalizeRuleText("# nothing\n\n   \n# more\n"), "")

  test("normalization is idempotent, so a normalized rule file re-reads unchanged"):
    val normalized = normalizeRuleText("allow https://a.example/ read\n\ndeny defaults # x\n")
    assertEquals(normalizeRuleText(normalized), normalized)

  test("HTTPS_PROXY reaches the proxy container by name alone, uppercase before lowercase"):
    assertEquals(upstreamProxyArgs(Map.empty[String, String].get), Vector.empty)
    assertEquals(upstreamProxyArgs(Map("HTTPS_PROXY" -> "").get), Vector.empty)
    assertEquals(
      upstreamProxyArgs(Map("https_proxy" -> "http://alice:secret@proxy.corp.example:3128").get),
      Vector("--env=https_proxy"),
    )
    assertEquals(
      upstreamProxyArgs(Map("HTTPS_PROXY" -> "http://a.example:1", "https_proxy" -> "http://b.example:1").get),
      Vector("--env=HTTPS_PROXY"),
    )

  test("the transport line is read back from the proxy's stamped log"):
    val line = "egress transport: upstream proxy http://proxy.corp.example:3128 -> 10.1.2.3 (HTTPS_PROXY)"
    val ready = "2026-08-26T11:59:38Z ko-agent-egress-proxy listening on :3128\n"
    assertEquals(transportLineOf(s"2026-08-26T11:59:38Z $line\n$ready"), Some(line))
    assertEquals(transportLineOf(ready), None)

  test("the transport line comes from the log that showed the proxy ready, and a failed start wins"):
    val line = "egress transport: upstream proxy http://proxy.corp.example:3128 -> 10.1.2.3 (HTTPS_PROXY)"
    val log = s"2026-08-26T11:59:38Z $line\n2026-08-26T11:59:38Z ko-agent-egress-proxy listening on :3128\n"
    assertEquals(upstreamTransportLine(() => Right(log), proxyImageOverridden = false), Right(line))
    val exited = Left("the egress proxy exited")
    assertEquals(upstreamTransportLine(() => exited, proxyImageOverridden = false), exited)
    val ready = "2026-08-26T11:59:38Z ko-agent-egress-proxy listening on :3128\n"
    val default = upstreamTransportLine(() => Right(ready), proxyImageOverridden = false)
    assert(default.left.exists(reason => reason.contains("no transport line") && reason.contains("--build")), default)
    // --build refuses --proxy-image, so an image that --proxy-image chose is not sent to --build.
    val chosen = upstreamTransportLine(() => Right(ready), proxyImageOverridden = true)
    assert(chosen.left.exists(reason => reason.contains("Drop --proxy-image") && !reason.contains("--build")), chosen)

  test("an egress action's rule file line joins the file's lines on one line"):
    assertEquals(
      lineSummary("allow https://a.example/ read\ndeny https://b.example/"),
      "allow https://a.example/ read; deny https://b.example/",
    )

  private def summary(inspected: Int, tunnel: Int, widening: Int = 0): String =
    s"ruleset summary: $inspected inspected hosts; $tunnel tunnel hosts; $widening widening lines"

  // The banner shows the profile as the ruleset spells it, because case is not emphasis (HostCommands, "Emphasis").
  test("the launch banner names the profile off the profile line and the counts off the summary line, never a host"):
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: anthropic\n" +
          "allow https://github.com/ read git-fetch\nallow https://secret.example/ read\n" +
          "allow https://a.example/ tunnel\n" + summary(2, 1, 1) +
          "\nwidening lines (1): allow https://secret.example/ read",
        color = false,
        profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-allowed; preset anthropic; 2 inspected, 1 tunnel"),
    )
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: aws,google\n" + summary(9, 2),
        color = false, profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-allowed; presets aws, google; 9 inspected, 2 tunnel"),
    )
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: none\n" + summary(9, 0),
        color = false, profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-allowed; no preset selected; 9 inspected, 0 tunnel"),
    )
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-selected; egress presets: anthropic\n" +
          "allow https://a/ tunnel\nallow https://b/ tunnel\nallow https://c/ tunnel\n" + summary(0, 3),
        color = false,
        profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-selected; preset anthropic; 0 inspected, 3 tunnel"),
    )
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-selected; egress presets: none\n" + summary(0, 0),
        color = false, profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-selected; no preset selected; 0 inspected, 0 tunnel"),
    )
    assertEquals(
      egressBanner("egress profile: deny-all\n" + summary(0, 0), color = false, profileFrom = ValueSource.CommandLine),
      Right("egress: deny-all; 0 inspected, 0 tunnel"),
    )
    // Each source from the options file follows the part of the banner that its option states.
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: anthropic,openai\n" + summary(9, 2),
        profileSource = " (from F)", presetSource = " (from G)", color = false,
        profileFrom = ValueSource.CommandLine,
      ),
      Right("egress: deny-unless-allowed (from F); presets anthropic, openai (from G); 9 inspected, 2 tunnel"),
    )
    // The banner stays concise by showing counts rather than the resolved host list.
    assert(
      !egressBanner(
        "egress profile: deny-all\nallow https://secret.example/ read\n" + summary(1, 0, 0),
        color = false,
        profileFrom = ValueSource.CommandLine,
      ).exists(_.contains("secret.example")),
    )

  test("a dry run without the profile line, the preset field or both summary counts is refused, not shown"):
    for resolved <- Vector("some reason instead", summary(1, 0)) do
      val refused = egressBanner(resolved, color = false, profileFrom = ValueSource.CommandLine)
      assert(clue(refused).swap.exists(_.contains("no 'egress profile' line")))
    for resolved <- Vector(
        "egress profile: deny-all\nallow https://secret.example/ read",
        "egress profile: deny-all\nruleset summary: 1 inspected hosts; widening lines",
      )
    do
      val refused =
        egressBanner(resolved, profileSource = " (from F)", color = false, profileFrom = ValueSource.CommandLine)
      assert(clue(refused).swap.exists(_.contains("no 'ruleset summary:' line with both host counts")))
      assert(!refused.swap.exists(_.contains("secret.example")))
    // Every profile but deny-all states its presets, "none" included.
    for head <- Vector("egress profile: deny-unless-selected", "egress profile: deny-unless-allowed; egress presets: ")
    do
      val refused = egressBanner(
        s"$head\n" + summary(0, 0), presetSource = " (from G)", color = false, profileFrom = ValueSource.CommandLine,
      )
      assert(clue(refused).swap.exists(_.contains("names no preset under the deny-unless")))
    // --build rebuilds only the launcher's own image, so an image that --proxy-image chose gets no --build step.
    val built = egressBanner(summary(1, 0), color = false, profileFrom = ValueSource.CommandLine)
    assert(clue(built).swap.exists(_.contains("--build")))
    val chosen = egressBanner(
      summary(1, 0), color = false, profileFrom = ValueSource.CommandLine, proxyImageOverridden = true,
    )
    assert(clue(chosen).swap.exists(reason => reason.contains("Drop --proxy-image") && !reason.contains("--build")))
    val hosts = inspectedHostsOf("another form entirely", proxyImageOverridden = true)
    assert(clue(hosts).swap.exists(reason => reason.contains("Drop --proxy-image") && !reason.contains("--build")))

  test("the launch banner reads the proxy's summary across profiles and preset selections"):
    import agentsandbox.egress.RulesetHelper.{Profiles, metadataLines, resolveRuleset, rulesetLines}

    val workspaceRules =
      "allow https://artifact.example/releases/ read\nallow https://model.example/ tunnel\n" +
        "deny https://**.blocked.example/"
    for
      profile <- Profiles
      preset <- Vector(None, Some("openai"), Some("anthropic,google"))
      workspaceFile <- Vector(None, Some(workspaceRules))
    do
      val resolved = resolveRuleset(Some(profile), preset, workspaceFile)
      val output = (rulesetLines(resolved) ++ metadataLines(resolved)).mkString("\n")
      val banner = egressBanner(output, color = false, profileFrom = ValueSource.CommandLine).fold(fail(_), identity)
      assert(banner.startsWith(s"egress: $profile; "), banner)
      assert(banner.endsWith(s"${resolved.inspected.size} inspected, ${resolved.tunnelHosts.size} tunnel"), banner)

  test("a terminal reads the profile and the preset selection as chosen, and never in the severity hue"):
    val (on, teal, off) = ("\u001b[38;5;207m", "\u001b[38;5;44m", "\u001b[0m")
    // A profile the command line spells is purple, the default included; `no preset` is teal, since no source named
    // one.
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: none\nallow https://a/ read\n" + summary(1, 0),
        color = true,
        profileFrom = ValueSource.CommandLine,
      ),
      Right(s"egress: ${on}deny-unless-allowed$off; ${teal}no preset$off selected; 1 inspected, 0 tunnel"),
    )
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: anthropic\n" + summary(1, 0),
        color = true, profileFrom = ValueSource.Default,
      ),
      Right(s"egress: ${teal}deny-unless-allowed$off; preset ${on}anthropic$off; 1 inspected, 0 tunnel"),
    )
    // The banner does not tint the counts: they are what the profile resolved to, not a mode of their own.
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-selected; egress presets: anthropic\nallow https://a/ tunnel\n" + summary(0, 1),
        color = true,
        profileFrom = ValueSource.CommandLine,
      ),
      Right(s"egress: ${on}deny-unless-selected$off; preset ${on}anthropic$off; 0 inspected, 1 tunnel"),
    )
    // What the options file supplied takes the file's shade: the profile with its source, and each preset the file
    // named. The source text is the caller's (OptionsInForce.from).
    val file = "\u001b[38;5;135m"
    assertEquals(
      egressBanner(
        "egress profile: deny-unless-allowed; egress presets: anthropic,openai\n" + summary(9, 2),
        profileSource = " (from F)", presetSource = " (anthropic from G)", color = true,
        presetsFromFile = Set("anthropic"), profileFrom = ValueSource.OptionsFile,
      ),
      Right(
        s"egress: ${file}deny-unless-allowed$off (from F); presets ${file}anthropic$off, ${on}openai$off " +
          "(anthropic from G); 9 inspected, 2 tunnel",
      ),
    )

  test("only the basename of a recognized agent command selects a preset"):
    assertEquals(commandPreset(Some("claude")), Some("anthropic"))
    assertEquals(commandPreset(Some("/usr/local/bin/codex")), Some("openai"))
    assertEquals(commandPreset(Some("C:\\programs\\agy")), Some("google"))
    assertEquals(commandPreset(Some("kiro-cli")), Some("aws"))
    assertEquals(commandPreset(Some("copilot")), Some("github"))
    assertEquals(commandPreset(Some("opencode")), None)
    assertEquals(commandPreset(Some("bash")), None)
    assertEquals(commandPreset(Some("./run-claude.sh")), None)
    assertEquals(commandPreset(None), None)

  test("the launch's selection is the command's preset and the option's; opencode needs the option"):
    val profiles = Vector("deny-unless-allowed", "deny-unless-selected")
    profiles.foreach: profile =>
      assertEquals(launchPresets(Vector.empty, Some("claude"), profile), Right(Some("anthropic")))
      assertEquals(launchPresets(Vector("aws"), Some("claude"), profile), Right(Some("anthropic,aws")))
      // An options file's selection for another agent keeps agy's own preset, and names that preset once.
      assertEquals(
        launchPresets(Vector("anthropic", "openai"), Some("agy"), profile),
        Right(Some("google,anthropic,openai")),
      )
      for named <- Vector(Vector("anthropic", "openai"), Vector("openai", "anthropic")) do
        assertEquals(launchPresets(named, Some("claude"), profile), Right(Some("anthropic,openai")))
      assertEquals(launchPresets(Vector("anthropic"), Some("claude"), profile), Right(Some("anthropic")))
      assertEquals(launchPresets(Vector("anthropic", "aws"), Some("bash"), profile), Right(Some("anthropic,aws")))
      assertEquals(
        launchPresets(Vector("aws", "github"), Some("/opt/bin/opencode"), profile),
        Right(Some("aws,github")),
      )
      assertEquals(launchPresets(Vector.empty, Some("bash"), profile), Right(None))
      assertEquals(launchPresets(Vector.empty, None, profile), Right(None))
      val refused = launchPresets(Vector.empty, Some("/opt/bin/opencode"), profile)
      assert(refused.swap.exists(_.startsWith("error: opencode has no fixed model provider")), refused.toString)
      assert(refused.swap.exists(_.contains("--egress-preset=<names>")), refused.toString)
    // deny-all admits nothing, so the option is refused under deny-all and opencode needs no preset.
    assertEquals(launchPresets(Vector.empty, Some("opencode"), "deny-all"), Right(None))
    assertEquals(launchPresets(Vector.empty, Some("claude"), "deny-all"), Right(Some("anthropic")))
    assert(launchPresets(Vector("aws"), Some("claude"), "deny-all").swap.exists(_.contains("deny-all")))
    // The warning names the command and the profile's effect, under the two profiles that admit presets.
    assertEquals(noPresetLine(Some("bash"), "deny-all"), None)
    assert(
      noPresetLine(None, "deny-unless-selected").exists(_.startsWith("no command is given and no --egress-preset")),
    )
    assertEquals(
      noPresetLine(Some("bash"), "deny-unless-selected"),
      Some(
        "'bash' is not a recognized agent command and no --egress-preset is given, " +
          "so deny-unless-selected selects no preset and allows no host",
      ),
    )
    assert(noPresetLine(Some("./run.sh"), "deny-unless-allowed").exists(_.endsWith("rule file applies after it")))

  test("the egress directory reads the rule file, normalized"):
    val dir = Files.createTempDirectory("egress")
    Files.writeString(dir.resolve("rule"), "allow https://ghcr.io/ read\ndeny https://**.example.org/ # a comment\n")
    Files.createFile(dir.resolve(".DS_Store"))
    assertEquals(
      readRuleFiles(dir),
      Right(Vector("rule" -> "allow https://ghcr.io/ read\ndeny https://**.example.org/")),
    )

  test("a missing egress directory reads as no rule file"):
    assertEquals(readRuleFiles(Paths.get("/nonexistent/egress")), Right(Vector.empty))

  test("the egress directory's refused forms each name their reason; a file with no rule line is absent"):
    val parent = Files.createTempDirectory("rule-forms")

    val asFile = parent.resolve("egress")
    Files.writeString(asFile, "allow https://ghcr.io/ read\n")
    assert(readRuleFiles(asFile).swap.exists(_.contains("is a file")))
    Files.delete(asFile)

    // A FIFO in the directory's place is no file whose lines could move.
    if !scala.util.Properties.isWin && ProcessBuilder("mkfifo", asFile.toString).start().waitFor() == 0 then
      val fifo = readRuleFiles(asFile)
      assert(fifo.swap.exists(reason => reason.contains("is not a directory") && !reason.contains("is a file")), fifo)
      Files.delete(asFile)

    val dir = Files.createDirectory(parent.resolve("egress"))
    Files.writeString(dir.resolve("rules"), "allow https://ghcr.io/ read\n")
    assert(readRuleFiles(dir).swap.exists(_.contains("not a rule file")))
    Files.delete(dir.resolve("rules"))

    // The repository chose the stray's name, so the refusal escapes the characters that a terminal acts on.
    Files.writeString(dir.resolve("rule\u202e"), "allow https://ghcr.io/ read\n")
    val bidi = readRuleFiles(dir)
    assert(bidi.swap.exists(reason => reason.contains("rule\\u202e") && !reason.contains("\u202e")), bidi.toString)
    Files.delete(dir.resolve("rule\u202e"))

    Files.createDirectory(dir.resolve("rule"))
    assert(readRuleFiles(dir).swap.exists(_.contains("not a regular file")))
    Files.delete(dir.resolve("rule"))

    Files.createSymbolicLink(dir.resolve("rule"), parent.resolve("elsewhere"))
    assert(readRuleFiles(dir).swap.exists(_.contains("symlink")))
    Files.delete(dir.resolve("rule"))

    // The reader refuses bytes that are not UTF-8 with the file's name, instead of throwing.
    Files.write(dir.resolve("rule"), Array[Byte](0xff.toByte))
    assert(readRuleFiles(dir).swap.exists(reason => reason.contains("rule") && reason.contains("not UTF-8")))

    // A file with no rule line reads as absent: the launcher sets no EGRESS_RULE and prints no rule line.
    Files.writeString(dir.resolve("rule"), "# only a comment\n")
    assertEquals(readRuleFiles(dir), Right(Vector.empty))
    Files.writeString(dir.resolve("rule"), "")
    assertEquals(readRuleFiles(dir), Right(Vector.empty))

  test("a dry run's refusal names the option when the proxy refused its variable, else the workspace's rules"):
    def failed(exit: Int, err: String) = Run(exit, Array.emptyByteArray, err)
    val refused = rulesetRefusal(failed(AgentEgressProxy.RefusedExit, "EGRESS_PRESET is 'meta'; ..."))
    assert(refused.startsWith("error: --egress-preset is not valid\n"), refused)
    val rules = rulesetRefusal(failed(AgentEgressProxy.RefusedExit, "rule: allow https://x/ frob has the word ..."))
    assert(rules.startsWith("error: this workspace's egress rules"), rules)
    // A rule line that names the variable is still the rule file's.
    val named = rulesetRefusal(failed(AgentEgressProxy.RefusedExit, "rule: 'allow https://EGRESS_PRESET/ x' ..."))
    assert(named.startsWith("error: this workspace's egress rules"), named)
    // An exit 2 that is no recognized refusal, such as another image's usage error, blames neither.
    val usage = rulesetRefusal(failed(AgentEgressProxy.RefusedExit, "ko-agent-egress-proxy takes no arguments, ..."))
    assert(usage.startsWith("error: the egress proxy's dry run of the ruleset failed\n"), usage)
    // The proxy's refusal of a tunnel at a brokered login's host is the launch's refusal, in the proxy's words.
    val problem = agentsandbox.egress.LoginSelection.tunnelProblem(
      agentsandbox.egress.LoginCatalog.Image, Set("api.anthropic.com"),
    ).get
    val tunnel = rulesetRefusal(
      failed(AgentEgressProxy.RefusedExit, s"${agentsandbox.egress.LoginSelection.tunnelRefusal(problem)}\n"),
    )
    assertEquals(tunnel, s"error: $problem")
    // A container that podman could not start blames neither the rules nor the preset.
    val unstarted = rulesetRefusal(failed(125, "Error: crun: cannot allocate memory"))
    assert(unstarted.startsWith("error: the egress proxy's dry run of the ruleset failed\nError: crun"), unstarted)
    assert(unstarted.endsWith("then run the same command again."), unstarted)

  test("the ruleset env args pass the selected profile, preset and each file's variable"):
    assertEquals(
      rulesetEnvArgs(
        "deny-unless-allowed",
        Some("anthropic"),
        Vector("rule" -> "allow https://api.example/ tunnel\ndeny https://x.example/"),
      ),
      Vector(
        "--env=EGRESS_PROFILE=deny-unless-allowed",
        "--env=EGRESS_PRESET=anthropic",
        "--env=EGRESS_RULE=allow https://api.example/ tunnel\ndeny https://x.example/",
      ),
    )
    assertEquals(
      rulesetEnvArgs("deny-unless-selected", None, Vector.empty),
      Vector("--env=EGRESS_PROFILE=deny-unless-selected", "--env=EGRESS_PRESET="),
    )

  test("the inspected hosts are the allow lines' hosts, a tunnel line never among them"):
    assertEquals(
      inspectedHostsOf(
        "egress profile: deny-unless-allowed\n" +
          "allow https://pypi.org/ read\nallow https://github.com/ read git-fetch\n" +
          "allow https://github.com/login/device/code read git-fetch method=POST\n" +
          "allow https://api.anthropic.com/ tunnel\n" + summary(2, 1),
      ),
      Right(Vector("github.com", "pypi.org")),
    )
    assertEquals(inspectedHostsOf("egress profile: deny-all\n" + summary(0, 0)), Right(Vector.empty))
    assert(inspectedHostsOf("another form entirely").isLeft)
    assert(inspectedHostsOf("allow https://pypi.org/ read").isLeft)

  test("the widening lines are the proxy's own line, and an image printing none reports none"):
    // The proxy decides which lines widen, by classifying them against the defaults it ships
    // (AgentEgressProxyTest has the classes). The launcher only reads the line back.
    assertEquals(
      wideningLines(
        "egress profile: deny-unless-allowed\nallow https://a/ read\n" + summary(1, 0, 2) + "\n" +
          "widening lines (2): allow https://api.example/ tunnel; allow https://pypi.org/ git-fetch",
      ),
      Vector("allow https://api.example/ tunnel", "allow https://pypi.org/ git-fetch"),
    )
    assertEquals(
      wideningLines("egress profile: deny-unless-allowed\nallow https://a/ read\n" + summary(1, 0, 0)),
      Vector.empty,
    )
    // Consumers that hold the ruleset alone get the text up to the first metadata line, whatever follows
    // that line, and get the text unchanged when no metadata line follows.
    val ruleset = "egress profile: deny-unless-allowed\nallow https://a/ read"
    assertEquals(
      rulesetLinesOf(ruleset + "\n" + summary(1, 0, 1) + "\nwidening lines (1): allow https://a/ tunnel"),
      ruleset,
    )
    assertEquals(rulesetLinesOf(ruleset), ruleset)
    MetadataPrefixes.foreach(prefix => assertEquals(rulesetLinesOf(ruleset + "\n" + prefix + "x"), ruleset))

  test("whole-host rules sharing their grant words join into one line at the first one's place"):
    assertEquals(
      groupedByHost(Vector(
        "allow https://a.example/ read",
        "deny defaults",
        "allow https://b.example/ tunnel",
        "allow https://c.example/ read",
        "allow https://d.example/x/ read",
        "allow https://e.example/ tunnel",
        "allow https://a.example/ read",
        "allow https://f.example/ read method=POST",
      )),
      Vector(
        "allow read: a.example, c.example",
        "deny defaults",
        "allow tunnel: b.example, e.example",
        "allow https://d.example/x/ read",
        "allow https://f.example/ read method=POST",
      ),
    )
    // A host alone with its words stays a rule line, even when the host's line repeats.
    assertEquals(
      groupedByHost(Vector("allow https://a.example/ read", "allow https://a.example/ read")),
      Vector("allow https://a.example/ read"),
    )

  test("a launch prints each line of the rule file once, those that widen under a counted heading"):
    def launched(file: String, widening: String*): Vector[String] =
      val line = if widening.isEmpty then "" else s"\nwidening lines (${widening.size}): ${widening.mkString("; ")}"
      launchLines(
        Vector("rule" -> file),
        "egress profile: deny-unless-allowed\n" + summary(1, 0, widening.size) + line,
        color = false,
      )
    val source = ".ko-agent-sandbox/egress/rule"
    assertEquals(
      launched(
        "allow https://a.example/ read\nallow https://b.example/ read",
        "allow https://a.example/ read",
        "allow https://b.example/ read",
      ),
      Vector(s"$source: 2 widening lines", "  allow read: a.example, b.example"),
    )
    assertEquals(
      launched("deny https://gitlab.com/\nallow https://a.example/ read", "allow https://a.example/ read"),
      Vector(
        s"$source: 1 widening line",
        "  allow https://a.example/ read",
        s"$source, other lines: deny https://gitlab.com/",
      ),
    )
    assertEquals(
      launched("deny https://gitlab.com/\nallow https://github.com/ read"),
      Vector(s"$source: deny https://gitlab.com/; allow https://github.com/ read"),
    )
    assertEquals(launchLines(Vector.empty, "egress profile: deny-all\n" + summary(0, 0), color = false), Vector.empty)

  test("normalizing keeps a # inside a token, so the proxy refuses it instead of reading a wider line"):
    assertEquals(
      normalizeRuleText(
        "# whole line\nallow https://a.example/ read   # trailing\n  allow https://b.example/x/#y/ read\n" +
          "allow https://c.example/#d read",
      ),
      "allow https://a.example/ read\nallow https://b.example/x/#y/ read\nallow https://c.example/#d read",
    )

  test("a host under several scopes names itself once for the leaf; the banner counts hosts, as the summary does"):
    // The proxy prints one line per scope. The leaf names the host, and a host under two scopes
    // is one name.
    val resolution =
      "egress profile: deny-unless-allowed; egress presets: anthropic\n" +
        "allow https://api.anthropic.com/ tunnel\n" +
        "allow https://github.com/login/ read method=POST\nallow https://github.com/owner/ read git-fetch\n" +
        "allow https://pypi.org/ read\nallow https://storage.googleapis.com/my-bucket/ read\n" + summary(3, 1, 0)
    assertEquals(inspectedHostsOf(resolution), Right(Vector("github.com", "pypi.org", "storage.googleapis.com")))
    assertEquals(
      egressBanner(resolution, color = false, profileFrom = ValueSource.CommandLine),
      Right("egress: deny-unless-allowed; preset anthropic; 3 inspected, 1 tunnel"),
    )

  test("log pruning keeps the newest run directories and leaves room for the new one"):
    val names = Vector(
      "run-20260810T090000Z-aaaaaaaa",
      "run-20260812T110000Z-cccccccc",
      "run-20260811T100000Z-bbbbbbbb",
    )
    // With retain 2, the new directory and the newest existing one survive.
    assertEquals(
      runLogDirsToPrune(names, 2, Set.empty),
      Seq("run-20260810T090000Z-aaaaaaaa", "run-20260811T100000Z-bbbbbbbb"),
    )
    // With enough room already, nothing is pruned.
    assertEquals(runLogDirsToPrune(names, 4, Set.empty), Seq())
    assertEquals(runLogDirsToPrune(Vector(), 20, Set.empty), Seq())

    assertEquals(
      runLogDirsToPrune(names, 2, Set("aaaaaaaa")),
      Seq("run-20260811T100000Z-bbbbbbbb"),
    )
    assertEquals(runLogDirsToPrune(names, 1, Set("aaaaaaaa", "bbbbbbbb", "cccccccc")), Seq())

    // The suffix must match whole: a run whose name is the tail of another run's name keeps nothing alive.
    assertEquals(
      runLogDirsToPrune(names, 2, Set("aaaaaaa")),
      Seq("run-20260810T090000Z-aaaaaaaa", "run-20260811T100000Z-bbbbbbbb"),
    )

    // A name outside the run directories' pattern belongs to no run, however old it sorts.
    val strays = Vector("run-20260810-090000-aaaaaaaa", "run-20260810T090000Z-AAAAAAAA", "notes.txt", "proxy.log")
    assertEquals(runLogDirsToPrune(strays ++ names, 2, Set.empty), runLogDirsToPrune(names, 2, Set.empty))

    // Flat files in the layout that predates run directories are pruned whatever the count, unless their run
    // is live.
    val flat = Vector(
      "proxy-20260812-110000-dddddddd.log",
      "proxy-20260812-110000-r123-proxy-sbt-0a-dddddddd.log",
      "run-on-host-20260812-110000-dddddddd.log",
      "microphone-20260812-110000-eeeeeeee.log",
    )
    assertEquals(runLogDirsToPrune(flat, 20, Set.empty), flat)
    assertEquals(runLogDirsToPrune(flat, 20, Set("dddddddd")), Seq("microphone-20260812-110000-eeeeeeee.log"))

  test("--egress-log lists each run's proxy logs, oldest run first and the container proxy's first within a run"):
    val logDir = Files.createTempDirectory("egress-log")
    try
      def run(name: String, files: String*) =
        val directory = Files.createDirectory(logDir.resolve(name))
        files.foreach(file => Files.writeString(directory.resolve(file), file))
      run("run-20261005T080000Z-bbbbbbbb", "proxy.log", "proxy-r2.log", "run-on-host.log", "mic.log")
      run("run-20261004T120000Z-aaaaaaaa", "proxy-sbt-0a-r1.log", "proxy.log", "proxy-r1-2.log", "proxy-r1.log")
      // These belong to no run: an old layout's flat file and a directory outside the pattern.
      Files.writeString(logDir.resolve("proxy-20261003-120000-cccccccc.log"), "old")
      run("run-elsewhere", "proxy.log")
      assertEquals(
        retainedProxyLogs(logDir).map(file => logDir.relativize(file).toString.replace('\\', '/')),
        Vector(
          "run-20261004T120000Z-aaaaaaaa/proxy.log",
          "run-20261004T120000Z-aaaaaaaa/proxy-r1-2.log",
          "run-20261004T120000Z-aaaaaaaa/proxy-r1.log",
          "run-20261004T120000Z-aaaaaaaa/proxy-sbt-0a-r1.log",
          "run-20261005T080000Z-bbbbbbbb/proxy.log",
          "run-20261005T080000Z-bbbbbbbb/proxy-r2.log",
        ),
      )
    finally FileHelper.deleteRecursively(logDir)
