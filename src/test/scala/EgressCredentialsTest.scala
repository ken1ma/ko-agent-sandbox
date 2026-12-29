package agentsandbox.launcher

import java.lang.foreign.{Arena, FunctionDescriptor, Linker, SymbolLookup, ValueLayout}
import java.nio.charset.StandardCharsets.{UTF_16LE, UTF_8}
import java.nio.file.Path
import java.security.SecureRandom

import scala.util.Using

import agentsandbox.egress.{
  BrokeredCredential, CredentialBinding, CredentialCatalog, CredentialGrammar, PresetCredential, VolumeLayout,
}
import AgentSandboxLauncher.*
import CommandLine.*
import LaunchMessages.*

class EgressCredentialsTest extends munit.FunSuite:

  private def binding(spelled: String): CredentialBinding =
    CredentialGrammar.parseBinding(spelled).fold(fail(_), identity)

  private val ghValue = "ghp_" + "r" * 36

  private def entry(spelled: String): PresetCredential =
    CredentialCatalog.entry(spelled).getOrElse(fail(s"the catalog lacks $spelled"))

  test("option parsing: --egress-cred binds a name to a host, each name once, and never beside --env"):
    assertEquals(
      parseCommandLine(
        List("--egress-cred=GH_TOKEN@api.github.com", "--egress-cred=S@a.example/c/?sig", "claude"),
      ).map(_.credentialBindings.map(_.spelled)),
      Right(Vector("GH_TOKEN@api.github.com:Authorization", "S@a.example/c/?sig")),
    )
    val refusals = Vector(
      List("--egress-cred=GH_TOKEN") ->
        ("error: --egress-cred=GH_TOKEN; a credential needs a host; to set the value itself in the sandbox, " +
          "use --env <name>"),
      List("--egress-cred=GH_TOKEN@a.example", "--egress-cred=GH_TOKEN@b.example") ->
        ("error: --egress-cred=GH_TOKEN@b.example:Authorization; GH_TOKEN is bound twice; bind each variable to " +
          "one host"),
      List("--egress-cred=GH_TOKEN@a.example", "--env=GH_TOKEN") ->
        "error: --env GH_TOKEN and --egress-cred=GH_TOKEN@a.example:Authorization; pass GH_TOKEN to one of them",
      List("--env=GH_TOKEN=x", "--egress-cred=GH_TOKEN@a.example") ->
        "error: --env GH_TOKEN and --egress-cred=GH_TOKEN@a.example:Authorization; pass GH_TOKEN to one of them",
      List("--egress-cred=KO_AGENT_SANDBOX_X@a.example") ->
        "error: --egress-cred=KO_AGENT_SANDBOX_X@a.example; the launcher sets KO_AGENT_SANDBOX_* itself",
      List("--egress-cred=X@a.example:Host") ->
        ("error: --egress-cred=X@a.example:Host; the proxy reads or removes Host; bind the header the service " +
          "authenticates with"),
      List("--egress-cred=X@a.example:Authorization?sig") ->
        ("error: --egress-cred=X@a.example:Authorization?sig; a binding names one place: :<header> or ?<param>, " +
          "not both"),
      List("--egress-cred=X@a.example?a&b") ->
        "error: --egress-cred=X@a.example?a&b; 'a&b' is not a query parameter name: visible ASCII without &, =, # or +",
      List.tabulate(CredentialGrammar.MaxBindings + 1)(index => s"--egress-cred=X$index@a.example") ->
        "error: 257 --egress-cred and --egress-preset-cred options; a launch takes at most 256",
    )
    refusals.foreach: (args, refusal) =>
      assertEquals(parseCommandLine(args), Left(refusal), args.take(2).mkString(" "))
    assertEquals(
      parseCommandLine(List.tabulate(CredentialGrammar.MaxBindings)(index => s"--egress-cred=X$index@a.example"))
        .map(_.credentialBindings.size),
      Right(CredentialGrammar.MaxBindings),
    )
    // After the command name, the option belongs to the command.
    assertEquals(
      parseCommandLine(List("claude", "--egress-cred=X@a.example")).map(_.credentialBindings),
      Right(Vector.empty),
    )

  test("a value on the command line is refused, and the refusal shows only the variable's name"):
    val refused = parseCommandLine(List("--egress-cred=GH_TOKEN=ghp_secretvalue@api.github.com"))
    assertEquals(
      refused,
      Left(
        "error: --egress-cred=GH_TOKEN=...; a credential's value is not given on the command line; set the variable " +
          "for the launch and pass <name>@<host>",
      ),
    )

  test("a value is the host variable's, checked against the grammar; refusals name the variable, never the value"):
    val bindings = Vector(binding("GH_TOKEN@api.github.com"))
    def resolved(value: Option[String]) = EgressCredentials.resolve(bindings, Map("GH_TOKEN" -> value).get(_).flatten)
    assertEquals(
      resolved(None),
      Left("error: --egress-cred=GH_TOKEN@api.github.com:Authorization; GH_TOKEN is not set on the host"),
    )
    assertEquals(
      resolved(Some("")),
      Left("error: --egress-cred=GH_TOKEN@api.github.com:Authorization; GH_TOKEN is empty"),
    )
    for value <- Vector("ghp_se cret", "ghp_se\ncret", "ghp_seécret") do
      val refusal = resolved(Some(value)).swap.getOrElse(fail(value))
      assert(refusal.contains("contains a character outside visible ASCII, at offset 6"), refusal)
      assert(!refusal.contains("cret"), refusal)
    assertEquals(resolved(Some(ghValue)).map(_.map(_.value)), Right(Vector(ghValue)))

  test("option parsing: --egress-preset-cred selects a catalog entry, each name once, beside no other option's name"):
    assertEquals(
      parseCommandLine(List("--egress-preset-cred=GH_TOKEN@github", "--egress-preset-cred=CODEX_API_KEY@openai"))
        .map(_.presetCredentials.map(_.spelled)),
      Right(Vector("GH_TOKEN@github", "CODEX_API_KEY@openai")),
    )
    // An entry's preset is not selected with it: the launch selects its presets from Parsed.presets and the command
    // (EgressRules.launchPresets).
    Vector(Nil -> Vector.empty, List("--egress-preset=openai") -> Vector("openai")).foreach: (presets, selected) =>
      assertEquals(
        parseCommandLine(presets :+ "--egress-preset-cred=GH_TOKEN@github").map(_.presets), Right(selected),
      )
    val entries = CredentialCatalog.Entries.map(_.spelled).mkString(", ")
    val noEntry = s"error: --egress-preset-cred names no entry of the catalog; the entries are $entries"
    val refusals = Vector(
      List("--egress-preset-cred=GH_TOKEN@openai") -> noEntry,
      List("--egress-preset-cred=GH_TOKEN") -> noEntry,
      List("--egress-preset-cred=GH_TOKEN=ghp_secret@github") ->
        ("error: --egress-preset-cred holds '='; a credential's value is not given on the command line; set the " +
          "variable for the launch and pass <name>@<preset>"),
      List("--egress-preset-cred=GH_TOKEN@github", "--egress-preset-cred=GH_TOKEN@github") ->
        "error: --egress-preset-cred=GH_TOKEN@github; GH_TOKEN is selected twice",
      List("--env=GH_TOKEN", "--egress-preset-cred=GH_TOKEN@github") ->
        "error: --env GH_TOKEN and --egress-preset-cred=GH_TOKEN@github; pass GH_TOKEN to one of them",
      List("--egress-preset-cred=GH_TOKEN@github", "--egress-cred=GH_TOKEN@api.github.com") ->
        ("error: --egress-cred=GH_TOKEN@api.github.com:Authorization and --egress-preset-cred=GH_TOKEN@github; " +
          "pass GH_TOKEN to one of them"),
      (List.tabulate(CredentialGrammar.MaxBindings)(index => s"--egress-cred=X$index@a.example")
        :+ "--egress-preset-cred=GH_TOKEN@github") ->
        "error: 257 --egress-cred and --egress-preset-cred options; a launch takes at most 256",
    )
    refusals.foreach: (args, refusal) =>
      assertEquals(parseCommandLine(args), Left(refusal), args.take(2).mkString(" "))
    // No refusal echoes the value: a secret can be anywhere in it, in the name's place too
    // (OptionsFileTest has the options file's expansion there).
    val secret = "ghp_" + "s3cret" * 6
    for spelled <- Vector(
        s"GH_TOKEN=$secret@github", s"GH_TOKEN@github=$secret", secret, s"$secret@github", s"x@$secret.y", s"$secret=x",
      )
    do
      val refusal = parseCommandLine(List(s"--egress-preset-cred=$spelled")).swap.getOrElse(fail(spelled))
      assert(!refusal.contains("s3cret"), refusal)

  test("a preset credential resolves to one credential per target, all with one placeholder"):
    val env = Map("GH_TOKEN" -> ghValue, "CODEX_ACCESS_TOKEN" -> "at-value", "X" -> "xvalue")
    val resolved = EgressCredentials.resolve(
      Vector(binding("X@a.example")), env.get,
      entries = Vector(entry("GH_TOKEN@github"), entry("CODEX_ACCESS_TOKEN@openai")),
    ).fold(fail(_), identity)
    assertEquals(
      resolved.map(credential => (credential.binding.spelled, credential.entry.map(_.spelled), credential.value)),
      Vector(
        ("X@a.example:Authorization", None, "xvalue"),
        ("GH_TOKEN@api.github.com:Authorization", Some("GH_TOKEN@github"), ghValue),
        ("GH_TOKEN@github.com:Authorization", Some("GH_TOKEN@github"), ghValue),
        ("CODEX_ACCESS_TOKEN@chatgpt.com:Authorization", Some("CODEX_ACCESS_TOKEN@openai"), "at-value"),
        ("CODEX_ACCESS_TOKEN@auth.openai.com:Authorization", Some("CODEX_ACCESS_TOKEN@openai"), "at-value"),
      ),
    )
    val placeholders = resolved.map(_.placeholder)
    assertEquals(placeholders(1), placeholders(2))
    assertEquals(placeholders(3), placeholders(4))
    assertEquals(placeholders.distinct.size, 3)
    // A recognized prefix keeps the value's format, as for a binding; letters and digits follow an entry's prefix.
    assert(EgressCredentials.keepsFormat(ghValue) && placeholders(1).startsWith("ghp_"), placeholders(1))
    assertEquals(placeholders(1).length, ghValue.length)
    val prefixed = s"at-[A-Za-z0-9]{${CredentialGrammar.UnformattedPlaceholderLength}}"
    assert(placeholders(3).matches(prefixed), placeholders(3))
    def ghResolved(value: Option[String]) =
      EgressCredentials.resolve(Vector.empty, _ => value, entries = Vector(entry("GH_TOKEN@github")))
    assertEquals(ghResolved(None), Left("error: --egress-preset-cred=GH_TOKEN@github; GH_TOKEN is not set on the host"))
    assertEquals(
      ghResolved(Some("a b")),
      Left(
        "error: --egress-preset-cred=GH_TOKEN@github; GH_TOKEN contains a character outside visible ASCII, at offset 1",
      ),
    )

  test("a preset credential needs every host of its entry inspected by the session's proxy"):
    def checked(
      entries: Vector[PresetCredential],
      inspected: Set[String],
      tunnels: Set[String] = Set.empty,
      profile: String = "deny-unless-allowed",
      selected: Set[String] = Set.empty,
    ) = EgressCredentials.checkPresetHosts(entries, inspected, tunnels, profile, selected)
    val codex = Vector(entry("CODEX_API_KEY@openai"))
    // An entry whose host defaults/host allows and the entry's preset does not. The image's catalog has no such entry.
    val catalogOnly =
      CredentialCatalog.parse("test", "credential T@anthropic api.github.com\naccepts api.github.com").entries
    assertEquals(checked(Vector(entry("GH_TOKEN@github")), Set("api.github.com", "github.com")), Right(()))
    val refusals = Vector(
      checked(codex, Set("api.openai.com"), Set("chatgpt.com")) ->
        ("error: --egress-preset-cred=CODEX_API_KEY@openai; the session's proxy makes chatgpt.com an opaque tunnel, " +
          "where nothing can be substituted; remove the tunnel rule or drop the option"),
      checked(codex, Set.empty, profile = "deny-all") ->
        ("error: --egress-preset-cred=CODEX_API_KEY@openai; the session's proxy allows no host under " +
          "--egress=deny-all; launch under another profile, or drop the option"),
      checked(codex, Set("api.openai.com"), profile = "deny-unless-selected") ->
        ("error: --egress-preset-cred=CODEX_API_KEY@openai; the session's proxy does not allow chatgpt.com; select " +
          "it with --egress-preset=openai and remove any denial of it in .ko-agent-sandbox/egress/rule, or drop " +
          "the option"),
      // defaults/host admits api.github.com under deny-unless-allowed, whatever the presets.
      checked(Vector(entry("GH_TOKEN@github")), Set("github.com")) ->
        ("error: --egress-preset-cred=GH_TOKEN@github; the session's proxy does not allow api.github.com, which " +
          ".ko-agent-sandbox/egress/rule denies; remove that denial, or drop the option"),
      checked(codex, Set("api.openai.com"), selected = Set("openai")) ->
        ("error: --egress-preset-cred=CODEX_API_KEY@openai; the session's proxy does not allow chatgpt.com, which " +
          ".ko-agent-sandbox/egress/rule denies; remove that denial, or drop the option"),
      checked(catalogOnly, Set("api.anthropic.com")) ->
        ("error: --egress-preset-cred=T@anthropic; the session's proxy does not allow api.github.com, which " +
          ".ko-agent-sandbox/egress/rule denies; remove that denial, or drop the option"),
      checked(catalogOnly, Set("api.anthropic.com"), profile = "deny-unless-selected", selected = Set("anthropic")) ->
        ("error: --egress-preset-cred=T@anthropic; the session's proxy does not allow api.github.com, which only " +
          "--egress=deny-unless-allowed allows; launch under that profile, or drop the option"),
    )
    refusals.foreach((refused, expected) => assertEquals(refused, Left(expected)))

  test("a launch gives a preset credential only to an image whose dry run prints this launcher's catalog digest"):
    val entries = Vector(entry("GH_TOKEN@github"))
    val dryRun = s"egress profile: deny-unless-allowed\nruleset summary: 1 inspected hosts; 0 tunnel hosts; 0 " +
      s"widening lines\n${CredentialCatalog.DigestLine}"
    assertEquals(EgressRules.checkCredentialCatalog(dryRun, entries, proxyImageOverridden = false), Right(()))
    val other = dryRun.replace(CredentialCatalog.DigestLine, s"${CredentialCatalog.DigestLineHead}${"0" * 64}")
    val older = dryRun.linesIterator.take(2).mkString("\n")
    for (output, overridden, step) <- Vector(
        (other, false, "Rebuild the image with --build."),
        (older, true, "Drop --proxy-image to run the image this launcher builds."),
      )
    do
      assertEquals(
        EgressRules.checkCredentialCatalog(output, entries, overridden),
        Left(
          "error: --egress-preset-cred=GH_TOKEN@github; the proxy image's credential catalog is not this " +
            s"launcher's, so the image could send the value to hosts that this launch does not check\n$step",
        ),
      )
      assertEquals(EgressRules.checkCredentialCatalog(output, Vector.empty, overridden), Right(()))
    // Every launch checks the login catalog's digest, whatever it selects: the image brokers each login of its own.
    import agentsandbox.egress.LoginCatalog
    val withLogins = s"$dryRun\n${LoginCatalog.DigestLine}"
    assertEquals(EgressRules.checkLoginCatalog(withLogins, proxyImageOverridden = false), Right(()))
    assertEquals(
      EgressRules.checkLoginCatalog(dryRun, proxyImageOverridden = false),
      Left(
        "error: the proxy image's login catalog is not this launcher's, so the image could broker at hosts that " +
          "this launch does not check\nRebuild the image with --build.",
      ),
    )
    assertEquals(EgressRules.rulesetLinesOf(s"allow https://a.example/ read\n${LoginCatalog.DigestLine}"),
      "allow https://a.example/ read")
    // The digest line and the locked line are metadata, outside the ruleset that the sandbox's variable holds.
    assertEquals(EgressRules.rulesetLinesOf(s"allow https://a.example/ read\n${CredentialCatalog.DigestLine}"),
      "allow https://a.example/ read")
    assertEquals(
      EgressRules.rulesetLinesOf(s"allow https://a.example/ read\n${CredentialCatalog.LockedLineHead}a.example"),
      "allow https://a.example/ read",
    )

  test("the dry run's locked line names the hosts that the launch shows as credential-locked"):
    val dryRun = s"allow https://a.example/ read\n${CredentialCatalog.DigestLine}\n" +
      s"${CredentialCatalog.LockedLineHead}api.anthropic.com chatgpt.com"
    assertEquals(CredentialCatalog.lockedHostsOf(dryRun), Set("api.anthropic.com", "chatgpt.com"))
    assertEquals(CredentialCatalog.lockedHostsOf(s"${CredentialCatalog.LockedLineHead}"), Set.empty[String])
    assertEquals(CredentialCatalog.lockedHostsOf("allow https://a.example/ read"), Set.empty[String])
    // --egress-effective shows each line once, with its sources, and leaves out what only the launcher reads.
    import agentsandbox.egress.{LoginCatalog, RulesetHelper}
    val resolved = RulesetHelper.resolveRuleset(
      Some("deny-unless-allowed"), None, Some("deny defaults\nallow https://a.example/ read\ndeny https://b.example/"),
    )
    val printed = RulesetHelper.rulesetLines(resolved) ++ RulesetHelper.metadataLines(resolved)
      ++ Vector(CredentialCatalog.DigestLine, LoginCatalog.DigestLine, s"${CredentialCatalog.LockedLineHead}a.example")
      ++ LoginCatalog.reachabilityLines(resolved.scopesOf) ++ RulesetHelper.sourceLines(resolved)
    assertEquals(
      EgressRules.effectiveRulesetText(
        printed.mkString("\n").getBytes(java.nio.charset.StandardCharsets.UTF_8), color = false,
        proxyImageOverridden = false,
      ),
      Right("""egress profile: deny-unless-allowed; egress presets: none
        |deny defaults  # .ko-agent-sandbox/egress/rule
        |allow https://a.example/ read  # .ko-agent-sandbox/egress/rule
        |deny https://b.example/  # .ko-agent-sandbox/egress/rule deny
        |1 host inspected, 0 tunneled; 1 line of .ko-agent-sandbox/egress/rule allows more than the defaults
        |""".stripMargin),
    )
    // An image that prints no sources is refused, and one whose ruleset is empty is not.
    def text(output: String) = EgressRules.effectiveRulesetText(
      output.getBytes(java.nio.charset.StandardCharsets.UTF_8), color = false, proxyImageOverridden = true,
    )
    val refused = text(RulesetHelper.rulesetLines(resolved).mkString("\n"))
    assert(clue(refused).swap.exists(_.contains("no 'sources:' line")))
    assertEquals(text("egress profile: deny-all\nsources:"), Right("egress profile: deny-all\n"))

  test("--egress-effective counts the hosts in the banner's words, and the rule file's lines that allow more"):
    def counts(summary: String) = EgressRules.effectiveRulesetText(
      s"egress profile: deny-unless-allowed; egress presets: none\nruleset summary: $summary\nsources:\n"
        .getBytes(java.nio.charset.StandardCharsets.UTF_8),
      color = false, proxyImageOverridden = false,
    ).fold(fail(_), _.linesIterator.toVector.last)
    assertEquals(
      counts(
        "2 inspected hosts; 1 tunnel hosts; 3 widening lines\n" +
          "widening lines (3): deny defaults; allow https://a.example/ read; allow preset aws",
      ),
      "2 hosts inspected, 1 tunneled; 2 lines of .ko-agent-sandbox/egress/rule allow more than the defaults",
    )
    // `deny defaults` widens what the file may say, and allows nothing itself.
    assertEquals(
      counts("0 inspected hosts; 0 tunnel hosts; 1 widening lines\nwidening lines (1): deny defaults"),
      "0 hosts inspected, 0 tunneled",
    )
    assertEquals(counts("0 inspected hosts; 0 tunnel hosts; 0 widening lines"), "0 hosts inspected, 0 tunneled")

  test("--egress-effective grays `https://` and a line's sources on a terminal, but not the workspace's rule file"):
    val file = agentsandbox.egress.RulesetHelper.WorkspaceRuleFile
    val byFile = Vector(
      s"allow https://a.example/ read  # $file",
      s"allow https://b.example/ read  # default allow, $file deny git-fetch",
      s"deny https://c.example/  # default allow, $file deny https://**.example/",
    )
    def shown(color: Boolean) = EgressRules.effectiveRulesetText(
      ("sources:" +: "allow https://d.example/x read  # preset p; read inherited from /" +: byFile).mkString("\n")
        .getBytes(java.nio.charset.StandardCharsets.UTF_8),
      color, proxyImageOverridden = false,
    ).fold(fail(_), _.linesIterator.toVector)
    val (gray, off) = ("\u001b[38;5;245m", "\u001b[0m")
    // Only the scheme before the line's own host is gray, not one inside a comment.
    assertEquals(
      shown(color = true),
      s"allow ${gray}https://${off}d.example/x read  $gray# preset p; read inherited from /$off" +:
        byFile.map(_.replaceFirst("https://", s"${gray}https://$off")),
    )
    assert(!shown(color = false).mkString.contains('\u001b'))

  test("--egress-effective names the rule file only for what its list does not show"):
    def note(profile: String, rules: String*) =
      EgressRules.ruleFileNote(profile, Option.when(rules.nonEmpty)("rule" -> rules.mkString("\n")).toVector)
    val (allow, deny) = ("allow https://a.example/ read", "deny https://b.example/")
    assertEquals(note("deny-unless-allowed", "deny defaults", allow, deny), None)
    assert(note("deny-unless-allowed").exists(_.contains("no workspace rules")))
    assertEquals(note("deny-unless-selected", deny, "deny preset aws"), None)
    val onlyDenies =
      ".ko-agent-sandbox/egress/rule: only its lines that deny a host or a preset apply under " +
        "--egress=deny-unless-selected"
    // A preset of a custom proxy image, which this launcher does not know, is read too.
    assertEquals(note("deny-unless-allowed", "allow preset custom"), None)
    Vector(allow, "allow preset aws", "allow preset custom", "deny defaults").foreach: ignored =>
      assertEquals(note("deny-unless-selected", ignored, deny), Some(onlyDenies), ignored)
    assertEquals(
      note("deny-all", deny), Some(".ko-agent-sandbox/egress/rule: no line of it applies under --egress=deny-all"),
    )

  test("--egress-effective lists each selected entry's targets, and whether the session's proxy substitutes there"):
    assertEquals(
      EgressCredentials.effectivePresetLines(
        Vector(entry("GH_TOKEN@github"), entry("CODEX_API_KEY@openai")), Set("api.github.com", "github.com"),
        Set("chatgpt.com"),
      ),
      Vector(
        "preset credential: GH_TOKEN@github -> api.github.com (Authorization), github.com (Authorization); " +
          "substituted by the session's proxy",
        "preset credential: CODEX_API_KEY@openai -> api.openai.com (Authorization), chatgpt.com (Authorization); " +
          "refused: api.openai.com is not allowed here",
      ),
    )
    assertEquals(
      EgressCredentials.effectivePresetLines(
        Vector(entry("CODEX_API_KEY@openai")), Set("api.openai.com", "chatgpt.com"), Set.empty,
        locked = Set("chatgpt.com", "auth.openai.com"),
      ),
      Vector(
        "preset credential: CODEX_API_KEY@openai -> api.openai.com (Authorization), chatgpt.com (Authorization); " +
          "substituted by the session's proxy; credential-locked at chatgpt.com",
      ),
    )

  test("a preset credential gives the sandbox its name once and the banner one line naming each target"):
    val github = entry("GH_TOKEN@github")
    val credentials = BrokeredCredential(binding("X@a.example"), "PHx", "vx")
      +: github.targets.map(BrokeredCredential(_, "PHgh", ghValue, Some(github)))
    assertEquals(placeholderArgs(credentials), Vector("--env=X=PHx", "--env=GH_TOKEN=PHgh"))
    assertEquals(
      EgressCredentials.bannerLines(
        credentials, credential => if credential.entry.isDefined then " (from F)" else "", color = false,
      ),
      Vector(
        "brokered credential: X -> a.example (Authorization), placeholder PHx",
        "preset credential: GH_TOKEN@github -> api.github.com (Authorization), github.com (Authorization) (from F)",
      ),
    )
    assertEquals(
      EgressCredentials.bannerLines(credentials, color = false, locked = Set("github.com")).last,
      "preset credential: GH_TOKEN@github -> api.github.com (Authorization), github.com (Authorization); " +
        "credential-locked at github.com",
    )
    // The agent instructions name only the selected entries' locked hosts, and say nothing of locks without one.
    val locked = EgressCredentials.lockedHostsOf(credentials, Set("github.com", "api.openai.com"))
    assertEquals(locked, Vector("github.com"))
    // An entry is named as such, apart from the binding, with each of its targets.
    val bindings = credentials.filter(_.entry.isEmpty).map(_.binding)
    val paragraph = brokeredParagraph(bindings, Vector(github), locked)
    assert(paragraph.contains("`X` (a.example, Authorization), `GH_TOKEN` (`GH_TOKEN@github`: api.github.com, " +
      "Authorization; github.com, Authorization) hold placeholders"), paragraph)
    assert(paragraph.contains("At `github.com`, which is\ncredential-locked, the proxy refuses"), paragraph)
    assert(paragraph.contains("`--egress-cred=<name>@<host>`, adding `:<header>`"), paragraph)
    assert(!brokeredParagraph(bindings, Vector(github)).contains("credential-locked"))
    // A brokered login locks its API hosts, with or without a selected entry.
    val claude = agentsandbox.egress.LoginCatalog.Image.login("claude").get
    val dryRunLocked = Set("github.com", "api.anthropic.com")
    assertEquals(
      EgressCredentials.lockedHostsOf(credentials, dryRunLocked, Vector(claude)),
      Vector("github.com", "api.anthropic.com"),
    )
    assertEquals(EgressCredentials.lockedHostsOf(Vector.empty, Set("github.com"), Vector(claude)), Vector.empty)
    val allowedAlone = brokeredParagraph(Vector.empty, Vector.empty, Vector("api.anthropic.com"), Vector(claude))
    val opening = "\nAt `api.anthropic.com`, which is\ncredential-locked, the proxy refuses"
    assert(allowedAlone.startsWith(opening), allowedAlone)
    val sent = "send the token of the `claude` login at `api.anthropic.com`, one per request"
    assert(allowedAlone.contains(sent), allowedAlone)
    assert(!allowedAlone.contains("placeholder"), allowedAlone)
    // A launch that allows no account accepts no credential there.
    val none = brokeredParagraph(Vector.empty, Vector.empty, Vector("api.anthropic.com"))
    assert(none.contains("that carry none: for another key ask the user\nto relaunch"), none)
    // Each login is named with its own host.
    val codex = agentsandbox.egress.LoginCatalog.Image.login("codex").get
    val hosts = locked ++ Vector("api.anthropic.com", "chatgpt.com")
    val several = brokeredParagraph(bindings, Vector(github), hosts, Vector(claude, codex))
    assert(
      several.contains(
        "send one of these placeholders or the token of the `claude` login at `api.anthropic.com` or " +
          "the token of the `codex` login at `chatgpt.com`, one per request",
      ),
      several,
    )
    val account = agentsandbox.egress.AllowedAccount(agentsandbox.egress.AccountLabel.Email, "me@example.com")
    assertEquals(
      LaunchMessages.allowedLoginLines(claude, Vector(account), dryRunLocked),
      Vector("credential-locked: api.anthropic.com (claude login: me@example.com)"),
    )
    val byId = agentsandbox.egress.AllowedAccount(agentsandbox.egress.AccountLabel.User, "user-1")
    assertEquals(
      LaunchMessages.allowedLoginLines(claude, Vector(account, byId), dryRunLocked),
      Vector("credential-locked: api.anthropic.com (claude login: me@example.com or user ID user-1)"),
    )
    assertEquals(
      LaunchMessages.allowedLoginLines(claude, Vector(account), Set.empty),
      Vector("no credential-locked host (claude login: me@example.com)"),
    )
    assertEquals(LaunchMessages.refusedLoginsLine(Vector.empty), None)
    assertEquals(
      LaunchMessages.refusedLoginsLine(Vector(claude, codex)),
      Some("refused logins, no account allowed: claude, codex"),
    )
    // The warning says how the launched agent gets a login: with an option where the store has one, else by logging in.
    val stored = agentsandbox.egress.ReportedLogin(Some("me@example.com"))
    val other = agentsandbox.egress.ReportedLogin(Some("other@example.com"))
    assertEquals(
      LaunchMessages.agentLoginWarning(claude, Vector.empty, Some(stored)),
      Some(
        "claude's requests will fail. If the claude account above is yours, add\n" +
          "  --egress-login claude:email=<email>",
      ),
    )
    val logIn =
      Some("codex's requests will fail until you log in once with\n  --accept-any-login codex login --device-auth")
    assertEquals(LaunchMessages.agentLoginWarning(codex, Vector.empty, None), logIn)
    // Without a verified address, user= allows the account where the login has an ID.
    assertEquals(
      LaunchMessages.agentLoginWarning(
        codex, Vector.empty, Some(agentsandbox.egress.ReportedLogin(id = Some("user-1"))),
      ),
      Some("codex's requests will fail. If the codex account above is yours, add\n  --egress-login codex:user=<id>"),
    )
    assertEquals(
      LaunchMessages.agentLoginWarning(codex, Vector.empty, Some(agentsandbox.egress.ReportedLogin())), logIn,
    )
    assertEquals(
      LaunchMessages.agentLoginWarning(claude, Vector(account), Some(other)),
      Some("claude's requests will fail until you log in to an allowed account"),
    )
    val both = Vector(account, account.copy(value = "other@example.com"))
    assertEquals(LaunchMessages.agentLoginWarning(claude, both, Some(other)), None)
    // An agent without a login asks for one itself, and the launch accepts it.
    assertEquals(LaunchMessages.agentLoginWarning(claude, Vector(account), Some(stored)), None)
    assertEquals(LaunchMessages.agentLoginWarning(claude, Vector(account), None), None)
    def needs(command: String, hosts: String*) = LaunchMessages.agentNeedsLogin(codex, Some(command), hosts.toSet)
    assertEquals((needs("codex"), needs("/opt/codex/bin/codex"), needs("claude")), (true, true, false))
    assertEquals((needs("codex", "chatgpt.com"), needs("codex", "api.github.com")), (false, true))
    // Each brokered login has its command, which the launcher parses and README shows.
    val readme = java.nio.file.Files.readString(java.nio.file.Path.of("README.md"))
    agentsandbox.egress.LoginCatalog.Image.logins.foreach: login =>
      val spelled = LaunchMessages.FirstLogin.getOrElse(login.name, fail(s"no command for ${login.name}"))
      val parsed = CommandLine.parseArguments(spelled.split(' ').toList).fold(fail(_), identity)
      assertEquals((parsed.acceptAnyLogin, parsed.command.head), (true, login.name))
      assert(readme.contains(s"`$spelled`"), spelled)
    val catalog = agentsandbox.egress.LoginCatalog.Image
    def nothing(settings: String, reachable: String*) = LaunchMessages.nothingToAccept(
      agentsandbox.egress.LoginSelection.parse(s"any $settings", catalog).toOption.get,
      catalog.logins.filter(login => reachable.contains(login.name)),
    )
    assertEquals(nothing("claude:email=me@example.com", "codex"), None)
    val named = nothing("claude:email=me@example.com", "claude")
    assert(named.exists(_.contains("--egress-login setting for claude")), named.toString)
    assert(nothing("").exists(_.contains("--egress-preset")))
    // The dry run's lines decide, and an image without them is refused.
    val head = agentsandbox.egress.LoginCatalog.ExchangingLineHead
    val docs = "allow https://platform.claude.com/docs read"
    assertEquals(EgressRules.dryRunLoginsOf(s"$docs\n$head", head, proxyImageOverridden = false), Right(Vector.empty))
    val old = EgressRules.dryRunLoginsOf(docs, head, proxyImageOverridden = false)
    assert(old.left.exists(_.contains(s"no '$head' line")), old.toString)
    assert(old.left.exists(_.contains("Rebuild the image with --build")), old.toString)
    assert(brokeredParagraph(Vector.empty, Vector(github)).contains("`GH_TOKEN` (`GH_TOKEN@github`: "))
    // A run-on-host proxy is given the targets that its program allows, and the entry is written to its pipe once.
    val forProgram = EgressCredentials.bindingsFor(credentials, Set("github.com"))
    assertEquals(forProgram.map(_.binding.host), Vector("github.com"))
    assertEquals(CredentialGrammar.bindingInput(forProgram), s"1\npreset GH_TOKEN@github PHgh $ghValue\n")
    for line <- placeholderArgs(credentials) ++ EgressCredentials.bannerLines(credentials) do
      assert(!line.contains(ghValue), line)

  test("the sandbox gets the placeholder that the session's proxy reports for a preset credential"):
    val github = entry("GH_TOKEN@github")
    val credentials = BrokeredCredential(binding("X@a.example"), "PHx", "vx")
      +: github.targets.map(BrokeredCredential(_, "proposed", ghValue, Some(github)))
    val log = s"2026-12-15T00:00:00Z ${VolumeLayout.placeholderLine("GH_TOKEN@github", "kept")}\n"
    assertEquals(
      EgressCredentials.withReported(credentials, log).map(_.map(_.placeholder)),
      Right(Vector("PHx", "kept", "kept")),
    )
    assertEquals(EgressCredentials.withReported(credentials.take(1), ""), Right(credentials.take(1)))
    val unreported = EgressCredentials.withReported(credentials, "")
    assert(unreported.left.exists(_.contains("reported no placeholder for --egress-preset-cred=GH_TOKEN@github")),
      unreported)

  test("a recognized token's placeholder keeps its prefix, length and separators, and each other character's class"):
    val random = SecureRandom()
    def placeholder(value: String) = EgressCredentials.placeholderFor(value, Set(value), random)
    def classOf(char: Char): String =
      if char.isDigit then "digit"
      else if char.isUpper then "upper"
      else if char.isLower then "lower"
      else char.toString
    val values = Vector(
      ghValue, "gho_" + "o" * 36, "github_pat_" + "p" * 82, "glpat-" + "g" * 20,
      "ghs_12345_eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjM0NSJ9.c2lnbmF0dXJl-_x",
    )
    for value <- values do
      val made = placeholder(value)
      val prefix = EgressCredentials.RecognizedPrefixes.find(value.startsWith).get
      assert(made.startsWith(prefix), made)
      assertEquals(made.drop(prefix.length).map(classOf), value.drop(prefix.length).map(classOf), made)
      assertNotEquals(made, value)
      assertNotEquals(placeholder(value), made)
    // Other punctuation in a kept format becomes a letter or a digit, because the punctuation would split or
    // re-parse a query.
    val punctuated = placeholder(ghValue + "&=#%")
    assertEquals(punctuated.length, ghValue.length + 4)
    assert(punctuated.takeRight(4).forall(_.isLetterOrDigit), punctuated)
    val two = EgressCredentials.resolve(
      Vector(binding("A@a.example"), binding("B@b.example")),
      Map("A" -> ghValue, "B" -> ghValue).get,
    ).fold(fail(_), identity)
    assertNotEquals(two(0).placeholder, two(1).placeholder)

  test("any other value's placeholder is letters and digits of one length, showing nothing of the value"):
    import CredentialGrammar.{UnformattedPlaceholderBits, UnformattedPlaceholderLength}
    import EgressCredentials.{formatBits, keepsFormat}
    val random = SecureRandom()
    def placeholder(value: String) = EgressCredentials.placeholderFor(value, Set(value), random)
    // An unformatted placeholder uses the fewest letters and digits that hold 128 bits, at 5.95 bits for
    // each of the 62 characters.
    assertEquals(UnformattedPlaceholderBits, 128)
    assertEquals(UnformattedPlaceholderLength, 22)
    val unformatted = Vector(
      "a", "short-secret", "hunter2", "1234567890123456789", "a.b.c.d.e.f.g.h.i.j.k.l.m", "sv=2024&sig=abc%2F#x",
      "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiIxMjM0NSJ9.c2lnbmF0dXJl", "v" * CredentialGrammar.MaxValueBytes,
      // A recognized prefix with nothing after it, and a prefix whose format leaves fewer than 64 bits.
      "ghp_", "ghp_abc", "ghp_" + "a" * 13, "glpat-" + "1" * 19, "ghp_" + "-._~" * 10,
    )
    for value <- unformatted do
      assert(!keepsFormat(value), value.take(16))
      val made = placeholder(value)
      assertEquals(made.length, UnformattedPlaceholderLength, value.take(16))
      assert(made.forall(char => char < 0x80 && char.isLetterOrDigit), made)
      assertNotEquals(placeholder(value), made)
    // In a format, only the replaced characters count: 4.7 bits for a letter and 3.3 bits for a digit.
    // The prefix and the kept separators add none.
    assert(formatBits("ghp_" + "a" * 13) < 64 && formatBits("ghp_" + "a" * 14) >= 64)
    assert(formatBits("glpat-" + "1" * 19) < 64 && formatBits("glpat-" + "1" * 20) >= 64)
    assertEquals(formatBits("ghp_" + "-._~" * 10), 0.0)
    for value <- Vector("ghp_" + "a" * 14, "glpat-" + "1" * 20, ghValue) do
      assert(keepsFormat(value), value)
      assertEquals(placeholder(value).length, value.length)
    // A short value is brokered.
    val resolved = EgressCredentials.resolve(Vector(binding("K@a.example:x-api-key")), Map("K" -> "hunter2").get)
    assertEquals(resolved.map(_.map(_.placeholder.length)), Right(Vector(UnformattedPlaceholderLength)))

  test("a binding needs a proxy that inspects its host: the session's, or a selected program's"):
    val sessionInspected = Set("api.github.com", "api.anthropic.com", "api.openai.com")
    val tunnels = Set("q.us-east-1.amazonaws.com")
    val programs = Map("sbt" -> Set("repo1.maven.org", "maven.pkg.github.com"))
    def checked(spelled: String) =
      EgressCredentials.checkHosts(Vector(binding(spelled)), sessionInspected, tunnels, programs, "deny-unless-allowed")
    assertEquals(checked("GH_TOKEN@api.github.com"), Right(()))
    assertEquals(checked("GH_TOKEN@maven.pkg.github.com"), Right(()))
    assertEquals(checked("ANTHROPIC_API_KEY@api.anthropic.com:x-api-key"), Right(()))
    assertEquals(checked("OPENAI_API_KEY@api.openai.com"), Right(()))
    assertEquals(
      checked("Q_TOKEN@q.us-east-1.amazonaws.com"),
      Left(
        "error: --egress-cred=Q_TOKEN@q.us-east-1.amazonaws.com:Authorization; q.us-east-1.amazonaws.com is an " +
          "opaque tunnel, where nothing can be substituted; bind to an inspected host or forward the value itself " +
          "with --env Q_TOKEN",
      ),
    )
    assertEquals(
      checked("T@gitlab.com:PRIVATE-TOKEN"),
      Left(
        "error: --egress-cred=T@gitlab.com:PRIVATE-TOKEN; no proxy of this launch allows gitlab.com; add " +
          "`allow https://gitlab.com/ read` to .ko-agent-sandbox/egress/rule or to " +
          ".ko-agent-sandbox/run-on-host/sbt/egress/rule",
      ),
    )
    // Under the profiles that ignore the workspace's allow lines, adding only that line would get the same refusal.
    val selected = EgressCredentials.checkHosts(
      Vector(binding("T@gitlab.com:PRIVATE-TOKEN")), Set.empty, Set.empty, Map.empty, "deny-unless-selected",
    )
    assertEquals(
      selected,
      Left(
        "error: --egress-cred=T@gitlab.com:PRIVATE-TOKEN; no proxy of this launch allows gitlab.com, and " +
          "--egress=deny-unless-selected ignores the workspace's allow lines; launch under " +
          "--egress=deny-unless-allowed with `allow https://gitlab.com/ read` in .ko-agent-sandbox/egress/rule, or " +
          "drop the binding",
      ),
    )

  test("each proxy is given the bindings whose host it inspects, and no other"):
    val credentials = Vector(
      BrokeredCredential(binding("A@api.github.com"), "PHa", "va"),
      BrokeredCredential(binding("B@maven.pkg.github.com"), "PHb", "vb"),
    )
    assertEquals(EgressCredentials.bindingsFor(credentials, Set("api.github.com")).map(_.binding.name), Vector("A"))
    assertEquals(
      RunOnHostSandbox.credentialsFor(RunOnHostPrereqs.Program.Sbt, Vector("maven.pkg.github.com"), credentials)
        .map(_.binding.name),
      Vector("B"),
    )
    assertEquals(RunOnHostSandbox.credentialsFor(RunOnHostPrereqs.Program.Mvn, Vector.empty, credentials), Vector.empty)

  test("a program's rule file may spell a binding's host as any name the proxy resolves to it"):
    import RunOnHostPrereqs.Program.Sbt
    val credentials = Vector(
      BrokeredCredential(binding("B@maven.pkg.github.com"), "PHb", "vb"),
      BrokeredCredential(binding("U@bücher.example"), "PHu", "vu"),
    )
    val spellings = Vector(
      "MAVEN.PKG.GITHUB.COM" -> "B",
      "maven.pkg.github.com." -> "B",
      "BÜCHER.example" -> "U",
      "xn--bcher-kva.example" -> "U",
    )
    for (fileHost, name) <- spellings do
      val bound = credentials.filter(_.binding.name == name)
      assertEquals(RunOnHostSandbox.credentialsFor(Sbt, Vector(fileHost), credentials), bound, fileHost)
      val programs = Map("sbt" -> RunOnHostSandbox.credentialHosts(Sbt, Vector(fileHost)))
      val checked = EgressCredentials.checkHosts(bound.map(_.binding), Set.empty, Set.empty, programs, "deny-all")
      assertEquals(checked, Right(()), fileHost)
    // The proxy refuses rules that name an IP literal, so the proxy substitutes credentials for no such host.
    assertEquals(RunOnHostSandbox.credentialHosts(Sbt, Vector("192.0.2.1", "maven.pkg.github.com")), Set.empty)

  test("no value in anything the launcher writes: proxy arguments, sandbox arguments, the banner, the instructions"):
    val credentials = Vector(BrokeredCredential(binding("GH_TOKEN@api.github.com"), "ghp_" + "P" * 36, ghValue))
    val said = proxyCredentialArgs(credentials) ++ placeholderArgs(credentials)
      ++ EgressCredentials.bannerLines(credentials)
      :+ brokeredParagraph(credentials.map(_.binding))
    for line <- said do assert(!line.contains(ghValue), line)
    assertEquals(proxyCredentialArgs(credentials), Vector("--interactive", "--env=EGRESS_CREDS=stdin"))
    assertEquals(proxyCredentialArgs(Vector.empty), Vector.empty)
    assertEquals(placeholderArgs(credentials), Vector(s"--env=GH_TOKEN=ghp_${"P" * 36}"))
    assertEquals(
      EgressCredentials.bannerLines(credentials, color = false),
      Vector(s"brokered credential: GH_TOKEN -> api.github.com (Authorization), placeholder ghp_${"P" * 36}"),
    )
    assertEquals(
      EgressCredentials.bannerLines(credentials, _ => " (from F)", color = false),
      Vector(s"brokered credential: GH_TOKEN -> api.github.com (Authorization), placeholder ghp_${"P" * 36} (from F)"),
    )
    // The banner tints the variable and its destination as values the user chose, in the options file's shade
    // when the file supplied the binding.
    val (on, file, off) = ("\u001b[38;5;207m", "\u001b[38;5;135m", "\u001b[0m")
    assertEquals(
      EgressCredentials.bannerLines(credentials, _ => " (from F)", color = true),
      Vector(
        s"brokered credential: ${file}GH_TOKEN$off -> ${file}api.github.com$off (Authorization), " +
          s"placeholder ghp_${"P" * 36} (from F)",
      ),
    )
    assertEquals(
      EgressCredentials.bannerLines(credentials, color = true),
      Vector(
        s"brokered credential: ${on}GH_TOKEN$off -> ${on}api.github.com$off (Authorization), " +
          s"placeholder ghp_${"P" * 36}",
      ),
    )
    assert(brokeredParagraph(credentials.map(_.binding)).contains("`GH_TOKEN` (api.github.com, Authorization)"))
    assertEquals(brokeredParagraph(Vector.empty), "")

  test("a withheld name is gone from what a started process inherits, and from an edited environment's copy"):
    // hostProcess edits every child's environment (HostCommands.withPath), so it scrubs too.
    val name = "KO_AGENT_EGRESS_CREDENTIALS_TEST"
    val windows = HostCommands.currentOs == HostCommands.Os.Windows
    val linker = Linker.nativeLinker()
    Using.resource(Arena.ofConfined()): arena =>
      if windows then
        val setEnvironmentVariable = linker.downcallHandle(
          SymbolLookup.libraryLookup("kernel32", arena).find("SetEnvironmentVariableW").orElseThrow(),
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
        )
        val set: Int =
          setEnvironmentVariable.invokeExact(arena.allocateFrom(name, UTF_16LE), arena.allocateFrom("held", UTF_16LE))
        assert(set != 0)
      else
        val setenv = linker.downcallHandle(
          linker.defaultLookup().find("setenv").orElseThrow(),
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
        )
        val set: Int = setenv.invokeExact(arena.allocateFrom(name), arena.allocateFrom("held"), 1)
        assertEquals(set, 0)
    // Each platform's command prints its environment as <name>=<value> lines.
    val printEnvironment = if windows then Seq("cmd.exe", "/c", "set") else Seq("/usr/bin/env")
    def inherited(): String =
      String(ProcessBuilder(printEnvironment*).start().getInputStream.readAllBytes(), UTF_8)
    assert(inherited().linesIterator.contains(s"$name=held"))
    EgressCredentials.withhold(Vector(name), HostCommands.currentOs)
    assert(!inherited().contains(name))
    val edited = ProcessBuilder(printEnvironment*)
    edited.environment.put(name, "copied")
    EgressCredentials.scrub(edited)
    assert(!edited.environment.containsKey(name))
    val repathed = ProcessBuilder(printEnvironment*)
    repathed.environment.put(name, "copied")
    HostCommands.withPath(repathed, Some("/usr/bin"), HostCommands.currentOs)
    assert(!repathed.environment.containsKey(name))
    // Windows resolved the binding without case, so the scrub removes every spelling of the name there.
    val respelled = name.toLowerCase
    val windowsEdited = ProcessBuilder(printEnvironment*)
    windowsEdited.environment.put(respelled, "copied")
    EgressCredentials.scrub(windowsEdited, HostCommands.Os.Windows)
    assert(!windowsEdited.environment.containsKey(respelled))

  test("a binding of PATH is refused, since the launcher finds host programs through it"):
    import HostCommands.Os
    Vector("PATH" -> Os.Linux, "PATH" -> Os.Mac, "Path" -> Os.Windows).foreach: (name, os) =>
      assertEquals(
        EgressCredentials.withholdingRefusal(Vector(binding(s"$name@a.example")), os),
        Some(
          s"error: --egress-cred=$name@a.example:Authorization; the launcher finds host programs through PATH; " +
            "export the value under another name",
        ),
      )
    // On POSIX, `Path` is another variable.
    assertEquals(EgressCredentials.withholdingRefusal(Vector(binding("Path@a.example")), Os.Linux), None)
    assertEquals(
      EgressCredentials.withholdingRefusal(
        Vector(binding("GH_TOKEN@a.example"), binding("SYSTEMROOT@a.example")),
        HostCommands.Os.Windows,
      ),
      Some(
        "error: --egress-cred=SYSTEMROOT@a.example:Authorization; Windows children always get SystemRoot; export the " +
          "value under another name",
      ),
    )
    assertEquals(
      EgressCredentials.withholdingRefusal(Vector(binding("SYSTEMROOT@a.example")), HostCommands.Os.Linux),
      None,
    )

  test("a run-on-host proxy's audit log is named after its session's log, in the channel log's directory"):
    val channelLog = Path.of("/s/log/p/run-20261004T120000Z-abcd1234/run-on-host.log")
    assertEquals(
      RunOnHostProxy.workspaceAuditLog(channelLog, Path.of("/tmp/ko-agent-501/rXYZ/proxy-sbt-0123456789ab.log")),
      Some(Path.of("/s/log/p/run-20261004T120000Z-abcd1234/proxy-sbt-0123456789ab-rXYZ.log")),
    )
    assertEquals(
      RunOnHostProxy.workspaceAuditLog(channelLog, Path.of("/tmp/ko-agent-501/s42/proxy.log")),
      Some(Path.of("/s/log/p/run-20261004T120000Z-abcd1234/proxy-s42.log")),
    )
    // A path with no session directory gives the audit log nothing to be named after.
    assertEquals(RunOnHostProxy.workspaceAuditLog(channelLog, Path.of("/proxy.log")), None)
    // A proxy started again for the same runtime in the launch gets a numbered name.
    assertEquals(
      RunOnHostProxy.workspaceAuditLog(channelLog, Path.of("/tmp/ko-agent-501/rXYZ/proxy-sbt-0123456789ab.log"), 2),
      Some(Path.of("/s/log/p/run-20261004T120000Z-abcd1234/proxy-sbt-0123456789ab-rXYZ-2.log")),
    )
