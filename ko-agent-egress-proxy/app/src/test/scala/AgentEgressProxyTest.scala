package agentsandbox.egress

import scala.jdk.CollectionConverters.*
import scala.util.Using
import java.io.{ByteArrayInputStream, IOException}
import java.net.InetAddress
import java.nio.charset.StandardCharsets

import AgentEgressProxy.*
import LogHelper.*
import RulesetHelper.*
import HTTPHelper.*
import Refusals.*
import IPAddrHelper.*
import TLSHelper.*
import TransportHelper.*
import RelayFixtures.*

class AgentEgressProxyTest extends munit.FunSuite:

  test("normalizeHost lowercases and removes one trailing dot"):
    assertEquals(
      normalizeHost("API.Anthropic.COM."),
      "api.anthropic.com",
    )

  test("normalizeHost converts IDN to ASCII"):
    assertEquals(
      normalizeHost("bücher.example"),
      "xn--bcher-kva.example",
    )

  test("CONNECT parser accepts a normal HTTP/1.1 CONNECT"):
    val request = parseConnect(
      "CONNECT api.anthropic.com:443 HTTP/1.1\r\n" +
        "Host: api.anthropic.com:443\r\n" +
        "Proxy-Connection: keep-alive\r\n" +
        "\r\n",
    )

    assertEquals(
      request,
      ConnectRequest("api.anthropic.com", 443),
    )

  test("CONNECT parser rejects a request body framing header"):
    intercept[BadRequest]:
      parseConnect(
        "CONNECT api.anthropic.com:443 HTTP/1.1\r\n" +
          "Content-Length: 0\r\n" +
          "\r\n",
      )

  test("CONNECT parser rejects a non-CONNECT method"):
    intercept[BadRequest]:
      parseConnect("GET https://api.anthropic.com/ HTTP/1.1\r\n\r\n")

  test("the pull hosts are reachable and inspected"):
    // SECURITY.md, "Reading without being able to write", says why these hosts are inspected.
    Vector(
      "registry-1.docker.io", "auth.docker.io",
      "production.cloudflare.docker.com", "production.cloudfront.docker.com",
      "gcr.io", "public.ecr.aws",
      "d2glxqk2uabbnd.cloudfront.net", "d5l0dvt14r5h8.cloudfront.net",
      "ghcr.io", "pkg-containers.githubusercontent.com",
      "quay.io", "cdn.quay.io", "cdn01.quay.io", "cdn02.quay.io", "cdn03.quay.io",
      "cdn04.quay.io", "cdn05.quay.io", "cdn06.quay.io",
    ).foreach: host =>
      assertEquals(authorize(host, 443), host)
      assertEquals(DefaultHosts.get(host), Some(Treatment.Inspected(Map("/" -> Set("read")))), host)


  test("authorizeRequest rejects ports other than 443"):
    intercept[Refusal]:
      authorize("api.anthropic.com", 8443)

  test("authorizeRequest rejects a hostname outside the ruleset"):
    intercept[Refusal]:
      authorize("example.com", 443)

  test("authorizeRequest rejects every spelling of an IP-literal target"):
    // The first three resolve to 127.0.0.1 through InetAddress on JDK 25, and `0177.0.0.1` resolves to 177.0.0.1.
    // The `0x` spellings resolve through glibc's getaddrinfo, to 127.0.0.1 and 8.8.8.8, and not through
    // InetAddress. 8.8.8.8 shows that a public literal is refused just the same: the rule is "hostnames only", not
    // "no private targets".
    val literals =
      Vector("127.0.0.1", "2130706433", "127.1", "0177.0.0.1", "0x7f.1", "0x7f000001", "0x8.0x8.0x8.0x8", "8.8.8.8")

    literals.foreach: literal =>
      assert(isIpLiteral(literal), literal)

      intercept[Refusal]:
        authorize(literal, 443)

  test("a host spelled with a Smokescreen-class canonicalization trick is refused unless the ruleset allows it"):
    // Permanent regression inputs from Smokescreen's denylist bypasses: a bracketed hostname (GHSA-qwrf-gfpj-qvj6),
    // and a trailing dot or letter case (GHSA-gcj7-j438-hjj2). A ruleset that passes every host through
    // normalizeHost once keeps every spelling of a non-listed host refused.
    Vector(
      "[example.com]:443",
      "example.com.:443",
      "EXAMPLE.COM:443",
      "ExAmPlE.CoM.:443",
    ).foreach: authority =>
      intercept[Refusal]:
        authorizeRequest(
          ConnectRequest.parse(ascii(s"CONNECT $authority HTTP/1.1\r\n\r\n")),
          defaultsRuleset,
          defaultsRuleset.sessionSettings,
        )

  test("an allowed host authorizes to one canonical form however it is spelled"):
    // The other half: every spelling of an allowed host collapses to one canonical name, the name later bound to
    // SNI (validateTlsIdentity).
    Vector(
      "github.com:443",
      "GitHub.COM:443",
      "github.com.:443",
      "[github.com]:443",
    ).foreach: authority =>
      assertEquals(
        authorizeRequest(
          ConnectRequest.parse(ascii(s"CONNECT $authority HTTP/1.1\r\n\r\n")),
          defaultsRuleset,
          defaultsRuleset.sessionSettings,
        ),
        "github.com",
      )

  test("isIpLiteral leaves ordinary hostnames alone"):
    Vector(
      "api.anthropic.com",
      "files.pythonhosted.org",
      "xn--bcher-kva.example",
      "host123.example.com",
      "0x7f.example.com",
      "example.0xg",
    ).foreach(host => assert(!isIpLiteral(host), host))

  // ---------------------------------------------------------------------------
  // The grammar: every launch refusal shows its line and the problem
  // ---------------------------------------------------------------------------

  private def rulesetOf(
    profile: String = "deny-unless-allowed",
    preset: String = "",
    rule: String = "",
  ): ResolvedEgress =
    def opt(value: String) = Option(value).filter(_.nonEmpty)
    resolveRuleset(Some(profile), opt(preset), opt(rule))

  /** The scopes of a model host: its preset allows a read and a write at every path. */
  private val ReadWriteScopes = Map("/" -> Set("read", "POST", "PUT", "PATCH", "DELETE"))

  /** The scopes that defaults/preset/anthropic gives platform.claude.com: the preset allows a read at every path,
    * and a write only under /v1/oauth/ and at the documentation server's one path. */
  private val PlatformClaudeScopes =
    Map("/" -> Set("read"), "/v1/oauth/" -> ReadWriteScopes("/"), "/docs/mcp" -> Set("read", "POST"))

  /** The scopes that defaults/preset/anthropic gives api.anthropic.com. */
  private val AnthropicScopes =
    ReadWriteScopes + ("/api/ws/speech_to_text/voice_stream" -> (ReadWriteScopes("/") + "upgrade=websocket"))

  /** Every preset the proxy defines, as a launch spells it. */
  private val Every = Presets.mkString(",")

  private def refusalOf(rule: String): String =
    intercept[IllegalArgumentException](rulesetOf(rule = rule)).getMessage

  test("a line outside the grammar is refused with a message that shows the line and the problem, never skipped"):
    Vector(
      "allow https://x.example" -> "has no / after its host",
      "allow https://x.example/" -> "names no grant",
      "allow https://x.example/ read read" -> "names read twice",
      "allow https://x.example/ method=POST,POST" -> "names POST twice",
      "allow https://x.example/ method=POST method=PUT" -> "names method= twice",
      "allow https://x.example/ method=" -> "names the method ''",
      "allow https://x.example/ method=GET" -> "names the method 'GET'",
      "allow https://x.example/ method=post" -> "names the method 'post'",
      "allow https://x.example/ tunnel read" -> "puts tunnel beside another word",
      "allow https://x.example/ upgrade=websocket tunnel" -> "puts tunnel beside another word",
      "allow https://x.example/ upgrade=h2c" -> "names the upgrade 'h2c'; upgrade=websocket is the only upgrade",
      "allow https://x.example/ upgrade=websocket upgrade=websocket" -> "names upgrade=websocket twice",
      "allow https://x.example/api/ tunnel" -> "gives a tunnel a path",
      "allow https://x.example/ write" -> "has the word 'write', which is not a grant",
      "allow https://x.example/ allow=git-fetch" -> "has the word 'allow=git-fetch', which is not a grant",
      "deny https://x.example/api/" -> "denies a path",
      "deny https://x.example/api/ read" -> "denies a path",
      "deny https://x.example/api" -> "denies a path",
      "deny https://x.example" -> "has no / after its host",
      "allow https://**.example/ read" -> "names a pattern",
      "allow https://x.example:8443/ read" -> "carries a port",
      "allow https://user@x.example/ read" -> "carries userinfo",
      "allow https://[x.example]/ read" -> "carries a bracket",
      "allow https:///a/ read" -> "names no host",
      "allow https://x.example/a?b=1 read" -> "has a query",
      "allow https://x.example/a%41/ read" -> "has an escaped ASCII character other than a space in its path",
      "allow https://x.example/a%2e%2e/ read" -> "has an escaped ASCII character other than a space in its path",
      "allow https://x.example/a%2/ read" -> "has a malformed escape in its path",
      "allow https://x.example/a%C0%AE/ read" -> "has an escape that is not UTF-8 in its path",
      "allow https://x.example/a%EF%BC%8F/ read" -> "has an escape whose Unicode normalization spells a delimiter",
      "allow https://x.example/a%CD%BE/ read" -> "has an escape whose Unicode normalization spells a delimiter",
      "allow https://x.example/a/../b/ read" -> "has a dot segment in its path",
      "allow https://x.example/./ read" -> "has a dot segment in its path",
      "allow https://x.example/a/..;/b/ read" -> "has a semicolon in its path",
      "allow https://x.example/a;b/ read" -> "has a semicolon in its path",
      "allow https://x.example/a//b/ read" -> "has an empty segment in its path",
      "allow https://x.example/a\\b/ read" -> "has a backslash in its path",
      "allow https://x.example/ä/ read" -> "outside printable ASCII",
      "allow HTTPS://x.example/ read" -> "is not a line of the rule grammar",
      "allow http://x.example/ read" -> "is not a line of the rule grammar",
      "allow x.example read" -> "is not a line of the rule grammar",
      "+host x.example" -> "is not a line of the rule grammar",
      "host x.example" -> "is not a line of the rule grammar",
      "-**" -> "is not a line of the rule grammar",
      "allow" -> "is not a line of the rule grammar",
      "deny" -> "is not a line of the rule grammar",
      "allow preset" -> "is not a line of the rule grammar",
      "allow preset anthropic read" -> "is not a line of the rule grammar",
      "allow preset meta" -> "names the preset 'meta'",
      "deny preset meta" -> "names the preset 'meta'",
      "deny defaults read" -> "takes no word after defaults",
      "allow https://x.example/ read\ndeny defaults" -> "follows another line",
      "deny https://x.example/\ndeny defaults" -> "follows another line",
      "allow https://x.example/a#b read" -> "a token with '#' inside it",
      "allow https://x.example/ read#" -> "a token with '#' inside it",
      "deny https://x.example/#y" -> "a token with '#' inside it",
      "allow https://10.0.0.1/ read" -> "names the IP literal '10.0.0.1'; a rule names a hostname",
      "allow https://a..b/ read" -> "which is not a hostname",
      "deny https://a.example,b.example/" -> "which is not a hostname",
      "deny https://**pypi.org/" -> "which is not a hostname",
      "deny https://*/" -> "which is not a hostname",
      "allow https://x.example/ tunnel\nallow https://x.example/api/ read" -> "inspects x.example while it is a tunnel",
      "allow https://x.example/api/ read\nallow https://x.example/ tunnel" -> "makes x.example a tunnel while it holds",
      "allow https://github.com/ tunnel" -> "makes github.com an opaque tunnel, which the defaults inspect",
      "deny https://github.com/\nallow https://github.com/ tunnel" -> "makes github.com an opaque tunnel",
    ).foreach: (rule, problem) =>
      val message = refusalOf(rule)
      assert(message.contains(problem), s"$rule: $message")
      assert(message.startsWith("rule"), s"$rule: $message")

  test("an unknown profile or preset is refused, never defaulted"):
    intercept[IllegalArgumentException](rulesetOf(profile = "allow-all"))
    intercept[IllegalArgumentException](rulesetOf(profile = "deny-unless-selected", preset = "meta"))

  test("the configured ruleset is the defaults, changed by the rule variable's lines"):
    assertEquals(configuredRuleset(_ => None).hosts, rulesetOf().hosts)
    assertEquals(
      configuredRuleset(name => Option.when(name == PresetVariable)(Every)).hosts,
      DefaultHosts,
    )
    assert(
      !configuredRuleset(name => Option.when(name == RuleVariable)("deny https://pypi.org/")).hosts
        .contains("pypi.org"),
    )

  // ---------------------------------------------------------------------------
  // The warnings: printed at every launch, the same under every profile
  // ---------------------------------------------------------------------------

  test("a deny matching nothing at its position is warned under every profile, so a misspelling cannot fail silently"):
    Profiles.foreach: profile =>
      val preset = if profile == "deny-unless-selected" then "anthropic" else ""
      val resolved = rulesetOf(profile = profile, preset = preset, rule = "deny https://telemetry.example/")
      assertEquals(
        resolved.warnings,
        Vector("rule: deny https://telemetry.example/ matches nothing at its position"),
        profile,
      )
    // A deny that removes a grant causes no warning, even under a profile that never consults the deny.
    assertEquals(rulesetOf(profile = "deny-all", rule = "deny https://github.com/").warnings, Vector.empty)
    // A deny of a grant that no line gave, of a subtree without a host, of a preset after `deny defaults` or already
    // denied, and of `tunnel` on an inspected host: each warning shows its line.
    Vector(
      "allow https://api.example/ tunnel\ndeny https://api.example/ read" -> "matches nothing",
      "deny https://**.example.com/" -> "matches nothing",
      "deny https://github.com/ tunnel" -> "matches nothing",
      "deny defaults\ndeny preset google" -> "matches nothing",
      "deny preset google\ndeny preset google" -> "matches nothing",
    ).foreach: (rule, problem) =>
      val warnings = rulesetOf(rule = rule).warnings
      assert(
        warnings.exists(warning => warning.contains(problem) && warning.contains(rule.linesIterator.toVector.last)),
        s"$rule: $warnings",
      )
    assertEquals(rulesetOf(rule = "deny https://**.googleapis.com/").warnings, Vector.empty)
    assertEquals(rulesetOf(rule = "deny preset google").warnings, Vector.empty)

  test("a redundant grant's warning shows the deny-then-re-grant pair; a restatement of the defaults has no warning"):
    val redundant = rulesetOf(rule = "allow https://github.com/my-org/ git-fetch")
    assertEquals(
      redundant.warnings,
      Vector(
        "rule: allow https://github.com/my-org/ git-fetch grants nothing its enclosing scope lacks at its position; " +
          "to narrow, take the grants first: deny https://github.com/ git-fetch, then this line",
      ),
    )
    // Even when its permissions duplicate the enclosing scope, the narrower path still defines a boundary.
    assertEquals(redundant.inspectedScopes("github.com")("/my-org/"), Set("read", "git-fetch"))
    Vector(
      "allow https://github.com/ read",
      "allow https://github.com/ read git-fetch",
      "allow https://github.com/login/device/code method=POST",
      "allow https://api.github.com/copilot_internal/v2/token read",
      "allow https://runtime.us-east-1.kiro.dev/ read method=POST,PUT,PATCH,DELETE",
      "allow https://platform.claude.com/v1/oauth/ method=POST,PUT,PATCH,DELETE",
      "allow https://platform.claude.com/docs/mcp method=POST",
      "allow https://auth.openai.com/api/accounts/oauth/ method=POST,PUT,PATCH,DELETE",
      "allow https://api.anthropic.com/ read method=POST,PUT,PATCH,DELETE",
      "allow https://chatgpt.com/ read method=POST,PUT,PATCH,DELETE",
      "allow preset anthropic",
      "allow preset github",
    ).foreach(rule => assertEquals(rulesetOf(rule = rule).warnings, Vector.empty, rule))
    // The pair that the warning recommends gets no warning.
    assertEquals(
      rulesetOf(rule = "deny https://github.com/ git-fetch\nallow https://github.com/my-org/ git-fetch").warnings,
      Vector.empty,
    )
    // A file line restating an earlier file line at its path, or repeating it, is the file's own redundancy.
    Vector(
      "allow https://x.example/ read git-fetch\nallow https://x.example/ read",
      "allow https://x.example/ read\nallow https://x.example/ read",
      "deny defaults\nallow preset anthropic\nallow preset anthropic",
    ).foreach: rule =>
      assert(rulesetOf(rule = rule).warnings.exists(_.contains("grants nothing its enclosing")), rule)
    // The check reads the defaults and the file, never the profile.
    Profiles.foreach: profile =>
      assertEquals(
        rulesetOf(profile = profile, rule = "allow https://github.com/my-org/ git-fetch").warnings,
        redundant.warnings,
        profile,
      )

  test("a line whose every grant a later line takes back gets a warning, whatever boundary it leaves"):
    val taken = rulesetOf(rule = "allow https://x.example/ read\ndeny https://x.example/")
    assertEquals(
      taken.warnings,
      Vector("rule: allow https://x.example/ read grants nothing: every grant it names is taken back by a later line"),
    )
    // A line that is taken back only in part gets no warning, and neither does a deny before a narrower allow.
    assertEquals(
      rulesetOf(rule = "allow https://x.example/ read git-fetch\ndeny https://x.example/ read").warnings,
      Vector.empty,
    )
    assertEquals(rulesetOf(rule = "deny https://pypi.org/\nallow https://pypi.org/simple/ read").warnings, Vector.empty)
    // The three-line cases. A repeated deny takes the exception back, and the exception is warned about. A repeated
    // allow restores what the deny between them took, and the first allow is warned about.
    val third = rulesetOf(
      rule = "deny https://codeberg.org/ git-fetch\nallow https://codeberg.org/my-org/ git-fetch\n" +
        "deny https://codeberg.org/ git-fetch",
    )
    assertEquals(third.inspectedScopes("codeberg.org"), Map("/" -> Set("read"), "/my-org/" -> Set("read")))
    assert(third.warnings.exists(_.contains("taken back")), third.warnings.toString)
    val restored = rulesetOf(
      rule = "allow https://x.example/ read\ndeny https://x.example/ read\nallow https://x.example/ read",
    )
    assertEquals(restored.inspectedScopes("x.example"), Map("/" -> Set("read")))
    assertEquals(restored.warnings.size, 1)
    assert(restored.warnings.head.contains("taken back"), restored.warnings.toString)
    // A preset line gets one warning, which shows the preset line, when later lines take back every line it expands
    // to, by the preset's deny or host by host. One host still granted means no warning.
    val presetTaken = "deny defaults\nallow preset anthropic\ndeny preset anthropic"
    assertEquals(
      rulesetOf(rule = presetTaken).warnings,
      Vector("rule: allow preset anthropic grants nothing: every grant it names is taken back by a later line"),
    )
    val hostByHost = "deny defaults\nallow preset anthropic\ndeny https://api.anthropic.com/\n" +
      "deny https://platform.claude.com/"
    assertEquals(rulesetOf(rule = hostByHost).warnings.count(_.contains("taken back")), 1)
    assertEquals(
      rulesetOf(rule = "deny defaults\nallow preset anthropic\ndeny https://api.anthropic.com/").warnings,
      Vector.empty,
    )

  // ---------------------------------------------------------------------------
  // Resolution: the profiles, the defaults, and the lines in order
  // ---------------------------------------------------------------------------

  test("deny-unless-allowed with no rule file preserves every default rule's host, path and grants"):
    val resolved = rulesetOf(preset = Every)
    assertEquals(resolved.hosts, DefaultHosts)
    assertEquals(
      resolved.inspectedScopes("github.com"),
      Map(
        "/" -> Set("read", "git-fetch"),
        "/login/device/code" -> Set("read", "git-fetch", "POST"),
        "/login/oauth/access_token" -> Set("read", "git-fetch", "POST"),
      ),
    )
    assertEquals(
      resolved.inspectedScopes("api.github.com"),
      Map("/" -> Set("read")) ++ CopilotInternalReads.map(_ -> Set("read")),
    )
    assertEquals(
      resolved.hosts("api.githubcopilot.com"),
      Treatment.Inspected(ReadWriteScopes),
    )
    assertEquals(resolved.warnings, Vector.empty)

  test("deny-unless-allowed starts from only the catalog and the selected presets"):
    val catalog = rulesetOf()
    assertEquals(catalog.hosts.keySet, CatalogLines.map(_.rule).collect { case Rule.Allow(host, _, _) => host }.toSet)
    assertEquals(catalog.tunnelHosts, Set.empty)
    assertEquals(rulesetLines(catalog).head, "egress profile: deny-unless-allowed; egress presets: none")
    // The catalog's own grants on a preset's shared host stay whichever preset is selected.
    assertEquals(catalog.inspectedScopes("github.com"), Map("/" -> Set("read", "git-fetch")))
    val anthropic = rulesetOf(preset = "anthropic")
    val anthropicOnly = rulesetOf(profile = "deny-unless-selected", preset = "anthropic")
    // The catalog reads only this host's documentation, and the preset adds its own scopes beside the catalog's.
    val shared = "platform.claude.com"
    val documentation = Set("/docs", "/docs/", "/llms-full.txt", "/cookbook/").map(_ -> Set("read")).toMap
    assertEquals(catalog.inspectedScopes(shared), documentation)
    val sharedScopes = Map(shared -> Treatment.Inspected(documentation ++ PlatformClaudeScopes))
    assertEquals(anthropic.hosts, catalog.hosts ++ anthropicOnly.hosts ++ sharedScopes)
    assertEquals(rulesetLines(anthropic).head, "egress profile: deny-unless-allowed; egress presets: anthropic")
    assert(!anthropic.hosts.contains("api.openai.com"))
    assert(!anthropic.hosts.contains("api.githubcopilot.com"))
    assertEquals(anthropic.warnings, Vector.empty)
    // Several presets keep the launch's order. The selection is in the ruleset, so it is in the digest.
    val two = rulesetOf(preset = "aws,anthropic")
    assertEquals(
      two.hosts,
      catalog.hosts ++ rulesetOf(profile = "deny-unless-selected", preset = "aws,anthropic").hosts ++ sharedScopes,
    )
    assertEquals(rulesetLines(two).head, "egress profile: deny-unless-allowed; egress presets: aws,anthropic")
    assertNotEquals(two.ruleset, rulesetOf(preset = "anthropic,aws").ruleset)
    assertEquals(two.hosts, rulesetOf(preset = "anthropic,aws").hosts)
    // The file's preset lines work beside the selection. A selected preset's allow is a restatement, and an
    // unselected preset's allow adds the preset and is reported as widening.
    assertEquals(rulesetOf(preset = "anthropic", rule = "allow preset anthropic").hosts, anthropic.hosts)
    val added = rulesetOf(preset = "anthropic", rule = "allow preset openai")
    assertEquals(added.hosts, rulesetOf(preset = "anthropic,openai").hosts)
    assertEquals(added.sources.widening.map(_.text), Vector("allow preset openai"))
    assertEquals(
      rulesetOf(preset = "anthropic", rule = "deny preset anthropic").hosts,
      catalog.hosts -- anthropicOnly.hosts.keySet,
    )
    // The preset variable is refused with an empty name, a name twice or an unknown name.
    Vector("anthropic,", ",aws", "aws,aws", "meta").foreach: value =>
      val ex = intercept[IllegalArgumentException](rulesetOf(preset = value))
      assert(ex.getMessage.startsWith("EGRESS_PRESET "), s"$value: ${ex.getMessage}")
    // An unset and an empty variable both select no preset: the launcher passes the variable empty.
    Profiles.foreach: profile =>
      val unset = resolveRuleset(Some(profile), None, None)
      assertEquals(resolveRuleset(Some(profile), Some(""), None).ruleset, unset.ruleset, profile)

  test("the default catalog grants only read, and read git-fetch on the three Git hosts"):
    // SECURITY.md, "Reading without being able to write": a method or a git-fetch that the list there does not name
    // would let a default session send what that section says it cannot send. The proxy refuses a catalog tunnel at
    // its start (CatalogLines). The github preset's narrow grants have their own test ("deny-unless-selected for
    // copilot allows two login POSTs, four api.github.com reads and the model hosts").
    val gitHosts = Set("github.com", "codeberg.org", "gitlab.com")
    CatalogLines.foreach: line =>
      line.rule match
        case Rule.Allow(host, _, grants) =>
          assertEquals(grants, if gitHosts(host) then Set(Grant.Read, Grant.GitFetch) else Set(Grant.Read), line.text)
        case other => fail(s"${line.text}: $other")
    assertEquals(builtinGitHosts, gitHosts)
    // Resource lookup cannot enumerate this directory inside a jar, so Presets is declared separately. The
    // test checks both for missing preset files and for files that the preset list would leave unread.
    assertEquals(PresetLines.keySet, Presets.toSet)
    val dir = java.nio.file.Paths.get("src/main/resources/defaults/preset")
    val files = Using.resource(java.nio.file.Files.list(dir)): entries =>
      entries.iterator.asScala.map(_.getFileName.toString).toSet
    assertEquals(files, Presets.toSet)

  test("deny-all resolves empty, and empty is a valid ruleset, not a broken one"):
    val resolved = rulesetOf(profile = "deny-all", rule = "deny https://example.com/")
    assertEquals(resolved.hosts, Map.empty[String, Treatment])
    intercept[Refusal](authorize("api.anthropic.com", 443, resolved))

  test("deny-unless-selected allows the selected preset and, of the file's lines, consults only the deny lines"):
    val resolved = rulesetOf(profile = "deny-unless-selected", preset = "anthropic")
    assertEquals(
      resolved.hosts,
      Map(
        "api.anthropic.com" -> Treatment.Inspected(AnthropicScopes),
        "platform.claude.com" -> Treatment.Inspected(PlatformClaudeScopes),
      ),
    )
    assertEquals(authorize("api.anthropic.com", 443, resolved), "api.anthropic.com")
    intercept[Refusal](authorize("github.com", 443, resolved))
    // Allow lines, another preset and deny defaults change nothing.
    assertEquals(
      rulesetOf(
        profile = "deny-unless-selected", preset = "anthropic",
        rule = "deny defaults\nallow https://docs.example/ read\nallow preset openai",
      ).ruleset,
      resolved.ruleset,
    )
    // A deny applies. Where it removes a host of the selected preset, the launch gets a warning and still starts: the
    // profile stays the user's choice.
    val denied = rulesetOf(profile = "deny-unless-selected", preset = "openai", rule = "deny https://chatgpt.com/")
    assert(!denied.hosts.contains("chatgpt.com"))
    assert(denied.hosts.contains("api.openai.com"))
    assert(denied.warnings.exists(_.contains("chatgpt.com")), denied.warnings.toString)
    assertEquals(
      rulesetOf(profile = "deny-unless-selected", preset = "github", rule = "deny preset github").hosts,
      Map.empty,
    )
    // No preset selected: valid and empty.
    val none = rulesetOf(profile = "deny-unless-selected")
    assertEquals(none.hosts, Map.empty[String, Treatment])
    assertEquals(rulesetLines(none), Vector("egress profile: deny-unless-selected; egress presets: none"))

  test("deny-unless-selected under every preset's name allows every preset, and no catalog host"):
    val every = rulesetOf(profile = "deny-unless-selected", preset = Every)
    // The same hosts that `deny defaults` followed by every preset's allow line resolves to.
    val spelled = ("deny defaults" +: Presets.map(name => s"allow preset $name")).mkString("\n")
    assertEquals(every.hosts, rulesetOf(rule = spelled).hosts)
    assert(!every.hosts.contains("pypi.org"))
    assertEquals(rulesetLines(every).head, s"egress profile: deny-unless-selected; egress presets: $Every")
    // A preset deny blocks its listed hosts, leaving the other presets' distinct hosts
    // reachable.
    val github = rulesetOf(profile = "deny-unless-selected", preset = "github").hosts.keySet
    assertEquals(
      rulesetOf(profile = "deny-unless-selected", preset = Every, rule = "deny preset github").hosts,
      every.hosts -- github,
    )
    // deny-all ignores the selection, as it does a named preset; deny-unless-allowed uses it.
    assertEquals(rulesetOf("deny-all", Every).ruleset, rulesetOf("deny-all").ruleset)
    assertEquals(rulesetOf("deny-unless-allowed", Every).hosts, DefaultHosts)

  private val CopilotInternalReads = Vector(
    "/copilot_internal/v2/token", "/copilot_internal/user", "/copilot_internal/managed_settings",
    "/copilot_internal/team_customizations",
  )

  test("deny-unless-selected for copilot allows two login POSTs, four api.github.com reads and the model hosts"):
    val resolved = rulesetOf(profile = "deny-unless-selected", preset = "github")
    assertEquals(
      resolved.inspectedScopes,
      Map(
        "github.com" -> Map("/login/device/code" -> Set("POST"), "/login/oauth/access_token" -> Set("POST")),
        "api.github.com" -> CopilotInternalReads.map(_ -> Set("read")).toMap,
      ) ++ Vector("api", "api.individual", "api.business", "api.enterprise")
        .map(name => s"$name.githubcopilot.com" -> ReadWriteScopes),
    )
    assertEquals(resolved.tunnelHosts, Set.empty)
    // No path of the forge is readable or clonable: the preset grants no read of it.
    val scopes = resolved.inspectedScopes("github.com")
    def request(request: String): Unit = authorizeInspectedRequest("github.com", head(request), scopes)
    request("POST /login/device/code HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n")
    request("POST /login/oauth/access_token HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n")
    assertEquals(
      intercept[Refusal](request("GET /octocat/Hello-World HTTP/1.1\r\nHost: github.com\r\n\r\n")).getMessage,
      "path under no line",
    )
    assertEquals(
      intercept[Refusal](request("GET /login/device/code HTTP/1.1\r\nHost: github.com\r\n\r\n")).getMessage,
      "read not granted",
    )
    intercept[Refusal](
      request(
        "POST /octocat/Hello-World.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
      ),
    )
    def api(path: String): Unit = authorizeInspectedRequest(
      "api.github.com", head(s"GET $path HTTP/1.1\r\nHost: api.github.com\r\n\r\n"),
      resolved.inspectedScopes("api.github.com"),
    )
    CopilotInternalReads.foreach(api)
    // The account's other data and every repository stay refused, the TUI's own repository reads included.
    Vector("/user", "/copilot_internal/", "/repos/o/r/pulls").foreach: path =>
      assertEquals(intercept[Refusal](api(path)).getMessage, "path under no line", path)

  test("deny-unless-selected for agy inspects its two model hosts and the token endpoint, and tunnels nothing"):
    val resolved = rulesetOf(profile = "deny-unless-selected", preset = "google")
    assertEquals(
      resolved.inspectedScopes,
      Map(
        "cloudcode-pa.googleapis.com" -> ReadWriteScopes,
        "daily-cloudcode-pa.googleapis.com" -> ReadWriteScopes,
        "oauth2.googleapis.com" -> ReadWriteScopes,
        "www.googleapis.com" -> Map("/oauth2/v2/userinfo" -> Set("read")),
        "lh3.googleusercontent.com" -> Map("/" -> Set("read")),
      ),
    )
    // A workspace allows /voice's aicode and the unmeasured modes' hosts with its own lines (defaults/preset/google).
    assertEquals(resolved.tunnelHosts, Set.empty)

  test("deny-unless-selected for kiro-cli inspects V3's model hosts in both regions and the login hosts"):
    val resolved = rulesetOf(profile = "deny-unless-selected", preset = "aws")
    assertEquals(
      resolved.inspectedScopes,
      Vector(
        "runtime.us-east-1.kiro.dev", "management.us-east-1.kiro.dev", "runtime.eu-central-1.kiro.dev",
        "management.eu-central-1.kiro.dev", "prod.us-east-1.auth.desktop.kiro.dev", "oidc.us-east-1.amazonaws.com",
      ).map(_ -> ReadWriteScopes).toMap,
    )
    // A workspace allows V2's q.<region>.amazonaws.com with its own line (defaults/preset/aws).
    assertEquals(resolved.tunnelHosts, Set.empty)

  test("the lines apply in the order written: for each grant the last applicable line decides"):
    val narrowed =
      rulesetOf(rule = "deny https://codeberg.org/ git-fetch\nallow https://codeberg.org/my-org/ git-fetch")
    assertEquals(
      narrowed.inspectedScopes("codeberg.org"),
      Map("/" -> Set("read"), "/my-org/" -> Set("read", "git-fetch")),
    )
    assertEquals(narrowed.warnings, Vector.empty)
    val reversed =
      rulesetOf(rule = "allow https://codeberg.org/my-org/ git-fetch\ndeny https://codeberg.org/ git-fetch")
    assertEquals(reversed.inspectedScopes("codeberg.org"), Map("/" -> Set("read"), "/my-org/" -> Set("read")))
    // A deny is host-wide, so the exception beneath it is the narrower scope. A spelling that the proxy cannot place
    // in the exception falls under the deny.
    val owner = rulesetOf(rule = "deny https://github.com/\nallow https://github.com/my-org/ read")
    assertEquals(owner.inspectedScopes("github.com"), Map("/my-org/" -> Set("read")))
    assertEquals(authorize("github.com", 443, owner), "github.com")
    def get(path: String): Unit =
      authorizeInspectedRequest(
        "github.com",
        head(s"GET $path HTTP/1.1\r\nHost: github.com\r\n\r\n"),
        owner.inspectedScopes("github.com"),
      )
    get("/my-org/repo")
    Vector(
      "/other/repo" -> "path under no line",
      "/My-Org/repo" -> "path under no line",
      "/my-org/%2e%2e/x" -> "an escaped ASCII character other than a space in the path",
      "/my-org/repo.git/info/refs?service=git-upload-pack" -> "git fetch ref discovery",
    ).foreach: (path, why) =>
      assertEquals(intercept[Refusal](get(path)).getMessage, why, path)
    // The same two lines the other way round deny the owner too, since the deny comes last.
    val denied = rulesetOf(rule = "allow https://github.com/my-org/ read\ndeny https://github.com/")
    assert(!denied.hosts.contains("github.com"))

  test("the catalog allows only the documentation of a host that also serves an application or an API"):
    val catalog = rulesetOf()
    def get(host: String, path: String): Unit =
      authorizeInspectedRequest(host, head(s"GET $path HTTP/1.1\r\nHost: $host\r\n\r\n"), catalog.inspectedScopes(host))
    Vector(
      "platform.claude.com" -> Vector("/docs", "/docs/en/home", "/docs/llms.txt", "/llms-full.txt", "/cookbook/"),
      "ai.google.dev" -> Vector("/gemini-api/docs", "/api", "/api/generate-content"),
      "aistudio.google.com" ->
        Vector(
          "/docs", "/docs.md", "/docs/agents.md", "/api-reference", "/api-reference.md", "/api-reference/files",
          "/learn.md", "/learn/x", "/llms.txt", "/llms-full.txt",
        ),
    ).foreach((host, paths) => paths.foreach(get(host, _)))
    Vector(
      "platform.claude.com" -> Vector("/", "/v1/files", "/v1/environments/env_x/work/poll", "/api/bootstrap"),
      "ai.google.dev" -> Vector("/", "/gemma/docs", "/apis"),
      "aistudio.google.com" -> Vector("/", "/v1/models", "/prompts/new_chat", "/_/MakerSuite/jserror", "/docsx"),
    ).foreach: (host, paths) =>
      paths.foreach: path =>
        assertEquals(intercept[Refusal](get(host, path)).getMessage, "path under no line", s"$host$path")

  test("a deny removes grants by host, by subtree, by grant and by preset, and only what it names"):
    def every(rule: String): ResolvedEgress = rulesetOf(preset = Every, rule = rule)
    val host = every("deny https://gitlab.com/")
    assert(!host.hosts.contains("gitlab.com"))
    assertEquals(
      intercept[Refusal](authorize("gitlab.com", 443, host)).getMessage,
      "host denied (rule: deny https://gitlab.com/)",
    )
    // A subtree matches at a label boundary, not as a suffix, whatever a host's treatment.
    val subtree = every("deny https://**.github.com/")
    Vector("github.com", "api.github.com", "codeload.github.com").foreach(h => assert(!subtree.hosts.contains(h), h))
    assert(subtree.hosts.contains("raw.githubusercontent.com"))
    val claude = every("deny https://**.claude.com/")
    assert(!claude.hosts.contains("code.claude.com"))
    assert(!claude.hosts.contains("platform.claude.com"))
    // A grant: without read, a forge stays clonable and is not browsable; without git-fetch, it stays readable.
    val unreadable = every("deny https://github.com/ read")
    assertEquals(unreadable.inspectedScopes("github.com")("/"), Set("git-fetch"))
    assertEquals(unreadable.inspectedScopes("github.com")("/login/device/code"), Set("git-fetch", "POST"))
    val unclonable = every("deny https://github.com/ git-fetch")
    assertEquals(unclonable.inspectedScopes("github.com")("/"), Set("read"))
    assertEquals(
      every("deny https://**.github.com/ git-fetch").inspectedScopes("github.com")("/"),
      Set("read"),
    )
    assertEquals(
      every("deny https://github.com/ method=POST").inspectedScopes("github.com")("/login/device/code"),
      Set("read", "git-fetch"),
    )
    // Denying `tunnel` removes the tunnel, and with it the host.
    assert(!every("allow https://api.example/ tunnel\ndeny https://api.example/ tunnel").hosts.contains("api.example"))
    // Preset denials also remove catalog grants on the same hosts.
    val noGithub = every("deny preset github")
    Vector("github.com", "api.github.com", "api.githubcopilot.com").foreach: host =>
      assert(!noGithub.hosts.contains(host), host)
      assertEquals(
        intercept[Refusal](authorize(host, 443, noGithub)).getMessage,
        "host denied (rule: deny preset github)",
      )
    assert(noGithub.hosts.contains("raw.githubusercontent.com"))
    val noGoogle = every("deny preset google")
    PresetLines("google").map(_.rule).foreach:
      case Rule.Allow(h, _, _) => assert(!noGoogle.hosts.contains(h), h)
      case other               => fail(other.toString)
    assert(noGoogle.hosts.contains("api.anthropic.com"))

  test("a later preset allow restores its default grants; a later preset deny blocks its hosts"):
    val restored = rulesetOf(rule = "deny preset github\nallow preset github")
    val presetOnly = rulesetOf(profile = "deny-unless-selected", preset = "github")
    presetOnly.hosts.foreach: (host, treatment) =>
      assertEquals(restored.hosts(host), treatment, host)
    assertEquals(
      rulesetOf(rule = "allow preset github\ndeny preset github").ruleset,
      rulesetOf(rule = "deny preset github").ruleset,
    )
    // A later preset allow restores only its default grants, including when a URL denial
    // intervenes.
    val between = rulesetOf(rule = "deny preset github\ndeny https://github.com/\nallow preset github")
    assertEquals(
      between.inspectedScopes("github.com"),
      Map("/login/device/code" -> Set("POST"), "/login/oauth/access_token" -> Set("POST")),
    )
    // After deny defaults the preset is the whole ruleset: the lockdown.
    val lockdown = rulesetOf(rule = "deny defaults\nallow preset anthropic")
    assertEquals(lockdown.hosts, rulesetOf(profile = "deny-unless-selected", preset = "anthropic").hosts)
    assertEquals(
      lockdown.inspectedScopes,
      Map("api.anthropic.com" -> AnthropicScopes, "platform.claude.com" -> PlatformClaudeScopes),
    )
    assertEquals(lockdown.warnings, Vector.empty)
    intercept[Refusal](authorize("github.com", 443, lockdown))
    // The one-treatment check applies to a preset's lines as to any line, under every profile.
    val ex = intercept[IllegalArgumentException](
      rulesetOf(rule = "deny defaults\nallow preset aws\nallow https://runtime.us-east-1.kiro.dev/ tunnel"),
    )
    assert(ex.getMessage.contains("makes runtime.us-east-1.kiro.dev a tunnel while it holds"), ex.getMessage)

  test("every preset deny overrides earlier grants on its hosts and permits later exceptions"):
    Presets.foreach: preset =>
      val hosts = PresetLines(preset).collect { case Line(_, _, Rule.Allow(host, _, _)) => host }.distinct
      val deny = s"deny preset $preset"
      val expanded = hosts.map(host => s"deny https://$host/").mkString("\n")
      Profiles.foreach: profile =>
        Vector("", "deny defaults\n").foreach: prefix =>
          val resolved = rulesetOf(profile, Every, prefix + deny)
          assertEquals(resolved.ruleset, rulesetOf(profile, Every, prefix + expanded).ruleset)
          assertEquals(
            resolved.warnings.count(_ == s"rule: $deny matches nothing at its position"),
            if prefix.isEmpty then 0 else 1,
          )
          hosts.foreach: host =>
            assert(!resolved.allows(host), s"$profile $prefix$deny: $host")
            if profile != "deny-all" then
              assertEquals(
                intercept[Refusal](authorize(host, 443, resolved)).getMessage,
                s"host denied (rule: $deny)",
              )

      // Workspace grants include operations and paths absent from the preset's defaults.
      hosts.foreach: host =>
        Vector("read", "git-fetch", "method=POST,PUT,PATCH,DELETE", "tunnel").foreach: grant =>
          val path = if grant == "tunnel" then "/" else "/project/"
          val allow = s"allow https://$host$path $grant"
          val denied = rulesetOf(rule = s"deny defaults\n$allow\n$deny")
          assert(!denied.allows(host), s"$allow followed by $deny")
          val restored = rulesetOf(rule = s"deny defaults\n$deny\n$allow")
          val allowed = rulesetOf(rule = s"deny defaults\n$allow")
          assertEquals(restored.hosts(host), allowed.hosts(host), s"$deny followed by $allow")
          assertEquals(authorize(host, 443, restored), host)
          if grant != "tunnel" then
            val method = if grant == "read" then "GET" else "POST"
            val target = if grant == "git-fetch" then "/project/repo/git-upload-pack" else "/project/item"
            authorizeInspectedRequest(
              host, head(s"$method $target HTTP/1.1\r\nHost: $host\r\n\r\n"), restored.scopesOf(host),
            )
          val deniedAgain = rulesetOf(rule = s"deny defaults\n$deny\n$allow\n$deny")
          assert(!deniedAgain.allows(host), s"repeated $deny after $allow")

  test("a host has one treatment: narrowing a tunnel to inspected is local, widening needs deny defaults"):
    // The defaults have no tunnel, so the file adds its own, which grants nothing after the narrowing.
    val tunnel = "allow https://api.example/ tunnel\n"
    val narrowed = rulesetOf(rule = tunnel + "deny https://api.example/ tunnel\nallow https://api.example/ read")
    assertEquals(narrowed.inspectedScopes("api.example"), Map("/" -> Set("read")))
    assertEquals(
      narrowed.warnings,
      Vector(
        "rule: allow https://api.example/ tunnel grants nothing: every grant it names is taken back by a later line",
      ),
    )
    val beneath = rulesetOf(rule = tunnel + "deny https://api.example/ tunnel\nallow https://api.example/api/ read")
    assertEquals(beneath.inspectedScopes("api.example"), Map("/api/" -> Set("read")))
    // Widening to a tunnel needs the whole ruleset stated after deny defaults; a new host can be a tunnel without it.
    assertEquals(
      rulesetOf(rule = "deny defaults\nallow https://github.com/ tunnel").hosts,
      Map("github.com" -> Treatment.Tunnel),
    )
    assertEquals(rulesetOf(rule = "allow https://api.example/ tunnel").hosts("api.example"), Treatment.Tunnel)
    // Removing the tunnel without another allow line denies the host.
    val taken = rulesetOf(rule = tunnel + "deny https://api.example/ tunnel")
    assert(!taken.hosts.contains("api.example"))
    intercept[Refusal](authorize("api.example", 443, taken))
    // A host that the defaults inspect becomes a tunnel only under deny defaults (egress-proxy.md, "The rule file").
    assert(
      refusalOf("allow https://api.anthropic.com/ tunnel")
        .contains("makes api.anthropic.com an opaque tunnel, which the defaults inspect"),
    )
    val tunnelBack = rulesetOf(
      rule = "deny defaults\nallow preset anthropic\ndeny https://api.anthropic.com/\n" +
        "allow https://api.anthropic.com/ tunnel",
    )
    assertEquals(tunnelBack.hosts("api.anthropic.com"), Treatment.Tunnel)
    assertEquals(tunnelBack.inspectedScopes, Map("platform.claude.com" -> PlatformClaudeScopes))

  test("a host left with no grant is denied: neither the map nor the leaf has it, and its refusal shows the deny line"):
    val emptied = rulesetOf(rule = "deny https://docs.python.org/ read")
    val whole = rulesetOf(rule = "deny https://docs.python.org/")
    assert(!emptied.hosts.contains("docs.python.org"))
    assert(!emptied.inspected.contains("docs.python.org"))
    assertEquals(emptied.ruleset, whole.ruleset)
    assertEquals(rulesetLines(emptied), rulesetLines(whole))
    assertEquals(
      intercept[Refusal](authorize("docs.python.org", 443, emptied)).getMessage,
      "host denied (rule: deny https://docs.python.org/ read)",
    )
    // The sources show each form's own line.
    val denied = s"deny https://docs.python.org/  # default allow, $WorkspaceRuleFile deny"
    assert(sourceLines(emptied).contains(s"$denied read"))
    assert(sourceLines(whole).contains(denied))
    // Re-granted under a narrower path, the host is back in the map with only that path.
    val regranted = rulesetOf(rule = "deny https://docs.python.org/ read\nallow https://docs.python.org/3/ read")
    assertEquals(regranted.inspectedScopes("docs.python.org"), Map("/3/" -> Set("read")))

  test("a scope left with no grant while its host keeps some is dropped; one adding nothing stays as a boundary"):
    // The login scopes emptied with the root are gone; only the file's scope remains.
    val dropped = rulesetOf(rule = "deny https://github.com/\nallow https://github.com/a/ read")
    assertEquals(dropped.inspectedScopes("github.com"), Map("/a/" -> Set("read")))
    // A scope that a deny has left with only its enclosing scope's grants stays, and its path is still checked for its
    // spelling: `/api/%2e%2e/x` is refused under it, while a read of `/%2e%2e/x` is allowed under the root.
    val boundary = rulesetOf(
      rule = "allow https://x.example/ read\nallow https://x.example/api/ method=POST\n" +
        "deny https://x.example/ method=POST",
    )
    assertEquals(boundary.inspectedScopes("x.example"), Map("/" -> Set("read"), "/api/" -> Set("read")))
    def get(path: String): Unit =
      authorizeInspectedRequest(
        "x.example",
        head(s"GET $path HTTP/1.1\r\nHost: x.example\r\n\r\n"),
        boundary.inspectedScopes("x.example"),
      )
    get("/%2e%2e/x")
    assertEquals(
      intercept[Refusal](get("/api/%2e%2e/x")).getMessage,
      "an escaped ASCII character other than a space in the path",
    )

  test("deny defaults makes the file the whole ruleset under deny-unless-allowed, and is not consulted elsewhere"):
    val own = rulesetOf(rule = "deny defaults\nallow https://docs.python.org/ read")
    assertEquals(own.hosts, Map("docs.python.org" -> Treatment.Inspected(Map("/" -> Set("read")))))
    assertEquals(own.warnings, Vector.empty)
    assertEquals(
      rulesetOf(profile = "deny-unless-selected", preset = "anthropic", rule = "deny defaults").ruleset,
      rulesetOf(profile = "deny-unless-selected", preset = "anthropic").ruleset,
    )

  test("two files resolving to one ruleset yield one Ruleset and the same lines; two profiles never do"):
    def same(profile: String, a: String, b: String, preset: String = ""): Unit =
      val (x, y) = (rulesetOf(profile, preset, a), rulesetOf(profile, preset, b))
      assertEquals(x.ruleset, y.ruleset, s"$profile: '$a' against '$b'")
      assertEquals(rulesetLines(x), rulesetLines(y))
    def differ(profile: String, a: String, b: String): Unit =
      assertNotEquals(
        rulesetOf(profile, "", a).ruleset,
        rulesetOf(profile, "", b).ruleset,
        s"$profile: '$a' against '$b'",
      )
    // A preset denial blocks its hosts under deny-unless-selected.
    same(
      "deny-unless-selected", "deny preset github",
      "deny https://api.githubcopilot.com/\ndeny https://api.individual.githubcopilot.com/\n" +
        "deny https://api.business.githubcopilot.com/\ndeny https://api.enterprise.githubcopilot.com/\n" +
        "deny https://github.com/\ndeny https://api.github.com/",
      preset = "github",
    )
    val exactGithub =
      "deny https://github.com/ read\ndeny https://api.github.com/ read\ndeny https://codeload.github.com/ read\n" +
        "deny https://docs.github.com/ read"
    // A grant subtree against its exact lines, over the map. Against its whole-host form, a host that holds more than
    // `read` keeps the rest.
    same("deny-unless-allowed", "deny https://**.github.com/ read", exactGithub)
    differ("deny-unless-allowed", "deny https://**.github.com/", "deny https://**.github.com/ read")
    // A grant list emptying a host against a whole-host line.
    same("deny-unless-allowed", "deny https://docs.python.org/ read", "deny https://docs.python.org/")
    // A deny of hosts that the map lacks removes nothing, so it equals the empty file.
    same("deny-unless-allowed", "deny https://**.example.com/", "")
    // A denylist against its reordering where no grant depends on the order.
    same(
      "deny-unless-allowed",
      "deny https://api.anthropic.com/\ndeny https://**.github.com/\ndeny https://docs.python.org/ read",
      "deny https://docs.python.org/ read\ndeny https://**.github.com/\ndeny https://api.anthropic.com/",
    )
    // The preset selected and unselected: one ruleset only under deny-all.
    assertEquals(rulesetOf("deny-all", "google").ruleset, rulesetOf("deny-all").ruleset)
    Vector("deny-unless-selected", "deny-unless-allowed").foreach: profile =>
      assertNotEquals(rulesetOf(profile, "google").ruleset, rulesetOf(profile).ruleset, profile)
      assertNotEquals(rulesetOf(profile, "google").ruleset, rulesetOf(profile, "anthropic").ruleset, profile)
    // One file under two profiles: two line sets, so two digests and two texts.
    val texts = Vector("deny-unless-allowed", "deny-unless-selected")
      .map: profile =>
        rulesetLines(rulesetOf(profile, "anthropic", "deny https://github.com/ git-fetch")).mkString("\n")
    assertEquals(texts.distinct.size, 2)
    assertEquals(texts.map(sha256Hex).distinct.size, 2)

  test("the widening line lists the workspace lines granting beyond the defaults at their path, and only those"):
    val resolved = rulesetOf(
      preset = Every,
      rule =
        "allow https://html.spec.whatwg.org/ read      # a host the defaults lack: a new recipient\n" +
          "allow https://storage.googleapis.com/b/ read   # narrowed, and still a new recipient\n" +
          "allow https://pypi.org/ git-fetch              # a grant the defaults lack\n" +
          "allow https://github.com/ read git-fetch       # the defaults' own line, restated\n" +
          "allow https://registry.npmjs.org/-/npm/v1/security/advisories/bulk method=POST\n" +
          "allow https://github.com/login/device/code method=POST  # the defaults' own line, restated\n" +
          "allow https://github.com/login/ method=POST    # the defaults grant it on two paths below\n" +
          "allow https://www.googleapis.com/oauth2/v2/userinfo read  # the defaults' own line, restated\n" +
          "allow https://www.googleapis.com/oauth2/ read  # the defaults grant it on one path below\n" +
          "allow https://runtime.us-east-1.kiro.dev/ read  # a grant the defaults hold\n" +
          "deny https://gitlab.com/\ndeny preset google\nallow preset anthropic\n" +
          "deny https://management.us-east-1.kiro.dev/\n" +
          "allow https://management.us-east-1.kiro.dev/ read  # narrowed to reads\n" +
          "deny https://github.com/ git-fetch\nallow https://github.com/my-org/ git-fetch\n",
    )
    val widening = Vector(
      "allow https://html.spec.whatwg.org/ read",
      "allow https://storage.googleapis.com/b/ read",
      "allow https://pypi.org/ git-fetch",
      "allow https://registry.npmjs.org/-/npm/v1/security/advisories/bulk method=POST",
      "allow https://github.com/login/ method=POST",
      "allow https://www.googleapis.com/oauth2/ read",
    )
    assertEquals(resolved.sources.widening.map(_.text), widening)
    assertEquals(wideningLine(resolved), Some(s"widening lines (6): ${widening.mkString("; ")}"))
    // Printed after the ruleset lines and outside their digest: metadata about the file, not the ruleset.
    assert(!rulesetLines(resolved).exists(_.startsWith("widening")), rulesetLines(resolved).toString)
    assertEquals(metadataLines(resolved)(1), wideningLine(resolved).get)
    // `deny defaults` widens, and under it a defaults host may go tunnel: both listed.
    assertEquals(
      rulesetOf(
        rule = "deny defaults\nallow https://github.com/ tunnel\nallow https://pypi.org/ read",
      ).sources.widening.map(_.text),
      Vector("deny defaults", "allow https://github.com/ tunnel"),
    )
    // Against the launch's own defaults: a preset that the launch did not select is a new recipient, by its line
    // or by its hosts, and the selected preset's restated rules are not.
    assertEquals(
      rulesetOf(
        preset = "anthropic",
        rule =
          "allow https://api.anthropic.com/ read method=POST,PUT,PATCH,DELETE\n" +
            "allow https://api.anthropic.com/api/ws/speech_to_text/voice_stream upgrade=websocket\n" +
            "allow preset anthropic\n" +
            "allow https://auth.openai.com/ read method=POST,PUT,PATCH,DELETE\nallow preset openai\n" +
            "allow https://github.com/ read git-fetch",
      ).sources.widening.map(_.text),
      Vector("allow https://auth.openai.com/ read method=POST,PUT,PATCH,DELETE", "allow preset openai"),
    )
    // Nothing widens under a profile the file cannot widen; a file that only denies prints no widening line.
    Vector("deny-all", "deny-unless-selected").foreach: profile =>
      assertEquals(
        rulesetOf(profile = profile, rule = "allow https://new.example/ read").sources.widening,
        Vector.empty,
        profile,
      )
    val narrowing = rulesetOf(rule = "deny https://github.com/")
    assertEquals(wideningLine(narrowing), None)
    assertEquals(metadataLines(narrowing).size, 1)

  test("upgrade=websocket resolves at its path, prints in the grammar's order, widens, and a deny removes it"):
    val rule = "allow https://new.example/ read\nallow https://new.example/raw upgrade=websocket\n"
    val resolved = rulesetOf(rule = rule)
    assertEquals(
      resolved.scopesOf("new.example"),
      Map("/" -> Set("read"), "/raw" -> Set("read", "upgrade=websocket")),
    )
    assert(rulesetLines(resolved).contains("allow https://new.example/raw read upgrade=websocket"))
    assert(
      sourceLines(resolved).contains(
        s"allow https://new.example/raw read upgrade=websocket  # $WorkspaceRuleFile; read inherited from /",
      ),
      sourceLines(resolved).mkString("\n"),
    )
    assertEquals(
      resolved.sources.widening.map(_.text),
      Vector("allow https://new.example/ read", "allow https://new.example/raw upgrade=websocket"),
    )
    val taken = rulesetOf(rule = rule + "deny https://new.example/ upgrade=websocket\n")
    assertEquals(taken.scopesOf("new.example"), Map("/" -> Set("read"), "/raw" -> Set("read")))

  test("upgrade=websocket grants a WebSocket GET only at its path, and every other Upgrade is refused"):
    def request(scopes: Map[String, Set[String]], line: String, headers: String): Unit =
      authorizeInspectedRequest("new.example", head(s"$line HTTP/1.1\r\nHost: new.example\r\n$headers\r\n"), scopes)
    val granted = rulesetOf(rule = "allow https://new.example/ read\nallow https://new.example/raw upgrade=websocket")
      .scopesOf("new.example")
    val handshake = s"Upgrade: websocket\r\n$WebSocketKey"
    def refusal(line: String, headers: String = handshake, scopes: Map[String, Set[String]] = granted): String =
      intercept[Refusal](request(scopes, line, headers)).getMessage
    request(granted, "GET /raw", handshake)
    request(granted, "GET /raw", s"Upgrade: WebSocket\r\n$WebSocketKey")
    // Another path, and the granted path under another spelling.
    assertEquals(refusal("GET /other"), "upgrade=websocket not granted")
    assertEquals(refusal("GET /raw/"), "upgrade=websocket not granted")
    assertEquals(refusal("GET /r%61w"), "an escaped ASCII character other than a space in the path")
    // Another protocol, a list, and a method other than GET.
    assertEquals(refusal("GET /raw", s"Upgrade: h2c\r\n$WebSocketKey"), "HTTP Upgrade is not allowed")
    assertEquals(refusal("GET /raw", s"Upgrade: websocket, h2c\r\n$WebSocketKey"), "HTTP Upgrade is not allowed")
    assertEquals(refusal("POST /raw", s"${handshake}Content-Length: 0\r\n"), "HTTP Upgrade is not allowed")
    // A second header of either name, and a handshake without its key.
    Vector(s"${handshake}Upgrade: websocket\r\n", s"$handshake$WebSocketKey", "Upgrade: websocket\r\n").foreach:
      headers => intercept[BadRequest](request(granted, "GET /raw", headers))
    // A plain GET at a path whose only grant is upgrade=websocket.
    val alone = rulesetOf(rule = "allow https://new.example/raw upgrade=websocket").scopesOf("new.example")
    assertEquals(refusal("GET /raw", "", alone), "read not granted")
    request(alone, "GET /raw", handshake)

  test("--print-ruleset is the rule grammar, one line per resolved scope, sorted: what the leaf's names derive from"):
    val resolved = rulesetOf(preset = Every)
    val lines = rulesetLines(resolved)
    assertEquals(lines(0), s"egress profile: deny-unless-allowed; egress presets: $Every")
    val scopes = DefaultHosts.values.map {
      case Treatment.Inspected(scopes) => scopes.size
      case Treatment.Tunnel       => 1
    }.sum
    assertEquals(lines.size, 1 + scopes)
    assert(lines.contains("allow https://github.com/ read git-fetch"), lines.toString)
    assert(lines.contains("allow https://github.com/login/device/code read git-fetch method=POST"), lines.toString)
    assert(lines.contains("allow https://api.github.com/copilot_internal/v2/token read"), lines.toString)
    assert(
      lines.contains("allow https://runtime.us-east-1.kiro.dev/ read method=POST,PUT,PATCH,DELETE"),
      lines.toString,
    )
    // At these two login hosts, the presets allow a write only under the paths of the login requests, and at the
    // documentation server's path.
    Vector(
      "allow https://platform.claude.com/ read",
      "allow https://platform.claude.com/v1/oauth/ read method=POST,PUT,PATCH,DELETE",
      "allow https://platform.claude.com/docs/mcp read method=POST",
      "allow https://auth.openai.com/ read",
      "allow https://auth.openai.com/oauth/ read method=POST,PUT,PATCH,DELETE",
      "allow https://auth.openai.com/api/accounts/deviceauth/ read method=POST,PUT,PATCH,DELETE",
      "allow https://auth.openai.com/api/accounts/oauth/ read method=POST,PUT,PATCH,DELETE",
    ).foreach(line => assert(lines.contains(line), s"$line is not among $lines"))
    assert(lines.contains("allow https://chatgpt.com/ read method=POST,PUT,PATCH,DELETE"), lines.toString)
    assert(lines.contains("allow https://api.anthropic.com/ read method=POST,PUT,PATCH,DELETE"), lines.toString)
    assert(
      lines.contains(
        "allow https://api.anthropic.com/api/ws/speech_to_text/voice_stream read method=POST,PUT,PATCH,DELETE " +
          "upgrade=websocket",
      ),
      lines.toString,
    )
    assert(lines.contains("allow https://pypi.org/ read"), lines.toString)
    val hosts = lines.drop(1).map(_.stripPrefix("allow https://").takeWhile(_ != '/'))
    assertEquals(hosts, hosts.sorted)
    assert(!lines.exists(_.startsWith("deny")), lines.toString)
    assertEquals(
      metadataLines(resolved),
      Vector(
        s"ruleset summary: ${resolved.inspected.size} inspected hosts; " +
          s"${resolved.tunnelHosts.size} tunnel hosts; 0 widening lines",
      ),
    )
    assertEquals(
      metadataLines(rulesetOf(profile = "deny-all")),
      Vector("ruleset summary: 0 inspected hosts; 0 tunnel hosts; 0 widening lines"),
    )

  test("each ruleset line shows who allowed it, what it inherits and what a deny took, and so does a denied host"):
    val lines = sourceLines(
      rulesetOf(
        preset = Every,
        rule = "deny https://codeberg.org/ git-fetch\nallow https://codeberg.org/my-org/ git-fetch\n" +
          "deny https://gitlab.com/\ndeny https://**.quay.io/\ndeny preset google\ndeny https://unknown.example/\n" +
          "allow https://api.example/ tunnel\n" +
          "allow https://new.example/ read\nallow https://new.example/up/ method=PUT,POST\n" +
          "allow https://new.example/up/raw upgrade=websocket\nallow https://new.example/gone/ git-fetch\n" +
          "deny https://new.example/ git-fetch",
      ),
    )
    assertEquals(lines(0), "sources:")
    val file = ".ko-agent-sandbox/egress/rule"
    Vector(
      "allow https://yaml.org/ read  # default",
      s"allow https://codeberg.org/ read  # default allow, $file deny git-fetch",
      s"allow https://codeberg.org/my-org/ read git-fetch  # $file; read inherited from /",
      s"allow https://api.example/ tunnel  # $file",
      s"allow https://new.example/up/ read method=POST,PUT  # $file; read inherited from /",
      // Each inherited grant names the longest path that gives it.
      s"allow https://new.example/up/raw read method=POST,PUT upgrade=websocket  # $file; " +
        "method=POST,PUT inherited from /up/; read inherited from /",
      // The line that names a path is shown even where a deny took all that it gave.
      s"allow https://new.example/gone/ read  # $file allow, $file deny git-fetch; read inherited from /",
      // A path's own line explains a grant, so the root's read is not repeated.
      "allow https://api.github.com/copilot_internal/v2/token read  # preset github",
    ).foreach(line => assert(lines.contains(line), s"no '$line' in:\n${lines.mkString("\n")}"))
    // A denied host names the subtree or the preset that its line denies, and nothing that never allowed it.
    Vector(
      s"deny https://gitlab.com/  # default allow, $file deny",
      s"deny https://cdn.quay.io/  # default allow, $file deny https://**.quay.io/",
      s"deny https://oauth2.googleapis.com/  # preset google allow, $file deny preset google",
      s"deny https://unknown.example/  # $file deny",
    ).foreach(line => assert(lines.contains(line), s"no '$line' in:\n${lines.mkString("\n")}"))
    // The lines' order decides, so the comment ends with what is in force: an allow after a deny shows after it, beside
    // a grant that no deny took. One deny line shows once, however many lines had given what it took.
    val restored = sourceLines(
      rulesetOf(
        rule = "allow https://new.example/ read\nallow https://new.example/ git-fetch\n" +
          "deny https://new.example/ git-fetch\nallow https://new.example/ git-fetch\n" +
          "allow https://codeberg.org/ git-fetch\ndeny https://codeberg.org/ git-fetch",
      ),
    )
    Vector(
      s"allow https://new.example/ read git-fetch  # $file allow, $file deny git-fetch, $file allow",
      s"allow https://codeberg.org/ read  # default allow, $file allow, $file deny git-fetch",
    ).foreach(line => assert(restored.contains(line), s"no '$line' in:\n${restored.mkString("\n")}"))
    // A preset that the file allows names both.
    val expanded = sourceLines(rulesetOf(rule = "deny defaults\nallow preset aws"))
    assert(
      expanded.contains(
        "allow https://runtime.us-east-1.kiro.dev/ read method=POST,PUT,PATCH,DELETE  " +
          s"# $file allow preset aws",
      ),
      expanded.mkString("\n"),
    )
    // A refusal shows every line that matched the host: the preset behind an expanded pattern,
    // a subtree and the exact line beneath it, the two forms behind one host.
    val patterns = rulesetOf(
      rule = "deny preset aws\ndeny https://**.example.com/\ndeny https://api.example.com/\n" +
        "deny https://x.example/\ndeny https://x.example/ read",
    )
    assertEquals(
      intercept[Refusal](authorize("runtime.us-east-1.kiro.dev", 443, patterns)).getMessage,
      "host denied (rule: deny preset aws)",
    )
    assertEquals(
      intercept[Refusal](authorize("api.example.com", 443, patterns)).getMessage,
      "host denied (rule: deny https://**.example.com/; rule: deny https://api.example.com/)",
    )

  test("--check-host prints a host's treatment as its resolved lines, one per scope"):
    assertEquals(
      ruleLines("github.com", rulesetOf(preset = "github").hosts("github.com")),
      Vector(
        "allow https://github.com/ read git-fetch",
        "allow https://github.com/login/device/code read git-fetch method=POST",
        "allow https://github.com/login/oauth/access_token read git-fetch method=POST",
      ),
    )
    assertEquals(
      ruleLines("api.anthropic.com", Treatment.Tunnel),
      Vector("allow https://api.anthropic.com/ tunnel"),
    )
    assertEquals(Grant.spelled(Set("DELETE", "PUT", "read", "POST")), "read method=POST,PUT,DELETE")

  test("a comment starts at line start or after whitespace; lines are enforced in the normalized form they resolve to"):
    val commented = rulesetOf(
      rule = "# a comment\nallow https://Docs.Example./ read   # trailing\n  # indented\n" +
        "allow https://b.example/ read #x",
    )
    assert(commented.inspectedScopes.contains("docs.example") && commented.inspectedScopes.contains("b.example"))
    assertEquals(authorize("DOCS.EXAMPLE.", 443, commented), "docs.example")
    assert(!rulesetOf(rule = "deny https://GitLab.COM./").hosts.contains("gitlab.com"))


  test("IPv4 public-destination vetting"):
    assert(isPublicDestination(InetAddress.getByName("8.8.8.8")))
    assert(!isPublicDestination(InetAddress.getByName("10.0.0.1")))
    assert(!isPublicDestination(InetAddress.getByName("100.64.0.1")))
    assert(!isPublicDestination(InetAddress.getByName("169.254.169.254")))
    assert(!isPublicDestination(InetAddress.getByName("192.0.2.1")))
    assert(!isPublicDestination(InetAddress.getByName("198.18.0.1")))
    assert(!isPublicDestination(InetAddress.getByName("224.0.0.1")))
    assert(!isPublicDestination(InetAddress.getByName("255.255.255.255")))

  test("IPv6 public-destination vetting"):
    assert(
      isPublicDestination(
        InetAddress.getByName("2606:4700:4700::1111"),
      ),
    )
    assert(!isPublicDestination(InetAddress.getByName("::1")))
    assert(!isPublicDestination(InetAddress.getByName("fc00::1")))
    assert(!isPublicDestination(InetAddress.getByName("fe80::1")))
    assert(!isPublicDestination(InetAddress.getByName("2001:db8::1")))
    // Globally reachable per IANA and refused all the same: isPublicDestination explains why.
    Vector("192.0.0.9", "2001:3::1", "2001:20::1", "64:ff9b::808:808").foreach: address =>
      assert(!isPublicDestination(InetAddress.getByName(address)), address)
    // Registry entries outside the listed blocks.
    Vector("192.31.196.1", "192.52.193.1", "192.175.48.1", "2620:4f:8000::1").foreach: address =>
      assert(isPublicDestination(InetAddress.getByName(address)), address)

  test("CIDR handles non-byte-aligned prefixes"):
    val cgnat = Cidr("100.64.0.0", 10)

    assert(cgnat.contains(InetAddress.getByName("100.64.0.1")))
    assert(cgnat.contains(InetAddress.getByName("100.127.255.254")))
    assert(!cgnat.contains(InetAddress.getByName("100.128.0.1")))

  test("readHttpHeader stops exactly at CRLF CRLF"):
    val remaining = Array[Byte](1, 2, 3, 4)
    val input =
      ByteArrayInputStream(
        ascii("CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n") ++ remaining,
      )

    val header = readHttpHeader(input, 4096)

    assertEquals(
      String(header, StandardCharsets.ISO_8859_1),
      "CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n",
    )
    assertEquals(input.readAllBytes().toVector, remaining.toVector)

  test("readHttpHeader enforces its size bound"):
    intercept[BadRequest]:
      readHttpHeader(
        ByteArrayInputStream(ascii("0123456789\r\n\r\n")),
        8,
      )

  test("readHttpHeader tells an unused connection from a half-sent header"):
    intercept[ClosedWithoutRequest](readHttpHeader(ByteArrayInputStream(Array.emptyByteArray), 4096))
    intercept[BadRequest](readHttpHeader(ByteArrayInputStream(ascii("GET / HT")), 4096))

  test("a response head parses for status and framing, and a malformation is the origin's failure"):
    val head = HttpResponseHead.parse(
      ascii("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"),
    )
    assertEquals(head.status, 200)
    assertEquals(head.bodyFraming("GET"), BodyFraming.Length(5))
    // Origin-side malformations are IOExceptions: the 502 attributes the failure to the origin, never to the client.
    intercept[IOException](HttpResponseHead.parse(ascii("ICY 200 OK\r\n\r\n")))
    intercept[IOException](HttpResponseHead.parse(ascii("HTTP/1.1 abc OK\r\n\r\n")))
    // toClientBytes writes the parsed number: a status it accepted loosely would reach the client repaired.
    Vector("+200", "0200", "20", "099", "600", "").foreach: status =>
      intercept[IOException](HttpResponseHead.parse(ascii(s"HTTP/1.1 $status OK\r\n\r\n")))
    Vector('\u0000', '\u0007', '\u001b', '\u007f').foreach: control =>
      intercept[IOException](HttpResponseHead.parse(ascii(s"HTTP/1.1 200 O${control}K\r\n\r\n")))
    assertEquals(HttpResponseHead.parse(ascii("HTTP/1.1 200 O\tK\r\n\r\n")).reason, "O\tK")
    // The version is one digit each side of the dot: what would pass a prefix check is refused.
    Vector("HTTP/1.x", "HTTP/1.10", "HTTP/1.", "HTTP/1", "HTTP/2.0", "http/1.1").foreach: version =>
      intercept[IOException](HttpResponseHead.parse(ascii(s"$version 200 OK\r\n\r\n")))

  test("the relayed status line carries this hop's version and the origin's status and reason"):
    def relayed(statusLine: String): String =
      val head = HttpResponseHead.parse(ascii(s"$statusLine\r\n\r\n"))
      String(head.toClientBytes(BodyFraming.Empty), StandardCharsets.ISO_8859_1)
    assert(relayed("HTTP/1.0 200 OK").startsWith("HTTP/1.1 200 OK\r\n"))
    assert(relayed("HTTP/1.9 404 Not Found Here").startsWith("HTTP/1.1 404 Not Found Here\r\n"))
    assert(relayed("HTTP/1.1 204").startsWith("HTTP/1.1 204 \r\n"))

  test("response framing: HEAD and status codes without bodies, chunked, and the refusals"):
    def head(lines: String): HttpResponseHead = HttpResponseHead.parse(ascii(lines))

    assertEquals(head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n").bodyFraming("HEAD"), BodyFraming.Empty)
    assertEquals(head("HTTP/1.1 304 Not Modified\r\n\r\n").bodyFraming("GET"), BodyFraming.Empty)
    assertEquals(head("HTTP/1.1 204 No Content\r\n\r\n").bodyFraming("GET"), BodyFraming.Empty)
    assertEquals(
      head("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").bodyFraming("GET"),
      BodyFraming.Chunked,
    )
    // Without a framing header on the response, the origin's end of the connection ends the body, and is no truncation.
    assertEquals(head("HTTP/1.1 200 OK\r\n\r\n").bodyFraming("GET"), BodyFraming.UntilClose)
    assertEquals(head("HTTP/1.1 100 Continue\r\n\r\n").bodyFraming("GET"), BodyFraming.Empty)
    // The request side's ambiguity refusals, as origin faults.
    intercept[IOException](
      head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n").bodyFraming("GET"),
    )
    intercept[IOException](
      head("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n").bodyFraming("GET"),
    )
    intercept[IOException](
      head("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").bodyFraming("GET"),
    )

  test("the relayed response head carries this hop's own Connection: close"):
    val head = HttpResponseHead.parse(
      ascii(
        "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n" +
          "Content-Length: 5\r\nETag: \"abc\"\r\n\r\n",
      ),
    )
    val relayed = String(head.toClientBytes(head.bodyFraming("GET")), StandardCharsets.ISO_8859_1)
    assert(relayed.startsWith("HTTP/1.1 200 OK\r\n"), relayed)
    assert(relayed.endsWith("Connection: close\r\n\r\n"), relayed)
    assert(!relayed.toLowerCase.contains("keep-alive"), relayed)
    assert(relayed.contains("Content-Length: 5\r\n"), relayed)
    assert(relayed.contains("ETag: \"abc\"\r\n"), relayed)

  test("this hop removes the headers that the message's own Connection header names, in both directions"):
    // RFC 9110 §7.6.1's second half: hop-by-hop is not only the fixed set. A peer can declare any header hop-by-hop
    // by naming it in Connection, and forwarding that header would leak this hop's negotiation to the other side.
    val request = HttpRequestHead.parse(
      ascii(
        "GET /x HTTP/1.1\r\nHost: docs.python.org\r\nConnection: x-tracing, close\r\n" +
          "X-Tracing: abc\r\nAccept: */*\r\n\r\n",
      ),
    )
    val sent = String(request.toOriginBytes, StandardCharsets.ISO_8859_1)
    assert(!sent.contains("X-Tracing"), sent)
    assert(sent.contains("Accept: */*\r\n"), sent)

    val response = HttpResponseHead.parse(
      ascii("HTTP/1.1 200 OK\r\nConnection: x-server-hint\r\nX-Server-Hint: h2\r\nVary: A\r\n\r\n"),
    )
    val relayed = String(response.toClientBytes(response.bodyFraming("GET")), StandardCharsets.ISO_8859_1)
    assert(!relayed.contains("X-Server-Hint"), relayed)
    assert(relayed.contains("Vary: A\r\n"), relayed)

  test("a header that Connection lists stays where this hop reads it and forwards the message by it"):
    // Removing the header would forward the body without the framing that the proxy forwards it in, or the request
    // without the Host that the ruleset checked. Without its framing header, the body could read to the origin as a
    // second request. Elsewhere this hop removes the listed header (RFC 9110 §7.6.1).
    // Each direction lists every protected name, and the spelling is the peer's, so one name is mixed-case.
    // (listed name, the request's framing line, the line that the forwarded head keeps)
    val requestCases = Vector(
      ("Host", "Content-Length: 4", "Host: github.com"),
      ("content-length", "Content-Length: 4", "Content-Length: 4"),
      ("transfer-encoding", "Transfer-Encoding: chunked", "Transfer-Encoding: chunked"),
    )
    assertEquals(requestCases.map(_._1.toLowerCase).toSet, ConnectionProtectedHeaders)
    requestCases.foreach: (listed, framingLine, keptLine) =>
      val request = head(
        s"POST /x HTTP/1.1\r\nHost: github.com\r\n$framingLine\r\nConnection: keep-alive, $listed\r\n\r\n",
      )
      authorizeInspectedRequest("github.com", request, whole("POST"))
      val sent = String(request.toOriginBytes, StandardCharsets.ISO_8859_1)
      assert(sent.contains(s"\r\n$keptLine\r\n"), sent)
      assert(!sent.contains("Connection: keep-alive"), sent)

    // (request method, status, listed name, the listed field line, whether the client receives it)
    val responseCases = Vector(
      ("GET", "200 OK", "content-length", "Content-Length: 4", true),
      ("GET", "200 OK", "transfer-encoding", "Transfer-Encoding: chunked", true),
      ("GET", "200 OK", "Host", "Host: origin.example", false),
      ("HEAD", "200 OK", "content-length", "Content-Length: 4", false),
      ("GET", "204 No Content", "transfer-encoding", "Transfer-Encoding: chunked", false),
      ("GET", "103 Early Hints", "content-length", "Content-Length: 4", false),
    )
    assertEquals(responseCases.map(_._3.toLowerCase).toSet, ConnectionProtectedHeaders)
    responseCases.foreach: (method, status, listed, fieldLine, received) =>
      val response = HttpResponseHead.parse(
        ascii(s"HTTP/1.1 $status\r\n$fieldLine\r\nConnection: $listed\r\n\r\n"),
      )
      val relayed = String(response.toClientBytes(response.bodyFraming(method)), StandardCharsets.ISO_8859_1)
      assertEquals(relayed.contains(s"\r\n$fieldLine\r\n"), received, relayed)
      assert(!relayed.contains(s"Connection: $listed"), relayed)

  test("relayInspected relays a chunked response whose Connection lists Transfer-Encoding, framed as received"):
    // On the wire: bugs.openjdk.org and openjdk.org list Transfer-Encoding in the Connection header of their
    // chunked responses. Without its Transfer-Encoding, the client would read the chunk markers as payload.
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii(
        "HTTP/1.1 200 OK\r\nConnection: Transfer-Encoding\r\nTransfer-Encoding: chunked\r\n\r\n" +
          "5\r\nhello\r\n0\r\n\r\n",
      ),
    )
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    relayInspected(client, origin, plainOrigin(origin), head)
    client.close()
    served.join()
    assertEquals(
      String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1),
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )

  test("HTTP/1.0 is refused with a reason that names it, at CONNECT and inside the tunnel"):
    val connect = intercept[BadRequest](
      ConnectRequest.parse(ascii("CONNECT github.com:443 HTTP/1.0\r\n\r\n")),
    )
    assertEquals(connect.getMessage, "HTTP/1.0 is not supported")
    val inTunnel = intercept[BadRequest](
      HttpRequestHead.parse(ascii("GET / HTTP/1.0\r\nHost: github.com\r\n\r\n")),
    )
    assertEquals(inTunnel.getMessage, "HTTP/1.0 is not supported")

  test("every head parser refuses an unterminated head, a bare CR or LF, and an empty start line, in its own words"):
    val heads = Vector(
      "CONNECT github.com:443 HTTP/1.1\r\n",
      "CONNECT github.com:443 HTTP/1.1\r\nX: \r\r\n\r\n",
      "CONNECT github.com:443 HTTP/1.1\r\nX: \n\r\n\r\n",
      "\r\n\r\n",
    )
    def refusals(parse: Array[Byte] => Any): Vector[String] =
      heads.map: head =>
        try
          parse(ascii(head))
          "accepted"
        catch case ex: Exception => s"${ex.getClass.getSimpleName}: ${ex.getMessage}"
    assertEquals(
      refusals(ConnectRequest.parse),
      Vector(
        "BadRequest: incomplete HTTP header",
        "BadRequest: bare CR or LF in HTTP header",
        "BadRequest: bare CR or LF in HTTP header",
        "BadRequest: expected CONNECT authority HTTP/1.1",
      ),
    )
    assertEquals(
      refusals(HttpRequestHead.parse),
      Vector(
        "BadRequest: incomplete HTTP request head",
        "BadRequest: bare CR or LF in HTTP request head",
        "BadRequest: bare CR or LF in HTTP request head",
        "BadRequest: malformed HTTP request line",
      ),
    )
    assertEquals(
      refusals(HttpResponseHead.parse(_)),
      Vector(
        "IOException: origin response head: incomplete",
        "IOException: origin response head: bare CR or LF",
        "IOException: origin response head: bare CR or LF",
        "IOException: origin response head: status line ''",
      ),
    )

  test("forwardResponseBody relays complete bodies and turns early EOF into TruncatedResponse"):
    // An origin close inside a declared length must become a loggable failure, never a quiet end that the client can
    // mistake for a completed response.
    def relay(bytes: Array[Byte], framing: BodyFraming): Array[Byte] =
      val out = java.io.ByteArrayOutputStream()
      forwardResponseBody(ByteArrayInputStream(bytes), out, framing)
      out.toByteArray

    assertEquals(relay(ascii("hello"), BodyFraming.Length(5)).toVector, ascii("hello").toVector)
    assertEquals(relay(ascii("anything"), BodyFraming.Empty).toVector, Vector.empty)
    assertEquals(relay(ascii("to the end"), BodyFraming.UntilClose).toVector, ascii("to the end").toVector)
    assertEquals(
      relay(ascii("5\r\nhello\r\n0\r\n\r\n"), BodyFraming.Chunked).toVector,
      ascii("5\r\nhello\r\n0\r\n\r\n").toVector,
    )

    val short = intercept[TruncatedResponse](relay(ascii("hel"), BodyFraming.Length(5)))
    assert(short.getMessage.contains("truncated"), short.getMessage)
    intercept[TruncatedResponse](relay(ascii("5\r\nhel"), BodyFraming.Chunked))
    // An origin whose chunking cannot be parsed is the same abort, not a 400 at the client.
    intercept[TruncatedResponse](relay(ascii("zz\r\n"), BodyFraming.Chunked))

  test("each bulk body relay reuses one 16 KiB buffer"):
    final class TrackingInput(bytes: Array[Byte]) extends java.io.InputStream:
      private val delegate = ByteArrayInputStream(bytes)
      val bulkReadBuffers = scala.collection.mutable.ArrayBuffer.empty[Array[Byte]]

      override def read(): Int = delegate.read()

      override def read(buffer: Array[Byte], offset: Int, length: Int): Int =
        bulkReadBuffers += buffer
        delegate.read(buffer, offset, length)

    def assertOneBuffer(bytes: Array[Byte])(relay: (TrackingInput, java.io.OutputStream) => Unit): Unit =
      val in = TrackingInput(bytes)
      val out = java.io.ByteArrayOutputStream()
      relay(in, out)

      assert(in.bulkReadBuffers.nonEmpty)
      assert(in.bulkReadBuffers.forall(_ eq in.bulkReadBuffers.head))
      assertEquals(in.bulkReadBuffers.head.length, RelayBufferBytes)

    val largeBody = Array.fill[Byte](RelayBufferBytes * 2 + 1)(0x5a)
    assertOneBuffer(largeBody)((in, out) => copyExactly(in, out, largeBody.length))
    assertOneBuffer(largeBody)((in, out) => forwardResponseBody(in, out, BodyFraming.UntilClose))
    assertOneBuffer(ascii("3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"))((in, out) => copyChunked(in, out, out))

  // ---------------------------------------------------------------------------
  // The relay on real sockets: loopback pairs, a thread that plays the origin, and the in-tunnel client observed on
  // the wire. These tests catch what head-level assertions cannot: the bytes that a client actually receives, and
  // what a straggling client does to the close.

  private def playOrigin(socket: java.net.Socket, response: Array[Byte]): Thread =
    Thread.startVirtualThread: () =>
      try
        readHttpHeader(socket.getInputStream, 64 * 1024)
        socket.getOutputStream.write(response)
        socket.getOutputStream.close()
      catch case _: Exception => ()

  test("relayInspected puts this hop's close on the wire and survives a pipelined straggler"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 5\r\n\r\nhello"),
    )
    // The client pipelines a second request past the close notice, then half-closes. The drain must consume that
    // request, so the proxy's close stays a clean FIN, never an RST that discards the end of the response.
    clientPeer.getOutputStream.write(ascii("GET /again HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    relayInspected(client, origin, plainOrigin(origin), head)
    client.close()
    served.join()

    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(received.contains("Connection: close\r\n"), received)
    assert(!received.toLowerCase.contains("keep-alive"), received)
    assert(received.endsWith("\r\n\r\nhello"), received)

  test("only a request with a framing header asks the origin to close"):
    def sent(request: String) =
      String(HttpRequestHead.parse(ascii(request)).toOriginBytes, StandardCharsets.ISO_8859_1)
    val host = "Host: docs.example\r\n"
    Vector("GET", "HEAD", "DELETE").foreach: method =>
      assertEquals(
        sent(s"$method /f HTTP/1.1\r\n${host}Connection: close\r\n\r\n"),
        s"$method /f HTTP/1.1\r\n$host\r\n",
      )
    Vector("Content-Length: 4\r\n", "Content-Length: 0\r\n", "Transfer-Encoding: chunked\r\n").foreach: framing =>
      assertEquals(
        sent(s"POST /f HTTP/1.1\r\n$host$framing\r\n"),
        s"POST /f HTTP/1.1\r\n$host${framing}Connection: close\r\n\r\n",
      )

  test("the proxy closes the origin's connection first, once the response is whole"):
    val exchanges = Vector(
      ("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
      ("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
      ("GET", "HTTP/1.1 304 Not Modified\r\n\r\n"),
      ("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
      ("POST", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    )
    for
      (method, answer) <- exchanges
      viaTlsUpstream <- Vector(false, true)
    do
      val body = if method == "POST" then "Content-Length: 4\r\n\r\nping" else "\r\n"
      assertEquals(
        originClose(
          "docs.example", Map("/" -> Set("read", "POST")),
          s"$method /f HTTP/1.1\r\nHost: docs.example\r\n$body", answer, viaTlsUpstream,
        ),
        OriginClose(Vector.fill(if viaTlsUpstream then 2 else 1)(true), tcpEnded = true),
        s"$method, ${answer.linesIterator.take(2).mkString(" ")}, through an HTTPS upstream proxy: $viaTlsUpstream",
      )

  test("relayInspected turns an origin that quits mid-body into TruncatedResponse"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf"),
    )
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    intercept[TruncatedResponse]:
      relayInspected(client, origin, plainOrigin(origin), head)
    served.join()

  test("relayInspected reports origin resets in length-delimited and close-delimited bodies as TruncatedResponse"):
    // A reset or a timeout is an IOException in every framing, not the EOF that the framed relays detect. For a
    // close-delimited body, EOF is completion, so the exception is the one signal of truncation there.
    def resetAfter(headAndPartialBody: String): Unit =
      val (client, clientPeer) = socketPair()
      val (origin, originPeer) = socketPair()
      // A Windows socket discards unread data on a reset, so the origin resets only once the head has reached the
      // client. Both waits are bounded, so a relay that never sends the head fails the test rather than hanging it.
      // Only the origin's worker closes originPeer. It writes out abortiveClose's two steps, since abortiveClose
      // ignores a failure, and closes plainly on any other path, so that the relay never waits out its origin timeout.
      val relayedHead = java.util.concurrent.CountDownLatch(1)
      val headReached = java.util.concurrent.atomic.AtomicBoolean(false)
      val resetStarted = java.util.concurrent.atomic.AtomicBoolean(false)
      val reset = java.util.concurrent.atomic.AtomicBoolean(false)
      clientPeer.setSoTimeout(10_000)
      val served = Thread.startVirtualThread: () =>
        try
          readHttpHeader(originPeer.getInputStream, 64 * 1024)
          originPeer.getOutputStream.write(ascii(headAndPartialBody))
          if relayedHead.await(10, java.util.concurrent.TimeUnit.SECONDS) && headReached.get then
            resetStarted.set(true)
            originPeer.setSoLinger(true, 0)
            originPeer.close()
            reset.set(true)
        catch case _: Exception => ()
        finally closeQuietly(originPeer)
      val reader = Thread.startVirtualThread: () =>
        try
          readHttpHeader(clientPeer.getInputStream, 64 * 1024)
          headReached.set(true)
        catch case _: Exception => ()
        finally relayedHead.countDown()
      try
        clientPeer.shutdownOutput()
        val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
        val failure = intercept[TruncatedResponse]:
          relayInspected(client, origin, plainOrigin(origin), head)
        assert(resetStarted.get, s"the relay failed before the origin's reset: ${failure.getMessage}")
        assert(!failure.getMessage.startsWith("client: "), failure.getMessage)
      finally
        Seq(client, clientPeer, origin).foreach(closeQuietly)
        served.join()
        reader.join()
      assert(headReached.get, "the relay never delivered the head to the client")
      assert(reset.get, "the origin's abortive close failed")
    resetAfter("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf")
    resetAfter("HTTP/1.1 200 OK\r\n\r\nhalf")

  test("relayInspected names the client when a write of the response body to the client fails"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val bodyBytes = 16 * 1024 * 1024
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getOutputStream.write(ascii(s"HTTP/1.1 200 OK\r\nContent-Length: $bodyBytes\r\n\r\n"))
        originPeer.getOutputStream.write(new Array[Byte](bodyBytes))
      catch case _: Exception => ()
    // The client resets once the response head reaches it, so that the body's writes fail.
    val reader = Thread.startVirtualThread: () =>
      try
        readHttpHeader(clientPeer.getInputStream, 64 * 1024)
        abortiveClose(clientPeer)
      catch case _: Exception => ()
    clientPeer.shutdownOutput()
    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    val failure = intercept[TruncatedResponse]:
      relayInspected(client, origin, plainOrigin(origin), head)
    assert(failure.getMessage.startsWith("client: "), failure.getMessage)
    reader.join()
    closeQuietly(originPeer)
    served.join()
    closeQuietly(client)

  test("an abortive close makes a TLS client reject an incomplete close-delimited response"):
    val (inspection, clientContext) = testTls()

    def served(close: (java.net.Socket, java.net.Socket) => Unit): Either[IOException, String] =
      val (clientRaw, proxyRaw) = socketPair()
      val serving = Thread.startVirtualThread: () =>
        try
          val hello = TlsClientHello.read(proxyRaw.getInputStream, MaxClientHelloBytes)
          val tls = inspection.accept(proxyRaw, hello.wireBytes)
          tls.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\n\r\nhalf"))
          tls.getOutputStream.flush()
          close(proxyRaw, tls)
        catch case _: Exception => ()
      val tls = clientContext.getSocketFactory
        .createSocket(clientRaw, "docs.example", 443, true)
        .asInstanceOf[javax.net.ssl.SSLSocket]
      try Right(String(tls.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1))
      catch case ex: IOException => Left(ex)
      finally
        serving.join()
        closeQuietly(tls)

    // As a complete response ends: the TLS layer, then the socket.
    assertEquals(
      served((raw, tls) => { closeQuietly(tls); closeQuietly(raw) }),
      Right("HTTP/1.1 200 OK\r\n\r\nhalf"),
    )
    // As runInspectedConnection ends a truncated one: the socket abortively, the TLS layer after.
    val aborted = served((raw, tls) => { abortiveClose(raw); closeQuietly(tls) })
    assert(aborted.isLeft, aborted)

  private val ExpectingPost =
    HttpRequestHead.parse(
      ascii(
        "POST /r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nExpect: 100-continue\r\n" +
          "Content-Length: 4\r\n\r\n",
      ),
    )

  /** The origin of a 100-continue exchange: records the head, answers `beforeBody` on it, and if
    * that was interim, reads the body, then answers `afterBody`. */
  private def expectingOrigin(socket: java.net.Socket, beforeBody: String, afterBody: String) =
    val received = java.util.concurrent.atomic.AtomicReference("")
    val thread = Thread.startVirtualThread: () =>
      try
        received.set(String(readHttpHeader(socket.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1))
        socket.getOutputStream.write(ascii(beforeBody))
        socket.getOutputStream.flush()
        if beforeBody.isEmpty || beforeBody.startsWith("HTTP/1.1 1") then
          val body = new Array[Byte](4)
          socket.getInputStream.readNBytes(body, 0, 4)
          received.updateAndGet(_ + String(body, StandardCharsets.ISO_8859_1))
          socket.getOutputStream.write(ascii(afterBody))
        socket.getOutputStream.close()
      catch case _: Exception => ()
    (thread, received)

  test("relayInspected forwards Expect: 100-continue and the origin's 100 releases the body"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val (served, originReceived) = expectingOrigin(
      originPeer,
      "HTTP/1.1 100 Continue\r\nX-From: origin\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    )
    // The client as curl behaves: the body only once the 100 arrives.
    val interim = java.util.concurrent.atomic.AtomicReference("")
    val sending = Thread.startVirtualThread: () =>
      try
        interim.set(String(readHttpHeader(clientPeer.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1))
        clientPeer.getOutputStream.write(ascii("ping"))
        clientPeer.shutdownOutput()
      catch case _: Exception => ()

    relayInspected(client, origin, plainOrigin(origin), ExpectingPost)
    client.close()
    served.join()
    sending.join()

    assert(originReceived.get.contains("\r\nExpect: 100-continue\r\n"), originReceived.get)
    assert(originReceived.get.endsWith("\r\n\r\nping"), originReceived.get)
    // The origin's own 100, its end-to-end header kept, and no disposition on an interim head.
    assertEquals(interim.get, "HTTP/1.1 100 Continue\r\nX-From: origin\r\n\r\n")
    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(received.startsWith("HTTP/1.1 200 OK\r\n"), received)
    assert(received.endsWith("Connection: close\r\n\r\nok"), received)

  test("an origin refusing before the body gets its refusal relayed and no body"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val (served, originReceived) = expectingOrigin(
      originPeer,
      "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n",
      "",
    )
    // The client holds its body back, sees a final head, and sends nothing but its close.
    val finalHead = java.util.concurrent.atomic.AtomicReference("")
    val waiting = Thread.startVirtualThread: () =>
      try
        finalHead.set(String(readHttpHeader(clientPeer.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1))
        clientPeer.shutdownOutput()
      catch case _: Exception => ()

    relayInspected(client, origin, plainOrigin(origin), ExpectingPost)
    client.close()
    served.join()
    waiting.join()

    assert(originReceived.get.endsWith("\r\n\r\n"), originReceived.get)
    assert(finalHead.get.startsWith("HTTP/1.1 417 Expectation Failed\r\n"), finalHead.get)
    assert(finalHead.get.endsWith("Connection: close\r\n\r\n"), finalHead.get)

  test("an origin silent on the expectation gets the body when the client's own timer sends it"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    // Neither 100 nor refusal: the origin reads the body first, as an HTTP/1.0 server would.
    val (served, originReceived) =
      expectingOrigin(originPeer, "", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    // As curl does after its 1s wait, the client sends the body without a 100 or any other answer from the origin.
    val sending = Thread.startVirtualThread: () =>
      try
        Thread.sleep(200)
        clientPeer.getOutputStream.write(ascii("ping"))
        clientPeer.shutdownOutput()
      catch case _: Exception => ()

    relayInspected(client, origin, plainOrigin(origin), ExpectingPost)
    client.close()
    served.join()
    sending.join()

    assert(originReceived.get.endsWith("\r\n\r\nping"), originReceived.get)
    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(received.startsWith("HTTP/1.1 200 OK\r\n"), received)
    assert(received.endsWith("\r\n\r\nok"), received)

  test("an origin refusing during an upload is relayed at once, and the rest of the body goes unsent"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val bodyLength = 64 * 1024 * 1024
    val originReceived = java.util.concurrent.atomic.AtomicLong(0)
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getOutputStream.write(ascii("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"))
        originPeer.getOutputStream.flush()
        // Reads on, as a server may (RFC 9112 §9.5): what arrives is what the proxy still sent.
        val buffer = new Array[Byte](64 * 1024)
        var read = originPeer.getInputStream.read(buffer)
        while read >= 0 do
          originReceived.addAndGet(read)
          read = originPeer.getInputStream.read(buffer)
      catch case _: Exception => ()
    val uploading = Thread.startVirtualThread: () =>
      try
        val chunk = new Array[Byte](64 * 1024)
        var sent = 0
        while sent < bodyLength do
          clientPeer.getOutputStream.write(chunk)
          sent += chunk.length
        clientPeer.shutdownOutput()
      catch case _: Exception => ()

    val head = HttpRequestHead.parse(
      ascii(s"POST /r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: $bodyLength\r\n\r\n"),
    )
    relayInspected(client, origin, plainOrigin(origin), head)
    client.close()
    origin.close()
    served.join()
    uploading.join()

    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(received.startsWith("HTTP/1.1 401 Unauthorized\r\n"), received)
    assert(originReceived.get < bodyLength, originReceived.get)

  test("a malformed chunked upload is the client's 400, reported while the origin still waits for the body"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getInputStream.readAllBytes()
      catch case _: Exception => ()
    clientPeer.getOutputStream.write(ascii("zz\r\n"))

    val head = HttpRequestHead.parse(
      ascii("POST /r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\n\r\n"),
    )
    assertEquals(
      intercept[BadRequest](relayInspected(client, origin, plainOrigin(origin), head)).getMessage,
      "invalid chunk size",
    )
    client.close()
    origin.close()
    served.join()

  private val ChunkedPost = HttpRequestHead.parse(
    ascii("POST /upload HTTP/1.1\r\nHost: docs.example\r\nTransfer-Encoding: chunked\r\n\r\n"),
  )

  /** What relayInspected reports of a chunked body that `send` writes from the client's side, against an origin that
    * reads `originReads` bytes of the body and then answers 200. The relay's own failure, if any, is ignored. */
  private def relayedChunks(originReads: Int)(send: java.net.Socket => Unit): BodyRelayed =
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getInputStream.readNBytes(originReads)
        originPeer.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        originPeer.getOutputStream.close()
      catch case _: Exception => ()
    val sending = Thread.startVirtualThread(() =>
      try send(clientPeer)
      catch case _: Exception => (),
    )
    val relayed = java.util.concurrent.LinkedBlockingQueue[BodyRelayed]()
    try relayInspected(client, origin, plainOrigin(origin), ChunkedPost, relayed.put)
    catch case _: (IOException | BadRequest | ClientFailure) => ()
    client.close()
    origin.close()
    served.join()
    sending.join()
    val reported = relayed.poll(10, java.util.concurrent.TimeUnit.SECONDS)
    assert(relayed.isEmpty, "the body's end is reported once")
    reported

  test("a chunked body's end counts the payload written to the origin, without the chunk framing"):
    val whole = "3\r\none\r\n4\r\nfour\r\n0\r\n\r\n"
    val relayed = relayedChunks(whole.length): client =>
      client.getOutputStream.write(ascii(whole))
      client.shutdownOutput()
    assertEquals(relayed, BodyRelayed(7, complete = true))

  test("a chunked body is incomplete when the client closes mid-body, chunks malformed, or the origin answers first"):
    val closedMidBody = relayedChunks(Int.MaxValue): client =>
      client.getOutputStream.write(ascii("3\r\none\r\n5\r\nab"))
      client.shutdownOutput()
    assertEquals(closedMidBody, BodyRelayed(5, complete = false))
    val malformed = relayedChunks(Int.MaxValue): client =>
      client.getOutputStream.write(ascii("3\r\none\r\nzz\r\n"))
    assertEquals(malformed, BodyRelayed(3, complete = false))
    // The origin reads the first chunk, answers, and the client sends the rest only after the answer.
    val firstChunk = "3\r\none\r\n"
    val answeredFirst = relayedChunks(firstChunk.length): client =>
      client.getOutputStream.write(ascii(firstChunk))
      readHttpHeader(client.getInputStream, 64 * 1024)
      client.getOutputStream.write(ascii("3\r\ntwo\r\n0\r\n\r\n"))
      client.shutdownOutput()
    assertEquals(answeredFirst, BodyRelayed(3, complete = false))

  /** `socket`, whose output stream accepts `accepted` bytes, and refuses a write that would exceed them without
    * writing any of it, as an origin that closed mid-request does. */
  private def refusingAfter(socket: java.net.Socket, accepted: Int): java.net.Socket =
    new java.net.Socket:
      private var left = accepted
      private val refusing = new java.io.OutputStream:
        override def write(byte: Int): Unit = write(Array(byte.toByte), 0, 1)

        override def write(buffer: Array[Byte], offset: Int, length: Int): Unit =
          if length > left then throw IOException("origin refused the write")
          socket.getOutputStream.write(buffer, offset, length)
          left -= length

        override def flush(): Unit = socket.getOutputStream.flush()

      override def getOutputStream: java.io.OutputStream = refusing
      override def getInputStream: java.io.InputStream = socket.getInputStream
      override def setSoTimeout(timeout: Int): Unit = socket.setSoTimeout(timeout)
      override def close(): Unit = socket.close()

  test("a write that the origin refuses ends the body once, incomplete, counting the payload written before it"):
    // The head write fails: no payload was sent.
    val relayed = java.util.concurrent.LinkedBlockingQueue[BodyRelayed]()
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    intercept[IOException](
      relayInspected(client, refusingAfter(origin, 0), plainOrigin(origin), ChunkedPost, relayed.put),
    )
    assertEquals(relayed.poll(), BodyRelayed(0, complete = false))
    assert(relayed.isEmpty, "the body's end is reported once")
    Vector(client, clientPeer, origin, originPeer).foreach(_.close())

    // The origin accepts the head, `3\r\n` and `one`, and refuses the CRLF after `one`. It answers only once the body
    // ended, so the refusal and not the answer withholds the rest.
    val (uploader, uploaderPeer) = socketPair()
    val (refuser, refuserPeer) = socketPair()
    val bodyEnded = java.util.concurrent.CountDownLatch(1)
    val served = Thread.startVirtualThread: () =>
      try
        bodyEnded.await()
        refuserPeer.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        refuserPeer.getOutputStream.close()
      catch case _: Exception => ()
    uploaderPeer.getOutputStream.write(ascii("3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"))
    uploaderPeer.shutdownOutput()
    val accepted = ChunkedPost.toOriginBytes.length + "3\r\none".length
    relayInspected(
      uploader, refusingAfter(refuser, accepted), plainOrigin(refuser), ChunkedPost,
      body =>
        relayed.put(body)
        bodyEnded.countDown(),
    )
    served.join()
    assertEquals(relayed.poll(10, java.util.concurrent.TimeUnit.SECONDS), BodyRelayed(3, complete = false))
    assert(relayed.isEmpty, "the body's end is reported once")
    Vector(uploader, uploaderPeer, refuser, refuserPeer).foreach(_.close())

  private lazy val WebSocketGet = HttpRequestHead.parse(
    ascii(s"GET /raw HTTP/1.1\r\nHost: docs.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n$WebSocketKey\r\n"),
  )

  /** relayInspected for a granted handshake against an origin that answers `response`: what it returned, or the
    * failure's message, and what the client received. */
  private def handshakeAnswered(response: String): (Either[String, Boolean], String) =
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(originPeer, ascii(response))
    clientPeer.shutdownOutput()
    val outcome =
      try Right(relayInspected(client, origin, plainOrigin(origin), WebSocketGet))
      catch case ex: IOException => Left(ex.getMessage)
    client.close()
    served.join()
    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    Vector(clientPeer, origin, originPeer).foreach(_.close())
    (outcome, received)

  test("a granted handshake switches only on a 101 whose Sec-WebSocket-Accept matches its key"):
    val switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    val (switched, head101) = handshakeAnswered(s"$switching$WebSocketAccept\r\n")
    assertEquals(switched, Right(true))
    assertEquals(
      head101,
      s"HTTP/1.1 101 Switching Protocols\r\n${WebSocketAccept}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    val mismatch = "origin answered 101 without the Sec-WebSocket-Accept of the handshake's key"
    Vector(
      s"${switching}Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOp=\r\n\r\n",
      s"$switching\r\n",
      s"$switching$WebSocketAccept$WebSocketAccept\r\n",
    ).foreach: response =>
      assertEquals(handshakeAnswered(response), (Left(mismatch), ""), response)
    // The origin's own Upgrade header must be `websocket`, once.
    Vector("", "Upgrade: h2c\r\n", "Upgrade: websocket\r\nUpgrade: websocket\r\n").foreach: upgrade =>
      assertEquals(
        handshakeAnswered(s"HTTP/1.1 101 Switching Protocols\r\n${upgrade}Connection: Upgrade\r\n$WebSocketAccept\r\n"),
        (Left("origin answered 101 without Upgrade: websocket"), ""),
        upgrade,
      )
    assertEquals(
      handshakeAnswered(s"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n$WebSocketAccept\r\n")(0),
      Right(true),
    )
    // Any other answer is a response, and the connection ends with it.
    val (answered, ok) = handshakeAnswered("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    assertEquals(answered, Right(false))
    assertEquals(ok, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

  test("a granted handshake reaches the origin with Upgrade and Connection: Upgrade, and no Connection: close"):
    assertEquals(
      String(WebSocketGet.toOriginUpgradeBytes("websocket"), StandardCharsets.ISO_8859_1),
      s"GET /raw HTTP/1.1\r\nHost: docs.example\r\n${WebSocketKey}Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )

  test("an origin's 101 is refused before it is forwarded"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii("HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\nnot http"),
    )
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    assertEquals(
      intercept[IOException](relayInspected(client, origin, plainOrigin(origin), head)).getMessage,
      "origin answered 101 Switching Protocols to a request sent without Upgrade",
    )
    client.close()
    served.join()
    assertEquals(clientPeer.getInputStream.readAllBytes().length, 0)

  /**
   * The ClientHello that a JDK client sends for `host`, with an ECH extension of GREASE's form appended (RFC 9849,
   * 6.2.1). No client could finish a handshake from these bytes, whose transcript is not the JDK client's own, so a
   * test reads only the server's first answer.
   */
  private def jdkClientHelloWithEch(host: String): Array[Byte] =
    // A context of its own: a session that another test left in the default context would add pre_shared_key,
    // which must stay the last extension.
    val context = javax.net.ssl.SSLContext.getInstance("TLS")
    context.init(null, null, null)
    val engine = context.createSSLEngine(host, 443)
    engine.setUseClientMode(true)
    val wrapped = java.nio.ByteBuffer.allocate(engine.getSession.getPacketBufferSize)
    engine.wrap(java.nio.ByteBuffer.allocate(0), wrapped)
    val record = java.util.Arrays.copyOf(wrapped.array, wrapped.position)
    def u16At(offset: Int): Int = ((record(offset) & 0xff) << 8) | (record(offset + 1) & 0xff)
    // The record header (5 bytes), the handshake header (4), legacy_version (2) and random (32).
    val sessionId = 5 + 4 + 2 + 32
    val cipherSuites = sessionId + 1 + (record(sessionId) & 0xff)
    val compressionMethods = cipherSuites + 2 + u16At(cipherSuites)
    val extensions = compressionMethods + 1 + (record(compressionMethods) & 0xff)
    assertEquals(extensions + 2 + u16At(extensions), record.length, "one record holds the whole ClientHello")
    val echData =
      Array[Byte](0) ++ u16(1) ++ u16(1) ++ Array[Byte](0x2a) ++  // outer, HKDF-SHA256, AES-128-GCM, config_id
        u16(32) ++ Array.fill[Byte](32)(0x11) ++                  // enc
        u16(208) ++ Array.fill[Byte](208)(0x22)                   // payload
    val ech = u16(TlsClientHello.EncryptedClientHelloExtension) ++ u16(echData.length) ++ echData
    record.slice(0, 3) ++ u16(u16At(3) + ech.length) ++
      Array[Byte](1) ++ u24(record.length - 9 + ech.length) ++
      record.slice(9, extensions) ++ u16(u16At(extensions) + ech.length) ++
      record.drop(extensions + 2) ++ ech

  test("a ClientHello with the ECH extension is answered on an inspected connection and closed on an opaque tunnel"):
    val (inspection, _) = testTls()
    val resolved = resolveRuleset(
      Some("deny-unless-allowed"), None,
      Some("allow https://docs.example/ read\nallow https://proxy.corp.example/ tunnel\n"),
    )
    assert(resolved.inspected("docs.example") && resolved.tunnelHosts("proxy.corp.example"), resolved.hosts.toString)
    val established = "HTTP/1.1 200 Connection Established\r\n\r\n"

    /** What the proxy sent after its 200: the first record's header and first byte, or nothing before a close. Then
      * what the origin received, and the audit lines. */
    def answered(host: String, run: Run): (Vector[Byte], Vector[Byte], Vector[String]) =
      val (proxySide, clientSide) = socketPair()
      val (transport, originSide) = socketPair()
      val log = java.io.ByteArrayOutputStream()
      val savedErr = System.err
      System.setErr(java.io.PrintStream(log, true))
      try
        val origin = OriginSocket(transport, transport, InetAddress.getLoopbackAddress)
        val proxy = Thread.startVirtualThread: () =>
          try runEstablishedTunnel(proxySide, origin, host, run)
          finally proxySide.close()
        clientSide.setSoTimeout(10_000)
        val status = clientSide.getInputStream.readNBytes(established.length)
        assertEquals(String(status, StandardCharsets.US_ASCII), established)
        clientSide.getOutputStream.write(jdkClientHelloWithEch(host))
        clientSide.getOutputStream.flush()
        val answer = clientSide.getInputStream.readNBytes(6).toVector
        clientSide.close()
        assert(proxy.join(java.time.Duration.ofSeconds(10)), "the proxy's side ended")
        transport.close()
        val reachedOrigin = originSide.getInputStream.readAllBytes().toVector
        (answer, reachedOrigin, String(log.toByteArray, StandardCharsets.UTF_8).linesIterator.toVector)
      finally
        System.setErr(savedErr)
        // Also after a failed assertion or a timeout, where the proxy's side would otherwise wait on its sockets.
        Vector(proxySide, clientSide, transport, originSide).foreach(_.close())

    // A handshake record (22) that begins with a ServerHello (2): the proxy's TLS server ignored the extension. The
    // proxy does not forward the client's hello.
    val (inspectedAnswer, inspectedOrigin, inspectedLog) =
      answered("docs.example", Run(resolved, Some(inspection), Direct))
    assertEquals((inspectedAnswer.headOption, inspectedAnswer.lastOption), (Some(22.toByte), Some(2.toByte)))
    assertEquals(inspectedOrigin, Vector.empty[Byte])
    assert(!inspectedLog.exists(_.contains("encrypted ClientHello")), inspectedLog)

    // A `tunnel` host, and every host of a run without inspection material: closed, with nothing sent to the origin.
    Vector(
      "proxy.corp.example" -> Run(resolved, Some(inspection), Direct),
      "docs.example" -> Run(resolved, None, Direct),
    ).foreach: (host, run) =>
      val (answer, reachedOrigin, log) = answered(host, run)
      assertEquals((answer, reachedOrigin), (Vector.empty[Byte], Vector.empty[Byte]), host)
      assertEquals(log, Vector(s"deny $host CONNECT encrypted ClientHello"))

  test("the origin leg's TLS client verifies the origin's certificate against the inspected host"):
    val (inspection, clientContext) = testTls()
    def handshake(host: String): String =
      val (transport, peer) = socketPair()
      val serving = Thread.startVirtualThread: () =>
        try inspection.accept(peer, Array.emptyByteArray).close()
        catch case _: IOException => ()
      val saved = javax.net.ssl.SSLContext.getDefault
      javax.net.ssl.SSLContext.setDefault(clientContext)
      try
        inspection.connect(transport, host)
        "completed"
      catch case ex: IOException => ex.getMessage
      finally
        javax.net.ssl.SSLContext.setDefault(saved)
        transport.close()
        peer.close()
        serving.join()
    assertEquals(handshake("docs.example"), "completed")
    val otherName = handshake("other.example")
    assert(otherName.contains("No subject alternative DNS name matching other.example"), otherName)

  /** The origin leg as production layers it: this proxy's TLS client over a socket that it does not own
    * (TlsInspection.connect), and the test's origin, a TLS server issued for the host. Through an HTTPS upstream
    * proxy, the leg also runs over the proxy's own TLS (UpstreamProxy.secure).
    * Returns the layer that the relay uses, the OriginSocket that handle() closes, and the origin's end. */
  private def tlsOrigin(
    viaTlsUpstream: Boolean = false,
  ): (javax.net.ssl.SSLSocket, OriginSocket, javax.net.ssl.SSLSocket) =
    val (inspection, clientContext) = testTls()
    val (transport, peerTransport) = socketPair()
    val peer = java.util.concurrent.atomic.AtomicReference[javax.net.ssl.SSLSocket]()
    val accepting = Thread.startVirtualThread: () =>
      val under =
        if viaTlsUpstream then inspection.accept(peerTransport, Array.emptyByteArray)
        else peerTransport
      peer.set(inspection.accept(under, Array.emptyByteArray))
    def layer(under: java.net.Socket, host: String, autoClose: Boolean): javax.net.ssl.SSLSocket =
      val tls = clientContext.getSocketFactory
        .createSocket(under, host, 443, autoClose)
        .asInstanceOf[javax.net.ssl.SSLSocket]
      tls.startHandshake()
      tls
    val upstream = Option.when(viaTlsUpstream)(layer(transport, "proxy.corp.example", true))
    val originTls = layer(upstream.getOrElse(transport), "docs.example", false)
    accepting.join()
    (originTls, OriginSocket(upstream.getOrElse(transport), transport, InetAddress.getLoopbackAddress), peer.get)

  /** An origin that answers 401 only once the upload has had time to fill the socket buffers and
    * block, then reads nothing until released. */
  private def originStoppingReading(peer: javax.net.ssl.SSLSocket, released: java.util.concurrent.CountDownLatch) =
    Thread.startVirtualThread: () =>
      try
        readHttpHeader(peer.getInputStream, 64 * 1024)
        Thread.sleep(500)
        peer.getOutputStream.write(ascii("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"))
        peer.getOutputStream.flush()
        released.await()
      catch case _: Exception => ()

  private def uploading(socket: java.net.Socket, bodyLength: Int) =
    Thread.startVirtualThread: () =>
      try
        val chunk = new Array[Byte](64 * 1024)
        var sent = 0
        while sent < bodyLength do
          socket.getOutputStream.write(chunk)
          sent += chunk.length
      catch case _: Exception => ()

  /** The relay against an origin that stops reading during the upload, then the closes as runInspectedConnection
    * and handle perform them: the layer, then the OriginSocket. Neither close may wait on the origin. */
  private def uploadBlockedAt(viaTlsUpstream: Boolean): Unit =
    val (client, clientPeer) = socketPair()
    val (originTls, origin, originPeer) = tlsOrigin(viaTlsUpstream)
    val bodyLength = 64 * 1024 * 1024
    val released = java.util.concurrent.CountDownLatch(1)
    val served = originStoppingReading(originPeer, released)
    val sending = uploading(clientPeer, bodyLength)

    val head = HttpRequestHead.parse(
      ascii(s"POST /r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: $bodyLength\r\n\r\n"),
    )
    val started = System.nanoTime()
    relayInspected(client, originTls, origin, head)
    closeTlsOutput(originTls, origin.transport)
    origin.close()
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    // The answer is read before the close. The blocked upload is still unread in `client`, so its close is an RST
    // (drainClient), after which a readAllBytes on clientPeer fails with Connection reset on macOS; Linux delivers
    // the answer first (measured 2026-11-07).
    val received = String(readHttpHeader(clientPeer.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1)
    client.close()
    released.countDown()
    served.join()
    sending.join()

    assert(elapsedMillis < DrainTimeoutMillis * 3, elapsedMillis)
    assert(received.startsWith("HTTP/1.1 401 Unauthorized\r\n"), received)

  test("a TLS origin that stops reading during an upload delays neither the relay nor the closes"):
    uploadBlockedAt(viaTlsUpstream = false)

  test("a TLS origin behind an HTTPS upstream proxy: the upload blocked in one more layer over the transport"):
    uploadBlockedAt(viaTlsUpstream = true)

  test("a TLS origin holding the connection open after its answer does not delay the layer's close"):
    val (client, clientPeer) = socketPair()
    val (originTls, origin, originPeer) = tlsOrigin()
    val released = java.util.concurrent.CountDownLatch(1)
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getOutputStream.write(ascii("HTTP/1.1 204 No Content\r\n\r\n"))
        originPeer.getOutputStream.flush()
        released.await()
      catch case _: Exception => ()
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    relayInspected(client, originTls, origin, head)
    val started = System.nanoTime()
    closeTlsOutput(originTls, origin.transport)
    origin.close()
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    client.close()
    released.countDown()
    served.join()

    assert(elapsedMillis < DrainTimeoutMillis, elapsedMillis)
    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(received.startsWith("HTTP/1.1 204 No Content\r\n"), received)

  test("a malformed chunked upload to a silent TLS origin is reported without waiting for it"):
    val (client, clientPeer) = socketPair()
    val (originTls, origin, originPeer) = tlsOrigin()
    val served = Thread.startVirtualThread: () =>
      try
        readHttpHeader(originPeer.getInputStream, 64 * 1024)
        originPeer.getInputStream.readAllBytes()
      catch case _: Exception => ()
    clientPeer.getOutputStream.write(ascii("zz\r\n"))

    val head = HttpRequestHead.parse(
      ascii("POST /r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\n\r\n"),
    )
    val started = System.nanoTime()
    val refused = intercept[BadRequest](relayInspected(client, originTls, origin, head))
    closeTlsOutput(originTls, origin.transport)
    origin.close()
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    assertEquals(refused.getMessage, "invalid chunk size")
    assert(elapsedMillis < DrainTimeoutMillis * 3, elapsedMillis)
    client.close()
    served.join()

  test("a TLS 1.2 client withholding its body after the final head does not delay the layer's close"):
    val (inspection, clientContext) = testTls()
    val (clientEnd, proxyTransport) = socketPair()
    val (origin, originPeer) = socketPair()
    val clientTls = java.util.concurrent.atomic.AtomicReference[javax.net.ssl.SSLSocket]()
    val accepting = Thread.startVirtualThread: () =>
      clientTls.set(inspection.accept(proxyTransport, Array.emptyByteArray))
    val client = clientContext.getSocketFactory
      .createSocket(clientEnd, "docs.example", 443, true)
      .asInstanceOf[javax.net.ssl.SSLSocket]
    client.setEnabledProtocols(Array("TLSv1.2"))
    client.startHandshake()
    accepting.join()
    assertEquals(client.getSession.getProtocol, "TLSv1.2")

    val (served, _) = expectingOrigin(originPeer, "HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n", "")
    // The client reads the final head and then neither sends its body nor closes.
    val released = java.util.concurrent.CountDownLatch(1)
    val finalHead = java.util.concurrent.atomic.AtomicReference("")
    val holding = Thread.startVirtualThread: () =>
      try
        finalHead.set(String(readHttpHeader(client.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1))
        released.await()
      catch case _: Exception => ()

    relayInspected(clientTls.get, origin, plainOrigin(origin), ExpectingPost)
    val started = System.nanoTime()
    closeTlsOutput(clientTls.get, proxyTransport)
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    closeQuietly(proxyTransport)
    origin.close()
    released.countDown()
    served.join()
    holding.join()

    assert(elapsedMillis < DrainTimeoutMillis, elapsedMillis)
    assert(finalHead.get.startsWith("HTTP/1.1 417 Expectation Failed\r\n"), finalHead.get)

  test("a close_notify that a full send buffer blocks is given up at the deadline, and the transport is closed"):
    assume(!scala.util.Properties.isWin, "a Windows socket lets close_notify out of the fill; the proxy runs on Unix")
    val (inspection, clientContext) = testTls()
    // A channel-backed transport: non-blocking writes fill the pipe exactly, so the writer has completed, and only
    // the alert meets the backpressure.
    val listener = java.nio.channels.ServerSocketChannel.open()
    listener.bind(java.net.InetSocketAddress(InetAddress.getLoopbackAddress, 0))
    val channel = java.nio.channels.SocketChannel.open(listener.getLocalAddress)
    val peerTransport = listener.accept().socket()
    listener.close()
    val transport = channel.socket()
    val released = java.util.concurrent.CountDownLatch(1)
    val peer = java.util.concurrent.atomic.AtomicReference[javax.net.ssl.SSLSocket]()
    val accepting = Thread.startVirtualThread: () =>
      try
        peer.set(inspection.accept(peerTransport, Array.emptyByteArray))
        released.await()
      catch case _: Exception => ()
    val tls = clientContext.getSocketFactory
      .createSocket(transport, "docs.example", 443, false)
      .asInstanceOf[javax.net.ssl.SSLSocket]
    tls.startHandshake()

    channel.configureBlocking(false)
    val chunk = java.nio.ByteBuffer.allocate(64 * 1024)
    val singleByte = java.nio.ByteBuffer.allocate(1)
    def fill(buffer: java.nio.ByteBuffer): Long =
      var total = 0L
      var wrote = channel.write(buffer)
      while wrote > 0 do
        total += wrote
        buffer.clear()
        wrote = channel.write(buffer)
      buffer.clear()
      total
    // A zero-length write means that this side's send buffer is full, not the peer's window: the kernel keeps
    // draining until both are full. Both are full when a pause frees no room.
    // - macOS refuses a non-blocking write that does not fit entirely while the room is under the send buffer's
    //   low-water mark, 2048 bytes by default (XNU, bsd/kern/uipc_socket.c sosend; uipc_socket2.c soreserve). The
    //   chunks leave room for a close_notify there, and the single bytes fill it.
    def fillWhole(): Long = fill(chunk) + fill(singleByte)
    var filled = fillWhole()
    var settled = false
    while !settled do
      Thread.sleep(100)
      val more = fillWhole()
      filled += more
      settled = more == 0
    channel.configureBlocking(true)
    assert(filled > 0, filled)

    val started = System.nanoTime()
    closeTlsOutput(tls, transport)
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    assert(elapsedMillis >= DrainTimeoutMillis && elapsedMillis < DrainTimeoutMillis * 2, elapsedMillis)
    assert(transport.isClosed)
    released.countDown()
    accepting.join()
    closeQuietly(peerTransport)

  test("relayInspected forwards an origin's own 1xx, this hop's headers removed, and frames the body by the final one"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii(
        "HTTP/1.0 103 Early Hints\r\nLink: </s.css>; rel=preload\r\nConnection: keep-alive, x-hint\r\n" +
          "Keep-Alive: timeout=5\r\nX-Hint: h2\r\n\r\n" +
          "HTTP/1.1 100 Continue\r\n\r\n" +
          "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndata",
      ),
    )
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    relayInspected(client, origin, plainOrigin(origin), head)
    client.close()
    served.join()

    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assert(
      received.startsWith(
        "HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n",
      ),
      received,
    )
    assert(received.contains("HTTP/1.1 200 OK\r\n"), received)
    assert(received.endsWith("Connection: close\r\n\r\ndata"), received)

  test("relayInspected forwards interim heads up to a count, as the CONNECT does, then fails the request"):
    val (client, clientPeer) = socketPair()
    val (origin, originPeer) = socketPair()
    val served = playOrigin(
      originPeer,
      ascii(
        "HTTP/1.1 100 Continue\r\n\r\n" * (MaxInterimResponses + 1) + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
      ),
    )
    clientPeer.shutdownOutput()

    val head = HttpRequestHead.parse(ascii("GET /f HTTP/1.1\r\nHost: docs.python.org\r\n\r\n"))
    val failure = intercept[IOException](relayInspected(client, origin, plainOrigin(origin), head))
    assertEquals(failure.getMessage, s"origin sent more than $MaxInterimResponses interim responses")
    client.close()
    served.join()

    // The client received the interim heads up to the count, and never the final head.
    val received = String(clientPeer.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)
    assertEquals(received, "HTTP/1.1 100 Continue\r\n\r\n" * MaxInterimResponses)

  /** An origin that records the request head it received and answers an empty 200: what reaches
    * the origin is the test's subject, so the head is captured before the reply. */
  private def recordingOrigin(socket: java.net.Socket): (Thread, java.util.concurrent.atomic.AtomicReference[String]) =
    val received = java.util.concurrent.atomic.AtomicReference("")
    val thread = Thread.startVirtualThread: () =>
      try
        val head = readHttpHeader(socket.getInputStream, 64 * 1024)
        received.set(String(head, StandardCharsets.ISO_8859_1))
        socket.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        socket.getOutputStream.close()
      catch case _: Exception => ()
    (thread, received)

  test("what is authorized is what is forwarded: the method and request-target byte for byte, the Host by its meaning"):
    // This test covers the pipeline, not the authorizer. After the decision, nothing rewrites, normalizes
    // or re-encodes the request line. The Host reaches the origin as the client spelled it, with its optional
    // whitespace stripped, and every spelling names the one host that the tunnel was opened to
    // (normalizeHostHeader).
    val scopes = Map("/" -> Set("read", "POST"))
    Vector(
      "GET /a%2Fb/%2e%2e/c HTTP/1.1\r\nHost: docs.python.org\r\n\r\n" -> "GET /a%2Fb/%2e%2e/c HTTP/1.1",
      "GET //a//b HTTP/1.1\r\nHost: docs.python.org\r\n\r\n" -> "GET //a//b HTTP/1.1",
      "GET /a\\b/../c?x=%20y HTTP/1.1\r\nHost: docs.python.org\r\n\r\n" -> "GET /a\\b/../c?x=%20y HTTP/1.1",
      "POST /a/b HTTP/1.1\r\nHost: docs.python.org\r\nContent-Length: 0\r\n\r\n" -> "POST /a/b HTTP/1.1",
    ).foreach: (request, requestLine) =>
      val head = HttpRequestHead.parse(ascii(request))
      authorizeInspectedRequest("docs.python.org", head, scopes)
      val (client, clientPeer) = socketPair()
      val (origin, originPeer) = socketPair()
      val (served, received) = recordingOrigin(originPeer)
      clientPeer.shutdownOutput()
      relayInspected(client, origin, plainOrigin(origin), head)
      client.close()
      served.join()
      assertEquals(received.get.linesIterator.next(), requestLine, request)
    Vector(
      "Host:  docs.python.org \t" -> "Host: docs.python.org",
      "Host: docs.python.org:443" -> "Host: docs.python.org:443",
      "Host: Docs.Python.ORG" -> "Host: Docs.Python.ORG",
      "Host: docs.python.org." -> "Host: docs.python.org.",
    ).foreach: (sent, forwarded) =>
      val head = HttpRequestHead.parse(ascii(s"GET /x HTTP/1.1\r\n$sent\r\n\r\n"))
      authorizeInspectedRequest("docs.python.org", head, scopes)
      val (client, clientPeer) = socketPair()
      val (origin, originPeer) = socketPair()
      val (served, received) = recordingOrigin(originPeer)
      clientPeer.shutdownOutput()
      relayInspected(client, origin, plainOrigin(origin), head)
      client.close()
      served.join()
      assert(received.get.linesIterator.contains(forwarded), s"$sent: ${received.get}")

  /**
   * One request over the whole inspected path, with `credentials` brokered: the client's TLS to this proxy's leaf,
   * the head read, rewritten and decided, and the origin's TLS as production opens it.
   * Returns the head that the test's origin received, empty when none was sent, and the audit lines.
   */
  private def brokeredExchange(
    host: String,
    request: String,
    credentials: Vector[BrokeredCredential],
    scopes: Map[String, Set[String]] = Map("/" -> Set("read")),
    lock: Option[CredentialLock] = None,
  ): (String, Vector[String]) =
    val received = java.util.concurrent.atomic.AtomicReference("")
    val log = inspectedExchange(
      host,
      credentials,
      scopes,
      send = tls =>
        writeFlushed(tls, request)
        tls.getInputStream.readAllBytes(),
      serve = tls =>
        received.set(String(readHttpHeader(tls.getInputStream, 64 * 1024), StandardCharsets.ISO_8859_1))
        tls.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
      lock,
    )
    (received.get, log)

  test("a refused handshake at Codex's Responses path is answered 426, and every other refused handshake 403"):
    val openai = rulesetOf(preset = "openai")
    def flagged(host: String, path: String): Boolean =
      intercept[Refusal](
        authorizeInspectedRequest(
          host, head(s"GET $path HTTP/1.1\r\nHost: $host\r\nUpgrade: websocket\r\n$WebSocketKey\r\n"),
          openai.scopesOf(host),
        ),
      ).upgradeRequired
    assert(flagged("chatgpt.com", "/backend-api/codex/responses"))
    assert(!flagged("chatgpt.com", "/backend-api/codex/responses/"))
    assert(!flagged("chatgpt.com", "/backend-api/other"))
    assert(!flagged("api.openai.com", "/v1/responses"))
    // The status line reaches the client inside the tunnel, with the 403's body and no Upgrade field; the origin
    // receives nothing.
    def statusAndHeaders(host: String, path: String): (String, String) =
      val answer = java.util.concurrent.atomic.AtomicReference("")
      val originHeard = java.util.concurrent.atomic.AtomicBoolean(false)
      inspectedExchange(
        host, Vector.empty, ReadWriteScopes,
        send = tls =>
          tls.getOutputStream.write(
            ascii(
              s"GET $path HTTP/1.1\r\nHost: $host\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                s"$WebSocketKey\r\n",
            ),
          )
          answer.set(String(tls.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)),
        serve = tls => originHeard.set(tls.getInputStream.read() >= 0),
      )
      assert(!originHeard.get, s"$host$path reached the origin")
      val text = answer.get
      (text.linesIterator.next(), text.substring(0, math.max(0, text.indexOf("\r\n\r\n"))))
    val (codexStatus, codexHeaders) = statusAndHeaders("chatgpt.com", "/backend-api/codex/responses")
    assertEquals(codexStatus, "HTTP/1.1 426 Upgrade Required")
    assert(!codexHeaders.linesIterator.exists(_.toLowerCase.startsWith("upgrade:")), codexHeaders)
    assert(codexHeaders.contains("http_request_denied"), codexHeaders)
    assertEquals(statusAndHeaders("docs.example", "/backend-api/codex/responses")._1, "HTTP/1.1 403 Forbidden")

  private val docsToken = BrokeredCredential(
    CredentialBinding("DOCS_TOKEN", "docs.example", RulePath.Root, CredentialGrammar.DefaultPlace),
    "ghp_placeholder0000000000000000000000000",
    "ghp_realvalue111111111111111111111111111",
  )

  test("a brokered placeholder reaches its bound host as the value, any other host as itself, logged once by name"):
    def get(host: String, authorization: String) =
      s"GET /user HTTP/1.1\r\nHost: $host\r\nAuthorization: $authorization\r\n\r\n"
    val (atBound, boundLog) = brokeredExchange("docs.example", get("docs.example", s"Bearer ${docsToken.placeholder}"),
      Vector(docsToken))
    assert(atBound.contains(s"\r\nAuthorization: Bearer ${docsToken.value}\r\n"), atBound)
    // The `cred=` index counts the placeholder that the client sent, so the proxy digests no brokered value.
    assertEquals(boundLog, Vector("allow docs.example GET /user inject=DOCS_TOKEN id=1 cred=1 -> 127.0.0.1"))
    val (elsewhere, elsewhereLog) = brokeredExchange(
      "proxy.corp.example", get("proxy.corp.example", s"Bearer ${docsToken.placeholder}"), Vector(docsToken),
    )
    assert(elsewhere.contains(s"\r\nAuthorization: Bearer ${docsToken.placeholder}\r\n"), elsewhere)
    assertEquals(elsewhereLog, Vector("allow proxy.corp.example GET /user id=1 cred=1 -> 127.0.0.1"))
    for line <- boundLog ++ elsewhereLog do
      assert(!line.contains(docsToken.value) && !line.contains(docsToken.placeholder), line)

  test("an application's own Bearer and Basic credentials to the bound host arrive as sent, without inject"):
    // docker/sbx-releases #8: a rewriter replacing every token broke the applications' own.
    val own = "ghp_theapplicationsown000000000000000000"
    val basic = "Basic " + java.util.Base64.getEncoder.encodeToString(ascii(s"user:$own"))
    for authorization <- Vector(s"Bearer $own", basic) do
      val (received, log) = brokeredExchange(
        "docs.example", s"GET /user HTTP/1.1\r\nHost: docs.example\r\nAuthorization: $authorization\r\n\r\n",
        Vector(docsToken),
      )
      assert(received.contains(s"\r\nAuthorization: $authorization\r\n"), received)
      assertEquals(log, Vector("allow docs.example GET /user id=1 cred=1 -> 127.0.0.1"))

  test("a bound parameter arrives percent-encoded and decodes to the value; the log names the binding"):
    val sas = BrokeredCredential(
      CredentialBinding("SAS_SIG", "docs.example", RulePath.Root, CredentialPlace.Parameter("sig")),
      "PLACEHOLDERsig",
      "a&b=c%d+e",
    )
    val (received, log) = brokeredExchange(
      "docs.example", "GET /c/b?sv=1&sig=PLACEHOLDERsig HTTP/1.1\r\nHost: docs.example\r\n\r\n", Vector(sas),
    )
    val sent = received.linesIterator.next().split(" ")(1)
    val sig = sent.dropWhile(_ != '?').drop(1).split("&").collectFirst { case s"sig=$value" => value }
    assertEquals(sig.map(java.net.URLDecoder.decode(_, StandardCharsets.UTF_8)), Some("a&b=c%d+e"))
    assertEquals(sent.dropWhile(_ != '?').drop(1).split("&").length, 2)
    assertEquals(log, Vector("allow docs.example GET /c/b?sv=1&sig=SAS_SIG inject=SAS_SIG id=1 -> 127.0.0.1"))

  test("a bound service parameter is decided as what it becomes: push discovery refused, fetch discovery allowed"):
    def service(value: String) = BrokeredCredential(
      CredentialBinding("SERVICE", "docs.example", RulePath.Root, CredentialPlace.Parameter("service")),
      "PLACEHOLDERservice",
      value,
    )
    val discovery = "GET /o/r.git/info/refs?service=PLACEHOLDERservice HTTP/1.1\r\nHost: docs.example\r\n\r\n"
    val fetching = Map("/" -> Set("read", "git-fetch"))
    val (pushed, pushLog) = brokeredExchange("docs.example", discovery, Vector(service("git-receive-pack")), fetching)
    assertEquals(pushed, "")
    assertEquals(pushLog, Vector("deny docs.example GET /o/r.git/info/refs?service=SERVICE git push ref discovery"))
    val (fetched, fetchLog) = brokeredExchange("docs.example", discovery, Vector(service("git-upload-pack")), fetching)
    assert(fetched.startsWith("GET /o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\n"), fetched)
    assertEquals(
      fetchLog,
      Vector("allow docs.example GET /o/r.git/info/refs?service=SERVICE inject=SERVICE id=1 -> 127.0.0.1"),
    )

  test("the allow line has the request's fields after inject=, and a deny line has none"):
    val posting = Map("/" -> Set("read", "POST"))
    val request =
      "POST /v1/messages HTTP/1.1\r\nHost: docs.example\r\nUser-Agent: claude-cli/2.1.319 (external, cli)\r\n" +
        s"Authorization: Bearer ${docsToken.placeholder}\r\nContent-Length: 2\r\n\r\nhi"
    val (_, allowed) = brokeredExchange("docs.example", request, Vector(docsToken), posting)
    // Content-Length bounds what the origin receives, so the proxy prints no chunked-end line for such a body.
    assertEquals(
      allowed,
      Vector(
        "allow docs.example POST /v1/messages inject=DOCS_TOKEN content-length=2 id=1 client=claude-cli/2.1.319 " +
          "cred=1 -> 127.0.0.1",
      ),
    )
    val (_, denied) = brokeredExchange("docs.example", request, Vector(docsToken))
    assertEquals(denied, Vector("deny docs.example POST /v1/messages POST not granted"))

  test("a credential-locked host refuses a foreign key before the origin gets a byte, and forwards the placeholder"):
    val posting = Map("/" -> Set("read", "POST"))
    val lock = CredentialLock(
      "docs.example", Vector(CredentialGrammar.DefaultPlace, CredentialPlace.Header("x-api-key")), Vector(docsToken),
      Set("POST" -> "/batch"), posting,
    )
    def post(path: String, headers: String) =
      s"POST $path HTTP/1.1\r\nHost: docs.example\r\n${headers}Content-Length: 2\r\n\r\nhi"
    val withPlaceholder = s"Authorization: Bearer ${docsToken.placeholder}\r\n"
    val (beside, besideLog) = brokeredExchange(
      "docs.example", post("/v1/files", s"${withPlaceholder}x-api-key: sk-foreign\r\n"), Vector(docsToken), posting,
      Some(lock),
    )
    assertEquals(beside, "")
    assertEquals(besideLog, Vector(s"deny docs.example POST /v1/files ${CredentialLock.MoreThanOne}"))
    val (bare, bareLog) =
      brokeredExchange("docs.example", post("/v1/files", ""), Vector(docsToken), posting, Some(lock))
    assertEquals(bare, "")
    assertEquals(bareLog, Vector(s"deny docs.example POST /v1/files ${CredentialLock.WriteWithoutCredential}"))
    // A header that the Connection header names never reaches the origin, so its placeholder authorizes no write.
    val (hopped, hoppedLog) = brokeredExchange(
      "docs.example", post("/v1/files", s"Connection: Authorization\r\n$withPlaceholder"), Vector(docsToken), posting,
      Some(lock),
    )
    assertEquals(hopped, "")
    assertEquals(hoppedLog, Vector(s"deny docs.example POST /v1/files ${CredentialLock.WriteWithoutCredential}"))
    val (listed, _) = brokeredExchange("docs.example", post("/batch", ""), Vector(docsToken), posting, Some(lock))
    assert(listed.startsWith("POST /batch HTTP/1.1\r\n"), listed)
    val (substituted, substitutedLog) =
      brokeredExchange("docs.example", post("/v1/files", withPlaceholder), Vector(docsToken), posting, Some(lock))
    assert(substituted.contains(s"\r\nAuthorization: Bearer ${docsToken.value}\r\n"), substituted)
    assertEquals(
      substitutedLog,
      Vector("allow docs.example POST /v1/files inject=DOCS_TOKEN content-length=2 id=1 cred=1 -> 127.0.0.1"),
    )

  test("a chunked request's allow line and its chunked-end line show the same id"):
    val request =
      "POST /upload HTTP/1.1\r\nHost: docs.example\r\nUser-Agent: curl/8.5.0\r\nTransfer-Encoding: chunked\r\n" +
        "\r\n3\r\none\r\n0\r\n\r\n"
    val (_, log) = brokeredExchange("docs.example", request, Vector.empty, Map("/" -> Set("read", "POST")))
    assertEquals(log.head, "allow docs.example POST /upload chunked id=1 client=curl/8.5.0 -> 127.0.0.1")
    assert(log.tail.length == 1 && log(1).startsWith("chunked-end docs.example POST /upload id=1 send="), log.toString)

  test("an incomplete chunked body's line comes with a deny or error line when the client's body failed"):
    assume(!scala.util.Properties.isWin, "a Windows socket reports the client's close before the request head; " +
      "the proxy runs on Unix")
    val head = "POST /upload HTTP/1.1\r\nHost: docs.example\r\nTransfer-Encoding: chunked\r\n\r\n"
    def upload(send: java.net.Socket => Unit, serve: java.net.Socket => Unit): Vector[String] =
      val log = inspectedExchange("docs.example", Vector.empty, Map("/" -> Set("read", "POST")), send, serve)
      assertEquals(log.headOption, Some("allow docs.example POST /upload chunked id=1 -> 127.0.0.1"))
      // The upload's thread prints the chunked-end line before the relay's thread learns of the failure.
      log.tail
    def readAll(tls: java.net.Socket): Unit =
      readHttpHeader(tls.getInputStream, 64 * 1024)
      tls.getInputStream.readAllBytes()
    val closedMidBody = upload(send = writeFlushed(_, head + "3\r\none\r\n5\r\nab"), serve = readAll)
    assertEquals(
      closedMidBody,
      Vector(
        "chunked-end docs.example POST /upload id=1 send=5 incomplete",
        "error docs.example POST /upload id=1 client: request body: body ended 3 bytes early",
      ),
    )
    val malformed = upload(
      send = tls =>
        writeFlushed(tls, head + "3\r\none\r\nzz\r\n")
        tls.getInputStream.readAllBytes(),
      serve = readAll,
    )
    assertEquals(
      malformed,
      Vector(
        "chunked-end docs.example POST /upload id=1 send=3 incomplete",
        "deny docs.example POST /upload id=1 invalid chunk size",
      ),
    )
    val firstChunk = "3\r\none\r\n"
    val answeredFirst = upload(
      send = tls =>
        writeFlushed(tls, head + firstChunk)
        readHttpHeader(tls.getInputStream, 64 * 1024)
        writeFlushed(tls, "3\r\ntwo\r\n0\r\n\r\n"),
      serve = tls =>
        readHttpHeader(tls.getInputStream, 64 * 1024)
        tls.getInputStream.readNBytes(firstChunk.length)
        tls.getOutputStream.write(ascii("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")),
    )
    assertEquals(answeredFirst, Vector("chunked-end docs.example POST /upload id=1 send=3 incomplete"))

  test("a client that resets before a response head reaches it gets a client error line"):
    assume(!scala.util.Properties.isWin, "a Windows socket reports the client's reset as the origin's; the proxy " +
      "runs on Unix")
    // The JDK's message for this write's failure is the one for an origin's reset, so only the label tells the peers
    // apart.
    // Interim and final heads reach the client the same way (headToClient).
    for answer <- Vector("HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") do
      val (relayed, reset) = (java.util.concurrent.CountDownLatch(1), java.util.concurrent.CountDownLatch(1))
      val log = inspectedExchange(
        "docs.example", Vector.empty, Map("/" -> Set("read")),
        send = tls =>
          writeFlushed(tls, "GET /x HTTP/1.1\r\nHost: docs.example\r\n\r\n")
          // The client resets after the proxy relayed the head, so that no TLS handshake is still under way.
          relayed.await()
          tls.setSoLinger(true, 0)
          tls.close()
          reset.countDown(),
        serve = tls =>
          readHttpHeader(tls.getInputStream, 64 * 1024)
          relayed.countDown()
          reset.await()
          writeFlushed(tls, answer),
      )
      assertEquals(log.headOption, Some("allow docs.example GET /x id=1 -> 127.0.0.1"))
      assert(log.length == 2 && log(1).startsWith("error docs.example GET /x id=1 client: "), log.toString)

  test("a granted WebSocket's stream is relayed both ways, and ends with one websocket-end line when a side closes"):
    val granted = Map("/raw" -> Set("upgrade=websocket"))
    val handshake = String(WebSocketGet.toOriginUpgradeBytes("websocket"), StandardCharsets.ISO_8859_1)
    val switching =
      s"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n$WebSocketAccept\r\n"
    val allowLine = "allow docs.example GET /raw upgrade=websocket id=1 -> 127.0.0.1"
    // The client sends five bytes, reads their echo and closes; the origin echoes and reads on.
    val echoed = java.util.concurrent.atomic.AtomicReference("")
    val clientClosed = inspectedExchange(
      "docs.example", Vector.empty, granted,
      send = tls =>
        writeFlushed(tls, handshake)
        readHttpHeader(tls.getInputStream, 64 * 1024)
        writeFlushed(tls, "ping!")
        echoed.set(String(tls.getInputStream.readNBytes(5), StandardCharsets.ISO_8859_1)),
      serve = tls =>
        readHttpHeader(tls.getInputStream, 64 * 1024)
        writeFlushed(tls, switching)
        writeFlushed(tls, String(tls.getInputStream.readNBytes(5), StandardCharsets.ISO_8859_1))
        tls.getInputStream.readAllBytes(),
    )
    assertEquals(echoed.get, "ping!")
    assertEquals(clientClosed, Vector(allowLine, "websocket-end docs.example GET /raw id=1 send=5 recv=5"))
    // The origin sends three bytes and closes, while the client sends nothing.
    val received = java.util.concurrent.atomic.AtomicReference("")
    val originClosed = inspectedExchange(
      "docs.example", Vector.empty, granted,
      send = tls =>
        writeFlushed(tls, handshake)
        readHttpHeader(tls.getInputStream, 64 * 1024)
        received.set(String(tls.getInputStream.readAllBytes(), StandardCharsets.ISO_8859_1)),
      serve = tls =>
        readHttpHeader(tls.getInputStream, 64 * 1024)
        writeFlushed(tls, switching + "bye"),
    )
    assertEquals(received.get, "bye")
    assertEquals(originClosed, Vector(allowLine, "websocket-end docs.example GET /raw id=1 send=0 recv=3"))

  test("a control at either end of a header value is refused in a request or response head; SP and HTAB are stripped"):
    // Checked raw: Java's `trim` removes every character up to SP, so a check after it would let a
    // NUL, VT or FF at either end of the value through as whitespace.
    Vector('\u0000', '\u000b', '\u000c').foreach: ch =>
      intercept[BadRequest](
        HttpRequestHead.parse(ascii(s"GET /a HTTP/1.1\r\nHost: github.com\r\nX-Probe: ${ch}v\r\n\r\n")),
      )
      intercept[BadRequest](
        HttpRequestHead.parse(ascii(s"GET /a HTTP/1.1\r\nHost: github.com\r\nX-Probe: v$ch\r\n\r\n")),
      )
      intercept[IOException](HttpResponseHead.parse(ascii(s"HTTP/1.1 200 OK\r\nX-Probe: ${ch}v\r\n\r\n")))
      intercept[IOException](HttpResponseHead.parse(ascii(s"HTTP/1.1 200 OK\r\nX-Probe: v$ch\r\n\r\n")))
    // A bare CR or LF is refused before any header is read.
    intercept[BadRequest](HttpRequestHead.parse(ascii("GET /a HTTP/1.1\r\nHost: github.com\r\nX-Probe: v\r\r\n\r\n")))
    intercept[IOException](HttpResponseHead.parse(ascii("HTTP/1.1 200 OK\r\nX-Probe: v\n\r\n\r\n")))
    val request = HttpRequestHead.parse(ascii("GET /a HTTP/1.1\r\nHost: github.com\r\nX-Probe: \t v \t\r\n\r\n"))
    assertEquals(request.values("X-Probe"), Vector("v"))
    val response = HttpResponseHead.parse(ascii("HTTP/1.1 200 OK\r\nX-Probe: \t v \t\r\n\r\n"))
    assertEquals(response.values("X-Probe"), Vector("v"))
    assertEquals(stripOptionalWhitespace(" \t a\tb \t "), "a\tb")

  test("TLS ClientHello extracts SNI"):
    val bytes = clientHello("api.anthropic.com")
    val hello = TlsClientHello.read(
      ByteArrayInputStream(bytes),
      64 * 1024,
    )

    assertEquals(hello.serverName, Some("api.anthropic.com"))
    assertEquals(hello.echPresent, false)
    assertEquals(hello.wireBytes.toVector, bytes.toVector)

  test("TLS ClientHello can be fragmented across TLS records"):
    val bytes = clientHello("api.anthropic.com", splitAt = Some(17))
    val hello = TlsClientHello.read(
      ByteArrayInputStream(bytes),
      64 * 1024,
    )

    assertEquals(hello.serverName, Some("api.anthropic.com"))
    assertEquals(hello.wireBytes.toVector, bytes.toVector)

  test("TLS parser refuses a second server_name extension, whatever the first one names"):
    val hostNameless = Vector(
      u16(0),                                                   // an empty list
      u16(7) ++ Array[Byte](1) ++ u16(4) ++ ascii("evil"),      // a name of another type
    )
    hostNameless.foreach: data =>
      val extension = u16(0x0000) ++ u16(data.length) ++ data
      // Alone it names no host, and before another it is the duplicate.
      assertEquals(TlsClientHello.read(ByteArrayInputStream(clientHelloOf(extension)), 64 * 1024).serverName, None)
      val refusal = intercept[BadTls]:
        TlsClientHello.read(
          ByteArrayInputStream(clientHello("api.anthropic.com", leadingExtensions = extension)),
          64 * 1024,
        )
      assertEquals(refusal.getMessage, "duplicate server_name extension")
    val twice = intercept[BadTls]:
      TlsClientHello.read(
        ByteArrayInputStream(clientHello("api.anthropic.com", leadingExtensions = serverNameExtension("example.com"))),
        64 * 1024,
      )
    assertEquals(twice.getMessage, "duplicate server_name extension")

  test("TLS parser refuses bytes trailing the ClientHello in its record"):
    intercept[BadTls]:
      TlsClientHello.read(
        ByteArrayInputStream(
          clientHello("api.anthropic.com", trailingInRecord = Array[Byte](0, 0)),
        ),
        64 * 1024,
      )

  test("TLS ClientHello detects ECH"):
    val hello = TlsClientHello.read(
      ByteArrayInputStream(
        clientHello("api.anthropic.com", ech = true),
      ),
      64 * 1024,
    )

    assert(hello.echPresent)

  test("TLS identity validation accepts CONNECT host == SNI"):
    val hello = TlsClientHello.read(
      ByteArrayInputStream(clientHello("api.anthropic.com")),
      64 * 1024,
    )

    Vector(true, false).foreach(opaqueTunnel => validateTlsIdentity("api.anthropic.com", hello, opaqueTunnel))

  test("TLS identity validation rejects SNI mismatch"):
    val hello = TlsClientHello.read(
      ByteArrayInputStream(clientHello("example.com")),
      64 * 1024,
    )

    Vector(true, false).foreach: opaqueTunnel =>
      intercept[Refusal]:
        validateTlsIdentity("api.anthropic.com", hello, opaqueTunnel)

  test("TLS identity validation rejects ECH only on an opaque tunnel"):
    val hello = TlsClientHello.read(
      ByteArrayInputStream(
        clientHello("api.anthropic.com", ech = true),
      ),
      64 * 1024,
    )

    intercept[Refusal]:
      validateTlsIdentity("api.anthropic.com", hello, opaqueTunnel = true)
    validateTlsIdentity("api.anthropic.com", hello, opaqueTunnel = false)

  test("TLS identity validation rejects a ClientHello with no SNI"):
    // The third refusal beside the mismatch and the ECH above. The hello is built directly rather than read off the
    // wire: the identity check is under test, and a hello with no server_name extension is exactly the absence that
    // the case class already models.
    Vector(true, false).foreach: opaqueTunnel =>
      intercept[Refusal]:
        validateTlsIdentity(
          "api.anthropic.com",
          TlsClientHello(Array.emptyByteArray, None, echPresent = false),
          opaqueTunnel,
        )

  test("TLS parser rejects a truncated ClientHello"):
    val bytes = clientHello("api.anthropic.com")

    intercept[java.io.EOFException]:
      TlsClientHello.read(
        ByteArrayInputStream(bytes.dropRight(3)),
        64 * 1024,
      )

  test("the leaf must name exactly the inspected hosts, in either direction"):
    val required = Set("github.com", "gitlab.com")

    assertEquals(CertificateHelper.inspectedNamesError(required, required), None)

    // Under-coverage would fail later anyway, as a certificate error inside the sandbox; the refusal names it here.
    val missing = CertificateHelper.inspectedNamesError(Set("github.com"), required)
    assert(missing.exists(_.contains("does not cover gitlab.com")), missing.toString)

    // Over-coverage is the fail-open direction: a launcher that issues a leaf for a name this proxy does not inspect
    // believes that host is inspected, while the host tunnels opaquely and is writable.
    val extra = CertificateHelper.inspectedNamesError(required + "gist.github.com", required)
    assert(extra.exists(_.contains("gist.github.com")), extra.toString)

    val both = CertificateHelper.inspectedNamesError(Set("github.com", "gist.github.com"), required)
    assert(both.exists(r => r.contains("gitlab.com") && r.contains("gist.github.com")), both.toString)


  test("the material a proxy starts with is the leaf, exactly when a host is inspected"):
    val now = java.time.Instant.now()
    val (ca, caKey) = X509HelperTest.testCa(now, days = 825)
    val directory = java.nio.file.Files.createTempDirectory("material")
    val leaf = X509Helper.issueLeaf(Vector("docs.example"), ca, caKey, now)
    val (leafFile, leafKeyFile) = X509HelperTest.writePem(directory, "leaf", leaf.certificate, leaf.privateKey)
    val leafPair = Map(CertificateVariable -> leafFile.toString, PrivateKeyVariable -> leafKeyFile.toString)
    val one = rulesetOf(rule = "deny defaults\nallow https://docs.example/ read")
    def refusal(resolved: ResolvedEgress, variables: Map[String, String]): String =
      intercept[IllegalArgumentException](loadInspection(resolved, variables.get)).getMessage

    // Without both variables, inspection is off.
    assert(loadInspection(one, leafPair.get).nonEmpty)
    assertEquals(loadInspection(one, Map.empty[String, String].get), None)
    assert(refusal(rulesetOf(profile = "deny-all"), leafPair).contains("inspects no host"))
    assert(refusal(one, leafPair - PrivateKeyVariable).contains("must be set together"))

    // Material that cannot be read: the JDK's message for these two is only the path.
    val absent = directory.resolve("absent.crt")
    val missing = intercept[java.nio.file.NoSuchFileException]:
      loadInspection(one, (leafPair + (CertificateVariable -> absent.toString)).get)
    assertEquals(inspectionLoadFailure(missing), s"cannot load the TLS inspection material: $absent: no such file")
    val denied = inspectionLoadFailure(java.nio.file.AccessDeniedException(leafKeyFile.toString))
    assert(denied.startsWith(s"cannot load the TLS inspection material: $leafKeyFile: permission denied"), denied)
    assert(denied.contains("SELinux"), denied)
    assertEquals(
      inspectionLoadFailure(java.security.cert.CertificateException("no certificate")),
      "cannot load the TLS inspection material: no certificate",
    )

  test("a request is decided against the resolved scope of its longest literal match, and no match is refused"):
    def get(path: String, scopes: Map[String, Set[String]]): Unit =
      authorizeInspectedRequest("docs.example", head(s"GET $path HTTP/1.1\r\nHost: docs.example\r\n\r\n"), scopes)
    // The tree under /x/, and no root line.
    get("/x/y", under("/x/", "read"))
    get("/x/y/z?download=1", under("/x/", "read"))
    get("/x/", under("/x/", "read"))
    Vector(
      "/z/y" -> "path under no line",
      "/x" -> "path under no line", // the tree's own name is not in it
      "/xy/z" -> "path under no line",
      "/X/y" -> "path under no line", // wrong case fails closed, whatever the origin folds
      "/x/../z/y" -> "a dot segment in the path",
      "/x/%2e%2e/z/y" -> "an escaped ASCII character other than a space in the path",
      "/x/./y" -> "a dot segment in the path",
      "/x/..;/z/y" -> "a semicolon in the path", // a servlet container drops the ;parameter, then the ..
      "/x/..;jsessionid=1/z/y" -> "a semicolon in the path",
      "/x/.;/y" -> "a semicolon in the path",
      "/x/y#/z" -> "a number sign in the path", // an origin cutting the path at # serves /x/y
      "/x\\..\\z" -> "path under no line", // matches no scope before any spelling is judged
      "/x/a\\b" -> "a backslash in the path",
      "//x/y" -> "path under no line",
      "/x//y" -> "an empty segment in the path",
      "/x/%2Fy" -> "an escaped ASCII character other than a space in the path",
    ).foreach: (path, why) =>
      assertEquals(intercept[Refusal](get(path, under("/x/", "read"))).getMessage, why, path)
    // Under the root a read may have any spelling: the root has the host's least grants.
    get("/blobs/a%2Fb", whole("read"))
    get("/x/%2e%2e/y", whole("read"))
    // An exact path names that one path.
    get("/v2/token", under("/v2/token", "read"))
    assertEquals(
      intercept[Refusal](get("/v2/token/x", under("/v2/token", "read"))).getMessage,
      "path under no line",
    )
    assertEquals(
      intercept[Refusal](get("/v2/tokens", under("/v2/token", "read"))).getMessage,
      "path under no line",
    )
    // The longest match selects the grants and the path check: the narrower scope decides a request under both.
    val two = Map("/" -> Set("read"), "/api/" -> Set("read", "POST"))
    def post(path: String): Unit =
      authorizeInspectedRequest(
        "docs.example",
        head(s"POST $path HTTP/1.1\r\nHost: docs.example\r\nContent-Length: 0\r\n\r\n"),
        two,
      )
    post("/api/x")
    assertEquals(intercept[Refusal](post("/x")).getMessage, "POST not granted")
    assertEquals(
      intercept[Refusal](post("/api/%2e%2e/x")).getMessage,
      "an escaped ASCII character other than a space in the path",
    )
    assertEquals(intercept[Refusal](post("/%2e%2e/x")).getMessage, "percent-encoding in the path")
    get("/%2e%2e/x", two)
    assertEquals(
      intercept[Refusal](get("/api/%2e%2e/x", two)).getMessage,
      "an escaped ASCII character other than a space in the path",
    )
    // The refusal lists the host's paths as the ruleset spells them.
    assertEquals(
      intercept[Refusal](get("/q/r", under("/o/", "read") ++ under("/p/", "read"))).advice,
      RefusalAdvice.pathOutside(Set("/o/", "/p/")),
    )

  test("read is GET and HEAD, bodyless; git-fetch is the clone's two kinds of request; method= its list; nothing else"):
    def request(request: String, scopes: Map[String, Set[String]], host: String = "github.com"): Unit =
      authorizeInspectedRequest(host, head(request), scopes)
    def refused(request: String, scopes: Map[String, Set[String]], host: String = "github.com"): String =
      intercept[Refusal](authorizeInspectedRequest(host, head(request), scopes)).getMessage
    val discovery = "GET /o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\n\r\n"
    val transfer = "POST /o/r.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n"
    val browse = "GET /o/r HTTP/1.1\r\nHost: github.com\r\n\r\n"
    // Only git-fetch: clonable and not browsable.
    request(discovery, whole("git-fetch"))
    request(transfer, whole("git-fetch"))
    assertEquals(refused(browse, whole("git-fetch")), "read not granted")
    assertEquals(refused("HEAD /o/r HTTP/1.1\r\nHost: github.com\r\n\r\n", whole("git-fetch")), "read not granted")
    assertEquals(
      refused(
        "POST /o/r.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
        whole("git-fetch"),
      ),
      "POST not granted",
    )
    // Only read: browsable, and a clone fails at its first request rather than its second.
    request(browse, whole("read"))
    assertEquals(refused(discovery, whole("read")), "git fetch ref discovery")
    assertEquals(refused(transfer, whole("read")), "POST not granted")
    // A POST whose path mimics upload-pack opens nothing on a host without git-fetch.
    assertEquals(
      refused(
        "POST /v2/x/x/git-upload-pack HTTP/1.1\r\nHost: public.ecr.aws\r\nContent-Length: 0\r\n\r\n",
        whole("read"),
        "public.ecr.aws",
      ),
      "POST not granted",
    )
    // A body on a read method is an upload sent as a read, and the refusal says so on every host.
    Vector("GET", "HEAD").foreach: method =>
      assertEquals(
        refused(s"$method /o/r HTTP/1.1\r\nHost: github.com\r\nContent-Length: 9\r\n\r\n", whole("read", "git-fetch")),
        "request body framing header",
      )
    // method= grants its listed methods under its path, without general GET or HEAD access.
    val api = Map("/" -> Set("read"), "/api/" -> Set("read", "PUT", "DELETE"))
    request("PUT /api/x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", api)
    request("DELETE /api/x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", api)
    assertEquals(
      refused("PATCH /api/x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", api),
      "PATCH not granted",
    )
    assertEquals(
      refused("POST /api/x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", api),
      "POST not granted",
    )
    assertEquals(refused("PUT /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", api), "PUT not granted")
    val login = under("/login/device/code", "POST")
    request("POST /login/device/code HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", login)
    assertEquals(refused("GET /login/device/code HTTP/1.1\r\nHost: github.com\r\n\r\n", login), "read not granted")
    assertEquals(
      refused("POST /login/device/codes HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", login),
      "path under no line",
    )
    Vector("OPTIONS", "TRACE").foreach: method =>
      assertEquals(
        refused(s"$method /o/r HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", whole("read", "git-fetch")),
        s"$method not granted",
      )
    // Push discovery is refused under read and git-fetch, allowed under a POST grant at the repository.
    val pushDiscovery = "GET /o/r.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: github.com\r\n\r\n"
    assertEquals(refused(pushDiscovery, whole("read", "git-fetch")), "git push ref discovery")
    request(pushDiscovery, Map("/" -> Set("read"), "/o/" -> Set("read", "POST")))
    assertEquals(
      refused(pushDiscovery, Map("/" -> Set("read"), "/p/" -> Set("read", "POST"))),
      "git push ref discovery",
    )
    Vector(
      "/o/r.git/info/refs?service=git%2Dreceive-pack",
      "/o/r.git/info/refs?%73ervice=git-receive-pack",
      "/o/r.git/inf%6F/refs?service=git-receive-pack",
    ).foreach: target =>
      assertEquals(
        refused(s"GET $target HTTP/1.1\r\nHost: github.com\r\n\r\n", whole("read", "git-fetch")),
        "git push ref discovery",
      )
    // A malformed escape is no discovery of either service: the GET stays an ordinary read.
    request("GET /o/r.git/info/refs?service=git-receive%2xpack HTTP/1.1\r\nHost: github.com\r\n\r\n", whole("read"))
    // npm: the audit line beside the root read allows the audit POST at its exact path. An older npm's endpoint is
    // refused, and a scoped package keeps reading under the root.
    val npm = Map("/" -> Set("read"), "/-/npm/v1/security/advisories/bulk" -> Set("read", "POST"))
    request(
      "POST /-/npm/v1/security/advisories/bulk HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 0\r\n\r\n",
      npm,
      "registry.npmjs.org",
    )
    assertEquals(
      refused(
        "POST /-/npm/v1/security/audits/quick HTTP/1.1\r\nHost: registry.npmjs.org\r\nContent-Length: 0\r\n\r\n",
        npm,
        "registry.npmjs.org",
      ),
      "POST not granted",
    )
    request("GET /@scope%2fname HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n", npm, "registry.npmjs.org")
    // The github preset's login lines beside the catalog's root allow the two device-flow requests and no other write.
    val github = rulesetOf(preset = "github").inspectedScopes("github.com")
    request("POST /login/device/code HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", github)
    request("POST /login/oauth/access_token HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", github)
    request("GET /login/device/code HTTP/1.1\r\nHost: github.com\r\n\r\n", github)
    assertEquals(
      refused("POST /login/oauth/authorize HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", github),
      "POST not granted",
    )
    assertEquals(
      refused("POST /o/r.git/git-receive-pack HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n", github),
      "POST not granted",
    )
    // A documentation site: reads pass, nothing else does.
    request(
      "GET /en-US/docs/Web HTTP/1.1\r\nHost: developer.mozilla.org\r\n\r\n",
      whole("read"),
      "developer.mozilla.org",
    )
    assertEquals(
      refused(
        "POST /api/x HTTP/1.1\r\nHost: developer.mozilla.org\r\nContent-Length: 0\r\n\r\n",
        whole("read"),
        "developer.mozilla.org",
      ),
      "POST not granted",
    )

  test("HTTP request head parses a request line and its headers"):
    val request = head(
      "GET /owner/repo HTTP/1.1\r\n" +
        "Host: github.com\r\n" +
        "User-Agent: git/2.51.0\r\n" +
        "\r\n",
    )

    assertEquals(request.method, "GET")
    assertEquals(request.target, "/owner/repo")
    assertEquals(request.values("host"), Vector("github.com"))
    assertEquals(request.values("User-Agent"), Vector("git/2.51.0"))

  test("HTTP request head splits a target into path and query"):
    val request = head(
      "GET /owner/repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n" +
        "Host: github.com\r\n\r\n",
    )

    assertEquals(request.path, "/owner/repo.git/info/refs")
    assertEquals(request.query, "service=git-upload-pack")

  test("HTTP request head rejects an obsolete folded header"):
    intercept[BadRequest]:
      head("GET / HTTP/1.1\r\nHost: github.com\r\n continued\r\n\r\n")

  test("reading a read git-fetch host is allowed"):
    inspected("GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n")
    inspected("HEAD /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n")
    inspected(
      "GET /owner/repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\n" +
        "Host: github.com\r\n\r\n",
    )

  test("GET and HEAD refuse body framing headers, including a zero Content-Length"):
    for
      method <- Vector("GET", "HEAD")
      header <- Vector("Content-Length: 0", "Content-Length: 5", "Transfer-Encoding: chunked")
    do
      val refusal = intercept[Refusal]:
        inspected(s"$method /owner/repo HTTP/1.1\r\nHost: github.com\r\n$header\r\n\r\n")
      assertEquals(refusal.getMessage, "request body framing header")
      assertEquals(refusal.advice, RefusalAdvice.bodyFramingHeader)

  test("git fetch is allowed and git push is not"):
    inspected(
      "POST /owner/repo.git/git-upload-pack HTTP/1.1\r\n" +
        "Host: github.com\r\nContent-Length: 0\r\n\r\n",
    )

    intercept[Refusal]:
      inspected(
        "POST /owner/repo.git/git-receive-pack HTTP/1.1\r\n" +
          "Host: github.com\r\nContent-Length: 0\r\n\r\n",
      )

  test("git fetch from a nested GitLab subgroup is allowed, push is not"):
    // gitlab.com nests a repository under arbitrarily deep subgroups; the whole-path rule allows the depth, never a
    // different final segment.
    authorizeInspectedRequest(
      "gitlab.com",
      head(
        "POST /group/subgroup/project.git/git-upload-pack HTTP/1.1\r\n" +
          "Host: gitlab.com\r\nContent-Length: 0\r\n\r\n",
      ),
      whole("git-fetch"),
    )

    intercept[Refusal]:
      authorizeInspectedRequest(
        "gitlab.com",
        head(
          "POST /group/subgroup/project.git/git-receive-pack HTTP/1.1\r\n" +
            "Host: gitlab.com\r\nContent-Length: 0\r\n\r\n",
        ),
        whole("git-fetch"),
      )

  test("git push ref discovery is refused even though it is a GET"):
    intercept[Refusal]:
      inspected(
        "GET /owner/repo.git/info/refs?service=git-receive-pack HTTP/1.1\r\n" +
          "Host: github.com\r\n\r\n",
      )

  test("git push ref discovery is refused in percent-encoded spellings too"):
    // The origin server decodes before routing, so an encoded spelling asks for the same service; the classification
    // decodes the same way.
    Vector(
      "/owner/repo.git/info/refs?service=git%2Dreceive-pack",
      "/owner/repo.git/info/refs?%73ervice=git-receive-pack",
      "/owner/repo.git/inf%6F/refs?service=git-receive-pack",
    ).foreach: target =>
      intercept[Refusal]:
        inspected(s"GET $target HTTP/1.1\r\nHost: github.com\r\n\r\n")

  test("a malformed percent escape is no receive-pack discovery"):
    // The decoding keeps the malformed escape as it is, so the query matches nothing that an origin would route to
    // receive-pack either, and the GET stays an ordinary read.
    inspected(
      "GET /owner/repo.git/info/refs?service=git-receive%2xpack HTTP/1.1\r\n" +
        "Host: github.com\r\n\r\n",
    )

  test("no other method reaches an inspected host"):
    Vector("PUT", "PATCH", "DELETE", "OPTIONS", "TRACE").foreach: method =>
      intercept[Refusal]:
        inspected(
          s"$method /owner/repo HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
        )

  test("no other path accepts a POST"):
    Vector(
      "/graphql",
      "/owner/repo/issues",
      "/owner/repo.git/git-upload-pack/x",
      // At least owner/repo before the service segment: a single segment is no repository on any forge, and the bare
      // name is not a path.
      "/x/git-upload-pack",
      "/git-upload-pack",
      // An origin cutting the path at # serves what precedes it: the push, the LFS batch endpoint.
      "/owner/repo.git/git-receive-pack#/git-upload-pack",
      "/owner/repo.git/info/lfs/objects/batch#/x/git-upload-pack",
      "/owner/repo.git/issues#/owner/repo.git/git-upload-pack",
      "/owner#/repo.git/git-upload-pack",
    ).foreach: path =>
      intercept[Refusal]:
        inspected(
          s"POST $path HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n",
        )

  test("path-spelling checks distinguish the host root from narrower scopes for every supported method"):
    val grants = Set("read", "POST", "PUT", "PATCH", "DELETE")
    val root = Map("/" -> grants)
    val narrowed = root + ("/owner/" -> grants)
    // A path, its refusal under /owner/ (empty: allowed there), and the refusal of a POST, PUT, PATCH or
    // DELETE under /, where a read may have any spelling.
    val spellings = Vector(
      ("/owner/%2e%2e/x", "an escaped ASCII character other than a space in the path",
        Some("percent-encoding in the path")),
      ("/owner/../x", "a dot segment in the path", Some("a dot segment in the path")),
      ("/owner/./x", "a dot segment in the path", Some("a dot segment in the path")),
      ("/owner/..;/x", "a semicolon in the path", Some("a dot segment in the path")),
      ("/owner/a;b", "a semicolon in the path", None),
      ("/owner/a#b", "a number sign in the path", None),
      ("/owner/a\\b", "a backslash in the path", None),
      ("/owner//x", "an empty segment in the path", None),
      ("/owner/%C3%A4", "", Some("percent-encoding in the path")),
    )
    for
      method <- Vector("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
      (path, underOwner, writeUnderRoot) <- spellings
    do
      val request = head(s"$method $path HTTP/1.1\r\nHost: github.com\r\n\r\n")
      val write = method != "GET" && method != "HEAD"
      val expected = if write && underOwner.isEmpty then writeUnderRoot.get else underOwner
      if expected.isEmpty then authorizeInspectedRequest("github.com", request, narrowed)
      else
        assertEquals(
          intercept[Refusal](authorizeInspectedRequest("github.com", request, narrowed)).getMessage,
          expected,
          s"$method $path under /owner/",
        )
      writeUnderRoot.filter(_ => write) match
        case Some(reason) =>
          assertEquals(
            intercept[Refusal](authorizeInspectedRequest("github.com", request, root)).getMessage,
            reason,
            s"$method $path under /",
          )
        case None => authorizeInspectedRequest("github.com", request, root)

  test("a rule's path may escape non-ASCII text and spaces, and grants the request spelled the same way"):
    val resolved = rulesetOf(rule = "allow https://x.example/%E3%81%82%20b/ read")
    val scopes = resolved.inspectedScopes("x.example")
    assertEquals(scopes.keySet, Set("/%E3%81%82%20b/"))
    authorizeInspectedRequest("x.example", head("GET /%E3%81%82%20b/c HTTP/1.1\r\nHost: x.example\r\n\r\n"), scopes)
    // Another spelling of the same text, a `+` for the space or the other hex case, is another path:
    // compared literally, it is under no line.
    for spelled <- Vector("/%E3%81%82+b/c", "/%e3%81%82%20b/c") do
      assertEquals(
        intercept[Refusal](
          authorizeInspectedRequest("x.example", head(s"GET $spelled HTTP/1.1\r\nHost: x.example\r\n\r\n"), scopes),
        ).getMessage,
        "path under no line",
        spelled,
      )

  test("under a line other than the root, a path is printable ASCII; non-ASCII text is escaped in UTF-8"):
    val scopes = Map("/" -> Set("read"), "/owner/" -> Set("read"))
    def get(target: String) =
      authorizeInspectedRequest(
        "github.com", HttpRequestHead("GET", target, Vector("Host" -> "github.com")), scopes,
      )
    // Raw bytes above 0x7E: RFC 3986 spells a URI in ASCII, and a server reads raw bytes as text its own way.
    Vector("/owner/\u00e4", "/owner/\u00c4\u00ae", "/owner/\u00e3\u0081\u0082").foreach: target =>
      val refusal = intercept[Refusal](get(target)).getMessage
      assertEquals(refusal, "a character outside printable ASCII in the path", target)
    get("/owner/%C3%A4")
    get("/owner/%c3%a4")
    get("/owner/%E3%81%82%20x.txt")
    Vector(
      "/owner/%C0%AE" -> "an escape that is not UTF-8 in the path",
      "/owner/%ED%A0%80" -> "an escape that is not UTF-8 in the path",
      "/owner/%C3" -> "an escape that is not UTF-8 in the path",
      "/owner/%EF%BC%8F" -> "an escape whose Unicode normalization spells a delimiter in the path",
      "/owner/%EF%BC%8E%EF%BC%8E" -> "an escape whose Unicode normalization spells a delimiter in the path",
      "/owner/%CD%BE" -> "an escape whose Unicode normalization spells a delimiter in the path",
      "/owner/%7E" -> "an escaped ASCII character other than a space in the path",
      "/owner/%2" -> "a malformed escape in the path",
    ).foreach: (target, why) =>
      assertEquals(intercept[Refusal](get(target)).getMessage, why, target)

  test("the Host header must name the host the connection was authorized for"):
    intercept[Refusal]:
      inspected("GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n")

    inspected("GET /x HTTP/1.1\r\nHost: GitHub.com:443\r\n\r\n")

  test("a Host header naming another port is refused"):
    intercept[BadRequest]:
      inspected("GET /x HTTP/1.1\r\nHost: github.com:8443\r\n\r\n")

  test("only origin-form request targets are accepted"):
    intercept[Refusal]:
      inspected("GET https://github.com/x HTTP/1.1\r\nHost: github.com\r\n\r\n")

  test("HTTP Upgrade is refused where no line grants it"):
    Vector("Upgrade: h2c\r\n", s"Upgrade: websocket\r\n$WebSocketKey").foreach: upgrade =>
      intercept[Refusal]:
        inspected(s"GET /x HTTP/1.1\r\nHost: github.com\r\n$upgrade\r\n")

  test("ambiguous message framing is refused rather than resolved"):
    intercept[BadRequest]:
      inspected(
        "POST /owner/repo.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\n" +
          "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
      )

    intercept[BadRequest]:
      inspected(
        "POST /owner/repo.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\n" +
          "Content-Length: 5\r\nContent-Length: 6\r\n\r\n",
      )

    intercept[BadRequest]:
      inspected(
        "POST /owner/repo.git/git-upload-pack HTTP/1.1\r\nHost: github.com\r\n" +
          "Transfer-Encoding: gzip\r\n\r\n",
      )

  test("an equal count repeated in Content-Length reaches the next hop once, in either form and either direction"):
    // undici 6's fetch sends `36, 36`, and servers repeat the line. At the next hop, llhttp refuses a second line and
    // undici refuses `36, 36`. The fourth form is also listed in Connection, and the fifth is spelled with a leading
    // zero.
    // (the head's Content-Length lines, the one line forwarded)
    val forms = Vector(
      ("Content-Length: 4, 4\r\n", "Content-Length: 4"),
      ("Content-Length: 4\r\ncontent-length: 4\r\n", "Content-Length: 4"),
      ("Content-Length: 4 ,\t4\r\n", "Content-Length: 4"),
      ("Content-Length: 4\r\nConnection: content-length\r\nContent-Length: 4, 4\r\n", "Content-Length: 4"),
      ("Content-Length: 04, 4\r\n", "Content-Length: 04"),
      // A single count stays as sent, since a message signature can cover it (RFC 9421).
      ("Content-Length: 04\r\n", "Content-Length: 04"),
    )
    forms.foreach: (lines, forwarded) =>
      val request = head(s"POST /x HTTP/1.1\r\nHost: github.com\r\n$lines\r\n")
      assertEquals(request.bodyFraming, BodyFraming.Length(4))
      assertEquals(
        String(request.toOriginBytes, StandardCharsets.ISO_8859_1),
        s"POST /x HTTP/1.1\r\nHost: github.com\r\n$forwarded\r\nConnection: close\r\n\r\n",
      )

      // A HEAD or 304 response's Content-Length frames no body, and a strict client still parses it. There, this hop
      // removes it when Connection lists it.
      Vector(("GET", "200 OK", BodyFraming.Length(4)), ("HEAD", "200 OK", BodyFraming.Empty),
        ("GET", "304 Not Modified", BodyFraming.Empty)).foreach: (method, status, framing) =>
        val response = HttpResponseHead.parse(ascii(s"HTTP/1.1 $status\r\n$lines\r\n"))
        assertEquals(response.bodyFraming(method), framing)
        val removed = framing == BodyFraming.Empty && lines.contains("Connection: content-length")
        val forwardedLine = if removed then "" else s"$forwarded\r\n"
        assertEquals(
          String(response.toClientBytes(framing), StandardCharsets.ISO_8859_1),
          s"HTTP/1.1 $status\r\n${forwardedLine}Connection: close\r\n\r\n",
        )

    // Different counts conflict, and an empty or non-decimal element is invalid.
    Vector("4, 5", "4,", ", 4", "4,,4", "4, x").foreach: value =>
      intercept[BadRequest]:
        head(s"POST /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: $value\r\n\r\n").bodyFraming
      intercept[IOException]:
        HttpResponseHead.parse(ascii(s"HTTP/1.1 200 OK\r\nContent-Length: $value\r\n\r\n")).bodyFraming("GET")

  test("message framing is read from the headers"):
    assertEquals(
      head("GET /x HTTP/1.1\r\nHost: github.com\r\n\r\n").bodyFraming,
      BodyFraming.Empty,
    )
    assertEquals(
      head("POST /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 12\r\n\r\n").bodyFraming,
      BodyFraming.Length(12),
    )
    assertEquals(
      head(
        "POST /x HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\n\r\n",
      ).bodyFraming,
      BodyFraming.Chunked,
    )

  test("a Content-Length, a CONNECT port and a chunked body are refused unless each matches its grammar"):
    // `Content-Length: +1` is forwarded as written, to an origin free to read another length.
    val refusedLengths = Vector("+1", "-0", "-1", "1 1", "0x1", "1.0", "", "99999999999999999999")
    refusedLengths.foreach: length =>
      val headers = s"Host: github.com\r\nContent-Length: $length\r\n\r\n"
      intercept[BadRequest](head(s"POST /x HTTP/1.1\r\n$headers").bodyFraming)
      intercept[IOException](HttpResponseHead.parse(ascii(s"HTTP/1.1 200 OK\r\n$headers")).bodyFraming("GET"))
    Vector(" 1", "1 \t", "01").foreach: length =>
      val headers = s"Host: github.com\r\nContent-Length:$length\r\n\r\n"
      assertEquals(head(s"POST /x HTTP/1.1\r\n$headers").bodyFraming, BodyFraming.Length(1))
      assertEquals(
        HttpResponseHead.parse(ascii(s"HTTP/1.1 200 OK\r\n$headers")).bodyFraming("GET"),
        BodyFraming.Length(1),
      )

    Vector("+443", "-443", "0", "65536", "4 43", "").foreach: port =>
      intercept[BadRequest](ConnectRequest.parsePort(port))
    assertEquals(ConnectRequest.parsePort("0443"), 443)

    Vector("+1", "-1", " 1", "1 ", "0x1", "", "1;", "1;(", "1;a=", "1;a=\"b", "1;a=\"\u0007\"", "ffffffffffffffff")
      .foreach: line =>
        intercept[BadRequest](parseChunkHeader(line))
    Vector("1A", "1a;ext", "1a \t; ext = value;other=\"quo\\\"ted \u00e9\"").foreach: line =>
      assertEquals(parseChunkHeader(line), 26L, line)

    def rechunked(body: String): String =
      val out = java.io.ByteArrayOutputStream()
      copyChunked(ByteArrayInputStream(body.getBytes(StandardCharsets.ISO_8859_1)), out, out)
      out.toString(StandardCharsets.ISO_8859_1)
    assertEquals(rechunked("3;ext\r\none\r\n0\r\nX-Trailer: \u00e9\r\n\r\n"), "3\r\none\r\n0\r\n\r\n")
    Vector("no colon", " folded: v", "bad name: v", "X-Trailer: \u0007").foreach: trailer =>
      intercept[BadRequest](rechunked(s"0\r\n$trailer\r\n\r\n"))

  test("the forwarded request is HTTP/1.1 and drops hop-by-hop headers"):
    val forwarded =
      String(
        head(
          "GET /owner/repo HTTP/1.1\r\n" +
            "Host: github.com\r\n" +
            "Proxy-Connection: keep-alive\r\n" +
            "Proxy-Authorization: Basic x\r\n" +
            "Keep-Alive: timeout=5\r\n" +
            "Accept: */*\r\n" +
            "\r\n",
        ).toOriginBytes,
        StandardCharsets.ISO_8859_1,
      )

    assertEquals(
      forwarded,
      "GET /owner/repo HTTP/1.1\r\n" +
        "Host: github.com\r\n" +
        "Accept: */*\r\n\r\n",
    )

  test("chunked lines are read up to CRLF and bounded"):
    val input = ByteArrayInputStream(ascii("1a;ext\r\nrest"))

    assertEquals(readCrLfLine(input, 64), "1a;ext")

    intercept[BadRequest]:
      readCrLfLine(ByteArrayInputStream(ascii("0123456789\r\n")), 4)
    // The bound counts the CRLF.
    assertEquals(readCrLfLine(ByteArrayInputStream(ascii("ab\r\n")), 4), "ab")
    intercept[BadRequest]:
      readCrLfLine(ByteArrayInputStream(ascii("abc\r\n")), 4)

  test("audit lines are action host method [target] tail, with - for fields never learned"):
    // SECURITY.md, "The audit line grammar".
    assertEquals(
      auditLine("allow", "github.com", "GET", "/r?tab=readme", "-> 140.82.112.3"),
      "allow github.com GET /r?tab=readme -> 140.82.112.3",
    )
    assertEquals(
      auditLine("allow", "api.anthropic.com", "CONNECT", "", "-> 160.79.104.10"),
      "allow api.anthropic.com CONNECT -> 160.79.104.10",
    )
    assertEquals(
      auditLine("deny", "tracker.example", "CONNECT", "", "host not allowed"),
      "deny tracker.example CONNECT host not allowed",
    )
    assertEquals(
      auditLine("deny", "-", "-", "", "invalid CONNECT port"),
      "deny - - invalid CONNECT port",
    )
    assertEquals(
      auditLine("deny", "github.com", "POST", "/r.git/git-receive-pack", "POST not granted"),
      "deny github.com POST /r.git/git-receive-pack POST not granted",
    )

  test("audit lines escape controls, separators, format characters, lone surrogates, quotes and backslashes"):
    // A request target decodes as ISO-8859-1, so the byte 0x9b arrives as U+009B, the C1 CSI; an
    // origin's malformed status line reaches the tail with its escape sequence.
    assertEquals(
      auditLine("error", "github.com", "GET", "/r\u009b31m\u0085", "origin: status line '\u001b[2J\tx\r'"),
      "error github.com GET /r\\u009b31m\\u0085 origin: status line '\\u001b[2J\\tx\\r'",
    )
    assertEquals(escapeForLogLine("\u0000\b\n\f\u007f\u009f\u00a0é"), "\\u0000\\b\\n\\f\\u007f\\u009f\u00a0é")
    // Line separators, and surrogates unless they pair: a pair is one character, kept as it is.
    assertEquals(
      escapeForLogLine("a\u2028b\u2029c\ud83d\ude00d\ud800e\udc00f\ud83d"),
      "a\\u2028b\\u2029c\ud83d\ude00d\\ud800e\\udc00f\\ud83d",
    )
    // Format characters, which a terminal or editor shows as nothing or reorders the line by, in
    // either half of UTF-16; the soft hyphen arrives in a target as the byte 0xad.
    assertEquals(
      auditLine("deny", "github.com", "GET", "/a\u00adb", "x\u202ey\u200bz\ufeff\udb40\udc41."),
      "deny github.com GET /a\\u00adb x\\u202ey\\u200bz\\ufeff\\udb40\\udc41.",
    )
    // A target that spells an escape itself stays distinguishable from one the log wrote.
    assertEquals(
      auditLine("deny", "github.com", "GET", "/a\\u001b\"b", "details=\"x\""),
      "deny github.com GET /a\\\\u001b\\\"b details=\\\"x\\\"",
    )

  test("every reported line is stamped once with the UTC instant, however it is written"):
    val sink = java.io.ByteArrayOutputStream()
    val ticks = Iterator.from(0)
    val stamped = java.io.PrintStream(
      stampLines(sink, () => java.time.Instant.parse("2026-08-26T11:59:38.250Z").plusSeconds(ticks.next())),
      true,
    )

    stamped.println("allow github.com CONNECT -> 140.82.112.3")
    stamped.print("deny ")
    stamped.print("x.example")
    stamped.println(" CONNECT host not allowed")
    stamped.write("a\nb\n".getBytes)
    stamped.print("tail without newline")
    stamped.flush()

    // println ends its line with the JVM's line separator, which is CRLF on Windows.
    val separator = System.lineSeparator
    assertEquals(
      String(sink.toByteArray, StandardCharsets.US_ASCII),
      s"2026-08-26T11:59:38.250Z allow github.com CONNECT -> 140.82.112.3$separator" +
        s"2026-08-26T11:59:39.250Z deny x.example CONNECT host not allowed$separator" +
        "2026-08-26T11:59:40.250Z a\n2026-08-26T11:59:41.250Z b\n2026-08-26T11:59:42.250Z tail without newline",
    )
    // The fraction has three digits where it is zero, and is cut, not rounded.
    for (at, shown) <- Seq("38Z" -> "38.000Z", "38.5Z" -> "38.500Z", "38.999999Z" -> "38.999Z") do
      assertEquals(timestamp(java.time.Instant.parse(s"2026-08-26T11:59:$at")), s"2026-08-26T11:59:$shown")

  test("unstamped removes a stamp to the millisecond or to the second, and rejects a missing or malformed one"):
    for stamp <- Seq("2026-08-26T11:59:38.250Z", "2026-08-26T11:59:38Z") do
      assertEquals(unstamped(s"$stamp deny x.example CONNECT why"), Some("deny x.example CONNECT why"))
    for line <- Seq("deny x.example CONNECT why", "2026-08-26T11:59:38.25Z deny", "2026-08-26T11:59:38.250 deny") do
      assertEquals(unstamped(line), None, line)

  test("the audit tee writes and flushes every byte to both sinks"):
    val a = java.io.ByteArrayOutputStream()
    val b = java.io.ByteArrayOutputStream()
    val tee = java.io.PrintStream(teeOutput(a, b), true)

    tee.println("allow github.com")
    tee.write('x')
    tee.flush()

    assertEquals(a.toByteArray.toVector, b.toByteArray.toVector)
    assert(String(a.toByteArray, StandardCharsets.US_ASCII).startsWith("allow github.com"))

  test("a failing sink stops no byte of a stamped line from reaching the other, and its first failure is recorded"):
    def failing(reason: String) = new java.io.OutputStream:
      override def write(byte: Int): Unit = throw java.io.IOException(reason)
      override def flush(): Unit = throw java.io.IOException(reason)
    for failsFirst <- Seq(true, false) do
      val written = java.io.ByteArrayOutputStream()
      val first = java.util.concurrent.atomic.AtomicReference[java.io.IOException]()
      val refusing = keepingFirstFailure(failing("No space left on device"), first)
      val accepting = keepingFirstFailure(written, first)
      val sinks = if failsFirst then teeOutput(refusing, accepting) else teeOutput(accepting, refusing)
      assertEquals(first.get, null)
      val stream = java.io.PrintStream(stampLines(sinks, () => java.time.Instant.parse("2026-08-26T11:59:38Z")), true)
      stream.println("allow github.com")
      stream.println("deny x.example")
      assertEquals(
        String(written.toByteArray, StandardCharsets.US_ASCII),
        s"2026-08-26T11:59:38.000Z allow github.com${System.lineSeparator}" +
          s"2026-08-26T11:59:38.000Z deny x.example${System.lineSeparator}",
      )
      assertEquals(first.get.getMessage, "No space left on device")

    // A PrintStream between this and stderr's descriptor would hide write failures, and the proxy
    // would continue serving without an audit log.
    intercept[IllegalArgumentException](keepingFirstFailure(java.io.PrintStream(failing("x")), first = null))

    // serve() with a log file: the stderr copy records its failures apart, so they cause no refusal.
    val log = java.io.ByteArrayOutputStream()
    val logFailure = java.util.concurrent.atomic.AtomicReference[java.io.IOException]()
    val copy = keepingFirstFailure(failing("Broken pipe"), java.util.concurrent.atomic.AtomicReference())
    java.io.PrintStream(teeOutput(copy, keepingFirstFailure(log, logFailure)), true).println("allow github.com")
    assertEquals(String(log.toByteArray, StandardCharsets.US_ASCII), s"allow github.com${System.lineSeparator}")
    assertEquals(logFailure.get, null)

  test("EGRESS_BIND unset or empty is the wildcard on the fixed port"):
    for value <- Seq(None, Some("")) do
      val bind = parseBind(value)
      assertEquals(bind.getPort, ListenPort)
      assert(bind.getAddress.isAnyLocalAddress)

  test("EGRESS_BIND accepts an IPv4 literal with an ephemeral port"):
    val bind = parseBind(Some("127.0.0.1:0"))
    assertEquals(bind.getAddress, InetAddress.getByName("127.0.0.1"))
    assertEquals(bind.getPort, 0)

  test("EGRESS_BIND accepts a bracketed IPv6 literal"):
    val bind = parseBind(Some("[::1]:3129"))
    assertEquals(bind.getAddress, InetAddress.getByName("::1"))
    assertEquals(bind.getPort, 3129)

  test("EGRESS_BIND refuses every value that is not <ip-literal>:<port>"):
    for
      value <- Seq(
        "127.0.0.1",       // no port
        "localhost:3128",  // a hostname needs a resolver
        "::1:3128",        // IPv6 without brackets: the port is ambiguous
        "[::1]3128",       // brackets without the separating colon
        "127.0.0.1:x",     // not a port
        "127.0.0.1:65536", // past the port range
        "127.0.0.1:-1",    // negative
        "127.0.0.1:+3128", // a sign
        "127.0.0.1:٣١٢٨",  // another script's digits
      )
    do
      val ex = intercept[IllegalArgumentException](parseBind(Some(value)))
      assert(ex.getMessage.contains(BindVariable), clue = ex.getMessage)

  test("the ready line shows the bound port, and the fixed-port form is the launcher's"):
    assertEquals(readyLine(51234), "ko-agent-egress-proxy listening on :51234")
    assertEquals(ReadyLine, readyLine(ListenPort))

  test("serve() writes no ready line when a startup line failed to reach the log"):
    // The proxy as a process, with its log on /dev/full: every write there fails, and the stderr copy shows what the
    // proxy wrote before not starting. The class path comes from where this JVM loaded the proxy and the two Scala
    // libraries: sbt's forked JVM does not name them in java.class.path.
    val full = java.nio.file.Path.of("/dev/full")
    assume(java.nio.file.Files.exists(full), "needs /dev/full")
    val javaBinary = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString
    val classPath = Seq(AgentEgressProxy.getClass, classOf[scala.CanEqual[?, ?]], classOf[scala.Predef.type])
      .map(kind => java.nio.file.Path.of(kind.getProtectionDomain.getCodeSource.getLocation.toURI).toString)
      .distinct.mkString(java.io.File.pathSeparator)
    val builder = ProcessBuilder(javaBinary, "-cp", classPath, "agentsandbox.egress.AgentEgressProxy")
    builder.environment.remove("HTTPS_PROXY")
    builder.environment.remove("https_proxy")
    builder.environment.put(BindVariable, "127.0.0.1:0")
    builder.environment.put(LogFileVariable, full.toString)
    builder.redirectOutput(ProcessBuilder.Redirect.DISCARD)
    val process = builder.start()
    // The output is drained beside the wait, which is bounded. A proxy that serves instead of exiting is ended and
    // reported with what it wrote, rather than leaving a test that never returns.
    val written = java.util.concurrent.atomic.AtomicReference(Array.emptyByteArray)
    val draining = Thread.startVirtualThread(() => written.set(process.getErrorStream.readAllBytes()))
    val exited =
      try process.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)
      finally process.destroyForcibly()
    draining.join()
    val said = String(written.get, StandardCharsets.UTF_8)
    assert(exited, s"the proxy did not exit within 30s:\n$said")
    assertEquals(process.exitValue, 2, said)
    assert(said.contains("not starting"), said)
    assert(said.contains("ruleset digest: "), said)
    assert(!said.linesIterator.exists(readyPort(_).isDefined), said)

  test("acceptForever pauses after a failed accept, and ends with the listener closed"):
    val failures = java.util.concurrent.atomic.AtomicInteger(3)
    val server = new java.net.ServerSocket() {
      override def accept(): java.net.Socket =
        if failures.decrementAndGet() >= 0 then throw IOException("Too many open files")
        close()
        throw java.net.SocketException("Socket closed")
    }
    val started = System.nanoTime()
    acceptForever(server, Run(defaultsRuleset, None, Direct))
    val elapsedMillis = (System.nanoTime() - started) / 1_000_000
    assert(elapsedMillis >= 3 * AcceptFailurePauseMillis, elapsedMillis)
    assert(elapsedMillis < 10 * AcceptFailurePauseMillis, elapsedMillis)

  // ---------------------------------------------------------------------------
  // Refusal advice: the 403 body's second line, RefusalAdvice's table
  // ---------------------------------------------------------------------------

  /** One row per outcome of a `throw Refusal(` in the sources, keyed by the site. A test counts the sites against
    * the sources, so a refusal added without a row fails that test. `host` is the request's own host: the one host
    * that an advice may name without the ruleset allowing it. */
  private case class RefusalRow(site: String, host: String, expected: String, refuse: () => Unit)

  private def post(
    host: String,
    path: String,
    scopes: Map[String, Set[String]],
    allowed: String => Boolean = _ => false,
  ): () => Unit =
    () =>
      authorizeInspectedRequest(
        host,
        head(s"POST $path HTTP/1.1\r\nHost: $host\r\nContent-Length: 0\r\n\r\n"),
        scopes,
        allowed,
      )

  /** A WebSocket handshake at github.com that no line grants, to a proxy with these settings. */
  private def webSocketUnder(rules: RuleSettings): () => Unit =
    () =>
      authorizeInspectedRequest(
        "github.com", head(s"GET /x HTTP/1.1\r\nHost: github.com\r\nUpgrade: websocket\r\n$WebSocketKey\r\n"),
        whole("read"), rules = rules,
      )

  private lazy val refusalRows: Vector[RefusalRow] =
    import RefusalAdvice.*
    val github = "github.com"
    val copilot = "api.githubcopilot.com"
    val gitlab = "gitlab.com"
    val fetch = whole("read", "git-fetch")
    def hello(sni: Option[String], ech: Boolean = false): TlsClientHello =
      TlsClientHello(Array.emptyByteArray, sni, echPresent = ech)
    Vector(
      RefusalRow("authorizeRequest port", github, port, () => authorize(github, 8443)),
      RefusalRow("authorizeRequest IP literal", "8.8.8.8", ipLiteral, () => authorize("8.8.8.8", 443)),
      RefusalRow(
        "authorizeRequest denied", gitlab, hostDenied,
        () => authorize(gitlab, 443, rulesetOf(rule = s"deny https://$gitlab/")),
      ),
      // A host that a grant list left without a grant is denied as the whole-host line denies it.
      RefusalRow(
        "authorizeRequest denied", gitlab, hostDenied,
        () => authorize(gitlab, 443, rulesetOf(rule = s"deny https://$gitlab/ read git-fetch")),
      ),
      RefusalRow(
        "authorizeRequest denied", "api.github.com", hostDenied,
        () => authorize("api.github.com", 443, rulesetOf(rule = "deny https://**.github.com/")),
      ),
      RefusalRow(
        "authorizeRequest not allowed", "tracker.example",
        hostNotAllowed("tracker.example", session()),
        () => authorize("tracker.example", 443),
      ),
      // A defaults host under the default profile reaches this refusal only through `deny defaults`.
      RefusalRow(
        "authorizeRequest not allowed", github, hostNotAllowed(github, session(clearsDefaults = true)),
        () => authorize(github, 443, rulesetOf(rule = "deny defaults\nallow https://pypi.org/ read")),
      ),
      // A host that only an unselected preset's rules name needs that preset, under either profile that uses
      // presets.
      RefusalRow(
        "authorizeRequest not allowed", copilot, hostNotAllowed(copilot, session(selected = Vector("anthropic"))),
        () => authorize(copilot, 443, rulesetOf(preset = "anthropic")),
      ),
      RefusalRow(
        "authorizeRequest not allowed", copilot, hostNotAllowed(copilot, session(clearsDefaults = true)),
        () => authorize(copilot, 443, rulesetOf(rule = "deny defaults")),
      ),
      RefusalRow(
        "authorizeRequest not allowed", copilot, hostNotAllowed(copilot, session("deny-all")),
        () => authorize(copilot, 443, rulesetOf(profile = "deny-all")),
      ),
      RefusalRow(
        "authorizeRequest not allowed", "tracker.example", hostNotAllowed("tracker.example", SbtRules),
        () => authorizeRequest(ConnectRequest("tracker.example", 443), defaultsRuleset, SbtRules),
      ),
      RefusalRow(
        "authorizeRequest not allowed", copilot,
        hostNotAllowed(copilot, session("deny-unless-selected", Vector("anthropic"))),
        () => authorize(copilot, 443, rulesetOf(profile = "deny-unless-selected", preset = "anthropic")),
      ),
      // Under a profile the rule file cannot widen, the step is the relaunch.
      RefusalRow(
        "authorizeRequest not allowed", github, hostNotAllowed(github, session("deny-all")),
        () => authorize(github, 443, rulesetOf(profile = "deny-all")),
      ),
      // The same step with the workspace's file denying the host: the advice gives the relaunch as necessary, not
      // as sufficient, and the user has to find the denial that the default profile would apply.
      RefusalRow(
        "authorizeRequest not allowed", github, hostNotAllowed(github, session("deny-all")),
        () => authorize(github, 443, rulesetOf(profile = "deny-all", rule = "deny https://github.com/")),
      ),
      RefusalRow(
        "authorizeRequest not allowed", "tracker.example",
        hostNotAllowed("tracker.example", session("deny-unless-selected", Vector("anthropic"))),
        () =>
          authorize("tracker.example", 443, rulesetOf(profile = "deny-unless-selected", preset = "anthropic")),
      ),
      RefusalRow("requirePublic no address", "-", nonPublicAddress, () => requirePublic(Vector.empty)),
      RefusalRow(
        "requirePublic non-public", "-", nonPublicAddress,
        () => requirePublic(Vector(InetAddress.getByAddress(Array[Byte](10, 0, 0, 5)))),
      ),
      RefusalRow(
        "authorizeInspectedRequest origin-form", github, originForm,
        () => inspected("GET https://github.com/x HTTP/1.1\r\nHost: github.com\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest Upgrade", github, upgrade,
        () => inspected("GET /x HTTP/1.1\r\nHost: github.com\r\nUpgrade: h2c\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest WebSocket", github, webSocketNotGranted(github, "/x", session()),
        () => inspected(s"GET /x HTTP/1.1\r\nHost: github.com\r\nUpgrade: websocket\r\n$WebSocketKey\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest WebSocket", github,
        webSocketNotGranted(github, "/x", session("deny-unless-selected")),
        webSocketUnder(session("deny-unless-selected")),
      ),
      RefusalRow(
        "authorizeInspectedRequest WebSocket", github, webSocketNotGranted(github, "/x", SbtRules),
        webSocketUnder(SbtRules),
      ),
      RefusalRow(
        "authorizeInspectedRequest Host header", github, hostHeader,
        () => inspected("GET /x HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest body framing header", github, bodyFramingHeader,
        () => inspected("GET /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 9\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest push discovery", github, gitPush,
        () => inspected("GET /o/r.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: github.com\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest fetch discovery", github, gitFetch,
        () =>
          authorizeInspectedRequest(
            github, head(
              "GET /o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\n\r\n",
            ), whole("read"),
          ),
      ),
      RefusalRow(
        "authorizeInspectedRequest read not granted", github, noRead,
        () =>
          authorizeInspectedRequest(github, head("GET /o/r HTTP/1.1\r\nHost: github.com\r\n\r\n"), whole("git-fetch")),
      ),
      // A refused POST gets advice for its path: GraphQL and LFS can retrieve data through another API.
      RefusalRow("authorizeInspectedRequest method not granted", github, graphql, post(github, "/graphql", fetch)),
      RefusalRow(
        "authorizeInspectedRequest method not granted", "api.github.com", graphql,
        post("api.github.com", "/graphql", whole("read")),
      ),
      RefusalRow("authorizeInspectedRequest method not granted", gitlab, graphql, post(gitlab, "/api/graphql", fetch)),
      RefusalRow(
        "authorizeInspectedRequest method not granted", github, lfsBatchGithub,
        post(github, "/o/r.git/info/lfs/objects/batch", fetch, defaultsRuleset.hosts.contains),
      ),
      // The content host is named only while the ruleset allows it, and only for the forge it serves.
      RefusalRow(
        "authorizeInspectedRequest method not granted", github, lfsBatch,
        post(
          github, "/o/r.git/info/lfs/objects/batch", fetch,
          rulesetOf(rule = s"deny https://$LfsContentHost/").hosts.contains,
        ),
      ),
      RefusalRow(
        "authorizeInspectedRequest method not granted", gitlab, lfsBatch,
        post(gitlab, "/g/o/r.git/info/lfs/objects/batch", fetch, defaultsRuleset.hosts.contains),
      ),
      RefusalRow(
        "authorizeInspectedRequest method not granted", github, methodNotGranted, post(github, "/o/r/issues", fetch),
      ),
      RefusalRow(
        "authorizeInspectedRequest method not granted", github, methodNotGranted,
        () => inspected("PUT /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n"),
      ),
      RefusalRow(
        "authorizeInspectedRequest other method", github, methodNotGranted,
        () => inspected("OPTIONS /x HTTP/1.1\r\nHost: github.com\r\nContent-Length: 0\r\n\r\n"),
      ),
      // RulePath's two refusal sites: a POST path's two spellings, and under a line other than the
      // root a read path's further ones.
      RefusalRow(
        "requireUnambiguousPath", github, ambiguousPath,
        post(github, "/o/r.git/%2e%2e/git-upload-pack", fetch),
      ),
      RefusalRow(
        "requireUnambiguousPath", github, ambiguousPath,
        post(github, "/o/r.git/../git-upload-pack", fetch),
      ),
      RefusalRow(
        "requireLiteralPath", github, ambiguousPath,
        () =>
          authorizeInspectedRequest(
            github, head("GET /o/a\\r HTTP/1.1\r\nHost: github.com\r\n\r\n"), under("/o/", "read"),
          ),
      ),
      RefusalRow(
        "requireLiteralPath", github, ambiguousPath,
        () =>
          authorizeInspectedRequest(
            github, head("GET /o//r HTTP/1.1\r\nHost: github.com\r\n\r\n"), under("/o/", "read"),
          ),
      ),
      RefusalRow(
        "authorizeInspectedRequest path outside", github, pathOutside(Set("/o/", "/p/")),
        () =>
          authorizeInspectedRequest(
            github, head("GET /q/r HTTP/1.1\r\nHost: github.com\r\n\r\n"), under("/o/", "read") ++ under("/p/", "read"),
          ),
      ),
      RefusalRow(
        "Run.requireAuditLog", github, auditLog(session()),
        () =>
          Run(defaultsRuleset, None, Direct, () => Some(java.io.IOException("No space left on device")))
            .requireAuditLog(),
      ),
      RefusalRow(
        "Run.requireAuditLog", github, auditLog(MvnRules),
        () =>
          Run(
            defaultsRuleset, None, Direct, () => Some(java.io.IOException("No space left on device")),
            hostCommand = Some(MvnRules),
          ).requireAuditLog(),
      ),
      RefusalRow(
        "validateTlsIdentity ECH", github, RefusalAdvice.clientHello,
        () => validateTlsIdentity(github, hello(Some(github), ech = true), opaqueTunnel = true),
      ),
      RefusalRow(
        "validateTlsIdentity invalid SNI", github, RefusalAdvice.clientHello,
        () => validateTlsIdentity(github, hello(Some("")), opaqueTunnel = false),
      ),
      RefusalRow(
        "validateTlsIdentity no SNI", github, RefusalAdvice.clientHello,
        () => validateTlsIdentity(github, hello(None), opaqueTunnel = false),
      ),
      RefusalRow(
        "validateTlsIdentity mismatch", github, RefusalAdvice.clientHello,
        () => validateTlsIdentity(github, hello(Some("evil.example")), opaqueTunnel = false),
      ),
      RefusalRow(
        "CredentialLock.check", copilot, credentialMissing,
        () => copilotLock.check(head(s"POST /responses HTTP/1.1\r\nHost: $copilot\r\n\r\n")),
      ),
      RefusalRow(
        "CredentialLock.check", copilot, credentialForeign,
        () => copilotLock.check(head(s"GET /models HTTP/1.1\r\nHost: $copilot\r\nAuthorization: Bearer x\r\n\r\n")),
      ),
      RefusalRow(
        "CredentialLock.check", copilot, credentialForeign,
        () =>
          copilotLock.check(
            head(
              s"GET /models HTTP/1.1\r\nHost: $copilot\r\nAuthorization: Bearer PH\r\n" +
                "Authorization: Bearer PH\r\n\r\n",
            ),
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkRoute", "api.anthropic.com", loginRoute,
        () =>
          val store = java.nio.file.Files.createTempDirectory("store")
          val logins = LoginBrokering(LoginFixtures.Catalog, LoginStore(store), java.security.SecureRandom())
          logins.Request("api.anthropic.com").checkRoute(
            head("POST /api/oauth/claude_cli/create_api_key HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"),
            Vector.empty,
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkRoute", "api.openai.com", loginRouteUnderLogin,
        () =>
          val store = java.nio.file.Files.createTempDirectory("store")
          val logins = LoginBrokering(LoginFixtures.Catalog, LoginStore(store), java.security.SecureRandom())
          logins.Request("api.openai.com").checkRoute(
            head("POST /v1/realtime/client_secrets HTTP/1.1\r\nHost: api.openai.com\r\n\r\n"),
            Vector("login:opencode"),
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkRoute issue", "api.anthropic.com", loginIssue,
        () =>
          val store = java.nio.file.Files.createTempDirectory("store")
          val logins = LoginBrokering(LoginFixtures.Catalog, LoginStore(store), java.security.SecureRandom())
          logins.Request("api.anthropic.com").checkRoute(
            head("POST /v1/environments/bridge HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"),
            Vector.empty,
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkLogin not allowed", "api.anthropic.com", loginNotAllowed(LoginFixtures.Claude),
        () =>
          val directory = java.nio.file.Files.createTempDirectory("store")
          val store = LoginStore(directory)
          val login = StoredLogin(
            Placeholder(TokenShape.Opaque, "PH"), "real", Placeholder(TokenShape.Opaque, "REFRESHPH"), "realrefresh",
            None, StoredAccount(user = Some("user-1")),
          )
          store.update(logins => (logins + ("claude" -> login), ()))
          val logins = LoginBrokering(LoginFixtures.Catalog, store, java.security.SecureRandom())
          logins.Request("api.anthropic.com").checkLogin(
            head("GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer PH\r\n\r\n"),
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkLogin held", "api.anthropic.com", loginHeld,
        () =>
          val (logins, access, _) = heldLogin()
          logins.Request("api.anthropic.com").checkLogin(
            head(s"POST /v1/files HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer $access\r\n\r\n"),
          ),
      ),
      RefusalRow(
        "LoginBrokering.checkedWrite refresh held", "platform.claude.com", loginHeld,
        () =>
          val (logins, _, refresh) = heldLogin()
          tokenRequest(
            logins,
            s"""{"grant_type":"refresh_token","client_id":"${LoginFixtures.ClaudeSubscription}",""" +
              s""""refresh_token":"$refresh"}""",
          ),
      ),
      RefusalRow(
        "LoginBrokering.requireAcceptedLogIn not allowed", "platform.claude.com",
        loginNotAllowed(LoginFixtures.Claude),
        () =>
          val store = LoginStore(java.nio.file.Files.createTempDirectory("store"))
          tokenRequest(LoginBrokering(LoginFixtures.Catalog, store, java.security.SecureRandom()), claudeLogIn),
      ),
      RefusalRow(
        "LoginBrokering.requireAcceptedLogIn second", "platform.claude.com", loginHeldOnce,
        () => tokenRequest(heldLogin()(0), claudeLogIn),
      ),
      RefusalRow(
        "LoginBrokering.checkLogin", "api.anthropic.com",
        "The volume's claude login is \"user-1\", and this launch allows \"user-2\". Log in to an allowed " +
          "account, or ask the user to relaunch with --egress-login claude:user=<id>.",
        () =>
          val directory = java.nio.file.Files.createTempDirectory("store")
          val store = LoginStore(directory)
          val login = StoredLogin(
            Placeholder(TokenShape.Opaque, "PH"), "real", Placeholder(TokenShape.Opaque, "REFRESHPH"), "realrefresh",
            None, StoredAccount(user = Some("user-1")),
          )
          store.update(logins => (logins + ("claude" -> login), ()))
          val logins = LoginBrokering(
            LoginFixtures.Catalog, store, java.security.SecureRandom(),
            accounts = Map("claude" -> Vector(AllowedAccount(AccountLabel.User, "user-2"))),
          )
          logins.Request("api.anthropic.com").checkLogin(
            head("GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer PH\r\n\r\n"),
          ),
      ),
    )

  private lazy val claudeLogIn =
    s"""{"grant_type":"authorization_code","client_id":"${LoginFixtures.ClaudeSubscription}","code":"c"}"""

  /** What the proxy decides about a token request before it reaches the provider. */
  private def tokenRequest(logins: LoginBrokering, body: String): CheckedRequest =
    val head = HttpRequestHead(
      "POST", "/v1/oauth/token", Vector("Host" -> "platform.claude.com", "Content-Type" -> "application/json"),
    )
    val bytes = body.getBytes(StandardCharsets.UTF_8)
    logins.Request("platform.claude.com").checkedRequest(head, Vector.empty, () => bytes).get

  /** An --accept-any-login run that holds a login, with the login's access and refresh placeholders. */
  private def heldLogin(): (LoginBrokering, String, String) =
    val store = LoginStore(java.nio.file.Files.createTempDirectory("store"))
    val logins =
      LoginBrokering(LoginFixtures.Catalog, store, java.security.SecureRandom(), report = _ => (), any = true)
    val answer = """{"access_token":"sk-ant-oat01-REAL","refresh_token":"REALREFRESH"}"""
    val forwarded = tokenRequest(logins, claudeLogIn).answer: (_, _, _, _) =>
      WholeResponse(200, Vector("application/json"), answer.getBytes(StandardCharsets.UTF_8))
    val parsed = TokenBody.parse(BodyFormat.Json, forwarded, TokenBody.MaxBytes).fold(fail(_), identity)
    (logins, parsed.text("access_token").get, parsed.text("refresh_token").get)

  /** The lock at api.githubcopilot.com of a launch that selects COPILOT_GITHUB_TOKEN@github, with the placeholder
    * `PH`. */
  private lazy val copilotLock: CredentialLock =
    val entry = CredentialCatalog.entry("COPILOT_GITHUB_TOKEN@github").get
    val credentials = entry.targets.map(BrokeredCredential(_, "PH", "value", Some(entry)))
    CredentialLock.locks(CredentialCatalog.Image, rulesetOf(preset = "github").scopesOf, credentials)
      .getOrElse("api.githubcopilot.com", fail("api.githubcopilot.com is not credential-locked"))

  /** A hostname as it would appear in advice: dotted lowercase labels. */
  private val HostToken = """[a-z0-9-]+(?:\.[a-z0-9-]+)+""".r

  test("every refusal gives its next step in one line without controls, naming only its own host or an allowed one"):
    val sourceDir = java.nio.file.Paths.get("src", "main", "scala")
    val sites = Using.resource(java.nio.file.Files.list(sourceDir)): entries =>
      entries.iterator.asScala
        .map(path => java.nio.file.Files.readString(path))
        .map(_.split(java.util.regex.Pattern.quote("throw Refusal("), -1).length - 1)
        .sum
    val covered = refusalRows.map(_.site).distinct.size
    assertEquals(covered, sites, s"$sites refusal sites in the sources, $covered with a row here: add one per new site")

    refusalRows.foreach: row =>
      val refusal = intercept[Refusal](row.refuse())
      val advice = refusal.advice
      assertEquals(advice, row.expected, s"${row.site}: ${refusal.getMessage}")
      assert(advice.nonEmpty && !advice.exists(isForbiddenControl), s"${row.site}: '$advice'")
      assert(refusalBody(refusal.getMessage, Some(advice)).length <= 512, s"${row.site}: body over 512 bytes")
      HostToken.findAllIn(advice).foreach: named =>
        assert(named == row.host || defaultsRuleset.hosts.contains(named), s"${row.site} names $named")
      // An inspected request's refusal is of the request's form or of a grant, and only the audit line's reason says
      // which (RefusalAdvice.requestStep).
      if row.site.startsWith("authorizeInspectedRequest") || row.site == "requireUnambiguousPath"
        || row.site == "requireLiteralPath"
      then
        import RefusalAdvice.*
        val requestSteps = Set(originForm, upgrade, hostHeader, bodyFramingHeader, ambiguousPath)
        assertEquals(requestStep(refusal.getMessage), Option.when(requestSteps(advice))(advice), row.site)
        assertEquals(grantRefused(refusal.getMessage), !requestSteps(advice), s"${row.site}: ${refusal.getMessage}")

  test("the host-not-allowed step names a configuration that can allow the host, or none"):
    // The named line or option, in a clean workspace rule file, allows the host. A defaults host is refused under the
    // default profile only through `deny defaults` or an unselected preset, and the step names which rather than a
    // line that the defaults already have. The step says only that a relaunch under another profile "can allow" the
    // host, since the workspace's file may deny it under the default profile (the deny-all row above).
    import RefusalAdvice.hostNotAllowed
    val addition = "'allow https://tracker.example/ read' in .ko-agent-sandbox/egress/rule"
    Vector(DefaultProfile, "deny-all", "deny-unless-selected").foreach: profile =>
      assert(hostNotAllowed("tracker.example", session(profile)).contains(addition), profile)
      Vector("github.com", "api.githubcopilot.com").foreach: host =>
        assert(!hostNotAllowed(host, session(profile)).contains("allow https://"), s"$profile $host")
    assertEquals(
      authorize("tracker.example", 443, rulesetOf(rule = "allow https://tracker.example/ read")),
      "tracker.example",
    )
    assertEquals(authorize("github.com", 443, rulesetOf()), "github.com")
    Vector("deny-all", "deny-unless-selected").foreach: profile =>
      Vector("github.com", "tracker.example").foreach: host =>
        val advice = hostNotAllowed(host, session(profile))
        assert(advice.contains(s"a relaunch under $DefaultProfile"), advice)
        assert(advice.endsWith("can allow it."), advice)
    assert(hostNotAllowed("github.com", session(clearsDefaults = true)).contains("`deny defaults`"))

    // A host that only an unselected preset names: the option under both profiles that use presets, and the
    // rule file's line where that file's allow lines count.
    val copilot = "api.githubcopilot.com"
    val byDefault = hostNotAllowed(copilot, session(selected = Vector("anthropic")))
    assert(byDefault.contains("relaunch with --egress-preset=github"), byDefault)
    val line = "add 'allow preset github' to .ko-agent-sandbox/egress/rule on the host"
    assert(byDefault.contains(line), byDefault)
    assert(!byDefault.contains("deny defaults"), byDefault)
    val byModel = hostNotAllowed(copilot, session("deny-unless-selected", Vector("anthropic")))
    assert(byModel.contains("relaunch with --egress-preset=github."), byModel)
    assert(!byModel.contains("allow preset"), byModel)
    assertEquals(authorize(copilot, 443, rulesetOf(preset = "anthropic,github")), copilot)
    assertEquals(
      authorize(copilot, 443, rulesetOf(preset = "anthropic", rule = "allow preset github")),
      copilot,
    )
    assertEquals(authorize(copilot, 443, rulesetOf(profile = "deny-unless-selected", preset = "github")), copilot)
    // Under deny-all the relaunch names the preset with a profile that ignores the file's `deny defaults`.
    val byDenyAll = hostNotAllowed(copilot, session("deny-all"))
    val relaunch = "a relaunch under deny-unless-selected with --egress-preset=github can allow it"
    assert(byDenyAll.contains(relaunch), byDenyAll)
    assertEquals(
      authorize(
        copilot, 443, rulesetOf(profile = "deny-unless-selected", preset = "github", rule = "deny defaults"),
      ),
      copilot,
    )
    // With `deny defaults` in the file, the option adds nothing, so the step names only the line.
    val byClearedDefaults = hostNotAllowed(copilot, session(clearsDefaults = true))
    assert(byClearedDefaults.contains(line), byClearedDefaults)
    assert(!byClearedDefaults.contains("relaunch with"), byClearedDefaults)
    intercept[Refusal](authorize(copilot, 443, rulesetOf(preset = "github", rule = "deny defaults")))
    assertEquals(authorize(copilot, 443, rulesetOf(rule = "deny defaults\nallow preset github")), copilot)
    // With the preset selected, the host is refused under the default profile only through `deny defaults`.
    val bySelectedPreset = hostNotAllowed(copilot, session(selected = Vector("github"), clearsDefaults = true))
    assert(bySelectedPreset.contains("`deny defaults`"), bySelectedPreset)

  test("a host command's refusals name its own rule file and never the session's settings"):
    import RefusalAdvice.{auditLog, hostNotAllowed, webSocketNotGranted}
    Vector("tracker.example", "github.com", "api.githubcopilot.com").foreach: host =>
      val advice = hostNotAllowed(host, SbtRules)
      val step = s"'allow https://$host/ read' in ${SbtRules.ruleFile} on the host, then relaunch."
      assert(advice.contains(step), advice)
      assert(!advice.contains(WorkspaceRuleFile) && !advice.contains("--egress"), advice)
    // A program's rule file accepts no WebSocket grant.
    val webSocket = webSocketNotGranted("github.com", "/x", SbtRules)
    assert(!webSocket.contains("allow https://") && webSocket.contains("outside the sandbox"), webSocket)
    // Only a proxy that outlives its command needs a new launch, after the end of the launch that started the proxy.
    assert(auditLog(SbtRules).endsWith("end that launch, then launch again."), auditLog(SbtRules))
    assert(auditLog(MvnRules).endsWith("then run the command again."), auditLog(MvnRules))
    assert(auditLog(session()).endsWith("then relaunch."), auditLog(session()))

  test("the WebSocket step is a line where the profile reads lines, else a relaunch with the line"):
    import RefusalAdvice.webSocketNotGranted
    val line = "allow https://api.anthropic.com/ws upgrade=websocket"
    val handshake =
      head(s"GET /ws HTTP/1.1\r\nHost: api.anthropic.com\r\nUpgrade: websocket\r\n$WebSocketKey\r\n")
    def request(profile: String, rule: String): Unit =
      val resolved = rulesetOf(profile = profile, preset = "anthropic", rule = rule)
      authorizeInspectedRequest(
        "api.anthropic.com", handshake, resolved.scopesOf("api.anthropic.com"), rules = resolved.sessionSettings,
      )
    val byDefault = intercept[Refusal](request(DefaultProfile, "")).advice
    assertEquals(byDefault, webSocketNotGranted("api.anthropic.com", "/ws", session()))
    assert(byDefault.contains(s"add '$line'"), byDefault)
    // The line does nothing under deny-unless-selected, so the step names the profile too.
    val bySelected = intercept[Refusal](request("deny-unless-selected", line)).advice
    assert(bySelected.contains(s"a relaunch under $DefaultProfile with '$line'"), bySelected)
    request(DefaultProfile, line)

  test("a refusal inside the tunnel has the reason and the step in a text/plain body, and no body for a HEAD"):
    val (client, server) = socketPair()
    respondInsideTls(
      server, "POST", 403, "Forbidden", "http_request_denied", "POST not granted", Some(RefusalAdvice.methodNotGranted),
    )
    server.close()
    val received = String(client.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
    client.close()

    val body = s"ko-agent-egress-proxy: POST not granted\n${RefusalAdvice.methodNotGranted}\n"
    assertEquals(
      received,
      "HTTP/1.1 403 Forbidden\r\n" +
        "Proxy-Status: ko-agent-egress-proxy; error=http_request_denied; details=\"POST not granted\"\r\n" +
        "Content-Type: text/plain; charset=utf-8\r\n" +
        s"Content-Length: ${body.getBytes(StandardCharsets.UTF_8).length}\r\nConnection: close\r\n\r\n" + body,
    )
    // A HEAD's answer is the same header section without the body (RFC 9110 §9.3.2).
    val (headClient, headServer) = socketPair()
    respondInsideTls(
      headServer, "HEAD", 403, "Forbidden", "http_request_denied", "path under no line",
      Some(RefusalAdvice.methodNotGranted),
    )
    headServer.close()
    val headReceived = String(headClient.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
    headClient.close()
    val headBody = s"ko-agent-egress-proxy: path under no line\n${RefusalAdvice.methodNotGranted}\n"
    assertEquals(
      headReceived,
      "HTTP/1.1 403 Forbidden\r\n" +
        "Proxy-Status: ko-agent-egress-proxy; error=http_request_denied; details=\"path under no line\"\r\n" +
        "Content-Type: text/plain; charset=utf-8\r\n" +
        s"Content-Length: ${headBody.getBytes(StandardCharsets.UTF_8).length}\r\nConnection: close\r\n\r\n",
    )
    // A 400 or 502 has no step to name, and keeps the one-line body.
    assertEquals(
      String(refusalBody("origin: certificate expired", None), StandardCharsets.UTF_8),
      "ko-agent-egress-proxy: origin: certificate expired\n",
    )

  test("a refused CONNECT is answered 403 with the same body, and the audit line has only the reason"):
    def exchange(request: String, run: Run = Run(defaultsRuleset, None, Direct)): (String, String) =
      val (client, server) = socketPair()
      val log = java.io.ByteArrayOutputStream()
      val saved = System.err
      System.setErr(java.io.PrintStream(log, true))
      try
        val handling = Thread.startVirtualThread(() => handle(server, run))
        client.getOutputStream.write(ascii(request))
        client.getOutputStream.flush()
        val received = String(client.getInputStream.readAllBytes(), StandardCharsets.UTF_8)
        handling.join()
        (received, String(log.toByteArray, StandardCharsets.UTF_8).trim)
      finally
        System.setErr(saved)
        client.close()

    val advice = RefusalAdvice.hostNotAllowed("tracker.example", session())
    val body = s"ko-agent-egress-proxy: host not allowed\n$advice\n"
    assertEquals(
      exchange("CONNECT tracker.example:443 HTTP/1.1\r\nHost: tracker.example:443\r\n\r\n"),
      (
        "HTTP/1.1 403 Forbidden\r\n" +
          "Proxy-Status: ko-agent-egress-proxy; error=http_request_denied; details=\"host not allowed\"\r\n" +
          "Content-Type: text/plain; charset=utf-8\r\n" +
          s"Content-Length: ${body.getBytes(StandardCharsets.UTF_8).length}\r\nConnection: close\r\n\r\n" + body,
        "deny tracker.example CONNECT host not allowed",
      ),
    )
    // Once a log line failed to be written, a host that the ruleset allows is refused like any other host, before
    // the proxy consults the ruleset and before it dials anything. The body has the reason.
    val unwritable = "audit log cannot be written: No space left on device"
    val unwritableStatus = s"Proxy-Status: ko-agent-egress-proxy; error=proxy_internal_error; details=\"$unwritable\""
    val unwritableBody = s"ko-agent-egress-proxy: $unwritable\n${RefusalAdvice.auditLog(session())}\n"
    val failed = Run(defaultsRuleset, None, Direct, () => Some(java.io.IOException("No space left on device")))
    for host <- Seq("github.com", "tracker.example") do
      assertEquals(
        exchange(s"CONNECT $host:443 HTTP/1.1\r\nHost: $host:443\r\n\r\n", failed),
        (
          s"HTTP/1.1 403 Forbidden\r\n$unwritableStatus\r\nContent-Type: text/plain; charset=utf-8\r\n" +
            s"Content-Length: ${unwritableBody.getBytes(StandardCharsets.UTF_8).length}\r\n" +
            "Connection: close\r\n\r\n" + unwritableBody,
          s"deny $host CONNECT $unwritable",
        ),
      )
    // A request that is no CONNECT gets the reason too: the run-on-host supervisor asks with such a request.
    assertEquals(
      exchange("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nMax-Forwards: 0\r\n\r\n", failed),
      (
        s"HTTP/1.1 403 Forbidden\r\n$unwritableStatus\r\nContent-Type: text/plain; charset=utf-8\r\n" +
          s"Content-Length: ${unwritableBody.getBytes(StandardCharsets.UTF_8).length}\r\n" +
          "Connection: close\r\n\r\n" + unwritableBody,
        "deny - - OPTIONS non-CONNECT request",
      ),
    )
    // With a working log, a malformed request is the client's defect and gets a 400 with no body.
    assertEquals(
      exchange("GET / HTTP/1.1\r\nHost: tracker.example\r\n\r\n"),
      (
        "HTTP/1.1 400 Bad Request\r\n" +
          "Proxy-Status: ko-agent-egress-proxy; error=http_request_error; details=\"GET non-CONNECT request\"\r\n" +
          "Content-Length: 0\r\nConnection: close\r\n\r\n",
        "deny - - GET non-CONNECT request",
      ),
    )

  test("Proxy-Status carries the error type and the reason as a Structured Fields String"):
    assertEquals(proxyStatus("connection_limit_reached", None), "ko-agent-egress-proxy; error=connection_limit_reached")
    // Only printable ASCII, with the quote and the backslash escaped: RFC 8941, 3.3.3.
    assertEquals(
      proxyStatus("dns_error", Some("resolution: \"caf\u00e9\\x\" \u540d")),
      "ko-agent-egress-proxy; error=dns_error; details=\"resolution: \\\"caf?\\\\x\\\" ?\"",
    )
    // The type is the most specific registered one that a refusal site can give, and http_request_denied otherwise.
    assertEquals(intercept[Refusal](authorize("github.com", 8443)).proxyError, "http_request_denied")
    assertEquals(
      intercept[Refusal](IPAddrHelper.requirePublic(Vector(InetAddress.getByName("10.0.0.5")))).proxyError,
      "destination_ip_prohibited",
    )
    assertEquals(originProxyError(javax.net.ssl.SSLHandshakeException("no_application_protocol")), "tls_protocol_error")
    val untrusted = javax.net.ssl.SSLHandshakeException("PKIX path building failed")
    untrusted.initCause(java.security.cert.CertificateException("expired"))
    assertEquals(originProxyError(untrusted), "tls_certificate_error")
    assertEquals(originProxyError(java.net.SocketTimeoutException("Read timed out")), "http_response_timeout")
    assertEquals(originProxyError(java.net.SocketException("Connection reset")), "connection_terminated")
    assertEquals(originProxyError(java.io.IOException("origin sent an invalid Content-Length")), "http_protocol_error")

  private def head(value: String): HttpRequestHead =
    HttpRequestHead.parse(ascii(value))

  /** RFC 6455's sample key, §1.3, and the accept it derives. */
  private lazy val WebSocketKey = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
  private lazy val WebSocketAccept = "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"

  private lazy val defaultsRuleset: ResolvedEgress =
    resolveRuleset(Some("deny-unless-allowed"), None, None)

  private lazy val builtinGitHosts: Set[String] =
    defaultsRuleset.inspectedScopes
      .collect { case (host, scopes) if scopes.get("/").exists(_("git-fetch")) => host }
      .toSet

  private def inspected(value: String): Unit =
    authorizeInspectedRequest("github.com", head(value), whole("read", "git-fetch"))

  /** A host with one root line with these grants: the scopes every `allow https://host/` line resolves to. */
  private def whole(grants: String*): Map[String, Set[String]] = Map("/" -> grants.toSet)

  /** One scope at a path, as an `allow https://host/path` line resolves to on a host with no other line. */
  private def under(path: String, grants: String*): Map[String, Set[String]] = Map(path -> grants.toSet)

  private def parseConnect(value: String): ConnectRequest =
    ConnectRequest.parse(ascii(value))

  private def authorize(host: String, port: Int, resolved: ResolvedEgress = defaultsRuleset): String =
    authorizeRequest(ConnectRequest(host, port), resolved, resolved.sessionSettings)

  private def session(
    profile: String = DefaultProfile, selected: Vector[String] = Vector.empty, clearsDefaults: Boolean = false,
  ): RuleSettings =
    RuleSettings.Session(profile, selected, clearsDefaults)

  private val SbtRules: RuleSettings.HostCommand =
    RuleSettings.HostCommand(".ko-agent-sandbox/run-on-host/sbt/egress/rule", perCommand = false)
  private val MvnRules: RuleSettings.HostCommand =
    RuleSettings.HostCommand(".ko-agent-sandbox/run-on-host/mvn/egress/rule", perCommand = true)

  private def clientHello(
    serverName: String,
    ech: Boolean = false,
    splitAt: Option[Int] = None,
    trailingInRecord: Array[Byte] = Array.emptyByteArray,
    leadingExtensions: Array[Byte] = Array.emptyByteArray,
  ): Array[Byte] =
    val echExtension =
      if ech then u16(0xfe0d) ++ u16(1) ++ Array[Byte](0)
      else Array.emptyByteArray

    clientHelloOf(leadingExtensions ++ serverNameExtension(serverName) ++ echExtension, splitAt, trailingInRecord)

  private def serverNameExtension(serverName: String): Array[Byte] =
    val sniBytes = ascii(serverName)

    val serverNameEntry =
      Array[Byte](0) ++ u16(sniBytes.length) ++ sniBytes

    val serverNameExtensionData =
      u16(serverNameEntry.length) ++ serverNameEntry

    u16(0x0000) ++
      u16(serverNameExtensionData.length) ++
      serverNameExtensionData

  private def clientHelloOf(
    extensions: Array[Byte],
    splitAt: Option[Int] = None,
    trailingInRecord: Array[Byte] = Array.emptyByteArray,
  ): Array[Byte] =
    val payload =
      u16(0x0303) ++                    // legacy_version
        Array.fill[Byte](32)(0x42) ++   // random
        Array[Byte](0) ++               // legacy_session_id
        u16(2) ++ u16(0x1301) ++        // one cipher suite
        Array[Byte](1, 0) ++             // compression_methods = { null }
        u16(extensions.length) ++
        extensions

    val handshake =
      Array[Byte](1) ++ u24(payload.length) ++ payload

    splitAt match
      case None => tlsRecord(handshake ++ trailingInRecord)
      case Some(index) =>
        require(index > 0 && index < handshake.length)
        tlsRecord(handshake.take(index)) ++
          tlsRecord(handshake.drop(index))

  private def tlsRecord(payload: Array[Byte]): Array[Byte] =
    Array[Byte](22, 3, 3) ++ u16(payload.length) ++ payload

  private def ascii(value: String): Array[Byte] =
    value.getBytes(StandardCharsets.US_ASCII)

  private def u16(value: Int): Array[Byte] =
    Array(
      ((value >>> 8) & 0xff).toByte,
      (value & 0xff).toByte,
    )

  private def u24(value: Int): Array[Byte] =
    Array(
      ((value >>> 16) & 0xff).toByte,
      ((value >>> 8) & 0xff).toByte,
      (value & 0xff).toByte,
    )
