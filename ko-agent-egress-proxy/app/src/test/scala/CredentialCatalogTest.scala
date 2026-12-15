// The catalog of preset credentials, defaults/credential (doc/plan-preset-credential-proxy.md, "The catalog").

package agentsandbox.egress

class CredentialCatalogTest extends munit.FunSuite:

  private val TestFile = "test/credential"

  /** A catalog of `text` with an `accepts` line for each place that its credential lines name. */
  private def parsedWithForms(text: String): Catalog =
    val forms = text.linesIterator.map(_.takeWhile(_ != '#').trim.split(" +")).collect:
      case Array("credential", _, target) => s"accepts $target"
    CredentialCatalog.parse(TestFile, (text +: forms.toVector.distinct).mkString("\n"))

  private def targetsOf(entry: PresetCredential): Vector[String] =
    entry.targets.map(binding => s"${binding.host}${binding.place.spelled}")

  test("the image's catalog holds each first entry with its targets and placeholder prefix"):
    val entries = CredentialCatalog.Entries.map(entry => (entry.spelled, targetsOf(entry), entry.placeholderPrefix))
    assertEquals(
      entries,
      Vector(
        ("ANTHROPIC_API_KEY@anthropic", Vector("api.anthropic.com:x-api-key", "api.anthropic.com:Authorization"), ""),
        ("CLAUDE_CODE_OAUTH_TOKEN@anthropic", Vector("api.anthropic.com:Authorization"), ""),
        ("CODEX_API_KEY@openai", Vector("api.openai.com:Authorization", "chatgpt.com:Authorization"), ""),
        ("CODEX_ACCESS_TOKEN@openai", Vector("chatgpt.com:Authorization", "auth.openai.com:Authorization"), "at-"),
        (
          "COPILOT_GITHUB_TOKEN@github",
          Vector(
            "api.githubcopilot.com", "api.individual.githubcopilot.com", "api.business.githubcopilot.com",
            "api.enterprise.githubcopilot.com", "api.github.com",
          ).map(_ + ":Authorization"),
          "",
        ),
        ("GH_TOKEN@github", Vector("api.github.com:Authorization", "github.com:Authorization"), ""),
      ),
    )
    assertEquals(CredentialCatalog.entry("GH_TOKEN@github").map(_.hosts), Some(Vector("api.github.com", "github.com")))
    assertEquals(CredentialCatalog.entry("GH_TOKEN@openai"), None)
    val writes = CredentialCatalog.Entries.map(entry => entry.spelled -> entry.writesWithoutCredential.map(_.spelled))
    assertEquals(
      writes.filter(_(1).nonEmpty),
      Vector(
        "ANTHROPIC_API_KEY@anthropic" -> Vector("api.anthropic.com POST /api/event_logging/v2/batch"),
        "CLAUDE_CODE_OAUTH_TOKEN@anthropic" -> Vector("api.anthropic.com POST /api/event_logging/v2/batch"),
      ),
    )
    assertEquals(
      CredentialCatalog.Image.formsAt("api.anthropic.com").map(_.shown), Vector("x-api-key", "Authorization"),
    )
    assertEquals(
      CredentialCatalog.Image.signInsAt("github.com").map(_.spelled),
      Vector("github.com POST /login/device/code", "github.com POST /login/oauth/access_token"),
    )

  /** The image's catalog's credential-locked hosts under the defaults of `presets`, with `ruleText` as the
    * workspace's file. */
  private def lockedUnder(presets: String, ruleText: String = ""): Vector[String] =
    val resolved = RulesetHelper.resolveRuleset(None, Some(presets), Some(ruleText))
    CredentialCatalog.Image.credentialLocked(resolved.scopesOf)

  test("under the defaults, a host is credential-locked where its preset grants writes beyond the sign-ins"):
    assertEquals(
      lockedUnder("anthropic,openai,github"),
      Vector(
        "api.anthropic.com", "api.openai.com", "chatgpt.com", "auth.openai.com", "api.githubcopilot.com",
        "api.individual.githubcopilot.com", "api.business.githubcopilot.com", "api.enterprise.githubcopilot.com",
      ),
    )

  test("a workspace's write grant at an entry's host locks it, and a grant of the sign-in requests alone does not"):
    val github = Vector(
      "allow https://api.github.com/ method=POST" -> Vector("api.github.com"),
      "allow https://api.github.com/gists upgrade=websocket" -> Vector("api.github.com"),
      "allow https://github.com/ method=POST" -> Vector("github.com"),
      "allow https://github.com/login/device/code method=DELETE" -> Vector("github.com"),
      "allow https://github.com/login/device/code upgrade=websocket" -> Vector("github.com"),
      "allow https://github.com/login/ method=POST" -> Vector("github.com"),
      "allow https://github.com/login/device/code method=POST" -> Vector(),
      "allow https://github.com/ read git-fetch" -> Vector(),
    )
    github.foreach: (line, expected) =>
      val locked = lockedUnder("github", line).filter(host => host == "github.com" || host == "api.github.com")
      assertEquals(locked, expected, line)

  test("a write grant at a tree locks the host, even where a sign-in request's path is spelled as the tree"):
    val catalog = CredentialCatalog.parse(
      TestFile,
      "credential T@github github.com\naccepts github.com\nsign-in github.com POST /login/\n" +
        "sign-in github.com POST /login/device/code",
    )
    val cases = Vector(
      Map("/login/" -> Set("POST")) -> Vector("github.com"),
      Map("/" -> Set("read", "POST")) -> Vector("github.com"),
      Map("/login/device/code" -> Set("POST"), "/" -> Set("read")) -> Vector(),
    )
    cases.foreach((scopes, expected) => assertEquals(catalog.credentialLocked(_ => scopes), expected, scopes.toString))

  test("an entry gathers its lines wherever they stand, comments and blank lines aside"):
    val text =
      """# a comment
        |credential K@anthropic api.anthropic.com:x-api-key  # trailing comment
        |
        |credential T@github api.github.com
        |placeholder-prefix K@anthropic sk-ant-
        |credential K@anthropic API.Anthropic.COM
        |""".stripMargin
    val entries = parsedWithForms(text).entries
    assertEquals(entries.map(_.spelled), Vector("K@anthropic", "T@github"))
    assertEquals(targetsOf(entries(0)), Vector("api.anthropic.com:x-api-key", "api.anthropic.com:Authorization"))
    assertEquals(entries.map(_.placeholderPrefix), Vector("sk-ant-", ""))
    assertEquals(entries(0).hosts, Vector("api.anthropic.com"))

  test("a host of defaults/host serves an entry of any preset"):
    val entries = parsedWithForms("credential T@anthropic api.github.com").entries
    assertEquals(entries.map(targetsOf), Vector(Vector("api.github.com:Authorization")))

  test("the digest line names the entries, their targets and prefixes, and no comment"):
    val forms = "\naccepts api.anthropic.com:x-api-key\naccepts api.anthropic.com"
    def digest(text: String) = CredentialCatalog.digestLine(CredentialCatalog.parse(TestFile, text + forms))
    val base = digest("credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com")
    assert(base.matches(s"${CredentialCatalog.DigestLineHead}[0-9a-f]{64}"), base)
    val commented = "# why\ncredential K@anthropic api.anthropic.com:x-api-key # one\n" +
      "credential K@anthropic api.anthropic.com"
    assertEquals(digest(commented), base)
    val changed = Vector(
      "credential K@anthropic api.anthropic.com:x-api-key",
      "credential K@anthropic api.anthropic.com\ncredential K@anthropic api.anthropic.com:x-api-key",
      "credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com\n" +
        "placeholder-prefix K@anthropic sk-",
      "credential L@anthropic api.anthropic.com:x-api-key\ncredential L@anthropic api.anthropic.com",
      "credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com\n" +
        "write-without-credential K@anthropic api.anthropic.com POST /a",
      "credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com\n" +
        "sign-in api.anthropic.com POST /a",
      "credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com\n" +
        "accepts api.anthropic.com?key",
    )
    changed.foreach(text => assertNotEquals(digest(text), base, text))
    assertEquals(CredentialCatalog.DigestLine, CredentialCatalog.digestLine(CredentialCatalog.Image))

  test("each refusal of a malformed catalog names the file, the line and what is wrong"):
    val key = "credential K@anthropic api.anthropic.com"
    val cases = Vector(
      "credential K@anthropic api.openai.com" ->
        ("'credential K@anthropic api.openai.com' names api.openai.com, which neither preset anthropic nor " +
          "defaults/host names"),
      "credential K@anthropic api.anthropic.com/v1/" ->
        "'credential K@anthropic api.anthropic.com/v1/' names a path; a target names an exact host",
      "credential K@anthropic api.anthropic.com:Host" ->
        ("'credential K@anthropic api.anthropic.com:Host' names a target that --egress-cred refuses: the proxy " +
          "reads or removes Host; bind the header the service authenticates with"),
      "credential K@nowhere api.anthropic.com" ->
        ("'credential K@nowhere api.anthropic.com' names the preset 'nowhere'; the presets are anthropic, aws, " +
          "github, google, openai"),
      "credential 1K@anthropic api.anthropic.com" ->
        ("'credential 1K@anthropic api.anthropic.com' names '1K', which is not an environment variable name: a " +
          "letter or _, then letters, digits and _"),
      "credential K api.anthropic.com" -> "'credential K api.anthropic.com' names 'K', which is not <name>@<preset>",
      "credential K@anthropic" ->
        ("'credential K@anthropic' is not 'credential <name>@<preset> <host>[:<header>|?<param>]', " +
          "'placeholder-prefix <name>@<preset> <prefix>', " +
          "'write-without-credential <name>@<preset> <host> <method> <path>', " +
          "'accepts <host>[:<header>|?<param>]' or 'sign-in <host> <method> <path>'"),
      "credential K@anthropic api.anthropic.com\ncredential K@anthropic api.anthropic.com:authorization" ->
        "'credential K@anthropic api.anthropic.com:authorization' repeats a target of the entry",
      "credential K@anthropic api.anthropic.com:x-api-key\ncredential K@anthropic api.anthropic.com:X-Api-Key" ->
        "'credential K@anthropic api.anthropic.com:X-Api-Key' repeats a target of the entry",
      "credential K@anthropic api.anthropic.com\nplaceholder-prefix K@anthropic sk/" ->
        "'placeholder-prefix K@anthropic sk/' names a prefix outside letters, digits and -._~",
      Vector("credential K@anthropic api.anthropic.com", "placeholder-prefix K@anthropic a-",
        "placeholder-prefix K@anthropic b-").mkString("\n") ->
        "'placeholder-prefix K@anthropic b-' gives the entry a second prefix",
      "placeholder-prefix K@anthropic a-" ->
        "'placeholder-prefix K@anthropic a-' names an entry without a credential line",
      "write-without-credential K@anthropic api.anthropic.com POST /a" ->
        "'write-without-credential K@anthropic api.anthropic.com POST /a' names an entry without a credential line",
      "credential K@anthropic api.anthropic.com" ->
        ("'credential K@anthropic api.anthropic.com' substitutes in a place that no accepts line names; add " +
          "'accepts api.anthropic.com:Authorization'"),
      s"$key\naccepts api.anthropic.com:x-api-key" ->
        ("'credential K@anthropic api.anthropic.com' substitutes in a place that no accepts line names; add " +
          "'accepts api.anthropic.com:Authorization'"),
      s"$key\naccepts api.github.com" ->
        "'accepts api.github.com' names api.github.com, which no credential line names",
      s"$key\nsign-in api.github.com POST /a" ->
        "'sign-in api.github.com POST /a' names api.github.com, which no credential line names",
      s"$key\naccepts api.anthropic.com:X-Api-Key\naccepts api.anthropic.com:x-api-key" ->
        "'accepts api.anthropic.com:x-api-key' repeats a form of the host",
      s"$key\naccepts api.anthropic.com/v1/" ->
        "'accepts api.anthropic.com/v1/' names a path; a form names an exact host",
      s"$key\naccepts api.anthropic.com:Host" ->
        ("'accepts api.anthropic.com:Host' names a form that --egress-cred refuses: the proxy reads or removes Host; " +
          "bind the header the service authenticates with"),
      s"$key\nsign-in api.anthropic.com POST /a\nsign-in api.anthropic.com POST /a" ->
        "'sign-in api.anthropic.com POST /a' repeats a sign-in request",
      s"$key\nsign-in api.anthropic.com GET /a" ->
        "'sign-in api.anthropic.com GET /a' names the method 'GET'; the methods are POST, PUT, PATCH, DELETE",
      s"$key\nsign-in api.anthropic.com POST a" ->
        "'sign-in api.anthropic.com POST a' names a path that is not an absolute path without a query or %",
      s"$key\nsign-in api.anthropic.com POST /a?b" ->
        "'sign-in api.anthropic.com POST /a?b' names a path that is not an absolute path without a query or %",
      s"$key\nsign-in api.anthropic.com POST /a%C3%A9" ->
        "'sign-in api.anthropic.com POST /a%C3%A9' names a path that is not an absolute path without a query or %",
      s"$key\nsign-in api.anthropic.com POST /a//b" ->
        "'sign-in api.anthropic.com POST /a//b' names a path with an empty segment",
      s"$key\nsign-in API.anthropic.com POST /a" ->
        "'sign-in API.anthropic.com POST /a' names API.anthropic.com, which is not written as api.anthropic.com",
      s"$key\nwrite-without-credential K@anthropic api.github.com POST /a" ->
        ("'write-without-credential K@anthropic api.github.com POST /a' names api.github.com, which is not a host " +
          "of K@anthropic"),
      s"$key\nwrite-without-credential K@anthropic api.anthropic.com POST /a\n" +
        "write-without-credential K@anthropic api.anthropic.com POST /a" ->
        "'write-without-credential K@anthropic api.anthropic.com POST /a' repeats a write of the entry",
    )
    cases.foreach: (text, expected) =>
      val refusal = intercept[IllegalArgumentException](CredentialCatalog.parse(TestFile, text))
      assertEquals(refusal.getMessage, s"$TestFile: $expected", text)
