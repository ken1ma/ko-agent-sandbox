// The catalog of preset credentials, defaults/credential (doc/plan-preset-credential-proxy.md, "The catalog").

package agentsandbox.egress

class CredentialCatalogTest extends munit.FunSuite:

  private val TestFile = "test/credential"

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

  test("an entry gathers its lines wherever they stand, comments and blank lines aside"):
    val text =
      """# a comment
        |credential K@anthropic api.anthropic.com:x-api-key  # trailing comment
        |
        |credential T@github api.github.com
        |placeholder-prefix K@anthropic sk-ant-
        |credential K@anthropic API.Anthropic.COM
        |""".stripMargin
    val entries = CredentialCatalog.parse(TestFile, text)
    assertEquals(entries.map(_.spelled), Vector("K@anthropic", "T@github"))
    assertEquals(targetsOf(entries(0)), Vector("api.anthropic.com:x-api-key", "api.anthropic.com:Authorization"))
    assertEquals(entries.map(_.placeholderPrefix), Vector("sk-ant-", ""))
    assertEquals(entries(0).hosts, Vector("api.anthropic.com"))

  test("a host of defaults/host serves an entry of any preset"):
    val entries = CredentialCatalog.parse(TestFile, "credential T@anthropic api.github.com")
    assertEquals(entries.map(targetsOf), Vector(Vector("api.github.com:Authorization")))

  test("the digest line names the entries, their targets and prefixes, and no comment"):
    def digest(text: String) = CredentialCatalog.digestLine(CredentialCatalog.parse(TestFile, text))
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
    )
    changed.foreach(text => assertNotEquals(digest(text), base, text))
    assertEquals(CredentialCatalog.DigestLine, CredentialCatalog.digestLine(CredentialCatalog.Entries))

  test("each refusal of a malformed catalog names the file, the line and what is wrong"):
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
        ("'credential K@anthropic' is not 'credential <name>@<preset> <host>[:<header>|?<param>]' or " +
          "'placeholder-prefix <name>@<preset> <prefix>'"),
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
    )
    cases.foreach: (text, expected) =>
      val refusal = intercept[IllegalArgumentException](CredentialCatalog.parse(TestFile, text))
      assertEquals(refusal.getMessage, s"$TestFile: $expected", text)
