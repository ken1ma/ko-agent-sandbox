package agentsandbox.egress

/** A catalog of the tests' own, with the endpoints, client IDs and fields that the evidence files record for Claude
  * Code, Codex and OpenCode. Its Claude Code login is the image's, which a test keeps equal; the image names no other
  * login yet. */
object LoginFixtures:

  val ClaudeSubscription = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
  val ClaudeConsole = "41077d10-94b8-4194-be48-d251e9eb21b4"
  val CodexClient = "app_EMoamEEZ73f0CkXaXp7hrann"
  val SetupTokenAdvice = "Run `claude setup-token` outside the sandbox."

  val Text: String =
    s"""endpoint claude token platform.claude.com /v1/oauth/token
       |endpoint claude token api.anthropic.com /v1/oauth/token
       |endpoint claude revoke platform.claude.com /v1/oauth/token/revoke
       |endpoint claude revoke api.anthropic.com /v1/oauth/token/revoke
       |prefix claude platform.claude.com /v1/oauth/
       |prefix claude api.anthropic.com /v1/oauth/
       |client claude $ClaudeSubscription
       |client claude $ClaudeConsole
       |grant claude authorization_code sign-in
       |grant claude refresh_token refresh
       |refuse claude authorization_code expires_in $SetupTokenAdvice
       |token claude access access_token opaque sk-ant-oat01-
       |token claude refresh refresh_token opaque
       |host claude api.anthropic.com
       |route claude api.anthropic.com POST /api/oauth/claude_cli/create_api_key
       |route claude api.anthropic.com POST /v1/environments/bridge
       |route claude api.anthropic.com POST /v1/code/sessions/*/bridge
       |route claude api.anthropic.com POST /api/auth/trusted_devices
       |route claude api.anthropic.com POST /v1/code/local/memory/credential
       |account claude user body account uuid
       |account claude organization body organization uuid
       |account claude workspace body workspace id
       |account claude scope body scope
       |account claude email body account email_address
       |account claude organization-name body organization name
       |account claude workspace-name body workspace name
       |
       |endpoint codex token auth.openai.com /oauth/token
       |endpoint codex revoke auth.openai.com /oauth/revoke
       |prefix codex auth.openai.com /oauth/
       |prefix codex auth.openai.com /api/accounts/deviceauth/
       |client codex $CodexClient
       |grant codex authorization_code sign-in
       |grant codex refresh_token refresh
       |token codex access access_token jwt
       |token codex refresh refresh_token opaque
       |token codex id id_token jwt
       |echo codex token
       |host codex chatgpt.com
       |route codex chatgpt.com POST /backend-api/accounts/switch-workspace-token
       |account codex user claim id_token sub
       |account codex workspace claim id_token https://api.openai.com/auth chatgpt_account_id
       |account codex scope body scope
       |account codex email claim id_token email
       |account codex email-verified claim id_token email_verified
       |
       |endpoint opencode token auth.openai.com /api/accounts/oauth/token
       |endpoint opencode revoke auth.openai.com /api/accounts/oauth/revoke
       |prefix opencode auth.openai.com /api/accounts/oauth/
       |grant opencode authorization_code sign-in
       |grant opencode refresh_token refresh
       |token opencode access access_token jwt
       |token opencode refresh refresh_token opaque
       |token opencode id id_token jwt
       |pass opencode authorization_code id_token
       |host opencode api.openai.com
       |account opencode user claim id_token sub
       |account opencode scope body scope
       |account opencode email claim id_token email
       |account opencode email-verified claim id_token email_verified
       |""".stripMargin

  val Catalog: LoginCatalog = LoginCatalog.parse("test/login", Text)
  val Claude: Login = Catalog.login("claude").get
  val Codex: Login = Catalog.login("codex").get
  val OpenCode: Login = Catalog.login("opencode").get

class LoginCatalogTest extends munit.FunSuite:
  import LoginFixtures.*

  test("the image's catalog names Claude Code's login, as the tests' catalog has it"):
    assertEquals(LoginCatalog.Image.logins, Vector(Claude))
    // The digest ignores comments and spacing, and follows every word.
    val text = RulesetHelper.defaultText(LoginCatalog.File)
    assertEquals(LoginCatalog.digestLine(text), LoginCatalog.DigestLine)
    assertEquals(LoginCatalog.digestLine(s"# a comment\n${text.replace(" ", "  ")}"), LoginCatalog.DigestLine)
    assertNotEquals(LoginCatalog.digestLine(text.replace("sk-ant-oat01-", "sk-ant-oat02-")), LoginCatalog.DigestLine)

  test("a login is every line that names it"):
    assertEquals(Catalog.logins.map(_.name), Vector("claude", "codex", "opencode"))
    assertEquals(Claude.endpoints.map(endpoint => (endpoint.kind, endpoint.host)), Vector(
      EndpointKind.Token -> "platform.claude.com", EndpointKind.Token -> "api.anthropic.com",
      EndpointKind.Revoke -> "platform.claude.com", EndpointKind.Revoke -> "api.anthropic.com",
    ))
    assertEquals(Claude.clientIds, Vector(ClaudeSubscription, ClaudeConsole))
    assertEquals(Claude.grant("authorization_code"), Some(GrantKind.SignIn))
    assertEquals(Claude.grant("refresh_token"), Some(GrantKind.Refresh))
    assertEquals(Claude.grant("urn:ietf:params:oauth:grant-type:token-exchange"), None)
    assertEquals(Claude.refusals, Vector(RequestRefusal("authorization_code", "expires_in", SetupTokenAdvice)))
    assertEquals(Claude.token(TokenKind.Access), Some(
      LoginToken(TokenKind.Access, "access_token", TokenShape.Opaque, "sk-ant-oat01-"),
    ))
    assertEquals(Claude.token(TokenKind.Id), None)
    assertEquals(Claude.locator(AccountField.Email), Some(FieldLocator(None, Vector("account", "email_address"))))
    assertEquals(Codex.echo, Some("token"))
    assertEquals(Codex.locator(AccountField.Workspace), Some(
      FieldLocator(Some("id_token"), Vector("https://api.openai.com/auth", "chatgpt_account_id")),
    ))
    assertEquals(Codex.apiHosts.map(_.spelled), Vector("chatgpt.com:Authorization"))
    assertEquals(OpenCode.clientIds, Vector.empty)
    assertEquals(OpenCode.passes, Vector("authorization_code" -> "id_token"))
    // Every host is one that a preset names.
    assertEquals(LoginCatalog.requireDefaultHosts("test/login", Catalog), Catalog)

  test("a write selects the login of its endpoint, its checked prefix, and a refused route"):
    assertEquals(
      Catalog.endpointAt("api.anthropic.com", "/v1/oauth/token").map((login, kind) => (login.name, kind)),
      Some("claude" -> EndpointKind.Token),
    )
    assertEquals(
      Catalog.endpointAt("auth.openai.com", "/api/accounts/oauth/revoke").map((login, kind) => (login.name, kind)),
      Some("opencode" -> EndpointKind.Revoke),
    )
    // Codex's device poll is no token endpoint: it answers with an authorization code.
    assertEquals(Catalog.endpointAt("auth.openai.com", "/api/accounts/deviceauth/token"), None)
    assertEquals(Catalog.endpointAt("auth.openai.com", "/oauth/token/"), None)
    assertEquals(Catalog.endpointAt("chatgpt.com", "/oauth/token"), None)
    assert(Catalog.checks("auth.openai.com", "/api/accounts/deviceauth/token"))
    assert(Catalog.checks("api.anthropic.com", "/v1/oauth/anything/below"))
    assert(!Catalog.checks("api.anthropic.com", "/v1/messages"))
    assert(!Catalog.checks("api.anthropic.com", "/v1/oauth"))
    assert(!Catalog.checks("chatgpt.com", "/oauth/token"))
    def refused(host: String, method: String, path: String) = Catalog.refusedRoute(host, method, path).map(_(0).name)
    assertEquals(refused("api.anthropic.com", "POST", "/api/oauth/claude_cli/create_api_key"), Some("claude"))
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions/abc/bridge"), Some("claude"))
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions//bridge"), None)
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions/a/b/bridge"), None)
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions/abc/bridge/more"), None)
    assertEquals(refused("api.anthropic.com", "PUT", "/api/oauth/claude_cli/create_api_key"), None)
    assertEquals(refused("chatgpt.com", "POST", "/backend-api/accounts/switch-workspace-token"), Some("codex"))
    assertEquals(Catalog.loginsAt("chatgpt.com").map(_.name), Vector("codex"))
    assertEquals(Catalog.loginsAt("auth.openai.com"), Vector.empty)

  test("a malformed catalog is refused, naming the file and the line or the login"):
    val token = "endpoint a token a.example /t\nprefix a a.example /\n"
    val base =
      "endpoint a token h.example /o/token\nprefix a h.example /o/\ngrant a authorization_code sign-in\n" +
        "token a access access_token opaque\ntoken a refresh refresh_token opaque\n"
    Vector(
      "endpoint" -> "is not 'endpoint <login>",
      "endpoint A token h.example /t" -> "names the login 'A'",
      "endpoint all token h.example /t" -> "names the login 'all', which --reset-login=all reserves",
      "endpoint a other h.example /t" -> "names the endpoint kind 'other'; the endpoint kinds are token, revoke",
      "endpoint a token H.example /t" -> "names H.example, which is not written as h.example",
      "endpoint a token h.example /t?x" -> "names a path that is not an absolute path without a query or %",
      "endpoint a token h.example /a/../t" -> "names a path with a dot segment",
      token -> "'prefix a a.example /' names a prefix that is not a tree below the root",
      "prefix a h.example /o" -> "names a prefix that is not a tree below the root",
      "grant a authorization_code other" -> "names the grant kind 'other'",
      "refuse a authorization_code expires_in" -> "is not 'endpoint <login>",
      "token a access access_token other" -> "names the token shape 'other'",
      "token a other access_token opaque" -> "names the token kind 'other'",
      "token a access access_token opaque sk/" -> "names a prefix outside letters, digits and -._~",
      "token a access access_token jwt sk-" -> "gives a JWT a prefix",
      "token a access access_token opaque a b" -> "is not 'endpoint <login>",
      "host a h.example/path/" -> "names a path; a login's host is an exact host",
      "host a 10.0.0.1" -> "names a host that --egress-cred refuses",
      "route a h.example GET /x" -> "names the method 'GET'",
      "account a other body x" -> "names the account field 'other'",
      "account a user body" -> "is not 'endpoint <login>",
      "account a user header x" -> "is not 'endpoint <login>",
      "endpoint a token h.example /t" -> "the login a has the endpoint h.example /t under none of its prefixes",
      "endpoint a token h.example /o/t\nprefix a h.example /o/" -> "has a token endpoint and no sign-in grant",
      "endpoint a token h.example /o/t\nprefix a h.example /o/\ngrant a g sign-in" ->
        "has a token endpoint and no access token",
      s"$base\ngrant a authorization_code refresh" -> "names a grant type twice: authorization_code",
      s"$base\ntoken a id access_token jwt" -> "names a token's field twice",
      s"$base\ntoken a id Access_Token jwt" -> "names a token's field twice",
      s"$base\ntoken a access other opaque" -> "names a token twice: access",
      s"$base\necho a token" -> "has an echo line and no revoke endpoint",
      s"$base\npass a other id_token" -> "passes a field for other, which is no grant of it",
      s"$base\npass a authorization_code access_token" -> "passes access_token, which is not its ID token's field",
      s"$base\nrefuse a other field Do it." -> "refuses a request of other, which is no grant of it",
      s"$base\naccount a user claim access_token sub" ->
        "reads user from the claims of access_token, which is no JWT token of it",
      s"$base\naccount a user body a\naccount a user body b" -> "names an account field twice: user",
      s"$base\naccount a email-verified body v" -> "declares email-verified and no email",
      s"$base\nclient a c\nclient a c" -> "names a client ID twice: c",
      s"$base\n${base.replace(" a ", " b ")}" -> "the logins a and b both name the endpoint h.example /o/token",
    ).foreach: (text, problem) =>
      val refusal = intercept[IllegalArgumentException](LoginCatalog.parse("test/login", text)).getMessage
      assert(refusal.startsWith("test/login: ") && refusal.contains(problem), s"$text: $refusal")
    // A test's catalog names hosts of its own, and the image's does not.
    val own = LoginCatalog.parse("test/login", base)
    assert(
      intercept[IllegalArgumentException](LoginCatalog.requireDefaultHosts("test/login", own)).getMessage
        .contains("the login a names h.example, which neither a preset nor defaults/host names"),
    )
