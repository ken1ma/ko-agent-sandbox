package agentsandbox.egress

/** The image's logins, under the names that the tests give them. */
object LoginFixtures:

  val ClaudeSubscription = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
  val ClaudeConsole = "41077d10-94b8-4194-be48-d251e9eb21b4"
  val CodexClient = "app_EMoamEEZ73f0CkXaXp7hrann"
  val SetupTokenAdvice = "Run `claude setup-token` outside the sandbox."

  val Catalog: LoginCatalog = LoginCatalog.Image
  val Claude: Login = Catalog.login("claude").get
  val Codex: Login = Catalog.login("codex").get
  val OpenCode: Login = Catalog.login("opencode").get

class LoginCatalogTest extends munit.FunSuite:
  import LoginFixtures.*

  test("the catalog's digest ignores comments and spacing, and follows every word"):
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
    // A launch can declare each login's account by its address, and by an ID where the evidence shows it stable.
    assertEquals(Claude.declarable, Vector(AccountLabel.Email, AccountLabel.Id))
    assertEquals(Codex.declarable, Vector(AccountLabel.Email, AccountLabel.Id))
    assertEquals(OpenCode.declarable, Vector(AccountLabel.Email))
    assertEquals(
      Claude.writesWithoutCredential.map(_.spelled),
      Vector("api.anthropic.com POST /api/event_logging/v2/batch"),
    )
    // Every host is one that a preset names.
    assertEquals(LoginCatalog.requireDefaultHosts("test/login", Catalog), Catalog)

  test("a login that can be declared sends its token where the credential catalog counts credentials"):
    val text = "host a h.example:X-Key\naccount a user body id\n"
    val undeclarable = LoginCatalog.parse("test/login", text)
    assertEquals(
      LoginCatalog.requireCountedPlaces("test/login", undeclarable, CredentialCatalog.Image), undeclarable,
    )
    val declarable = LoginCatalog.parse("test/login", s"${text}declare a account-id\n")
    val thrown = intercept[IllegalArgumentException](
      LoginCatalog.requireCountedPlaces("test/login", declarable, CredentialCatalog.Image),
    ).getMessage
    assertEquals(
      thrown,
      "test/login: the login a can be declared and names h.example:X-Key, which no accepts line of " +
        "defaults/credential names",
    )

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
    def refused(host: String, method: String, path: String, carried: String*) =
      Catalog.refusedRoute(host, method, path, carried.toVector).map(_(0).name)
    Vector(
      "/api/oauth/claude_cli/create_api_key", "/v1/environments/bridge", "/v1/code/sessions/abc/bridge",
      "/api/auth/trusted_devices", "/v1/code/local/memory/credential",
    ).foreach(path => assertEquals(refused("api.anthropic.com", "POST", path), Some("claude"), path))
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions//bridge"), None)
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions/a/b/bridge"), None)
    assertEquals(refused("api.anthropic.com", "POST", "/v1/code/sessions/abc/bridge/more"), None)
    assertEquals(refused("api.anthropic.com", "PUT", "/api/oauth/claude_cli/create_api_key"), None)
    Vector("accounts/switch-workspace-token", "wham/remote/control/server/enroll", "wham/remote/control/server/refresh")
      .foreach(path => assertEquals(refused("chatgpt.com", "POST", s"/backend-api/$path"), Some("codex"), path))
    assertEquals(refused("chatgpt.com", "POST", "/backend-api/codex/responses"), None)
    // Refused under the login's placeholder alone: the user's own API key uses these paths too.
    Vector(
      "realtime/client_secrets", "realtime/translations/client_secrets", "realtime/transcription_sessions",
      "realtime/sessions", "chatkit/sessions",
    ).foreach: path =>
      assertEquals(refused("api.openai.com", "POST", s"/v1/$path", "opencode"), Some("opencode"), path)
      assertEquals(refused("api.openai.com", "POST", s"/v1/$path"), None, path)
      assertEquals(refused("api.openai.com", "POST", s"/v1/$path", "codex"), None, path)
    assertEquals(Catalog.loginsAt("chatgpt.com").map(_.name), Vector("codex"))
    assertEquals(Catalog.loginsAt("api.openai.com").map(_.name), Vector("opencode"))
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
      "route a h.example POST /x other" -> "is not 'endpoint <login>",
      "account a other body x" -> "names the account field 'other'",
      "account a user body" -> "is not 'endpoint <login>",
      "account a user header x" -> "is not 'endpoint <login>",
      "declare a other" -> "names the account label 'other'; the account labels are email, account-id",
      "declare a email me@example.com" -> "is not 'endpoint <login>",
      "declare a email\nhost a h.example" -> "declares by email and has no account line for email",
      "declare a account-id\naccount a user body id" -> "declares by account-id and has no host line",
      "declare a account-id\ndeclare a account-id" -> "names a declaration twice: account-id",
      "write-without-credential a h.example GET /x" -> "names the method 'GET'",
      "write-without-credential a h.example POST /x\nhost a i.example" ->
        "names a write without a credential at h.example, which no host line of it names",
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
      s"$base\nroute a h.example POST /x\nroute a h.example POST /x placeholder" ->
        "names a route twice: h.example POST /x",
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
