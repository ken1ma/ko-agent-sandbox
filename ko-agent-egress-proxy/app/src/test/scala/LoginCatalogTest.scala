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

  test("a stored login is reachable at an API host or a token endpoint, and a new login needs the token exchange"):
    def resolved(preset: String, rule: String) = RulesetHelper.resolveRuleset(
      Some("deny-unless-allowed"), Option(preset).filter(_.nonEmpty), Option(rule).filter(_.nonEmpty),
    )
    /** The names of the logins that the rules let a session use, then of those that they let it log in to. */
    def reaches(preset: String = "", rule: String = "") =
      val scopesOf = resolved(preset, rule).scopesOf
      def named(reaches: Login => Boolean) = Catalog.logins.filter(reaches).map(_.name)
      (named(_.reachableIn(scopesOf)), named(_.exchangesIn(scopesOf)))
    // Without a preset, the default catalog inspects platform.claude.com for its documentation, which serves no request
    // of the login.
    assert(resolved("", "").inspected("platform.claude.com"))
    assertEquals(reaches(), (Vector.empty, Vector.empty))
    assertEquals(reaches("anthropic"), (Vector("claude"), Vector("claude")))
    assertEquals(reaches("openai"), (Vector("codex", "opencode"), Vector("codex", "opencode")))
    // Without auth.openai.com, which has both token endpoints, the API hosts serve a stored login and no new one.
    assertEquals(reaches("openai", "deny https://auth.openai.com/"), (Vector("codex", "opencode"), Vector.empty))
    // A token exchange needs a write at the endpoint's path: a read there serves neither.
    assertEquals(reaches(rule = "allow https://platform.claude.com/v1/oauth/ read"), (Vector.empty, Vector.empty))
    val exchange = "allow https://platform.claude.com/v1/oauth/ method=POST"
    assertEquals(reaches(rule = exchange), (Vector("claude"), Vector("claude")))
    // Without the API host, the token exchange at platform.claude.com keeps both.
    assertEquals(reaches("anthropic", "deny https://api.anthropic.com/"), (Vector("claude"), Vector("claude")))
    val lines = LoginCatalog.reachabilityLines(resolved("openai", "deny https://auth.openai.com/").scopesOf)
    assertEquals(
      lines,
      Vector(s"${LoginCatalog.ReachableLineHead}codex opencode", LoginCatalog.ExchangingLineHead),
    )
    val dryRun = ("allow https://a.example/ read" +: lines).mkString("\n")
    assertEquals(LoginCatalog.loginsOf(dryRun, LoginCatalog.ReachableLineHead), Some(Vector(Codex, OpenCode)))
    assertEquals(LoginCatalog.loginsOf(dryRun, LoginCatalog.ExchangingLineHead), Some(Vector.empty))
    assertEquals(LoginCatalog.loginsOf("allow https://a.example/ read", LoginCatalog.ReachableLineHead), None)

  test("a login is every line that names it"):
    assertEquals(Catalog.logins.map(_.name), Vector("claude", "codex", "opencode"))
    assertEquals(Claude.endpoints.map(endpoint => (endpoint.kind, endpoint.host)), Vector(
      EndpointKind.Token -> "platform.claude.com", EndpointKind.Token -> "api.anthropic.com",
      EndpointKind.Revoke -> "platform.claude.com", EndpointKind.Revoke -> "api.anthropic.com",
    ))
    assertEquals(Claude.clientIds, Vector(ClaudeSubscription, ClaudeConsole))
    assertEquals(Claude.grant("authorization_code"), Some(GrantKind.LogIn))
    assertEquals(Claude.grant("refresh_token"), Some(GrantKind.Refresh))
    assertEquals(Claude.grant("urn:ietf:params:oauth:grant-type:token-exchange"), None)
    assertEquals(Claude.refusals, Vector(RequestRefusal("authorization_code", "expires_in", SetupTokenAdvice)))
    assertEquals(Claude.token(TokenKind.Access), Some(
      LoginToken(TokenKind.Access, "access_token", TokenShape.Opaque, "sk-ant-oat01-"),
    ))
    assertEquals(Claude.token(TokenKind.Id), None)
    assertEquals(Claude.locator(AccountField.Email), Some(FieldLocator(None, Vector("account", "email_address"))))
    assertEquals(Codex.echo, Some("token"))
    assertEquals(Codex.locator(AccountField.Project), None)
    assertEquals(Codex.locator(AccountField.Org), Some(
      FieldLocator(Some("id_token"), Vector("https://api.openai.com/auth", "chatgpt_account_id")),
    ))
    assertEquals(Codex.apiHosts.map(_.spelled), Vector("chatgpt.com:Authorization"))
    assertEquals(OpenCode.clientIds, Vector.empty)
    assertEquals(OpenCode.passes, Vector("authorization_code" -> "id_token"))
    // A launch can allow each login's account by its address, and by an ID where the evidence shows it stable.
    assertEquals(Claude.accountLabels, Vector(AccountLabel.Email, AccountLabel.User))
    assertEquals(Codex.accountLabels, Vector(AccountLabel.Email, AccountLabel.User))
    assertEquals(OpenCode.accountLabels, Vector(AccountLabel.Email))
    assertEquals(
      Claude.writesWithoutCredential.map(_.spelled),
      Vector("api.anthropic.com POST /api/event_logging/v2/batch"),
    )
    // Every host is one that a preset names.
    assertEquals(LoginCatalog.requireDefaultHosts("test/login", Catalog), Catalog)

  test("a login with an account label sends its token where the credential catalog counts credentials"):
    val text = "host a h.example:X-Key\naccount a user body id\n"
    val unlabelled = LoginCatalog.parse("test/login", text)
    assertEquals(
      LoginCatalog.requireCountedPlaces("test/login", unlabelled, CredentialCatalog.Image), unlabelled,
    )
    val labelled = LoginCatalog.parse("test/login", s"${text}account-label a user\n")
    val thrown = intercept[IllegalArgumentException](
      LoginCatalog.requireCountedPlaces("test/login", labelled, CredentialCatalog.Image),
    ).getMessage
    assertEquals(
      thrown,
      "test/login: the login a has an account label and the host h.example:X-Key, which no accepts line of " +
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
    assert(Catalog.checksWrite("auth.openai.com", "/api/accounts/deviceauth/token"))
    assert(Catalog.checksWrite("api.anthropic.com", "/v1/oauth/anything/below"))
    assert(!Catalog.checksWrite("api.anthropic.com", "/v1/messages"))
    assert(!Catalog.checksWrite("api.anthropic.com", "/v1/oauth"))
    assert(!Catalog.checksWrite("chatgpt.com", "/oauth/token"))
    def refused(host: String, method: String, path: String, carried: String*) =
      Catalog.refusedRoute(host, method, path, carried.toVector).map(_(0).name)
    Vector(
      "/api/oauth/claude_cli/create_api_key", "/api/auth/trusted_devices", "/v1/code/local/memory/credential",
    ).foreach(path => assertEquals(refused("api.anthropic.com", "POST", path), Some("claude"), path))
    assertEquals(refused("api.anthropic.com", "PUT", "/api/oauth/claude_cli/create_api_key"), None)
    Vector("accounts/switch-workspace-token", "wham/remote/control/server/enroll", "wham/remote/control/server/refresh")
      .foreach(path => assertEquals(refused("chatgpt.com", "POST", s"/backend-api/$path"), Some("codex"), path))
    assertEquals(refused("chatgpt.com", "POST", "/backend-api/codex/responses"), None)
    // Refused only under the login's placeholder: the user's own API key uses these paths too.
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

  test("an issued token and a checked answer are selected by method and path"):
    def issued(method: String, path: String) =
      Catalog.issueAt("api.anthropic.com", method, path).map((login, issue) => (login.name, issue.field))
    assertEquals(issued("POST", "/v1/environments/bridge"), Some("claude" -> "environment_secret"))
    assertEquals(issued("GET", "/v1/environments/env_1/work/poll"), Some("claude" -> "session_ingress_token"))
    assertEquals(issued("POST", "/v1/code/sessions/cse_1/bridge"), Some("claude" -> "worker_jwt"))
    Vector(
      "GET" -> "/v1/environments/bridge", "POST" -> "/v1/environments/env_1/work/poll",
      "GET" -> "/v1/environments//work/poll", "POST" -> "/v1/code/sessions//bridge",
      "POST" -> "/v1/code/sessions/a/b/bridge", "POST" -> "/v1/code/sessions/a/bridge/more",
    ).foreach((method, path) => assertEquals(issued(method, path), None, s"$method $path"))
    assertEquals(Catalog.issueAt("chatgpt.com", "POST", "/v1/environments/bridge"), None)
    assertEquals(Claude.issuedNames, Set("environment_secret", "session_ingress_token", "secret", "worker_jwt"))
    Vector(
      "/v1/environments/env_1/work/w/ack", "/v1/environments/bridge/env_1/offline",
      "/v1/code/sessions/cse_1/worker/register", "/v1/code/sessions/cse_1/worker/heartbeat",
    ).foreach(path => assert(Claude.checksAnswer("api.anthropic.com", path), path))
    // A worker's other answers can hold the conversation.
    Vector(
      "/v1/environments", "/v1/code/sessions/cse_1/worker", "/v1/code/sessions/cse_1/worker/events", "/v1/messages",
    ).foreach(path => assert(!Claude.checksAnswer("api.anthropic.com", path), path))
    assert(Claude.selectsReads("api.anthropic.com") && !Codex.selectsReads("chatgpt.com"))

  test("a malformed catalog is refused, naming the file and the line or the login"):
    val token = "endpoint a token a.example /t\nprefix a a.example /\n"
    val base =
      "endpoint a token h.example /o/token\nprefix a h.example /o/\ngrant a authorization_code login\n" +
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
      "issue a h.example HEAD /x f jwt" -> "names the method 'HEAD'",
      "issue a h.example GET /x f other" -> "is not 'endpoint <login>",
      "issue a h.example GET /x f opaque sk/" -> "names a prefix outside letters, digits and -._~",
      "issue a h.example GET /x f jwt e g" -> "is not 'endpoint <login>",
      "issue a h.example GET /x f jwt" -> "names an issued token or a checked path at h.example, which no host line",
      "check a h.example /x" -> "names an issued token or a checked path at h.example, which no host line",
      "check a h.example /" -> "names the root",
      "host a h.example\nroute a h.example POST /x\nissue a h.example POST /x f jwt" ->
        "names a route twice: h.example POST /x",
      "account a other body x" -> "names the account field 'other'",
      "account a user body" -> "is not 'endpoint <login>",
      "account a user header x" -> "is not 'endpoint <login>",
      "account-label a other" -> "names the account label 'other'; the account labels are email, user",
      "account-label a email me@example.com" -> "is not 'endpoint <login>",
      "account-label a email\nhost a h.example" -> "has an account-label line for email and no account line for email",
      "account-label a user\naccount a user body id" -> "has an account-label line for user and no host line",
      "account-label a user\naccount-label a user" -> "names an account label twice: user",
      "write-without-credential a h.example GET /x" -> "names the method 'GET'",
      "write-without-credential a h.example POST /x\nhost a i.example" ->
        "names a write without a credential at h.example, which no host line of it names",
      "endpoint a token h.example /t" -> "the login a has the endpoint h.example /t under none of its prefixes",
      "endpoint a token h.example /o/t\nprefix a h.example /o/" -> "has a token endpoint and no login grant",
      "endpoint a token h.example /o/t\nprefix a h.example /o/\ngrant a g login" ->
        "has a token endpoint and no access token",
      s"$base\ngrant a authorization_code refresh" -> "names a grant type twice: authorization_code",
      s"$base\ntoken a id access_token jwt" -> "names a token's field twice",
      s"$base\ntoken a id Access_Token jwt" -> "names a token's field twice",
      s"$base\ntoken a access other opaque" -> "names a token twice: access",
      s"$base\necho a token" -> "has an echo line and no revoke endpoint",
      s"$base\npass a other id_token" -> "passes a field for other, which is not one of its grants",
      s"$base\npass a authorization_code access_token" -> "passes access_token, which is not its ID token's field",
      s"$base\nrefuse a other field Do it." -> "refuses a request of other, which is not one of its grants",
      s"$base\naccount a user claim access_token sub" ->
        "reads user from the claims of access_token, which is not one of its JWT tokens",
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
