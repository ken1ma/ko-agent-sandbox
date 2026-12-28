package agentsandbox.egress

import java.nio.charset.StandardCharsets.UTF_8

class LoginExchangeTest extends munit.FunSuite:
  import LoginFixtures.*

  private val Json = Vector("application/json")
  private val Form = Vector("application/x-www-form-urlencoded")
  private val Fresh = FreshSecrets("FRESHACCESS", "FRESHREFRESH", "FRESHID")

  private def encoded(text: String) = java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(text.getBytes(UTF_8))

  private def jwt(claims: String, signature: String = "REALSIGNATURE") =
    s"${encoded("""{"alg":"RS256"}""")}.${encoded(claims)}.$signature"

  private def text(bytes: Array[Byte]) = String(bytes, UTF_8)

  private val ClaudeLogin = StoredLogin(
    Placeholder(TokenShape.Opaque, "sk-ant-oat01-ACCESSPH"), "sk-ant-oat01-realaccess",
    Placeholder(TokenShape.Opaque, "REFRESHPH"), "sk-ant-ort01-realrefresh",
    None,
    StoredAccount(Some("user-1"), Some("org-1"), None, Vector("user:inference", "user:profile"), Some("a@example.com")),
  )

  private val CodexClaims = """{"sub":"user-1","exp":1}"""
  private val CodexLogin = StoredLogin(
    Placeholder(TokenShape.Jwt, "ACCESSSIG"), jwt(CodexClaims),
    Placeholder(TokenShape.Opaque, "REFRESHPH"), "realrefresh",
    Some(Placeholder(TokenShape.Jwt, "IDSIG")),
    StoredAccount(Some("user-1"), Some("workspace-1"), None, Vector("openid", "email"), Some("a@example.com")),
  )

  private def claudeRequest(
    body: String,
    stored: Option[StoredLogin] = Some(ClaudeLogin),
    types: Vector[String] = Json,
    authorizations: Vector[String] = Vector.empty,
  ) =
    LoginExchange.tokenRequest(Claude, types, authorizations, body.getBytes(UTF_8), stored)

  private def codexRequest(body: String, authorizations: Vector[String] = Vector.empty) =
    LoginExchange.tokenRequest(Codex, Form, authorizations, body.getBytes(UTF_8), Some(CodexLogin))

  private def basic(user: String, password: String = "") =
    "Basic " + java.util.Base64.getEncoder.encodeToString(s"$user:$password".getBytes(UTF_8))

  private def refusal(decision: RequestDecision): Refusal =
    decision match
      case RequestDecision.Refused(refusal) => refusal
      case other                            => fail(s"not refused: $other")

  // ---------------------------------------------------------------------------
  // Requests
  // ---------------------------------------------------------------------------

  test("a token request that the proxy cannot read is refused"):
    val exchange = s"""{"grant_type":"authorization_code","client_id":"$ClaudeSubscription","code":"c"}"""
    Vector(
      claudeRequest(exchange, types = Vector.empty) -> "a body without a Content-Type",
      claudeRequest(exchange, types = Json ++ Form) -> "more than one Content-Type",
      claudeRequest(exchange, types = Vector("text/plain")) -> "neither JSON nor a form",
      claudeRequest(exchange, types = Form) -> "a field's name outside letters, digits and _.-",
      claudeRequest(exchange.dropRight(1)) -> "no '}'",
      claudeRequest(s"""{"grant_type":"refresh_token","grant_type":"authorization_code"}""") -> "twice in one object",
      claudeRequest("grant_type=a&grant%5Ftype=b", types = Form) -> "twice in one object",
    ).foreach: (decision, problem) =>
      assert(refusal(decision).message.contains(problem), refusal(decision).message)
      assertEquals(refusal(decision).advice, RefusalAdvice.loginBody)

  test("the proxy forwards another client's token request as sent"):
    Vector(
      """{"grant_type":"authorization_code","client_id":"another","code":"c"}""",
      """{"grant_type":"refresh_token","client_id":"another","refresh_token":"REFRESHPH"}""",
      // A workload identity's grant names no client ID, and starts no login.
      """{"grant_type":"urn:ietf:params:oauth:grant-type:jwt-bearer","assertion":"a"}""",
      """{"grant_type":"refresh_token","refresh_token":"another-clients"}""",
    ).foreach(body => assertEquals(claudeRequest(body), RequestDecision.AsSent(Claude, EndpointKind.Token), body))
    assertEquals(
      codexRequest("grant_type=authorization_code&code=c", Vector(basic("another", "secret"))),
      RequestDecision.AsSent(Codex, EndpointKind.Token),
    )
    // An empty client ID in the body leaves the header's.
    assertEquals(
      codexRequest("grant_type=authorization_code&code=c&client_id=", Vector(basic("another", "secret"))),
      RequestDecision.AsSent(Codex, EndpointKind.Token),
    )
    // Another scheme names no client ID.
    assertEquals(
      codexRequest("grant_type=refresh_token&refresh_token=r&client_id=another", Vector("Bearer token")),
      RequestDecision.AsSent(Codex, EndpointKind.Token),
    )
    // A login that names no client ID brokers every request at its endpoint.
    val opencode = LoginExchange.tokenRequest(
      OpenCode, Form, Vector.empty, "grant_type=authorization_code&client_id=oaiapp_any&code=c".getBytes(UTF_8), None,
    )
    assertEquals(opencode, RequestDecision.LogIn(OpenCode, "authorization_code"))

  test("a client ID in a Basic header selects the login as one in the body does"):
    // OpenAI's token endpoints read the client ID there.
    val exchange = "grant_type=authorization_code&code=c&code_verifier=v"
    Vector(basic(CodexClient), basic(CodexClient, "secret"), basic(CodexClient).replace("Basic", "basic"))
      .foreach: header =>
        assertEquals(codexRequest(exchange, Vector(header)), RequestDecision.LogIn(Codex, "authorization_code"))
    assertEquals(
      codexRequest(s"$exchange&client_id=$CodexClient", Vector(basic(CodexClient))),
      RequestDecision.LogIn(Codex, "authorization_code"),
    )
    // The user of a Basic header is form-encoded (RFC 6749, section 2.3.1), and a provider may decode it or not.
    assertEquals(
      codexRequest(exchange, Vector(basic(CodexClient.replace("_", "%5F")))),
      RequestDecision.LogIn(Codex, "authorization_code"),
    )
    codexRequest("grant_type=refresh_token&refresh_token=REFRESHPH", Vector(basic(CodexClient))) match
      case RequestDecision.Refresh(_, _, body) =>
        assertEquals(text(body), "grant_type=refresh_token&refresh_token=realrefresh")
      case other => fail(other.toString)
    // Under the header's ID too, the proxy forwards only the grants that the login declares.
    val keyExchange = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&subject_token=x"
    assertEquals(refusal(codexRequest(keyExchange, Vector(basic(CodexClient)))).advice, RefusalAdvice.loginGrant)

  test("a token request whose client the proxy cannot tell is refused"):
    val exchange = "grant_type=authorization_code&code=c&code_verifier=v"
    Vector(
      codexRequest(s"$exchange&client_id=another", Vector(basic(CodexClient))) ->
        "one client_id in the body and another in the Authorization header",
      codexRequest(s"$exchange&client_id=$CodexClient", Vector(basic("another"))) ->
        "one client_id in the body and another in the Authorization header",
      codexRequest(exchange, Vector(basic(CodexClient), basic(CodexClient))) -> "more than one Authorization header",
      codexRequest(exchange, Vector("Basic !!!")) -> "a Basic Authorization header that is not base64",
      codexRequest(exchange, Vector("Basic")) -> "a Basic Authorization header without credentials",
      codexRequest(exchange, Vector("Basic " + encoded(CodexClient))) ->
        "a Basic Authorization header without a user and a password",
      // An empty client ID names no client.
      codexRequest(s"$exchange&client_id=") -> "a login's exchange that names no client ID",
      claudeRequest("""{"grant_type":"authorization_code","client_id":"","code":"c"}""") ->
        "a login's exchange that names no client ID",
      // A login's exchange names its client, in the body or in the header.
      codexRequest(exchange) -> "a login's exchange that names no client ID",
      codexRequest(exchange, Vector(basic(""))) -> "a login's exchange that names no client ID",
      codexRequest(exchange, Vector("Bearer token")) -> "a login's exchange that names no client ID",
      claudeRequest(s"""{"client_id":["$ClaudeSubscription"],"grant_type":"authorization_code"}""") ->
        "a client_id that is not a string",
    ).foreach: (decision, problem) =>
      assert(refusal(decision).message.contains(problem), refusal(decision).message)
      assertEquals(refusal(decision).advice, RefusalAdvice.loginClient)

  test("the login's client sends only the grants that the login declares"):
    val exchange =
      s"grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=$CodexClient" +
        "&requested_token=openai-api-key&subject_token=x"
    Vector(
      codexRequest(exchange),
      claudeRequest(s"""{"client_id":"$ClaudeConsole","grant_type":"client_credentials"}"""),
      claudeRequest(s"""{"client_id":"$ClaudeConsole"}"""),
      claudeRequest(s"""{"client_id":"$ClaudeConsole","grant_type":7}"""),
    ).foreach: decision =>
      assert(refusal(decision).message.contains("login does not broker"), refusal(decision).message)
      assertEquals(refusal(decision).advice, RefusalAdvice.loginGrant)

  test("a login passes as sent, and claude setup-token's exchange is refused with its advice"):
    val logIn = s"""{"grant_type":"authorization_code","code":"c","client_id":"$ClaudeSubscription","state":"s"}"""
    assertEquals(claudeRequest(logIn), RequestDecision.LogIn(Claude, "authorization_code"))
    assertEquals(claudeRequest(logIn, stored = None), RequestDecision.LogIn(Claude, "authorization_code"))
    // The client ID is found in any letter case, as a receiver may read it.
    assertEquals(
      claudeRequest(logIn.replace("client_id", "Client_Id")), RequestDecision.LogIn(Claude, "authorization_code"),
    )
    Vector("expires_in", "Expires_In").foreach: name =>
      val setupToken = logIn.dropRight(1) + s""","$name":31536000}"""
      assertEquals(refusal(claudeRequest(setupToken)).advice, SetupTokenAdvice)
      assert(refusal(claudeRequest(setupToken)).message.contains("authorization_code with expires_in"))

  test("a refresh reaches the provider with the real refresh token in the placeholder's place"):
    val json = s"""{"grant_type":"refresh_token","refresh_token":"REFRESHPH","client_id":"$ClaudeConsole"}"""
    claudeRequest(json) match
      case RequestDecision.Refresh(login, grantType, body) =>
        assertEquals((login, grantType), (Claude, "refresh_token"))
        assertEquals(text(body), json.replace("REFRESHPH", "sk-ant-ort01-realrefresh"))
      case other => fail(other.toString)
    val form = s"grant_type=refresh_token&client_id=$ClaudeConsole&refresh_token=REFRESHPH"
    claudeRequest(form, types = Form) match
      case RequestDecision.Refresh(_, _, body) =>
        assertEquals(text(body), form.replace("REFRESHPH", "sk-ant-ort01-realrefresh"))
      case other => fail(other.toString)

  test("a refresh with anything but the volume's refresh placeholder is refused, and the refusal says to log in again"):
    def refresh(token: String) =
      s"""{"grant_type":"refresh_token","refresh_token":"$token","client_id":"$ClaudeConsole"}"""
    Vector(
      claudeRequest(refresh("sk-ant-ort01-realrefresh")),
      claudeRequest(refresh("sk-ant-oat01-ACCESSPH")),
      claudeRequest(refresh("REFRESHPH"), stored = None),
    ).foreach: decision =>
      assert(refusal(decision).message.contains("not this volume's placeholder"), refusal(decision).message)
      assertEquals(refusal(decision).advice, RefusalAdvice.loginAgain)
    val missing = claudeRequest(s"""{"grant_type":"refresh_token","client_id":"$ClaudeConsole"}""")
    assert(refusal(missing).message.contains("a refresh without refresh_token"))

  test("a revoke of the volume's placeholder is forwarded with the real token, and any other token passes as sent"):
    def revoke(token: String, stored: Option[StoredLogin] = Some(CodexLogin)) =
      val body = s"""{"token":"$token","token_type_hint":"refresh_token"}"""
      (body, LoginExchange.revokeRequest(Codex, Json, body.getBytes(UTF_8), stored))
    revoke("REFRESHPH") match
      case (body, RequestDecision.Revoke(login, forwarded, carried, retired)) =>
        assertEquals((login, carried, retired), (Codex, "REFRESHPH", CodexLogin))
        assertEquals(text(forwarded), body.replace("REFRESHPH", "realrefresh"))
      case (_, other) => fail(other.toString)
    // Codex revokes an access token without a client ID, and a placeholder with older claims is still the login's.
    val older = jwt("""{"sub":"user-1","exp":0}""", "ACCESSSIG")
    revoke(older) match
      case (body, RequestDecision.Revoke(_, forwarded, carried, _)) =>
        assertEquals(carried, older)
        assertEquals(text(forwarded), body.replace(older, CodexLogin.accessToken))
      case (_, other) => fail(other.toString)
    Vector(revoke("realrefresh")(1), revoke("retired")(1), revoke("REFRESHPH", stored = None)(1)).foreach: decision =>
      assertEquals(decision, RequestDecision.AsSent(Codex, EndpointKind.Revoke))
    assertEquals(
      LoginExchange.revokeRequest(Codex, Json, """{"token_type_hint":"x"}""".getBytes(UTF_8), Some(CodexLogin)),
      RequestDecision.AsSent(Codex, EndpointKind.Revoke),
    )
    val unreadable = LoginExchange.revokeRequest(Codex, Json, """{"token":"a","token":"a"}""".getBytes(UTF_8), None)
    assert(refusal(unreadable).message.contains("twice in one object"))

  // ---------------------------------------------------------------------------
  // Responses
  // ---------------------------------------------------------------------------

  private val Undeclared = "a token field that the catalog does not declare"

  private def respond(exchange: Exchange, body: String, status: Int = 200, types: Vector[String] = Json) =
    LoginExchange.response(exchange, status, types, body.getBytes(UTF_8), Fresh)

  private def forwarded(decision: ResponseDecision): (String, Int) =
    decision.outcome match
      case ResponseOutcome.Forward(body, echoes) => (text(body), echoes)
      case ResponseOutcome.Refuse(reason, _)     => fail(s"refused: $reason")

  private def refused(decision: ResponseDecision): String =
    decision.outcome match
      case ResponseOutcome.Refuse(reason, _) => reason
      case ResponseOutcome.Forward(body, _)  => fail(s"forwarded: ${text(body)}")

  private def claudeLogIn(before: Option[StoredLogin]) = Exchange.LogIn(Claude, "authorization_code", before)
  private val ClaudeLogIn = claudeLogIn(None)
  private val NewAccess = "sk-ant-oat01-newaccess"
  private val NewRefresh = "sk-ant-ort01-newrefresh"

  private def claudeAnswer(access: String, refresh: String, scope: String = "user:profile user:inference") =
    s"""{"token_type":"Bearer","access_token":"$access","expires_in":28800,"refresh_token":"$refresh",""" +
      s""""scope":"$scope","token_uuid":"t","refresh_token_expires_in":1,""" +
      """"organization":{"uuid":"org-1","name":"Org é"},"account":{"uuid":"user-1",""" +
      """"email_address":"a@example.com"}}"""

  test("a login's answer becomes the volume's login behind new placeholders, and only its tokens change"):
    val answer = claudeAnswer(NewAccess, NewRefresh)
    val decision = respond(ClaudeLogIn, answer)
    val expected = StoredLogin(
      Placeholder(TokenShape.Opaque, "sk-ant-oat01-FRESHACCESS"), "sk-ant-oat01-newaccess",
      Placeholder(TokenShape.Opaque, "FRESHREFRESH"), "sk-ant-ort01-newrefresh",
      None,
      StoredAccount(
        Some("user-1"), Some("org-1"), None, Vector("user:profile", "user:inference"), Some("a@example.com"),
        Some("Org é"), None,
      ),
    )
    assertEquals(decision.store, Some("claude" -> expected))
    assertEquals(
      forwarded(decision),
      (answer.replace(NewAccess, "sk-ant-oat01-FRESHACCESS").replace(NewRefresh, "FRESHREFRESH"), 0),
    )
    // Logging in replaces a stored login of another account, login kind or scopes.
    assertEquals(respond(claudeLogIn(Some(CodexLogin)), answer).store, decision.store)

  test("a login to another account than the allowed one stores nothing, and only the advice shows the accounts"):
    val answer = claudeAnswer(NewAccess, NewRefresh)
    def logIn(label: AccountLabel, value: String, body: String = answer) =
      val allowed = AllowedAccount(label, value)
      respond(Exchange.LogIn(Claude, "authorization_code", Some(ClaudeLogin), Vector(allowed)), body)
    Vector(AccountLabel.Email -> "a@example.com", AccountLabel.User -> "user-1").foreach: (label, value) =>
      val (decision, unrestricted) = (logIn(label, value), respond(claudeLogIn(Some(ClaudeLogin)), answer))
      assertEquals((decision.store, forwarded(decision)), (unrestricted.store, forwarded(unrestricted)))
    val withoutAddress = answer.replace(""","email_address":"a@example.com"""", "")
    Vector(
      logIn(AccountLabel.Email, "b@example.com") -> Vector("\"a@example.com\"", "\"b@example.com\""),
      logIn(AccountLabel.Email, "A@example.com") -> Vector("\"a@example.com\"", "\"A@example.com\""),
      logIn(AccountLabel.User, "user-2") -> Vector("\"user-1\"", "\"user-2\""),
      logIn(AccountLabel.Email, "a@example.com", withoutAddress) ->
        Vector("an account without a verified email address", "\"a@example.com\""),
    ).foreach: (decision, named) =>
      assertEquals(decision.store, None)
      decision.outcome match
        case ResponseOutcome.Refuse(reason, advice) =>
          assertEquals(reason, "token response: a login to another account than the launch allows")
          named.foreach(name => assert(advice.contains(name), advice))
        case forward => fail(s"forwarded: $forward")
    // Where the launch compares both names, the advice says which is which.
    val mixed = Vector(AllowedAccount(AccountLabel.Email, "b@example.com"), AllowedAccount(AccountLabel.User, "user-2"))
    respond(Exchange.LogIn(Claude, "authorization_code", None, mixed), answer).outcome match
      case ResponseOutcome.Refuse(_, advice) =>
        assert(
          advice.startsWith(
            "The new claude login is to email=\"a@example.com\", user=\"user-1\", and this launch allows " +
              "email=\"b@example.com\" or user=\"user-2\".",
          ),
          advice,
        )
        assert(advice.endsWith("--egress-login claude:email=<email>|user=<id>."), advice)
      case forward => fail(s"forwarded: $forward")
    // The advice shows two long addresses in full, since they can differ only near their end.
    val (one, other) = (s"me@${"sub." * 60}example", s"me@${"sub." * 60}example2")
    logIn(AccountLabel.Email, other, answer.replace("a@example.com", one)).outcome match
      case ResponseOutcome.Refuse(_, advice) => assert(advice.contains(s"\"$one\"") && advice.contains(other), advice)
      case forward                           => fail(s"forwarded: $forward")
    // The response chooses the account's name, so the advice shows a bounded part of it, on one line.
    val long = claudeAnswer(NewAccess, NewRefresh).replace("a@example.com", s"${"x" * 500}\\n@example.com")
    logIn(AccountLabel.Email, "b@example.com", long).outcome match
      case ResponseOutcome.Refuse(_, advice) => assert(advice.length < 600 && !advice.contains('\n'), advice)
      case forward                           => fail(s"forwarded: $forward")

  test("a login whose user ID contains a token stores nothing, since the proxy logs the ID"):
    val answer = claudeAnswer(NewAccess, NewRefresh).replace("user-1", s"user-$NewAccess")
    val decision = respond(ClaudeLogIn, answer)
    assertEquals(decision.store, None)
    assertEquals(refused(decision), "token response: a token in the user's ID")

  test("a JWT's placeholder keeps the token's header and claims under the login's signature"):
    val access = jwt("""{"exp":2,"https://api.openai.com/auth":{"chatgpt_account_id":"other"}}""")
    def id(verified: Boolean) =
      jwt(
        s"""{"sub":"user-1","email":"a@example.com","email_verified":$verified,""" +
          """"https://api.openai.com/auth":{"chatgpt_account_id":"workspace-1"}}""",
      )
    def answer(verified: Boolean) =
      s"""{"access_token":"$access","id_token":"${id(verified)}","refresh_token":"realrefresh",""" +
        """"scope":"openid email"}"""
    val decision = respond(Exchange.LogIn(Codex, "authorization_code", None), answer(verified = true))
    val stored = decision.store.get(1)
    assertEquals(stored.access, Placeholder(TokenShape.Jwt, "FRESHACCESS"))
    assertEquals(stored.accessToken, access)
    assertEquals(stored.id, Some(Placeholder(TokenShape.Jwt, "FRESHID")))
    assertEquals(
      stored.account,
      StoredAccount(Some("user-1"), Some("workspace-1"), None, Vector("openid", "email"), Some("a@example.com")),
    )
    assertEquals(
      forwarded(decision)(0),
      answer(verified = true)
        .replace(access, access.replace("REALSIGNATURE", "FRESHACCESS"))
        .replace(id(verified = true), id(verified = true).replace("REALSIGNATURE", "FRESHID"))
        .replace("realrefresh", "FRESHREFRESH"),
    )
    assert(!forwarded(decision)(0).contains("REALSIGNATURE"))
    // An address that the provider does not report as verified is not recorded.
    val unverified = respond(Exchange.LogIn(Codex, "authorization_code", None), answer(verified = false))
    assertEquals(unverified.store.get(1).account.email, None)
    // A token that is no JWT where the login declares one stores nothing.
    val opaque = answer(verified = true).replace(access, "opaque")
    val refusedOpaque = respond(Exchange.LogIn(Codex, "authorization_code", None), opaque)
    assertEquals(refusedOpaque.store, None)
    assert(refused(refusedOpaque).contains("the access token is not a JWT"))

  test("a token whose claims the proxy cannot read names no account, so its answer stores nothing"):
    val access = jwt("""{"exp":2}""")
    def answer(idClaims: String) =
      s"""{"access_token":"$access","id_token":"${jwt(idClaims)}","refresh_token":"realrefresh",""" +
        """"scope":"openid email"}"""
    val claims = """"sub":"user-1","https://api.openai.com/auth":{"chatgpt_account_id":"workspace-1"}"""
    // A claim's name outside ASCII, which the reader refuses, beside the claims that name the account.
    val unreadable = Vector(
      answer(s"""{$claims,"caf\u00e9":1}"""),
      answer(s"""{$claims,"sub":"user-2"}"""),
      answer("[]"),
    )
    unreadable.foreach: body =>
      Vector(
        respond(Exchange.LogIn(Codex, "authorization_code", None), body),
        respond(Exchange.Refresh(Codex, "refresh_token", CodexLogin), body),
      ).foreach: decision =>
        assertEquals(decision.store, None)
        assert(refused(decision).contains("the field 'id_token' holds a JWT's claims"), refused(decision))
    assert(respond(Exchange.Refresh(Codex, "refresh_token", CodexLogin), answer(s"{$claims}")).store.isDefined)

  test("an OpenCode login's ID token passes as sent, since OpenCode verifies it; a refresh's gets a placeholder"):
    val access = jwt("""{"sub":"user-1","scope":"openid"}""")
    val id = jwt("""{"sub":"user-1","email":"a@example.com","email_verified":true}""")
    val answer = s"""{"access_token":"$access","id_token":"$id","refresh_token":"realrefresh","scope":"openid"}"""
    val logIn = respond(Exchange.LogIn(OpenCode, "authorization_code", None), answer)
    assertEquals(
      forwarded(logIn)(0),
      answer.replace(access, access.replace("REALSIGNATURE", "FRESHACCESS")).replace("realrefresh", "FRESHREFRESH"),
    )
    val stored = logIn.store.get(1)
    val refresh = respond(Exchange.Refresh(OpenCode, "refresh_token", stored), answer)
    assertEquals(
      forwarded(refresh)(0),
      answer.replace(access, access.replace("REALSIGNATURE", "FRESHACCESS"))
        .replace(id, id.replace("REALSIGNATURE", "FRESHID")).replace("realrefresh", "FRESHREFRESH"),
    )

  test("a login's answer that the proxy does not forward stores nothing"):
    val answer = claudeAnswer(NewAccess, NewRefresh)
    Vector(
      respond(ClaudeLogIn, answer.dropRight(1) + ""","session_token":"s"}""") -> Undeclared,
      respond(ClaudeLogIn, answer.dropRight(1) + ""","sessionToken":"s"}""") -> Undeclared,
      respond(ClaudeLogIn, answer.replace(""""uuid":"user-1"""", """"uuid":"user-1","id_token":"x"""")) ->
        Undeclared,
      respond(ClaudeLogIn, answer.replace(""""uuid":"user-1"""", """"access_token":"x"""")) ->
        Undeclared,
      respond(ClaudeLogIn, answer.replace(""""access_token":"sk-ant-oat01-newaccess",""", "")) ->
        "without its access token",
      respond(ClaudeLogIn, answer.replace(""""sk-ant-ort01-newrefresh"""", "null")) -> "without its refresh token",
      respond(ClaudeLogIn, answer.replace(""""sk-ant-ort01-newrefresh"""", "7")) -> "is not a string",
      respond(ClaudeLogIn, answer.replace("sk-ant-oat01-newaccess", "with space")) -> "outside visible ASCII",
      respond(
        ClaudeLogIn, answer.replace("access_token", "\\u0061ccess_token").dropRight(1) + ""","access_token":"x"}""",
      ) -> "twice in one object",
      respond(ClaudeLogIn, answer, types = Vector("text/html")) -> "neither JSON nor a form",
      respond(ClaudeLogIn, answer + "x") -> "text after the JSON object",
      respond(ClaudeLogIn, answer, status = 400) -> "a token field in an answer with status 400",
      respond(ClaudeLogIn, """{"error":{"refresh_token":"x"}}""", status = 401) -> "in an answer with status 401",
    ).foreach: (decision, problem) =>
      assertEquals(decision.store, None, problem)
      assert(refused(decision).startsWith("token response: ") && refused(decision).contains(problem), refused(decision))
    // An empty body holds no token, and an error without a token field passes as sent.
    assertEquals(forwarded(respond(ClaudeLogIn, "", status = 204, types = Vector.empty)), ("", 0))
    val error = """{"error":"invalid_grant","error_description":"Invalid code"}"""
    assertEquals(forwarded(respond(ClaudeLogIn, error, status = 400)), (error, 0))
    assertEquals(respond(ClaudeLogIn, error, status = 400).store, None)

  private def claudeRefresh(before: StoredLogin) = Exchange.Refresh(Claude, "refresh_token", before)
  test("a login's answer with a real token in a field's name is refused and stores nothing"):
    val answer = claudeAnswer(NewAccess, NewRefresh)
    Vector(
      claudeLogIn(None) -> (answer.dropRight(1) + s""","$NewAccess":"x"}"""),
      claudeLogIn(Some(ClaudeLogin)) -> (answer.dropRight(1) + ""","sk-ant-ort01-realrefresh":"x"}"""),
    ).foreach: (exchange, body) =>
      val decision = respond(exchange, body)
      assertEquals(decision.store, None)
      assert(refused(decision).contains("a real token in a field's name"), refused(decision))

  test("a refusal's reason names no member of the response, so it repeats no token"):
    val real = "sk-ant-ort01-realrefresh"
    val answer = claudeAnswer(NewAccess, NewRefresh)
    Vector(
      respond(ClaudeRefresh, s"""{"$real":"a","$real":"b"}"""),
      respond(ClaudeRefresh, answer.dropRight(1) + s""","${real}_token":"x"}"""),
      respond(ClaudeRefresh, s"""{"error":"e","${real}_token":"x"}""", status = 400),
      respond(claudeLogIn(Some(ClaudeLogin)), answer.dropRight(1) + s""","${real}token":"x"}"""),
    ).foreach: decision =>
      assert(!refused(decision).contains("sk-ant") && !refused(decision).contains("real"), refused(decision))

  test("an error's answer with a declared field is refused, whatever the field's name"):
    val keyed = LoginCatalog.parse(
      "test/login",
      "endpoint k token h.example /o/token\nprefix k h.example /o/\ngrant k authorization_code login\n" +
        "token k access access_key opaque\ntoken k refresh refresh_key opaque\n",
    ).login("k").get
    val logIn = Exchange.LogIn(keyed, "authorization_code", None)
    val answer = """{"access_key":"issued-access-0123456789","refresh_key":"issued-refresh-0123456789"}"""
    assert(respond(logIn, answer).store.isDefined)
    Vector(
      respond(logIn, answer, status = 400),
      respond(logIn, """{"error":{"Access_Key":"issued-access-0123456789"}}""", status = 500),
      respond(Exchange.Other(Vector("access_key"), Vector.empty), answer, status = 400),
    ).foreach: decision =>
      assertEquals(decision.store, None)
      assert(refused(decision).contains("a token field in an answer with status"), refused(decision))

  private val ClaudeRefresh = claudeRefresh(ClaudeLogin)

  test("a refresh puts new tokens behind the same placeholders"):
    // Scopes in another order, and fewer, are no change.
    val answer = claudeAnswer(NewAccess, NewRefresh, scope = "user:inference")
    val decision = respond(ClaudeRefresh, answer)
    assertEquals(
      decision.store,
      Some("claude" -> ClaudeLogin.copy(accessToken = NewAccess, refreshToken = NewRefresh)),
    )
    assertEquals(
      forwarded(decision),
      (answer.replace(NewAccess, "sk-ant-oat01-ACCESSPH").replace(NewRefresh, "REFRESHPH"), 0),
    )
    // An answer without a refresh token keeps the one that the store holds.
    val withoutRefresh = answer.replace(s""""refresh_token":"$NewRefresh",""", "")
    val accessOnly = respond(ClaudeRefresh, withoutRefresh)
    assertEquals(accessOnly.store, Some("claude" -> ClaudeLogin.copy(accessToken = NewAccess)))
    assertEquals(forwarded(accessOnly)(0), withoutRefresh.replace(NewAccess, "sk-ant-oat01-ACCESSPH"))

  test("a refresh's answer with an undeclared token field is refused to the client, and its tokens are stored"):
    val answer = claudeAnswer(NewAccess, NewRefresh).dropRight(1) + ""","device_token":"d"}"""
    val decision = respond(ClaudeRefresh, answer)
    assertEquals(
      decision.store,
      Some("claude" -> ClaudeLogin.copy(accessToken = NewAccess, refreshToken = NewRefresh)),
    )
    assert(refused(decision).contains(Undeclared))

  test("a refresh stores nothing unless it names the login's account, and scopes within the login's"):
    val answer = claudeAnswer(NewAccess, NewRefresh)
    Vector(
      answer.replace("user-1", "user-2") -> "names another user than the login's",
      answer.replace("org-1", "org-2") -> "names another organization than the login's",
      answer.replace(""""uuid":"user-1",""", "") -> "does not name the login's user",
      answer.replace(""""uuid":"org-1",""", "") -> "does not name the login's organization",
      answer.replace(""""scope":"user:profile user:inference",""", "") -> "does not name its scopes",
      answer.dropRight(1) + ""","workspace":{"id":"w","name":"W"}}""" ->
        "names a project, and the stored login named none",
      claudeAnswer("sk-ant-oat01-newaccess", "r", scope = "user:inference org:admin") ->
        "names a scope that the stored login did not grant",
      """{"refresh_token":"sk-ant-ort01-newrefresh"}""" -> "without its access token",
    ).foreach: (body, problem) =>
      val decision = respond(ClaudeRefresh, body)
      assertEquals(decision.store, None, problem)
      assert(refused(decision).contains(problem), refused(decision))
    val console = answer.dropRight(1) + ""","workspace":{"id":"w","name":"W"}}"""
    def inProject(id: String) =
      claudeRefresh(ClaudeLogin.copy(account = ClaudeLogin.account.copy(project = Some(id))))
    assert(respond(inProject("w"), console).store.isDefined)
    assert(refused(respond(inProject("x"), console)).contains("names another project than the login's"))
    assert(refused(respond(inProject("w"), answer)).contains("does not name the login's project"))
    // A stored login that named no scope refreshes with an answer that names none.
    val unscoped = claudeRefresh(ClaudeLogin.copy(account = ClaudeLogin.account.copy(scopes = Vector.empty)))
    assert(respond(unscoped, answer.replace(""""scope":"user:profile user:inference",""", "")).store.isDefined)
    assert(refused(respond(unscoped, answer)).contains("names a scope that the stored login did not grant"))

  test("a real token that an answer repeats outside its field becomes its placeholder"):
    val described =
      """{"error":"invalid_grant","error_description":"refresh token sk-ant-ort01-realrefresh was revoked",""" +
        """"detail":{"tried":["sk-ant-ort01-realrefresh","sk-ant-oat01-realaccess"]}}"""
    assertEquals(
      forwarded(respond(ClaudeRefresh, described, status = 400)),
      (
        described.replace("sk-ant-ort01-realrefresh", "REFRESHPH")
          .replace("sk-ant-oat01-realaccess", "sk-ant-oat01-ACCESSPH"),
        3,
      ),
    )
    // The count is of replacements: one token twice in one string counts twice.
    val twice = """{"error":"e","error_description":"sk-ant-ort01-realrefresh, again sk-ant-ort01-realrefresh"}"""
    assertEquals(
      forwarded(respond(ClaudeRefresh, twice, status = 400)),
      (twice.replace("sk-ant-ort01-realrefresh", "REFRESHPH"), 2),
    )
    // A new token beside its own field, and the token that the refresh replaced.
    val answer = claudeAnswer(NewAccess, NewRefresh).dropRight(1) +
      ""","previous":"sk-ant-ort01-realrefresh","issued":"sk-ant-oat01-newaccess"}"""
    val (body, echoes) = forwarded(respond(ClaudeRefresh, answer))
    assertEquals(echoes, 2)
    assert(!body.contains("real") && !body.contains("newaccess") && !body.contains("newrefresh"), body)
    // A login's answer that repeats a token of the login it replaces.
    val replaced = claudeAnswer(NewAccess, NewRefresh).dropRight(1) +
      ""","previous":"sk-ant-oat01-realaccess"}"""
    val logIn = forwarded(respond(claudeLogIn(Some(ClaudeLogin)), replaced))
    assertEquals(logIn(1), 1)
    assert(logIn(0).contains(""""previous":"sk-ant-oat01-ACCESSPH""""), logIn(0))
    // The address and the names, which the proxy logs and the banner shows, never hold a token of either login.
    for token <- Vector(NewAccess, NewRefresh, "sk-ant-ort01-realrefresh", "sk-ant-oat01-realaccess") do
      val naming = s"""{"access_token":"$NewAccess","refresh_token":"$NewRefresh","scope":"user:inference",""" +
        s""""account":{"uuid":"u","email_address":"$token@example.com"},""" +
        s""""organization":{"uuid":"o","name":"Org $token"},"workspace":{"id":"w","name":"W"}}"""
      val stored = respond(claudeLogIn(Some(ClaudeLogin)), naming).store.get(1)
      assertEquals(
        (stored.account.email, stored.account.orgName, stored.account.projectName),
        (None, None, Some("W")),
      )
      val line = LoginReport.of(java.time.Instant.EPOCH, Map("claude" -> stored)).line
      assert(!line.contains(token), line)
    // Any other checked write, such as Codex's device poll, under the logins that the store holds.
    val poll = """{"status":"ok","note":"sk-ant-oat01-realaccess"}"""
    assertEquals(
      forwarded(respond(Exchange.Other(Vector.empty, Vector(ClaudeLogin)), poll)),
      (poll.replace("sk-ant-oat01-realaccess", "sk-ant-oat01-ACCESSPH"), 1),
    )
    // A name has no placeholder to become.
    val inName = respond(ClaudeRefresh, """{"sk-ant-ort01-realrefresh":"x"}""", status = 400)
    assert(refused(inName).contains("a real token in a field's name"))

  test("a revoke's answer repeats the placeholder that the request carried, and no real token"):
    val older = jwt("""{"sub":"user-1","exp":0}""", "ACCESSSIG")
    val revoke = Exchange.Revoke(Codex, older, CodexLogin)
    val answer = s"""{"message":"revoked ${CodexLogin.accessToken}","token":"${CodexLogin.accessToken}"}"""
    assertEquals(forwarded(respond(revoke, answer)), (answer.replace(CodexLogin.accessToken, older), 1))
    // The proxy puts the placeholder into the declared field, whatever the field holds.
    assertEquals(
      forwarded(respond(Exchange.Revoke(Codex, "REFRESHPH", CodexLogin), """{"token":"another-credential"}""")),
      ("""{"token":"REFRESHPH"}""", 0),
    )
    assertEquals(forwarded(respond(revoke, "{}")), ("{}", 0))
    assert(refused(respond(revoke, answer, status = 400)).contains("a token field in an answer with status 400"))
    // Claude Code's revoke declares no field.
    val claude = Exchange.Revoke(Claude, "REFRESHPH", ClaudeLogin)
    assert(refused(respond(claude, """{"token":"x"}""")).contains(Undeclared))

  test("another client's answer keeps its declared tokens, and any other checked write declares none"):
    val asSent = Exchange.Other(LoginExchange.declaredAt(Claude, EndpointKind.Token), Vector(ClaudeLogin))
    val answer = claudeAnswer("another-access", "another-refresh")
    val decision = respond(asSent, answer)
    assertEquals(decision.store, None)
    assertEquals(forwarded(decision), (answer, 0))
    assert(refused(respond(asSent, answer.dropRight(1) + ""","id_token":"x"}""")).contains(Undeclared))
    assertEquals(LoginExchange.declaredAt(Codex, EndpointKind.Revoke), Vector("token"))
    assertEquals(LoginExchange.declaredAt(Claude, EndpointKind.Revoke), Vector.empty)
    val poll = """{"status":"ok","authorization_code":"c","code_verifier":"v","code_challenge":"h"}"""
    val other = Exchange.Other(Vector.empty, Vector.empty)
    assertEquals(forwarded(respond(other, poll)), (poll, 0))
    assert(refused(respond(other, """{"access_token":"x"}""")).contains(Undeclared))

  // ---------------------------------------------------------------------------
  // Issued tokens
  // ---------------------------------------------------------------------------

  private val Registration = Catalog.issueAt("api.anthropic.com", "POST", "/v1/environments/bridge").get(1)
  private val Poll = Catalog.issueAt("api.anthropic.com", "GET", "/v1/environments/e/work/poll").get(1)
  private val Bridge = Catalog.issueAt("api.anthropic.com", "POST", "/v1/code/sessions/s/bridge").get(1)

  private def session(signature: String) = s"sk-ant-si-${jwt("""{"session_id":"cse_1","exp":5000}""", signature)}"

  private def issue(line: TokenIssue, body: String, status: Int = 200, held: StoredLogin = ClaudeLogin) =
    LoginExchange.issued(Claude, line, status, Json, body.getBytes(UTF_8), held, Vector(held), "FRESH", now = 1000)

  private def issuedText(decision: IssueDecision): String =
    decision.outcome match
      case ResponseOutcome.Forward(body, _) => text(body)
      case refused                          => fail(s"not forwarded: $refused")

  private def withheld(decision: IssueDecision): String =
    assertEquals(decision.issued, None)
    decision.outcome match
      case ResponseOutcome.Refuse(reason, _) => reason
      case _                                 => fail("forwarded")

  private def workItem(secret: String) =
    val encoded = java.util.Base64.getEncoder.encodeToString(secret.getBytes(UTF_8))
    s"""{"id":"cse_1","type":"work","secret":"$encoded"}"""

  private def secretOf(item: String): String =
    val encoded = """"secret":"([^"]*)"""".r.findFirstMatchIn(item).get.group(1)
    text(java.util.Base64.getUrlDecoder.decode(encoded))

  test("a registration's and a session bridge's token become placeholders of their own, stored with their expiry"):
    def registration(token: String) =
      s"""{"environment_id":"env_1","environment_secret":"$token","environment_secret_expires_in":2592000}"""
    val registered = issue(Registration, registration("sk-ant-oat01-REALENV"))
    assertEquals(issuedText(registered), registration("sk-ant-oat01-FRESH"))
    val stored = IssuedToken(Placeholder(TokenShape.Opaque, "sk-ant-oat01-FRESH"), "sk-ant-oat01-REALENV", 2593000L)
    assertEquals(registered.issued, Some(stored))
    // The same token again keeps its placeholder, and a registration without the token's expiry is withheld.
    val again = issue(Registration, registration("sk-ant-oat01-REALENV"), held = ClaudeLogin.copy(
      issued = Vector(stored.copy(placeholder = Placeholder(TokenShape.Opaque, "sk-ant-oat01-EARLIER"))),
    ))
    assertEquals((again.issued, issuedText(again)), (None, registration("sk-ant-oat01-EARLIER")))
    assert(withheld(issue(Registration, """{"environment_secret":"t"}""")).contains("without its end"))

    val bridged = issue(Bridge, s"""{"worker_jwt":"${session("REAL")}","expires_in":46800,"worker_epoch":"1"}""")
    assertEquals(
      issuedText(bridged), s"""{"worker_jwt":"${session("FRESH")}","expires_in":46800,"worker_epoch":"1"}""",
    )
    assertEquals(bridged.issued.map(_.ends), Some(5000L))
    assert(withheld(issue(Bridge, """{"worker_jwt":"opaque"}""")).contains("is not a JWT"))

  test("a work item's session token becomes a placeholder in its secret, wherever the secret repeats it"):
    def secret(token: String) =
      s"""{"version":1,"session_ingress_token":"$token","auth":[{"type":"session_ingress","token":"$token"}],""" +
        s""""environment_variables":{"NOTE":"has $token in it"},"sources":[]}"""
    val polled = issue(Poll, workItem(secret(session("REAL"))))
    assertEquals(secretOf(issuedText(polled)), secret(session("FRESH")))
    assertEquals(polled.issued.map(_.token), Some(session("REAL")))
    assertEquals(polled.outcome match
      case ResponseOutcome.Forward(_, echoes) => echoes
      case _                                  => -1, 1)

  test("a poll without work passes, and an answer with a token that the catalog does not name there is withheld"):
    Vector("null", " null\n", "", "{}", """{"id":"cse_1","secret":null}""", """{"secret":""}""").foreach: body =>
      val idle = issue(Poll, body)
      assertEquals((idle.issued, issuedText(idle)), (None, body))
    val own = session("REAL")
    Vector(
      workItem(s"""{"session_ingress_token":"$own","auth":[{"token":"ghs_other"}]}"""),
      workItem(s"""{"session_ingress_token":"$own","environment_secret":"s"}"""),
      workItem("""{"version":1}"""),
      workItem(s"""{"session_ingress_token":"$own"}""").replace("\"id\"", "\"worker_jwt\":\"x\",\"id\""),
      s"""{"session_ingress_token":"$own"}""",
    ).foreach(body => assert(withheld(issue(Poll, body)).contains("does not declare"), body))
    assert(withheld(issue(Poll, """{"secret":"%"}""")).contains("not base64"))
    assert(withheld(issue(Poll, workItem("[]"))).contains("no JSON object"))
    assert(withheld(issue(Poll, """{"secret":7}""")).contains("is not a string"))
    // An error's answer issues nothing, whatever it holds.
    assert(withheld(issue(Bridge, s"""{"worker_jwt":"$own"}""", status = 409)).contains("does not declare"))
    assertEquals(issuedText(issue(Poll, """{"error":"gone"}""", status = 404)), """{"error":"gone"}""")

  test("a checked answer passes without a token, and shows the login's issued tokens as their placeholders"):
    val held = IssuedToken(Placeholder(TokenShape.Jwt, "SIG"), session("REAL"), 5000)
    val login = ClaudeLogin.copy(issued = Vector(held))
    def checked(body: String) = LoginExchange.checkedAnswer(Claude, Json, body.getBytes(UTF_8), Vector(login))
    def passed(body: String) = checked(body) match
      case ResponseOutcome.Forward(bytes, _) => text(bytes)
      case refused                           => fail(s"not forwarded: $refused")
    assertEquals(passed("""{"state":"active","secret":null}"""), """{"state":"active","secret":null}""")
    assertEquals(passed(s"""{"message":"${session("REAL")} ended"}"""), s"""{"message":"${session("SIG")} ended"}""")
    Vector("""{"a":{"refreshed_token":"t"}}""", """{"environment_secret":"t"}""", """{"work":[{"secret":"t"}]}""")
      .foreach(body => assert(checked(body).isInstanceOf[ResponseOutcome.Refuse], body))
