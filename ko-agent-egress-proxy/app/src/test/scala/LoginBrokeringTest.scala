package agentsandbox.egress

import java.nio.charset.StandardCharsets.{ISO_8859_1, UTF_8}
import java.nio.file.{Files, Path}
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import scala.jdk.CollectionConverters.*
import scala.util.Using

import CredentialRewrite.*
import HTTPHelper.*

/** The relay's exchange of a brokered login's writes, over the whole inspected path, against a provider that the
  * test plays. LoginExchangeTest holds the decisions on bodies. */
class LoginBrokeringTest extends munit.FunSuite:
  import LoginFixtures.*
  import RelayFixtures.*

  private val store = FunFixture[Path](
    _ =>
      StoreFixtures.assumePosix()
      Files.createTempDirectory("store"),
    directory => Using.resource(Files.walk(directory))(_.iterator.asScala.toVector).reverse.foreach(Files.delete),
  )

  private def brokering(
    directory: Path,
    refreshMillis: Int = LoginBrokering.RefreshExchangeMillis,
    accounts: Map[String, DeclaredAccount] = Map.empty,
  ) =
    LoginBrokering(Catalog, LoginStore(directory), SecureRandom(), refreshMillis, report = _ => (), accounts = accounts)

  private val Writes = Map("/" -> Set("read", "POST", "PUT", "PATCH", "DELETE"))

  /** A request as the provider received it. */
  private case class Seen(head: String, body: String)

  /** What one request left: the client's bytes, the request that reached the provider, and the audit lines. */
  private case class Outcome(client: String, seen: Option[Seen], log: Vector[String]):
    def status: String = client.linesIterator.nextOption().getOrElse("")
    def body: String = client.substring(client.indexOf("\r\n\r\n") + 4)
    def headers: String = client.substring(0, math.max(0, client.indexOf("\r\n\r\n")))

  /** One request through the proxy to a provider that answers `answer`'s bytes and closes. `sending` is the
    * client's part, which by default writes the request at once. */
  private def exchange(
    logins: LoginBrokering,
    host: String,
    request: String,
    sending: (java.net.Socket, String) => Unit = writeFlushed,
    credentials: Vector[BrokeredCredential] = Vector.empty,
    scopes: Map[String, Set[String]] = Writes,
  )(answer: Seen => String): Outcome =
    val client = AtomicReference("")
    val seen = AtomicReference(Option.empty[Seen])
    val log = inspectedExchange(
      host, credentials, scopes,
      send = tls =>
        sending(tls, request)
        client.set(String(tls.getInputStream.readAllBytes(), ISO_8859_1)),
      serve = tls =>
        val head = String(readHttpHeader(tls.getInputStream, 64 * 1024), ISO_8859_1)
        val length = head.linesIterator.collectFirst { case s"Content-Length: $count" => count.toInt }.getOrElse(0)
        val received = Seen(head, String(tls.getInputStream.readNBytes(length), UTF_8))
        seen.set(Some(received))
        tls.getOutputStream.write(answer(received).getBytes(ISO_8859_1))
        tls.getOutputStream.flush(),
      lock = CredentialLock.locks(CredentialCatalog.Image, _ => scopes, credentials, logins.declared).get(host),
      logins = Some(logins),
    )
    Outcome(client.get, seen.get, log)

  private def post(host: String, path: String, body: String, headers: String = "", json: Boolean = true): String =
    val contentType = if json then "application/json" else "application/x-www-form-urlencoded"
    s"POST $path HTTP/1.1\r\nHost: $host\r\nContent-Type: $contentType\r\n${headers}Content-Length: " +
      s"${body.getBytes(UTF_8).length}\r\n\r\n$body"

  private def ok(body: String, contentType: String = "application/json"): String =
    s"HTTP/1.1 200 OK\r\nContent-Type: $contentType\r\nContent-Length: ${body.getBytes(UTF_8).length}\r\n\r\n$body"

  private def claudeAnswer(access: String, refresh: String, more: String = ""): String =
    s"""{"token_type":"Bearer","access_token":"$access","refresh_token":"$refresh","expires_in":28800,""" +
      """"scope":"user:inference user:profile","account":{"uuid":"user-1","email_address":"a@example.com"},""" +
      s""""organization":{"uuid":"org-1","name":"Org"}$more}"""

  private def field(json: String, name: String): String =
    s""""$name":"([^"]*)"""".r.findFirstMatchIn(json).map(_.group(1)).getOrElse(fail(s"no $name in $json"))

  private val SignInBody =
    s"""{"grant_type":"authorization_code","client_id":"$ClaudeSubscription","code":"c","code_verifier":"v"}"""

  private def refreshBody(token: String) =
    s"""{"grant_type":"refresh_token","client_id":"$ClaudeSubscription","refresh_token":"$token"}"""

  /** A Claude sign-in on the store, and the placeholders that its client received. */
  private def signedIn(logins: LoginBrokering): (String, String) =
    val outcome = exchange(logins, "platform.claude.com", post("platform.claude.com", "/v1/oauth/token", SignInBody)):
      _ => ok(claudeAnswer("sk-ant-oat01-REALACCESS1", "sk-ant-ort01-REALREFRESH1"))
    assertEquals(outcome.status, "HTTP/1.1 200 OK", outcome.client)
    (field(outcome.body, "access_token"), field(outcome.body, "refresh_token"))

  private def encoded(text: String) = java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(text.getBytes(UTF_8))

  private val CodexLogin = StoredLogin(
    Placeholder(TokenShape.Jwt, "ACCESSSIG"), s"${encoded("{}")}.${encoded("""{"sub":"user-1"}""")}.REALSIGNATURE",
    Placeholder(TokenShape.Opaque, "REFRESHPH"), "realrefresh",
    Some(Placeholder(TokenShape.Jwt, "IDSIG")),
    StoredAccount(Some("user-1"), None, Some("workspace-1"), Vector("openid", "email"), Some("a@example.com")),
  )

  store.test("a sign-in reaches the provider whole and as sent, and its client with placeholders that the store holds"):
    directory =>
      val logins = brokering(directory)
      val chunked = s"${Integer.toHexString(SignInBody.length)}\r\n$SignInBody\r\n0\r\n\r\n"
      val request = "POST /v1/oauth/token HTTP/1.1\r\nHost: platform.claude.com\r\nContent-Type: application/json\r\n" +
        s"Expect: 100-continue\r\nAccept-Encoding: gzip, br\r\nTransfer-Encoding: chunked\r\n\r\n$chunked"
      val answered = claudeAnswer("sk-ant-oat01-REALACCESS1", "sk-ant-ort01-REALREFRESH1")
      // The client holds its body back until the proxy's own 100 arrives, marked as no origin's.
      val continued = AtomicReference("")
      def waiting(tls: java.net.Socket, whole: String): Unit =
        val headEnd = whole.indexOf("\r\n\r\n") + 4
        writeFlushed(tls, whole.take(headEnd))
        tls.setSoTimeout(10_000)
        continued.set(String(tls.getInputStream.readNBytes(AgentEgressProxy.OwnContinue.length), ISO_8859_1))
        writeFlushed(tls, whole.drop(headEnd))
      val outcome = exchange(logins, "platform.claude.com", request, waiting): _ =>
        // Chunked by the provider: the client receives a length of the rewritten body's own.
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n" +
          s"${Integer.toHexString(answered.length)}\r\n$answered\r\n0\r\n\r\n"
      val seen = outcome.seen.get
      assertEquals(seen.body, SignInBody)
      assert(seen.head.contains(s"\r\nContent-Length: ${SignInBody.length}\r\n"), seen.head)
      assert(seen.head.contains("\r\nAccept-Encoding: identity\r\n"), seen.head)
      Vector("Transfer-Encoding", "Expect", "gzip").foreach(absent => assert(!seen.head.contains(absent), seen.head))
      assertEquals(continued.get, AgentEgressProxy.OwnContinue)
      assert(outcome.client.startsWith("HTTP/1.1 200 OK\r\n"), outcome.client)
      val response = outcome.client
      val body = response.substring(response.indexOf("\r\n\r\n") + 4)
      Vector("REALACCESS1", "REALREFRESH1", "Transfer-Encoding").foreach: absent =>
        assert(!response.contains(absent), response)
      assert(response.contains(s"\r\nContent-Length: ${body.length}\r\n"), response)
      assert(field(body, "access_token").matches("sk-ant-oat01-[A-Za-z0-9]{22}"), body)
      val held = logins.logins()("claude")
      assertEquals(held.accessToken, "sk-ant-oat01-REALACCESS1")
      assertEquals(held.resolveRefresh(field(body, "refresh_token")), Some("sk-ant-ort01-REALREFRESH1"))
      assertEquals(held.account.email, Some("a@example.com"))
      assertEquals(
        outcome.log,
        Vector(
          "allow platform.claude.com POST /v1/oauth/token chunked id=1 login=claude:sign-in -> 127.0.0.1",
          s"chunked-end platform.claude.com POST /v1/oauth/token id=1 send=${SignInBody.length}",
        ),
      )

  store.test("a refresh carries the newest real token under its own length, and the placeholders stay"): directory =>
    val logins = brokering(directory)
    val (access, refresh) = signedIn(logins)
    def refreshed(count: Int) =
      exchange(logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody(refresh))): _ =>
        ok(claudeAnswer(s"sk-ant-oat01-REALACCESS$count", s"sk-ant-ort01-REALREFRESH$count"))
    val first = refreshed(2)
    val sent = refreshBody("sk-ant-ort01-REALREFRESH1")
    assertEquals(first.seen.get.body, sent)
    assert(first.seen.get.head.contains(s"\r\nContent-Length: ${sent.length}\r\n"), first.seen.get.head)
    assertEquals(field(first.body, "access_token"), access)
    assertEquals(field(first.body, "refresh_token"), refresh)
    // The log keeps the length that the client declared.
    assertEquals(
      first.log,
      Vector(
        s"allow api.anthropic.com POST /v1/oauth/token content-length=${refreshBody(refresh).length} id=1 " +
          "login=claude:refresh -> 127.0.0.1",
      ),
    )
    // One client that refreshes twice sends the token that the first refresh brought.
    assertEquals(refreshed(3).seen.get.body, refreshBody("sk-ant-ort01-REALREFRESH2"))
    assertEquals(logins.logins()("claude").accessToken, "sk-ant-oat01-REALACCESS3")

    // The access placeholder resolves at the login's API host, and nowhere else.
    def messages(host: String) =
      exchange(logins, host, post(host, "/v1/messages", "{}", s"Authorization: Bearer $access\r\n"))(_ => ok("{}"))
    val resolved = messages("api.anthropic.com")
    assert(resolved.seen.get.head.contains("\r\nAuthorization: Bearer sk-ant-oat01-REALACCESS3\r\n"), resolved.seen)
    assertEquals(
      resolved.log,
      Vector("allow api.anthropic.com POST /v1/messages inject=login:claude content-length=2 id=1 cred=1 -> 127.0.0.1"),
    )
    val elsewhere = messages("chatgpt.com")
    assert(elsewhere.seen.get.head.contains(s"\r\nAuthorization: Bearer $access\r\n"), elsewhere.seen)
    assertEquals(elsewhere.log, Vector("allow chatgpt.com POST /v1/messages content-length=2 id=1 cred=1 -> 127.0.0.1"))

  store.test("a refresh with a token that is not the volume's placeholder is refused before the provider hears"):
    directory =>
      val logins = brokering(directory)
      signedIn(logins)
      val outcome = exchange(
        logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody("sk-ant-ort01-REAL")),
      )(_ => ok("{}"))
      assertEquals(outcome.seen, None)
      assertEquals(outcome.status, "HTTP/1.1 403 Forbidden")
      assert(outcome.body.contains(RefusalAdvice.loginSignInAgain), outcome.body)
      assertEquals(
        outcome.log,
        Vector(
          "deny api.anthropic.com POST /v1/oauth/token token request: a refresh token that is not this volume's " +
            "placeholder",
        ),
      )

  store.test("a refresh's answer that the proxy does not forward is a 502, after the store holds its tokens"):
    directory =>
      val logins = brokering(directory)
      val (_, refresh) = signedIn(logins)
      val outcome =
        exchange(logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody(refresh))): _ =>
          ok(claudeAnswer("sk-ant-oat01-REALACCESS2", "sk-ant-ort01-REALREFRESH2", ""","session_token":"s""""))
      assertEquals(outcome.status, "HTTP/1.1 502 Bad Gateway")
      assert(outcome.headers.contains("error=http_protocol_error"), outcome.headers)
      assert(!outcome.client.contains("REAL"), outcome.client)
      assert(outcome.body.contains(RefusalAdvice.loginResponse), outcome.body)
      assertEquals(
        outcome.log.last,
        "deny api.anthropic.com POST /v1/oauth/token id=1 token response: a token field that the catalog does not " +
          "declare for the path",
      )
      assertEquals(logins.logins()("claude").refreshToken, "sk-ant-ort01-REALREFRESH2")

  store.test("a revoke drops the login before the provider hears, and the answer repeats the placeholder"):
    directory =>
      val logins = brokering(directory)
      val volume = LoginStore(directory)
      volume.update(held => (held + ("codex" -> CodexLogin), ()))
      def revoke(token: String)(answer: Seen => String) = exchange(
        logins, "auth.openai.com",
        post("auth.openai.com", "/oauth/revoke", s"token=$token&token_type_hint=refresh_token", json = false),
      )(answer)
      val heldWhenForwarded = AtomicReference(Map("unset" -> CodexLogin))
      val outcome = revoke("REFRESHPH"): _ =>
        heldWhenForwarded.set(volume.logins())
        ok("""{"token":"realrefresh"}""")
      assertEquals(heldWhenForwarded.get, Map.empty[String, StoredLogin])
      assertEquals(outcome.seen.get.body, "token=realrefresh&token_type_hint=refresh_token")
      assertEquals(outcome.body, """{"token":"REFRESHPH"}""")
      assert(outcome.log.head.endsWith("id=1 login=codex:revoke -> 127.0.0.1"), outcome.log.head)
      // The retired placeholder revokes nothing, and passes as sent.
      val again = revoke("REFRESHPH")(_ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
      assertEquals(again.seen.get.body, "token=REFRESHPH&token_type_hint=refresh_token")
      assert(again.log.head.endsWith("id=1 login=codex:other-token -> 127.0.0.1"), again.log.head)

  store.test("another client's token request passes as sent, marked, and changes no login"): directory =>
    val logins = brokering(directory)
    signedIn(logins)
    val before = logins.logins()
    val body = """{"grant_type":"authorization_code","client_id":"another-client","code":"c"}"""
    val answered = claudeAnswer("sk-ant-oat01-ANOTHERS", "sk-ant-ort01-ANOTHERS")
    val outcome =
      exchange(logins, "platform.claude.com", post("platform.claude.com", "/v1/oauth/token", body))(_ => ok(answered))
    assertEquals(outcome.seen.get.body, body)
    assertEquals(outcome.body, answered)
    assertEquals(logins.logins(), before)
    assert(outcome.log.head.endsWith("id=1 login=claude:other-client -> 127.0.0.1"), outcome.log.head)

  store.test("a write under a checked prefix that is no endpoint is checked for tokens and for echoes"): directory =>
    val logins = brokering(directory)
    LoginStore(directory).update(held => (held + ("codex" -> CodexLogin), ()))
    def poll(answer: String) = exchange(
      logins, "auth.openai.com",
      post("auth.openai.com", "/api/accounts/deviceauth/token", """{"device_auth_id":"d"}"""),
    )(_ => answer)
    val pending = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n" +
      """{"error":{"code":"pending"}}  """
    val passed = poll(pending)
    assertEquals(passed.client.replace("Connection: close\r\n", ""), pending)
    assertEquals(
      passed.log,
      Vector("allow auth.openai.com POST /api/accounts/deviceauth/token content-length=22 id=1 -> 127.0.0.1"),
    )
    assertEquals(poll(ok("""{"access_token":"t"}""")).status, "HTTP/1.1 502 Bad Gateway")
    // A real token of the volume's login outside a declared field reaches the client as its placeholder.
    val echoed = poll(ok("""{"error_description":"realrefresh is not realrefresh"}"""))
    assertEquals(echoed.body, """{"error_description":"REFRESHPH is not REFRESHPH"}""")
    assertEquals(
      echoed.log.last,
      "token-echo auth.openai.com POST /api/accounts/deviceauth/token id=1 replaced=2",
    )

  store.test("a body over the bound or with a content coding is refused, however it is framed"): directory =>
    val logins = brokering(directory)
    val long = "x" * (TokenBody.MaxBytes + 1)
    def answered(response: String) = exchange(
      logins, "auth.openai.com", post("auth.openai.com", "/oauth/token/other", "{}"),
    )(_ => response)
    Vector(
      s"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: ${long.length}\r\n\r\n",
      s"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n" +
        s"${Integer.toHexString(long.length)}\r\n$long\r\n0\r\n\r\n",
      s"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n$long",
    ).foreach: response =>
      val outcome = answered(response)
      assertEquals(outcome.status, "HTTP/1.1 502 Bad Gateway")
      assert(outcome.headers.contains("error=http_response_body_size"), outcome.headers)
      assert(!outcome.client.contains("xxxx"), "a byte of the body reached the client")
    val coded = answered("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\nzz")
    assert(coded.headers.contains("error=http_response_content_coding"), coded.headers)
    // A token request over the bound is refused on its declared length, before the provider hears.
    val request = "POST /oauth/token HTTP/1.1\r\nHost: auth.openai.com\r\nContent-Type: application/json\r\n" +
      s"Content-Length: ${long.length}\r\n\r\n"
    val refused = exchange(logins, "auth.openai.com", request)(_ => ok("{}"))
    assertEquals(refused.seen, None)
    assertEquals(refused.status, "HTTP/1.1 403 Forbidden")

  store.test("a 204 and an interim head reach the client without a framing header"): directory =>
    val outcome = exchange(
      brokering(directory), "auth.openai.com", post("auth.openai.com", "/oauth/revoke", "token=t", json = false),
    ): _ =>
      "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\nContent-Length: 4\r\n\r\n" +
        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nX-Kept: yes\r\n\r\n"
    assertEquals(
      outcome.client,
      "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n" +
        "HTTP/1.1 204 No Content\r\nX-Kept: yes\r\nConnection: close\r\n\r\n",
    )

  store.test("an interim head reaches the client before the proxy's answer to a response that it withholds"):
    directory =>
      val outcome = exchange(
        brokering(directory), "platform.claude.com", post("platform.claude.com", "/v1/oauth/token", SignInBody),
      ): _ =>
        "HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n" + ok("""{"session_token":"s"}""")
      assert(outcome.client.startsWith("HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 502 Bad Gateway\r\n"),
        outcome.client)

  store.test("a write at a brokered login's host has one spelling, and a credential-creating route is refused"):
    directory =>
      val logins = brokering(directory)
      def refusal(host: String, path: String) =
        val outcome = exchange(logins, host, post(host, path, SignInBody))(_ => ok("{}"))
        (outcome.status, outcome.seen.isDefined, outcome.log.head)
      // api.anthropic.com routes this spelling as /v1/oauth/token, outside the checked prefix.
      assertEquals(
        refusal("api.anthropic.com", "//v1/oauth/token"),
        ("HTTP/1.1 403 Forbidden", false, "deny api.anthropic.com POST //v1/oauth/token an empty segment in the path"),
      )
      assertEquals(refusal("api.anthropic.com", "/v1/messages;x")(0), "HTTP/1.1 403 Forbidden")
      val route = refusal("api.anthropic.com", "/api/oauth/claude_cli/create_api_key")
      assertEquals(route(0), "HTTP/1.1 403 Forbidden")
      assert(!route(1) && route(2).contains("a write that answers with a new credential"), route.toString)
      // A read is refused and checked nowhere by its path, and a host that no login names keeps the ruleset's rule.
      val read = exchange(logins, "api.anthropic.com", "GET //v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n"):
        _ => ok("{}")
      assertEquals(read.status, "HTTP/1.1 200 OK")
      assertEquals(refusal("docs.example", "//v1/oauth/token")(0), "HTTP/1.1 200 OK")

  private def claims(signature: String) =
    s"sk-ant-si-${encoded("{}")}.${encoded("""{"session_id":"cse_1","exp":4102444800}""")}.$signature"

  private val EnvironmentAnswer =
    """{"environment_id":"env_1","environment_secret":"sk-ant-oat01-REALENV","environment_secret_expires_in":2592000}"""

  private def api(method: String, path: String, token: String, body: String = "") =
    val framing =
      if method == "GET" then "" else s"Content-Type: application/json\r\nContent-Length: ${body.length}\r\n"
    s"$method $path HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer $token\r\n$framing\r\n$body"

  private def workItem(token: String, padding: Int = 0) =
    val secret = s"""{"session_ingress_token":"$token","auth":[{"token":"$token"}],"pad":"${"x" * padding}"}"""
    s"""{"id":"cse_1","secret":"${encoded(secret)}"}"""

  private def sessionToken(item: String): String =
    field(String(java.util.Base64.getUrlDecoder.decode(field(item, "secret")), UTF_8), "session_ingress_token")

  /** A request of Remote Control that the provider answers 200, with no real token in what the client gets, and the
    * bearer that the provider got. */
  private def remote(logins: LoginBrokering, method: String, path: String, token: String)(
    answer: String,
  ): (Outcome, String) =
    val body = if method == "GET" then "" else "{}"
    val outcome = exchange(logins, "api.anthropic.com", api(method, path, token, body))(_ => ok(answer))
    assertEquals(outcome.status, "HTTP/1.1 200 OK", outcome.client)
    assert(!outcome.client.contains("REAL"), outcome.client)
    assert(outcome.log.head.contains(" inject=login:claude "), outcome.log.head)
    assert(!outcome.log.mkString.contains("token-echo"), outcome.log.toString)
    val bearer =
      outcome.seen.get.head.linesIterator.collectFirst { case s"Authorization: Bearer $token" => token }
    (outcome, bearer.get)

  store.test("claude remote-control's tokens reach the sandbox as placeholders, and the provider as issued"):
    directory =>
      val logins = brokering(directory)
      val (access, _) = signedIn(logins)
      val (registered, asking) = remote(logins, "POST", "/v1/environments/bridge", access)(EnvironmentAnswer)
      assertEquals(asking, "sk-ant-oat01-REALACCESS1")
      val environment = field(registered.body, "environment_secret")
      assert(environment != access && environment.startsWith("sk-ant-oat01-"), environment)
      val poll = "/v1/environments/env_1/work/poll"
      assertEquals(remote(logins, "GET", s"$poll?block_ms=1", environment)("null")(0).body, "null")
      // A work item longer than a token response may be.
      val (polled, polling) =
        remote(logins, "GET", poll, environment)(workItem(claims("REALSESSION1"), padding = 100_000))
      assertEquals(polling, "sk-ant-oat01-REALENV")
      val first = sessionToken(polled.body)
      val second = sessionToken(remote(logins, "GET", poll, environment)(workItem(claims("REALSESSION2")))(0).body)
      // Each placeholder keeps its own token.
      val held = logins.logins()("claude")
      assertEquals(Vector(first, second).flatMap(held.resolve), Vector(claims("REALSESSION1"), claims("REALSESSION2")))
      val beat = "/v1/code/sessions/cse_1/worker/heartbeat"
      assertEquals(remote(logins, "POST", beat, first)("{}")(1), claims("REALSESSION1"))

  store.test("a declaring launch passes /remote-control's token, which outlasts a refresh and ends with a sign-in"):
    directory =>
      val declared = Map("claude" -> DeclaredAccount(AccountLabel.Email, "a@example.com"))
      val logins = brokering(directory, accounts = declared)
      val (access, refresh) = signedIn(logins)
      val (bridged, _) = remote(logins, "POST", "/v1/code/sessions/cse_1/bridge", access):
        s"""{"worker_jwt":"${claims("REALWORKER")}","expires_in":46800}"""
      exchange(logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody(refresh))): _ =>
        ok(claudeAnswer("sk-ant-oat01-REALACCESS2", "sk-ant-ort01-REALREFRESH2"))
      assertEquals(logins.logins()("claude").accessToken, "sk-ant-oat01-REALACCESS2")
      val worker = field(bridged.body, "worker_jwt")
      assertEquals(remote(logins, "GET", "/v1/code/sessions/cse_1/worker", worker)("{}")(1), claims("REALWORKER"))
      signedIn(logins)
      assertEquals(logins.logins()("claude").issued, Vector.empty)

  store.test("a token is issued under the login's placeholder, and another key's poll passes as sent"): directory =>
    val logins = brokering(directory)
    val (access, _) = signedIn(logins)
    def register(token: String)(answer: Seen => String) =
      exchange(logins, "api.anthropic.com", api("POST", "/v1/environments/bridge", token, "{}"))(answer)
    val foreign = register("sk-ant-foreign")(_ => ok(EnvironmentAnswer))
    assertEquals((foreign.status, foreign.seen), ("HTTP/1.1 403 Forbidden", None))
    assert(foreign.body.contains(RefusalAdvice.loginIssue), foreign.body)
    // A self-hosted environment's worker polls under the user's own key, and its answer passes as sent.
    val poll = "/v1/environments/env_1/work/poll"
    val item = workItem(claims("OWN"))
    assertEquals(exchange(logins, "api.anthropic.com", api("GET", poll, "own-key"))(_ => ok(item)).body, item)
    // A read has one spelling only under the login's placeholder, where its path selects the rewrite.
    def spelled(token: String) = exchange(logins, "api.anthropic.com", api("GET", s"/$poll", token))(_ => ok(item))
    assertEquals(spelled("own-key").status, "HTTP/1.1 200 OK")
    assertEquals((spelled(access).status, spelled(access).seen), ("HTTP/1.1 403 Forbidden", None))

    val undeclared = exchange(logins, "api.anthropic.com", api("POST", "/v1/environments/env_1/x", access, "{}")):
      _ => ok("""{"environment_secret":"REAL"}""")
    assertEquals(undeclared.status, "HTTP/1.1 502 Bad Gateway")
    assert(!undeclared.client.contains("REAL"), undeclared.client)

  store.test("a request for an issued token carries one credential, the login's placeholder"): directory =>
    val logins = brokering(directory)
    val (access, _) = signedIn(logins)
    val own = s"Authorization: Bearer $access\r\n"
    val poll = "/v1/environments/env_1/work/poll"
    def refused(line: String, credentials: String): Unit =
      val request = s"$line HTTP/1.1\r\nHost: api.anthropic.com\r\n$credentials\r\n"
      val outcome = exchange(logins, "api.anthropic.com", request)(_ => ok(EnvironmentAnswer))
      assertEquals((outcome.status, outcome.seen), ("HTTP/1.1 403 Forbidden", None), credentials)
      assert(outcome.body.contains(RefusalAdvice.loginIssue), outcome.body)
    refused("POST /v1/environments/bridge", s"${own}x-api-key: foreign\r\nContent-Length: 0\r\n")
    refused("POST /v1/environments/bridge", s"Authorization: Bearer foreign\r\n${own}Content-Length: 0\r\n")
    refused(s"GET $poll", s"x-api-key: foreign\r\n$own")
    refused(s"GET $poll", s"${own}Authorization: Bearer foreign\r\n")
    refused(s"GET $poll", own + own)
    // A binding's value in a header that no accepts line names is a second credential too.
    val binding = CredentialGrammar.parseBinding("OWN_KEY@api.anthropic.com:X-Own-Key").toOption.get
    val bound = exchange(
      logins, "api.anthropic.com",
      s"GET $poll HTTP/1.1\r\nHost: api.anthropic.com\r\n${own}X-Own-Key: OWNPH\r\n\r\n",
      credentials = Vector(BrokeredCredential(binding, "OWNPH", "own-value")),
    )(_ => ok("null"))
    assertEquals((bound.status, bound.seen), ("HTTP/1.1 403 Forbidden", None))

  store.test("a revoke of another token leaves the store as it is, a token that ended long ago included"): directory =>
    val logins = brokering(directory)
    signedIn(logins)
    val volume = LoginStore(directory)
    val ended = IssuedToken(Placeholder(TokenShape.Opaque, "ENDEDPH"), "ended", 1)
    volume.update(held => (held + ("claude" -> held("claude").copy(issued = Vector(ended))), ()))
    val body = """{"token":"sk-ant-ort01-FROM-BEFORE"}"""
    val outcome =
      exchange(logins, "platform.claude.com", post("platform.claude.com", "/v1/oauth/token/revoke", body)): _ =>
        ok("{}")
    assertEquals((outcome.status, outcome.seen.map(_.body)), ("HTTP/1.1 200 OK", Some(body)))
    assertEquals(volume.logins()("claude").issued, Vector(ended))

  store.test("an answer is withheld when the login that asked ended meanwhile, with or without a token"): directory =>
    val logins = brokering(directory)
    val (access, _) = signedIn(logins)
    val volume = LoginStore(directory)
    val registered = IssuedToken(Placeholder(TokenShape.Opaque, "ENVPH"), "sk-ant-oat01-REALENV", Long.MaxValue)
    val login = volume.logins()("claude").copy(issued = Vector(registered))
    def ending(path: String, answer: String, token: String, after: Map[String, StoredLogin]) =
      volume.update(_ => (Map("claude" -> login), ()))
      val request = if path.endsWith("poll") then api("GET", path, token) else api("POST", path, token, "{}")
      val outcome = exchange(logins, "api.anthropic.com", request):
        _ =>
          volume.update(_ => (after, ()))
          ok(answer)
      assertEquals(outcome.status, "HTTP/1.1 502 Bad Gateway", path)
      assert(!outcome.client.contains("REAL"), outcome.client)
      assertEquals(volume.logins(), after)
    val replaced = Map("claude" -> login.copy(access = Placeholder(TokenShape.Opaque, "NEXT"), issued = Vector.empty))
    // The answers repeat a token that the login holds, bring a new one, and bring none.
    ending("/v1/environments/bridge", EnvironmentAnswer, access, replaced)
    ending("/v1/environments/env_1/work/poll", workItem(claims("REALSESSION")), "ENVPH", Map.empty)
    ending("/v1/environments/env_1/work/poll", "null", "ENVPH", Map.empty)

  store.test("two answers with one token share its placeholder, whichever the store holds first"): directory =>
    val logins = brokering(directory)
    val (access, _) = signedIn(logins)
    val volume = LoginStore(directory)
    val first = IssuedToken(Placeholder(TokenShape.Opaque, "sk-ant-oat01-FIRST"), "sk-ant-oat01-REALENV", Long.MaxValue)
    val outcome = exchange(logins, "api.anthropic.com", api("POST", "/v1/environments/bridge", access, "{}")): _ =>
      volume.update(held => (held + ("claude" -> held("claude").copy(issued = Vector(first))), ()))
      ok(EnvironmentAnswer)
    assertEquals(field(outcome.body, "environment_secret"), "sk-ant-oat01-FIRST")
    assertEquals(volume.logins()("claude").issued, Vector(first))

  store.test("an issued token that would fill the store is withheld, and a sign-in makes room"): directory =>
    val logins = brokering(directory)
    val (access, _) = signedIn(logins)
    LoginStore(directory).update: held =>
      val full = (1 to 140).map: index =>
        IssuedToken(Placeholder(TokenShape.Opaque, s"PH$index"), "t" * 4_000 + index, Long.MaxValue)
      (held + ("claude" -> held("claude").copy(issued = full.toVector)), ())
    val register = api("POST", "/v1/environments/bridge", access, "{}")
    val refused = exchange(logins, "api.anthropic.com", register)(_ => ok(EnvironmentAnswer))
    assertEquals(refused.status, "HTTP/1.1 502 Bad Gateway")
    assert(refused.body.contains(RefusalAdvice.loginIssuedFull("claude")), refused.body)
    assertEquals(logins.logins()("claude").issued.size, 140)
    val (renewed, _) = signedIn(logins)
    val registered =
      exchange(logins, "api.anthropic.com", api("POST", "/v1/environments/bridge", renewed, "{}")): _ =>
        ok(EnvironmentAnswer)
    assertEquals(registered.status, "HTTP/1.1 200 OK", registered.client)

  store.test("a route for the placeholder alone is refused with the login's token, and passes with an own key"):
    directory =>
      val logins = brokering(directory)
      LoginStore(directory).update(held => (held + ("opencode" -> CodexLogin), ()))
      val binding = CredentialGrammar.parseBinding("OPENAI_API_KEY@api.openai.com").fold(fail(_), identity)
      val bound = Vector(BrokeredCredential(binding, "KEYPH", "sk-bound"))
      def sent(authorization: String) =
        val path = "/v1/realtime/client_secrets"
        val request = post("api.openai.com", path, "{}", s"Authorization: $authorization\r\n")
        exchange(logins, "api.openai.com", request, credentials = bound)(_ => ok("""{"value":"ek_1"}"""))
      val placeholder = s"${encoded("{}")}.${encoded("""{"sub":"user-1"}""")}.ACCESSSIG"
      Vector(s"Bearer $placeholder", s"bearer  $placeholder").foreach: authorization =>
        val refused = sent(authorization)
        assertEquals((refused.status, refused.seen), ("HTTP/1.1 403 Forbidden", None))
        assert(refused.log.head.endsWith("a write that answers with a new credential, at a host of the opencode login"))
      val own = sent("Bearer sk-own")
      assertEquals((own.status, own.body), ("HTTP/1.1 200 OK", """{"value":"ek_1"}"""))
      // The user's key that the launch brokers is substituted, and is not the login's token.
      val brokeredKey = sent("Bearer KEYPH")
      assertEquals(brokeredKey.status, "HTTP/1.1 200 OK")
      assert(brokeredKey.seen.get.head.contains("\r\nAuthorization: Bearer sk-bound\r\n"), brokeredKey.seen.get.head)
      // A placeholder that resolves nothing authenticates nothing, so it passes as sent.
      assert(sent(s"Bearer ${placeholder.replace("ACCESSSIG", "RETIRED")}").seen.isDefined)

  store.test("Codex's and OpenCode's logins share a store, and a second OpenCode account replaces the first alone"):
    directory =>
      val logins = brokering(directory)
      val auth = "auth.openai.com"
      def signIn(path: String, clientId: String, user: String): String =
        def jwt(signature: String) =
          val claims = s"""{"sub":"$user","email":"$user@example.com","email_verified":true,""" +
            """"https://api.openai.com/auth":{"chatgpt_account_id":"workspace-1"}}"""
          s"${encoded("{}")}.${encoded(claims)}.$signature"
        val body = s"grant_type=authorization_code&client_id=$clientId&code=c&code_verifier=v"
        val outcome = exchange(logins, auth, post(auth, path, body, json = false)): _ =>
          ok(
            s"""{"access_token":"${jwt(s"REALACCESS-$user")}","refresh_token":"REALREFRESH-$user",""" +
              s""""id_token":"${jwt("IDTOKEN")}","token_type":"Bearer","scope":"openid email"}""",
          )
        assertEquals(outcome.status, "HTTP/1.1 200 OK", outcome.client)
        Vector(s"REALACCESS-$user", s"REALREFRESH-$user").foreach: real =>
          assert(!outcome.body.contains(real), outcome.body)
        field(outcome.body, "access_token")
      // The last part of the bearer that the provider receives: the real token's signature where one resolved.
      def sent(host: String, access: String): String =
        val seen = exchange(logins, host, post(host, "/v1/responses", "{}", s"Authorization: Bearer $access\r\n"))(
          _ => ok("{}")).seen.get
        seen.head.linesIterator.collectFirst { case s"Authorization: Bearer $token" => token.split('.').last }.get

      val codex = signIn("/oauth/token", CodexClient, "codex-user")
      val first = signIn("/api/accounts/oauth/token", "oaiapp_first", "first")
      assertEquals(sent("chatgpt.com", codex), "REALACCESS-codex-user")
      assertEquals(sent("api.openai.com", first), "REALACCESS-first")

      val second = signIn("/api/accounts/oauth/token", "oaiapp_second", "second")
      assertEquals(sent("api.openai.com", second), "REALACCESS-second")
      assertEquals(sent("api.openai.com", first), first.split('.').last)
      assertEquals(sent("chatgpt.com", codex), "REALACCESS-codex-user")
      assertEquals(logins.logins().view.mapValues(_.account.user).toMap,
        Map("codex" -> Some("codex-user"), "opencode" -> Some("second")))

  store.test("a refresh's exchange past its bound ends as a timed-out origin, and the store keeps the old token"):
    directory =>
      val logins = brokering(directory, refreshMillis = 300)
      val (_, refresh) = signedIn(logins)
      val outcome =
        exchange(logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody(refresh))): _ =>
          Thread.sleep(3_000)
          ok(claudeAnswer("sk-ant-oat01-REALACCESS2", "sk-ant-ort01-REALREFRESH2"))
      assertEquals(outcome.status, "HTTP/1.1 502 Bad Gateway")
      assert(outcome.headers.contains("error=http_response_timeout"), outcome.headers)
      assertEquals(
        outcome.log.last, "error api.anthropic.com POST /v1/oauth/token id=1 origin: no whole response within 300 ms",
      )
      assertEquals(logins.logins()("claude").refreshToken, "sk-ant-ort01-REALREFRESH1")

  store.test("the proxy reports the logins at its start and after a sign-in or a revoke, never after a refresh"):
    directory =>
      val lines = java.util.concurrent.ConcurrentLinkedQueue[String]()
      val at = java.time.Instant.parse("2026-12-19T10:00:00.123456Z")
      val logins = LoginBrokering(Catalog, LoginStore(directory), SecureRandom(), report = lines.add(_), now = () => at)
      def reported() =
        val seen = lines.asScala.toVector
        lines.clear()
        seen
      logins.reportLogins()
      assertEquals(reported(), Vector(s"logins reported: $at {}"))
      val (_, refresh) = signedIn(logins)
      val signedInLine = s"""logins reported: $at {"claude": {"email": "a@example.com", "account-id": "user-1", """ +
        """"organization-name": "Org"}}"""
      assertEquals(reported(), Vector(signedInLine))
      assertEquals(LoginReport.parse(signedInLine).map(_.logins("claude").organizationName), Some(Some("Org")))
      exchange(logins, "api.anthropic.com", post("api.anthropic.com", "/v1/oauth/token", refreshBody(refresh))): _ =>
        ok(claudeAnswer("sk-ant-oat01-REALACCESS2", "sk-ant-ort01-REALREFRESH2"))
      assertEquals(reported(), Vector.empty)
      val revoked = exchange(
        logins, "platform.claude.com",
        post("platform.claude.com", "/v1/oauth/token/revoke", s"""{"token":"$refresh"}"""),
      )(_ => ok("{}"))
      assertEquals(revoked.status, "HTTP/1.1 200 OK", revoked.client)
      assertEquals(reported(), Vector(s"logins reported: $at {}"))

  store.test("a declaring launch accepts the login's placeholder only while the store names the declared account"):
    directory =>
      val other = DeclaredAccount(AccountLabel.Email, "b@example.com")
      val declaring = brokering(directory, accounts = Map("claude" -> other))
      val undeclared = brokering(directory)
      def message(logins: LoginBrokering, token: String, scopes: Map[String, Set[String]] = Writes) =
        val request = post("api.anthropic.com", "/v1/messages", "{}", s"Authorization: Bearer $token\r\n")
        exchange(logins, "api.anthropic.com", request, scopes = scopes)(_ => ok("{}"))
      // A foreign key is refused before any sign-in, and an undeclared launch on the volume passes it.
      val foreign = message(declaring, "sk-ant-foreign")
      assertEquals((foreign.status, foreign.seen), ("HTTP/1.1 403 Forbidden", None))
      assert(foreign.log.head.endsWith(CredentialLock.ForeignCredential), foreign.log.head)
      assertEquals(message(undeclared, "sk-ant-foreign").status, "HTTP/1.1 200 OK")
      assertEquals(declaring.logins(), Map.empty[String, StoredLogin])
      // A sign-in to another account is withheld, stores nothing, and names both accounts to the client alone.
      val signIn = post("platform.claude.com", "/v1/oauth/token", SignInBody)
      val withheld = exchange(declaring, "platform.claude.com", signIn): _ =>
        ok(claudeAnswer("sk-ant-oat01-REALACCESS1", "sk-ant-ort01-REALREFRESH1"))
      assertEquals(withheld.status, "HTTP/1.1 502 Bad Gateway")
      Vector("a@example.com", "b@example.com").foreach(name => assert(withheld.body.contains(name), withheld.body))
      assert(!withheld.client.contains("REAL"), withheld.client)
      assert(withheld.log.last.endsWith("a sign-in to another account than the launch declares"), withheld.log.toString)
      assert(!withheld.log.mkString.contains("example.com"), withheld.log.toString)
      assertEquals(declaring.logins(), Map.empty[String, StoredLogin])
      // Another launch signs in to that account: this launch refuses the placeholder, and the other resolves it.
      val (access, refresh) = signedIn(undeclared)
      val refused = message(declaring, access)
      assertEquals((refused.status, refused.seen), ("HTTP/1.1 403 Forbidden", None))
      Vector("a@example.com", "b@example.com").foreach(name => assert(refused.body.contains(name), refused.body))
      assertEquals(
        refused.log,
        Vector("deny api.anthropic.com POST /v1/messages the claude login's account is not the one that the launch " +
          "declares"),
      )
      assert(message(undeclared, access).seen.get.head.contains("Bearer sk-ant-oat01-REALACCESS1"))
      // The refresh still passes: it reaches the token endpoint alone, and cannot change the login's account.
      val refreshed = exchange(
        declaring, "platform.claude.com", post("platform.claude.com", "/v1/oauth/token", refreshBody(refresh)),
      )(_ => ok(claudeAnswer("sk-ant-oat01-REALACCESS3", "sk-ant-ort01-REALREFRESH3")))
      assertEquals(refreshed.status, "HTTP/1.1 200 OK", refreshed.client)
      // A host whose rules grant no write has no lock, and refuses the other account's placeholder all the same.
      val reading = Map("/" -> Set("read"))
      val get = s"GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer $access\r\n\r\n"
      val read = exchange(declaring, "api.anthropic.com", get, scopes = reading)(_ => ok("{}"))
      assertEquals((read.status, read.seen), ("HTTP/1.1 403 Forbidden", None))
      assert(read.body.contains("b@example.com"), read.body)
      // A sign-in to the declared account replaces the login, for this launch's next request too.
      val declaredAnswer =
        claudeAnswer("sk-ant-oat01-REALACCESS2", "sk-ant-ort01-REALREFRESH2").replace("a@example.com", "b@example.com")
      val taken = exchange(declaring, "platform.claude.com", signIn)(_ => ok(declaredAnswer))
      assertEquals(taken.status, "HTTP/1.1 200 OK", taken.client)
      val passed = message(declaring, field(taken.body, "access_token"))
      assert(passed.seen.get.head.contains("Bearer sk-ant-oat01-REALACCESS2"), passed.client)
      assert(passed.log.head.contains(" inject=login:claude "), passed.log.head)
      // The placeholder of the replaced login is foreign there, and so is every placeholder of a dropped one.
      assert(message(declaring, access).log.head.endsWith(CredentialLock.ForeignCredential))
      LoginStore(directory).update(_ => (Map.empty, ()))
      val dropped = message(declaring, field(taken.body, "access_token"))
      assert(dropped.log.head.endsWith(CredentialLock.ForeignCredential), dropped.log.head)

  store.test("an undeclared login's placeholder is refused where a preset credential locks the host"):
    directory =>
      val logins = brokering(directory)
      val (access, _) = signedIn(logins)
      val entry = CredentialCatalog.entry("ANTHROPIC_API_KEY@anthropic").get
      val key = entry.targets.map(BrokeredCredential(_, "KEYPH", "sk-real", Some(entry)))
      def message(declared: Map[String, DeclaredAccount]) =
        val request = post("api.anthropic.com", "/v1/messages", "{}", s"Authorization: Bearer $access\r\n")
        val declaring = brokering(directory, accounts = declared)
        exchange(declaring, "api.anthropic.com", request, credentials = key)(_ => ok("{}"))
      val refused = message(Map.empty)
      assertEquals((refused.status, refused.seen), ("HTTP/1.1 403 Forbidden", None))
      assert(refused.log.head.endsWith(CredentialLock.UndeclaredLogin), refused.log.head)
      assert(refused.body.contains("--egress-login=claude=email=<email>"), refused.body)
      assertEquals(message(Map("claude" -> DeclaredAccount(AccountLabel.Id, "user-1"))).status, "HTTP/1.1 200 OK")

  store.test("Codex's WebSocket handshake under another account gets the 426 that sends Codex to HTTP"):
    directory =>
      LoginStore(directory).update(held => (held + ("codex" -> CodexLogin), ()))
      val logins =
        brokering(directory, accounts = Map("codex" -> DeclaredAccount(AccountLabel.Email, "b@example.com")))
      val placeholder = s"${encoded("{}")}.${encoded("""{"sub":"user-1"}""")}.ACCESSSIG"
      def status(request: String) = exchange(logins, "chatgpt.com", request)(_ => ok("{}")).status
      val handshake = "GET /backend-api/codex/responses HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: Upgrade\r\n" +
        s"Upgrade: websocket\r\nSec-WebSocket-Key: k\r\nAuthorization: Bearer $placeholder\r\n\r\n"
      assertEquals(status(handshake), "HTTP/1.1 426 Upgrade Required")
      assertEquals(
        status(post("chatgpt.com", "/backend-api/codex/responses", "{}", s"Authorization: Bearer $placeholder\r\n")),
        "HTTP/1.1 403 Forbidden",
      )

  test("a report escapes every character outside printable ASCII, and reads back as reported"):
    val report = LoginReport(
      java.time.Instant.parse("2026-12-19T10:00:00Z"),
      Map("claude" -> ReportedLogin(Some("a@example.com"), Some("Org\n2026-12-19T10:00:01Z allow \u001b[31m\u00e9"))),
    )
    assertEquals(
      report.line,
      """logins reported: 2026-12-19T10:00:00Z {"claude": {"email": "a@example.com", "organization-name": """ +
        """"Org\u000a2026-12-19T10:00:01Z allow \u001b[31m\u00e9"}}""",
    )
    assertEquals(LoginReport.parse(report.line), Some(report))
    assertEquals(
      LoginReport.latestIn(
        Vector(report.line, report.copy(at = report.at.minusSeconds(1), logins = Map.empty).line, "other")
          .map(line => s"2026-12-19T10:00:02Z $line").mkString("\n"),
      ),
      Some(report),
    )

  store.test("a store that cannot be read refuses the proxy's start, and fails a request that waits on it"):
    directory =>
      def configured(
        catalog: LoginCatalog, variables: Map[String, String], inspecting: Boolean = true,
        tunnels: Set[String] = Set.empty,
      ) = LoginBrokering.configured(catalog, inspecting, tunnels, variables.get)
      val named = Map(VolumeLayout.StoreVariable -> directory.toString)
      // A catalog without a login brokers nothing, and a run-on-host proxy gets no store.
      assertEquals(configured(LoginCatalog(Vector.empty), named), None)
      assertEquals(configured(Catalog, Map.empty), None)
      assertEquals(configured(Catalog, named, inspecting = false), None)
      // A tunnel at a brokered login's host is refused, also where the ruleset inspects nothing. A selection that
      // brokers no login there, and a run-on-host proxy, which has no store, pass it.
      val tunnels = Set("api.anthropic.com")
      for inspecting <- Vector(true, false) do
        val tunneled = intercept[IllegalArgumentException](configured(Catalog, named, inspecting, tunnels)).getMessage
        assert(tunneled.startsWith("EGRESS_LOGIN: the ruleset makes api.anthropic.com an opaque tunnel"), tunneled)
        assertEquals(configured(LoginCatalog(Vector.empty), named, inspecting, tunnels), None)
        assertEquals(configured(Catalog, Map.empty, inspecting, tunnels), None)
      val logins = configured(Catalog, named).get
      assertEquals(logins.logins(), Map.empty[String, StoredLogin])
      // A declaration that the proxy could not enforce refuses its start. One whose host the ruleset does not allow
      // has nothing to enforce there.
      def declaring(variables: Map[String, String], inspecting: Boolean, inspectedHosts: Set[String]) =
        LoginBrokering.configured(
          Catalog, inspecting, Set.empty, variables.get,
          Map("claude" -> DeclaredAccount(AccountLabel.Id, "user-1")), inspectedHosts,
        )
      val hosts = Set("api.anthropic.com")
      assertEquals(declaring(named, inspecting = true, hosts).map(_.declared), Some(Vector(Claude)))
      assertEquals(declaring(named, inspecting = false, Set.empty), None)
      // Without inspection, a sign-in at the token host would pass unread, also where the API host is not allowed.
      Vector(
        (Map.empty[String, String], true, hosts) -> s"a store in ${VolumeLayout.StoreVariable}",
        (named, false, hosts) -> "TLS inspection",
        (named, false, Set("platform.claude.com")) -> "TLS inspection",
      ).foreach:
        case ((variables, inspecting, inspectedHosts), missing) =>
          val thrown =
            intercept[IllegalArgumentException](declaring(variables, inspecting, inspectedHosts)).getMessage
          assertEquals(thrown, s"EGRESS_LOGIN declares the claude login's account, which needs $missing")
      Files.writeString(directory.resolve(LoginStore.File), "not the proxy's")
      val refused = intercept[IllegalArgumentException](configured(Catalog, named)).getMessage
      assert(refused.startsWith(s"cannot read the logins in $directory: "), refused)
      val request = post("api.anthropic.com", "/v1/messages", "{}", "Authorization: Bearer sk-ant-oat01-x\r\n")
      val outcome = exchange(logins, "api.anthropic.com", request)(_ => ok("{}"))
      assertEquals(outcome.seen, None)
      assertEquals(outcome.status, "HTTP/1.1 500 Internal Server Error")
      assert(!outcome.client.contains(directory.toString), outcome.client)
      assert(outcome.log.head.startsWith("error api.anthropic.com POST /v1/messages store: "), outcome.log.head)

  store.test("the proxy decides on the head that it forwards, whatever the client's Connection header names"):
    directory =>
      val logins = brokering(directory)
      // A Content-Type that this hop removes is none: the provider would read the body without it.
      val dropped = "Connection: Content-Type\r\n"
      val signIn =
        exchange(logins, "platform.claude.com", post("platform.claude.com", "/v1/oauth/token", SignInBody, dropped)):
          _ => ok("{}")
      assertEquals(signIn.seen, None)
      assertEquals(signIn.status, "HTTP/1.1 403 Forbidden")
      assert(signIn.log.head.endsWith("token request: a body without a Content-Type"), signIn.log.head)
      // The proxy's own Accept-Encoding stays, where the client's would have been removed.
      val coding = "Connection: Accept-Encoding\r\nAccept-Encoding: gzip\r\n"
      val poll = exchange(
        logins, "auth.openai.com", post("auth.openai.com", "/api/accounts/deviceauth/token", "{}", coding),
      )(_ => ok("{}"))
      assert(poll.seen.get.head.contains("\r\nAccept-Encoding: identity\r\n"), poll.seen.get.head)
      assert(!poll.seen.get.head.contains("gzip"), poll.seen.get.head)

  private val ClaudeLogin = StoredLogin(
    Placeholder(TokenShape.Opaque, "sk-ant-oat01-ACCESSPH"), "sk-ant-oat01-REALACCESS1",
    Placeholder(TokenShape.Opaque, "REFRESHPH"), "sk-ant-ort01-REALREFRESH1",
    None,
    StoredAccount(Some("user-1"), Some("org-1"), None, Vector("user:inference", "user:profile"), Some("a@example.com")),
  )

  /** An exchange that the test answers, which records what the decision sent, and under which mark. */
  private final class Recorded(answer: WholeResponse) extends OriginExchange:
    var sent = Vector.empty[(String, Option[String])]
    def run(body: Option[Array[Byte]], mark: Option[String], withinMillis: Option[Int], maxBytes: Int): WholeResponse =
      sent :+= (body.fold("")(String(_, UTF_8)), mark)
      answer

  private def json(status: Int, body: String) = WholeResponse(status, Vector("application/json"), body.getBytes(UTF_8))

  private def claudeToken(body: String) = HttpRequestHead(
    "POST", "/v1/oauth/token", Vector("Host" -> "api.anthropic.com", "Content-Type" -> "application/json"),
  ) -> body.getBytes(UTF_8)

  store.test("a refresh sends the token of the store as the lock finds it, and a response repeats no earlier one"):
    directory =>
      val logins = brokering(directory)
      val volume = LoginStore(directory)
      volume.update(held => (held + ("claude" -> ClaudeLogin), ()))
      val request = logins.Request("api.anthropic.com")
      // The request's head carried the access token of the first read.
      assertEquals(request.substitutes.head.valueFor("sk-ant-oat01-ACCESSPH"), Some("sk-ant-oat01-REALACCESS1"))
      val (head, bytes) = claudeToken(refreshBody("REFRESHPH"))
      val write = request.checkedRequest(head, Vector.empty, () => bytes).get
      // Another proxy refreshes between this request's arrival and its turn at the lock.
      val rotated =
        ClaudeLogin.copy(accessToken = "sk-ant-oat01-REALACCESS2", refreshToken = "sk-ant-ort01-REALREFRESH2")
      volume.update(held => (held + ("claude" -> rotated), ()))
      val provider =
        Recorded(json(400, """{"error":"invalid_request","error_description":"sk-ant-oat01-REALACCESS1"}"""))
      val forwarded = String(write.answer(provider), UTF_8)
      assertEquals(provider.sent, Vector(refreshBody("sk-ant-ort01-REALREFRESH2") -> Some("login=claude:refresh")))
      assertEquals(forwarded, """{"error":"invalid_request","error_description":"sk-ant-oat01-ACCESSPH"}""")
      assertEquals(write.echoes, 1)

  store.test("a refresh whose login was dropped while it waited goes nowhere, and a revoke of a replaced one as sent"):
    directory =>
      val logins = brokering(directory)
      val volume = LoginStore(directory)
      volume.update(held => (held + ("claude" -> ClaudeLogin), ()))
      val (refreshHead, refreshBytes) = claudeToken(refreshBody("REFRESHPH"))
      val refresh =
        logins.Request("api.anthropic.com").checkedRequest(refreshHead, Vector.empty, () => refreshBytes).get
      volume.update(held => (held - "claude", ()))
      val unused = Recorded(json(200, "{}"))
      val refused = intercept[Refusal](refresh.answer(unused))
      assertEquals(refused.advice, RefusalAdvice.loginSignInAgain)
      assertEquals(unused.sent, Vector.empty)

      volume.update(held => (held + ("claude" -> ClaudeLogin), ()))
      val revokeBody = """{"token":"REFRESHPH"}"""
      val revokeHead = HttpRequestHead(
        "POST", "/v1/oauth/token/revoke", Vector("Host" -> "api.anthropic.com", "Content-Type" -> "application/json"),
      )
      val revoke = logins.Request("api.anthropic.com")
        .checkedRequest(revokeHead, Vector.empty, () => revokeBody.getBytes(UTF_8)).get
      // A sign-in replaces the login, with new placeholders, before the revoke holds the lock.
      val replaced = ClaudeLogin.copy(refresh = Placeholder(TokenShape.Opaque, "NEWREFRESHPH"))
      volume.update(held => (held + ("claude" -> replaced), ()))
      val provider = Recorded(json(200, "{}"))
      revoke.answer(provider)
      assertEquals(provider.sent, Vector(revokeBody -> Some("login=claude:other-token")))
      assertEquals(volume.logins(), Map("claude" -> replaced))

  test("a login's access placeholder is substituted in its place, under any header and claims of its signature"):
    val substitute = Substitute("login:codex", CredentialPlace.Parameter("key"), CodexLogin.resolveAccess)
    val older = s"${encoded("{}")}.${encoded("""{"sub":"user-1","exp":1}""")}.ACCESSSIG"
    val head = HttpRequestHead("GET", s"/v1/models?key=$older&other=$older", Vector("Host" -> "chatgpt.com"))
    val substituted = head.withSubstitutes(Vector(substitute))
    assertEquals(substituted.injected, Vector("login:codex"))
    assertEquals(substituted.head.target, s"/v1/models?key=${CodexLogin.accessToken}&other=$older")
    // The log names the login in the parameter that it declares, and prints any other value as sent.
    assertEquals(head.printedTarget(Vector.empty, Vector(substitute)), s"/v1/models?key=login:codex&other=$older")
