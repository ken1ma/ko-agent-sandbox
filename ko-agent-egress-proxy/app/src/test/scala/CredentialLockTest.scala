// The refusal at a credential-locked host (doc/design.md, "Refusing another credential at a credential-locked host").
// AgentEgressProxyTest covers the refusal on the inspected path.

package agentsandbox.egress

import java.nio.charset.StandardCharsets
import java.util.Base64

import HTTPHelper.HttpRequestHead

class CredentialLockTest extends munit.FunSuite:

  private def selected(spelled: String, placeholder: String): Vector[BrokeredCredential] =
    val entry = CredentialCatalog.entry(spelled).getOrElse(fail(s"the catalog lacks $spelled"))
    entry.targets.map(BrokeredCredential(_, placeholder, s"value-of-$placeholder", Some(entry)))

  private def bound(spelled: String, placeholder: String): BrokeredCredential =
    BrokeredCredential(CredentialGrammar.parseBinding(spelled).fold(fail(_), identity), placeholder, "bound-value")

  private def locksUnder(
    credentials: Vector[BrokeredCredential], presets: String, ruleText: String = "",
    brokered: Vector[Login] = Vector.empty,
  ) =
    val resolved = RulesetHelper.resolveRuleset(None, Some(presets), Some(ruleText))
    CredentialLock.locks(CredentialCatalog.Image, resolved.scopesOf, credentials, brokered)

  private def request(method: String, host: String, target: String, headers: (String, String)*): HttpRequestHead =
    HttpRequestHead(method, target, ("Host" -> host) +: headers.toVector)

  /** The refusal's reason for `head` at `host`, or None where the lock forwards it. */
  private def reason(locks: Map[String, CredentialLock], host: String, head: HttpRequestHead): Option[String] =
    refusal(locks, host, head).map(_.message)

  private def refusal(locks: Map[String, CredentialLock], host: String, head: HttpRequestHead): Option[Refusal] =
    val lock = locks.getOrElse(host, fail(s"$host is not credential-locked"))
    try
      lock.check(head)
      None
    catch case refused: Refusal => Some(refused)

  private def basic(pair: String): String =
    "Basic " + Base64.getEncoder.encodeToString(pair.getBytes(StandardCharsets.ISO_8859_1))

  private val Api = "api.anthropic.com"
  private val anthropicKey = selected("ANTHROPIC_API_KEY@anthropic", "KEYPH")
  private val anthropicLocks = locksUnder(anthropicKey, "anthropic")

  test("a foreign key in each declared form is refused, alone and beside the placeholder, at several paths"):
    val forms = Vector("x-api-key" -> "sk-ant-foreign", "Authorization" -> "Bearer sk-ant-foreign")
    val placeholders = Vector("x-api-key" -> "KEYPH", "Authorization" -> "Bearer KEYPH")
    for
      path <- Vector("/v1/files", "/v1/messages", "/api/hello")
      method <- Vector("GET", "POST")
      foreign <- forms
    do
      val alone = request(method, Api, path, foreign)
      val shown = s"$method $path $foreign"
      assertEquals(reason(anthropicLocks, Api, alone), Some(CredentialLock.ForeignCredential), shown)
      placeholders.foreach: placeholder =>
        Vector(Vector(placeholder, foreign), Vector(foreign, placeholder)).foreach: headers =>
          val beside = request(method, Api, path, headers*)
          assertEquals(reason(anthropicLocks, Api, beside), Some(CredentialLock.MoreThanOne), s"$method $path $headers")

  test("every entry's host refuses a foreign key in each of the catalog's forms, alone and beside the placeholder"):
    val image = CredentialCatalog.Image
    // A token in `place`, spelled as a client sends it there: the headers and the query parameters it adds.
    def placed(place: CredentialPlace, token: String): (Vector[(String, String)], Vector[String]) = place match
      case CredentialPlace.Header(name) =>
        val value = name.toLowerCase match
          case "authorization"          => s"Bearer $token"
          case "cookie"                 => s"user_session=$token"
          case "sec-websocket-protocol" => s"openai-insecure-api-key.$token"
          case _                        => token
        (Vector(name -> value), Vector.empty)
      case CredentialPlace.Parameter(name) => (Vector.empty, Vector(s"$name=$token"))
    def upload(host: String, parts: Vector[(Vector[(String, String)], Vector[String])]): HttpRequestHead =
      val query = parts.flatMap(_._2)
      request("POST", host, "/upload" + query.mkString("?", "&", "").stripSuffix("?"), parts.flatMap(_._1)*)
    for
      entry <- image.entries
      host <- entry.hosts
    do
      val locks = locksUnder(selected(entry.spelled, "PH"), entry.preset, s"allow https://$host/ method=POST")
      assert(image.formsAt(host).nonEmpty, host)
      for
        form <- image.formsAt(host)
        target <- entry.targets.filter(_.host == host)
      do
        val foreign = placed(form, "foreign")
        val placeholder = placed(target.place, "PH")
        val shown = s"${entry.spelled} at $host: ${form.spelled} beside ${target.place.spelled}"
        assertEquals(reason(locks, host, upload(host, Vector(foreign))), Some(CredentialLock.ForeignCredential), shown)
        for parts <- Vector(Vector(placeholder, foreign), Vector(foreign, placeholder)) do
          assertEquals(reason(locks, host, upload(host, parts)), Some(CredentialLock.MoreThanOne), shown)

  /** `login`'s access placeholder at its one API host, spelled `sent`. */
  private def placeholderOf(login: Login, accepted: Boolean, sent: String): LoginPlaceholder =
    LoginPlaceholder(
      login, accepted,
      Substitute(s"login:${login.name}", login.apiHosts.head.place, token => Option.when(token == sent)("real")),
    )

  test("a brokered login locks each of its API hosts, which accepts only an accepted login's placeholder"):
    import LoginFixtures.*
    Vector((Claude, "anthropic"), (Codex, "openai"), (OpenCode, "openai")).foreach: (login, preset) =>
      val locks = locksUnder(Vector.empty, preset, brokered = Vector(login))
      val host = login.apiHosts.head.host
      assertEquals(locks.keySet, login.apiHosts.map(_.host).toSet)
      val placeholders = Vector(placeholderOf(login, accepted = true, "LOGINPH"))
      def reasonOf(headers: (String, String)*) =
        try
          locks(host).check(request("POST", host, "/upload", headers*), placeholders)
          None
        catch case refused: Refusal => Some(refused.message)
      assertEquals(reasonOf("Authorization" -> "Bearer LOGINPH"), None, host)
      assertEquals(reasonOf(), Some(CredentialLock.WriteWithoutCredential), host)
      CredentialCatalog.Image.formsAt(host).foreach:
        case CredentialPlace.Header(name) =>
          val foreign = name -> (if name == "Authorization" then "Bearer foreign" else "foreign")
          assertEquals(reasonOf(foreign), Some(CredentialLock.ForeignCredential), s"$host $name")
          assertEquals(reasonOf(foreign, "Authorization" -> "Bearer LOGINPH"), Some(CredentialLock.MoreThanOne))
        case parameter => fail(s"$host counts $parameter, which this test does not send")
    // The client's measured write without a credential, and the login requests, pass there.
    val claude = locksUnder(Vector.empty, "anthropic", brokered = Vector(Claude))
    Vector("/api/event_logging/v2/batch", "/v1/oauth/token", "/v1/oauth/token/revoke").foreach: path =>
      assertEquals(reason(claude, Api, request("POST", Api, path)), None, path)

  test("a brokered login's host has no lock without a write grant, and neither has the host of a login not brokered"):
    import LoginFixtures.*
    val readOnly = "deny defaults\nallow https://api.anthropic.com/ read"
    assertEquals(locksUnder(Vector.empty, "anthropic", readOnly, Vector(Claude)), Map.empty[String, CredentialLock])
    assertEquals(locksUnder(Vector.empty, "anthropic"), Map.empty[String, CredentialLock])

  test("a preset entry and a login share a lock; the refusal of an unaccepted login's placeholder says so"):
    import LoginFixtures.*
    def outcome(locks: Map[String, CredentialLock], accepted: Boolean, header: (String, String)) =
      try
        locks(Api).check(
          request("POST", Api, "/v1/messages", header), Vector(placeholderOf(Claude, accepted, "LOGINPH")),
        )
        None
      catch case refused: Refusal => Some(refused.message -> refused.advice)
    val login = "Authorization" -> "Bearer LOGINPH"
    val shared = locksUnder(anthropicKey, "anthropic", brokered = Vector(Claude))
    assertEquals(outcome(shared, accepted = true, login), None)
    assertEquals(outcome(shared, accepted = true, "x-api-key" -> "KEYPH"), None)
    val foreign = outcome(shared, accepted = true, "x-api-key" -> "sk-foreign")
    assertEquals(foreign.map(_(0)), Some(CredentialLock.ForeignCredential))
    val notAllowed = outcome(anthropicLocks, accepted = false, login).get
    assertEquals(notAllowed(0), CredentialLock.LoginNotAllowed)
    assert(notAllowed(1).contains("--egress-login claude:email=<email>"), notAllowed(1))
    // The placeholder counts only in the place where the login sends it.
    assertEquals(
      outcome(shared, accepted = true, "x-api-key" -> "LOGINPH").map(_(0)), Some(CredentialLock.ForeignCredential),
    )

  test("a second occurrence of the placeholder's own header is refused in either order, as are two placeholders"):
    val cases = Vector(
      Vector("x-api-key" -> "KEYPH", "X-Api-Key" -> "sk-ant-foreign"),
      Vector("X-API-KEY" -> "sk-ant-foreign", "x-api-key" -> "KEYPH"),
      Vector("Authorization" -> "Bearer KEYPH", "authorization" -> "Bearer sk-ant-foreign"),
      Vector("x-api-key" -> "KEYPH", "Authorization" -> "Bearer KEYPH"),
      Vector("x-api-key" -> "KEYPH", "x-api-key" -> "KEYPH"),
    )
    cases.foreach: headers =>
      assertEquals(reason(anthropicLocks, Api, request("POST", Api, "/v1/messages", headers*)),
        Some(CredentialLock.MoreThanOne), headers.toString)

  test("the placeholder by itself passes in each place that the entry substitutes"):
    Vector("x-api-key" -> "KEYPH", "Authorization" -> "Bearer KEYPH", "authorization" -> "bearer KEYPH").foreach:
      header => assertEquals(reason(anthropicLocks, Api, request("POST", Api, "/v1/files", header)), None, header._1)

  test("an Authorization that is no placeholder is foreign, whatever its scheme, and so is an empty form"):
    Vector("Digest KEYPH", "Bearer", "KEYPH", "Bearer KEYPHX", basic("user:sk-ant-foreign")).foreach: value =>
      assertEquals(reason(anthropicLocks, Api, request("GET", Api, "/v1/models", "Authorization" -> value)),
        Some(CredentialLock.ForeignCredential), value)
    assertEquals(reason(anthropicLocks, Api, request("GET", Api, "/v1/models", "x-api-key" -> "")),
      Some(CredentialLock.ForeignCredential))

  test("a read without a declared credential passes at any path; a write passes only at a listed route"):
    val reads = Vector(
      request("GET", Api, "/api/web/domain_info?domain=example.com"),
      request("HEAD", Api, "/v1/files/f"),
      request("GET", Api, "/api/hello", "X-Other-Key" -> "KEYPH"),
    )
    reads.foreach(head => assertEquals(reason(anthropicLocks, Api, head), None, head.toString))
    val listed = Vector(
      request("POST", Api, "/api/event_logging/v2/batch"),
      request("POST", Api, "/v1/oauth/token"),
      request("POST", Api, "/v1/oauth/token/revoke"),
    )
    listed.foreach(head => assertEquals(reason(anthropicLocks, Api, head), None, head.toString))
    val refused = Vector(
      request("POST", Api, "/v1/files"),
      request("POST", Api, "/api/event_logging/v2/batch/"),
      request("PUT", Api, "/api/event_logging/v2/batch"),
      request("POST", Api, "/v1/messages", "X-Other-Key" -> "KEYPH"),
      request("GET", Api, "/api/ws/speech_to_text/voice_stream", "Upgrade" -> "websocket"),
    )
    refused.foreach: head =>
      assertEquals(reason(anthropicLocks, Api, head), Some(CredentialLock.WriteWithoutCredential), head.toString)

  test("a header that the Connection header names counts as absent: the origin never receives it"):
    val hopped = request("POST", Api, "/v1/files", "Connection" -> "x-api-key", "x-api-key" -> "KEYPH")
    assertEquals(reason(anthropicLocks, Api, hopped), Some(CredentialLock.WriteWithoutCredential))
    val foreignHopped = request("GET", Api, "/v1/models", "Connection" -> "keep-alive, X-Api-Key",
      "x-api-key" -> "sk-ant-foreign")
    assertEquals(reason(anthropicLocks, Api, foreignHopped), None)
    val besideHopped = request("POST", Api, "/v1/files", "Connection" -> "x-api-key", "x-api-key" -> "sk-ant-foreign",
      "Authorization" -> "Bearer KEYPH")
    assertEquals(reason(anthropicLocks, Api, besideHopped), None)

  test("a Git fetch's POST is a read only where the scope grants git-fetch"):
    val uploadPack = request("POST", Api, "/o/r.git/git-upload-pack")
    assertEquals(reason(anthropicLocks, Api, uploadPack), Some(CredentialLock.WriteWithoutCredential))
    val fetching = locksUnder(anthropicKey, "anthropic", "allow https://api.anthropic.com/o/ git-fetch")
    assertEquals(reason(fetching, Api, uploadPack), None)

  test("a refused handshake at Codex's Responses path keeps its 426, unless a line grants the WebSocket"):
    val chatgpt = "chatgpt.com"
    val handshake = request("GET", chatgpt, "/backend-api/codex/responses", "Upgrade" -> "websocket")
    val codex = selected("CODEX_API_KEY@openai", "sk-PH")
    val refused = refusal(locksUnder(codex, "openai"), chatgpt, handshake)
    assertEquals(refused.map(r => (r.message, r.upgradeRequired)), Some((CredentialLock.WriteWithoutCredential, true)))
    val foreign = handshake.copy(headers = handshake.headers :+ ("Authorization" -> "Bearer sk-foreign"))
    assertEquals(refusal(locksUnder(codex, "openai"), chatgpt, foreign).map(_.upgradeRequired), Some(true))
    val granted = locksUnder(codex, "openai", "allow https://chatgpt.com/backend-api/codex/responses upgrade=websocket")
    assertEquals(refusal(granted, chatgpt, handshake).map(_.upgradeRequired), Some(false))
    val elsewhere = request("GET", chatgpt, "/backend-api/other", "Upgrade" -> "websocket")
    assertEquals(refusal(locksUnder(codex, "openai"), chatgpt, elsewhere).map(_.upgradeRequired), Some(false))

  test("a key in a WebSocket subprotocol at api.openai.com counts as a second credential beside the placeholder"):
    val api = "api.openai.com"
    val locks = locksUnder(selected("CODEX_API_KEY@openai", "sk-PH"), "openai",
      "allow https://api.openai.com/v1/realtime upgrade=websocket")
    val handshake = request("GET", api, "/v1/realtime", "Upgrade" -> "websocket", "Authorization" -> "Bearer sk-PH")
    assertEquals(reason(locks, api, handshake), None)
    val withKey = handshake.copy(headers =
      handshake.headers :+ ("Sec-WebSocket-Protocol" -> "realtime, openai-insecure-api-key.sk-foreign"))
    assertEquals(reason(locks, api, withKey), Some(CredentialLock.MoreThanOne))

  test("a launch that selects only the setup token refuses the API key entry's placeholder as foreign"):
    val tokenOnly = locksUnder(selected("CLAUDE_CODE_OAUTH_TOKEN@anthropic", "TOKENPH"), "anthropic")
    assertEquals(reason(tokenOnly, Api, request("POST", Api, "/v1/messages", "x-api-key" -> "KEYPH")),
      Some(CredentialLock.ForeignCredential))
    assertEquals(reason(tokenOnly, Api, request("POST", Api, "/v1/messages", "Authorization" -> "Bearer KEYPH")),
      Some(CredentialLock.ForeignCredential))
    assertEquals(reason(tokenOnly, Api, request("POST", Api, "/v1/messages", "Authorization" -> "Bearer TOKENPH")),
      None)
    // The token's entry substitutes only in Authorization, so its placeholder in x-api-key is foreign.
    assertEquals(reason(tokenOnly, Api, request("POST", Api, "/v1/messages", "x-api-key" -> "TOKENPH")),
      Some(CredentialLock.ForeignCredential))

  test("a login request passes without a credential at a locked host"):
    val codex = locksUnder(selected("CODEX_ACCESS_TOKEN@openai", "at-PH"), "openai")
    val auth = "auth.openai.com"
    Vector(
      "/api/accounts/deviceauth/usercode", "/api/accounts/deviceauth/token", "/oauth/token", "/oauth/revoke",
      "/api/accounts/oauth/token", "/api/accounts/oauth/revoke",
    ).foreach(path => assertEquals(reason(codex, auth, request("POST", auth, path)), None, path))
    assertEquals(reason(codex, auth, request("POST", auth, "/api/accounts/oauth/other")),
      Some(CredentialLock.WriteWithoutCredential))
    assertEquals(reason(codex, auth, request("GET", auth, "/api/accounts/v1/user-auth-credential/whoami",
      "Authorization" -> "Bearer at-PH")), None)

  test("only the locked hosts of selected entries get a lock, and a run-on-host proxy's read-only rules get none"):
    val codexKey = selected("CODEX_API_KEY@openai", "sk-PH")
    assertEquals(locksUnder(codexKey, "openai").keySet, Set("api.openai.com", "chatgpt.com"))
    assertEquals(locksUnder(Vector(bound("K@api.openai.com", "PH")), "openai"), Map.empty[String, CredentialLock])
    val readOnly = "deny defaults\nallow https://api.openai.com/ read\nallow https://chatgpt.com/ read"
    assertEquals(locksUnder(codexKey, "openai", readOnly), Map.empty[String, CredentialLock])
    val gh = selected("GH_TOKEN@github", "ghp_PH")
    assertEquals(locksUnder(gh, "github"), Map.empty[String, CredentialLock])

  test("an entry's host that is not locked has no lock, so a foreign token passes there"):
    val gh = selected("GH_TOKEN@github", "ghp_PH") ++ selected("CODEX_API_KEY@openai", "sk-PH")
    val locks = locksUnder(gh, "github,openai")
    assert(!locks.contains("api.github.com"))
    assert(!locks.contains("github.com"))

  test("two entries and a binding share one lock at a host, each with its own placeholder"):
    val api = "api.github.com"
    val credentials = selected("GH_TOKEN@github", "ghp_GH") ++ selected("COPILOT_GITHUB_TOKEN@github", "github_pat_CP")
      :+ bound("FORGE@api.github.com/owner/:X-Forge-Token", "FORGEPH")
    val locks = locksUnder(credentials, "github", "allow https://api.github.com/ method=POST")
    val cases = Vector(
      request("POST", api, "/gists", "Authorization" -> "Bearer ghp_GH") -> None,
      request("POST", api, "/gists", "Authorization" -> "token github_pat_CP") -> None,
      request("POST", api, "/owner/x", "X-Forge-Token" -> "FORGEPH") -> None,
      // Outside its prefix the binding is not substituted, so its placeholder is foreign; its header is still a form.
      request("POST", api, "/other/x", "X-Forge-Token" -> "FORGEPH") -> Some(CredentialLock.ForeignCredential),
      request("POST", api, "/owner/x", "X-Forge-Token" -> "foreign") -> Some(CredentialLock.ForeignCredential),
      request("GET", api, "/other/x", "x-forge-token" -> "foreign") -> Some(CredentialLock.ForeignCredential),
      request("POST", api, "/gists", "Authorization" -> "Bearer ghp_foreign") -> Some(CredentialLock.ForeignCredential),
      request("POST", api, "/gists", "Authorization" -> "Bearer ghp_GH", "Authorization" -> "token github_pat_CP") ->
        Some(CredentialLock.MoreThanOne),
      request("POST", api, "/owner/x", "Authorization" -> "Bearer ghp_GH", "X-Forge-Token" -> "FORGEPH") ->
        Some(CredentialLock.MoreThanOne),
    )
    cases.foreach((head, expected) => assertEquals(reason(locks, api, head), expected, head.toString))

  test("a workspace's write grant at github.com locks it, and Git's fetches and the device login still pass"):
    val host = "github.com"
    val locks = locksUnder(selected("GH_TOKEN@github", "ghp_GH"), "github", "allow https://github.com/ method=POST")
    val cases = Vector(
      request("GET", host, "/o/private.git/info/refs?service=git-upload-pack") -> None,
      request("POST", host, "/o/public.git/git-upload-pack") -> None,
      request("POST", host, "/o/private.git/git-upload-pack", "Authorization" -> basic("x-access-token:ghp_GH")) ->
        None,
      request("POST", host, "/login/device/code") -> None,
      request("POST", host, "/login/oauth/access_token") -> None,
      request("POST", host, "/o/r.git/git-receive-pack") -> Some(CredentialLock.WriteWithoutCredential),
      request("POST", host, "/o/r.git/git-receive-pack", "Authorization" -> basic("x:ghp_foreign")) ->
        Some(CredentialLock.ForeignCredential),
      // A browser session's cookie authenticates at github.com, whatever else the request carries.
      request("POST", host, "/gist", "Cookie" -> "user_session=foreign") -> Some(CredentialLock.ForeignCredential),
      request("POST", host, "/o/r.git/git-receive-pack", "Authorization" -> basic("x:ghp_GH"),
        "Cookie" -> "user_session=foreign") -> Some(CredentialLock.MoreThanOne),
    )
    cases.foreach((head, expected) => assertEquals(reason(locks, host, head), expected, head.toString))

  test("each occurrence of a form in the query counts, and the placeholder passes where a binding substitutes it"):
    val host = "api.anthropic.com"
    val credentials = anthropicKey :+ bound("Q@api.anthropic.com?key", "QPH")
    val locks = locksUnder(credentials, "anthropic")
    val cases = Vector(
      request("POST", host, "/v1/files?key=QPH") -> None,
      request("POST", host, "/v1/files?k%65y=QPH") -> None,
      request("POST", host, "/v1/files?key=foreign") -> Some(CredentialLock.ForeignCredential),
      request("GET", host, "/v1/models?key") -> Some(CredentialLock.ForeignCredential),
      request("POST", host, "/v1/files?key=QPH&key=QPH") -> Some(CredentialLock.MoreThanOne),
      request("POST", host, "/v1/files?key=QPH", "x-api-key" -> "KEYPH") -> Some(CredentialLock.MoreThanOne),
      request("POST", host, "/v1/files?other=QPH", "x-api-key" -> "KEYPH") -> None,
    )
    cases.foreach((head, expected) => assertEquals(reason(locks, host, head), expected, head.toString))

  test("the proxy log names the locked hosts in the catalog's order"):
    val locks = locksUnder(selected("CODEX_API_KEY@openai", "sk-PH") ++ anthropicKey, "anthropic,openai")
    assertEquals(
      CredentialLock.logLine(locks, CredentialCatalog.Image),
      Some(s"${CredentialCatalog.LockedLineHead}api.anthropic.com api.openai.com chatgpt.com"),
    )
    assertEquals(CredentialLock.logLine(Map.empty, CredentialCatalog.Image), None)
