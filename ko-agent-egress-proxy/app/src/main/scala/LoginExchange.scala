// What the proxy decides about a write to a login's token or revoke endpoint, and about the response to a write under
// a checked prefix (doc/login-brokering-internals.md, "The checks of a brokered login's traffic"). The decisions are
// pure, so the tests call them with bodies and no relay: the relay supplies the bytes and the volume's login, and
// applies what a decision says.

package agentsandbox.egress

/** The random parts of the placeholders that a login gets, which the caller draws: what follows an opaque
  * token's prefix, and a JWT's signature. */
case class FreshSecrets(access: String, refresh: String, id: String)

/** What the proxy does with a write to a token or revoke endpoint. */
enum RequestDecision:
  /** Forwarded as sent, and nothing of its response is stored: another client's token request, or a revoke of a
    * token that is not the volume's placeholder. The launch still brokers the login; the launch option `no-broker`
    * is what turns brokering off. */
  case AsSent(login: Login, kind: EndpointKind)

  /** Refused before any byte reaches the provider. */
  case Refused(refusal: Refusal)

  /** A login, forwarded as sent. */
  case LogIn(login: Login, grantType: String)

  /** A refresh, forwarded as `body`, which holds the real refresh token. */
  case Refresh(login: Login, grantType: String, body: Array[Byte])

  /** A revoke of the volume's login, forwarded as `body`, which holds the real token in place of the placeholder
    * `carried`. The store drops `retired` before the request is forwarded, whatever the provider then answers. */
  case Revoke(login: Login, body: Array[Byte], carried: String, retired: StoredLogin)

/**
 * The request that a checked response answers, with the volume's login as the store held it when the request was
 * decided. A refresh and a revoke are decided under the store's exclusive lock, after the request's head was
 * resolved from an earlier read: `earlier` are the logins of that read, whose real tokens the head may carry, so
 * the response must not repeat them either.
 */
enum Exchange:
  /** `allowed` are the accounts that the launch allows for the login. It is empty for a login that the proxy holds
    * until the user confirms its account. */
  case LogIn(
    login: Login, grantType: String, before: Option[StoredLogin], allowed: Vector[AllowedAccount] = Vector.empty,
  )
  case Refresh(login: Login, grantType: String, before: StoredLogin, earlier: Vector[StoredLogin] = Vector.empty)
  case Revoke(login: Login, carried: String, retired: StoredLogin, earlier: Vector[StoredLogin] = Vector.empty)

  /** Any other write under a checked prefix. `declared` are the token fields that the catalog declares for its path,
    * which pass as sent, and `known` the logins whose real tokens the response must not repeat. */
  case Other(declared: Vector[String], known: Vector[StoredLogin])

enum ResponseOutcome:
  /** Forwarded as `body`. `echoes` counts the real tokens that the response repeated outside a declared field, each
    * replaced by its placeholder. The repeats of an issued token in fields named like a token do not count
    * (LoginExchange.issued). The count is for the audit line, so that whoever measures a client can declare the field
    * in the catalog. */
  case Forward(body: Array[Byte], echoes: Int)

  /** Not forwarded: the client gets the proxy's refusal in its place, with the next step. */
  case Refuse(reason: String, advice: String = RefusalAdvice.loginResponse)

/** `store` is the login that the proxy writes to the store, or under --accept-any-login holds in memory (LoginHold),
  * before it forwards or refuses the response. */
case class ResponseDecision(store: Option[(String, StoredLogin)], outcome: ResponseOutcome)

/** `issued` is the token that the proxy stores before it forwards the response. */
case class IssueDecision(issued: Option[IssuedToken], outcome: ResponseOutcome)

object LoginExchange:

  /** The longest answer that the proxy reads whole where the catalog names an issued token or a checked answer. A
    * work item of Remote Control was reported at 75 KB (anthropics/claude-code #100377), and holds text that the
    * account's settings and connectors lengthen. */
  val IssuedMaxBytes: Int = 1024 * 1024

  val GrantType = "grant_type"
  val ClientId = "client_id"

  /** The field in which a refresh sends its token (RFC 6749, section 6). */
  val RefreshToken = "refresh_token"

  /** The field in which a revoke sends its token (RFC 7009, section 2.1). */
  val RevokedToken = "token"

  private def read(
    contentTypes: Vector[String], body: Array[Byte], maxBytes: Int = TokenBody.MaxBytes,
  ): Either[String, ParsedBody] =
    contentTypes match
      case Vector(one) =>
        TokenBody.formatOf(one).toRight("a body that is neither JSON nor a form")
          .flatMap(TokenBody.parse(_, body, maxBytes))
      case Vector() => Left("a body without a Content-Type")
      case _        => Left("more than one Content-Type")

  /**
   * The client ID that a token request names, in each spelling that a provider may compare: the body's `client_id`,
   * and the user of a `Basic` header as sent and form-decoded (RFC 6749, section 2.3.1). Empty for a request that
   * names none.
   *
   * - OpenAI's token endpoints read a client ID from a `Basic` header, and Anthropic's do not
   *   (ko-agent-egress-proxy/doc/preset/openai-evidence.md, anthropic-evidence.md). A proxy that read the body
   *   only would forward a login's exchange with the login's client ID in the header as another client's, and
   *   its real tokens with it.
   * - A request that names two different IDs, or holds a `Basic` header that the proxy cannot decode, is refused:
   *   the proxy could not say which client the provider reads.
   */
  private def clientIdOf(parsed: ParsedBody, authorizations: Vector[String]): Either[String, Vector[String]] =
    // An empty client_id names no client, as an empty user of a Basic header does.
    val inBody = parsed.field(ClientId) match
      case None                           => Right(None)
      case Some(BodyValue.Text(id, _, _)) => Right(Option.when(id.nonEmpty)(id))
      case Some(_)                        => Left(s"a $ClientId that is not a string")
    val inHeader = authorizations match
      case Vector()    => Right(Vector.empty)
      case Vector(one) => basicUser(one)
      case _           => Left("more than one Authorization header")
    for
      body <- inBody
      header <- inHeader
      _ <- Either.cond(
        body.forall(id => header.isEmpty || header.contains(id)), (),
        s"one $ClientId in the body and another in the Authorization header",
      )
    yield (body.toVector ++ header).distinct

  /** The user of a `Basic` header, as sent and form-decoded; empty for another scheme and for an empty user. */
  private def basicUser(authorization: String): Either[String, Vector[String]] =
    def basic(scheme: String) = scheme.equalsIgnoreCase("Basic")
    CredentialRewrite.authorizationParts(authorization) match
      case Some((scheme, _, token)) if basic(scheme) =>
        try
          val pair = String(java.util.Base64.getDecoder.decode(token), java.nio.charset.StandardCharsets.ISO_8859_1)
          val user = pair.takeWhile(_ != ':')
          if !pair.contains(':') then Left("a Basic Authorization header without a user and a password")
          else Right(if user.isEmpty then Vector.empty else (user +: TokenBody.formValue(user).toVector).distinct)
        catch case _: IllegalArgumentException => Left("a Basic Authorization header that is not base64")
      case None if basic(authorization.trim.takeWhile(!_.isWhitespace)) =>
        Left("a Basic Authorization header without credentials")
      case _ => Right(Vector.empty)

  /**
   * The decision on a write to a token endpoint of `login`, with the volume's login for it. `authorizations` are
   * the values of the request's `Authorization` headers that reach the provider.
   *
   * - A body that the proxy cannot read is refused: it could not tell whose request it is.
   * - Where the login names client IDs, a request that names another client ID is another client's, and so is one
   *   that names none with a grant that starts no login, such as a workload identity's `jwt-bearer`. A login's
   *   grant that names no client ID is refused: both measured providers refuse it too, and one that stopped
   *   refusing it would answer it with the tokens of the login's client.
   * - The login's client sends only the grants that the login declares. Any other grant is refused, since the proxy
   *   could not tell whether its response starts a login or continues one.
   * - A refresh carries the volume's refresh placeholder. A real refresh token would keep a login from before
   *   brokering alive outside the store, so it is refused, and the refusal says to log in.
   */
  def tokenRequest(
    login: Login,
    contentTypes: Vector[String],
    authorizations: Vector[String],
    body: Array[Byte],
    stored: Option[StoredLogin],
  ): RequestDecision =
    def refused(reason: String, advice: String) = RequestDecision.Refused(Refusal(s"token request: $reason", advice))
    val request =
      for
        parsed <- read(contentTypes, body).left.map(_ -> RefusalAdvice.loginBody)
        named <- clientIdOf(parsed, authorizations).left.map(_ -> RefusalAdvice.loginClient)
      yield (parsed, named)
    request match
      case Left((problem, advice)) => refused(problem, advice)
      case Right((parsed, named)) =>
        val own = login.clientIds.isEmpty || named.exists(login.clientIds.contains)
        val logIn = parsed.text(GrantType).flatMap(login.grant).contains(GrantKind.LogIn)
        parsed.field(GrantType) match
          case _ if !own && named.isEmpty && logIn =>
            refused("a login's exchange that names no client ID", RefusalAdvice.loginClient)
          case _ if !own => RequestDecision.AsSent(login, EndpointKind.Token)
          case Some(BodyValue.Text(grantType, _, _)) if login.grant(grantType).isDefined =>
            val shape = login.refusals
              .find(refusal => refusal.grantType == grantType && parsed.field(refusal.field).isDefined)
            shape match
              case Some(refusal) => refused(s"$grantType with ${refusal.field}", refusal.advice)
              case None =>
                login.grant(grantType).get match
                  case GrantKind.LogIn => RequestDecision.LogIn(login, grantType)
                  case GrantKind.Refresh =>
                    parsed.field(RefreshToken) match
                      case Some(sent: BodyValue.Text) =>
                        stored.flatMap(_.resolveRefresh(sent.value)) match
                          case Some(real) =>
                            RequestDecision.Refresh(login, grantType, parsed.replaced(Vector(sent -> real)))
                          case None =>
                            refused(
                              "a refresh token that is not this volume's placeholder", RefusalAdvice.loginAgain,
                            )
                      case _ => refused(s"a refresh without $RefreshToken", RefusalAdvice.loginBody)
          case _ => refused(s"a grant that the ${login.name} login does not broker", RefusalAdvice.loginGrant)

  /**
   * The decision on a write to a revoke endpoint of `login`. A revoke needs no `client_id`: Codex revokes an access
   * token without one. A token that is not a placeholder of the volume's login is forwarded as sent: a retired
   * placeholder, which revokes nothing, or a real token from before brokering, which the provider revokes.
   */
  def revokeRequest(
    login: Login,
    contentTypes: Vector[String],
    body: Array[Byte],
    stored: Option[StoredLogin],
  ): RequestDecision =
    read(contentTypes, body) match
      case Left(problem) => RequestDecision.Refused(Refusal(s"revoke request: $problem", RefusalAdvice.loginBody))
      case Right(parsed) =>
        val resolved =
          for
            sent <- parsed.field(RevokedToken).collect { case text: BodyValue.Text => text }
            held <- stored
            real <- held.resolveRefresh(sent.value).orElse(held.resolveAccess(sent.value))
          yield RequestDecision.Revoke(login, parsed.replaced(Vector(sent -> real)), sent.value, held)
        resolved.getOrElse(RequestDecision.AsSent(login, EndpointKind.Revoke))

  /** The token fields that `login` declares for the response of a write that the proxy forwards as sent to its
    * endpoint of `kind`. */
  def declaredAt(login: Login, kind: EndpointKind): Vector[String] =
    kind match
      case EndpointKind.Token  => login.tokens.map(_.field)
      case EndpointKind.Revoke => login.echo.toVector

  /**
   * The decision on the response to a write under a checked prefix.
   *
   * - A response that the proxy cannot read whole as JSON or a form is refused, and stores nothing. An empty body
   *   passes: it holds no token.
   * - An error status with a field named like a token, or with a field that the catalog declares for the path, is
   *   refused, and stores nothing, so a failed exchange never replaces a working credential.
   * - A refusal's reason names a field only as the catalog spells it: the response's own names are the provider's
   *   text, and one could hold a token.
   * - A field named like a token (TokenBody.tokenLike) that the catalog does not declare for the path is refused, at
   *   any depth, also in a response that holds a declared field.
   * - The response to a login grant replaces the stored login, behind new placeholders. A refused login stores
   *   nothing: the client would not hold the new login's placeholders. A login to an account that the launch
   *   does not allow, or to one that the response does not name, is refused too.
   * - A refresh's tokens are stored before the checks that decide only whether to forward: the provider has replaced
   *   the refresh token by then. A refresh stores nothing unless it names the user, the org and the
   *   project that the login named, and scopes within the login's. An answer that leaves one of them out is
   *   refused as one that names another is: the proxy could not tell whose tokens it holds.
   * - Each declared token becomes its placeholder, by its field, except an ID token that a `pass` line of the catalog
   *   names, which passes as sent. Any other string that holds a real token of the login becomes the placeholder too,
   *   so an echo, as in an error's description, shows the client what it sent.
   */
  def response(
    exchange: Exchange,
    status: Int,
    contentTypes: Vector[String],
    body: Array[Byte],
    fresh: FreshSecrets,
  ): ResponseDecision =
    def refuse(reason: String, advice: String = RefusalAdvice.loginResponse) =
      ResponseDecision(None, ResponseOutcome.Refuse(s"token response: $reason", advice))
    if body.isEmpty then ResponseDecision(None, ResponseOutcome.Forward(body, 0))
    else
      read(contentTypes, body) match
        case Left(problem) => refuse(problem)
        case Right(parsed) =>
          val successful = status / 100 == 2
          val declared = declaredFor(exchange).map(TokenBody.nameKey).toSet
          val names = parsed.members.map(_(0))
          if !successful && names.exists(name => TokenBody.tokenLike(name) || declared(TokenBody.nameKey(name))) then
            refuse(s"a token field in an answer with status $status")
          else
            try
              exchange match
                case logIn: Exchange.LogIn if successful   => loggedIn(logIn, parsed, fresh)
                case refresh: Exchange.Refresh if successful => refreshed(refresh, parsed)
                case Exchange.LogIn(login, _, before, _) =>
                  other(parsed, login.tokens.map(_.field), before.toVector)
                case Exchange.Refresh(login, _, before, earlier) =>
                  other(parsed, login.tokens.map(_.field), before +: earlier)
                case revoke: Exchange.Revoke            => revoked(revoke, parsed)
                case Exchange.Other(declared, known)    => other(parsed, declared, known)
            catch
              case unreadable: Unreadable => refuse(unreadable.reason)
              case other: OtherAccount    => refuse(other.reason, other.advice)

  /**
   * The decision on the answer to a request that `issue` describes, which carried a placeholder of `held`.
   *
   * - The issued token becomes the placeholder that `secret` makes, or the one that `held` has for the same token. It
   *   does so in each field named like a token too: a work item repeats its session token in `auth[].token`.
   * - Every other field that could hold a token is refused, as checkedAnswer refuses it, in the encoded object too.
   * - An answer without the token passes as a checked one: a poll that brought no work answers `null`.
   * - `now` is in seconds since the epoch. An answer that does not state the token's end is refused: the store drops
   *   an issued token by its end.
   */
  def issued(
    login: Login,
    issue: TokenIssue,
    status: Int,
    contentTypes: Vector[String],
    body: Array[Byte],
    held: StoredLogin,
    earlier: Vector[StoredLogin],
    secret: String,
    now: Long,
  ): IssueDecision =
    def checked = IssueDecision(None, checkedAnswer(login, contentTypes, body, earlier))
    if status / 100 != 2 || holdsNothing(body) then checked
    else
      try
        val parsed = read(contentTypes, body, IssuedMaxBytes).fold(problem => throw Unreadable(problem), identity)
        val encoded = issue.encoded.flatMap(tokenIn(parsed, _)).filter(_.value.nonEmpty)
        val holder = if issue.encoded.isEmpty then Some(parsed) else encoded.map(text => decoded(text.value))
        holder.flatMap(holder => tokenIn(holder, issue.field).map(holder -> _)) match
          case None => checked
          case Some((holder, sent)) =>
            val what = s"the token in '${TokenBody.shown(issue.field)}'"
            val token = realToken(what, issue.shape, sent)
            val ends = (issue.shape match
              case TokenShape.Opaque => seconds(holder, s"${issue.field}_expires_in").map(now + _)
              case TokenShape.Jwt    => TokenBody.jwtClaims(token).toOption.flatMap(seconds(_, "exp"))
            ).getOrElse(throw Unreadable(s"$what without its end"))
            val before = held.issued.find(_.token == token)
            val placeholder = before.fold(Placeholder(issue.shape, issue.prefix + secret))(_.placeholder)
            val standing = placeholder.standingFor(token).get
            val known = (token -> standing) +: (held +: earlier).flatMap(pairs)
            /** `body` with the placeholder in each field that holds the token, and `spliced` in its string's place. */
            def replaced(body: ParsedBody, spliced: Option[(BodyValue.Text, String)]): ResponseOutcome =
              val fields = body.members.filter: (name, value) =>
                undeclaredToken(login, name, value) && !spliced.exists(_(0) eq value)
              val repeats = fields.collect { case (_, text: BodyValue.Text) if text.value == token => text -> standing }
              if repeats.size < fields.size then ResponseOutcome.Refuse(s"token response: $UndeclaredToken")
              else forwarded(body, repeats ++ spliced, known)
            val outcome = encoded match
              case None => replaced(parsed, None)
              case Some(text) =>
                replaced(holder, None) match
                  case ResponseOutcome.Forward(inner, within) =>
                    replaced(parsed, Some(text -> java.util.Base64.getUrlEncoder.encodeToString(inner))) match
                      case ResponseOutcome.Forward(whole, around) => ResponseOutcome.Forward(whole, within + around)
                      case refused                                => refused
                  case refused => refused
            outcome match
              case forward: ResponseOutcome.Forward if before.isEmpty =>
                IssueDecision(Some(IssuedToken(placeholder, token, ends)), forward)
              case outcome => IssueDecision(None, outcome)
      catch
        case unreadable: Unreadable =>
          IssueDecision(None, ResponseOutcome.Refuse(s"token response: ${unreadable.reason}"))

  /**
   * The decision on an answer in which the catalog lets `login` receive no token, with the logins whose real tokens
   * it must not repeat. The refused fields are those that undeclaredToken finds.
   */
  def checkedAnswer(
    login: Login, contentTypes: Vector[String], body: Array[Byte], known: Vector[StoredLogin],
  ): ResponseOutcome =
    if holdsNothing(body) then ResponseOutcome.Forward(body, 0)
    else
      read(contentTypes, body, IssuedMaxBytes) match
        case Left(problem) => ResponseOutcome.Refuse(s"token response: $problem")
        case Right(parsed) if parsed.members.exists((name, value) => undeclaredToken(login, name, value)) =>
          ResponseOutcome.Refuse(s"token response: $UndeclaredToken")
        case Right(parsed) => forwarded(parsed, Vector.empty, known.flatMap(pairs))

  /** An empty body, or JSON's `null`, which TokenBody does not read: it is no object. */
  private def holdsNothing(body: Array[Byte]): Boolean =
    body.length < 16 && Set("", "null")(String(body, java.nio.charset.StandardCharsets.ISO_8859_1).trim)

  /** Whether a member could hold a token that the catalog does not declare there: one named like a token, whatever it
    * holds, or one that an `issue` line names, unless it is `null` or empty. An acknowledged work item's `secret` is
    * `null`. */
  private def undeclaredToken(login: Login, name: String, value: BodyValue): Boolean =
    def holdsNothing = value match
      case BodyValue.Literal("null") | BodyValue.Text("", _, _) => true
      case _                                                    => false
    TokenBody.tokenLike(name) || login.issuedNames(TokenBody.nameKey(name)) && !holdsNothing

  /** The JSON object that a base64 string holds. Both alphabets pass, with and without padding, as Claude Code's
    * decoder reads them. */
  private def decoded(text: String): ParsedBody =
    val bytes =
      try java.util.Base64.getUrlDecoder.decode(text.replace('+', '-').replace('/', '_'))
      catch case _: IllegalArgumentException => throw Unreadable("an encoded object that is not base64")
    TokenBody.parse(BodyFormat.Json, bytes, IssuedMaxBytes)
      .fold(problem => throw Unreadable(s"an encoded object: $problem"), identity)

  /** The whole number that the member `name` holds, its fraction dropped. */
  private def seconds(body: ParsedBody, name: String): Option[Long] =
    body.field(name).collect { case BodyValue.Literal(spelled) => spelled }.flatMap(_.toDoubleOption)
      .filter(number => number >= 0 && number < MaxSeconds).map(_.toLong)

  /** Past every date that a token states, and within what a Double holds exactly. */
  private val MaxSeconds = 1e12

  /** A response that stores nothing and is not forwarded. */
  private final class Unreadable(val reason: String) extends RuntimeException(reason, null, false, false)

  /** A login's response for another account than the launch allows. `reason` goes to the log, so it shows no
    * account; `advice` shows both. */
  private final class OtherAccount(val advice: String) extends RuntimeException(null, null, false, false):
    val reason = "a login to another account than the launch allows"

  /** The token fields that the catalog declares for the response of `exchange`. */
  private def declaredFor(exchange: Exchange): Vector[String] =
    exchange match
      case Exchange.LogIn(login, _, _, _) => login.tokens.map(_.field)
      case Exchange.Refresh(login, _, _, _) => login.tokens.map(_.field)
      case Exchange.Revoke(login, _, _, _)  => login.echo.toVector
      case Exchange.Other(declared, _)   => declared

  private def undeclared(parsed: ParsedBody, declared: Vector[String]): Option[String] =
    val keys = declared.map(TokenBody.nameKey).toSet
    val atRoot = parsed.root.fields.map(_(0))
      .filter(name => TokenBody.tokenLike(name) && !keys(TokenBody.nameKey(name)))
    val below = parsed.root.fields.flatMap((_, value) => TokenBody.membersOf(value)).map(_(0))
      .filter(TokenBody.tokenLike)
    Option.when(atRoot.nonEmpty || below.nonEmpty)(UndeclaredToken)

  private val UndeclaredToken = "a token field that the catalog does not declare for the path"

  /** The string in a declared token's field, or None for a field that is absent or `null`. */
  private def tokenIn(parsed: ParsedBody, field: String): Option[BodyValue.Text] =
    parsed.field(field) match
      case Some(text: BodyValue.Text)             => Some(text)
      case None | Some(BodyValue.Literal("null")) => None
      case Some(_) => throw Unreadable(s"the field '${TokenBody.shown(field)}' is not a string")

  /** A real token as the store keeps it: within the value grammar, since it travels in a request head, and a JWT
    * where its kind is one. */
  private def real(token: LoginToken, sent: BodyValue.Text): String =
    realToken(s"the ${token.kind.spelled} token", token.shape, sent)

  private def realToken(what: String, shape: TokenShape, sent: BodyValue.Text): String =
    CredentialGrammar.valueProblem(what, sent.value).foreach(problem => throw Unreadable(problem))
    if shape == TokenShape.Jwt && TokenBody.jwtParts(sent.value).isEmpty then throw Unreadable(s"$what is not a JWT")
    sent.value

  /** The value at a locator, or None where the response does not hold it. A token that the response holds and whose
    * claims the proxy cannot read does not count as absent: the response is refused, and stores nothing, since the
    * proxy could not tell whose account it names. */
  private def located(parsed: ParsedBody, locator: FieldLocator): Option[BodyValue] =
    locator.claimsOf match
      case None => parsed.at(locator.path)
      case Some(field) =>
        parsed.text(field).flatMap: token =>
          TokenBody.jwtClaims(token) match
            case Left(problem) => throw Unreadable(s"the field '${TokenBody.shown(field)}' holds $problem")
            case Right(claims) => claims.at(locator.path)

  private def named(parsed: ParsedBody, login: Login, field: AccountField): Option[String] =
    login.locator(field).flatMap(located(parsed, _)).collect { case BodyValue.Text(value, _, _) => value }

  private def scopesOf(parsed: ParsedBody, login: Login): Option[Vector[String]] =
    named(parsed, login, AccountField.Scope).map(_.split(' ').toVector.filter(_.nonEmpty))

  /** The account that a login's response names. The address is recorded only where the login declares no
    * verification field, or the response holds it `true`. */
  private def accountOf(parsed: ParsedBody, login: Login): StoredAccount =
    val verified = login.locator(AccountField.EmailVerified)
      .forall(located(parsed, _).contains(BodyValue.Literal("true")))
    StoredAccount(
      user = named(parsed, login, AccountField.User),
      org = named(parsed, login, AccountField.Org),
      project = named(parsed, login, AccountField.Project),
      scopes = scopesOf(parsed, login).getOrElse(Vector.empty),
      email = named(parsed, login, AccountField.Email).filter(_ => verified),
      orgName = named(parsed, login, AccountField.OrgName),
      projectName = named(parsed, login, AccountField.ProjectName),
    )

  /** The account without each address or name that holds a token of `reals`: the proxy logs these fields
    * (LoginReport), and the launcher saves and shows them. The log has the user's ID too, which each refresh compares,
    * so an ID that holds a token is refused, not left out. */
  private def withoutTokens(account: StoredAccount, reals: Vector[String]): StoredAccount =
    def holdsToken(text: String) = reals.exists(real => real.nonEmpty && text.contains(real))
    def clean(field: Option[String]) = field.filterNot(holdsToken)
    if account.user.exists(holdsToken) then throw Unreadable("a token in the user's ID")
    account.copy(
      email = clean(account.email),
      orgName = clean(account.orgName),
      projectName = clean(account.projectName),
    )

  /** Each real token of `login` with the placeholder that stands for it. */
  private def pairs(login: StoredLogin): Vector[(String, String)] =
    (Vector(login.access -> login.accessToken, login.refresh -> login.refreshToken)
      ++ login.issued.map(issued => issued.placeholder -> issued.token))
      .flatMap((placeholder, token) => placeholder.standingFor(token).map(token -> _))

  /**
   * The response as forwarded: `byField` replaces each declared token, and every other string that holds a real
   * token of `known` has it replaced by its placeholder. A member's name that holds one is refused: a name has no
   * placeholder to become.
   */
  private def forwarded(
    parsed: ParsedBody,
    byField: Vector[(BodyValue.Text, String)],
    known: Vector[(String, String)],
  ): ResponseOutcome =
    // The first placeholder listed for a token stands for it.
    val reals = known.distinctBy(_(0)).filter((token, placeholder) => token.nonEmpty && token != placeholder)
    if parsed.members.exists((name, _) => reals.exists((token, _) => name.contains(token))) then
      ResponseOutcome.Refuse("token response: a real token in a field's name")
    else
      def occurrences(text: String, token: String): Int =
        Iterator.iterate(text.indexOf(token))(index => text.indexOf(token, index + token.length))
          .takeWhile(_ >= 0).size
      val echoed = parsed.strings.filterNot(text => byField.exists(_(0) eq text)).flatMap: text =>
        val held = reals.filter((token, _) => text.value.contains(token))
        Option.when(held.nonEmpty):
          (
            text,
            held.foldLeft(text.value)((value, pair) => value.replace(pair(0), pair(1))),
            held.map((token, _) => occurrences(text.value, token)).sum,
          )
      ResponseOutcome.Forward(parsed.replaced(byField ++ echoed.map(echo => echo(0) -> echo(1))), echoed.map(_(2)).sum)

  private def other(parsed: ParsedBody, declared: Vector[String], known: Vector[StoredLogin]): ResponseDecision =
    undeclared(parsed, declared) match
      case Some(reason) => ResponseDecision(None, ResponseOutcome.Refuse(s"token response: $reason"))
      case None         => ResponseDecision(None, forwarded(parsed, Vector.empty, known.flatMap(pairs)))

  private def loggedIn(exchange: Exchange.LogIn, parsed: ParsedBody, fresh: FreshSecrets): ResponseDecision =
    val login = exchange.login
    undeclared(parsed, login.tokens.map(_.field)).foreach(reason => throw Unreadable(reason))
    def sent(kind: TokenKind): Option[(LoginToken, BodyValue.Text)] =
      login.token(kind).flatMap(token => tokenIn(parsed, token.field).map(token -> _))
    def required(kind: TokenKind): (LoginToken, BodyValue.Text) =
      sent(kind).getOrElse(throw Unreadable(s"a login's answer without its ${kind.spelled} token"))
    def placeholder(token: LoginToken, secret: String) = Placeholder(token.shape, token.prefix + secret)
    val (access, accessSent) = required(TokenKind.Access)
    val (refresh, refreshSent) = required(TokenKind.Refresh)
    val issued = StoredLogin(
      placeholder(access, fresh.access), real(access, accessSent),
      placeholder(refresh, fresh.refresh), real(refresh, refreshSent),
      login.token(TokenKind.Id).map(placeholder(_, fresh.id)),
      accountOf(parsed, login),
    )
    // The store keeps no ID token, so this value needs no check against the value grammar. accountOf has read the
    // claims that name the account.
    val id = sent(TokenKind.Id).filterNot((token, _) => login.passes.contains((exchange.grantType, token.field))).map:
      (_, idSent) =>
        val standing = issued.id.flatMap(_.standingFor(idSent.value))
        idSent -> standing.getOrElse(throw Unreadable("the id token is not a JWT"))
    val byField = Vector(
      accessSent -> issued.access.standingFor(issued.accessToken).get,
      refreshSent -> issued.refresh.standingFor(issued.refreshToken).get,
    ) ++ id
    val known = pairs(issued) ++ id.map((idSent, standing) => idSent.value -> standing)
      ++ exchange.before.toVector.flatMap(pairs)
    val stored = issued.copy(account = withoutTokens(issued.account, known.map(_(0))))
    if exchange.allowed.nonEmpty && !exchange.allowed.exists(_.matches(stored.account)) then
      throw OtherAccount(RefusalAdvice.loginToOtherAccount(login.name, exchange.allowed, stored.account))
    // A login that the proxy does not forward stores nothing, whatever refuses it.
    forwarded(parsed, byField, known) match
      case refuse: ResponseOutcome.Refuse => ResponseDecision(None, refuse)
      case forward                        => ResponseDecision(Some(login.name -> stored), forward)

  private def refreshed(exchange: Exchange.Refresh, parsed: ParsedBody): ResponseDecision =
    val login = exchange.login
    val before = exchange.before
    def sent(kind: TokenKind): Option[(LoginToken, BodyValue.Text)] =
      login.token(kind).flatMap(token => tokenIn(parsed, token.field).map(token -> _))
    val (access, accessSent) =
      sent(TokenKind.Access).getOrElse(throw Unreadable("a refresh's answer without its access token"))
    Vector(
      "user" -> (named(parsed, login, AccountField.User), before.account.user),
      "organization" -> (named(parsed, login, AccountField.Org), before.account.org),
      "project" -> (named(parsed, login, AccountField.Project), before.account.project),
    ).foreach:
      case (_, (named, recorded)) if named == recorded => ()
      case (what, (None, _)) => throw Unreadable(s"a refresh's answer does not name the login's $what")
      case (what, (_, None)) =>
        throw Unreadable(s"a refresh's answer names a $what, and the stored login named none")
      case (what, _) => throw Unreadable(s"a refresh's answer names another $what than the login's")
    scopesOf(parsed, login) match
      case None if before.account.scopes.nonEmpty =>
        throw Unreadable("a refresh's answer does not name its scopes")
      case Some(scopes) if !scopes.forall(before.account.scopes.contains) =>
        throw Unreadable("a refresh's answer names a scope that the stored login did not grant")
      case _ => ()
    // A provider that returns no refresh token keeps the one it has (RFC 6749, section 6).
    val refresh = sent(TokenKind.Refresh)
    val stored = before.copy(
      accessToken = real(access, accessSent),
      refreshToken = refresh.fold(before.refreshToken)(real(_, _)),
    )
    val id = sent(TokenKind.Id).filterNot((token, _) => login.passes.contains((exchange.grantType, token.field)))
    val standing =
      for
        accessStanding <- stored.access.standingFor(stored.accessToken)
        refreshStanding <- stored.refresh.standingFor(stored.refreshToken)
        idStanding <- id match
          case None              => Some(None)
          case Some((_, idSent)) => stored.id.flatMap(_.standingFor(idSent.value)).map(Some(_))
      yield (accessStanding, refreshStanding, idStanding)
    val outcome = (undeclared(parsed, login.tokens.map(_.field)), standing) match
      case (Some(reason), _) => ResponseOutcome.Refuse(s"token response: $reason")
      case (None, None) =>
        ResponseOutcome.Refuse("token response: a token of another shape than the login's placeholder; log in again")
      case (None, Some((accessStanding, refreshStanding, idStanding))) =>
        val byField = Vector(accessSent -> accessStanding) ++ refresh.map((_, sent) => sent -> refreshStanding)
          ++ id.map((_, idSent) => idSent -> idStanding.get)
        val known = pairs(stored) ++ pairs(before) ++ id.map((_, idSent) => idSent.value -> idStanding.get)
          ++ exchange.earlier.flatMap(pairs)
        forwarded(parsed, byField, known)
    ResponseDecision(Some(login.name -> stored), outcome)

  private def revoked(exchange: Exchange.Revoke, parsed: ParsedBody): ResponseDecision =
    val declared = exchange.login.echo.toVector
    undeclared(parsed, declared) match
      case Some(reason) => ResponseDecision(None, ResponseOutcome.Refuse(s"token response: $reason"))
      case None =>
        // The proxy puts the placeholder that the request carried into the declared field, whatever the field holds.
        val byField = declared.flatMap(tokenIn(parsed, _)).map(_ -> exchange.carried)
        // The token that the request's placeholder stood for reads back as that placeholder, which may be a JWT
        // with older claims than the login's current one.
        val retired = exchange.retired
        val carried = retired.resolveRefresh(exchange.carried).orElse(retired.resolveAccess(exchange.carried))
          .map(_ -> exchange.carried)
        val known = carried.toVector ++ pairs(retired) ++ exchange.earlier.flatMap(pairs)
        ResponseDecision(None, forwarded(parsed, byField, known))
