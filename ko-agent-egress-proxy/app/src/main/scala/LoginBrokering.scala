// What a run does with the logins that it brokers (doc/login-brokering-internals.md, "Brokered agent logins", "A
// brokered login in the store"): the substitution of a login's placeholders at its API hosts, the refusals that a
// login's hosts add, and the exchange of each request whose answer the proxy checks, around the pure decisions of
// LoginExchange.
//
// The relay supplies the bytes: AgentEgressProxy reads a token or revoke request whole, runs the exchange with the
// origin, and forwards what a decision returns (relayInspected).

package agentsandbox.egress

import java.io.IOException
import java.security.SecureRandom
import scala.util.control.NonFatal

import CredentialRewrite.withSubstitutes
import HTTPHelper.HttpRequestHead

/** The whole response to a checked request. */
case class WholeResponse(status: Int, contentTypes: Vector[String], body: Array[Byte])

/** Runs a checked request's exchange with the origin, once, for the request's decision. */
trait OriginExchange:
  /**
   * Sends the request, with `body` in the client's body's place where one is given, and reads the whole response.
   *
   * - `mark` is the `allow` line's `login=` field, for a write to a token or revoke endpoint. The relay prints the
   *   line as it sends, so the mark is the decision that the request goes out under.
   * - With `withinMillis`, an exchange whose whole response has not arrived by then ends as a timed-out origin.
   * - A response body over `maxBytes` ends in ResponseRefused.
   */
  def run(
    body: Option[Array[Byte]],
    mark: Option[String] = None,
    withinMillis: Option[Int] = None,
    maxBytes: Int = TokenBody.MaxBytes,
  ): WholeResponse

/** A request whose answer the proxy reads whole before it forwards any of it: a write under a checked prefix of a
  * login that the run brokers, or a request that an `issue` or a `check` line of the catalog names. */
final class CheckedRequest(decide: OriginExchange => ResponseOutcome):
  private var replaced = 0

  /** The count of real tokens that the forwarded response repeated (ResponseOutcome.Forward). */
  def echoes: Int = replaced

  /** Runs the exchange through `exchange` and returns the body to forward. A response that the proxy does not
    * forward ends in ResponseRefused, after the store holds what the decision stores. A request that the decision
    * refuses under the store's lock ends in its Refusal, and runs no exchange. */
  def answer(exchange: OriginExchange): Array[Byte] =
    decide(exchange) match
      case ResponseOutcome.Forward(body, echoes) =>
        replaced = echoes
        body
      case ResponseOutcome.Refuse(reason, advice) => throw ResponseRefused(reason, advice = advice)

/**
 * The logins that a run brokers, with its volume's store.
 *
 * - Every decision reads the store under its lock, so a login or a dropped login in another proxy applies to
 *   this proxy's next request (LoginStore).
 * - `refreshMillis` bounds a refresh's exchange, which runs under the store's exclusive lock.
 * - `report` logs a LoginReport's line: at the proxy's start (reportLogins), and after each write that changes the
 *   report, under the lock that the write holds. It also logs the held login (reportHeld) and what became of it
 *   (settleHeld).
 * - `accounts` are the accounts that the launch allows, by login. They apply only to this run: the store does not
 *   record them.
 * - For a login without an allowed account, the run refuses the login exchange and the placeholder. With `any`, the
 *   launch's --accept-any-login, it accepts one such login and keeps it in memory (LoginHold). Requests with that login
 *   can only read until the user confirms it (settleHeld).
 */
final class LoginBrokering(
  val catalog: LoginCatalog,
  store: LoginStore,
  random: SecureRandom,
  refreshMillis: Int = LoginBrokering.RefreshExchangeMillis,
  report: String => Unit = System.err.println,
  now: () => java.time.Instant = () => java.time.Instant.now(),
  accounts: Map[String, Vector[AllowedAccount]] = Map.empty,
  any: Boolean = false,
):
  private val hold = LoginHold()

  /** The hosts that a brokered login names, where a write's path has one spelling (Request.checkRoute). */
  val hosts: Set[String] = catalog.logins.flatMap(_.hosts).toSet

  /** A store operation, whose failure is the store's, not an origin's. A file that does not parse is refused with
    * IllegalArgumentException (LoginStore.parse). */
  private def storing[A](operation: => A): A =
    try operation
    catch
      case ex: IOException              => throw StoreFailure(VolumeLayout.described(ex))
      case ex: IllegalArgumentException => throw StoreFailure(ex.getMessage)

  /** The logins as the store holds them now. */
  def logins(): Map[String, StoredLogin] = storing(store.logins())

  /** Logs the volume's logins, under the shared lock, so that no change happens between the read and the line. */
  def reportLogins(): Unit = storing(store.reading(logins => report(LoginReport.of(now(), logins).line)))

  /** Writes the report of the logins to the log after a login or a revoke that changes what a report shows. A
    * refresh changes only the tokens, so it reports nothing. */
  private def reportChange(before: Map[String, StoredLogin], after: Map[String, StoredLogin]): Unit =
    if LoginReport.of(java.time.Instant.EPOCH, before) != LoginReport.of(java.time.Instant.EPOCH, after) then
      report(LoginReport.of(now(), after).line)

  /** Logs the login that the run holds, or that it no longer holds one. */
  private def reportHeld(held: Map[String, StoredLogin]): Unit =
    report(LoginReport.of(now(), held).lineAfter(LoginReport.HeldHead))

  /**
   * Stores or discards the held login. `answer` is the setting that the user confirmed, in the form that OptionName
   * accepts, or None where the launcher sent none, as after an interruption.
   *
   * - The held login is stored only where it has the confirmed account, so the login that is stored is the one that the
   *   user read.
   * - Without a login to store, the store keeps the login that it had. The run holds no other login either way.
   * - The proxy logs the outcome, and the launcher reads it there.
   */
  def settleHeld(answer: Option[String]): Unit =
    hold.update: state =>
      val stored = answer.map: spelled =>
        LoginSelection.parseValue(spelled, catalog).flatMap: (name, setting) =>
          (state, setting) match
            case (HoldState.Held(`name`, login), LoginSetting.Account(allowed)) if allowed.matches(login.account) =>
              try Right(storing(store.update(logins => (logins + (name -> login), ()), reportChange)))
              catch case ex: StoreFailure => Left(ex.message)
            case _ => Left("the proxy holds no login to that account")
      stored.foreach:
        case Right(())     => report(LoginBrokering.HeldStoredLine)
        case Left(problem) => report(s"${LoginBrokering.HeldUnconfirmedHead}$problem")
      (HoldState.Closed, ())

  private def freshSecrets(): FreshSecrets =
    def secret() = CredentialGrammar.prefixedPlaceholder("", Set.empty, random)
    FreshSecrets(secret(), secret(), secret())

  /** One request's view of the logins: the store is read at most once, when a decision first needs it. */
  final class Request(host: String):
    private lazy val stored: Map[String, StoredLogin] = logins()

    private val held: Option[(String, StoredLogin)] = hold.current match
      case HoldState.Held(name, login) => Some(name -> login)
      case _                           => None

    private def holds(login: Login): Boolean = held.exists(_(0) == login.name)

    /** The run's login: the held one, or the store's. */
    private def loginOf(name: String): Option[StoredLogin] = held.toMap.get(name).orElse(stored.get(name))

    /** Each brokered login's placeholders at `host`, the access token's and the issued tokens', in the places that the
      * login names, whatever account the login has. */
    val placeholders: Vector[LoginPlaceholder] =
      catalog.loginsAt(host).flatMap: login =>
        login.apiHosts.filter(_.host == host).map: form =>
          LoginPlaceholder(
            login, accounts.contains(login.name) || holds(login),
            Substitute(
              s"${LoginBrokering.InjectPrefix}${login.name}", form.place,
              sent => loginOf(login.name).flatMap(_.resolve(sent)),
            ),
          )

    /** The accounts that the launch allows for `login` and the store's login for it, where that is none of them. */
    private def otherAccount(login: Login): Option[(Vector[AllowedAccount], StoredAccount)] =
      for
        allowed <- accounts.get(login.name)
        held <- stored.get(login.name) if !allowed.exists(_.matches(held.account))
      yield (allowed, held.account)

    /** The substitutes at `host`: a login that the launch does not accept, or for which it allows only other accounts,
      * resolves to nothing. The account and the token come from one read of the store. */
    val substitutes: Vector[Substitute] =
      placeholders.filter(_.accepted).map: placeholder =>
        placeholder.substitute.copy(
          valueFor = sent => placeholder.substitute.valueFor(sent).filter(_ => otherAccount(placeholder.login).isEmpty),
        )

    /**
     * Refuses a request, as the sandbox sent it, that carries a placeholder of a login which the launch does not
     * accept for it:
     *
     * - a login that the launch neither allows nor holds, as one that the store has from another launch;
     * - a login whose stored account is not an allowed one: another launch on the volume can log in to another
     *   account meanwhile. The refusal's reason goes to the log, so it shows no account. The advice shows the
     *   stored and the allowed ones;
     * - a held login, unless the request only reads: a process would otherwise write to an account that the user has
     *   not confirmed. A request that issues a further token of the login is refused too, since the proxy keeps such a
     *   token in the store, which does not contain the held login.
     *
     * It applies at every API host, credential-locked or not.
     */
    def checkLogin(asSent: HttpRequestHead): Unit =
      placeholders.foreach: placeholder =>
        if asSent.withSubstitutes(Vector(placeholder.substitute)).injected.nonEmpty then
          val login = placeholder.login
          if !placeholder.accepted then
            throw Refusal(LoginBrokering.notAllowedReason(login), RefusalAdvice.loginNotAllowed(login))
          def reads = !LoginBrokering.isWrite(asSent) && asSent.values("Upgrade").isEmpty
            && catalog.issueAt(host, asSent.method, asSent.path).isEmpty
          if holds(login) && !reads then
            throw Refusal(
              s"a write, WebSocket or token request with the ${login.name} login that the user has not confirmed",
              RefusalAdvice.loginHeld,
            )
          otherAccount(login).foreach: (allowed, held) =>
            throw Refusal(
              s"the ${login.name} login's account is not one that the launch allows",
              RefusalAdvice.loginOtherAccount(login.name, allowed, held),
            )

    /**
     * Refuses a request that the catalog's selection by path could not judge, and a write that answers with a new
     * credential that the proxy does not keep.
     *
     * - The catalog selects by path what it refuses and what it checks, and such a selection fails open for another
     *   spelling that the origin routes to the same place (SECURITY.md, "Adding hosts, not patterns"). So a write
     *   at a host that a brokered login names must have the one spelling of a rule path. `api.anthropic.com` routes
     *   `//v1/oauth/token` as `/v1/oauth/token` (ko-agent-egress-proxy/doc/preset/anthropic-evidence.md).
     * - A read passes in any spelling that the ruleset admits, unless it carries a placeholder of a login whose
     *   `issue` or `check` lines select the host's reads by path too.
     * - A request that an `issue` line names needs that login's placeholder and no other credential: the proxy keeps
     *   the issued token in the login, and could not tell which of two credentials the provider read. A read without
     *   the placeholder passes, and the proxy keeps nothing of its answer.
     * - `injected` names what the substitution put into the head (Substituted), so a route that refuses only the
     *   login's placeholder lets another credential pass, such as the user's own API key.
     */
    def checkRoute(head: HttpRequestHead, injected: Vector[String]): Unit =
      val carried = carriedLogins(injected)
      val write = LoginBrokering.isWrite(head)
      if write && hosts(host) || carried.exists(_.selectsReads(host)) then RulePath.requireLiteralPath(head.path)
      catalog.issueAt(host, head.method, head.path).foreach: (login, _) =>
        val asks = carried.contains(login)
        if write && !asks || asks && (injected.size > 1 || credentialCount(head, login) > 1) then
          throw Refusal(
            s"a request for a token of the ${login.name} login, without the login's placeholder as its one credential",
            RefusalAdvice.loginIssue,
          )
      if write && hosts(host) then
        catalog.refusedRoute(host, head.method, head.path, carried.map(_.name)).foreach: (login, route) =>
          throw Refusal(
            s"a write that answers with a new credential, at a host of the ${login.name} login",
            if route.placeholderOnly then RefusalAdvice.loginRouteUnderLogin else RefusalAdvice.loginRoute,
          )

    /** The credentials that reach the provider in a place where `host` reads one. */
    private def credentialCount(head: HttpRequestHead, login: Login): Int =
      val forms = CredentialCatalog.Image.formsAt(host) ++ login.apiHosts.filter(_.host == host).map(_.place)
      val (headers, parameters) = CredentialLock.credentialsIn(head, forms)
      headers.size + parameters.size

    /** The logins whose placeholder the request carried, from the names that the substitution put into the head. */
    private def carriedLogins(injected: Vector[String]): Vector[Login] =
      catalog.logins.filter(login => injected.contains(s"${LoginBrokering.InjectPrefix}${login.name}"))

    /**
     * The checked request for `head`, or None where the answer passes as it arrives.
     *
     * - `injected` names what the substitution put into the head: an `issue` or a `check` line applies only to a
     *   request with the login's placeholder.
     * - `head` is the request as the origin receives it, without this hop's headers
     *   (HttpRequestHead.withoutHopHeaders): the decision reads the Content-Type and the Authorization values
     *   that the provider reads.
     * - `body` reads the whole request body, and is called only for a write to a token or revoke endpoint.
     * - A request that a decision refuses ends in its Refusal, before any byte reaches the origin.
     */
    def checkedRequest(
      head: HttpRequestHead, injected: Vector[String], body: () => Array[Byte],
    ): Option[CheckedRequest] =
      val carried = carriedLogins(injected)
      if LoginBrokering.isWrite(head) && catalog.checksWrite(host, head.path) then checkedWrite(head, body)
      else
        catalog.issueAt(host, head.method, head.path).filter((login, _) => carried.contains(login)) match
          case Some((login, issue)) => Some(CheckedRequest(issued(_, login, issue)))
          case None =>
            carried.find(_.checksAnswer(host, head.path)).map: login =>
              CheckedRequest: exchange =>
                val answered = exchange.run(None, maxBytes = LoginExchange.IssuedMaxBytes)
                LoginExchange.checkedAnswer(login, answered.contentTypes, answered.body, earlier)

    private def checkedWrite(head: HttpRequestHead, body: () => Array[Byte]): Option[CheckedRequest] =
      val types = head.values("Content-Type")
      catalog.endpointAt(host, head.path) match
        case None => Some(CheckedRequest(other(_, None, None, Vector.empty)))
        case Some((login, EndpointKind.Token)) =>
          val bytes = body()
          def decided(held: Option[StoredLogin]) =
            LoginExchange.tokenRequest(login, types, head.values("Authorization"), bytes, held)
          Some(decided(loginOf(login.name)) match
            case RequestDecision.Refused(refusal)     => throw refusal
            case RequestDecision.LogIn(_, grantType) =>
              requireAcceptedLogIn(login)
              CheckedRequest(logIn(_, login, grantType, bytes))
            case _: RequestDecision.Refresh if holds(login) =>
              throw Refusal(
                s"token request: a refresh of the ${login.name} login that the user has not confirmed",
                RefusalAdvice.loginHeld,
              )
            case _: RequestDecision.Refresh           => CheckedRequest(refresh(_, login, decided))
            case _ =>
              val declared = LoginExchange.declaredAt(login, EndpointKind.Token)
              CheckedRequest(other(_, Some(bytes), mark(login, "other-client"), declared)))
        case Some((login, EndpointKind.Revoke)) =>
          val bytes = body()
          def decided(held: Option[StoredLogin]) = LoginExchange.revokeRequest(login, types, bytes, held)
          Some(decided(loginOf(login.name)) match
            case RequestDecision.Refused(refusal) => throw refusal
            case _                                => CheckedRequest(revoke(_, login, bytes, decided)))

    /** Refuses a login that the proxy would neither store nor hold, before its code reaches the provider. */
    private def requireAcceptedLogIn(login: Login): Unit =
      if !accounts.contains(login.name) then
        if !any then
          throw Refusal(
            s"token request: ${LoginBrokering.notAllowedReason(login)}", RefusalAdvice.loginNotAllowed(login),
          )
        else if hold.current != HoldState.Open then
          throw Refusal(s"token request: ${LoginBrokering.SecondLogin}", RefusalAdvice.loginHeldOnce)

    private def mark(login: Login, decision: String): Option[String] = Some(s"login=${login.name}:$decision")

    private def decision(exchange: Exchange, response: WholeResponse): ResponseDecision =
      LoginExchange.response(exchange, response.status, response.contentTypes, response.body, freshSecrets())

    /** The logins that this request's head was resolved from, whose real tokens a response must not repeat. */
    private def earlier: Vector[StoredLogin] = held.map(_(1)).toVector ++ stored.values

    /** A write that changes no login: its response passes with the fields that the catalog declares for its path,
      * and repeats no real token of the volume's logins. */
    private def other(
      exchange: OriginExchange,
      body: Option[Array[Byte]],
      mark: Option[String],
      declared: Vector[String],
    ): ResponseOutcome =
      decision(Exchange.Other(declared, earlier), exchange.run(body, mark)).outcome

    /**
     * An answer that issues a further token of `login`, which the store holds before the answer is forwarded.
     *
     * - The exchange runs outside the store's lock: a poll for work waits at the provider. The answer is decided under
     *   the lock, on the login as it is then, so that two answers with one token share its placeholder.
     * - The token joins only the login whose placeholder the request carried. Where logging in again replaced that
     *   login meanwhile, or a revoke or --reset-login dropped it, the answer is withheld, with or without a token:
     *   the client's placeholders are retired. A refresh keeps the login and its placeholders.
     */
    private def issued(exchange: OriginExchange, login: Login, issue: TokenIssue): ResponseOutcome =
      val asked = stored(login.name).access
      val answered = exchange.run(None, maxBytes = LoginExchange.IssuedMaxBytes)
      storing:
        store.update: logins =>
          logins.get(login.name).filter(_.access == asked) match
            case None =>
              (logins, ResponseOutcome.Refuse("token response: the login ended meanwhile", RefusalAdvice.loginIssue))
            case Some(held) =>
              val decided = LoginExchange.issued(
                login, issue, answered.status, answered.contentTypes, answered.body, held, earlier,
                freshSecrets().access, now().getEpochSecond,
              )
              val after = logins + (login.name -> held.copy(issued = held.issued ++ decided.issued))
              if decided.issued.isDefined && LoginStore.text(after).length > LoginStore.MaxBytesIssuing then
                val full = "token response: the store holds too many issued tokens"
                (logins, ResponseOutcome.Refuse(full, RefusalAdvice.loginIssuedFull(login.name)))
              else (after, decided.outcome)

    /**
     * Logging in replaces the volume's login in one write, under the store's exclusive lock, before its response is
     * forwarded: the client then holds placeholders that the store resolves. A login without an allowed account goes to
     * `hold` instead, and the store stays as it is. If the answers to two such logins arrive together, the run accepts
     * the first and withholds the other's answer.
     */
    private def logIn(
      exchange: OriginExchange,
      login: Login,
      grantType: String,
      bytes: Array[Byte],
    ): ResponseOutcome =
      val answered = exchange.run(Some(bytes), mark(login, "login"))
      val decided =
        decision(
          Exchange.LogIn(login, grantType, loginOf(login.name), accounts.getOrElse(login.name, Vector.empty)), answered,
        )
      decided.store match
        case None => decided.outcome
        case Some(entry) if accounts.contains(login.name) =>
          storing(store.update(logins => (logins + entry, ()), reportChange))
          decided.outcome
        case Some((name, taken)) =>
          hold.update:
            case HoldState.Open =>
              reportHeld(Map(name -> taken))
              (HoldState.Held(name, taken), decided.outcome)
            case state =>
              val refusal = s"token response: ${LoginBrokering.SecondLogin}"
              (state, ResponseOutcome.Refuse(refusal, RefusalAdvice.loginHeldOnce))

    /**
     * A refresh holds the store's exclusive lock from reading the real refresh token until the store holds the new
     * tokens, so refreshes serialize and each sends the newest token.
     *
     * - The request is decided again under the lock: another proxy may have refreshed, or replaced or dropped the
     *   login, since the request arrived. A request that is then refused goes nowhere.
     * - An exchange that fails, or that its bound ends before the whole response has arrived, leaves the store
     *   as it is. The proxy does not know its outcome, and retries nothing.
     */
    private def refresh(
      exchange: OriginExchange,
      login: Login,
      decided: Option[StoredLogin] => RequestDecision,
    ): ResponseOutcome =
      val sentFrom = earlier
      val result = storing:
        store.update[Either[Throwable, ResponseOutcome]]: logins =>
          decided(logins.get(login.name)) match
            case RequestDecision.Refresh(_, grantType, body) =>
              // A failure of the exchange is returned, not thrown, so that what `update` throws is the store's failure.
              try
                val answered = decision(
                  Exchange.Refresh(login, grantType, logins(login.name), sentFrom),
                  exchange.run(Some(body), mark(login, "refresh"), Some(refreshMillis)),
                )
                (answered.store.fold(logins)(logins + _), Right(answered.outcome))
              catch case NonFatal(ex) => (logins, Left(ex))
            case RequestDecision.Refused(refusal) => (logins, Left(refusal))
            case _ => (logins, Left(IllegalStateException("a refresh's request is decided as another grant's")))
      result.fold(throw _, identity)

    /**
     * A revoke of the volume's login drops the login under the lock that resolved its token, before the request is
     * forwarded: the login's placeholders then authenticate nothing, whatever the provider answers. Any other
     * token passes as sent: a retired placeholder, or a real token from before brokering.
     *
     * A revoke of the held login drops that login and leaves the store as it is. The run then holds no other login: a
     * process could otherwise wait for the user's login, revoke it and log in to its own account.
     */
    private def revoke(
      exchange: OriginExchange,
      login: Login,
      bytes: Array[Byte],
      decided: Option[StoredLogin] => RequestDecision,
    ): ResponseOutcome =
      val sentFrom = earlier
      val heldDropped = hold.update:
        case state @ HoldState.Held(login.name, own) =>
          decided(Some(own)) match
            case revoke: RequestDecision.Revoke =>
              reportHeld(Map.empty)
              (HoldState.Closed, Some(revoke))
            case _ => (state, None)
        case state => (state, None)
      val dropped = heldDropped.getOrElse(storing:
        store.update(
          logins =>
            decided(logins.get(login.name)) match
              case revoke: RequestDecision.Revoke => (logins - login.name, revoke)
              case other                          => (logins, other),
          reportChange,
        ))
      dropped match
        case RequestDecision.Revoke(_, body, carried, retired) =>
          val answered = exchange.run(Some(body), mark(login, "revoke"))
          decision(Exchange.Revoke(login, carried, retired, sentFrom), answered).outcome
        case RequestDecision.Refused(refusal) => throw refusal
        case _ =>
          val declared = LoginExchange.declaredAt(login, EndpointKind.Revoke)
          other(exchange, Some(bytes), mark(login, "other-token"), declared)

object LoginBrokering:

  /** How long the proxy waits for a refresh's exchange, which every request that resolves a placeholder on the
    * volume waits for too. The bound is longer than each client's own wait that was read, so the proxy abandons no
    * exchange that its client still waits for: Codex's 45 seconds, and OpenCode's and `ant`'s 30
    * (ko-agent-egress-proxy/doc/preset/openai-evidence.md, anthropic-evidence.md, "a failed token request"). */
  val RefreshExchangeMillis = 50_000

  /** Starts the name that `inject=` prints for a login's access token or an issued one. A binding's name holds no
    * `:`. */
  val InjectPrefix = "login:"

  /** What settleHeld logs once it has stored the held login, and the start of the line that gives the problem
    * otherwise. After a failed write the store has the old login or the new one (VolumeLayout.replaceStoreFile). */
  val HeldStoredLine = "held login stored"
  val HeldUnconfirmedHead = "held login not confirmed as stored: "

  def notAllowedReason(login: Login): String = s"a ${login.name} login, for which the launch allows no account"

  private val SecondLogin = s"a second login in a launch with ${LoginSelection.AnyOption}"

  /** Whether the request is a write: its method is one that a `method=` word can grant. */
  def isWrite(head: HttpRequestHead): Boolean = RulesetHelper.Grant.Methods.contains(head.method)

  /**
   * The brokering of `catalog`'s logins on the store that EGRESS_STORE names, for a proxy that inspects. None for a
   * catalog without a login, as when the launch gives `no-broker` for each, and without the variable, as in a
   * run-on-host proxy, whose programs need no agent's login.
   *
   * Refused with IllegalArgumentException:
   * - a host of a brokered login among `tunnels` (LoginSelection.tunnelProblem), also for a proxy that inspects
   *   nothing: it would pass the login's real tokens through the tunnel;
   * - a store that the proxy cannot read: the proxy could resolve no placeholder. The refusal names the store and
   *   leaves it for recovery;
   * - `accounts`, the accounts that the launch allows, in a proxy that could not enforce them: one without a store,
   *   or one that inspects nothing while the ruleset inspects a host of such a login, as an image that runs without a
   *   certificate does. Even where that host is only a token host, a login would then pass unread. A launch whose
   *   ruleset allows no such host starts, as under `deny-all`;
   * - `any`, the launch's --accept-any-login, in such a proxy, which could hold no login.
   */
  def configured(
    catalog: LoginCatalog,
    inspecting: Boolean,
    tunnels: Set[String],
    read: String => Option[String] = variable => Option(System.getenv(variable)),
    accounts: Map[String, Vector[AllowedAccount]] = Map.empty,
    inspectedHosts: Set[String] = Set.empty,
    any: Boolean = false,
  ): Option[LoginBrokering] =
    val named = read(VolumeLayout.StoreVariable).filter(_.nonEmpty)
    def unenforced(login: Login) = named.isEmpty || !inspecting && login.hosts.exists(inspectedHosts)
    val missing = if named.isEmpty then s"a store in ${VolumeLayout.StoreVariable}" else "TLS inspection"
    catalog.logins.find(login => accounts.contains(login.name) && unenforced(login)).foreach: login =>
      throw IllegalArgumentException(
        s"${LoginSelection.Variable} allows an account for the ${login.name} login, which needs $missing",
      )
    if any && catalog.logins.exists(unenforced) then
      throw IllegalArgumentException(
        s"${LoginSelection.Variable} accepts a login to any account, which needs $missing",
      )
    named.flatMap(_ => LoginSelection.tunnelProblem(catalog, tunnels))
      .foreach(problem => throw IllegalArgumentException(LoginSelection.tunnelRefusal(problem)))
    named.filter(_ => catalog.logins.nonEmpty && inspecting).map: store =>
      def refuse(problem: String) = throw IllegalArgumentException(s"cannot read the logins in $store: $problem")
      try
        val brokering = LoginBrokering(
          catalog, LoginStore(java.nio.file.Path.of(store)), SecureRandom(), accounts = accounts, any = any,
        )
        brokering.logins()
        brokering
      catch
        case ex: IOException  => refuse(VolumeLayout.described(ex))
        case ex: StoreFailure => refuse(ex.message)
