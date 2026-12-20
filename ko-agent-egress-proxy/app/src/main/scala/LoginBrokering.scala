// What a run does with the logins that it brokers (doc/plan-login-brokering.md, "The rewrite", "The store"): the
// substitution of the access placeholder at a login's API hosts, the refusals that a login's hosts add, and the
// exchange of each write under a checked prefix, around the pure decisions of LoginExchange.
//
// The relay supplies the bytes: AgentEgressProxy reads a token or revoke request whole, runs the exchange with the
// origin, and forwards what a decision returns (relayInspected).

package agentsandbox.egress

import java.io.IOException
import java.security.SecureRandom
import scala.util.control.NonFatal

import CredentialRewrite.withSubstitutes
import HTTPHelper.HttpRequestHead

/** The whole response to a checked write. */
case class WholeResponse(status: Int, contentTypes: Vector[String], body: Array[Byte])

/** What a checked write's decision runs its exchange with the origin through, once. */
trait OriginExchange:
  /**
   * Sends the request, with `body` in the client's body's place where one is given, and reads the response whole.
   *
   * - `mark` is the `allow` line's `login=` field, for a write to a token or revoke endpoint. The relay prints the
   *   line as it sends, so the mark is the decision that the request goes out under.
   * - With `withinMillis`, an exchange whose whole response has not arrived by then ends as a timed-out origin.
   */
  def run(body: Option[Array[Byte]], mark: Option[String] = None, withinMillis: Option[Int] = None): WholeResponse

/** A write under a checked prefix of a login that the run brokers. */
final class CheckedWrite(decide: OriginExchange => ResponseOutcome):
  private var replaced = 0

  /** The real tokens that the forwarded response repeated outside their declared fields, each replaced. */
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
 * - Every decision reads the store under its lock, so a sign-in or a dropped login in another proxy applies to
 *   this proxy's next request (LoginStore).
 * - `refreshMillis` bounds a refresh's exchange, which runs under the store's exclusive lock.
 * - `report` logs a LoginReport's line: at the proxy's start (reportLogins), and after each write that changes the
 *   report, under the lock that the write holds.
 * - `accounts` are the accounts that the launch declares, by login. They hold for this run alone: the store records no
 *   declaration.
 */
final class LoginBrokering(
  val catalog: LoginCatalog,
  store: LoginStore,
  random: SecureRandom,
  refreshMillis: Int = LoginBrokering.RefreshExchangeMillis,
  report: String => Unit = System.err.println,
  now: () => java.time.Instant = () => java.time.Instant.now(),
  accounts: Map[String, DeclaredAccount] = Map.empty,
):
  /** The logins whose account the launch declares. */
  val declared: Vector[Login] = catalog.logins.filter(login => accounts.contains(login.name))

  /** The hosts that a brokered login names, where a write's path has one spelling (checkWrite). */
  val hosts: Set[String] = catalog.logins.flatMap(_.hosts).toSet

  /** A store operation, whose failure is the store's and no origin's. A file that does not parse is refused with
    * IllegalArgumentException (LoginStore.parse). */
  private def storing[A](operation: => A): A =
    try operation
    catch
      case ex: IOException              => throw StoreFailure(VolumeLayout.described(ex))
      case ex: IllegalArgumentException => throw StoreFailure(ex.getMessage)

  /** The logins as the store holds them now. */
  def logins(): Map[String, StoredLogin] = storing(store.logins())

  /** Logs the volume's logins, under the shared lock, so that no change lands between the read and the line. */
  def reportLogins(): Unit = storing(store.reading(logins => report(LoginReport.of(now(), logins).line)))

  /** Logs the logins after a sign-in or a revoke that changes what a report shows. A refresh changes only the
    * tokens, so it reports nothing. */
  private def reportChange(before: Map[String, StoredLogin], after: Map[String, StoredLogin]): Unit =
    if LoginReport.of(java.time.Instant.EPOCH, before) != LoginReport.of(java.time.Instant.EPOCH, after) then
      report(LoginReport.of(now(), after).line)

  private def freshSecrets(): FreshSecrets =
    def secret() = CredentialGrammar.prefixedPlaceholder("", Set.empty, random)
    FreshSecrets(secret(), secret(), secret())

  /** One request's view of the logins: the store is read at most once, when a decision first needs it. */
  final class Request(host: String):
    private lazy val stored: Map[String, StoredLogin] = logins()

    /** Each brokered login's access placeholder at `host`, in the places that the login names, whatever account the
      * store's login has. */
    val placeholders: Vector[LoginPlaceholder] =
      catalog.loginsAt(host).flatMap: login =>
        login.apiHosts.filter(_.host == host).map: form =>
          LoginPlaceholder(
            login, accounts.contains(login.name),
            Substitute(
              s"${LoginBrokering.InjectPrefix}${login.name}", form.place,
              sent => stored.get(login.name).flatMap(_.resolveAccess(sent)),
            ),
          )

    /** The account that the launch declares for `login` and the store's login for it, where they differ. */
    private def otherAccount(login: Login): Option[(DeclaredAccount, StoredAccount)] =
      for
        declared <- accounts.get(login.name)
        held <- stored.get(login.name) if !declared.matches(held.account)
      yield (declared, held.account)

    /** The substitutes at `host`: a login whose account the launch declares otherwise resolves to nothing. The
      * account and the token come from one read of the store. */
    val substitutes: Vector[Substitute] =
      placeholders.map: placeholder =>
        placeholder.substitute.copy(
          valueFor = sent => placeholder.substitute.valueFor(sent).filter(_ => otherAccount(placeholder.login).isEmpty),
        )

    /**
     * Refuses a request, as the sandbox sent it, that carries the access placeholder of a login whose account is not
     * the one that the launch declares: another launch on the volume can sign in to another account meanwhile.
     *
     * - The refusal's reason goes to the log, so it names no account. The advice names both.
     * - It applies at every API host, credential-locked or not.
     */
    def checkAccount(asSent: HttpRequestHead): Unit =
      placeholders.filter(_.declared).foreach: placeholder =>
        if asSent.withSubstitutes(Vector(placeholder.substitute)).injected.nonEmpty then
          val login = placeholder.login
          otherAccount(login).foreach: (declared, held) =>
            throw Refusal(
              s"the ${login.name} login's account is not the one that the launch declares",
              RefusalAdvice.loginOtherAccount(login.name, declared, held),
            )

    /**
     * Refuses a write that the catalog's selection by path could not judge, and a write that answers with a new
     * credential.
     *
     * - The catalog selects by path what it refuses and what it checks, and such a selection fails open for another
     *   spelling that the origin routes to the same place (SECURITY.md, "Adding hosts, not patterns"). So a write
     *   at a host that a brokered login names has a rule path's one spelling. `api.anthropic.com` routes
     *   `//v1/oauth/token` as `/v1/oauth/token` (ko-agent-egress-proxy/doc/preset/anthropic-evidence.md).
     * - A read passes in any spelling that the ruleset admits: no read is refused or checked by its path.
     * - `injected` names what the substitution put into the head (Substituted), so a route that refuses the login's
     *   access placeholder alone lets another credential pass, such as the user's own API key.
     */
    def checkWrite(head: HttpRequestHead, injected: Vector[String]): Unit =
      if LoginBrokering.isWrite(head) && hosts(host) then
        RulePath.requireLiteralPath(head.path)
        val carried = injected.filter(_.startsWith(LoginBrokering.InjectPrefix))
          .map(_.stripPrefix(LoginBrokering.InjectPrefix))
        catalog.refusedRoute(host, head.method, head.path, carried).foreach: (login, route) =>
          throw Refusal(
            s"a write that answers with a new credential, at a host of the ${login.name} login",
            if route.placeholderOnly then RefusalAdvice.loginRouteUnderLogin else RefusalAdvice.loginRoute,
          )

    /**
     * The checked write that `head` is, or None for a read and for a write under no checked prefix.
     *
     * - `head` is the request as the origin receives it, without this hop's headers
     *   (HttpRequestHead.withoutHopHeaders): the decision reads the Content-Type and the Authorization values
     *   that the provider reads.
     * - `body` reads the request's body whole, and is called for a write to a token or revoke endpoint alone.
     * - A request that a decision refuses ends in its Refusal, before any byte reaches the origin.
     */
    def checkedWrite(head: HttpRequestHead, body: () => Array[Byte]): Option[CheckedWrite] =
      if !LoginBrokering.isWrite(head) || !catalog.checks(host, head.path) then None
      else
        val types = head.values("Content-Type")
        catalog.endpointAt(host, head.path) match
          case None => Some(CheckedWrite(other(_, None, None, Vector.empty)))
          case Some((login, EndpointKind.Token)) =>
            val bytes = body()
            def decided(held: Option[StoredLogin]) =
              LoginExchange.tokenRequest(login, types, head.values("Authorization"), bytes, held)
            Some(decided(stored.get(login.name)) match
              case RequestDecision.Refused(refusal)     => throw refusal
              case RequestDecision.SignIn(_, grantType) => CheckedWrite(signIn(_, login, grantType, bytes))
              case _: RequestDecision.Refresh           => CheckedWrite(refresh(_, login, decided))
              case _ =>
                val declared = LoginExchange.declaredAt(login, EndpointKind.Token)
                CheckedWrite(other(_, Some(bytes), mark(login, "other-client"), declared)))
          case Some((login, EndpointKind.Revoke)) =>
            val bytes = body()
            def decided(held: Option[StoredLogin]) = LoginExchange.revokeRequest(login, types, bytes, held)
            Some(decided(stored.get(login.name)) match
              case RequestDecision.Refused(refusal) => throw refusal
              case _                                => CheckedWrite(revoke(_, login, bytes, decided)))

    private def mark(login: Login, decision: String): Option[String] = Some(s"login=${login.name}:$decision")

    private def decision(exchange: Exchange, response: WholeResponse): ResponseDecision =
      LoginExchange.response(exchange, response.status, response.contentTypes, response.body, freshSecrets())

    /** The logins that this request's head was resolved from, whose real tokens a response must not repeat. */
    private def earlier: Vector[StoredLogin] = stored.values.toVector

    /** A write that changes no login: its response passes with the fields that the catalog declares for its path,
      * and repeats no real token of the volume's logins. */
    private def other(
      exchange: OriginExchange,
      body: Option[Array[Byte]],
      mark: Option[String],
      declared: Vector[String],
    ): ResponseOutcome =
      decision(Exchange.Other(declared, earlier), exchange.run(body, mark)).outcome

    /** A sign-in replaces the volume's login in one write, under the store's exclusive lock, before its response is
      * forwarded: the client then holds placeholders that the store resolves. */
    private def signIn(
      exchange: OriginExchange,
      login: Login,
      grantType: String,
      bytes: Array[Byte],
    ): ResponseOutcome =
      val answered = exchange.run(Some(bytes), mark(login, "sign-in"))
      val decided =
        decision(Exchange.SignIn(login, grantType, stored.get(login.name), accounts.get(login.name)), answered)
      decided.store.foreach(entry => storing(store.update(logins => (logins + entry, ()), reportChange)))
      decided.outcome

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
              // A failure of the exchange is returned, not thrown, so that what `update` throws is the store's.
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
     */
    private def revoke(
      exchange: OriginExchange,
      login: Login,
      bytes: Array[Byte],
      decided: Option[StoredLogin] => RequestDecision,
    ): ResponseOutcome =
      val sentFrom = earlier
      val dropped = storing:
        store.update(
          logins =>
            decided(logins.get(login.name)) match
              case revoke: RequestDecision.Revoke => (logins - login.name, revoke)
              case other                          => (logins, other),
          reportChange,
        )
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

  /** Starts the name that `inject=` prints for a login's access token. A binding's name holds no `:`. */
  val InjectPrefix = "login:"

  /** A request whose response the proxy may check: a method that a rule grants as a write. */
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
   * - `accounts`, the launch's declarations, in a proxy that could not enforce them: one without a store, or one that
   *   inspects nothing while the ruleset inspects a host of a declared login, as an image that runs without a
   *   certificate does. At a token host alone, a sign-in would then pass unread. A launch whose ruleset allows no such
   *   host starts, as under `deny-all`.
   */
  def configured(
    catalog: LoginCatalog,
    inspecting: Boolean,
    tunnels: Set[String],
    read: String => Option[String] = variable => Option(System.getenv(variable)),
    accounts: Map[String, DeclaredAccount] = Map.empty,
    inspectedHosts: Set[String] = Set.empty,
  ): Option[LoginBrokering] =
    val named = read(VolumeLayout.StoreVariable).filter(_.nonEmpty)
    catalog.logins.find(login => accounts.contains(login.name)
      && (named.isEmpty || !inspecting && login.hosts.exists(inspectedHosts))).foreach: login =>
        val missing = if named.isEmpty then s"a store in ${VolumeLayout.StoreVariable}" else "TLS inspection"
        throw IllegalArgumentException(
          s"${LoginSelection.Variable} declares the ${login.name} login's account, which needs $missing",
        )
    named.flatMap(_ => LoginSelection.tunnelProblem(catalog, tunnels))
      .foreach(problem => throw IllegalArgumentException(LoginSelection.tunnelRefusal(problem)))
    named.filter(_ => catalog.logins.nonEmpty && inspecting).map: store =>
      def refuse(problem: String) = throw IllegalArgumentException(s"cannot read the logins in $store: $problem")
      try
        val brokering =
          LoginBrokering(catalog, LoginStore(java.nio.file.Path.of(store)), SecureRandom(), accounts = accounts)
        brokering.logins()
        brokering
      catch
        case ex: IOException  => refuse(VolumeLayout.described(ex))
        case ex: StoreFailure => refuse(ex.message)
