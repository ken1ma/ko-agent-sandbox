// The refusal at a credential-locked host (doc/design.md, "Refusing another credential at a credential-locked host").
// The check is pure, so the tests exercise it with only heads. AgentEgressProxy applies it before the rewrite
// substitutes any value, so the check judges the head as the sandbox sent it.

package agentsandbox.egress

import HTTPHelper.HttpRequestHead

/** The placeholders of a brokered login in one place of a host, its access token's and its issued tokens', whatever
  * account the login has. `accepted` says whether the launch allows an account for that login, or holds the login
  * (LoginHold). */
case class LoginPlaceholder(login: Login, accepted: Boolean, substitute: Substitute)

/**
 * One credential-locked host's refusal.
 *
 * - `forms` are the places where the proxy counts credentials: the catalog's forms at the host, and the place of each
 *   `--egress-cred` binding to the host, at every path of the host.
 * - `credentials` are the ones whose placeholder the host accepts: each selected entry's targets and each binding at
 *   the host. A placeholder counts only where its credential would be substituted. The host also accepts the
 *   placeholders of each login that the launch accepts, which `check` gets with the request.
 * - `routesWithoutCredential` are the writes, by method and path, that pass without a credential: the host's login
 *   requests, and the writes there that the selected entries and the brokered logins list.
 * - `scopes` are the host's resolved scopes, which say where a Git fetch's `POST` is a read and where a refused
 *   WebSocket handshake is answered 426.
 */
case class CredentialLock(
  host: String,
  forms: Vector[CredentialPlace],
  credentials: Vector[BrokeredCredential],
  routesWithoutCredential: Set[(String, String)],
  scopes: Map[String, Set[String]],
):
  /**
   * Refuses `head`, as the sandbox sent it, unless it carries no credential in a form and is a read or a listed
   * write, or carries one credential, which is a placeholder that would be substituted there.
   *
   * - Each occurrence of a repeated header or parameter counts.
   * - A header that this hop removes counts as absent, as the origin never receives it: a placeholder there
   *   authorizes nothing (HttpRequestHead.forwards).
   * - A refused WebSocket handshake at the path where authorizeInspectedRequest answers an ungranted upgrade with
   *   426 gets the same answer, so the client falls back to HTTP at once (RulesetHelper.answersUpgradeRequired).
   * - `logins` are the placeholders of the run's logins at the host. An allowed login's passes whatever account
   *   the store's login has, so that only the launch decides what the lock accepts;
   *   LoginBrokering.Request.checkLogin then compares the account. A login that the launch does not accept is refused
   *   with the options that accept it.
   */
  def check(head: HttpRequestHead, logins: Vector[LoginPlaceholder] = Vector.empty): Unit =
    def refuse(reason: String, advice: String): Nothing =
      throw Refusal(reason, advice, upgradeRequired = answersUpgradeRequired(head))
    val (headers, parameters) = CredentialLock.credentialsIn(head, forms)
    (headers.size + parameters.size) match
      case 0 =>
        if !isRead(head) && !routesWithoutCredential((head.method, head.path)) then
          refuse(CredentialLock.WriteWithoutCredential, RefusalAdvice.credentialMissing)
      case 1 =>
        val (accepted, unaccepted) = logins.partition(_.accepted)
        def carriesOneOf(substitutes: Vector[Substitute]) = headers.headOption match
          case Some((name, value)) => CredentialRewrite.headerWith(name, value, substitutes).isDefined
          case None                => CredentialRewrite.parameterWith(parameters.head, substitutes).isDefined
        val bound = credentials.filter(_.binding.covers(host, head.path)).map(_.substitute)
        if !carriesOneOf(bound ++ accepted.map(_.substitute)) then
          unaccepted.find(placeholder => carriesOneOf(Vector(placeholder.substitute))) match
            case Some(placeholder) =>
              refuse(CredentialLock.LoginNotAllowed, RefusalAdvice.loginNotAllowed(placeholder.login))
            case None => refuse(CredentialLock.ForeignCredential, RefusalAdvice.credentialForeign)
      case _ => refuse(CredentialLock.MoreThanOne, RefusalAdvice.credentialForeign)

  private def grantsAt(path: String): Set[String] =
    RulePath.longestMatch(scopes.keys, path).fold(Set.empty)(scopes)

  /** A request that writes nothing for the credential's owner to read back: a `GET` or `HEAD` that opens no WebSocket,
    * or a Git fetch's `POST` to `git-upload-pack` where the scope grants `git-fetch`. Where the scope grants `POST` and
    * not `git-fetch`, such a request is a write: any service can serve a path that looks like Git's. A request with any
    * `Upgrade` is not a read, whatever the value. */
  def isRead(head: HttpRequestHead): Boolean =
    head.method match
      case "GET" | "HEAD" => head.values("Upgrade").isEmpty
      case "POST" =>
        GitHelper.isUploadPack(head.path) && grantsAt(head.path).contains(RulesetHelper.Grant.GitFetch)
      case _ => false

  private def answersUpgradeRequired(head: HttpRequestHead): Boolean =
    head.method == "GET" && head.values("Upgrade").exists(_.equalsIgnoreCase("websocket"))
      && RulesetHelper.answersUpgradeRequired(host, head.path)
      && !grantsAt(head.path).contains(RulesetHelper.Grant.WebSocket)

object CredentialLock:

  val ForeignCredential = "credential-locked: a credential that the launch did not select"
  val LoginNotAllowed = "credential-locked: a login for which the launch allows no account"
  val MoreThanOne = "credential-locked: more than one credential"
  val WriteWithoutCredential = "credential-locked: a write without a credential"

  /** The headers of `head` and the pieces of its query whose place is one of `forms`, with each occurrence of a
    * repeated one. A header that this hop removes is left out, as the origin never receives it. */
  def credentialsIn(
    head: HttpRequestHead, forms: Vector[CredentialPlace],
  ): (Vector[(String, String)], Vector[String]) =
    val headers = head.headers.filter: (name, _) =>
      head.forwards(name) && forms.exists:
        case CredentialPlace.Header(form) => form.equalsIgnoreCase(name)
        case _                            => false
    val parameters =
      if !head.target.contains('?') then Vector.empty
      else
        head.query.split("&", -1).toVector.filter: piece =>
          val name = CredentialRewrite.percentDecoded(piece.takeWhile(_ != '='))
          forms.contains(CredentialPlace.Parameter(name))
    (headers, parameters)

  /** The locks of this proxy's credential-locked hosts, keyed by host: each host of a selected entry, and each API
    * host of a login of `brokered`, the logins that the launch brokers, that `scopesOf` makes credential-locked
    * (Catalog.credentialLocked). Each such API host is a host of some entry (LoginCatalog.requireCountedPlaces). */
  def locks(
    catalog: Catalog,
    scopesOf: String => Map[String, Set[String]],
    credentials: Vector[BrokeredCredential],
    brokered: Vector[Login] = Vector.empty,
  ): Map[String, CredentialLock] =
    val selectedHosts =
      (credentials.filter(_.entry.isDefined).map(_.binding.host) ++ brokered.flatMap(_.apiHosts.map(_.host))).toSet
    catalog.credentialLocked(scopesOf).filter(selectedHosts).map: host =>
      val atHost = credentials.filter(_.binding.host == host)
      val forms = (catalog.formsAt(host) ++ atHost.map(_.binding.place)).foldLeft(Vector.empty[CredentialPlace]):
        (kept, place) => if kept.exists(CredentialCatalog.samePlace(_, place)) then kept else kept :+ place
      val writes = (atHost.flatMap(_.entry).distinct.flatMap(_.writesWithoutCredential)
        ++ brokered.flatMap(_.writesWithoutCredential)).filter(_.host == host)
      val routes = (catalog.loginRoutesAt(host) ++ writes).map(route => (route.method, route.path)).toSet
      host -> CredentialLock(host, forms, atHost, routes, scopesOf(host))
    .toMap

  /** The proxy log's line that lists the hosts that this run locks, in the catalog's order. */
  def logLine(locks: Map[String, CredentialLock], catalog: Catalog): Option[String] =
    val hosts = catalog.entries.flatMap(_.hosts).distinct.filter(locks.contains)
    Option.when(hosts.nonEmpty)(s"${CredentialCatalog.LockedLineHead}${hosts.mkString(" ")}")
