// The catalog of the agents' logins that the proxy brokers, defaults/login (doc/login-brokering-internals.md, "Brokered
// agent logins"). The file's header comment holds its grammar.

package agentsandbox.egress

enum TokenKind(val spelled: String):
  case Access extends TokenKind("access")
  case Refresh extends TokenKind("refresh")
  case Id extends TokenKind("id")

enum TokenShape(val spelled: String):
  case Opaque extends TokenShape("opaque")
  case Jwt extends TokenShape("jwt")

object TokenShape:
  def named(spelled: String): Option[TokenShape] = TokenShape.values.find(_.spelled == spelled)

enum GrantKind(val spelled: String):
  case LogIn extends GrantKind("login")
  case Refresh extends GrantKind("refresh")

enum EndpointKind(val spelled: String):
  case Token extends EndpointKind("token")
  case Revoke extends EndpointKind("revoke")

/** What a token response says about the account. */
enum AccountField(val spelled: String):
  case User extends AccountField("user")
  case Org extends AccountField("org")
  case Project extends AccountField("project")
  case Scope extends AccountField("scope")
  case Email extends AccountField("email")
  case EmailVerified extends AccountField("email-verified")
  case OrgName extends AccountField("org-name")
  case ProjectName extends AccountField("project-name")

case class LoginEndpoint(kind: EndpointKind, host: String, path: String)

/** A token of a login: the field of a token endpoint's response that carries it, its shape, and the prefix of an
  * opaque token's placeholder. */
case class LoginToken(kind: TokenKind, field: String, shape: TokenShape, prefix: String)

/** A grant's request that the proxy refuses when its body holds `field`. */
case class RequestRefusal(grantType: String, field: String, advice: String)

/** A value's place in a token response: at `path` in the body, or at `path` in the claims of the JWT that the
  * body's member `claimsOf` holds. */
case class FieldLocator(claimsOf: Option[String], path: Vector[String])

/** A write that answers with a new credential. The proxy refuses it whatever credential it carries, or, where
  * `placeholderOnly`, only in a request that carries a placeholder of the login. */
case class LoginRoute(route: CatalogRoute, placeholderOnly: Boolean)

/** A request whose answer holds a further token of the login, in the field `field` of the answer or of the JSON object
  * that the answer's field `encoded` holds in base64. `prefix` starts an opaque token's placeholder. */
case class TokenIssue(
  route: CatalogRoute, field: String, shape: TokenShape, prefix: String, encoded: Option[String],
)

/**
 * A login of the catalog.
 *
 * - `clientIds` select the token requests that the proxy brokers; an empty list selects every request at the
 *   login's token endpoints.
 * - `passes` name, by grant type, the ID token's field that the proxy forwards as sent.
 * - `routes` are the writes that answer with a new credential, where a `*` segment stands for any one segment.
 * - `issues` are the requests whose answer holds a further token of the login, and `checks` the hosts and paths where
 *   no answer may hold one. Both apply to a request that carries a placeholder of the login.
 * - `accountLabels` are the labels by which a launch can allow an account for the login (LoginSelection).
 * - `writesWithoutCredential` are the writes at its API hosts that the login's client sends without a credential,
 *   which the proxy forwards though the host is credential-locked (CredentialLock).
 */
case class Login(
  name: String,
  endpoints: Vector[LoginEndpoint],
  prefixes: Vector[(String, String)],
  clientIds: Vector[String],
  grants: Vector[(String, GrantKind)],
  refusals: Vector[RequestRefusal],
  tokens: Vector[LoginToken],
  passes: Vector[(String, String)],
  echo: Option[String],
  apiHosts: Vector[CredentialForm],
  routes: Vector[LoginRoute],
  issues: Vector[TokenIssue],
  checks: Vector[(String, String)],
  account: Vector[(AccountField, FieldLocator)],
  accountLabels: Vector[AccountLabel],
  writesWithoutCredential: Vector[CatalogRoute],
):
  def token(kind: TokenKind): Option[LoginToken] = tokens.find(_.kind == kind)

  def grant(grantType: String): Option[GrantKind] = grants.collectFirst { case (`grantType`, kind) => kind }

  def locator(field: AccountField): Option[FieldLocator] = account.collectFirst { case (`field`, locator) => locator }

  /** The fields of `issues` lines, as TokenBody.nameKey spells them: each holds a token, or an object with one. */
  val issuedNames: Set[String] =
    issues.flatMap(issue => issue.field +: issue.encoded.toVector).map(TokenBody.nameKey).toSet

  /** Whether the proxy reads the whole response to a write at `path` of `host`. */
  def checksWrite(host: String, path: String): Boolean =
    prefixes.exists((prefixHost, prefix) => prefixHost == host && RulePath.contains(prefix, path))

  /** Whether the proxy reads the whole answer to each request with this login's placeholder at `path` of `host`. */
  def checksAnswer(host: String, path: String): Boolean =
    checks.exists((checkHost, checkPath) => checkHost == host && LoginCatalog.routeMatches(checkPath, path))

  /** Whether an `issue` or a `check` line selects the reads at `host` by path. */
  def selectsReads(host: String): Boolean =
    checks.exists(_(0) == host) || issues.exists(issue => issue.route.host == host && issue.route.method == "GET")

  def hosts: Vector[String] =
    (endpoints.map(_.host) ++ prefixes.map(_(0)) ++ apiHosts.map(_.host) ++ routes.map(_.route.host)).distinct

  /** Whether the inspected scopes that `scopesOf` give allow a stored login of this login to be used or changed: any
    * request at an API host, or a `POST` at a token or revoke endpoint. A host whose rules allow only other paths,
    * such as documentation beside a token endpoint, allows neither. */
  def reachableIn(scopesOf: String => Map[String, Set[String]]): Boolean =
    apiHosts.exists(form => scopesOf(form.host).nonEmpty) || endpoints.exists(postAllowed(scopesOf))

  /** Whether those scopes allow a new login: a `POST` at a token endpoint. An API host does not suffice, since a new
    * login requires a token exchange. */
  def exchangesIn(scopesOf: String => Map[String, Set[String]]): Boolean =
    endpoints.filter(_.kind == EndpointKind.Token).exists(postAllowed(scopesOf))

  private def postAllowed(scopesOf: String => Map[String, Set[String]])(endpoint: LoginEndpoint): Boolean =
    val scopes = scopesOf(endpoint.host)
    RulePath.longestMatch(scopes.keys, endpoint.path).exists(scopes(_).contains("POST"))

case class LoginCatalog(logins: Vector[Login]):
  def login(name: String): Option[Login] = logins.find(_.name == name)

  /** The login whose endpoint a write at `path` of `host` reaches, and the endpoint's kind. */
  def endpointAt(host: String, path: String): Option[(Login, EndpointKind)] =
    logins.flatMap(login => login.endpoints.collect { case LoginEndpoint(kind, `host`, `path`) => (login, kind) })
      .headOption

  /** Whether the proxy reads the whole response to a write at `path` of `host`. */
  def checksWrite(host: String, path: String): Boolean = logins.exists(_.checksWrite(host, path))

  /** The login and its line that issue a token in the answer to a request of `method` at `path` of `host`. */
  def issueAt(host: String, method: String, path: String): Option[(Login, TokenIssue)] =
    logins.flatMap(login => login.issues.map(login -> _)).find: (_, issue) =>
      issue.route.host == host && issue.route.method == method && LoginCatalog.routeMatches(issue.route.path, path)

  /** The login and its route that refuse a write of `method` at `path` of `host`, in a request that carries the
    * placeholders of the logins named `carried`. */
  def refusedRoute(
    host: String, method: String, path: String, carried: Vector[String],
  ): Option[(Login, LoginRoute)] =
    logins.flatMap(login => login.routes.map(login -> _)).find:
      case (login, LoginRoute(route, placeholderOnly)) =>
        route.host == host && route.method == method && LoginCatalog.routeMatches(route.path, path)
          && (!placeholderOnly || carried.contains(login.name))

  /** The logins whose placeholders resolve at `host`. */
  def loginsAt(host: String): Vector[Login] = logins.filter(_.apiHosts.exists(_.host == host))

object LoginCatalog:

  val File = "defaults/login"

  /** The word that --reset-login takes for every login of the volume's store, which no login of a catalog is named. */
  val AllLogins = "all"

  /** The segment of a route's path that stands for any one segment. */
  val AnySegment = "*"

  /** Whether a route's path matches `path`: segment for segment, with any one segment in an AnySegment's place. A
    * route's path that ends in `/` matches what is below it. */
  def routeMatches(routePath: String, path: String): Boolean =
    val below = routePath.endsWith("/")
    val patterns = routePath.stripSuffix("/").split("/", -1)
    val segments = path.split("/", -1)
    (if below then segments.length > patterns.length else segments.length == patterns.length)
      && patterns.zip(segments).forall: (pattern, segment) =>
        if pattern == AnySegment then segment.nonEmpty else pattern == segment

  private enum CatalogLine:
    case Endpoint(endpoint: LoginEndpoint)
    case Prefix(host: String, path: String)
    case Client(id: String)
    case Grant(grantType: String, kind: GrantKind)
    case Refuse(refusal: RequestRefusal)
    case Token(token: LoginToken)
    case Pass(grantType: String, field: String)
    case Echo(field: String)
    case Host(form: CredentialForm)
    case Route(route: LoginRoute)
    case Issue(issue: TokenIssue)
    case Check(host: String, path: String)
    case Account(field: AccountField, locator: FieldLocator)
    case Label(label: AccountLabel)
    case WriteWithoutCredential(route: CatalogRoute)

  /** The last word of a `route` line that refuses only a request with the login's placeholder. */
  private val PlaceholderOnly = "placeholder"

  private val LineGrammar =
    "'endpoint <login> token|revoke <host> <path>', 'prefix <login> <host> <path>/', 'client <login> <client_id>', " +
      "'grant <login> <grant_type> login|refresh', 'refuse <login> <grant_type> <field> <advice>...', " +
      "'token <login> access|refresh|id <field> opaque|jwt [<prefix>]', 'pass <login> <grant_type> <field>', " +
      "'echo <login> <field>', 'host <login> <host>[:<header>|?<param>]', " +
      s"'route <login> <host> <method> <path> [$PlaceholderOnly]', " +
      "'issue <login> <host> GET|<method> <path> <field> opaque [<prefix>]|jwt [<encoded>]', " +
      "'check <login> <host> <path>', " +
      "'account <login> <what> body <name>...|claim <field> <name>...', 'account-label <login> email|user' or " +
      "'write-without-credential <login> <host> <method> <path>'"

  private def loginName(name: String): Boolean = name.matches("[a-z][a-z0-9-]*")

  /** A word that a body's member name, a grant type or a client ID may be: visible ASCII, which the line's
    * tokenizer already split at spaces. */
  private def word(text: String): Boolean = text.nonEmpty && text.forall(char => char > 0x20 && char < 0x7f)

  /**
   * Parses a catalog in defaults/login's grammar. A refusal names the file and the line, or the login.
   *
   * - Every endpoint is under a prefix of its login, so the proxy reads its response whole, and belongs to one
   *   login, so a request selects one entry.
   * - A prefix is a tree below the root: a root prefix would hold every response of a model host back until its end.
   * - A login with a token endpoint declares a login grant and its access and refresh tokens, and a login with an
   *   `echo` line a revoke endpoint.
   * - A `pass` line names a declared grant and the ID token's field: an access or refresh token never passes.
   * - A `claim` locator names a declared token that is a JWT.
   * - An `account-label` line's label is an account field that the login locates. The line needs an API host, since an
   *   allowed account changes what the proxy accepts there.
   * - A `write-without-credential`, an `issue` and a `check` line name an API host of the login: a line elsewhere would
   *   change nothing.
   * - An `issue` line's request is not a `route` line's too, which would refuse it.
   */
  def parse(file: String, text: String): LoginCatalog =
    def refuseLine(tokens: Vector[String])(problem: String): Nothing =
      throw IllegalArgumentException(s"$file: '${tokens.mkString(" ")}' $problem")
    val lines = RulesetHelper.tokenized(file, text).map: tokens =>
      tokens match
        case _ +: name +: _ if !loginName(name) =>
          refuseLine(tokens)(
            s"names the login '$name', which is not a lower-case letter, then lower-case letters, digits and -",
          )
        case _ +: AllLogins +: _ =>
          refuseLine(tokens)(s"names the login '$AllLogins', which --reset-login=$AllLogins reserves for every login")
        case _ +: name +: _ => (name, tokens, parseLine(refuseLine(tokens), tokens))
        case _              => refuseLine(tokens)(s"is not $LineGrammar")
    val logins = lines.map(_(0)).distinct.map: name =>
      val own = lines.collect { case (`name`, tokens, line) => (tokens, line) }
      def refuse(problem: String): Nothing = throw IllegalArgumentException(s"$file: the login $name $problem")
      def each[A](pick: PartialFunction[CatalogLine, A]): Vector[A] = own.map(_(1)).collect(pick)
      def distinct[A](values: Vector[A], what: String): Vector[A] =
        values.diff(values.distinct).headOption.foreach(value => refuse(s"names $what twice: $value"))
        values
      val endpoints = distinct(each { case CatalogLine.Endpoint(endpoint) => endpoint }, "an endpoint")
      val prefixes = distinct(each { case CatalogLine.Prefix(host, path) => (host, path) }, "a prefix")
      val grants = each { case CatalogLine.Grant(grantType, kind) => (grantType, kind) }
      val tokens = each { case CatalogLine.Token(token) => token }
      val passes = distinct(each { case CatalogLine.Pass(grantType, field) => (grantType, field) }, "a pass")
      val echoes = each { case CatalogLine.Echo(field) => field }
      val routes = each { case CatalogLine.Route(route) => route }
      val issues = each { case CatalogLine.Issue(issue) => issue }
      val checks = distinct(each { case CatalogLine.Check(host, path) => (host, path) }, "a checked path")
      val account = each { case CatalogLine.Account(field, locator) => (field, locator) }
      distinct(grants.map(_(0)), "a grant type")
      distinct(tokens.map(_.kind.spelled), "a token")
      distinct(tokens.map(token => TokenBody.nameKey(token.field)), "a token's field")
      distinct(account.map(_(0).spelled), "an account field")
      distinct(routes.map(_.route.spelled) ++ issues.map(_.route.spelled), "a route")
      endpoints.foreach: endpoint =>
        if !prefixes.exists((host, prefix) => host == endpoint.host && RulePath.contains(prefix, endpoint.path)) then
          refuse(s"has the endpoint ${endpoint.host} ${endpoint.path} under none of its prefixes")
      if endpoints.exists(_.kind == EndpointKind.Token) then
        if !grants.exists(_(1) == GrantKind.LogIn) then refuse("has a token endpoint and no login grant")
        Vector(TokenKind.Access, TokenKind.Refresh).foreach: kind =>
          if !tokens.exists(_.kind == kind) then refuse(s"has a token endpoint and no ${kind.spelled} token")
      if echoes.size > 1 then refuse("has two echo lines")
      if echoes.nonEmpty && !endpoints.exists(_.kind == EndpointKind.Revoke) then
        refuse("has an echo line and no revoke endpoint")
      passes.foreach: (grantType, field) =>
        if !grants.exists(_(0) == grantType) then
          refuse(s"passes a field for $grantType, which is not one of its grants")
        if !tokens.exists(token => token.kind == TokenKind.Id && token.field == field) then
          refuse(s"passes $field, which is not its ID token's field")
      each { case CatalogLine.Refuse(refusal) => refusal }.foreach: refusal =>
        if !grants.exists(_(0) == refusal.grantType) then
          refuse(s"refuses a request of ${refusal.grantType}, which is not one of its grants")
      account.foreach: (field, locator) =>
        locator.claimsOf.foreach: claimsOf =>
          if !tokens.exists(token => token.field == claimsOf && token.shape == TokenShape.Jwt) then
            refuse(s"reads ${field.spelled} from the claims of $claimsOf, which is not one of its JWT tokens")
      if account.exists(_(0) == AccountField.EmailVerified) && !account.exists(_(0) == AccountField.Email) then
        refuse("declares email-verified and no email")
      val hosts = distinct(each { case CatalogLine.Host(form) => form }, "a host")
      val accountLabels = each { case CatalogLine.Label(label) => label }
      distinct(accountLabels.map(_.spelled), "an account label")
      accountLabels.foreach: label =>
        if !account.exists(_(0) == label.field) then
          refuse(s"has an account-label line for ${label.spelled} and no account line for ${label.field.spelled}")
        if hosts.isEmpty then refuse(s"has an account-label line for ${label.spelled} and no host line")
      val writes = each { case CatalogLine.WriteWithoutCredential(route) => route }
      distinct(writes.map(_.spelled), "a write without a credential")
      writes.find(route => !hosts.exists(_.host == route.host)).foreach: route =>
        refuse(s"names a write without a credential at ${route.host}, which no host line of it names")
      (issues.map(_.route.host) ++ checks.map(_(0))).find(host => !hosts.exists(_.host == host)).foreach: host =>
        refuse(s"names an issued token or a checked path at $host, which no host line of it names")
      Login(
        name, endpoints, prefixes,
        distinct(each { case CatalogLine.Client(id) => id }, "a client ID"),
        grants,
        each { case CatalogLine.Refuse(refusal) => refusal },
        tokens, passes, echoes.headOption,
        hosts,
        routes,
        issues,
        checks,
        account,
        accountLabels,
        writes,
      )
    val endpoints = logins.flatMap(login => login.endpoints.map(endpoint => (endpoint.host, endpoint.path) -> login))
    endpoints.groupMap(_(0))(_(1).name).collectFirst { case (endpoint, names) if names.size > 1 => (endpoint, names) }
      .foreach: (endpoint, names) =>
        throw IllegalArgumentException(
          s"$file: the logins ${names.mkString(" and ")} both name the endpoint ${endpoint(0)} ${endpoint(1)}",
        )
    LoginCatalog(logins)

  private def parseLine(refuse: String => Nothing, tokens: Vector[String]): CatalogLine =
    def named[A](values: Array[A], spelled: A => String, text: String, what: String): A =
      values.find(spelled(_) == text)
        .getOrElse(refuse(s"names the $what '$text'; the ${what}s are ${values.map(spelled).mkString(", ")}"))
    def member(text: String): String =
      if !word(text) then refuse(s"names '$text', which is not visible ASCII")
      text
    def placeholderPrefix(text: String): String =
      if !text.forall(CredentialCatalog.prefixCharacter) then refuse("names a prefix outside letters, digits and -._~")
      text
    def issuing(host: String, method: String, path: String): CatalogRoute =
      if method == "GET" then
        CatalogRoute(CredentialCatalog.writeHost(refuse, host), method, CredentialCatalog.writePath(refuse, path))
      else CredentialCatalog.route(refuse, host, method, path)
    tokens match
      case Vector("endpoint", _, kind, host, path) =>
        CatalogLine.Endpoint(
          LoginEndpoint(
            named(EndpointKind.values, _.spelled, kind, "endpoint kind"),
            CredentialCatalog.writeHost(refuse, host), CredentialCatalog.writePath(refuse, path),
          ),
        )
      case Vector("prefix", _, host, path) =>
        if !path.endsWith("/") || path == RulePath.Root then refuse("names a prefix that is not a tree below the root")
        CatalogLine.Prefix(CredentialCatalog.writeHost(refuse, host), CredentialCatalog.writePath(refuse, path))
      case Vector("client", _, id) => CatalogLine.Client(member(id))
      case Vector("grant", _, grantType, kind) =>
        CatalogLine.Grant(member(grantType), named(GrantKind.values, _.spelled, kind, "grant kind"))
      case "refuse" +: _ +: grantType +: field +: advice if advice.nonEmpty =>
        CatalogLine.Refuse(RequestRefusal(member(grantType), member(field), advice.mkString(" ")))
      case "token" +: _ +: kind +: field +: shape +: prefix if prefix.size <= 1 =>
        val token = LoginToken(
          named(TokenKind.values, _.spelled, kind, "token kind"), member(field),
          named(TokenShape.values, _.spelled, shape, "token shape"), placeholderPrefix(prefix.headOption.getOrElse("")),
        )
        if token.shape == TokenShape.Jwt && token.prefix.nonEmpty then
          refuse("gives a JWT a prefix; a JWT's placeholder keeps the token's header")
        CatalogLine.Token(token)
      case Vector("pass", _, grantType, field) => CatalogLine.Pass(member(grantType), member(field))
      case Vector("echo", _, field)            => CatalogLine.Echo(member(field))
      case Vector("host", _, target) =>
        // The grammar of a binding's target, under a name that only the parser sees.
        val binding = CredentialGrammar.parseBinding(s"login@$target")
          .fold(reason => refuse(s"names a host that --egress-cred refuses: $reason"), identity)
        if binding.prefix != RulePath.Root then refuse("names a path; a login's host is an exact host")
        CatalogLine.Host(CredentialForm(binding.host, binding.place))
      case "route" +: _ +: host +: method +: path +: only if only.isEmpty || only == Vector(PlaceholderOnly) =>
        CatalogLine.Route(LoginRoute(CredentialCatalog.route(refuse, host, method, path), only.nonEmpty))
      case "issue" +: _ +: host +: method +: path +: field +: "opaque" +: prefix if prefix.size <= 1 =>
        CatalogLine.Issue(
          TokenIssue(
            issuing(host, method, path), member(field), TokenShape.Opaque,
            placeholderPrefix(prefix.headOption.getOrElse("")), None,
          ),
        )
      case "issue" +: _ +: host +: method +: path +: field +: "jwt" +: encoded if encoded.size <= 1 =>
        CatalogLine.Issue(
          TokenIssue(
            issuing(host, method, path), member(field), TokenShape.Jwt, "", encoded.headOption.map(member),
          ),
        )
      case Vector("check", _, host, path) =>
        if path == RulePath.Root then refuse("names the root, below which a model host's answers stream")
        CatalogLine.Check(CredentialCatalog.writeHost(refuse, host), CredentialCatalog.writePath(refuse, path))
      case "account" +: _ +: what +: "body" +: path if path.nonEmpty =>
        CatalogLine.Account(
          named(AccountField.values, _.spelled, what, "account field"), FieldLocator(None, path.map(member)),
        )
      case "account" +: _ +: what +: "claim" +: field +: path if path.nonEmpty =>
        CatalogLine.Account(
          named(AccountField.values, _.spelled, what, "account field"),
          FieldLocator(Some(member(field)), path.map(member)),
        )
      case Vector("account-label", _, label) =>
        CatalogLine.Label(named(AccountLabel.values, _.spelled, label, "account label"))
      case Vector("write-without-credential", _, host, method, path) =>
        CatalogLine.WriteWithoutCredential(CredentialCatalog.route(refuse, host, method, path))
      case _ => refuse(s"is not $LineGrammar")

  /** Refuses a catalog where a login with an account label has an API host at which `credentials` does not count the
    * login's place: the refusal at a credential-locked host counts only the places of that catalog's `accepts` lines,
    * so a lock would pass a foreign key there. */
  def requireCountedPlaces(file: String, catalog: LoginCatalog, credentials: Catalog): LoginCatalog =
    for
      login <- catalog.logins if login.accountLabels.nonEmpty
      form <- login.apiHosts
    do
      if !credentials.formsAt(form.host).exists(CredentialCatalog.samePlace(_, form.place)) then
        throw IllegalArgumentException(
          s"$file: the login ${login.name} has an account label and the host ${form.spelled}, which no accepts line " +
            s"of ${CredentialCatalog.File} names",
        )
    catalog

  /** Refuses a catalog that names a host outside the presets and defaults/host: a login never names a host that the
    * defaults leave out. The image's catalog passes this check; a test's catalog names hosts of its own. */
  def requireDefaultHosts(file: String, catalog: LoginCatalog): LoginCatalog =
    val known = RulesetHelper.CatalogHosts ++ RulesetHelper.PresetHosts.values.flatten
    catalog.logins.foreach: login =>
      login.hosts.find(!known(_)).foreach: host =>
        throw IllegalArgumentException(
          s"$file: the login ${login.name} names $host, which neither a preset nor defaults/host names",
        )
    catalog

  /** The image's catalog. */
  val Image: LoginCatalog =
    requireCountedPlaces(
      File, requireDefaultHosts(File, parse(File, RulesetHelper.defaultText(File))), CredentialCatalog.Image,
    )

  val DigestLineHead = "login catalog: "

  /** The line that identifies a catalog's text in --print-ruleset's output and in the proxy's log: a digest of its
    * lines' words, in order, so a comment or a space changes nothing. The launcher compares the dry run's line with its
    * own before a launch brokers a login (EgressRules.checkLoginCatalog): the launch reads --egress-login
    * and shows the logins by its own catalog, while the image refuses tunnels and brokers by the image's. */
  def digestLine(text: String): String =
    s"$DigestLineHead${LogHelper.sha256Hex(RulesetHelper.tokenized(File, text).map(_.mkString(" ")).mkString("\n"))}"

  val DigestLine: String = digestLine(RulesetHelper.defaultText(File))

  val ReachableLineHead = "reachable logins: "
  val ExchangingLineHead = "logins with a token exchange: "

  /** What --print-ruleset prints after the credential-locked hosts: the image's logins that the ruleset lets a session
    * use (Login.reachableIn), then those that it lets a session log in to (Login.exchangesIn). So the launcher knows
    * both without resolving the rules itself. */
  def reachabilityLines(scopesOf: String => Map[String, Set[String]]): Vector[String] =
    def named(head: String, reaches: Login => Boolean) =
      s"$head${Image.logins.filter(reaches).map(_.name).mkString(" ")}"
    Vector(
      named(ReachableLineHead, _.reachableIn(scopesOf)),
      named(ExchangingLineHead, _.exchangesIn(scopesOf)),
    )

  /** The image's logins that a dry run's line with `head` names, or None for output without the line. */
  def loginsOf(dryRunOutput: String, head: String): Option[Vector[Login]] =
    dryRunOutput.linesIterator.find(_.startsWith(head)).map: line =>
      val names = line.drop(head.length).split(" ").toSet
      Image.logins.filter(login => names(login.name))
