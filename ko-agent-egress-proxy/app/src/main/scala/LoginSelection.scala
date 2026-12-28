// A launch's settings for the catalog's logins, --egress-login <login>:<setting> (doc/login-brokering-internals.md,
// "Brokered agent logins"). The launcher passes the merged values in EGRESS_LOGIN, and this parser reads them for the
// launcher and the proxy alike.

package agentsandbox.egress

/** What OptionName identifies the account by: the option's word between the `:` and the `=`. The catalog's
  * `account-label` lines list the labels of each login. `placeholder` stands for the value in a message. */
enum AccountLabel(val spelled: String, val field: AccountField, val placeholder: String):
  case Email extends AccountLabel("email", AccountField.Email, "<email>")
  case User extends AccountLabel("user", AccountField.User, "<id>")

  /** What an account lacks when this label cannot name it. */
  def missing: String = this match
    case Email => "a verified email address"
    case User  => "a user ID"

  /** The label with its placeholder, `email=<email>`. */
  def form: String = s"$spelled=$placeholder"

  /** The one of an account's two names that this label compares. */
  def of(email: Option[String], user: Option[String]): Option[String] = this match
    case Email => email
    case User  => user

/** An account that a launch allows for a login. */
case class AllowedAccount(label: AccountLabel, value: String):
  def spelled: String = s"${label.spelled}=$value"

  /** Whether an account is the allowed one. The comparison is exact: no evidence shows that each provider ignores an
    * address's letter case, and the refusal of an address in another case shows both spellings.
    * An account without the name, such as one whose address the provider did not verify, is another account. */
  def matches(email: Option[String], user: Option[String]): Boolean = label.of(email, user).contains(value)

  def matches(account: StoredAccount): Boolean = matches(account.email, account.user)

enum LoginSetting:
  case NoBroker
  case Account(allowed: AllowedAccount)

  def spelled: String = this match
    case NoBroker          => LoginSetting.NoBrokerSpelled
    case Account(allowed) => allowed.spelled

object LoginSetting:
  val NoBrokerSpelled = "no-broker"

/** The launch's settings by login, and `any`, the launcher's --accept-any-login. A login has either allowed accounts or
  * `no-broker` (LoginSelection.combined). The proxy brokers a login without a setting: it refuses that login, or
  * accepts one under `any` until the user confirms it (LoginBrokering). */
case class LoginSelection(settings: Vector[(String, LoginSetting)], any: Boolean = false):
  def brokers(name: String): Boolean = !settings.contains((name, LoginSetting.NoBroker))

  /** The catalog of the logins that the launch brokers. */
  def brokered(catalog: LoginCatalog): LoginCatalog = LoginCatalog(catalog.logins.filter(login => brokers(login.name)))

  /** The accounts that the launch allows, by login. A login without one has no entry. */
  def accounts: Map[String, Vector[AllowedAccount]] =
    settings.collect { case (name, LoginSetting.Account(allowed)) => name -> allowed }.groupMap(_(0))(_(1))

  /** The logins of `catalog` for which the launch allows accounts, in the catalog's order. */
  def allowed(catalog: LoginCatalog): Vector[(Login, Vector[AllowedAccount])] =
    catalog.logins.flatMap(login => accounts.get(login.name).map(login -> _))

  /** The logins of `catalog` that the launch brokers without allowing an account, in the catalog's order. */
  def withoutAccount(catalog: LoginCatalog): Vector[Login] =
    brokered(catalog).logins.filterNot(login => accounts.contains(login.name))

  /** EGRESS_LOGIN's value: `any` under --accept-any-login, then each of the option's values, separated by spaces. */
  def spelled: String =
    (Option.when(any)(LoginSelection.AnySpelled) ++ settings.map(LoginSelection.spelled(_, _))).mkString(" ")

object LoginSelection:

  val Variable = "EGRESS_LOGIN"

  val OptionName = "--egress-login"

  /** The launcher's option for a launch that accepts one login to any account. */
  val AnyOption = "--accept-any-login"

  /** AnyOption in EGRESS_LOGIN. No value of OptionName is spelled so, since each holds a `:`. */
  val AnySpelled = "any"

  val Forms: String =
    (AccountLabel.values.toVector.map(_.form) :+ LoginSetting.NoBrokerSpelled).mkString("<login>:", "|", "")

  /** One of the option's values. */
  def spelled(name: String, setting: LoginSetting): String = s"$name:${setting.spelled}"

  /** The option that allows an account for `login`, with a placeholder in the account's place: the account comes from
    * the user, never from what a login named. */
  def allowingOption(login: Login): Option[String] = login.accountLabels.headOption.map(allowingOption(login, _))

  def allowingOption(login: Login, label: AccountLabel): String = s"$OptionName ${login.name}:${label.form}"

  /** One of the option's values, or what is wrong with it. */
  def parseValue(spelled: String, catalog: LoginCatalog): Either[String, (String, LoginSetting)] =
    spelled.split(":", 2) match
      case Array(name, _) if catalog.login(name).isEmpty =>
        val logins = catalog.logins.map(_.name)
        Left(
          if logins.isEmpty then s"'$name' names no login: the proxy image's catalog names none"
          else s"'$name' names no login of the catalog; the logins are ${logins.mkString(", ")}",
        )
      case Array(name, LoginSetting.NoBrokerSpelled) => Right(name -> LoginSetting.NoBroker)
      case Array(name, setting) =>
        val (word, value) = setting.span(_ != '=')
        AccountLabel.values.find(label => label.spelled == word && value.nonEmpty) match
          case Some(label) =>
            allowedAccount(catalog.login(name).get, label, value.drop(1))
              .map(allowed => name -> LoginSetting.Account(allowed))
          case None => Left(s"'$setting' is not a setting of a login; the form is $Forms")
      case _ => Left(s"'$spelled' is not $Forms")

  /** The account to allow for `login`, or what is wrong with it. The value is visible ASCII, so EGRESS_LOGIN's
    * spaces separate the settings. */
  private def allowedAccount(login: Login, label: AccountLabel, value: String): Either[String, AllowedAccount] =
    if !login.accountLabels.contains(label) then
      val forms = login.accountLabels.map(_.form)
      val step = if forms.isEmpty then "no launch can allow its account" else s"give it as ${forms.mkString(" or ")}"
      Left(s"the ${login.name} login accepts no ${label.spelled}=; $step")
    else
      CredentialGrammar.valueProblem(s"the value of ${label.spelled}=", value) match
        case Some(problem) => Left(problem)
        case None if label == AccountLabel.Email && !value.contains('@') =>
          val id = AccountLabel.User
          val step = if login.accountLabels.contains(id) then s"; a user ID goes after ${id.spelled}=" else ""
          Left(s"'$value' is not an email address$step")
        case None => Right(AllowedAccount(label, value))

  /** The settings, or why they contradict or repeat each other. */
  def combined(settings: Vector[(String, LoginSetting)]): Either[String, LoginSelection] =
    val unbrokered = settings.collect { case (name, LoginSetting.NoBroker) => name }
    settings.diff(settings.distinct).headOption.map((name, setting) => s"${spelled(name, setting)} is given twice")
      .orElse:
        settings.collectFirst:
          case (name, _: LoginSetting.Account) if unbrokered.contains(name) =>
            s"the login $name has both ${LoginSetting.NoBrokerSpelled} and an allowed account; give one of the two"
      .toLeft(LoginSelection(settings))

  /** EGRESS_LOGIN's value, or what is wrong with it. */
  def parse(text: String, catalog: LoginCatalog): Either[String, LoginSelection] =
    val (any, values) = text.split(' ').toVector.filter(_.nonEmpty).partition(_ == AnySpelled)
    values.foldLeft[Either[String, Vector[(String, LoginSetting)]]](Right(Vector.empty)): (done, value) =>
      done.flatMap(settings => parseValue(value, catalog).map(settings :+ _))
    .flatMap(combined).map(_.copy(any = any.nonEmpty))

  /** The selection that EGRESS_LOGIN names, or none without the variable: the proxy then brokers every login of its
    * catalog. A value that does not parse is refused with IllegalArgumentException. */
  def configured(catalog: LoginCatalog, read: String => Option[String]): LoginSelection =
    read(Variable).fold(LoginSelection(Vector.empty)): text =>
      parse(text, catalog).fold(problem => throw IllegalArgumentException(s"$Variable is '$text'; $problem"), identity)

  /**
   * Why the proxy cannot broker `brokered`'s logins under a ruleset with `tunnels`, or None. A login host that the
   * ruleset makes a tunnel would let a login's real tokens into the volume, and an API host would pass foreign
   * credentials (doc/login-brokering-internals.md, "Brokered agent logins"). Only the ruleset chooses a host's
   * treatment, so the launch is refused rather than the tunnel.
   */
  def tunnelProblem(brokered: LoginCatalog, tunnels: Set[String]): Option[String] =
    brokered.logins.flatMap(_.hosts).distinct.find(tunnels).map: host =>
      val logins = brokered.logins.filter(_.hosts.contains(host)).map(_.name)
      val options = logins.map(name => s"$OptionName ${spelled(name, LoginSetting.NoBroker)}").mkString(" and ")
      val them = if logins.size == 1 then s"the ${logins.head} login" else s"the ${logins.mkString(" and ")} logins"
      s"the ruleset makes $host an opaque tunnel, where the proxy cannot broker $them; remove the tunnel rule " +
        s"for $host, or launch with $options"

  /** The line that the proxy prints in place of a refusal that tunnelProblem names. */
  def tunnelRefusal(problem: String): String = s"$Variable: $problem"

  /** The tunnelProblem in a line that tunnelRefusal printed. */
  def tunnelProblemOf(line: String): Option[String] =
    Option.when(line.startsWith(s"$Variable: "))(line.stripPrefix(s"$Variable: "))
