// A launch's settings for the catalog's logins, --egress-login=<login>=<setting> (doc/plan-login-brokering.md, "The
// rewrite"). The launcher passes the merged values in EGRESS_LOGIN, and this parser reads them for the launcher and
// the proxy alike.

package agentsandbox.egress

enum LoginSetting(val spelled: String):
  case NoBroker extends LoginSetting("no-broker")

/** The launch's setting per login. A login without one is brokered. */
case class LoginSelection(settings: Vector[(String, LoginSetting)]):
  def brokers(name: String): Boolean = !settings.contains((name, LoginSetting.NoBroker))

  /** The catalog of the logins that the launch brokers. */
  def brokered(catalog: LoginCatalog): LoginCatalog = LoginCatalog(catalog.logins.filter(login => brokers(login.name)))

  /** EGRESS_LOGIN's value: each setting as the option spells it after its `=`, separated by spaces. */
  def spelled: String = settings.map((name, setting) => s"$name=${setting.spelled}").mkString(" ")

object LoginSelection:

  val Variable = "EGRESS_LOGIN"

  val OptionName = "--egress-login"

  val Forms: String = LoginSetting.values.map(setting => s"<login>=${setting.spelled}").mkString(" or ")

  /** One value as the option spells it after its `=`, or what is wrong with it. */
  def parseValue(spelled: String, catalog: LoginCatalog): Either[String, (String, LoginSetting)] =
    spelled.split("=", 2) match
      case Array(name, _) if catalog.login(name).isEmpty =>
        val logins = catalog.logins.map(_.name)
        Left(
          if logins.isEmpty then s"'$name' names no login: the proxy image's catalog names none"
          else s"'$name' names no login of the catalog; the logins are ${logins.mkString(", ")}",
        )
      case Array(name, setting) =>
        LoginSetting.values.find(_.spelled == setting).map(name -> _)
          .toRight(s"'$setting' is no setting of a login; the form is $Forms")
      case _ => Left(s"'$spelled' is not $Forms")

  /** The settings, or the login that they name twice. */
  def combined(settings: Vector[(String, LoginSetting)]): Either[String, LoginSelection] =
    val names = settings.map(_(0))
    names.diff(names.distinct).headOption match
      case Some(name) => Left(s"the login $name is named twice; give one setting per login")
      case None       => Right(LoginSelection(settings))

  /** EGRESS_LOGIN's value, or what is wrong with it. */
  def parse(text: String, catalog: LoginCatalog): Either[String, LoginSelection] =
    val values = text.split(' ').toVector.filter(_.nonEmpty)
    values.foldLeft[Either[String, Vector[(String, LoginSetting)]]](Right(Vector.empty)): (done, value) =>
      done.flatMap(settings => parseValue(value, catalog).map(settings :+ _))
    .flatMap(combined)

  /** The selection that EGRESS_LOGIN names, or none without the variable: the proxy then brokers every login of its
    * catalog. A value that does not parse is refused with IllegalArgumentException. */
  def configured(catalog: LoginCatalog, read: String => Option[String]): LoginSelection =
    read(Variable).fold(LoginSelection(Vector.empty)): text =>
      parse(text, catalog).fold(problem => throw IllegalArgumentException(s"$Variable is '$text'; $problem"), identity)

  /**
   * Why the proxy cannot broker `brokered`'s logins under a ruleset with `tunnels`, or None. A login host that the
   * ruleset makes a tunnel would let a sign-in's real tokens into the volume, and an API host would pass foreign
   * credentials (doc/plan-login-brokering.md, "The rewrite"). The ruleset alone chooses a host's treatment, so the
   * launch is refused rather than the tunnel.
   */
  def tunnelProblem(brokered: LoginCatalog, tunnels: Set[String]): Option[String] =
    brokered.logins.flatMap(_.hosts).distinct.find(tunnels).map: host =>
      val logins = brokered.logins.filter(_.hosts.contains(host)).map(_.name)
      val options = logins.map(name => s"$OptionName=$name=${LoginSetting.NoBroker.spelled}").mkString(" and ")
      val them = if logins.size == 1 then s"the ${logins.head} login" else s"the ${logins.mkString(" and ")} logins"
      s"the ruleset makes $host an opaque tunnel, where the proxy cannot broker $them; remove the tunnel rule " +
        s"for $host, or launch with $options"

  /** The line that the proxy prints in place of a refusal that tunnelProblem names. */
  def tunnelRefusal(problem: String): String = s"$Variable: $problem"

  /** The tunnelProblem in a line that tunnelRefusal printed. */
  def tunnelProblemOf(line: String): Option[String] =
    Option.when(line.startsWith(s"$Variable: "))(line.stripPrefix(s"$Variable: "))
