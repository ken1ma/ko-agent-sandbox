// The catalog of preset credentials, defaults/credential (doc/design.md, "The preset credential catalog"). The
// file's header comment holds its grammar. The launcher's jar contains the catalog, as it contains the presets, so the
// launch reads the entries of its own build. A proxy image of another build can hold other entries (digestLine).

package agentsandbox.egress

/** A request by its exact host, method and path, without a query. */
case class CatalogRoute(host: String, method: String, path: String):
  def spelled: String = s"$host $method $path"

/**
 * An entry of the catalog, which a launch selects as `<name>@<preset>`.
 *
 * - `targets` say where the value goes, each with an exact host and a place, as an `--egress-cred` binding does.
 *   One host appears in several targets when the service accepts the credential in several places.
 * - `placeholderPrefix` starts the entry's placeholder, or is empty.
 * - `writesWithoutCredential` are the writes that the entry's client sends without a credential, which the proxy
 *   forwards at a credential-locked host (CredentialLock).
 */
case class PresetCredential(
  name: String,
  preset: String,
  targets: Vector[CredentialBinding],
  placeholderPrefix: String,
  writesWithoutCredential: Vector[CatalogRoute] = Vector.empty,
):
  def spelled: String = s"$name@$preset"

  def hosts: Vector[String] = targets.map(_.host).distinct

/** A place where the service at `host` reads a credential. */
case class CredentialForm(host: String, place: CredentialPlace):
  def spelled: String = s"$host${place.spelled}"

/** The parsed catalog. `loginRoutes` holds the login requests that the measurements show without a credential
  * header. */
case class Catalog(entries: Vector[PresetCredential], forms: Vector[CredentialForm], loginRoutes: Vector[CatalogRoute]):
  def entry(spelled: String): Option[PresetCredential] = entries.find(_.spelled == spelled)

  def formsAt(host: String): Vector[CredentialPlace] = forms.filter(_.host == host).map(_.place)

  def loginRoutesAt(host: String): Vector[CatalogRoute] = loginRoutes.filter(_.host == host)

  /**
   * The entries' hosts that are credential-locked under `scopesOf`: hosts where the scopes grant a write, a method or
   * `upgrade=websocket`, beyond the login requests (doc/design.md, "Refusing another credential at a
   * credential-locked host").
   *
   * - A scope's writes are login requests only where its path is a login request's exact path and each write that it
   *   grants is one of the request's methods. A tree's scope, such as `/login/`, grants more than the requests
   *   under it, even when a login request's path is spelled as the tree.
   * - A host without a scope is not locked: the ruleset does not allow it, or makes it a tunnel, where the proxy can
   *   refuse no credential. The launch refuses a tunnel at a host of a selected entry or of a brokered login.
   */
  def credentialLocked(scopesOf: String => Map[String, Set[String]]): Vector[String] =
    entries.flatMap(_.hosts).distinct.filter: host =>
      val loginMethods = loginRoutesAt(host).groupMap(_.path)(_.method)
      scopesOf(host).exists: (path, grants) =>
        val writes = grants.filter(grant =>
          RulesetHelper.Grant.Methods.contains(grant) || grant == RulesetHelper.Grant.WebSocket,
        )
        writes.nonEmpty
          && (path.endsWith("/") || !writes.subsetOf(loginMethods.getOrElse(path, Vector.empty).toSet))

object CredentialCatalog:

  val File = "defaults/credential"

  /** One line of the catalog, with its text for a refusal. */
  private enum CatalogLine:
    case Target(text: String, name: String, preset: String, binding: CredentialBinding)
    case Prefix(text: String, name: String, preset: String, prefix: String)
    case WriteWithoutCredential(text: String, name: String, preset: String, route: CatalogRoute)
    case Form(text: String, form: CredentialForm)
    case LogIn(text: String, route: CatalogRoute)

  private val LineGrammar =
    "'credential <name>@<preset> <host>[:<header>|?<param>]', 'placeholder-prefix <name>@<preset> <prefix>', " +
      "'write-without-credential <name>@<preset> <host> <method> <path>', " +
      "'accepts <host>[:<header>|?<param>]' or 'login <host> <method> <path>'"

  /** The characters of a placeholder prefix: RFC 3986's unreserved characters, which read the same in a header and
    * in a query. */
  def prefixCharacter(char: Char): Boolean =
    char < 0x80 && char.isLetterOrDigit || "-._~".contains(char)

  /**
   * Parses a catalog in defaults/credential's grammar. A refusal names the file and the line.
   *
   * - Every host of an entry is in the entry's preset or in defaults/host, so a selected credential never names a
   *   host that the defaults leave out.
   * - A target names a host without a path: an entry's value goes to every path of its hosts.
   * - Each target's place is a form that its host accepts, so the refusal at a credential-locked host counts the
   *   place that the entry substitutes.
   * - An `accepts` or `login` line names a host of some entry, and a `write-without-credential` line a host of its
   *   own entry: a line elsewhere would change nothing.
   */
  def parse(file: String, text: String): Catalog =
    def refuse(text: String, problem: String): Nothing = throw IllegalArgumentException(s"$file: '$text' $problem")
    val lines = RulesetHelper.tokenized(file, text).map(tokens => parseLine(refuse(tokens.mkString(" "), _), tokens))
    val entryNames = lines.collect:
      case CatalogLine.Target(_, name, preset, _)                 => (name, preset)
      case CatalogLine.Prefix(_, name, preset, _)                 => (name, preset)
      case CatalogLine.WriteWithoutCredential(_, name, preset, _) => (name, preset)
    val entries = entryNames.distinct.map: (name, preset) =>
      val targets = lines.collect { case CatalogLine.Target(text, `name`, `preset`, binding) => (text, binding) }
      val prefixes = lines.collect { case CatalogLine.Prefix(text, `name`, `preset`, prefix) => (text, prefix) }
      val writes = lines.collect:
        case CatalogLine.WriteWithoutCredential(text, `name`, `preset`, route) => (text, route)
      if targets.isEmpty then
        refuse(prefixes.headOption.orElse(writes.headOption).get(0), "names an entry without a credential line")
      prefixes.drop(1).headOption.foreach((text, _) => refuse(text, "gives the entry a second prefix"))
      targets.zipWithIndex.foreach:
        case ((text, binding), index) =>
          val earlier = targets.take(index).map(_(1))
          if earlier.exists(other => other.host == binding.host && samePlace(other.place, binding.place)) then
            refuse(text, "repeats a target of the entry")
      val hosts = targets.map(_(1).host).toSet
      writes.foreach: (text, route) =>
        if !hosts(route.host) then refuse(text, s"names ${route.host}, which is not a host of $name@$preset")
      repeated(writes).foreach(refuse(_, "repeats a write of the entry"))
      PresetCredential(name, preset, targets.map(_(1)), prefixes.headOption.fold("")(_(1)), writes.map(_(1)))

    val entryHosts = entries.flatMap(_.hosts).toSet
    val forms = lines.collect { case CatalogLine.Form(text, form) => (text, form) }
    val loginRoutes = lines.collect { case CatalogLine.LogIn(text, route) => (text, route) }
    (forms.map((text, form) => (text, form.host)) ++ loginRoutes.map((text, route) => (text, route.host))).foreach:
      (text, host) => if !entryHosts(host) then refuse(text, s"names $host, which no credential line names")
    forms.zipWithIndex.foreach:
      case ((text, form), index) =>
        if forms.take(index).exists((_, earlier) => earlier.host == form.host && samePlace(earlier.place, form.place))
        then refuse(text, "repeats a form of the host")
    repeated(loginRoutes).foreach(refuse(_, "repeats a login request"))
    lines.foreach:
      case CatalogLine.Target(text, _, _, binding)
          if !forms.exists((_, form) => form.host == binding.host && samePlace(form.place, binding.place)) =>
        refuse(
          text,
          s"substitutes in a place that no accepts line names; add 'accepts ${binding.host}${binding.place.spelled}'",
        )
      case _ => ()
    Catalog(entries, forms.map(_(1)), loginRoutes.map(_(1)))

  /** The text of each line whose route an earlier line of `lines` names. */
  private def repeated(lines: Vector[(String, CatalogRoute)]): Vector[String] =
    lines.zipWithIndex.collect { case ((text, route), index) if lines.take(index).exists(_(1) == route) => text }

  /** Whether two places are one: a header name in any case, as the rewrite matches it (CredentialRewrite), or a
    * parameter name exactly. */
  def samePlace(one: CredentialPlace, other: CredentialPlace): Boolean =
    (one, other) match
      case (CredentialPlace.Header(oneName), CredentialPlace.Header(otherName)) => oneName.equalsIgnoreCase(otherName)
      case (onePlace, otherPlace) => onePlace == otherPlace

  private def parseLine(refuse: String => Nothing, tokens: Vector[String]): CatalogLine =
    val text = tokens.mkString(" ")
    tokens match
      case Vector("credential", entry, target) =>
        val (name, preset) = entryName(refuse, entry)
        val binding = CredentialGrammar.parseBinding(s"$name@$target")
          .fold(reason => refuse(s"names a target that --egress-cred refuses: $reason"), identity)
        if binding.prefix != RulePath.Root then refuse("names a path; a target names an exact host")
        if !RulesetHelper.PresetHosts(preset).contains(binding.host)
          && !RulesetHelper.CatalogHosts.contains(binding.host)
        then refuse(s"names ${binding.host}, which neither preset $preset nor defaults/host names")
        CatalogLine.Target(text, name, preset, binding)
      case Vector("placeholder-prefix", entry, prefix) =>
        val (name, preset) = entryName(refuse, entry)
        if !prefix.forall(prefixCharacter) then refuse("names a prefix outside letters, digits and -._~")
        CatalogLine.Prefix(text, name, preset, prefix)
      case Vector("write-without-credential", entry, host, method, path) =>
        val (name, preset) = entryName(refuse, entry)
        CatalogLine.WriteWithoutCredential(text, name, preset, route(refuse, host, method, path))
      case Vector("accepts", target) =>
        // The grammar of a binding's target, under a name that only the parser sees.
        val binding = CredentialGrammar.parseBinding(s"accepts@$target")
          .fold(reason => refuse(s"names a form that --egress-cred refuses: $reason"), identity)
        if binding.prefix != RulePath.Root then refuse("names a path; a form names an exact host")
        CatalogLine.Form(text, CredentialForm(binding.host, binding.place))
      case Vector("login", host, method, path) => CatalogLine.LogIn(text, route(refuse, host, method, path))
      case _ => refuse(s"is not $LineGrammar")

  /** A write by its host, method and path: a method that a rule grants, and a path in the spelling that a write's
    * path must have (RulePath.requireUnambiguousPath), without a query. */
  def route(refuse: String => Nothing, host: String, method: String, path: String): CatalogRoute =
    if !RulesetHelper.Grant.Methods.contains(method) then
      refuse(s"names the method '$method'; the methods are ${RulesetHelper.Grant.Methods.mkString(", ")}")
    CatalogRoute(writeHost(refuse, host), method, writePath(refuse, path))

  /** A path in the spelling that a write's path must have, without a query. */
  def writePath(refuse: String => Nothing, path: String): String =
    if !path.startsWith("/") || path.contains('?') || path.contains('%') then
      refuse("names a path that is not an absolute path without a query or %")
    RulePath.literalPathProblem(path).foreach(problem => refuse(s"names a path with $problem"))
    path

  /** A host as the proxy compares it: a hostname in its normalized spelling. */
  def writeHost(refuse: String => Nothing, host: String): String =
    val normalized = CredentialGrammar.parseBinding(s"route@$host")
      .fold(reason => refuse(s"names a host that --egress-cred refuses: $reason"), _.host)
    if normalized != host then refuse(s"names $host, which is not written as $normalized")
    host

  private def entryName(refuse: String => Nothing, spelled: String): (String, String) =
    spelled.split("@", -1) match
      case Array(name, preset) =>
        if !CredentialGrammar.environmentName(name) then
          refuse(s"names '$name', which is not an environment variable name: ${CredentialGrammar.EnvironmentNameForm}")
        if !RulesetHelper.Presets.contains(preset) then
          refuse(s"names the preset '$preset'; the presets are ${RulesetHelper.Presets.sorted.mkString(", ")}")
        (name, preset)
      case _ => refuse(s"names '$spelled', which is not <name>@<preset>")

  /** The image's catalog. */
  val Image: Catalog = parse(File, RulesetHelper.defaultText(File))

  val Entries: Vector[PresetCredential] = Image.entries

  val DigestLineHead = "credential catalog: "

  /** The line that identifies a catalog in --print-ruleset's output and in the proxy's log: a digest of each entry with
    * its targets, in order, its prefix and its writes without a credential, then each form and login request, so a
    * comment changes nothing. The launcher compares the dry run's line with its own before it hands a preset credential
    * to the image (EgressRules.checkCredentialCatalog). */
  def digestLine(catalog: Catalog): String =
    val canonical = catalog.entries.map: entry =>
      (entry.spelled +: entry.targets.map(target => s"${target.host}${target.place.spelled}"))
        .mkString(" ") + s" prefix=${entry.placeholderPrefix}" +
        entry.writesWithoutCredential.map(route => s" write=${route.spelled}").mkString
    val hostLines = catalog.forms.map(form => s"accepts ${form.spelled}")
      ++ catalog.loginRoutes.map(route => s"login ${route.spelled}")
    s"$DigestLineHead${LogHelper.sha256Hex((canonical ++ hostLines).mkString("\n"))}"

  val DigestLine: String = digestLine(Image)

  val LockedLineHead = "credential-locked hosts: "

  /** What --print-ruleset prints after the digest: every entry's host that the ruleset makes credential-locked, so
    * the launcher shows them without resolving the rules itself. The line follows the digest, which tells the
    * launcher that the image's catalog is its own. */
  def lockedLine(scopesOf: String => Map[String, Set[String]]): String =
    s"$LockedLineHead${Image.credentialLocked(scopesOf).mkString(" ")}"

  /** The hosts that a dry run's locked line names, or none for output without the line. */
  def lockedHostsOf(dryRunOutput: String): Set[String] =
    dryRunOutput.linesIterator.find(_.startsWith(LockedLineHead))
      .fold(Set.empty)(_.drop(LockedLineHead.length).split(" ").filter(_.nonEmpty).toSet)

  /** The entry that `<name>@<preset>` names. */
  def entry(spelled: String): Option[PresetCredential] = Image.entry(spelled)
