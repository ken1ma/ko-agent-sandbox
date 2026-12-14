// The catalog of preset credentials, defaults/credential (doc/plan-preset-credential-proxy.md, "The catalog"). The
// file's header comment holds its grammar. The launcher's jar carries the catalog, as it carries the presets, so the
// launch and every proxy read the same entries.

package agentsandbox.egress

/**
 * An entry of the catalog, which a launch selects as `<name>@<preset>`.
 *
 * - `targets` say where the value goes, each with an exact host and a place, as an `--egress-cred` binding does.
 *   One host appears in several targets when the service accepts the credential in several places.
 * - `placeholderPrefix` starts the entry's placeholder, or is empty.
 */
case class PresetCredential(
  name: String,
  preset: String,
  targets: Vector[CredentialBinding],
  placeholderPrefix: String,
):
  def spelled: String = s"$name@$preset"

  def hosts: Vector[String] = targets.map(_.host).distinct

object CredentialCatalog:

  val File = "defaults/credential"

  /** One line of the catalog: the entry it names, and a target or a placeholder prefix. */
  private case class CatalogLine(text: String, name: String, preset: String, item: Either[CredentialBinding, String])

  /** The characters of a placeholder prefix: RFC 3986's unreserved characters, which read the same in a header and
    * in a query. */
  private def prefixCharacter(char: Char): Boolean =
    char < 0x80 && char.isLetterOrDigit || "-._~".contains(char)

  /**
   * Parses a catalog in defaults/credential's grammar. A refusal names the file and the line.
   *
   * - Every host of an entry is in the entry's preset or in defaults/host, so a selected credential never names a
   *   host that the defaults leave out.
   * - A target names a host without a path: an entry's value goes to every path of its hosts.
   */
  def parse(file: String, text: String): Vector[PresetCredential] =
    def refuse(text: String, problem: String): Nothing = throw IllegalArgumentException(s"$file: '$text' $problem")
    val lines = RulesetHelper.tokenized(file, text).map(tokens => parseLine(refuse(tokens.mkString(" "), _), tokens))
    lines.map(line => (line.name, line.preset)).distinct.map: (name, preset) =>
      val ofEntry = lines.filter(line => line.name == name && line.preset == preset)
      val targets = ofEntry.collect { case CatalogLine(text, _, _, Left(binding)) => (text, binding) }
      val prefixes = ofEntry.collect { case CatalogLine(text, _, _, Right(prefix)) => (text, prefix) }
      if targets.isEmpty then refuse(prefixes.head(0), "names an entry without a credential line")
      prefixes.drop(1).headOption.foreach((text, _) => refuse(text, "gives the entry a second prefix"))
      targets.zipWithIndex.foreach:
        case ((text, binding), index) =>
          if targets.take(index).exists((_, earlier) => earlier.host == binding.host && samePlace(earlier, binding))
          then refuse(text, "repeats a target of the entry")
      PresetCredential(name, preset, targets.map(_(1)), prefixes.headOption.fold("")(_(1)))

  /** Whether two targets name one place: a header name in any case, as the rewrite matches it (CredentialRewrite), or
    * a parameter name exactly. */
  private def samePlace(one: CredentialBinding, other: CredentialBinding): Boolean =
    (one.place, other.place) match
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
        CatalogLine(text, name, preset, Left(binding))
      case Vector("placeholder-prefix", entry, prefix) =>
        val (name, preset) = entryName(refuse, entry)
        if !prefix.forall(prefixCharacter) then refuse("names a prefix outside letters, digits and -._~")
        CatalogLine(text, name, preset, Right(prefix))
      case _ =>
        refuse(
          "is not 'credential <name>@<preset> <host>[:<header>|?<param>]' or " +
            "'placeholder-prefix <name>@<preset> <prefix>'",
        )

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
  val Entries: Vector[PresetCredential] = parse(File, RulesetHelper.defaultText(File))

  val DigestLineHead = "credential catalog: "

  /** What --print-ruleset and the proxy's log name a catalog by: a digest of each entry with its targets, in order,
    * and its prefix, so a comment changes nothing. The launcher compares the dry run's line with its own before it
    * hands a preset credential to the image (EgressRules.checkCredentialCatalog). */
  def digestLine(entries: Vector[PresetCredential]): String =
    val canonical = entries.map: entry =>
      (entry.spelled +: entry.targets.map(target => s"${target.host}${target.place.spelled}"))
        .mkString(" ") + s" prefix=${entry.placeholderPrefix}"
    s"$DigestLineHead${LogHelper.sha256Hex(canonical.mkString("\n"))}"

  val DigestLine: String = digestLine(Entries)

  /** The entry that `<name>@<preset>` names. */
  def entry(spelled: String): Option[PresetCredential] = Entries.find(_.spelled == spelled)
