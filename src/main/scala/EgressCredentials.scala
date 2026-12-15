// `--egress-cred` brokers credentials (doc/egress-proxy.md, "Brokered credentials"), and `--egress-preset-cred` brokers
// the catalog's (doc/egress-proxy.md, "Preset credentials"). This file handles:
//
// - the bindings and the catalog entries that the command line names;
// - the values, which the launcher reads from the host environment;
// - the placeholders that the sandbox and host commands see instead of the values;
// - which proxy of the launch receives each binding;
// - keeping the values out of what the launcher's children inherit.
//
// The binding grammar is the proxy's own (CredentialGrammar).

package agentsandbox.launcher

import java.security.SecureRandom

import agentsandbox.egress.{
  BrokeredCredential, CredentialBinding, CredentialCatalog, CredentialGrammar, PresetCredential, RulesetHelper,
  VolumeLayout,
}

import HostCommands.{chosen, colorStderr}

object EgressCredentials:

  val OptionPrefix = "--egress-cred="

  val PresetCredentialOption = "--egress-preset-cred"

  /** Token prefixes that programs check for. A value that starts with one of them gets a placeholder in
    * the value's format, so the check still passes (placeholderFor). */
  val RecognizedPrefixes: Vector[String] = Vector("github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-")

  private val Digits = '0' to '9'
  private val Uppers = 'A' to 'Z'
  private val Lowers = 'a' to 'z'
  private val LettersAndDigits = Digits ++ Uppers ++ Lowers

  /** RFC 3986's unreserved punctuation. A placeholder keeps these characters in place, because they read
    * the same in a header and in a query. */
  private val KeptSeparators = "-._~"

  /**
   * One `--egress-cred=` value, or why the launcher refuses the value. A refusal for a value on the
   * command line names only the variable, because whatever follows the variable's `=` may be the secret.
   */
  def parseOption(spelled: String, refusedPrefix: String): Either[String, CredentialBinding] =
    val shown = if spelled.takeWhile(_ != '@').contains('=') then s"${spelled.takeWhile(_ != '=')}=..." else spelled
    CredentialGrammar.parseBinding(spelled) match
      case Left(reason) => Left(s"error: --egress-cred=$shown; $reason")
      case Right(binding) if binding.name.startsWith(refusedPrefix) =>
        Left(s"error: --egress-cred=$shown; the launcher sets $refusedPrefix* itself")
      case Right(binding) => Right(binding)

  /** One `--egress-preset-cred=` value, or why the launcher refuses the value. A refusal never echoes the value: a
    * value outside the catalog may hold the secret, written on the command line or expanded by the options file
    * (OptionsFile), whatever its shape. */
  def parsePresetOption(spelled: String): Either[String, PresetCredential] =
    if spelled.contains('=') then
      Left(
        s"error: $PresetCredentialOption holds '='; a credential's value is not given on the command line; set " +
          "the variable for the launch and pass <name>@<preset>",
      )
    else
      CredentialCatalog.entry(spelled).toRight:
        val entries = CredentialCatalog.Entries.map(_.spelled).mkString(", ")
        s"error: $PresetCredentialOption names no entry of the catalog; the entries are $entries"

  /**
   * The values, each with a placeholder of its own. A selected preset credential becomes one credential per target of
   * its entry, all with one placeholder.
   *
   * - The launcher reads each value from the environment variable that its binding or entry names, and checks the
   *   value against the grammar. Refusals name the variable, never its value.
   * - A preset credential's placeholder is a proposal: the session's proxy keeps the one that the persistent volume's
   *   store holds, or stores this one, and reports which it substitutes (withReported).
   */
  def resolve(
    bindings: Vector[CredentialBinding],
    hostEnv: String => Option[String],
    random: SecureRandom = SecureRandom(),
    entries: Vector[PresetCredential] = Vector.empty,
  ): Either[String, Vector[BrokeredCredential]] =
    val selections = bindings.map(binding => (binding.name, s"--egress-cred=${binding.spelled}", Left(binding)))
      ++ entries.map(entry => (entry.name, s"$PresetCredentialOption=${entry.spelled}", Right(entry)))
    selections.foldLeft[Either[String, Vector[BrokeredCredential]]](Right(Vector.empty)):
      case (resolved, (name, option, selection)) =>
        resolved.flatMap: done =>
          hostEnv(name) match
            case None => Left(s"error: $option; $name is not set on the host")
            case Some(value) =>
              CredentialGrammar.valueProblem(name, value) match
                case Some(problem) => Left(s"error: $option; $problem")
                case None =>
                  val taken = done.map(_.placeholder).toSet + value
                  selection match
                    case Left(binding) =>
                      Right(done :+ BrokeredCredential(binding, placeholderFor(value, taken, random), value))
                    case Right(entry) =>
                      val placeholder =
                        if entry.placeholderPrefix.isEmpty then placeholderFor(value, taken, random)
                        else prefixedPlaceholder(entry.placeholderPrefix, taken, random)
                      Right(done ++ entry.targets.map(BrokeredCredential(_, placeholder, value, Some(entry))))

  /**
   * The minimum randomness of a placeholder in its value's format. Code in the workspace sees the
   * placeholder once the session runs, so the randomness guards against a coincidence before then. An
   * application's own token, or a string written into the repository in advance, could equal the
   * placeholder, and the proxy would then replace that string.
   */
  val MinimumPlaceholderBits = 64

  /** The randomness of a placeholder that does not take its value's length, so no format limits the
    * randomness. */
  val UnformattedPlaceholderBits = 128

  private def bits(choices: Int): Double = math.log(choices.toDouble) / math.log(2)

  /** The fewest letters and digits that hold UnformattedPlaceholderBits. */
  val UnformattedPlaceholderLength: Int =
    math.ceil(UnformattedPlaceholderBits / bits(LettersAndDigits.size)).toInt

  /** The random bits of a placeholder in `value`'s format. The recognized prefix and the kept separators
    * add no bits. */
  def formatBits(value: String): Double =
    val prefix = recognizedPrefix(value)
    value.drop(prefix.length).filterNot(KeptSeparators.contains(_)).map: char =>
      if Digits.contains(char) then bits(Digits.size)
      else if Uppers.contains(char) || Lowers.contains(char) then bits(Uppers.size)
      else bits(LettersAndDigits.size)
    .sum

  /** Whether `value`'s placeholder takes the value's format. The placeholder does when the value starts
    * with a recognized prefix and the format leaves the placeholder MinimumPlaceholderBits. */
  def keepsFormat(value: String): Boolean =
    recognizedPrefix(value).nonEmpty && formatBits(value) >= MinimumPlaceholderBits

  private def recognizedPrefix(value: String): String =
    RecognizedPrefixes.find(known => value.startsWith(known) && value.length > known.length).getOrElse("")

  /** `prefix` and UnformattedPlaceholderLength letters and digits, equal to none of `taken`, for a catalog entry
    * whose client reads a value by its prefix (CredentialCatalog). */
  def prefixedPlaceholder(prefix: String, taken: Set[String], source: SecureRandom): String =
    val placeholder =
      prefix + String(Array.fill(UnformattedPlaceholderLength)(LettersAndDigits(source.nextInt(LettersAndDigits.size))))
    if taken.contains(placeholder) then prefixedPlaceholder(prefix, taken, source) else placeholder

  /**
   * A fresh random placeholder for `value` that equals none of `taken`.
   *
   *   - A value whose format is kept (keepsFormat) gets a placeholder in that format. A program that
   *     checks a token's syntax before sending the token then still sends it.
   *     - The prefix and the length stay.
   *     - `-`, `.`, `_` and `~` stay in place, because GitHub's `ghs_APPID_JWT` installation tokens
   *       separate their parts with these characters.
   *     - Each other character is replaced at random within its class: a digit for a digit, and a letter
   *       of the same case for a letter.
   *     - Other punctuation becomes a letter or a digit, because `&`, `=`, `#` and `%` would split or
   *       re-parse the query that a `?<param>` placeholder is composed into.
   *   - Any other value gets UnformattedPlaceholderLength letters and digits.
   *     - A placeholder in the value's format shows the sandbox the value's length, where its separators
   *       are, and each other character's class. For a password that a person chose, this narrows the
   *       guesses.
   *     - A short value's format leaves too few random bits.
   */
  def placeholderFor(value: String, taken: Set[String], source: SecureRandom): String =
    def from(alphabet: IndexedSeq[Char]) = alphabet(source.nextInt(alphabet.size))
    def replaced(char: Char): Char =
      if KeptSeparators.contains(char) then char
      else if Digits.contains(char) then from(Digits)
      else if Uppers.contains(char) then from(Uppers)
      else if Lowers.contains(char) then from(Lowers)
      else from(LettersAndDigits)
    val placeholder =
      if keepsFormat(value) then
        val prefix = recognizedPrefix(value)
        prefix + value.drop(prefix.length).map(replaced)
      else String(Array.fill(UnformattedPlaceholderLength)(from(LettersAndDigits)))
    if taken.contains(placeholder) then placeholderFor(value, taken, source) else placeholder

  /**
   * Refuses a binding that no proxy of the launch would substitute. The session's proxy inspects
   * `sessionInspected`, and a run-on-host proxy inspects each host of its program's rules. A tunnel host that
   * no proxy inspects gets a refusal that names the tunnel, because no substitution can happen inside a
   * tunnel.
   * - The session's `profile` decides whether the workspace's allow line can help: deny-unless-selected and
   *   deny-all ignore it (egress-proxy.md, "Choosing an egress profile"), and a program's rule file applies under
   *   every profile.
   */
  def checkHosts(
    bindings: Vector[CredentialBinding],
    sessionInspected: Set[String],
    sessionTunnels: Set[String],
    programHosts: Map[String, Set[String]],
    profile: String,
  ): Either[String, Unit] =
    bindings.collectFirst(Function.unlift(binding =>
      val host = binding.host
      if sessionInspected(host) || programHosts.values.exists(_(host)) then None
      else if sessionTunnels(host) then
        Some(
          s"error: --egress-cred=${binding.spelled}; $host is an opaque tunnel, where nothing can be substituted; " +
            s"bind to an inspected host or forward the value itself with --env=${binding.name}",
        )
      else
        val line = s"`${RulesetHelper.hostReadLine(host)}`"
        val programFiles = programHosts.keys.toVector.sorted.map(RunOnHostPrereqs.programRuleFileShown)
        val subject = s"error: --egress-cred=${binding.spelled}; no proxy of this launch allows $host"
        if profile == RulesetHelper.DenyUnlessAllowed then
          Some(s"$subject; add $line to ${(RulesetHelper.WorkspaceRuleFile +: programFiles).mkString(" or to ")}")
        else
          val toProgram = programFiles.headOption.fold("")(_ => s"add $line to ${programFiles.mkString(" or to ")}, ")
          Some(
            s"$subject, and --egress=$profile ignores the workspace's allow lines; ${toProgram}launch under " +
              s"--egress=${RulesetHelper.DenyUnlessAllowed} with $line in ${RulesetHelper.WorkspaceRuleFile}, or " +
              "drop the binding",
          )
    )).toLeft(())

  /**
   * Refuses a selected entry with a host that the session's proxy does not inspect. A run-on-host program's rules do
   * not help, unlike for a binding: a tunnel at one of the entry's hosts would pass the foreign key that the entry's
   * refusal stops (doc/design.md, "Preset credentials"). Selecting an entry selects no preset and adds no host.
   *
   * The refusal names the step that admits the host under `profile` with the `selected` presets.
   */
  def checkPresetHosts(
    entries: Vector[PresetCredential],
    sessionInspected: Set[String],
    sessionTunnels: Set[String],
    profile: String,
    selected: Set[String],
  ): Either[String, Unit] =
    entries.collectFirst(Function.unlift(entry =>
      entry.hosts.find(host => !sessionInspected(host)).map: host =>
        val subject = s"error: $PresetCredentialOption=${entry.spelled}; the session's proxy"
        val inPreset = RulesetHelper.PresetHosts(entry.preset).contains(host)
        val admittedByDefaults = profile == RulesetHelper.DenyUnlessAllowed && RulesetHelper.CatalogHosts(host)
        val admittedByPreset = inPreset && selected(entry.preset)
        val ruleFile = RulesetHelper.WorkspaceRuleFile
        if sessionTunnels(host) then
          s"$subject makes $host an opaque tunnel, where nothing can be substituted; remove the tunnel rule or drop " +
            "the option"
        else if profile == RulesetHelper.DenyAll then
          s"$subject allows no host under --egress=${RulesetHelper.DenyAll}; launch under another profile, or drop " +
            "the option"
        else if admittedByDefaults || admittedByPreset then
          s"$subject does not allow $host, which $ruleFile denies; remove that denial, or drop the option"
        else if inPreset then
          s"$subject does not allow $host; select it with ${CommandLine.PresetOption}=${entry.preset} and remove " +
            s"any denial of it in $ruleFile, or drop the option"
        else
          s"$subject does not allow $host, which only --egress=${RulesetHelper.DenyUnlessAllowed} allows; launch " +
            "under that profile, or drop the option"
    )).toLeft(())

  /** The credentials with each preset credential's placeholder that the session's proxy reported in `log`
    * (VolumeLayout.reportedPlaceholders), or the refusal of a selected entry that the log does not report. */
  def withReported(credentials: Vector[BrokeredCredential], log: String): Either[String, Vector[BrokeredCredential]] =
    val reported = VolumeLayout.reportedPlaceholders(log)
    credentials.flatMap(_.entry).distinct.find(entry => !reported.contains(entry.spelled)) match
      case Some(entry) =>
        Left(
          s"error: the egress proxy reported no placeholder for $PresetCredentialOption=${entry.spelled}, so its " +
            "image is not this launcher's build; rebuild the image with --build, or drop --proxy-image",
        )
      case None =>
        Right(credentials.map(credential =>
          credential.entry.fold(credential)(entry => credential.copy(placeholder = reported(entry.spelled))),
        ))

  /** What a proxy inspecting `inspected` is given: the bindings for those hosts, and no other. */
  def bindingsFor(credentials: Seq[BrokeredCredential], inspected: String => Boolean): Vector[BrokeredCredential] =
    credentials.filter(credential => inspected(credential.binding.host)).toVector

  /** The banner's line per binding: the variable as the sandbox sees it, where its value goes, and the
    * placeholder, which is in the sandbox anyway. The line tints the variable and its target as what the
    * user chose (HostCommands.chosen). `source` is what the line adds when the options file supplied the
    * binding (OptionsInForce.from). A preset credential gets one line, which names its entry, each target and its
    * credential-locked hosts among `locked`, and no placeholder: the session's proxy reports the placeholder that the
    * volume keeps after the banner prints. */
  def bannerLines(
    credentials: Seq[BrokeredCredential],
    source: BrokeredCredential => String = _ => "",
    color: Boolean = colorStderr,
    locked: Set[String] = Set.empty,
  ): Vector[String] =
    val presetLines = credentials.toVector.flatMap(_.entry).distinct.map: entry =>
      val targets = credentials.filter(_.entry.contains(entry))
      val credential = targets.head
      val fromFile = source(credential).nonEmpty
      val shown = targets.map(target => s"${target.binding.host} (${target.binding.place.shown})").mkString(", ")
      s"preset credential: ${chosen(entry.spelled, color, fromFile)} -> $shown${lockedClause(entry, locked)}" +
        source(credential)
    val bindingLines = credentials.filter(_.entry.isEmpty).toVector.map: credential =>
      val binding = credential.binding
      val fromFile = source(credential).nonEmpty
      s"brokered credential: ${chosen(binding.name, color, fromFile)} -> ${chosen(binding.target, color, fromFile)} " +
        s"(${binding.place.shown}), " +
        s"placeholder ${credential.placeholder}${source(credential)}"
    bindingLines ++ presetLines

  /** `--egress-effective`'s line per binding: where its value would go under this ruleset. A launch
    * refuses a binding that the session's proxy does not inspect, unless a selected program's rules allow
    * the binding. The action does not read those rules. */
  def effectiveLines(
    bindings: Seq[CredentialBinding],
    sessionInspected: Set[String],
    sessionTunnels: Set[String],
  ): Vector[String] =
    bindings.toVector.map: binding =>
      val where =
        if sessionInspected(binding.host) then "substituted by the session's proxy"
        else if sessionTunnels(binding.host) then "a tunnel here: refused unless a run-on-host program's rules allow it"
        else "not allowed here: refused unless a run-on-host program's rules allow it"
      s"brokered credential: ${binding.name} -> ${binding.target} (${binding.place.shown}); $where"

  /** The selected entries' hosts among `locked`, the dry run's credential-locked hosts, in the order that the entries
    * name them. */
  def lockedHostsOf(credentials: Seq[BrokeredCredential], locked: Set[String]): Vector[String] =
    credentials.toVector.flatMap(_.entry).distinct.flatMap(_.hosts).distinct.filter(locked)

  /** What a preset credential's line adds for the entry's hosts among `locked`, the dry run's credential-locked hosts
    * (CredentialCatalog.lockedHostsOf). */
  private def lockedClause(entry: PresetCredential, locked: Set[String]): String =
    val hosts = entry.hosts.filter(locked)
    if hosts.isEmpty then "" else s"; credential-locked at ${hosts.mkString(", ")}"

  /** `--egress-effective`'s line per selected entry: where its value would go under this ruleset, and its
    * credential-locked hosts among `locked`. A launch refuses an entry with a host that the session's proxy does not
    * inspect (checkPresetHosts). */
  def effectivePresetLines(
    entries: Seq[PresetCredential],
    sessionInspected: Set[String],
    sessionTunnels: Set[String],
    locked: Set[String] = Set.empty,
  ): Vector[String] =
    entries.toVector.map: entry =>
      val targets = entry.targets.map(target => s"${target.host} (${target.place.shown})").mkString(", ")
      val where = entry.hosts.find(host => !sessionInspected(host)) match
        case None                                => s"substituted by the session's proxy${lockedClause(entry, locked)}"
        case Some(host) if sessionTunnels(host) => s"refused: $host is a tunnel here"
        case Some(host)                          => s"refused: $host is not allowed here"
      s"preset credential: ${entry.spelled} -> $targets; $where"

  val SubstitutionNote = "brokered values are substituted in the bound header or parameter only"

  // ---------------------------------------------------------------------------
  // The launcher's own environment
  // ---------------------------------------------------------------------------

  /**
   * Removes the names from the environment that every process this launcher starts inherits: `podman`,
   * the runner, the reaper and the handover's exec.
   *
   * - A child started without a changed environment inherits the process's current environment, so
   *   removing the names there reaches every such start.
   * - A child whose environment a ProcessBuilder edits starts from the JVM's copy, taken at JVM start,
   *   which still has the names (`scrub`). On Windows, `HostCommands.hostProcess` edits every child's.
   */
  def withhold(names: Seq[String], os: HostCommands.Os): Unit =
    withheldNames = withheldNames ++ names
    names.foreach: name =>
      if os == HostCommands.Os.Windows then FFMHelper.kernel32.clearEnvironmentVariable(name)
      else FFMHelper.libc.unsetenv(name)

  /** Why `withhold` cannot withhold one of `names`, if it cannot. Java's ProcessImpl puts its own SystemRoot into
    * every Windows child whose environment a ProcessBuilder edits. */
  def withholdingRefusal(bindings: Seq[CredentialBinding], os: HostCommands.Os): Option[String] =
    bindings.find(binding => os == HostCommands.Os.Windows && binding.name.equalsIgnoreCase("SystemRoot")).map:
      binding =>
        s"error: --egress-cred=${binding.spelled}; Windows children always get SystemRoot; export the value under " +
          "another name"

  @volatile private var withheldNames: Set[String] = Set.empty

  /** Removes the withheld names from a ProcessBuilder's copy of the environment, for a builder whose
    * environment the code edits.
    * - On Windows, every spelling of a name goes: `System.getenv(String)` resolved the binding without case,
    *   while the copy is a case-sensitive map.
    * - Java's ProcessImpl adds SystemRoot back to an edited Windows environment, so `withholdingRefusal` names it. */
  def scrub(builder: ProcessBuilder, os: HostCommands.Os = HostCommands.currentOs): ProcessBuilder =
    val environment = builder.environment
    if os == HostCommands.Os.Windows then
      environment.keySet.removeIf(key => withheldNames.exists(_.equalsIgnoreCase(key)))
    else withheldNames.foreach(environment.remove)
    builder
