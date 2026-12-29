// The launcher's side of the egress proxy:
//
// - reading this workspace's rules;
// - asking the proxy image what the rules resolve to;
// - keeping the audit log;
// - the actions that report on the rules and the log (--egress-log, --egress-effective, --egress-check).
//
// This file does not start a session's proxy *container*. AgentSandboxLauncher.prepareRunFiles starts the
// container with a dozen flags, and moving that code here would move much of the launch with it.
//
// The proxy owns the defaults, the profile equations and the rule resolution (ko-agent-egress-proxy/).
// Nothing here re-implements any of them, so this file cannot disagree with the proxy about what is allowed.

package agentsandbox.launcher

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}

import agentsandbox.egress.{
  AgentEgressProxy, CredentialBinding, CredentialCatalog, Login, LoginCatalog, LoginSelection, PresetCredential,
  RepositoryDocument, RulesetHelper,
}

import AgentSandboxLauncher.*
import HostCommands.*
import Podman.*
import FileHelper.*
import LauncherState.*
import SandboxWorkspace.*

object EgressRules:

  /**
   * The rule text with comments stripped and whitespace collapsed, one line per rule line: the format
   * that the environment variable holds.
   *
   * - A rule is a multi-token line (`allow https://x/ read`), so the line breaks separate the rules and
   *   must stay.
   * - A comment starts at the start of a line or after whitespace.
   * - A `#` inside a token stays, so the proxy's parser sees and refuses the token. Stripping the `#`
   *   here would turn `https://x/a/#b/` into the wider `https://x/a/`.
   * - The proxy says what is in force: a rule file's ruleset is not this text.
   */
  def normalizeRuleText(text: String): String =
    text.linesIterator
      .map(RulesetHelper.ruleTokens(_).mkString(" "))
      .filter(_.nonEmpty)
      .mkString("\n")

  def lineSummary(normalized: String): String =
    normalized.linesIterator.mkString("; ")

  /**
   * The rule lines that the ruleset reports as granting beyond the defaults. The method reads them from
   * the ruleset's `widening lines (<n>): ...` line, which puts `; ` between rule lines.
   *
   * - The launch prints the lines under an `<file>: <n> widening lines` heading. A file that only removes
   *   or narrows grants prints no such report, so a user who sees the report has a reason to read it.
   * - The proxy classifies against the defaults it ships (resolveRuleset has the classes), so a custom
   *   image reports against its own defaults.
   * - An image that prints no such line reports nothing, never a classification against defaults the
   *   image does not have.
   */
  def wideningLines(resolved: String): Vector[String] =
    resolved.linesIterator.find(_.startsWith(RulesetHelper.WideningLineHead)).toVector.flatMap: line =>
      line.drop(line.indexOf("):") + 2).trim.split("; ").toVector.filter(_.nonEmpty)

  private val WholeHostRule = s"${java.util.regex.Pattern.quote(RulesetHelper.AllowLineHead)}([^/ ]+)/ (.+)".r

  /** Joins whole-host rules (`allow https://<host>/ <words>`) that share their grant words into one
    * line, `allow <words>: <host>, <host>`, at the first rule's place. A report that lists many hosts
    * then stays short. A rule with no such partner, and any other line, stays as written. */
  def groupedByHost(rules: Seq[String]): Vector[String] =
    val hostsOf = rules
      .collect { case WholeHostRule(host, words) => words -> host }
      .groupMap((words, _) => words)((_, host) => host)
      .map((words, hosts) => words -> hosts.distinct)
      .filter((_, hosts) => hosts.size > 1)
    // Every rule of a group maps to the same line, and distinct keeps that line at the first rule's place.
    rules.toVector
      .map:
        case WholeHostRule(_, words) if hostsOf.contains(words) => s"allow $words: ${hostsOf(words).mkString(", ")}"
        case rule => rule
      .distinct

  /** The prefixes of the lines that the proxy prints after the ruleset lines: the summary line, the widening line,
    * the credential catalog's digest, the login catalog's, the credential-locked hosts, then the reachable logins and
    * those with a token exchange. These lines describe the ruleset's size, the workspace's file and the image's
    * catalogs rather than the ruleset. Everything from the first of them on is metadata (RulesetHelper.metadataLines,
    * CredentialCatalog.DigestLine, LoginCatalog.DigestLine, CredentialCatalog.lockedLine,
    * LoginCatalog.reachabilityLines). */
  val MetadataPrefixes: Vector[String] =
    Vector(
      RulesetHelper.SummaryLineHead, RulesetHelper.WideningLineHead, CredentialCatalog.DigestLineHead,
      LoginCatalog.DigestLineHead, CredentialCatalog.LockedLineHead, LoginCatalog.ReachableLineHead,
      LoginCatalog.ExchangingLineHead,
    )

  /** Refuses a dry run whose image has another credential catalog than this launcher's, when `entries` select a
    * preset credential. The launch checks and shows the hosts of its own catalog, while the image substitutes at the
    * hosts of the image's. An image from before the catalog prints no digest, and is refused too. */
  def checkCredentialCatalog(
    dryRunOutput: String,
    entries: Seq[PresetCredential],
    proxyImageOverridden: Boolean,
  ): Either[String, Unit] =
    entries.headOption.filterNot(_ => dryRunOutput.linesIterator.contains(CredentialCatalog.DigestLine)) match
      case None => Right(())
      case Some(entry) =>
        Left(
          s"error: ${EgressCredentials.PresetCredentialOption}=${entry.spelled}; the proxy image's credential " +
            "catalog is not this launcher's, so the image could send the value to hosts that this launch does not " +
            s"check\n${otherBuildImageStep(CommandLine.ProxyImageOption, proxyImageOverridden)}",
        )

  /**
   * Refuses a dry run whose image has another login catalog than this launcher's. The launch shows the logins of
   * its own catalog, while the image checks the tunnels and brokers at the hosts of the image's. An image from before
   * the catalog prints no digest, and is refused too.
   *
   * Unlike the credential catalog's check, this one applies whatever the launch selects: the image brokers by
   * default every login of its own catalog, so `no-broker` for each login that the launcher knows still leaves the
   * image's others brokered.
   */
  def checkLoginCatalog(dryRunOutput: String, proxyImageOverridden: Boolean): Either[String, Unit] =
    if dryRunOutput.linesIterator.contains(LoginCatalog.DigestLine) then Right(())
    else
      Left(
        "error: the proxy image's login catalog is not this launcher's, so the image could broker at hosts that " +
          s"this launch does not check\n${otherBuildImageStep(CommandLine.ProxyImageOption, proxyImageOverridden)}",
      )

  /** The image's logins that the dry run's line with `head` lists (LoginCatalog.reachabilityLines), or a refusal of
    * an image that prints no such line. */
  def dryRunLoginsOf(dryRunOutput: String, head: String, proxyImageOverridden: Boolean): Either[String, Vector[Login]] =
    LoginCatalog.loginsOf(dryRunOutput, head).toRight(
      s"error: the proxy image's --print-ruleset has no '$head' line\n${otherFormat(proxyImageOverridden)}",
    )

  /** Removes the metadata about the workspace's file from the resolved rules. The launcher exports the
    * result in `KO_AGENT_SANDBOX_EGRESS_RULESET`, and selects the inspection certificate's hosts from it. */
  def rulesetLinesOf(resolved: String): String =
    resolved.linesIterator.takeWhile(line => !MetadataPrefixes.exists(line.startsWith)).mkString("\n")

  /**
   * The launch banner's one-line summary of the ruleset: the profile as the ruleset's first line spells
   * it, then the counts of the summary line, which say how wide the ruleset is. Neither source alone is
   * enough.
   *
   * - The banner leaves out the full lines. `--egress-effective` prints them, and the proxy writes them
   *   into this session's own log.
   * - A thousand characters of hostnames in the banner make a line that people learn to skip. A ruleset
   *   that nobody expected then goes unnoticed.
   * - The method refuses a dry run that lacks the profile line, the summary's counts, or the preset
   *   field that every profile but deny-all has (RulesetHelper.rulesetLines). No launch therefore
   *   starts without this line stating its egress.
   *
   * @param profileSource what the line adds after the profile when the options file supplied `--egress`
   *   (OptionsInForce.from). `presetSource` is what the line adds after the preset selection when
   *   the options file supplied preset names (OptionsInForce.presetsFrom).
   * @param color tints the profile in the shade of `profileFrom` (HostCommands.stated), and the preset selection as
   *   chosen, in the file's shade for each preset in `presetsFromFile` (HostCommands.chosen). The command's own
   *   preset counts as the command line's, since the user typed the command. `no preset` is a default: no source
   *   selected one.
   */
  def egressBanner(
    resolved: String,
    profileSource: String = "",
    presetSource: String = "",
    color: Boolean = colorStderr,
    presetsFromFile: Set[String] = Set.empty,
    profileFrom: ValueSource,
    proxyImageOverridden: Boolean = false,
  ): Either[String, String] =
    val lines = resolved.linesIterator.toVector
    val counts = summaryCounts(lines)

    for
      head <- lines.headOption.filter(_.startsWith(RulesetHelper.ProfileLineHead))
        .toRight(noProfileLine(proxyImageOverridden))
      profile = head.stripPrefix(RulesetHelper.ProfileLineHead).takeWhile(_ != ';')
      presets = head.split(RulesetHelper.PresetLabel, 2).lift(1).map(_.trim).filter(_.nonEmpty)
      _ <- Either.cond(
        profile == RulesetHelper.DenyAll || presets.nonEmpty, (), noPresetField(profile, proxyImageOverridden),
      )
      inspected <- counts.get(RulesetHelper.InspectedHostsField).toRight(noSummaryCounts(proxyImageOverridden))
      tunnel <- counts.get(RulesetHelper.TunnelHostsField).toRight(noSummaryCounts(proxyImageOverridden))
    yield
      def named(name: String) = chosen(name, color, presetsFromFile(name))
      val selected = presets.map:
        case "none"                       => s"${defaulted("no preset", color)} selected"
        case names if names.contains(",") => s"presets ${names.split(",").map(named).mkString(", ")}"
        case name                         => s"preset ${named(name)}"
      val profileLine = s"egress: ${stated(profile, profileFrom, color)}$profileSource"
      (Vector(profileLine) ++ selected.map(_ + presetSource) :+ hostCounts(inspected, tunnel)).mkString("; ")

  /** The counts of the dry run's summary line (RulesetHelper.metadataLines), by the words after each. */
  private def summaryCounts(lines: Vector[String]): Map[String, Int] =
    lines.find(_.startsWith(RulesetHelper.SummaryLineHead)).toVector
      .flatMap(_.stripPrefix(RulesetHelper.SummaryLineHead).split(";").toVector)
      .flatMap: field =>
        field.trim.split(" ", 2) match
          case Array(count, name) => count.toIntOption.map(name -> _)
          case _                  => None
      .toMap

  private def hostCounts(inspected: Int, tunnel: Int): String =
    s"$inspected ${if inspected == 1 then "host" else "hosts"} inspected, $tunnel tunneled"

  /**
   * Which of `names`, the entries of the workspace's log directory, to delete.
   *
   * - The method deletes every run directory (runLogDir) except the newest retain-1, so `retain`
   *   directories remain, counting the new run's. A run directory's name sorts chronologically by its
   *   UTC stamp.
   * - The method never prunes a live run's directory, however old. The run's proxy, runner and relay
   *   append to the directory's files. Unlinking the files would leave the session writing where nothing
   *   can read, and the whole record would be lost at exit.
   *   - A retention rule that counts sessions rather than liveness does this to a workspace that runs
   *     more than `retain` sessions at once.
   *   - More than `retain` directories can remain while their runs are live.
   */
  def runLogDirsToPrune(names: Seq[String], retain: Int, liveRuns: Set[String]): Seq[String] =
    names.filter(_.matches(RunLogDirPattern)).sorted
      .dropRight((retain - 1).max(0))
      .filterNot(name => liveRuns.exists(run => name.endsWith(s"-$run")))

  val RetainedRuns = 20

  val RuleFiles: Vector[(String, String)] = Vector(RulesetHelper.RuleFile -> RulesetHelper.RuleVariable)

  /**
   * The egress rule files that are present, as (name, normalized text) pairs, under the refusals that
   * SandboxWorkspace.readBoundaryRuleFiles lists.
   */
  def readRuleFiles(egressDir: Path): Either[String, Vector[(String, String)]] =
    val grammar = RepositoryDocument.at("doc/egress-proxy.md")
    SandboxWorkspace.readBoundaryRuleFiles(egressDir, RuleFiles.map(_(0)), grammar, normalizeRuleText)

  /**
   * The preset of each agent command, keyed by the basename of the directly launched command.
   *
   * - The launcher classifies only that basename. The launcher does not inspect a script's arguments
   *   or guess what the script may later execute.
   * - A script that starts an agent therefore selects no preset, and gets the startup warning instead
   *   of a guessed grant, unless the launch names its presets (launchPresets).
   * - The preset names are the proxy's (RulesetHelper.Presets). The proxy checks them, so this
   *   file keeps no list of presets.
   */
  val AgentPresets: Map[String, String] =
    Map(
      "codex" -> "openai",
      "claude" -> "anthropic",
      "agy" -> "google",
      "kiro-cli" -> "aws",
      "copilot" -> "github",
    )

  /** The agents that run against any model provider, so the command does not determine a preset. A launch of such an
    * agent gives its presets with `--egress-preset`, or is refused. */
  val AgentsWithoutPreset: Set[String] = Set("opencode")

  private[launcher] def commandName(command: Option[String]): Option[String] = command.map(_.split("[/\\\\]").last)

  def commandPreset(command: Option[String]): Option[String] = commandName(command).flatMap(AgentPresets.get)

  /**
   * The preset selection that a launch hands the proxy (RulesetHelper.selectedPresets): the
   * command's classification, followed by the `--egress-preset` names that the classification does
   * not repeat. The proxy would refuse a repeated name as named twice.
   *
   * - An options file's `--egress-preset` applies to every agent. A selection that replaced the
   *   classification would cut each other agent off from its own preset.
   * - The method refuses the option under deny-all, where the option would select nothing.
   * - Under the other profiles, the method refuses a launch of an agent without a preset (AgentsWithoutPreset)
   *   that lacks the option. Every other agent's launch selects a preset there, and such a launch would silently
   *   select none.
   */
  def launchPresets(
    named: Vector[String],
    command: Option[String],
    profile: String,
  ): Either[String, Option[String]] =
    val name = commandName(command)
    if profile == RulesetHelper.DenyAll && named.nonEmpty then
      Left(
        s"error: ${CommandLine.PresetOption} selects no host under --egress=${RulesetHelper.DenyAll}; drop it",
      )
    else
      val own = commandPreset(command)
      val selected = own.toVector ++ named.filterNot(own.contains)
      Option.when(selected.nonEmpty)(selected.mkString(",")) match
        case None if profile != RulesetHelper.DenyAll && name.exists(AgentsWithoutPreset) =>
          Left(
            s"error: ${name.get} has no fixed model provider; name the session's presets with " +
              s"${CommandLine.PresetOption}=<names>, separated by commas",
          )
        case selected => Right(selected)

  /** The launch's warning that no preset is selected, under a profile where a preset could be. The
    * proxy never sees the command or the option, so the warning cannot come from the proxy's resolution.
    * `command` is the command's first word; a launch without a command runs the image's default. */
  def noPresetLine(command: Option[String], profile: String): Option[String] =
    Option.when(profile != RulesetHelper.DenyAll):
      val subject = command.fold("no command is given")(name => s"'$name' is not a recognized agent command")
      val effect =
        if profile == RulesetHelper.DenyUnlessSelected then "allows no host"
        else "starts from only the catalog; the workspace's rule file applies after it"
      s"$subject and no ${CommandLine.PresetOption} is given, so $profile selects no preset and $effect"

  /** The launch's failure when the dry run fails. The proxy refuses with AgentEgressProxy.RefusedExit and a message
    * that starts with the variable or the file it refused: `EGRESS_PRESET`, or `rule`, which also starts a conflict
    * of a preset line that the rule file includes. The launcher then names the option or the file that the refused
    * value came from. Any other failure, such as a container that podman could not start or another image's usage
    * error, which exits 2 too, blames neither. */
  def rulesetRefusal(failed: Run): String =
    val refused = failed.exit == AgentEgressProxy.RefusedExit
    val ruleStarts = Vector(s"${RulesetHelper.RuleFile}:", s"${RulesetHelper.RuleFile} ")
    if refused && failed.err.startsWith(s"${RulesetHelper.PresetVariable} ") then
      s"error: ${CommandLine.PresetOption} is not valid\n${failed.err}"
    else if refused && ruleStarts.exists(failed.err.startsWith) then
      s"error: this workspace's egress rules are not valid\n${failed.err}"
    else if refused then
      LoginSelection.tunnelProblemOf(failed.err.trim).fold(dryRunFailure(failed))(problem => s"error: $problem")
    else dryRunFailure(failed)

  private def dryRunFailure(failed: Run): String =
    stepFailure("the egress proxy's dry run of the ruleset failed", failed.err)

  /**
   * A --print-ruleset dry run of the proxy image (--rm, --network=none, nothing mounted): the ruleset,
   * or the reason the ruleset is invalid.
   *
   * - The proxy combines its defaults, the profile and the workspace's rules.
   * - --egress-effective and every launch use this dry run's result, for the banner and for the leaf
   *   certificate's names alike.
   * - `sources` also reports every line's sources (--egress-effective's view).
   */
  def resolvedRuleset(
    podman: String,
    proxyImage: String,
    profile: String,
    presets: Option[String],
    ruleFiles: Vector[(String, String)],
    logins: LoginSelection,
    sources: Boolean = false,
  ): Run =
    run(
      (Vector(podman, "run", "--rm", "--pull=never", "--network=none")
        ++ rulesetEnvArgs(profile, presets, ruleFiles) ++ loginEnvArgs(logins)
        ++ Vector(proxyImage, AgentEgressProxy.PrintRulesetFlag)
        ++ Option.when(sources)(AgentEgressProxy.SourcesFlag))*
    )

  /**
   * The upstream proxy that HTTPS_PROXY names, passed to the proxy container as the variable's name
   * without its value.
   *
   * - podman fills a value-less `--env` from this process's environment. The URL, userinfo included,
   *   therefore appears in no argument and no process listing.
   * - Only the proxy parses the URL (TransportHelper.UpstreamEndpoint).
   * - The method selects the variable as the proxy selects it, and returns no argument for a direct
   *   run.
   */
  def upstreamProxyArgs(read: String => Option[String]): Vector[String] =
    agentsandbox.egress.TransportHelper.upstreamProxyVariable(read).map((name, _) => s"--env=$name").toVector

  /** The proxy's transport line from its log, without the instant stamp. */
  def transportLineOf(log: String): Option[String] =
    log.linesIterator.flatMap(agentsandbox.egress.LogHelper.unstamped)
      .find(_.startsWith(agentsandbox.egress.TransportHelper.TransportLineHead))

  /** The transport line, from the log text that showed the proxy ready, which `awaitProxy` gives. The proxy writes
    * the line before the ready line (AgentEgressProxy.serve), so that text holds the line of this launcher's build.
    * `proxyImageOverridden` says whether `--proxy-image` chose the image, which decides the refusal's next step. */
  def upstreamTransportLine(
    awaitProxy: () => Either[String, String],
    proxyImageOverridden: Boolean,
  ): Either[String, String] =
    awaitProxy().flatMap: log =>
      transportLineOf(log).toRight(
        "the egress proxy reported no transport line before listening, so its image is not this launcher's " +
          s"build. ${otherBuildImageStep(CommandLine.ProxyImageOption, proxyImageOverridden)}",
      )

  /** The --env arguments that pass the selected profile, preset and rule files to the proxy. The dry
    * run and the real container get identical arguments, so the proxy enforces what the dry run vetted. */
  def rulesetEnvArgs(
    profile: String,
    presets: Option[String],
    ruleFiles: Vector[(String, String)],
  ): Vector[String] =
    Vector(
      s"--env=${RulesetHelper.ProfileVariable}=$profile",
      s"--env=${RulesetHelper.PresetVariable}=${presets.getOrElse("")}",
    ) ++ ruleFiles.map: (name, text) =>
      val variable = RuleFiles.find(_(0) == name).fold(fail(s"error: no rule file $name"))(_(1))
      s"--env=$variable=$text"

  /** The launch's login settings, for the dry run and the session's proxy alike: the dry run refuses the tunnels that
    * the proxy would refuse at its start (LoginSelection.tunnelProblem). */
  def loginEnvArgs(logins: LoginSelection): Vector[String] =
    Vector(s"--env=${LoginSelection.Variable}=${logins.spelled}")

  /** The run directories (runLogDir) in the workspace's log directory, oldest first. */
  def runLogDirs(logDir: Path): Vector[Path] =
    if !Files.isDirectory(logDir) then Vector.empty
    else
      directoryEntries(logDir)
        .filter(path => path.getFileName.toString.matches(RunLogDirPattern) && Files.isDirectory(path))
        .sortBy(_.getFileName.toString)

  /** A run directory's proxy audit logs: the container proxy's `proxy.log` first, then the
    * run-on-host proxies' (RunOnHostProxy.workspaceAuditLog) in name order. */
  def proxyLogsOf(runLogs: Path): Vector[Path] =
    val (container, host) = directoryEntries(runLogs)
      .filter(path => path.getFileName.toString.matches("proxy.*\\.log"))
      .sortBy(_.getFileName.toString)
      .partition(_.getFileName.toString == "proxy.log")
    container ++ host

  /** What `--egress-log` prints with no arguments: each run's proxy audit logs, oldest run first. */
  def retainedProxyLogs(logDir: Path): Vector[Path] = runLogDirs(logDir).flatMap(proxyLogsOf)

  /** The next step after a --print-ruleset answer in another format; `overridden` says `--proxy-image` chose the image,
    * which --build does not rebuild. */
  private def otherFormat(overridden: Boolean): String =
    "An image built by another launcher version prints another format. " +
      otherBuildImageStep(CommandLine.ProxyImageOption, overridden)
  private def noProfileLine(overridden: Boolean): String =
    s"error: the proxy image's --print-ruleset has no 'egress profile' line\n${otherFormat(overridden)}"
  private def noPresetField(profile: String, overridden: Boolean): String =
    s"error: the proxy image's --print-ruleset names no preset under the $profile profile\n${otherFormat(overridden)}"
  private def noSummaryCounts(overridden: Boolean): String =
    s"error: the proxy image's --print-ruleset has no '${RulesetHelper.SummaryLineHead}' line with both host counts\n" +
      otherFormat(overridden)

  /**
   * The inspected hosts in a --print-ruleset answer: the hosts of its `allow https://` lines, one line
   * per resolved scope. A `tunnel` line is never among them.
   *
   * - The host is the URL's part between the scheme and its first `/`. A host under several scopes
   *   counts as one name.
   * - The launcher learns from this list which names the leaf certificate must list. The list is the
   *   proxy image's own answer under this workspace's rules, so no second copy of any list exists to
   *   drift. A proxy image or rules of the user's choosing get a matching leaf too.
   * - An empty list means that the ruleset inspects nothing. The launcher then issues no leaf and hands
   *   the proxy no inspection material.
   * - The method refuses a resolution without its profile line, which is another launcher version's
   *   format.
   */
  def inspectedHostsOf(dryRunOutput: String, proxyImageOverridden: Boolean = false): Either[String, Vector[String]] =
    val lines = dryRunOutput.linesIterator.toVector
    if !lines.headOption.exists(_.startsWith(RulesetHelper.ProfileLineHead)) then
      Left(noProfileLine(proxyImageOverridden))
    else
      Right(allowedHostsOf(dryRunOutput, tunnel = false))

  /** The hosts the dry run's ruleset tunnels, whose traffic stays opaque: no credential is substituted there. */
  def tunnelHostsOf(dryRunOutput: String): Vector[String] = allowedHostsOf(dryRunOutput, tunnel = true)

  private def allowedHostsOf(dryRunOutput: String, tunnel: Boolean): Vector[String] =
    rulesetLinesOf(dryRunOutput).linesIterator
      .filter(line =>
        line.startsWith(RulesetHelper.AllowLineHead) && line.endsWith(" " + RulesetHelper.Grant.Tunnel) == tunnel,
      )
      .map(_.stripPrefix(RulesetHelper.AllowLineHead).takeWhile(_ != '/'))
      .toVector
      .distinct
      .sorted

  /**
   * - Without arguments, the action prints the retained host files, oldest first. The listing works
   *   after every container is gone.
   * - With arguments, the action passes them to `podman logs` on the running proxies, which shows the
   *   live view of the same lines.
   */
  def egressLog(os: Os, extra: List[String]): Nothing =
    val (_, id) = checkedWorkspace(os)
    val logDir = logStateRoot(os).resolve(id)

    if extra.isEmpty then
      val files = retainedProxyLogs(logDir)
      if files.isEmpty then
        fail("error: no proxy logs for this workspace\n" + pathLine("log", logDir, os, tint = asDirectory(_, os)))
      files.foreach: file =>
        System.err.println(pathLine("==>", file, os, separator = " "))
        Files.copy(file, System.out)
      System.out.flush()
      sys.exit(0)
    else
      requirePodman(os)
      val running = listedNames(podman, "ps", "--format", "{{.Names}}")
        .fold(err => fail(stepFailure("could not list the running containers", err)), identity)
      val proxies = running
        .filter(isRunNamed(proxyRunContainer, id))
        .toList
      if proxies.isEmpty then
        fail(
          s"""error: no running egress proxy for this workspace; each run's proxy is
             |removed when its sandbox exits. Its retained logs are files:
             |run --egress-log without arguments, or read files under:
             |${pathLine("log", logDir, os, tint = asDirectory(_, os))}""".stripMargin,
        )
      val command = List(podman, "logs") ++ extra ++ proxies
      sys.exit(if stepOk(command*) then 0 else 1)

  /** This workspace's root, which the state root must be outside of, and its id. */
  private def checkedWorkspace(os: Os): (Path, String) =
    val workspaceRoot = resolveWorkspaceRoot(os)
    requireStateRootOutside(os, workspaceRoot)
    (workspaceRoot, workspaceIdOf(workspaceRoot, os))

  /** The steps that the egress preflights share and run first: this workspace's vetted rule files, the preset
    * that the given command selects, and the Id of the proxy image to consult. The proxy image is under
    * the same version lock as a launch (proxyImageLock). The method prints the command-selection notes
    * that a launch would print. `operands` is the action's optional `[--] [command [arguments...]]`,
    * which the action accepts without launching anything. */
  private def egressPreflight(
    workspaceRoot: Path,
    profile: String,
    presets: Vector[String],
    proxyImageOption: Option[String],
    operands: List[String],
  ): (String, Vector[(String, String)], Option[String]) =
    val command = operands match
      case "--" :: rest => rest
      case rest         => rest
    val (proxyImage, proxyImageOverridden) = proxyImageChoice(proxyImageOption)

    val proxyInspected = inspectProxyImage(proxyImage)
    if !proxyInspected.ok then
      fail(
        imageInspectRefusal(Podman.podman, "egress proxy image", proxyImage, proxyInspected,
          missingImageStep(proxyImage, CommandLine.ProxyImageOption, proxyImageOverridden)),
      )
    val proxyImageId = versionLockedProxyImageId(proxyImage, proxyImageOverridden, proxyInspected.text)

    val boundaryDir = boundaryDirOf(workspaceRoot)
    boundaryDirRefusal(boundaryDir).foreach(fail(_))
    val ruleFiles = readRuleFiles(boundaryDir.resolve("egress")).fold(fail(_), identity)

    val selection = launchPresets(presets, command.headOption, profile).fold(fail(_), identity)
    if selection.isEmpty then
      noPresetLine(command.headOption, profile).foreach(line => System.err.println(s"egress: $line"))

    (proxyImageId, ruleFiles, selection)

  private def ruleFileSource(name: String): String = s"${RulesetHelper.WorkspaceRuleDirectory}/$name"

  private val NoRuleFileLine = "egress rules: no workspace rules"

  /** `--egress-check`'s line about the workspace's rule file: the file as written, on one line. */
  private def ruleFileLines(ruleFiles: Vector[(String, String)]): Vector[String] =
    if ruleFiles.isEmpty then Vector(NoRuleFileLine)
    else ruleFiles.map((name, text) => s"${ruleFileSource(name)}: ${lineSummary(text)}")

  /** `--egress-effective`'s line about the workspace's rule file, for what its list does not show: that the workspace
    * has no rules, or that the profile ignores lines of the file. The lines are read by their first words, not by
    * RulesetHelper.parseRules, which knows only this launcher's presets: a custom proxy image can have others. */
  def ruleFileNote(profile: String, ruleFiles: Vector[(String, String)]): Option[String] =
    val ignored = ruleFiles.flatMap((_, text) => text.linesIterator).exists: line =>
      !Vector("deny https://", "deny preset ").exists(line.startsWith)
    val file = RulesetHelper.WorkspaceRuleFile
    profile match
      case _ if ruleFiles.isEmpty  => Some(NoRuleFileLine)
      case RulesetHelper.DenyAll   => Some(s"$file: no line of it applies under --egress=$profile")
      case RulesetHelper.DenyUnlessSelected if ignored =>
        Some(s"$file: only its lines that deny a host or a preset apply under --egress=$profile")
      case _ => None

  /** A launch's lines about the workspace's rule file, once the dry run has answered.
    *
    * - The lines that the dry run reports as granting beyond the defaults (wideningLines) come first,
    *   tinted as a weakened boundary and grouped by host (groupedByHost).
    * - The file's other lines follow (HostCommands.ruleFileReport).
    *
    * The proxy reads one rule file (RuleFiles), so every widening line belongs to that file. */
  def launchLines(
    ruleFiles: Vector[(String, String)],
    rulesetText: String,
    color: Boolean = colorStderr,
  ): Vector[String] =
    val widens = wideningLines(rulesetText)
    ruleFiles.flatMap: (name, text) =>
      ruleFileReport(ruleFileSource(name), text.linesIterator.toVector, widens, color, groupedByHost)

  /**
   * Prints the ruleset this workspace would apply, without a session. The action uses the same
   * readRuleFiles and resolvedRuleset as a launch, under the accompanying --egress=<profile>, and adds
   * each line's sources. Data goes to stdout and context to stderr, so the effective lists pipe cleanly.
   */
  def egressEffective(
    os: Os,
    profile: String,
    presets: Vector[String],
    proxyImage: Option[String],
    operands: List[String],
    bindings: Vector[CredentialBinding] = Vector.empty,
    entries: Vector[PresetCredential] = Vector.empty,
    logins: LoginSelection = LoginSelection(Vector.empty),
  ): Nothing =
    val (workspaceRoot, _) = checkedWorkspace(os)
    val (proxyImageId, ruleFiles, selection) =
      egressPreflight(workspaceRoot, profile, presets, proxyImage, operands)

    val resolved = resolvedRuleset(podman, proxyImageId, profile, selection, ruleFiles, logins, sources = true)
    if !resolved.ok then
      fail(rulesetRefusal(resolved))
    val overridden = proxyImageChoice(proxyImage)._2
    val shown = effectiveRulesetText(resolved.out, colorStdout, overridden).fold(fail(_), identity)
    ruleFileNote(profile, ruleFiles).foreach(System.err.println)
    System.out.print(shown)
    System.out.flush()
    val inspected = inspectedHostsOf(resolved.text, overridden).fold(fail(_), identity).toSet
    checkCredentialCatalog(resolved.text, entries, overridden).fold(fail(_), identity)
    checkLoginCatalog(resolved.text, overridden).fold(fail(_), identity)
    val tunnels = tunnelHostsOf(resolved.text).toSet
    EgressCredentials.effectiveLines(bindings, inspected, tunnels).foreach(println)
    val locked = CredentialCatalog.lockedHostsOf(resolved.text)
    EgressCredentials.effectivePresetLines(entries, inspected, tunnels, locked).foreach(println)
    logins.allowed(LoginCatalog.Image)
      .flatMap((login, accounts) => LaunchMessages.allowedLoginLines(login, accounts, locked)).foreach(println)
    val reachable = dryRunLoginsOf(resolved.text, LoginCatalog.ReachableLineHead, overridden).fold(fail(_), identity)
    LaunchMessages.refusedLoginsLine(logins.withoutAccount(LoginCatalog.Image).filter(reachable.contains))
      .foreach(println)
    resolved.err.linesIterator.filter(_.startsWith("warning:")).foreach(line => System.err.println(emphasized(line)))
    sys.exit(0)

  /**
   * The dry run's output as `--egress-effective` prints it: the profile line, each ruleset line with its sources, the
   * denied hosts, and the summary's counts in the banner's words.
   *
   * - The ruleset's own lines stay out, since each line with its sources repeats one (RulesetHelper.sourceLines).
   * - A `deny defaults` line of the workspace's file comes before the ruleset lines, none of which shows it.
   * - The widening line stays out: each ruleset line names the workspace's rule file where the file gives it, the
   *   summary counts those that allow more than the defaults, and a launch prints the widening lines (launchLines).
   * - The catalogs' digests stay out: the launcher only compares them with its own.
   * - The locked line names each catalog host that the rules would lock for a selected entry, so it stays out: the
   *   preset credential lines name the hosts that the selection locks (EgressCredentials.effectivePresetLines).
   * - The login lines stay out: the refused-logins line follows from them.
   * - The comment that names a line's sources is gray (HostCommands.lookedUp), except where it names the workspace's
   *   rule file: those few lines would otherwise be lost among the defaults. The `https://` that every line has before
   *   its host is gray too.
   * - An output without the sources is refused: it would show a ruleset without its lines.
   */
  def effectiveRulesetText(
    dryRunOutput: Array[Byte], color: Boolean, proxyImageOverridden: Boolean,
  ): Either[String, String] =
    def grayed(line: String): String =
      val (rule, comment) = line.indexOf(RulesetHelper.SourceComment) match
        case -1 => (line, "")
        case at => line.splitAt(at + RulesetHelper.SourceComment.indexOf('#'))
      val shownRule = rule.split(" https://", 2) match
        case Array(verb, rest) => s"$verb ${lookedUp("https://", color)}$rest"
        case _                 => rule
      val plain = comment.isEmpty || comment.contains(RulesetHelper.WorkspaceRuleFile)
      shownRule + (if plain then comment else lookedUp(comment, color))
    val lines = String(dryRunOutput, StandardCharsets.UTF_8).linesIterator.toVector
    val (described, sources) = lines.span(_ != RulesetHelper.SourcesHead)
    val (ruleset, metadata) = described.span(line => !MetadataPrefixes.exists(line.startsWith))
    val counts = summaryCounts(metadata)
    val hosts =
      for
        inspected <- counts.get(RulesetHelper.InspectedHostsField)
        tunnel <- counts.get(RulesetHelper.TunnelHostsField)
      yield hostCounts(inspected, tunnel)
    val (clearing, allowing) = wideningLines(metadata.mkString("\n")).partition(_ == "deny defaults")
    val file = RulesetHelper.WorkspaceRuleFile
    val widening = allowing.size match
      case 0     => Vector.empty
      case 1     => Vector(s"1 line of $file allows more than the defaults")
      case count => Vector(s"$count lines of $file allow more than the defaults")
    val summary = hosts.map(shown => (shown +: widening).mkString("; "))
    val profile = ruleset.takeWhile(_.startsWith(RulesetHelper.ProfileLineHead))
    val cleared = clearing.map(line => s"$line${RulesetHelper.SourceComment}$file")
    Either.cond(
      sources.nonEmpty,
      (profile ++ cleared ++ sources.drop(1).map(grayed) ++ summary).map(_ + "\n").mkString,
      s"error: the proxy image's --print-ruleset has no '${RulesetHelper.SourcesHead}' line\n" +
        otherFormat(proxyImageOverridden),
    )

  /**
   * Reports one host's ruleset decision and current DNS resolution. A one-shot proxy container answers
   * on a per-run network built like a session's egress network. AgentEgressProxy.checkHost explains why the
   * two answers are reported apart, and why the resolver must be the one that enforcement uses.
   */
  def egressCheck(
    os: Os,
    profile: String,
    presets: Vector[String],
    proxyImage: Option[String],
    host: String,
    operands: List[String],
  ): Nothing =
    val (workspaceRoot, workspaceId) = checkedWorkspace(os)
    val (proxyImageId, ruleFiles, selection) =
      egressPreflight(workspaceRoot, profile, presets, proxyImage, operands)
    ruleFileLines(ruleFiles).foreach(System.err.println)

    val network = egressRunNetwork(workspaceId, newRunSuffix())
    createNetwork(network, internal = false)
    val checked =
      try
        run(
          (Vector(podman, "run", "--rm", "--pull=never", s"--network=$network")
            ++ rulesetEnvArgs(profile, selection, ruleFiles) ++ upstreamProxyArgs(env)
            ++ Vector(proxyImageId, AgentEgressProxy.CheckHostFlag, host))*
        )
      finally
        if !runOk(podman, "network", "rm", network) then
          System.err.println(s"note: could not remove the check network $network")

    System.out.write(checked.out)
    System.out.flush()
    if !checked.ok then fail(stepFailure("the egress check failed", checked.err))
    sys.exit(0)
