// The egress rules. This file holds:
//
// - the grammar and the launcher-owned defaults;
// - the ordered resolution that turns them into the ruleset a profile enforces;
// - the lines that print the ruleset;
// - the decisions made against the ruleset, at the CONNECT and inside an inspected tunnel.
//
// Everything here is pure: nothing reads a socket or the environment. So the launcher runs the same code for its dry
// run (--print-ruleset), and the tests resolve rulesets by the thousand.

package agentsandbox.egress

import GitHelper.*
import HTTPHelper.*
import IPAddrHelper.*

object RulesetHelper:
  /*
   * A rule is a line of the workspace's `rule` file. The ruleset is what a launch enforces: the defaults, the
   * profile and the file resolved together (resolveRuleset).
   *
   * - A line grants exactly its words, under the path it names, and nothing else on the host.
   * - The lines apply in the order written over the defaults, as in PF's and relayd's model:
   *   - an `allow` adds its grants at its path;
   *   - a `deny` takes the grants it names from every scope on the hosts it matches;
   *   - for each grant, the last applicable line decides.
   * - A `deny` names a host or a subtree, never a path. A grant by path needs one spelling that works, while a
   *   denial by path needs every spelling that reaches the tenant, and a proxy that compares literally cannot know
   *   them all (SECURITY.md, "Adding hosts, not patterns"). The restrictive ordering therefore puts a host-wide
   *   deny before the narrower allow, which fails closed.
   *
   * An allowed request can carry sandbox data: even a permitted GET carries its URL. A host gets one of two
   * treatments:
   *
   * - `tunnel`: the application traffic stays opaque after the TLS identity check;
   * - inspected: TLS is terminated, and each request is decided against the resolved scope of its longest literal
   *   match (authorizeInspectedRequest).
   *
   * SECURITY.md defines the handshake checks and the audit events for both treatments.
   *
   * The selected profile decides which lines count (resolveRuleset): the defaults, modified by the workspace's
   * file. A launch's defaults are the inspected catalog plus the selected presets' rules. The proxy prints the ruleset
   * in force at startup and logs every denial, which shows what an agent tried to reach.
   *
   * The launcher supplies the inspection material. AgentEgressProxy.loadInspection defines the standalone image's
   * requirements and refusals (SECURITY.md, "Who holds the CA key").
   */

  /** The grant words: what a line says after its URL. A method is its own word in the set, and `method=POST,PUT`
    * expands to two words. */
  object Grant:
    val Read = "read"
    val GitFetch = "git-fetch"
    val Tunnel = "tunnel"
    val Methods: Vector[String] = Vector("POST", "PUT", "PATCH", "DELETE")
    // A WebSocket handshake at the line's path, and the stream after a checked 101 (relayInspected). `websocket` is
    // the only value: cleartext HTTP/2 would turn the one request into requests that the proxy does not read.
    val WebSocket = "upgrade=websocket"
    val Forms = "read, git-fetch, method=<method>,..., upgrade=websocket, tunnel"

    def isInspected(grants: Set[String]): Boolean = grants.exists(_ != Tunnel)

    /** The words after the URL, in the grammar's order: read, git-fetch, method=…, upgrade=websocket, tunnel. */
    def spelled(grants: Set[String]): String =
      val methods = Methods.filter(grants)
      (Option.when(grants(Read))(Read).toVector
        ++ Option.when(grants(GitFetch))(GitFetch)
        ++ Option.when(methods.nonEmpty)("method=" + methods.mkString(","))
        ++ Option.when(grants(WebSocket))(WebSocket)
        ++ Option.when(grants(Tunnel))(Tunnel)).mkString(" ")

  /** What a `deny` names: an exact host, or the apex and everything under it. */
  enum HostPattern:
    case Exact(host: String)
    case Subtree(base: String)

    def matches(host: String): Boolean = this match
      case Exact(h) => host == h
      // The pattern's own dot is the label boundary: `**.foo.com` covers foo.com and api.foo.com, never barfoo.com.
      case Subtree(b) => host == b || host.endsWith("." + b)

    def spelled: String = this match
      case Exact(h)   => h
      case Subtree(b) => s"**.$b"

  enum Rule:
    case DenyDefaults
    case Allow(host: String, path: String, grants: Set[String])
    case AllowPreset(name: String)
    case Deny(pattern: HostPattern, grants: Set[String])
    case DenyPreset(name: String)

  /** One parsed line, with the file that holds it and its text as written, tokens joined by one space. The file is
    * `rule` for the workspace's file, and `defaults/…` for the launcher-owned files. */
  case class Line(file: String, text: String, rule: Rule):
    def spelled: String = s"$file: $text"

  val RuleFile = "rule"

  /** The workspace's rule directory and file, relative to the workspace root, as messages name them. */
  val WorkspaceRuleDirectory = ".ko-agent-sandbox/egress"
  val WorkspaceRuleFile = s"$WorkspaceRuleDirectory/$RuleFile"

  /** How every allow line of a URL begins, as the parser reads it and the ruleset lines print it. */
  val AllowLineHead = "allow https://"

  /** What a rule file is called where a reader need not know the proxy's own files. */
  private def originOf(file: String): String =
    if file == RuleFile then WorkspaceRuleFile
    else if file.startsWith("defaults/preset/") then s"preset ${file.stripPrefix("defaults/preset/")}"
    else "default"

  def allowLine(host: String, path: String, grants: String): String = s"$AllowLineHead$host$path $grants"

  /** The line that grants a whole host for reading: the form that a refusal or a launch message suggests for a host
    * that the rules do not allow. */
  def hostReadLine(host: String): String = allowLine(host, RulePath.Root, Grant.Read)

  /** The line that grants a clone or a fetch from every repository of a host, which `read` does not. */
  def hostGitFetchLine(host: String): String = allowLine(host, RulePath.Root, Grant.GitFetch)

  val RuleVariable = "EGRESS_RULE"

  val ProfileVariable = "EGRESS_PROFILE"
  val PresetVariable = "EGRESS_PRESET"

  /** The egress profiles, narrowest to widest. An unset EGRESS_PROFILE means deny-unless-allowed: the
    * launcher-owned defaults, where every line is inspected or names a model provider's own endpoints. So the
    * default is useful without opening the open internet. */
  val DenyAll = "deny-all"
  val DenyUnlessSelected = "deny-unless-selected"
  val DenyUnlessAllowed = "deny-unless-allowed"
  val Profiles = Vector(DenyAll, DenyUnlessSelected, DenyUnlessAllowed)
  val DefaultProfile = DenyUnlessAllowed

  val Presets: Vector[String] = Vector("anthropic", "openai", "google", "aws", "github")

  /** The presets that an EGRESS_PRESET value selects, in the value's order, each once. The value is the
    * launcher's `--egress-preset` value as written, preset names separated by commas. An unset or empty value
    * selects none.
    *
    * - Only this file defines the names, so the launcher keeps no list of presets.
    * - A name that the proxy does not define, an empty name beside a comma, or a name given twice is refused: a
    *   selection that half-parses would be a half-opened ruleset. */
  def selectedPresets(value: Option[String]): Vector[String] =
    value.filter(_.nonEmpty) match
      case None => Vector.empty
      case Some(spelled) =>
        val names = spelled.split(",", -1).toVector
        names.find(_.isEmpty).foreach: _ =>
          throw IllegalArgumentException(
            s"$PresetVariable is '$spelled'; the value is preset names separated by commas",
          )
        names.diff(names.distinct).headOption.foreach: twice =>
          throw IllegalArgumentException(s"$PresetVariable is '$spelled'; it names $twice twice")
        names.map(requirePreset(PresetVariable, _))

  // ---------------------------------------------------------------------------
  // The grammar
  // ---------------------------------------------------------------------------

  private val GrammarForms =
    "deny defaults; allow https://<host>/<path> <grant>...; allow https://<host>/ tunnel; " +
      "allow preset <name>; deny https://<host>/ [<grant>...]; deny https://**.<domain>/ [<grant>...]; " +
      "deny preset <name>"

  /**
   * A file's lines as rules, in order.
   *
   * - Blank lines vanish. Tokens split on whitespace, never on a comma: a comma stays inside its token and fails
   *   validation instead of silently making two tokens.
   * - `#` starts a comment only at the start of a line or after whitespace. Inside a token, `#` is refused: cut
   *   there, `https://host/a#b` would read as `https://host/a`, a line that allows more than it says.
   * - `deny defaults` is the first line or absent. The file reads in the order that the words imply, and a `deny`
   *   above `deny defaults` would clear only grants that the next line clears anyway.
   * - A repeated line is not refused. After an intervening line of the other action, the repeated line decides its
   *   grants, and a repeat that changes nothing is warned about like any other line (contribute, take).
   */
  def parseRules(file: String, text: String): Vector[Line] =
    val lines = tokenized(file, text).map(tokens => Line(file, tokens.mkString(" "), parseRule(file, tokens)))
    lines.zipWithIndex.foreach: (line, index) =>
      if line.rule == Rule.DenyDefaults && index > 0 then
        throw IllegalArgumentException(
          s"${line.spelled} follows another line; deny defaults is the first line or absent",
        )
    lines

  /** A rule line's words: split on whitespace, up to the first word that starts with `#`.
    * The launcher reads its rule files with the same split (EgressRules.normalizeRuleText,
    * RunOnHostPrereqs.programRuleHosts). */
  def ruleTokens(line: String): Vector[String] =
    line.split("\\s+").toVector.filter(_.nonEmpty).takeWhile(!_.startsWith("#"))

  private[egress] def tokenized(file: String, text: String): Vector[Vector[String]] =
    text.linesIterator
      .map(ruleTokens)
      .filter(_.nonEmpty)
      .map: tokens =>
        tokens.find(_.contains('#')).foreach: token =>
          throw IllegalArgumentException(
            s"$file contains '$token', a token with '#' inside it; a comment starts at the " +
              "start of a line or after whitespace, and nothing else contains '#'",
          )
        tokens
      .toVector

  private def parseRule(file: String, tokens: Vector[String]): Rule =
    val text = tokens.mkString(" ")
    def refuse(problem: String): Nothing = throw IllegalArgumentException(s"$file: '$text' $problem")

    tokens match
      case Vector("deny", "defaults")              => Rule.DenyDefaults
      case "deny" +: "defaults" +: _               => refuse("takes no word after defaults")
      case Vector("allow", "preset", name) => Rule.AllowPreset(requirePreset(file, name))
      case Vector("deny", "preset", name)  => Rule.DenyPreset(requirePreset(file, name))
      case "allow" +: url +: words if url.startsWith("https://") =>
        val (authority, path) = splitUrl(refuse, url)
        if authority.startsWith("**.") then refuse("names a pattern; an allow names an exact host")
        val host = ruleHost(refuse, authority)
        val grants = parseGrants(refuse, words)
        if grants.isEmpty then refuse(s"names no grant; an allow line says what it grants: ${Grant.Forms}")
        if grants(Grant.Tunnel) && grants.size > 1 then
          refuse("puts tunnel beside another word; a tunnel has no path and no method to grant, so tunnel is " +
            "the only word after its URL")
        if grants(Grant.Tunnel) && path != RulePath.Root then refuse("gives a tunnel a path; a tunnel's URL ends at /")
        Rule.Allow(host, path, grants)
      case "deny" +: url +: words if url.startsWith("https://") =>
        val (authority, path) = splitUrl(refuse, url)
        if path != RulePath.Root then
          refuse("denies a path; a deny names a whole host or subtree, and its URL ends at /")
        val pattern =
          if authority.startsWith("**.") then HostPattern.Subtree(ruleHost(refuse, authority.drop(3)))
          else HostPattern.Exact(ruleHost(refuse, authority))
        Rule.Deny(pattern, parseGrants(refuse, words))
      case _ => refuse(s"is not a line of the rule grammar: $GrammarForms")

  /** The URL's host part and path, with the scheme literal `https://` already seen. The refusals name what a rule
    * cannot name (a port, userinfo, a query) and a path outside canonical form (RulePath.literalPathProblem). */
  private def splitUrl(refuse: String => Nothing, url: String): (String, String) =
    val rest = url.drop("https://".length)
    val slash = rest.indexOf('/')
    if slash < 0 then refuse("has no / after its host; a path begins at /, the root being https://<host>/")
    val authority = rest.take(slash)
    val path = rest.drop(slash)
    if authority.isEmpty then refuse("names no host")
    Vector('@' -> "userinfo", ':' -> "a port", '[' -> "a bracket", ']' -> "a bracket").foreach: (ch, what) =>
      if authority.contains(ch) then refuse(s"carries $what in its host; a rule names an exact hostname on port 443")
    if path.contains('?') then refuse("has a query; a rule names a path, never a query")
    RulePath.literalPathProblem(path).foreach: problem =>
      refuse(s"has $problem in its path; a path is written in canonical form, as " +
        s"${RepositoryDocument.at("doc/egress-proxy.md")} gives it")
    (authority, path)

  private def parseGrants(refuse: String => Nothing, words: Vector[String]): Set[String] =
    if words.count(_.startsWith("method=")) > 1 then refuse("names method= twice; one word lists the methods")
    words.foldLeft(Set.empty[String]): (grants, word) =>
      val named: Vector[String] = word match
        case Grant.Read | Grant.GitFetch | Grant.WebSocket | Grant.Tunnel => Vector(word)
        case _ if word.startsWith("upgrade=") =>
          refuse(s"names the upgrade '${word.drop("upgrade=".length)}'; ${Grant.WebSocket} is the only upgrade")
        case _ if word.startsWith("method=") =>
          val methods = word.drop("method=".length).split(",", -1).toVector
          methods.foreach: method =>
            if !Grant.Methods.contains(method) then
              refuse(s"names the method '$method'; the methods are ${Grant.Methods.mkString(", ")}")
          methods.diff(methods.distinct).headOption.foreach(twice => refuse(s"names $twice twice"))
          methods
        case _ => refuse(s"has the word '$word', which is not a grant; the grants are ${Grant.Forms}")
      named.find(grants).foreach(twice => refuse(s"names $twice twice"))
      grants ++ named

  private def requirePreset(file: String, name: String): String =
    if !Presets.contains(name) then
      throw IllegalArgumentException(
        s"$file names the preset '$name', which this proxy does not define; " +
          s"the presets are ${Presets.sorted.mkString(", ")}",
      )
    name

  private def ruleHost(refuse: String => Nothing, spelled: String): String =
    val host =
      try normalizeHost(spelled)
      catch case ex: BadRequest => refuse(s"names '$spelled', which is not a hostname: ${ex.getMessage}")
    if isIpLiteral(host) then refuse(s"names the IP literal '$spelled'; a rule names a hostname")
    host

  // ---------------------------------------------------------------------------
  // The defaults
  // ---------------------------------------------------------------------------

  /**
   * The defaults are rules, so they are written as rules: resource files in the grammar, read through the parser
   * that a workspace's file goes through, with the reasoning for each host as a comment beside it.
   *
   * - `defaults/host` lists inspected hosts.
   * - `defaults/preset/<name>` supplies the rules for `allow preset <name>`. Preset rules cover
   *   model, authentication and control-plane endpoints, including GitHub's inspected login and token paths and
   *   Google's inspected account reads. SECURITY.md, "What is inside TLS", says what the proxy sees at an
   *   inspected model endpoint.
   *
   * A defaults file holds `allow https://` lines and nothing else, and the catalog holds no tunnel. The proxy refuses
   * to start on either violation rather than silently narrowing the ruleset. So the image's own --print-ruleset (the
   * launcher's dry run) reports a malformed defaults file.
   */
  private def readDefault(name: String): Vector[Line] =
    val file = s"defaults/$name"
    val lines = parseRules(file, defaultText(file))
    lines.foreach: line =>
      line.rule match
        case Rule.Allow(_, _, _) => ()
        case _ =>
          throw IllegalStateException(
            s"$file contains '${line.text}'; a defaults file holds allow https:// lines only",
          )
    lines

  /** The text of a defaults file, such as `defaults/host`, from the proxy's jar. */
  private[egress] def defaultText(file: String): String =
    val stream = getClass.getResourceAsStream(s"/$file")
    if stream == null then throw IllegalStateException(s"the defaults file $file is missing from the proxy jar")
    try String(stream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)
    finally stream.close()

  val CatalogLines: Vector[Line] =
    val lines = readDefault("host")
    lines.foreach: line =>
      line.rule match
        case Rule.Allow(host, _, grants) if grants(Grant.Tunnel) =>
          throw IllegalStateException(
            s"defaults/host makes $host a tunnel; this file accepts inspected rules only. " +
              "Remove that line from defaults/host and rebuild the proxy image. A workspace that needs the tunnel " +
              "gives the rule in its own .ko-agent-sandbox/egress/rule.",
          )
        case _ => ()
    lines

  val PresetLines: Map[String, Vector[Line]] =
    Presets.map(name => name -> readDefault(s"preset/$name")).toMap

  /** Each preset's hosts, in the order its file names them. */
  val PresetHosts: Map[String, Vector[String]] =
    PresetLines.view.mapValues(_.collect { case Line(_, _, Rule.Allow(host, _, _)) => host }.distinct).toMap

  /** The hosts that defaults/host names. */
  val CatalogHosts: Set[String] =
    CatalogLines.collect { case Line(_, _, Rule.Allow(host, _, _)) => host }.toSet

  /** The presets whose rules name the host, for a host that the catalog does not name. */
  def presetsAlone(host: String): Vector[String] =
    if CatalogHosts.contains(host) then Vector.empty else Presets.filter(PresetHosts(_).contains(host))

  private def contributionOf(line: Line, source: Source): Contribution =
    line.rule match
      case Rule.Allow(host, path, grants) => Contribution(host, path, grants, source)
      case other => throw IllegalStateException(s"${line.spelled} is not an allow line: $other")

  private def presetContributions(name: String, via: Option[Line]): Vector[Contribution] =
    PresetLines(name).map(line => contributionOf(line, Source(line, via)))

  private val DefaultContributions: Vector[Contribution] =
    CatalogLines.map(line => contributionOf(line, Source(line, None)))
      ++ Presets.flatMap(name => presetContributions(name, None))

  /** The launcher-owned defaults resolved, every preset included. deny-unless-allowed enforces these with
    * every preset selected and no workspace rule file. Every file without `deny defaults` is validated over them. */
  val DefaultHosts: Map[String, Treatment] = hostsOf(start(DefaultContributions))

  /** What a launch starts from under deny-unless-allowed: the catalog and the selected presets'
    * rules. */
  private def launchDefaults(selected: Vector[String]): Vector[Contribution] =
    CatalogLines.map(line => contributionOf(line, Source(line, None)))
      ++ selected.flatMap(name => presetContributions(name, None))

  // ---------------------------------------------------------------------------
  // Resolution
  // ---------------------------------------------------------------------------

  enum Treatment:
    /** TLS-inspected. `scopes` is the host's table of resolved states by path, and the table is cumulative: a
      * scope's grants are the union of every line whose path contains the scope.
      *
      * - A request looks up its longest literal match (authorizeInspectedRequest).
      * - A host without a root scope refuses every request outside its scopes. */
    case Inspected(scopes: Map[String, Set[String]])
    case Tunnel

  /** Keeps both the default rule and the workspace rule that included it, for diagnostics. */
  private case class Source(line: Line, via: Option[Line]):
    def spelled: String = via.fold(line.spelled)(expanded => s"${expanded.spelled} (${line.spelled})")

    def fromRule: Boolean = via.exists(_.file == RuleFile) || line.file == RuleFile

  /** One allow line's active grants at its path. A contribution that denies emptied stays in the state as the
    * boundary that its path opened: a line is a boundary as well as a grant. `step` is the file line's place in the
    * order (State.steps), and 0 for the defaults. */
  private case class Contribution(
    host: String,
    path: String,
    grants: Set[String],
    source: Source,
    step: Int = 0,
    denials: Vector[Denial] = Vector.empty,
  ):
    def active: Boolean = grants.nonEmpty

  /** The grants that a `deny` line took from a contribution. */
  private case class Denial(step: Int, line: Line, taken: Set[String])

  /** `steps` counts the file's lines that the state has applied. */
  private case class State(
    contributions: Vector[Contribution] = Vector.empty,
    patterns: Vector[(HostPattern, Line)] = Vector.empty,
    warnings: Vector[String] = Vector.empty,
    steps: Int = 0,
  ):
    def active: Vector[Contribution] = contributions.filter(_.active)

    def touched: Set[String] = contributions.map(_.host).toSet

    /** The `deny` lines that took a grant of the host, in their order. */
    def removals(host: String): Vector[Line] =
      contributions.filter(_.host == host).flatMap(_.denials).sortBy(_.step).distinctBy(_.step).map(_.line)

    /** The resolved grants at `path` on `host` in the current state: what a line there adds to. */
    def enclosing(host: String, path: String): Set[String] =
      active.filter(c => c.host == host && RulePath.contains(c.path, path)).flatMap(_.grants).toSet

  private def start(contributions: Vector[Contribution]): State =
    contributions.foldLeft(State())((state, contribution) => contribute(state, contribution, check = false))

  /**
   * An allow line's step. A host has one treatment, checked at each line.
   *
   * - The step refuses an inspected grant added to a host that holds `tunnel`, and `tunnel` added to a host that
   *   holds an inspected grant. The refusal gives the deny line to write first.
   * - With `check`, the step warns about a workspace line that grants nothing its enclosing scope lacks: a
   *   redundant grant whose path still defines a boundary.
   *   - No warning comes when a defaults line at the same path already grants the same words. That restatement is
   *     how a file stays valid as the image adopts its hosts.
   */
  private def contribute(state: State, contribution: Contribution, check: Boolean): State =
    import contribution.{grants, host, path, source}
    val activeOnHost = state.active.filter(_.host == host)
    val tunnels = activeOnHost.filter(_.grants(Grant.Tunnel))
    val inspected = activeOnHost.filter(c => Grant.isInspected(c.grants))
    if grants(Grant.Tunnel) && inspected.nonEmpty then
      throw IllegalArgumentException(
        s"${source.spelled} makes $host a tunnel while it holds ${inspected.map(_.source.spelled).mkString("; ")}; " +
          s"a host has one treatment: deny https://$host/ first, or drop the line",
      )
    if Grant.isInspected(grants) && tunnels.nonEmpty then
      throw IllegalArgumentException(
        s"${source.spelled} inspects $host while it is a tunnel (${tunnels.map(_.source.spelled).mkString("; ")}); " +
          s"a host has one treatment: deny https://$host/ tunnel first, or drop the line",
      )
    val warning =
      if !check || !grants.subsetOf(state.enclosing(host, path)) then None
      else
        val restated = activeOnHost.exists(c => c.path == path && !c.source.fromRule && grants.subsetOf(c.grants))
        Option.when(!restated)(
          s"${source.spelled} grants nothing its enclosing scope lacks at its position; to narrow, take the " +
            s"grants first: deny https://$host/ ${Grant.spelled(grants)}, then this line",
        )
    state.copy(
      contributions = state.contributions :+ contribution.copy(step = state.steps),
      warnings = state.warnings ++ warning,
    )

  /** A URL deny's step: the grants it names, or every grant, are taken from each contribution on the hosts it
    * matches, whichever line gave them. A whole-host or `read` deny is also kept as a pattern, so that the refusal
    * of a host beneath the pattern can name the deny (Sources.denialOf). */
  private def take(state: State, pattern: HostPattern, grants: Set[String], line: Line): State =
    val contributions = state.contributions.map: contribution =>
      val left = if grants.isEmpty then Set.empty[String] else contribution.grants -- grants
      if contribution.active && pattern.matches(contribution.host) && left != contribution.grants then
        val denial = Denial(state.steps, line, contribution.grants -- left)
        contribution.copy(grants = left, denials = contribution.denials :+ denial)
      else contribution
    val warning = Option.when(contributions == state.contributions)(s"${line.spelled} matches nothing at its position")
    val patterns =
      if grants.isEmpty || grants(Grant.Read) then state.patterns :+ (pattern -> line) else state.patterns
    State(contributions, patterns, state.warnings ++ warning, state.steps)

  /** A preset denial removes earlier grants on its hosts regardless of which line supplied them. The expanded
    * denials and any no-op warning are attributed to the single preset line. */
  private def takePreset(state: State, name: String, line: Line): State =
    val hosts = PresetHosts(name)
    val denied = hosts.foldLeft(state): (current, host) =>
      take(current, HostPattern.Exact(host), Set.empty, line)
    val warning = Option.when(!state.active.exists(contribution => hosts.contains(contribution.host)))(
      s"${line.spelled} matches nothing at its position",
    )
    denied.copy(warnings = state.warnings ++ warning)

  private def step(before: State, line: Line, consult: Rule => Boolean, check: Boolean): State =
    if !consult(line.rule) then before
    else
      val state = before.copy(steps = before.steps + 1)
      line.rule match
        case Rule.DenyDefaults => state
        case Rule.Allow(host, path, grants) =>
          contribute(state, Contribution(host, path, grants, Source(line, None)), check)
        case Rule.AllowPreset(name) =>
          presetContributions(name, Some(line))
            .filter(c => consult(Rule.Allow(c.host, c.path, c.grants)))
            .foldLeft(state)((current, c) => contribute(current, c, check))
        case Rule.Deny(pattern, grants) => take(state, pattern, grants, line)
        case Rule.DenyPreset(name)      => takePreset(state, name, line)

  /** The host map that a state resolves to.
    *
    * - A host that holds `tunnel` is opaque.
    * - Otherwise, the host has one scope per path that any of its lines opened, boundaries of emptied lines
    *   included. Each scope holds the union of the active lines that contain it.
    * - A scope that holds nothing is dropped. Its enclosing scope is empty too, so every request under it is refused
    *   with or without the boundary.
    * - A host with no active line is not in the map: the whole host is denied.
    *
    * This table compiles the ordered lines, like PF's skip steps. The longest match that a request looks up selects
    * a state that the order already settled, never a precedence among lines. A change here must keep
    * HostileInputTest's plain ordered evaluator agreeing with this table (doc/design.md, "No richer rule format"). */
  private def hostsOf(state: State): Map[String, Treatment] =
    val active = state.active
    active.groupBy(_.host).map: (host, held) =>
      if held.exists(_.grants(Grant.Tunnel)) then host -> Treatment.Tunnel
      else
        val paths = state.contributions.filter(_.host == host).map(_.path).distinct
        val scopes = paths
          .map(path => path -> held.filter(c => RulePath.contains(c.path, path)).flatMap(_.grants).toSet)
          .filter((_, grants) => grants.nonEmpty)
        host -> Treatment.Inspected(scopes.toMap)

  /**
   * The ruleset in force: everything that enforcement reads, and everything that the digest covers.
   *
   * - Equality of this structure is what "one ruleset" means. Two files that resolve to it print one digest and the
   *   same lines.
   * - The same file under two profiles never resolves to one ruleset, because the profile is part of the
   *   structure. So are the selected presets, under the two profiles where they change authority:
   *   deny-unless-selected and deny-unless-allowed.
   * - The host map embodies every denial, and the structure keeps no denial of its own.
   */
  case class Ruleset(
    profile: String,
    presets: Option[String],
    hosts: Map[String, Treatment],
  ):
    val inspectedScopes: Map[String, Map[String, Set[String]]] =
      hosts.collect { case (host, Treatment.Inspected(scopes)) => host -> scopes }
    val tunnelHosts: Set[String] =
      hosts.collect { case (host, Treatment.Tunnel) => host }.toSet
    val inspected: Set[String] = inspectedScopes.keySet

    /** Whether a CONNECT to `host` is allowed: the host is on the map, whatever pattern covers it. An inspected
      * host that survives beneath a denied subtree is exactly what the map records. */
    def allows(host: String): Boolean = hosts.contains(host)

    /** An allowed inspected host's scopes. */
    def scopesOf(host: String): Map[String, Set[String]] = inspectedScopes.getOrElse(host, Map.empty)

  /** What a line of a file did to a host's grants. `origin` is the file (originOf). */
  enum SourceAction:
    /** `preset` is the name where the file's line is `allow preset <name>`. */
    case Allows(origin: String, preset: Option[String])

    /** `what` follows `deny`: the grant words that the line took or names, or the subtree or the preset that it
      * names. */
    case Denies(origin: String, what: String)

    def spelled: String = this match
      case Allows(origin, preset) => s"$origin allow${preset.fold("")(name => s" preset $name")}"
      case Denies(origin, what)   => s"$origin deny $what".stripTrailing

  /** Where a resolved scope's grants come from: what the lines did at its own path, in their order, and the grants that
    * only lines at shorter paths supply, by the longest such path. A path has a scope because a line names it, even
    * where every grant of that line is denied. */
  case class ScopeSources(own: Vector[SourceAction], inherited: Vector[(String, Set[String])])

  /** A host that a `deny` line leaves without a grant, and what the lines did to it. */
  case class DeniedHost(host: String, actions: Vector[SourceAction])

  /**
   * Kept beside the ruleset, never in it: what the structure's equality must not depend on.
   *
   * - `scopes` has one entry per inspected scope.
   * - `patterns` has one entry per whole-host or `read` deny and per host that a deny emptied, under every profile but
   *   deny-all, which applies no line. So a refusal can say `host denied (<line>)` where a file line matched the host.
   * - `denied` has one entry per host that `patterns` names and the ruleset does not allow, in the hosts' order.
   * - `widening` holds the workspace lines that grant beyond the defaults, for the summary line's count and the
   *   widening line. Such a line is `deny defaults`, or names a host that the launch's defaults lack,
   *   a grant that they lack at the line's path, or a preset that the launch did not select.
   */
  case class Sources(
    scopes: Map[(String, String), ScopeSources],
    patterns: Vector[(HostPattern, Vector[String])],
    denied: Vector[DeniedHost],
    widening: Vector[Line],
  ):
    /** Whether a `deny defaults` line cleared the launch's defaults: only deny-unless-allowed applies the line. */
    def clearsDefaults: Boolean = widening.exists(_.rule == Rule.DenyDefaults)

    /** The lines behind a host's denial, or none where the structure keeps no denial of it. */
    def denialOf(host: String): Option[Vector[String]] =
      val matched = patterns.collect { case (pattern, sources) if pattern.matches(host) => sources }.flatten.distinct
      Option.when(matched.nonEmpty)(matched)

  case class ResolvedEgress(
    ruleset: Ruleset,
    sources: Sources,
    warnings: Vector[String],
  ):
    export ruleset.{allows, hosts, inspected, inspectedScopes, profile, presets, scopesOf, tunnelHosts}

    /** The settings of a session that enforces this ruleset. */
    def sessionSettings: RuleSettings =
      RuleSettings.Session(profile, selectedPresets(presets), sources.clearsDefaults)

  /**
   * The variables resolved to the ruleset in force.
   *
   * Every profile runs the same fold, from its own start and consulting its own lines:
   *
   *   deny-all             = nothing
   *   deny-unless-selected = the selected presets' lines (selectedPresets) — then the file's
   *                          deny lines
   *   deny-unless-allowed  = the catalog and the selected presets' lines — none after
   *                          `deny defaults` — then every line
   *
   * The refusals and warnings about a line's position come from one further fold: every line over the whole defaults,
   * every preset included, or over nothing when the file starts with `deny defaults`. So a file that is valid under
   * one profile and selection is valid under every one.
   *
   * The internal-network denials of the security model are not rules here. The denials are IPAddrHelper's
   * address vetting, applied to every resolved destination at connection time, so no rule file can turn them off.
   *
   * The resolution fails closed on every ambiguity:
   *
   * - an unknown profile, preset, word or line form;
   * - a line outside canonical form;
   * - a resolved host that holds `tunnel` beside an inspected grant;
   * - a `tunnel` line for a host that the defaults inspect, without `deny defaults`.
   *
   * The resolution warns at every launch, under every profile, about:
   *
   * - a `deny` that matches nothing at its position, since a misspelled deny must not fail silently;
   * - a redundant grant;
   * - a line whose every grant a later line takes back;
   * - a selected preset's host that the resolved ruleset does not allow.
   *
   * An empty ruleset is valid and reported as such. deny-all resolves empty by design, as does deny-unless-selected
   * with no preset selected. deny-unless-allowed with no preset selected is only the catalog.
   */
  def resolveRuleset(
    profileValue: Option[String],
    presetValue: Option[String],
    ruleText: Option[String],
  ): ResolvedEgress =
    val profile = profileValue.getOrElse(DefaultProfile)
    if !Profiles.contains(profile) then
      throw IllegalArgumentException(s"$ProfileVariable is '$profile'; the profiles are ${Profiles.mkString(", ")}")
    val selected = selectedPresets(presetValue)
    val presets = Option.when(selected.nonEmpty)(selected.mkString(","))

    val lines = parseRules(RuleFile, ruleText.getOrElse(""))
    val clearsDefaults = lines.headOption.exists(_.rule == Rule.DenyDefaults)

    // The check for widening to a tunnel is global: it reads the defaults, not the file's state. An opaque tunnel
    // ends inspection and the audit record for a host that every workspace has.
    lines.foreach: line =>
      line.rule match
        case Rule.Allow(host, _, grants)
            if grants(Grant.Tunnel) && !clearsDefaults && DefaultHosts.get(host).exists(_ != Treatment.Tunnel) =>
          throw IllegalArgumentException(
            s"${line.spelled} makes $host an opaque tunnel, which the defaults inspect; to tunnel it, start the " +
              "rule file with deny defaults and list every host the workspace needs after it",
          )
        case _ => ()

    val validated = lines.foldLeft(start(if clearsDefaults then Vector.empty else DefaultContributions)):
      (state, line) => step(state, line, _ => true, check = true)
    // Per file line, by reference: a repeated line is its own line, and a preset line's expanded
    // contributions all name it.
    val takenBack = lines.flatMap: line =>
      val own = validated.contributions.filter(c => c.source.via.getOrElse(c.source.line) eq line)
      Option.when(own.nonEmpty && own.forall(!_.active))(
        s"${line.spelled} grants nothing: every grant it names is taken back by a later line",
      )

    def isDeny(rule: Rule): Boolean = rule match
      case Rule.Deny(_, _) | Rule.DenyPreset(_) => true
      case _                                      => false

    val starting = if clearsDefaults then Vector.empty else launchDefaults(selected)
    val (initial, consult) = profile match
      case DenyAll            => (Vector.empty[Contribution], (_: Rule) => false)
      case DenyUnlessSelected => (selected.flatMap(presetContributions(_, None)), isDeny)
      case DenyUnlessAllowed  => (starting, (_: Rule) => true)
    val enforced =
      if profile == DenyAll then State()
      else lines.foldLeft(start(initial))((state, line) => step(state, line, consult, check = false))

    val hosts = hostsOf(enforced)

    val emptied = (enforced.touched -- hosts.keySet).toVector.sorted
    val patterns: Vector[(HostPattern, Vector[String])] =
      (enforced.patterns.map((pattern, line) => pattern -> Vector(line.spelled))
        ++ emptied.map: host =>
          HostPattern.Exact(host) -> enforced.removals(host).map(_.spelled))
        .groupMapReduce(_(0))(_(1))(_ ++ _)
        .toVector
        .map((pattern, sources) => pattern -> sources.distinct)
        .sortBy(_(0).spelled)

    val ruleset = Ruleset(profile, Option.when(profile != DenyAll)(presets).flatten, hosts)

    // The lines' order decides (step), so an allow after a deny shows after it. Of equal actions in a row, one shows.
    def actionsOf(contributions: Vector[Contribution], denied: Denial => String): Vector[SourceAction] =
      val allows = contributions.map: contribution =>
        val source = contribution.source
        val preset = source.via.map(_.rule).collect { case Rule.AllowPreset(name) => name }
        contribution.step -> SourceAction.Allows(originOf(source.via.getOrElse(source.line).file), preset)
      val denies = contributions.flatMap(_.denials).groupBy(_.step).toVector.map: (step, denials) =>
        val whole = denials.head.copy(taken = denials.flatMap(_.taken).toSet)
        step -> SourceAction.Denies(originOf(whole.line.file), denied(whole))
      (allows ++ denies).sortBy(_(0)).map(_(1)).foldLeft(Vector.empty[SourceAction]): (shown, action) =>
        if shown.lastOption.contains(action) then shown else shown :+ action

    def namedBy(line: Line): String = line.rule match
      case Rule.Deny(HostPattern.Exact(_), grants) => Grant.spelled(grants)
      case _                                       => line.text.stripPrefix("deny ")

    val denied = patterns.collect { case (HostPattern.Exact(host), _) if !hosts.contains(host) => host }.map: host =>
      val actions = actionsOf(enforced.contributions.filter(_.host == host), denial => namedBy(denial.line))
      // A line that denies a host which no line allowed took nothing.
      val named = enforced.patterns.collect { case (HostPattern.Exact(`host`), line) => line }
        .map(line => SourceAction.Denies(originOf(line.file), namedBy(line)))
      DeniedHost(host, if actions.isEmpty then named.distinct else actions)

    val scopes = hosts.toVector.flatMap: (host, treatment) =>
      val own = enforced.contributions.filter(_.host == host)
      val paths = treatment match
        case Treatment.Tunnel            => Vector(RulePath.Root)
        case Treatment.Inspected(scopes) => scopes.keys.toVector
      paths.map: path =>
        val (atPath, above) = own.filter(c => RulePath.contains(c.path, path)).partition(_.path == path)
        val actions = actionsOf(atPath, denial => Grant.spelled(denial.taken))
        val inherited = (above.flatMap(_.grants).toSet -- atPath.flatMap(_.grants)).groupBy: grant =>
          above.filter(_.grants(grant)).map(_.path).maxBy(_.length)
        (host, path) -> ScopeSources(actions, inherited.toVector.sortBy((from, _) => -from.length))

    // Widening is measured against what this launch starts from, not the whole defaults. A preset that the launch
    // did not select is a new recipient for this session, however familiar its host.
    val launchHosts = hostsOf(start(launchDefaults(selected)))
    val widening =
      if profile != DenyUnlessAllowed then Vector.empty
      else
        lines.filter: line =>
          line.rule match
            case Rule.DenyDefaults => true
            case Rule.AllowPreset(name) => !selected.contains(name)
            case Rule.Allow(host, path, grants) =>
              launchHosts.get(host) match
                case None                   => true
                case Some(Treatment.Tunnel) => false
                case Some(Treatment.Inspected(scopes)) =>
                  // Scopes are cumulative, so a grant held at the line's path is held under all of it.
                  val held = RulePath.longestMatch(scopes.keys, path).fold(Set.empty[String])(scopes)
                  !grants.subsetOf(held)
            case _ => false

    val reachability =
      selected.flatMap: name =>
        val unreachable = PresetHosts(name).sorted.filterNot(hosts.contains)
        Option.when(unreachable.nonEmpty)(
          s"the selected preset '$name' is not fully reachable under $profile: " +
            unreachable.mkString(" "),
        )

    ResolvedEgress(
      ruleset,
      Sources(scopes.toMap, patterns, denied, widening),
      validated.warnings ++ takenBack ++ reachability,
    )

  // ---------------------------------------------------------------------------
  // Output
  // ---------------------------------------------------------------------------

  /** One host's treatment as rule lines, one per scope: the form --check-host and the ruleset lines share. */
  def ruleLines(host: String, treatment: Treatment): Vector[String] = scopeLines(host, treatment).map(_(1))

  /** ruleLines, each with its scope's path. */
  private def scopeLines(host: String, treatment: Treatment): Vector[(String, String)] = treatment match
    case Treatment.Tunnel => Vector(RulePath.Root -> allowLine(host, RulePath.Root, Grant.Tunnel))
    case Treatment.Inspected(scopes) =>
      scopes.toVector.sortBy(_(0)).map((path, grants) => path -> allowLine(host, path, Grant.spelled(grants)))

  /**
   * The ruleset, one line each, in the rule grammar, so a reader learns one grammar.
   *
   * - The lines are the deterministic serialization of Ruleset. The digest names the lines, --print-ruleset
   *   prints them, and serve() logs them identically. The launcher reads the leaf's names off the lines and exports
   *   the lines in KO_AGENT_SANDBOX_EGRESS_RULESET.
   * - The lines are a serialization, not a rule file: no `deny defaults` header, no promise to re-parse to the same
   *   lines, and nothing reads them as input.
   * - The profile line comes first, since the grammar cannot say "only this preset's default rules". One
   *   allow line per resolved scope follows, with its whole grant set, hosts and paths sorted.
   */
  def rulesetLines(resolved: ResolvedEgress): Vector[String] =
    val profileLine = resolved.profile match
      case DenyAll => s"$ProfileLineHead$DenyAll"
      case other   => s"$ProfileLineHead$other; $PresetLabel${resolved.presets.getOrElse("none")}"
    profileLine +: resolved.hosts.toVector.sortBy(_(0)).flatMap(ruleLines)

  /** The fixed text the launcher matches in what rulesetLines and metadataLines print
    * (EgressRules): each line's start, and the preset's label inside the profile line. */
  val ProfileLineHead = "egress profile: "
  val PresetLabel = "egress presets: "
  val SummaryLineHead = "ruleset summary:"
  val InspectedHostsField = "inspected hosts"
  val TunnelHostsField = "tunnel hosts"
  val WideningLineHead = "widening lines ("

  /** The lines after the ruleset lines, outside the digest. They describe the ruleset's size and how the file
    * arrived at it, not the ruleset itself. The launcher splits the dry run's text at the first of these lines
    * (EgressRules.MetadataPrefixes). */
  def metadataLines(resolved: ResolvedEgress): Vector[String] =
    val summary =
      s"$SummaryLineHead ${resolved.inspected.size} $InspectedHostsField; " +
        s"${resolved.tunnelHosts.size} $TunnelHostsField; " +
        s"${resolved.sources.widening.size} widening lines"
    summary +: wideningLine(resolved).toVector

  /** The workspace lines that grant beyond the defaults (Sources.widening). The entries are lines, so `; `
    * separates them. */
  def wideningLine(resolved: ResolvedEgress): Option[String] =
    val widening = resolved.sources.widening
    Option.when(widening.nonEmpty)(s"$WideningLineHead${widening.size}): " + widening.map(_.text).mkString("; "))

  /** The line before the sources. The launcher splits the dry run's text there (EgressRules.effectiveRulesetText). */
  val SourcesHead = "sources:"

  /** Between a line and the comment that names its sources. The launcher grays the comment
    * (EgressRules.effectiveRulesetText). */
  val SourceComment = "  # "

  /**
   * Each ruleset line with its sources, then one `deny` line per host that the file's lines denied. The ruleset
   * itself has no line for such a host. `--print-ruleset --sources` prints these lines after the ruleset's own, and
   * `--egress-effective`, which runs that command, shows them in place of the ruleset's own.
   *
   * - The sources follow the line as a comment of the rule grammar: `# default`, `# preset anthropic`, or the
   *   workspace's rule file.
   * - Where a `deny` line took a grant, or the file allows a preset, each file says what it does, in order:
   *   `# default allow, .ko-agent-sandbox/egress/rule deny git-fetch`.
   * - `read inherited from /` names a grant that only a line at a shorter path of the host gives. That path has a line
   *   of its own here, with its sources.
   */
  def sourceLines(resolved: ResolvedEgress): Vector[String] =
    def said(actions: Vector[SourceAction]): String =
      val shortened = actions.collect { case SourceAction.Allows(origin, None) => origin case other => other.spelled }
      val denied = actions.exists { case _: SourceAction.Denies => true case _ => false }
      if denied then actions.map(_.spelled).mkString(", ") else shortened.distinct.mkString(", ")
    val allowLines = resolved.hosts.toVector.sortBy(_(0)).flatMap: (host, treatment) =>
      scopeLines(host, treatment).map: (path, line) =>
        val scope = resolved.sources.scopes((host, path))
        val inherited = scope.inherited.map((from, grants) => s"${Grant.spelled(grants)} inherited from $from")
        s"$line$SourceComment${(said(scope.own) +: inherited).mkString("; ")}"
    val denyLines = resolved.sources.denied.map: denied =>
      s"deny https://${denied.host}${RulePath.Root}$SourceComment${said(denied.actions)}"
    Vector(SourcesHead) ++ allowLines ++ denyLines

  // ---------------------------------------------------------------------------
  // Enforcement
  // ---------------------------------------------------------------------------

  /** Codex's Responses WebSocket. Codex 0.169.0 tries a refused handshake seven times over about seven seconds
    * before it falls back to HTTPS, and falls back at once on a 426 (codex-rs/core/src/client.rs,
    * `StatusCode::UPGRADE_REQUIRED`).
    *
    * - The host and path name the handshake, since they are Codex's own and stayed the same across releases. Codex's
    *   User-Agent does not: it differs by entry point and release (`codex_exec/`, `codex-tui/`, `codex_cli_rs/` in
    *   the measured logs). `/v1/responses` on api.openai.com keeps the 403, since other OpenAI clients use it.
    * - The 426 carries no `Upgrade` field, which RFC 9110 requires, because the proxy accepts no protocol here.
    * - doc/design.md, "WebSocket only at a path that a line names", records the exception and when it ends. */
  def answersUpgradeRequired(host: String, path: String): Boolean =
    host == "chatgpt.com" && path == "/backend-api/codex/responses"

  /**
   * The one check that every inspected request must pass.
   *
   * The check classifies the request once, into what it is: a read, fetch discovery, upload-pack, push discovery,
   * or a request that uses another method. The check vets the path for the boundary it falls in, and decides the
   * classification once against the resolved scope of the path's longest literal match:
   *
   * - GET and HEAD fall under `read`, bodyless.
   * - A WebSocket handshake falls only under `upgrade=websocket`: a `GET` with one `Upgrade: websocket` and one
   *   `Sec-WebSocket-Key`, its path in canonical form under every line. Any other `Upgrade` is refused.
   * - Fetch discovery and upload-pack fall under `git-fetch` (GitHelper.isUploadPack), so a clone that could not
   *   transfer fails at its first request.
   * - Push discovery falls under a `POST` grant, where the push is the workspace's own grant.
   * - Other requests fall under their method grants. Those requests' paths are refused for spellings that a
   *   forge decodes first (RulePath.requireUnambiguousPath).
   *
   * The path's spelling:
   *
   * - Where the longest match is a line other than the root, the request is first refused, on every method, for
   *   any spelling that RulePath.literalPathProblem names. Under such a line, the path decides grants that the root
   *   does not give.
   * - Under the root, a read may carry `%`, since the read gains nothing by any decoding. Without this
   *   exception, npm could not read `/@scope%2fname`.
   * - A path in no scope is refused.
   *
   * Receive-pack transfer, the LFS batch endpoint and GraphQL stay refused where no line grants their method
   * (SECURITY.md, "Reading without being able to write").
   */
  def authorizeInspectedRequest(
    host: String,
    head: HttpRequestHead,
    scopes: Map[String, Set[String]],
    // Which hosts this session allows. The check consults the set only where a refusal's advice would name
    // another host (RefusalAdvice.forRefusedPost); the default allows none.
    allowed: String => Boolean = _ => false,
    // Read only for a refusal's step. The default is a session's proxy under the default profile.
    rules: RuleSettings = RuleSettings.Session(DefaultProfile, Vector.empty, clearsDefaults = false),
  ): Unit =
    if !head.target.startsWith("/") then
      throw Refusal("only origin-form request targets are allowed", RefusalAdvice.originForm)

    // A second header of either name is ambiguous, as a second framing header is: refused, not resolved.
    val webSocket = head.values("Upgrade") match
      case Vector()                                                                      => false
      case Vector(value) if value.equalsIgnoreCase("websocket") && head.method == "GET" => true
      case Vector(_) => throw Refusal("HTTP Upgrade is not allowed", RefusalAdvice.upgrade)
      case _         => throw BadRequest("duplicate Upgrade header")
    if webSocket && head.values("Sec-WebSocket-Key").size != 1 then
      throw BadRequest("a WebSocket handshake carries one Sec-WebSocket-Key")

    head.values("Host") match
      case Vector(value) =>
        val declared = normalizeHostHeader(value)

        if declared != host then
          throw Refusal(s"Host header $declared", RefusalAdvice.hostHeader)

      case Vector() => throw BadRequest("missing Host header")
      case _        => throw BadRequest("duplicate Host header")

    head.bodyFraming // throws when ambiguous

    val path = head.path
    val matched = RulePath.longestMatch(scopes.keys, path)
    val grants = matched match
      case Some(scope) => scopes(scope)
      case None        => throw Refusal("path under no line", RefusalAdvice.pathOutside(scopes.keySet))
    if matched.get != RulePath.Root then RulePath.requireLiteralPath(path)

    head.method match
      case "GET" | "HEAD" =>
        // A body on a read method would be an unbounded, unlogged client-to-server channel.
        if head.bodyFraming != BodyFraming.Empty then
          throw Refusal("request body framing header", RefusalAdvice.bodyFramingHeader)

        if webSocket then
          RulePath.requireLiteralPath(path)
          if !grants(Grant.WebSocket) then
            throw Refusal(
              s"${Grant.WebSocket} not granted",
              RefusalAdvice.webSocketNotGranted(host, path, rules),
              upgradeRequired = answersUpgradeRequired(host, path),
            )
        else if isReceivePackDiscovery(head) then
          if !grants("POST") then throw Refusal("git push ref discovery", RefusalAdvice.gitPush)
        else if isUploadPackDiscovery(head) then
          if !grants(Grant.GitFetch) then throw Refusal("git fetch ref discovery", RefusalAdvice.gitFetch)
        else if !grants(Grant.Read) then
          throw Refusal("read not granted", RefusalAdvice.noRead)

      case method if Grant.Methods.contains(method) =>
        RulePath.requireUnambiguousPath(path)

        val opened = grants(method) || (method == "POST" && grants(Grant.GitFetch) && isUploadPack(path))
        if !opened then
          throw Refusal(
            s"$method not granted",
            if method == "POST" then RefusalAdvice.forRefusedPost(host, path, allowed)
            else RefusalAdvice.methodNotGranted,
          )

      case method =>
        throw Refusal(s"$method not granted", RefusalAdvice.methodNotGranted)

  /*
   * The IP-literal refusal is defence in depth: the map cannot contain an IP literal, and resolvePublic refuses
   * private answers. `Ruleset.allows` makes the decision.
   * The refusal's reason is presentation: `host denied (<line>)` from the sources where a file line matched the host,
   * and `host not allowed` otherwise.
   */
  def authorizeRequest(
    request: ConnectRequest,
    resolved: ResolvedEgress,
    rules: RuleSettings,
  ): String =
    if request.port != 443 then
      throw Refusal(s"port ${request.port}", RefusalAdvice.port)

    val host = normalizeHost(request.host)

    if isIpLiteral(host) then
      throw Refusal("IP-literal target", RefusalAdvice.ipLiteral)

    if !resolved.allows(host) then
      resolved.sources.denialOf(host) match
        case Some(sources) =>
          throw Refusal(s"host denied (${sources.mkString("; ")})", RefusalAdvice.hostDenied)
        case None =>
          throw Refusal("host not allowed", RefusalAdvice.hostNotAllowed(host, rules))

    host
