// What a launch tells the user and the agent about the session's options: the stderr lines that show which boundary
// the options weaken, and the section that the launch appends to the image's agent instructions.

package agentsandbox.launcher

import agentsandbox.egress.{
  AccountLabel, AllowedAccount, CredentialBinding, Login, LoginCatalog, LoginSelection, LoginSetting, PresetCredential,
  ReportedLogin, RulesetHelper,
}

import HostCommands.*

/** Each grant's line tints its label and what the option grants (HostCommands.weakened). Each line takes `source`,
  * which is what the line adds when the options file supplied the option (OptionsInForce.from). */
object LaunchMessages:

  /** The launch's host-command lines:
    * - the chosen programs, which have authority that a container session does not otherwise have, so the line shows a
    *   weakened boundary's grant (HostCommands.weakened);
    * - what running the programs on the host costs the user, in gray: the orange line above is the warning, and this
    *   line gives its details;
    * - under `--workspace=read-only`, an extra line under the same label. The boundary is weaker than the option
    *   says: a host command writes the workspace as its program does, while the session's own writes are refused
    *   (SECURITY.md, "Run on host"). */
  def runOnHostLines(
    runOnHost: Seq[String],
    workspaceMode: String,
    source: String = "",
    color: Boolean = colorStderr,
  ): Vector[String] =
    val programs = weakened(s"run-on-host: ${runOnHost.mkString(", ")}", color) + source
    val displaced = runOnHost.collect:
      case "sbt" => "sbt server"
      case "mill" => "mill daemon"
    val shutdown = Option.when(displaced.nonEmpty)(
      "  " + lookedUp(s"stops your own ${displaced.mkString(" or ")} in each build it runs", color),
    )
    val readOnly = Option.when(workspaceMode == "read-only")(
      weakened("run-on-host:", color) +
        " --workspace=read-only refuses the session's own writes, not a host command's: " +
        "a build writes the workspace as its program does",
    )
    Vector(programs) ++ shutdown ++ readOnly

  /** A line under the run-on-host line for each program whose terminal client in the workspace root's build would run
    * on the agent's server or daemon there (RunOnHostSandbox.rootTerminalClients). */
  def runOnHostTerminalClientLines(
    clients: Vector[(RunOnHostPrereqs.Program, Option[String])],
    color: Boolean = colorStderr,
  ): Vector[String] =
    clients.map: (program, version) =>
      val (client, runtime, since) = program match
        case RunOnHostPrereqs.Program.Mill => ("./mill", "daemon", RunOnHostPrereqs.MillClientEndsDaemonSince)
        case _                             => ("sbt", "server", RunOnHostPrereqs.SbtClientRestartsServerSince)
      // The workspace wrote the version, so a version that cannot be read is not repeated, and one that can is shown
      // through `shown`.
      val because = version.filter(RunOnHostPrereqs.releasedBefore(_, since).isDefined) match
        case Some(v) => s"its ${program.name} ${shown(v)} comes before ${since.toList.mkString(".")}"
        case None =>
          program match
            case RunOnHostPrereqs.Program.Mill => "its Mill version cannot be read"
            case _ => "its `project/build.properties` holds no `sbt.version` that can be read"
      "  " + lookedUp(
        s"your terminal's $client in the workspace root can run on the agent's ${program.name} $runtime while it " +
          s"lives: $because",
        color,
      )

  /** What the workspace line says after the root: the workspace mode, and on Windows the mount path. The mount
    * path is not the root's spelling but the /mnt/<drive> spelling that the agent will print. Each part takes the
    * shade of its source (`sourceOf`, OptionsInForce.workspacePartSource), except `git-write`, which is red whichever
    * source gave it: with it, a session can make the host's git run its commands (SECURITY.md, "The host's git
    * executing what the sandbox wrote"). */
  def workspaceModeClause(
    mode: String,
    source: String,
    mountPath: String,
    os: Os,
    color: Boolean = colorStderr,
    sourceOf: String => ValueSource,
  ): String =
    val mountedAt = if os == Os.Windows then s" at $mountPath" else ""
    val parts = mode.split(",").map: part =>
      if part == CommandLine.GitWriteValue then dangerous(part, color) else stated(part, sourceOf(part), color)
    .mkString(",")
    s" ($parts$mountedAt)$source"

  /** The variables that `--env` forwards or sets, by name, each tinted as what the user chose. `source` follows each
    * variable that the options file supplied (`fromFile`). */
  def envLine(
    names: Seq[String], fromFile: String => Boolean, source: String, color: Boolean = colorStderr,
  ): String =
    val said = names.map(name => chosen(name, color, fromFile(name)) + (if fromFile(name) then source else ""))
    s"env: ${said.mkString(", ")}"

  /** The line for the two `--nesting` values that weaken the default's seccomp profile. That profile refuses creating
    * a user namespace and mounting (SeccompProfile). */
  def nestingLine(mode: String, source: String = "", color: Boolean = colorStderr): String =
    val loosened = mode match
      case "same-uid" =>
        "user namespaces and mounts allowed, /proc unmasked, SELinux label disabled and CAP_SYS_CHROOT added"
      case _ => "user namespaces and mounts allowed"
    weakened(s"nesting: $mode", color) + s"$source; $loosened, for the whole session"

  /** The line for the shared agent-state volume, which the launch prints whichever source named the volume. */
  def sharedVolumeLine(volume: String, source: String = "", color: Boolean = colorStderr): String =
    val name = shown(volume)
    s"agent state: volume $name, ${chosen("shared", color, source.nonEmpty)} by --persistent-volume=$name$source"

  /** The line for a login that this launch does not broker, printed whether or not a report names the login: the
    * report can lag a login in another workspace on the volume. */
  def unbrokeredLoginLine(login: String, source: String = "", color: Boolean = colorStderr): String =
    weakened(s"login not brokered: $login", color) +
      s"$source; a login leaves real tokens in the persistent volume, where every session on it can read them, " +
      "and a client that logged in under brokering must log in again"

  /** An allowed account as a line shows it: the email address, or `user ID <id>`. */
  def accountText(allowed: AllowedAccount): String =
    if allowed.label == AccountLabel.User then s"user ID ${allowed.value}" else allowed.value

  /** `--egress-effective`'s lines for a login whose accounts the options allow: one per credential-locked host of the
    * login, or one that says that there is none, for example where the rules grant only `read` at its hosts. `locked`
    * are the dry run's credential-locked hosts. */
  def allowedLoginLines(login: Login, allowed: Vector[AllowedAccount], locked: Set[String]): Vector[String] =
    val accounts = s"${login.name} login: ${allowed.map(accountText).mkString(" or ")}"
    login.apiHosts.map(_.host).distinct.filter(locked).toVector match
      case Vector() => Vector(s"no credential-locked host ($accounts)")
      case hosts    => hosts.map(host => s"credential-locked: $host ($accounts)")

  /** `--egress-effective`'s line for the logins that a launch would refuse. */
  def refusedLoginsLine(logins: Vector[Login]): Option[String] =
    Option.when(logins.nonEmpty)(s"refused logins, no account allowed: ${logins.map(_.name).mkString(", ")}")

  /** The banner's line under --accept-any-login. */
  val AnyLoginLine: String =
    "login: this session accepts one login, to any account; when the session ends, the launcher asks whether the " +
      "account is yours"

  /** The launcher's arguments that log in to each brokered login the first time. A command that ends once it has logged
    * in brings the user to the launcher's question without quitting an agent. */
  val FirstLogin: Map[String, String] = Map(
    "claude" -> s"${LoginSelection.AnyOption} claude auth login",
    "codex" -> s"${LoginSelection.AnyOption} codex login --device-auth",
    "opencode" -> s"${LoginSelection.AnyOption} ${CommandLine.PresetOption}=openai opencode auth login openai",
  )

  /** Whether a refused `login` stops the agent that `command` starts. The banner warns only about such a login: a
    * warning about every login that the presets allow would show at every launch, for agents that the user never runs.
    * An agent with a selected credential at the login's API host works without the login. */
  def agentNeedsLogin(login: Login, command: Option[String], credentialHosts: Set[String]): Boolean =
    EgressRules.commandName(command).contains(login.name) && !login.apiHosts.exists(form => credentialHosts(form.host))

  /**
   * The warning for a launch of the agent that `login` belongs to, where the proxy refuses the login, or None. The
   * agent reads the placeholders in its own credentials file, so it starts as if it were logged in.
   *
   * - `stored` is the login that the banner's block shows above the warning (LoginReports.bannerLines).
   * - The option has a placeholder in the account's place: a user who copied the address from above could allow the
   *   account of an attacker's login.
   */
  def agentLoginWarning(
    login: Login, allowed: Vector[AllowedAccount], stored: Option[ReportedLogin],
  ): Option[String] =
    val fail = s"${login.name}'s requests will fail"
    stored match
      case _ if allowed.isEmpty =>
        val firstLogin = FirstLogin.getOrElse(login.name, LoginSelection.AnyOption)
        val option = stored.flatMap(held => login.accountLabels.find(_.of(held.email, held.id).isDefined))
          .map(LoginSelection.allowingOption(login, _))
        Some(option.fold(s"$fail until you log in once with\n  $firstLogin"): allowing =>
          s"$fail. If the ${login.name} account above is yours, add\n  $allowing")
      case Some(held) if !allowed.exists(_.matches(held.email, held.id)) =>
        Some(s"$fail until you log in to an allowed account")
      case _ => None

  /** What the launcher says once the proxy has stored a confirmed login. Where the launcher left the options file as it
    * is, the line to write is conditional: the file can allow the account by `user=`, which a user who replaced it by
    * `email=` would weaken (SECURITY.md, "Exfiltration through allowed network traffic"). */
  def storedLoginLines(login: String, added: OptionsFile.Added, os: Os): Vector[String] = added match
    case OptionsFile.Added.Allowed(path) =>
      Vector(
        s"the $login login is stored, and ${OptionsFile.shown(path, os)} allows its account; launch without " +
          LoginSelection.AnyOption,
      )
    case OptionsFile.Added.ByHand(line, reason) =>
      Vector(
        s"the $login login is stored, and the launcher left the options file as it is: $reason",
        s"unless the file already allows this account, write this line into it, in place of any " +
          s"$login:${LoginSetting.NoBrokerSpelled} line:",
        s"  $line",
      )

  /** Why an --accept-any-login launch could accept no login, or None. `reachable` are the logins whose token exchange
    * the launch's rules allow (LoginCatalog.ExchangingLineHead). */
  def nothingToAccept(selection: LoginSelection, reachable: Vector[Login]): Option[String] =
    val named = reachable.map(_.name).mkString(", ")
    Option.when(!selection.withoutAccount(LoginCatalog.Image).exists(reachable.contains)):
      s"error: ${LoginSelection.AnyOption} has no login to accept: " + (
        if reachable.isEmpty then
          "this launch's rules allow no token exchange of a login that the proxy brokers. Give the agent as the " +
            s"command, or its provider with ${CommandLine.PresetOption}, and drop a workspace deny line for the " +
            "provider's login hosts"
        else
          s"this launch already has an ${LoginSelection.OptionName} setting for $named. Log in without " +
            s"${LoginSelection.AnyOption} to an allowed account, or add ${LoginSelection.OptionName}= to drop the " +
            "options file's settings"
      )

  def clipboardLine(mode: String, os: Os, source: String = "", color: Boolean = colorStderr): String =
    weakened(s"clipboard: $mode", color) + s"$source; the agent can read an image you copy" +
      (if mode != "bidirectional" then ""
       else if os == Os.Linux then " and set your clipboard and primary selection"
       else " and set your clipboard")

  /** The launch prints this line before the hold, so the user agrees to the open microphone. The probe that opens the
    * microphone runs after the hold, before the sandbox starts. */
  def micLine(source: String = "", color: Boolean = colorStderr): String =
    weakened("audio: mic", color) +
      s"$source; it is open for the session, and any sandbox process can record it"

  /** One widening report per program whose rule file names hosts. Each host is a grant beyond the program's Maven
    * Central host (RunOnHostPrereqs.egressRuleText).
    * - The launch reads the files for this report and for the bindings' check (EgressCredentials.checkHosts).
    * - The runner reads the files again at a program's first command, where a refusal reaches the agent and not the
    *   user. */
  def runOnHostWideningLines(
    programHosts: Seq[(String, Vector[String])],
    color: Boolean = colorStderr,
  ): Vector[String] =
    programHosts.toVector.flatMap:
      case (program, hosts) if hosts.nonEmpty =>
        val grants = hosts.map(host => shown(RulesetHelper.hostReadLine(host)))
        val file = RunOnHostPrereqs.programRuleFileShown(program)
        wideningReport(file, grants, color, EgressRules.groupedByHost)
      case _ => Vector.empty

  /**
   * The section appended to the image's agent instructions. The section tells the agent what to do under this
   * session's options, so the agent need not infer the options from failing commands.
   * - The section is directive by design: the section says what to do, never how to probe.
   * - The section uses the *grant* vocabulary, which the proxy defines. An agent that reads here a grant word that the
   *   proxy does not define would write a rule file with it, and the next launch would fail on that file with "which is
   *   not a grant", an error that does not show that these instructions are out of date. AgentSandboxLauncherTest
   *   compares the instruction vocabulary with the proxy source.
   */
  def appendedSection(
    /** Where the container has the workspace root (SandboxWorkspace.mountPathOf). Only this section of the instructions
      * gives the path, since the image's own text says "the workspace root". */
    mountPath: String,
    workspaceMode: String,
    resolved: String,
    runOnHost: Vector[String] = Vector.empty,
    // Whether this host could serve --run-on-host at all (macOS). The value decides the discovery line
    // (doc/run-on-host-internals.md, "The channel and the command").
    hostCommandsAvailable: Boolean = false,
    // What git cannot do in this session, in the container's words (SandboxWorkspace.noGitInstruction
    // and readOnlyGitInstruction). The agent reads the limits before its first command.
    git: Option[String] = None,
    // The --egress-cred bindings: the variables that hold a placeholder, and where the proxy substitutes the
    // placeholder.
    brokered: Vector[CredentialBinding] = Vector.empty,
    // The selected preset credentials, which the paragraph names by entry with their targets.
    presets: Vector[PresetCredential] = Vector.empty,
    // The session's credential-locked hosts (EgressCredentials.lockedHostsOf).
    locked: Vector[String] = Vector.empty,
    // The logins for which the launch allows an account and that a host of `locked` accepts.
    allowed: Vector[Login] = Vector.empty,
    // Which backend enforces a live session's protections (CommandLine.WorkspaceBackends). The text that the agent
    // reads names the backend, and the BPF backend changes two facts in that text.
    backend: String,
    // The `unix-socket` value of --workspace (CommandLine.WorkspaceSettings). Under bpf the text tells the agent where
    // a Unix socket can be bound, because the policy answers a bind with a bare EPERM.
    unixSocket: Boolean = false,
    // The `git-write` value of --workspace. The agent reads which git commands work before it plans a commit.
    gitWrite: Boolean = false,
    // Whether the host is Windows. The Windows 9p share itself refuses every socket bind with ENOTSUP
    // (doc/bpf-lsm-cgroup.md, "What is gained and what is lost"), so `unixSocket` applies only to the agent-state
    // volume there.
    windowsShare: Boolean = false,
    // Whether the launch is one with --accept-any-login, which mounts no workspace.
    acceptAnyLogin: Boolean = false,
  ): String =
    val socketSentence =
      if !unixSocket then
        "No Unix socket can be bound in the workspace or beneath `~/persistent-volume`; bind under `/tmp` or " +
          "the rest of `~`."
      else if windowsShare then
        "Unix sockets can be bound beneath `~/persistent-volume`; the share refuses a bind in the workspace " +
          "with `ENOTSUP`."
      else
        "Unix sockets can be bound wherever a file can be made in the workspace, and beneath " +
          "`~/persistent-volume`."
    val protectedEntries =
      if gitWrite then
        """The Git state the workspace policy lists (refs, objects, the index, HEAD and the like)
          |is writable; every other `.git` entry is read-only at any depth, among them config, hooks, `.git`
          |pointer files, `commondir`, `gitdir`, rebase and rerere state and alternates, and everything
          |below `.git/modules/`. `.ko-agent-sandbox` and what `$KO_AGENT_SANDBOX_FILE_RULES` makes
          |read-only are read-only too; in those rules the last line naming an entry or an ancestor
          |decides.""".stripMargin
      else
        """Everything in a `.git` is read-only at any depth, as are `.ko-agent-sandbox` and what
          |`$KO_AGENT_SANDBOX_FILE_RULES` makes read-only; in those rules the last line naming an entry or
          |an ancestor decides. `git status`, `diff`, `log`, `blame` and `apply` work; `add`, `commit`,
          |`restore`, `switch`, `stash` and `fetch` fail. Leave the work as uncommitted changes and tell the
          |user, who commits on the host or relaunches with `--workspace=git-write`.""".stripMargin
    val headSentence =
      """A `read-only-file` line stops you from making or writing a file or symlink of its name. You can
        |still make a directory of that name. Git needs a `HEAD` file to recognize a repository.""".stripMargin
    val profileLine = resolved.linesIterator.next()
    val workspace = workspaceMode match
      case _ if acceptAnyLogin =>
        s"""No workspace is mounted: the user launched this session with `${LoginSelection.AnyOption}` to log in. The
          |proxy accepts one login, and refuses every write with it until the user confirms its account.
          |The launcher asks about that once the session ends, so tell the user to end the session
          |after logging in.""".stripMargin
      // The plain read-only instruction would be false under --run-on-host, because a host command writes the
      // workspace (SECURITY.md, "Run on host", the --workspace=read-only composition).
      case "read-only" if runOnHost.nonEmpty =>
        s"""`$mountPath` is read-only to this session's own writes; only commands through
          |`ko-sandbox-run-on-host` write there, on the host. For anything a command does not
          |write, use `~` or `/tmp` for temporary work and return results in the conversation.
          |Tell the user to relaunch with `--workspace=live,$backend` when the session itself must
          |write there.""".stripMargin
      case "read-only" =>
        s"""`$mountPath` is read-only this session. Do not attempt writes there; use `~` or `/tmp`
          |for temporary work and return results in the conversation. Tell the user to relaunch
          |with `--workspace=live,$backend` when files there must be written.""".stripMargin
      case "live" if backend == "bpf" =>
        s"""`$mountPath` is writable and shared live with the same directory on the host, under the BPF
          |backend: a policy the kernel enforces on this container, which refuses what the FUSE backend
          |refuses. $protectedEntries
          |$headSentence Symlink targets must be relative and
          |remain inside the workspace. An empty directory can be made and removed at any name, `.git`
          |included, and the workspace policy still determines which files you can put inside it.
          |No FIFO can be made or opened in the workspace, nor can its times be set.
          |$socketSentence""".stripMargin
      case "live" =>
        s"""`$mountPath` is writable and shared live with the same directory on the host through the
          |FUSE backend. $protectedEntries
          |$headSentence Symlink targets must be relative and
          |remain inside the workspace.""".stripMargin
      case _ =>
        throw IllegalArgumentException(s"unknown workspace mode: $workspaceMode")
    val gitParagraph = git.fold("")(paragraph => s"\n\n$paragraph")
    val runOnHostSection =
      if runOnHost.nonEmpty then
        val names = runOnHost.mkString(", ")
        val commands = runOnHost.map(program => s"`ko-sandbox-run-on-host $program ...`").mkString(" or ")
        // Each sentence below names only the programs that this session serves, because the channel refuses the others.
        def selected(programs: String*): Vector[String] = programs.filter(runOnHost.contains).toVector
        def listed(programs: Vector[String]): String = programs match
          case Vector(one)     => one
          case init :+ last    => s"${init.mkString(", ")} and $last"
          case _               => ""
        val warmDaemons = selected("mill", "gradle") match
          case Vector()    => None
          case Vector(one) => Some(s"the $one daemon")
          case many        => Some(s"the ${listed(many)} daemons")
        val verb = if selected("sbt", "mill", "gradle").size == 1 then "stays" else "stay"
        val daemons = (selected("sbt").map(_ => "the sbt server") ++ warmDaemons) match
          case Vector()          => ""
          case Vector(one)       => s"\n${one.capitalize} $verb warm across invocations."
          case Vector(one, more) => s"\n${one.capitalize} and $more stay warm across invocations."
          case _                 => ""
        // The user builds in the same directories between replies. Where the user's client would run on this session's
        // server or daemon there, the command prints a note asking for the shutdown (RunOnHostSandbox.
        // terminalClientNote). The agent follows that request because a sentence in this section tells it to: the note
        // by itself would be only text in a tool's output. Where no client attaches, no note asks, and the server stays
        // warm across replies.
        val shutdownPrograms = selected("sbt", "mill")
        val shutdownWhenAsked =
          if shutdownPrograms.isEmpty then ""
          else
            val asked = shutdownPrograms.map(program => s"`ko-sandbox-run-on-host $program shutdown`").mkString(" or ")
            val clients = shutdownPrograms.map(program => if program == "mill" then "`./mill`" else s"`$program`")
            s"""
               |When a command's output asks for $asked
               |before your reply ends, run it as asked: the user's own ${clients.mkString(" and ")} in that build
               |directory would otherwise run on this session's server or daemon.""".stripMargin
        val sbtUsage =
          if runOnHost.contains("sbt") then
            """ To run several
              |commands in one, quote them: `ko-sandbox-run-on-host sbt 'compile; test'`; sbt reads separate
              |arguments as one command, and `compile test` fails to parse. The container's own `sbt` is the last
              |resort, not an alternative: by default its output is outside the workspace and discarded
              |with the session, so it compiles everything once per session, while the host keeps its
              |build between sessions.""".stripMargin
          else ""
        val noListener = selected("sbt", "mvn")
        val listenerDenied =
          if noListener.isEmpty then ""
          else
            s""" Under ${listed(noListener)} the host grants no
               |TCP listener, so a test that binds one fails there with `Operation not permitted`; only
               |that suite runs in the container.""".stripMargin
        val withListener = selected("mill", "gradle")
        val listenerGranted =
          if withListener.isEmpty then ""
          else s" Under ${listed(withListener)} a build's processes can bind listeners."
        val usage = daemons + sbtUsage + listenerDenied + listenerGranted + shutdownWhenAsked
        s"""
           |## Run on host
           |
           |Run $names for this workspace as $commands: they run on the
           |host, sandboxed to the workspace, per-workspace run-on-host caches and configured artifact repositories,
           |and they may write the workspace except `.git`, `.ko-agent-sandbox` and what
           |`$$KO_AGENT_SANDBOX_FILE_RULES` makes read-only.$usage
           |Any other host command that fails or is refused is reported to the user,
           |never rerun in the container.
           |The environment variable `${RunOnHostChannel.RunOnHostVariable}` holds this program list.
           |""".stripMargin
      else if hostCommandsAvailable then
        s"""
           |## Run on host
           |
           |`ko-sandbox-run-on-host` is absent from this session. If sbt, `mill`, Gradle or Maven
           |builds here are slow, or memory is short, tell the user: relaunching with
           |`--run-on-host=sbt,mill,gradle,mvn` runs them on the host, at host speed, with their memory
           |reclaimed when the session ends rather than left with the podman machine.
           |""".stripMargin
      else ""
    val refused =
      s"""If a package registry or Git server you need is not allowed, do not look for another
        |route: report its hostname to the user, who adds `${RulesetHelper.hostReadLine("<host>")}` for
        |a download, or `${RulesetHelper.hostGitFetchLine("<host>")}` for a clone or fetch, to
        |`${RulesetHelper.WorkspaceRuleFile}` on the host and relaunches (under the default
        |${RulesetHelper.DefaultProfile} profile, if this session's profile ignores the file's allow
        |lines).""".stripMargin
    s"""
       |
       |# What this session may do
       |
       |$workspace$gitParagraph
       |$runOnHostSection
       |## Egress
       |
       |$profileLine
       |
       |For a destination's grants and restrictions, consult `$$KO_AGENT_SANDBOX_EGRESS_RULESET`.
       |Anything not allowed by the ruleset is refused. A line grants exactly its words under its
       |path: `tunnel` is an opaque tunnel; `read` is GET and HEAD, bodyless; `git-fetch`
       |serves `clone` and `pull`; `method=` names the HTTP methods allowed there;
       |`upgrade=websocket` opens a WebSocket there. On an inspected host, the rule with the
       |longest matching path decides which operations are permitted. A rule path ending in `/`
       |matches request paths with that prefix; other rule paths match exactly. A request
       |matching no rule is refused. For rules below `/`, a request path is also refused unless it
       |is printable ASCII with `%` escaping only non-ASCII text or a space, and has no dot
       |segment, backslash, `;`, `#` or empty segment; a `POST`, `PUT`, `PATCH` or `DELETE` path
       |may carry no `%` or dot segment under any rule.
       |
       |$refused
       |${brokeredParagraph(brokered, presets, locked, allowed)}""".stripMargin

  /** The agent's paragraph for a launch with bindings, preset credentials or an allowed login. The paragraph names
    * each preset credential by its entry, so the agent tells it from a binding, and says that a 401 from another host
    * or place means the placeholder was sent, not that the token is wrong. At `locked`, the session's
    * credential-locked hosts, the paragraph says that the proxy refuses another key, so the agent asks for a binding
    * rather than trying the key. */
  def brokeredParagraph(
    brokered: Vector[CredentialBinding],
    presets: Vector[PresetCredential] = Vector.empty,
    locked: Vector[String] = Vector.empty,
    allowed: Vector[Login] = Vector.empty,
  ): String =
    if brokered.isEmpty && presets.isEmpty && locked.isEmpty then ""
    else
      val bindings = brokered.map(binding => s"`${binding.name}` (${binding.target}, ${binding.place.shown})") ++
        presets.map: entry =>
          val targets = entry.targets.map(target => s"${target.target}, ${target.place.shown}").mkString("; ")
          s"`${entry.name}` (`${entry.spelled}`: $targets)"
      val accepted = Option.when(bindings.nonEmpty)("one of these placeholders").toVector
        ++ allowed.map: login =>
          val hosts = login.apiHosts.map(_.host).distinct.filter(locked.contains)
          s"the token of the `${login.name}` login at ${hosts.map(host => s"`$host`").mkString(" and ")}"
      val send =
        if accepted.isEmpty then "" else s"send ${accepted.mkString(" or ")}, one per request, and "
      val lockedSentence =
        if locked.isEmpty then ""
        else
          s"""
             |At ${locked.map(host => s"`$host`").mkString(", ")}, which ${if locked.size == 1 then "is" else "are"}
             |credential-locked, the proxy refuses a request that carries any other credential, and most writes
             |that carry none: ${send}for another key ask the user
             |to relaunch with `--egress-cred=<name>@<host>`, adding `:<header>` for a key in another header than
             |`Authorization`.""".stripMargin
      val bindingSentence =
        if bindings.isEmpty then ""
        else
          s"""
             |${bindings.mkString(", ")} ${if bindings.size == 1 then "holds a placeholder" else "hold placeholders"}
             |the proxy replaces with the real value only in the bound header or parameter on the bound host;
             |a 401 from any other host or place means the placeholder was sent, not that the token is wrong."""
            .stripMargin
      s"$bindingSentence$lockedSentence\n"
