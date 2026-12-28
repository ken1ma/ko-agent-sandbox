//> using scala 3.10.1
//> using file ../../main/scala/JsonText.scala
//> using file ../scala/AgentEvents.scala

/*
  Runs the measurement modes that need no person, inside a session whose agents are logged in
  (doc/agent-measurement.md, "The measurement suite"). MeasurementReport then reads the session's proxy log on the
  host. Each mode prints its UTC start and end, so that the report can be matched with the modes.

  Run it in the session, from the repository root. Without an argument it runs every agent:

      scala $KO_AGENT_SANDBOX_JAVA_OPTS run --workspace ~/.cache/measure-agents \
          src/test/measurement/MeasureAgents.scala -- [claude] [codex] [agy] [kiro-cli] [copilot] [opencode]

  - The image's native scala launcher reads no proxy settings, so the options go on its command line.
  - --workspace keeps Scala CLI's build state out of the workspace, where the host's Scala CLI, run on another
    script, would report the container's jars as missing.

  It exits 1 when a mode did not complete, and 2 on a usage error. After the modes, it prints the manual
  items for the release.
*/

import agentsandbox.launcher.AgentEvents.*
import agentsandbox.launcher.JsonText
import agentsandbox.launcher.JsonText.Json

import java.io.File
import java.lang.ProcessBuilder.Redirect
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.concurrent.TimeUnit

import scala.jdk.CollectionConverters.*
import scala.util.Using

object MeasureAgents:

  val Agents = Vector("claude", "codex", "agy", "kiro-cli", "copilot", "opencode")
  val TurnTimeoutSeconds = 900L
  // The turns read these files, so that their tool calls have something to find.
  val NoteNames = Vector("a.txt", "b.txt")

  private var failed = false
  private var mode = ""
  private var firstStart: Option[String] = None

  private def stamp: String = Instant.now.truncatedTo(ChronoUnit.SECONDS).toString

  private def start(name: String): Unit =
    mode = name
    val now = stamp
    if firstStart.isEmpty then firstStart = Some(now)
    println(s"measure: $mode start $now")

  private def finish(problem: Option[String]): Unit = problem match
    case None => println(s"measure: $mode end $stamp")
    case Some(why) =>
      println(s"measure: $mode FAILED $stamp: $why")
      failed = true

  private val NoInput = Redirect.from(File("/dev/null"))

  /** Runs an agent's turn with stdin from /dev/null and each output stream to a file, and gives its events. codex exec
    * reads stdin when it is not a terminal. */
  private def turn(work: Path, name: String, command: String*): Vector[Json] =
    val (out, err) = (work.resolve(s"$name.jsonl"), work.resolve(s"$name.err"))
    val process = ProcessBuilder(command*).directory(work.toFile).redirectInput(NoInput)
      .redirectOutput(out.toFile).redirectError(err.toFile).start()
    if !process.waitFor(TurnTimeoutSeconds, TimeUnit.SECONDS) then process.destroyForcibly().waitFor()
    events(out)

  private def output(command: String*): String =
    val process = ProcessBuilder(command*).redirectErrorStream(true).redirectInput(NoInput).start()
    val text = String(process.getInputStream.readAllBytes(), UTF_8)
    process.waitFor()
    text

  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(File.pathSeparator).exists(dir => Files.isExecutable(Path.of(dir, program)))

  private def tail(file: Path): String =
    if Files.isRegularFile(file) then Files.readString(file, UTF_8).takeRight(300).replace('\n', ' ') else ""

  private def lacked(lacks: Vector[String]): Option[String] =
    Option.when(lacks.nonEmpty)(s"the run lacked ${lacks.mkString(", ")}")

  /** Ends the mode of the first turn that `turn` ran as `name`. `problem` judges only a run that succeeded. */
  private def finishFirstTurn(work: Path, name: String, succeeded: Boolean, outcome: String)(
    problem: => Option[String],
  ): Unit =
    def seen = s"${tail(work.resolve(s"$name.err"))} ${tail(work.resolve(s"$name.jsonl"))}"
    finish(if succeeded then problem else Some(s"no successful $outcome; see $seen"))

  /** Runs the turn that resumes the first turn's session, and ends its mode. `sessionWord` is the agent's own word for
    * a session. A first turn that reported no session leaves nothing to resume, and the mode fails. */
  private def resumedTurn(
    work: Path,
    name: String,
    sessionWord: String,
    id: Option[String],
    ok: Vector[Json] => Boolean,
  )(command: String => Seq[String]): Unit =
    val run = id.toVector.flatMap(known => turn(work, name, command(known)*))
    finish(Option.unless(ok(run))(
      s"no successful resumed turn with a shell call${id.fold("")(known => s" of $sessionWord $known")}; see " +
        tail(work.resolve(s"$name.err")),
    ))

  /** A foreign credential's upload to a model host: whole, then chunked and cut short. Each shows on the host as a
    * line with client=curl and a credential index of its own, and the cut one as an incomplete chunked-end line. */
  private def upload(work: Path, host: String, url: String, headers: String*): Unit =
    val body = java.util.Base64.getEncoder.encodeToString(scala.util.Random.nextBytes(2000)).take(2000)
    val file = work.resolve("upload.bin")
    Files.writeString(file, body)
    val curl = Vector("curl", "-sS", "--max-time", "60", "-o", "/dev/null", "-X", "POST", url) ++ headers
    start(s"$host upload, whole")
    val answer = output((curl ++ Vector("-w", "%{http_code}", "--data-binary", s"@$file"))*).trim
    finish(Option.when(answer.endsWith("000"))(s"no answer from $url: $answer"))
    start(s"$host upload, chunked and cut short")
    // The trace's "=> Send data" line shows the chunk leaving curl, after the tunnel's and TLS's own records.
    // One file per upload, so that no earlier upload's trace is taken for this one's.
    val trace = work.resolve(s"$host.trace")
    Files.deleteIfExists(trace)
    // Without `Expect: 100-continue`, which GitHub answers with its 401 at once, so that curl sends no body.
    val sender = ProcessBuilder((curl ++ Vector("-H", "Expect:", "-T", "-", "--trace-ascii", trace.toString))*)
      .redirectOutput(Redirect.DISCARD).redirectError(Redirect.DISCARD).start()
    sender.getOutputStream.write(body.take(500).getBytes(UTF_8))
    sender.getOutputStream.flush()
    def chunkSent =
      Files.isRegularFile(trace) && Files.readString(trace, UTF_8).linesIterator.exists(_.startsWith("=> Send data"))
    val deadline = System.nanoTime + 30_000_000_000L
    while !chunkSent && sender.isAlive && System.nanoTime < deadline do Thread.sleep(100)
    // A curl that exited or never sent the chunk held no body open, so the log has no cut body.
    val cut = chunkSent && sender.isAlive
    // So that the proxy relays the chunk before the cut.
    if cut then Thread.sleep(1000)
    sender.destroy()
    sender.waitFor()
    finish(Option.unless(cut)(s"curl sent no chunk before the cut; see ${tail(trace)}"))

  /** An upload under a made-up key to a host that the session credential-locks for the agent's login, which the proxy
    * refuses before the origin sees it. No agent uses the path, so that the record's `refused` line for it accepts
    * no refusal of an agent's own request. */
  private def refusedUpload(host: String, headers: String*): Unit =
    start(s"$host upload under a made-up key, refused")
    val url = s"https://$host/ko-measurement-upload"
    val answer = output((Vector("curl", "-sS", "--max-time", "60", "-w", "\n%{http_code}", "-X", "POST", url) ++
      headers ++ Vector("--data-binary", "measurement"))*).trim
    finish(Option.unless(answer.endsWith("403") && answer.contains("credential-locked"))(
      s"the proxy did not refuse the key at $url: ${answer.takeRight(300)}",
    ))

  // Claude Code's print mode, with the flags that ko-review gives it apart from its tool list, its schema and
  // --disable-slash-commands.
  private def measureClaude(work: Path): Unit =
    start("claude -p with a tool call and a subagent")
    val run = turn(
      work, "claude", "claude", "-p", "--verbose", "--output-format", "stream-json", "--setting-sources", "",
      "--strict-mcp-config", "--permission-prompts", "none",
      "Use the Bash tool to run 'wc -l words.txt'. Then start one subagent with the Agent tool, and have it list the " +
        "notes directory with its own Bash tool. Answer in one line with the line count and the file names. Do not " +
        "modify anything.",
    )
    finishFirstTurn(work, "claude", claudeSucceeded(run), "result")(lacked(claudeLacks(run)))
    refusedUpload("api.anthropic.com", "-H", "x-api-key: sk-ant-api03-measurement-not-a-key")

  private def measureCodex(work: Path): Unit =
    val exec = Vector("codex", "exec", "--json", "--dangerously-bypass-approvals-and-sandbox", "--skip-git-repo-check")
    start("codex exec with tool calls")
    val first = turn(work, "codex", (exec :+
      "Run 'wc -l words.txt' and 'ls notes' in the shell, then answer in one line with the line count and the file " +
        "names. Do not modify anything.")*)
    finish(Option.unless(codexCompleted(first) && codexRanCommand(first))(
      s"no completed turn with a command; see ${tail(work.resolve("codex.err"))}",
    ))
    val thread = codexThread(first)
    start("codex exec resume")
    // resume takes the same options after its own name.
    val resumed = thread.toVector.flatMap(id =>
      turn(work, "codex-resume", (exec.take(2) ++ Vector("resume") ++ exec.drop(2) ++ Vector(id,
        "Now run 'cat words.txt' in the shell and answer with its last line. Do not modify anything."))*),
    )
    finish(Option.unless(codexCompleted(resumed) && codexRanCommand(resumed))(
      s"no completed resumed turn with a command${thread.fold("")(id => s" of thread $id")}; see " +
        tail(work.resolve("codex-resume.err")),
    ))
    start("codex exec with a subagent")
    val spawned = turn(work, "spawn", (exec :+
      "Spawn one subagent and have it run 'ls notes' in the shell and report the file names. Wait for it, then " +
        "answer in one line with its result. Do not modify anything.")*)
    val sessions = Path.of(sys.env.getOrElse("CODEX_HOME", s"${sys.props("user.home")}/.codex"), "sessions")
    finish(Option.unless(codexCompleted(spawned) &&
        codexThread(spawned).exists(codexChildAnswered(sessions, _, NoteNames)))(
      s"no completed turn whose subagent answered; see ${tail(work.resolve("spawn.err"))}",
    ))
    refusedUpload("api.openai.com", "-H", "Authorization: Bearer sk-measurement-not-a-key")

  private def measureAgy(work: Path): Unit =
    val prompt = Vector("agy", "--output-format", "stream-json", "-p")
    start("agy -p with a shell call and a subagent")
    val first = turn(work, "agy", (prompt :+
      "Use the shell to run 'wc -l words.txt'. Then start one subagent with your invoke_subagent tool, and have it " +
        "list the notes directory with its own shell tool. Answer in one line with the line count and the file " +
        "names. Do not modify anything.")*)
    finishFirstTurn(work, "agy", agySucceeded(first), "result")(lacked(agyLacks(first)))
    start("agy --conversation -p")
    resumedTurn(
      work, "agy-resume", "conversation", agyConversation(first), run => agySucceeded(run) && agyRanShell(run),
    ): id =>
      Vector("agy", "--conversation", id) ++ prompt.drop(1) :+
        "Now run 'cat words.txt' in the shell and answer with its last line. Do not modify anything."
    // The consumer accounts' host, which the measured login uses.
    upload(work, "daily-cloudcode-pa.googleapis.com",
      "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent",
      "-H", "Authorization: Bearer ya29.measurement-not-a-token", "-H", "Content-Type: application/json")

  // Each mode passes --v3: without an engine option and without --trust-all-tools, a headless run uses V2
  // (https://kiro.dev/docs/cli/headless/), and defaults/preset/aws has no line for V2's model host.
  private def measureKiro(work: Path): Unit =
    val chat = Vector("kiro-cli", "chat", "--no-interactive", "--trust-all-tools", "--output-format", "stream-json")
    def ran(run: Vector[Json]) = kiroSucceeded(run) && kiroEngine(run).contains("v3")
    start("kiro-cli chat --v3 with a shell call and a subagent")
    val first = turn(work, "kiro", (chat ++ Vector("--v3",
      "Use the shell to run 'wc -l words.txt'. Then start one subagent, and have it list the notes directory with " +
        "its own shell tool. Answer in one line with the line count and the file names. Do not modify anything."))*)
    finishFirstTurn(work, "kiro", ran(first), "V3 run")(lacked(kiroLacks(first)))
    start("kiro-cli chat --v3 --resume-id")
    resumedTurn(work, "kiro-resume", "session", kiroSession(first), run => ran(run) && kiroRanShell(run)): id =>
      chat ++ Vector("--v3", "--resume-id", id,
        "Now run 'cat words.txt' in the shell and answer with its last line. Do not modify anything.")
    // The model path, which V3 sends every model call to.
    upload(work, "runtime.us-east-1.kiro.dev", "https://runtime.us-east-1.kiro.dev/v1/responses",
      "-H", "Authorization: Bearer aoa-measurement-not-a-token", "-H", "Content-Type: application/json")

  private def measureCopilot(work: Path): Unit =
    val prompt = Vector("copilot", "--allow-all-tools", "--output-format", "json", "-p")
    start("copilot -p with a shell call and a subagent")
    // 1.0.111's task agent asks for a model of its own, which the origin refused for an individual plan
    // (model_not_supported); a general-purpose agent uses the session's.
    val first = turn(work, "copilot", (prompt :+
      "Use the shell to run 'wc -l words.txt'. Then start one general-purpose subagent with your task tool, and " +
        "have it run 'ls notes' with its own bash tool, not glob. Answer in one line with the line count and the " +
        "file names. Do not modify anything.")*)
    finishFirstTurn(work, "copilot", copilotSucceeded(first), "result")(lacked(copilotLacks(first)))
    start("copilot --resume -p")
    resumedTurn(
      work, "copilot-resume", "session", copilotSession(first), run => copilotSucceeded(run) && copilotRanShell(run),
    ): id =>
      Vector("copilot", s"--resume=$id") ++ prompt.drop(1) :+
        "Now run 'cat words.txt' in the shell and answer with its last line. Do not modify anything."
    start("copilot -p with the GitHub MCP server")
    // The prompt asks for nothing in a repository. github-mcp-server 1.12 refuses a call with an `owner` or `repo` that
    // arrives without its Mcp-Param-* header, and copilot 1.0.114 sends none (github/github-mcp-server#3311).
    val mcp = turn(work, "mcp", (prompt :+
      "Use your GitHub MCP tools, not the shell, to read the login of the logged-in GitHub user. Answer with the " +
        "login only. Do not modify anything.")*)
    finish(Option.unless(copilotSucceeded(mcp) && copilotCalledGithubMcp(mcp))(
      s"no successful turn with a GitHub MCP call; tool errors: ${copilotToolErrors(mcp).mkString("; ")}; see " +
        tail(work.resolve("mcp.err")),
    ))
    // The generic host, which every plan's client can reach; the plan's own host varies by account.
    upload(work, "api.githubcopilot.com", "https://api.githubcopilot.com/responses",
      "-H", "Authorization: Bearer gho_measurement-not-a-token")

  // OpenCode has no preset of its own, and the ChatGPT login is the only route measured
  // (ko-agent-egress-proxy/doc/preset/openai-evidence.md). Without --model, opencode run uses
  // opencode/big-pickle, whose posts to opencode.ai the defaults refuse.
  val OpencodeModel = "openai/gpt-6-astra"

  /** A subagent's session as `opencode export` prints it, with its output and errors kept beside the turns' files, or
    * why the export gave none. */
  private def opencodeExport(work: Path, session: String): Either[String, Json] =
    val (out, err) = (work.resolve(s"export-$session.json"), work.resolve(s"export-$session.err"))
    val process = ProcessBuilder("opencode", "export", session).redirectInput(NoInput)
      .redirectOutput(out.toFile).redirectError(err.toFile).start()
    if !process.waitFor(TurnTimeoutSeconds, TimeUnit.SECONDS) then process.destroyForcibly().waitFor()
    if process.exitValue != 0 then Left(s"opencode export $session exited ${process.exitValue}; see ${tail(err)}")
    else JsonText.parse(Files.readString(out, UTF_8))
      .left.map(why => s"opencode export $session printed no JSON ($why); see $out")

  private def measureOpencode(work: Path): Unit =
    val prompt = Vector("opencode", "run", "--format", "json", "--auto", "--model", OpencodeModel)
    start("opencode run with a shell call and a subagent")
    val first = turn(work, "opencode", (prompt :+
      "Use your bash tool to run 'wc -l words.txt'. Then start one subagent with your task tool, and have it list " +
        "the notes directory with its own bash tool. Answer in one line with the line count and the file names. Do " +
        "not modify anything.")*)
    finishFirstTurn(work, "opencode", opencodeSucceeded(first), "turn"):
      val exports = opencodeSubagentSessions(first).map(opencodeExport(work, _))
      val unexported = exports.collect { case Left(why) => why }
      if unexported.nonEmpty then Some(unexported.mkString("; "))
      else lacked(opencodeLacks(first, exports.collect { case Right(session) => session }))
    start("opencode run --session")
    resumedTurn(
      work, "opencode-resume", "session", opencodeSession(first),
      run => opencodeSucceeded(run) && opencodeRanShell(run),
    ): id =>
      prompt ++ Vector("--session", id,
        "Now run 'cat words.txt' with your bash tool and answer with its last line. Do not modify anything.")
    // The ChatGPT login's model host, to which no other agent's mode uploads.
    refusedUpload("chatgpt.com", "-H", "Authorization: Bearer measurement-not-a-token")

  // What stays manual (doc/agent-measurement.md, "The measurement suite"). The record lists each item with the
  // version it was measured at.
  private val ManualItems = Map(
    "claude" ->
      """- claude: an interactive session with tool calls, a subagent, WebFetch and /compact; /voice under --audio=mic;
        |  /logout, /login and a message; a token refresh, forced by moving claudeAiOauth.expiresAt in
        |  ~/.claude/.credentials.json into the past""".stripMargin,
    "codex" ->
      """- codex: the TUI with two turns and two compactions; codex logout, codex login --device-auth; a token refresh,
        |  forced by a rejected access token; codex exec under an API key, in a throwaway CODEX_HOME""".stripMargin,
    "agy" ->
      """- agy: an interactive session with two turns and /compact; /voice under --audio=mic; a logout, a login and
        |  a message; a token refresh, forced by moving .token.expiry in
        |  ~/.gemini/antigravity-cli/antigravity-oauth-token into the past""".stripMargin,
    "kiro-cli" ->
      """- kiro-cli: the V3 TUI with two turns and /compact; kiro-cli logout, kiro-cli login --use-device-flow and a
        |  message; a turn after the token's expiry, an hour after the login (a refresh forced by an earlier
        |  expires_at in ~/.local/share/kiro-cli/data.sqlite3 is answered 401 and logs kiro-cli out)""".stripMargin,
    "copilot" ->
      """- copilot: an interactive session with two turns and /compact; /login and a message (/logout fails in the
        |  sandbox)""".stripMargin,
    "opencode" ->
      s"""- opencode: the TUI on $OpencodeModel with two turns and /compact; opencode auth login openai with
        |  "Sign in with ChatGPT"; a turn after a token refresh, forced on a copy: opencode auth export openai with
        |  value.expires set to 1, then opencode --standalone auth import, run and auth logout under a new XDG_DATA_HOME
        |  and XDG_STATE_HOME; opencode auth logout openai. Afterwards, disconnect the new
        |  OpenCode entry in ChatGPT's settings if it is still there: OpenCode logs out locally even when the revoke
        |  fails""".stripMargin,
  )

  // The separate launches, which come after the report: MeasurementReport reads the workspace's latest run
  // (doc/agent-measurement.md, "The measurement suite").
  private val SeparateLaunches = Map(
    "agy" -> "- agy: a launch under --egress=deny-unless-selected, with agy as its command",
    "kiro-cli" -> "- kiro-cli: a launch under --egress=deny-unless-selected, with kiro-cli as its command",
    "copilot" -> "- copilot: a launch under --egress=deny-unless-selected, with copilot as its command",
    "opencode" ->
      "- opencode: a launch under --egress=deny-unless-selected --egress-preset=openai, with opencode as its command",
  )

  // A launch per catalog entry of the agent's preset, since a session cannot select a credential for itself
  // (doc/agent-measurement.md, "The measurement suite"). A turn fails when a release moves the entry's header or
  // rejects its placeholder.
  private val PresetCredentialTurns = Map(
    "claude" ->
      """- claude: claude -p under --egress-preset-cred=ANTHROPIC_API_KEY@anthropic, and under
        |  --egress-preset-cred=CLAUDE_CODE_OAUTH_TOKEN@anthropic""".stripMargin,
    "codex" ->
      """- codex: codex exec under --egress-preset-cred=CODEX_API_KEY@openai, and under
        |  --egress-preset-cred=CODEX_ACCESS_TOKEN@openai with a Business or Enterprise workspace's
        |  token""".stripMargin,
    "copilot" ->
      """- copilot: copilot -p under --egress-preset-cred=COPILOT_GITHUB_TOKEN@github; gh api user and a private
        |  git clone under --egress-preset-cred=GH_TOKEN@github""".stripMargin,
  )

  private def deleteTree(root: Path): Unit =
    Using.resource(Files.walk(root))(_.iterator.asScala.toVector.reverse.foreach(Files.deleteIfExists))

  def run(arguments: Seq[String]): Int =
    if !arguments.forall(Agents.contains) then
      val names = Agents.map(agent => s"[$agent]").mkString(" ")
      System.err.println(s"usage: src/test/measurement/MeasureAgents.scala -- $names")
      return 2
    val agents = if arguments.isEmpty then Agents else arguments.toVector.distinct
    (agents :+ "curl").find(program => !onPath(program)) match
      case Some(program) =>
        System.err.println(s"measure: $program is not on PATH")
        return 1
      case None =>
    // The turns run in a new directory, which is not a repository.
    val work = Files.createTempDirectory(Path.of(sys.props("user.home")), "measure-agents")
    try
      Files.writeString(work.resolve("words.txt"), "alpha\nbeta\ngamma\n")
      Files.createDirectories(work.resolve("notes"))
      NoteNames.zip(Vector("one\n", "two\n"))
        .foreach((name, text) => Files.writeString(work.resolve(s"notes/$name"), text))
      agents.foreach: agent =>
        println(s"measure: $agent ${output(agent, "--version").linesIterator.nextOption().getOrElse("")}")
        agent match
          case "claude"   => measureClaude(work)
          case "codex"    => measureCodex(work)
          case "agy"      => measureAgy(work)
          case "kiro-cli" => measureKiro(work)
          case "copilot"  => measureCopilot(work)
          case _          => measureOpencode(work)
    // A failed mode's event files are the evidence for its message.
    finally if failed then println(s"measure: the turns' files stay in $work") else deleteTree(work)
    println()
    println("Manual items to run in this session, before MeasurementReport runs on the host:")
    agents.foreach(agent => println(ManualItems(agent)))
    val since = firstStart.fold("")(time => s" --since=$time")
    println(s"Then on the host: sbt \"Test/runMain agentsandbox.launcher.MeasurementReport$since\"")
    // After the report: MeasurementReport reads the workspace's latest run, which a later launch would replace.
    val launches = agents.flatMap(agent => SeparateLaunches.get(agent) ++ PresetCredentialTurns.get(agent))
    if launches.nonEmpty then
      println("After the report, run each case below as a separate launch, and read that launch's proxy.log:")
      launches.foreach(println)
    if failed then 1 else 0

@main def measure(arguments: String*): Unit = sys.exit(MeasureAgents.run(arguments))
