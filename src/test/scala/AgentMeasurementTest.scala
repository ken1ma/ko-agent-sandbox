// Runs src/test/measurement/MeasureAgents.scala in a session of this workspace and checks the session's proxy log
// against the records in ko-agent-egress-proxy/doc/preset (doc/agent-measurement.md, "The measurement suite"):
//
//     sbt "testWithPodman *AgentMeasurementTest"
//
// - The session is this workspace's own, so it has the workspace's persistent volume and the agents' logins there.
//   A scratch workspace would have a fresh volume, and --persistent-volume refuses the generated volume names.
// - A test skips when it cannot confirm its agent's login. Open a session in this workspace and log in first.
// - The proxy accepts a brokered login only for an allowed account. The suites skip the options file, so this one
//   passes to its sessions the accounts that the file allows. It does not take the accounts from the volume's store,
//   which could contain an attacker's login.
// - The turns run on the logged-in accounts.
// - Each test writes the driver's output and the report to log/measurement-report-<agent>.log.

package agentsandbox.launcher

import java.nio.file.{Files, Path, Paths}

import agentsandbox.egress.{LoginSelection, LoginSetting}

import HostCommands.*
import Podman.*
import WithPodman.*

class AgentMeasurementTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(30, "min")

  private val workspace: Path = Paths.get("").toAbsolutePath

  /** The driver's line for a mode's start: `measure: <mode> start <UTC time>`. */
  private val DriverStart = raw"measure: .* start (\S+)".r

  /** The accounts that the options file allows. A `no-broker` setting is left out: the sessions broker every login, so
    * that the proxy locks each host where it must refuse an upload. */
  private def allowedAccounts: Vector[(String, LoginSetting)] =
    OptionsFile.load(currentOs, workspace, name => Option(System.getenv(name)))
      .fold(fail(_), _.fold(Vector.empty)(_.options.loginSettings))
      .collect { case (name, account: LoginSetting.Account) => name -> account }

  /** `host` is where the driver sends its upload. `login` is the brokered login that the agent's modes use, if any:
    * the session then credential-locks `host`, and the proxy refuses the upload's made-up key. */
  private def measured(agent: String, loggedIn: Session => Boolean, host: String, login: Option[String] = None): Unit =
    requireTestWithPodman()
    val settings = allowedAccounts
    login.foreach: name =>
      assume(
        settings.exists(_(0) == name),
        s"the options file allows no account for the $name login; add ${LoginSelection.OptionName} $name:email=<email>",
      )
    val logs = Files.createTempDirectory("agent-measurement")
    val session = launchWith(
      workspace, logs.resolve("session.log"),
      Vector("--egress=deny-unless-allowed", "--egress-preset=anthropic,openai,google,aws,github")
        ++ settings.map((name, setting) => s"${LoginSelection.OptionName}=${LoginSelection.spelled(name, setting)}"),
    )
    try
      assume(
        loggedIn(session),
        s"could not confirm the $agent login. Open a session in this workspace and log in to $agent first",
      )
      // From the workspace's path inside the container, which differs from the host's on Windows. The command is the
      // one that the driver's header gives.
      val driver = execSh(
        session,
        "cd \"$1\" && scala $KO_AGENT_SANDBOX_JAVA_OPTS run --workspace ~/.cache/measure-agents " +
          "src/test/measurement/MeasureAgents.scala -- \"$2\"",
        mountPath(session), agent,
      )
      val proxy = run(podman, "logs", session.proxy)
      val log = (proxy.text + "\n" + proxy.err).linesIterator.toVector
      // The log is read from the first mode's start. Before that, Scala CLI downloads its tools to compile the driver,
      // and a dropped download there is not an agent's.
      val firstStart = driver.text.linesIterator.collectFirst { case DriverStart(stamp) => stamp }
      val reported =
        MeasurementReport.selected(log, firstStart).map(MeasurementReport.report(_, MeasurementReport.records()))
      // Saved before the assertions, so that a failed run's report, or the reason that it has none, can be read without
      // repeating the turns.
      MeasurementReport.saved(
        Paths.get(s"log/measurement-report-$agent.log"),
        s"the driver:\n${driver.text}\n${driver.err}\n\nthe proxy log of ${session.proxy}:\n" +
          reported.fold(reason => s"$reason\n${proxy.err}", _.text),
      )
      assert(driver.ok, s"a mode did not complete:\n${driver.text}\n${driver.err}")
      val result = reported.fold(reason => fail(reason), identity)
      assert(result.findings.isEmpty, s"lines that no record accepts:\n${result.text}\n\nthe driver:\n${driver.text}")
      if login.isDefined then
        assert(
          result.text.linesIterator.exists(_.startsWith(s"deny $host POST /ko-measurement-upload credential-locked: ")),
          s"no refused upload to $host:\n${result.text}",
        )
      else
        val probes = result.probes.filter(_.host == host)
        assert(probes.exists(_.framing.startsWith("content-length=")), s"no whole upload to $host:\n${result.text}")
        assert(
          probes.exists(probe => probe.framing == "chunked" && probe.end.endsWith("incomplete")),
          s"no cut chunked upload to $host:\n${result.text}",
        )
    finally
      stop(session)
      FileHelper.deleteRecursively(logs)

  test("Claude Code's unattended modes leave only lines that its record accepts"):
    measured(
      "claude",
      // The JSON's loggedIn decides, as in ko-review's Claude.loggedIn.
      session =>
        exec(session, "claude", "auth", "status", "--json").text.matches("(?s).*\"loggedIn\":\\s*true.*"),
      "api.anthropic.com",
      login = Some("claude"),
    )

  test("Codex's unattended modes leave only lines that its record accepts"):
    measured(
      "codex",
      session => exec(session, "codex", "login", "status").ok,
      "api.openai.com",
      login = Some("codex"),
    )

  test("agy's unattended modes leave only lines that its record accepts"):
    measured(
      "agy",
      // agy has no status command. Without a D-Bus session, its login writes the token to this file.
      session => execSh(session, "jq -e '.token.refresh_token' ~/.gemini/antigravity-cli/antigravity-oauth-token").ok,
      "daily-cloudcode-pa.googleapis.com",
    )

  test("Kiro's unattended modes leave only lines that its record accepts"):
    measured(
      "kiro-cli",
      session => exec(session, "kiro-cli", "whoami").ok,
      "runtime.us-east-1.kiro.dev",
    )

  test("Copilot's unattended modes leave only lines that its record accepts"):
    measured(
      "copilot",
      // copilot has no status command. Its config.json starts with // comments, which jq does not read.
      session =>
        execSh(session, "grep -v '^ *//' ~/.copilot/config.json | jq -e '(.loggedInUsers // []) | length > 0'").ok,
      "api.githubcopilot.com",
    )

  test("OpenCode's unattended modes leave only lines that its record accepts"):
    measured(
      "opencode",
      // The driver measures only the ChatGPT login, whose "(legacy)" method shares Codex's login.
      session => execSh(session, "jq -e '.openai.type == \"oauth\"' ~/.local/share/opencode/auth.json").ok,
      "chatgpt.com",
      login = Some("codex"),
    )
