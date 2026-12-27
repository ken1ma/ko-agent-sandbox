package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.time.Instant

import agentsandbox.egress.{LoginBrokering, LoginReport, ReportedLogin}

class LoginConfirmationTest extends munit.FunSuite:

  private val at = Instant.parse("2026-12-26T10:00:00Z")

  private def heldLine(logins: (String, ReportedLogin)*): String =
    s"2026-12-26T10:00:01Z ${LoginReport(at, logins.toMap).lineAfter(LoginReport.HeldHead)}\n"

  private val address = ReportedLogin(email = Some("a@example.com"), orgName = Some("Org\u001b[31m"))

  /** What a settle left: the prompts, the line that the proxy got, whether its input closed, and the lines shown. */
  private case class Settled(
    asked: Vector[String], answered: Vector[String], closed: Boolean, allowed: Vector[String], shown: Vector[String],
  )

  /** `typed` are the lines typed at the prompt, before an EOF. `outcome` is what the proxy appends to its log after the
    * answer. */
  private def settled(
    log: String, typed: String, outcome: String = s"${LoginBrokering.HeldStoredLine}\n", ended: Boolean = true,
  ): Settled =
    val file = Files.createTempFile("proxy", ".log")
    try
      Files.writeString(file, log)
      var (asked, answered, allowed) = (Vector.empty[String], Vector.empty[String], Vector.empty[String])
      var closed = false
      val keys = typed.linesIterator
      val shown = LoginConfirmation.settle(
        ended, file,
        reader = AgentSandboxLauncher.Reader(asked :+= _, () => keys.nextOption()),
        answer = line =>
          answered :+= line
          Files.writeString(file, s"$log$outcome")
        ,
        discard = () => closed = true,
        allow = (login, setting) =>
          allowed :+= s"$login $setting"
          Vector("allowed"),
        bound = java.time.Duration.ofMillis(200),
      )
      Settled(asked, answered, closed, allowed, shown)
    finally Files.delete(file)

  test("a yes sends the shown account to the proxy, and allows it once the store has the login"):
    val yes = settled(heldLine("claude" -> address), typed = "y")
    // The address may be tinted, as the test's own terminal decides.
    val asked = "(?s).*claude as \\S*a@example.com\\S* \\(organization Org\\\\x1b\\[31m\\).*"
    assert(yes.asked.head.matches(asked), yes.asked.head)
    val claude = agentsandbox.egress.LoginCatalog.Image.login("claude").get
    val tinted = LoginReports.described(claude, address, HostCommands.weakened(_, color = true))
    assert(tinted.startsWith(s"${HostCommands.weakened("a@example.com", color = true)} (organization"), tinted)
    assertEquals(
      (yes.answered, yes.allowed, yes.shown),
      (Vector("claude:email=a@example.com"), Vector("claude claude:email=a@example.com"), Vector("allowed")),
    )

  test("the question has no default: Enter and an unclear answer ask again, and an EOF discards the login"):
    val held = heldLine("claude" -> address)
    val repeated = settled(held, typed = "\n \nok\nyes\n")
    assertEquals((repeated.asked.size, repeated.asked.distinct.size), (4, 1))
    assertEquals(repeated.allowed.size, 1)
    val ended = settled(held, typed = "\n")
    assertEquals((ended.answered, ended.closed, ended.allowed), (Vector.empty, true, Vector.empty))

  test("a no, and a proxy that did not say that it stored the login, allow nothing"):
    val no = settled(heldLine("claude" -> address), typed = "n")
    assertEquals((no.answered, no.closed, no.allowed), (Vector.empty, true, Vector.empty))
    // The last two: the proxy ended after its write and before its line, or in the middle of the line.
    Vector(
      s"${LoginBrokering.HeldUnconfirmedHead}the disk is full\n" -> "the disk is full",
      "" -> "did not answer within",
      LoginBrokering.HeldStoredLine -> "did not answer within",
    ).foreach: (outcome, problem) =>
      val failed = settled(heldLine("claude" -> address), typed = "y", outcome)
      assertEquals(failed.allowed, Vector.empty, outcome)
      assert(failed.shown.head.contains(s"the claude login may not be stored: "), failed.shown.toString)
      assert(failed.shown.head.contains(problem), failed.shown.toString)

  test("an earlier line does not count as the answer's outcome, and a session that may still run is not asked about"):
    val earlier = heldLine("claude" -> address) + s"${LoginBrokering.HeldStoredLine}\n"
    assertEquals(settled(earlier, typed = "y", outcome = "").allowed, Vector.empty)
    val running = settled(heldLine("claude" -> address), typed = "y", ended = false)
    assertEquals((running.asked, running.answered, running.closed), (Vector.empty, Vector.empty, true))
    assert(running.shown.head.contains("did not confirm that the session ended"), running.shown.toString)

  test("a login that is absent, revoked, or without a usable address is not asked about, and the reason shows"):
    Vector(
      "" -> "the session completed none to an account",
      heldLine("claude" -> address) +
        // The clock can step back between the lines: the last line counts.
        LoginReport(at.minusSeconds(1), Map.empty).lineAfter(LoginReport.HeldHead) -> "the client revoked",
      heldLine("codex" -> ReportedLogin(id = Some("user-1"))) -> "no verified email address",
      heldLine("codex" -> ReportedLogin(id = Some("user-1"))) ->
        "user-1 is yours, launch with --egress-login codex:user=<id>",
      heldLine("claude" -> ReportedLogin(email = Some("a b@example.com"))) -> "claude login is discarded",
    ).foreach: (log, reason) =>
      val outcome = settled(log, typed = "y")
      assertEquals((outcome.asked, outcome.answered, outcome.closed), (Vector.empty, Vector.empty, true), log)
      assert(outcome.shown.head.contains(reason), outcome.shown.toString)

  test("a log that cannot be read closes the proxy's input, and says to log in again"):
    var closed = false
    val shown = LoginConfirmation.settle(
      true, Path.of("/nonexistent/proxy.log"), AgentSandboxLauncher.Reader(_ => fail("asked"), () => None),
      _ => fail("answered"), () => closed = true, (_, _) => fail("allowed"),
    )
    assert(closed && shown.head.contains("log in again with --accept-any-login"), shown.toString)
