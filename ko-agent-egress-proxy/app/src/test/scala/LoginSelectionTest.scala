package agentsandbox.egress

class LoginSelectionTest extends munit.FunSuite:
  import LoginFixtures.*

  test("EGRESS_LOGIN names a setting per login of the catalog, and the others stay brokered"):
    val selection = LoginSelection.parse(" claude=no-broker  codex=no-broker ", Catalog).toOption.get
    assertEquals(selection.brokered(Catalog).logins.map(_.name), Vector("opencode"))
    assertEquals(selection.spelled, "claude=no-broker codex=no-broker")
    assertEquals(LoginSelection.parse(selection.spelled, Catalog), Right(selection))
    assertEquals(LoginSelection.parse("", Catalog).map(_.brokered(Catalog)), Right(Catalog))
    assertEquals(LoginSelection.configured(Catalog, _ => None).brokered(Catalog), Catalog)

  test("a value that names no login, another setting or one login twice is refused, with the forms"):
    def refused(text: String) = LoginSelection.parse(text, Catalog).swap.toOption.get
    assertEquals(refused("pi=no-broker"), "'pi' names no login of the catalog; the logins are claude, codex, opencode")
    assertEquals(refused("codex=account=me@example.com"), "'account=me@example.com' is no setting of a login; " +
      "the form is <login>=no-broker")
    assertEquals(refused("codex"), "'codex' is not <login>=no-broker")
    assertEquals(
      refused("codex=no-broker codex=no-broker"),
      "the login codex is named twice; give one setting per login",
    )
    assertEquals(
      LoginSelection.parse("claude=no-broker", LoginCatalog(Vector.empty)),
      Left("'claude' names no login: the proxy image's catalog names none"),
    )
    val thrown = intercept[IllegalArgumentException](LoginSelection.configured(Catalog, _ => Some("codex"))).getMessage
    assertEquals(thrown, "EGRESS_LOGIN is 'codex'; 'codex' is not <login>=no-broker")

  test("a tunnel at a brokered login's host is refused with each option that would let it stand"):
    assertEquals(LoginSelection.tunnelProblem(Catalog, Set("example.com")), None)
    assertEquals(
      LoginSelection.tunnelProblem(Catalog, Set("api.anthropic.com")),
      Some(
        "the ruleset makes api.anthropic.com an opaque tunnel, where the proxy cannot broker the claude login; " +
          "remove the tunnel rule for api.anthropic.com, or launch with --egress-login=claude=no-broker",
      ),
    )
    // codex and opencode share auth.openai.com, so the tunnel needs both off.
    val shared = LoginSelection.tunnelProblem(Catalog, Set("auth.openai.com")).get
    assert(shared.endsWith("broker the codex and opencode logins; remove the tunnel rule for auth.openai.com, or " +
      "launch with --egress-login=codex=no-broker and --egress-login=opencode=no-broker"), shared)
    val codexOff = LoginSelection.parse("codex=no-broker", Catalog).toOption.get.brokered(Catalog)
    assert(LoginSelection.tunnelProblem(codexOff, Set("auth.openai.com")).get.contains("the opencode login;"))
    assertEquals(LoginSelection.tunnelProblem(codexOff, Set("chatgpt.com")), None)
    val line = LoginSelection.tunnelRefusal(shared)
    assertEquals(LoginSelection.tunnelProblemOf(line), Some(shared))
    assertEquals(LoginSelection.tunnelProblemOf(shared), None)
