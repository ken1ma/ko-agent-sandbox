package agentsandbox.egress

class LoginSelectionTest extends munit.FunSuite:
  import LoginFixtures.*

  test("EGRESS_LOGIN names a setting per login of the catalog, and the others stay brokered"):
    val selection = LoginSelection.parse(" claude:no-broker  codex:no-broker ", Catalog).toOption.get
    assertEquals(selection.brokered(Catalog).logins.map(_.name), Vector("opencode"))
    assertEquals(selection.spelled, "claude:no-broker codex:no-broker")
    assertEquals(LoginSelection.parse(selection.spelled, Catalog), Right(selection))
    assertEquals(LoginSelection.parse("", Catalog).map(_.brokered(Catalog)), Right(Catalog))
    assertEquals(LoginSelection.configured(Catalog, _ => None).brokered(Catalog), Catalog)

  test("EGRESS_LOGIN's `any` is --accept-any-login, beside the settings, and no value of --egress-login"):
    val selection = LoginSelection.parse("claude:no-broker any codex:email=me@example.com", Catalog).toOption.get
    assert(selection.any)
    assertEquals(selection.spelled, "any claude:no-broker codex:email=me@example.com")
    assertEquals(LoginSelection.parse(selection.spelled, Catalog), Right(selection))
    assertEquals(selection.withoutAccount(Catalog).map(_.name), Vector("opencode"))
    assert(!LoginSelection.parse("claude:no-broker", Catalog).toOption.get.any)
    assert(LoginSelection.parseValue("any", Catalog).isLeft)

  test("a value that names no login or another setting, or one given twice, is refused, with the forms"):
    def refused(text: String) = LoginSelection.parse(text, Catalog).swap.toOption.get
    assertEquals(refused("pi:no-broker"), "'pi' names no login of the catalog; the logins are claude, codex, opencode")
    val forms = "<login>:email=<email>|user=<id>|no-broker"
    Vector(
      "broker", "email", "email:me@x.example", "Email=me@x.example", "account=me@x.example", "no-broker=x", "",
    ).foreach: setting =>
      assertEquals(refused(s"codex:$setting"), s"'$setting' is not a setting of a login; the form is $forms")
    Vector("codex", "codex=no-broker", "codex=email=me@example.com").foreach: value =>
      assertEquals(refused(value), s"'$value' is not $forms")
    assertEquals(
      refused("codex:no-broker codex:no-broker"),
      "codex:no-broker is given twice",
    )
    assertEquals(refused("codex:user=u codex:user=u"), "codex:user=u is given twice")
    assertEquals(
      LoginSelection.parse("claude:no-broker", LoginCatalog(Vector.empty)),
      Left("'claude' names no login: the proxy image's catalog names none"),
    )
    val thrown = intercept[IllegalArgumentException](LoginSelection.configured(Catalog, _ => Some("codex"))).getMessage
    assertEquals(thrown, s"EGRESS_LOGIN is 'codex'; 'codex' is not $forms")

  test("a setting allows one account by its address or its ID, exactly, and brokers the login"):
    val text = "claude:user=user=1 codex:email=me@example.com opencode:no-broker"
    val selection = LoginSelection.parse(text, Catalog).toOption.get
    assertEquals(selection.spelled, text)
    assertEquals(selection.brokered(Catalog).logins.map(_.name), Vector("claude", "codex"))
    assertEquals(
      selection.allowed(Catalog).map((login, allowed) => login.name -> allowed),
      Vector(
        "claude" -> Vector(AllowedAccount(AccountLabel.User, "user=1")),
        "codex" -> Vector(AllowedAccount(AccountLabel.Email, "me@example.com")),
      ),
    )
    val address = AllowedAccount(AccountLabel.Email, "me@example.com")
    assert(address.matches(StoredAccount(user = Some("u"), email = Some("me@example.com"))))
    assert(!address.matches(StoredAccount(user = Some("u"), email = Some("Me@example.com"))))
    // An address that the provider does not report as verified is not recorded, and matches no allowed account.
    assert(!address.matches(StoredAccount(user = Some("me@example.com"))))
    val id = AllowedAccount(AccountLabel.User, "u")
    assert(id.matches(StoredAccount(user = Some("u"))))
    assert(!id.matches(StoredAccount(email = Some("u"))))
    // The option that the banner shows has `<email>` where the user's own address goes.
    assertEquals(LoginSelection.allowingOption(Codex), Some("--egress-login codex:email=<email>"))

  test("a setting without an account, with another kind of name or by a label that the login lacks is refused"):
    def refused(text: String) = LoginSelection.parseValue(text, Catalog).swap.toOption.get
    assertEquals(refused("codex:email="), "the value of email= is empty")
    assertEquals(refused("codex:email=user-1"), "'user-1' is not an email address; a user ID goes after user=")
    assertEquals(refused("opencode:email=user-1"), "'user-1' is not an email address")
    assert(refused("codex:email=me @x.example").startsWith("the value of email= "))
    assertEquals(
      refused("opencode:user=user-1"),
      "the opencode login accepts no user=; give it as email=<email>",
    )
    Vector("codex:email=me@example.com codex:no-broker", "codex:no-broker codex:email=me@example.com").foreach: text =>
      assertEquals(
        LoginSelection.parse(text, Catalog),
        Left("the login codex has both no-broker and an allowed account; give one of the two"),
      )

  test("one login can have several allowed accounts, which EGRESS_LOGIN keeps in their order"):
    val text = "codex:email=a@example.com claude:email=me@example.com codex:email=b@example.com codex:user=u"
    val selection = LoginSelection.parse(text, Catalog).toOption.get
    assertEquals(selection.spelled, text)
    assertEquals(
      selection.allowed(Catalog).map((login, allowed) => login.name -> allowed.map(_.spelled)),
      Vector(
        "claude" -> Vector("email=me@example.com"),
        "codex" -> Vector("email=a@example.com", "email=b@example.com", "user=u"),
      ),
    )
    assertEquals(selection.withoutAccount(Catalog).map(_.name), Vector("opencode"))

  test("a tunnel at a brokered login's host is refused, and the refusal gives each option that would allow it"):
    assertEquals(LoginSelection.tunnelProblem(Catalog, Set("example.com")), None)
    assertEquals(
      LoginSelection.tunnelProblem(Catalog, Set("api.anthropic.com")),
      Some(
        "the ruleset makes api.anthropic.com an opaque tunnel, where the proxy cannot broker the claude login; " +
          "remove the tunnel rule for api.anthropic.com, or launch with --egress-login claude:no-broker",
      ),
    )
    // codex and opencode share auth.openai.com, so the tunnel needs both off.
    val shared = LoginSelection.tunnelProblem(Catalog, Set("auth.openai.com")).get
    assert(shared.endsWith("broker the codex and opencode logins; remove the tunnel rule for auth.openai.com, or " +
      "launch with --egress-login codex:no-broker and --egress-login opencode:no-broker"), shared)
    val codexOff = LoginSelection.parse("codex:no-broker", Catalog).toOption.get.brokered(Catalog)
    assert(LoginSelection.tunnelProblem(codexOff, Set("auth.openai.com")).get.contains("the opencode login;"))
    assertEquals(LoginSelection.tunnelProblem(codexOff, Set("chatgpt.com")), None)
    val line = LoginSelection.tunnelRefusal(shared)
    assertEquals(LoginSelection.tunnelProblemOf(line), Some(shared))
    assertEquals(LoginSelection.tunnelProblemOf(shared), None)
