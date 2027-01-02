package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.time.Instant

import agentsandbox.egress.{LoginCatalog, LoginReport, LoginSelection, ReportedLogin}

/** The banner's logins: the saved report per volume, the reports of this workspace's earlier runs, and the lines. */
class LoginReportsTest extends munit.FunSuite:

  private val directories = FunFixture[Path](
    _ => Files.createTempDirectory("login-reports"),
    directory => Files.walk(directory).sorted(java.util.Comparator.reverseOrder()).forEach(Files.delete),
  )

  private val Earlier = Instant.parse("2026-12-19T10:00:00.100Z")
  private val Later = Instant.parse("2026-12-19T10:00:00.200Z")
  private def report(at: Instant, email: String) = LoginReport(at, Map("claude" -> ReportedLogin(Some(email))))

  /** A volume created before every report of these tests. */
  private val existing = () => Some(Instant.parse("2026-12-19T09:00:00Z"))

  directories.test("a saved report is replaced only by a later one, per volume"): stateRoot =>
    LoginReports.save(stateRoot, "volume-a", report(Later, "b@example.com"), existing)
    LoginReports.save(stateRoot, "volume-a", report(Earlier, "a@example.com"), existing)
    assertEquals(LoginReports.saved(stateRoot, "volume-a"), Some(report(Later, "b@example.com")))
    assertEquals(LoginReports.saved(stateRoot, "volume-b"), None)
    LoginReports.save(stateRoot, "volume-a", report(Later.plusMillis(1), "c@example.com"), existing)
    assertEquals(LoginReports.saved(stateRoot, "volume-a").flatMap(_.logins("claude").email), Some("c@example.com"))
    // Saving a report that is already saved asks podman nothing.
    val known = LoginReports.saved(stateRoot, "volume-a").get
    LoginReports.save(stateRoot, "volume-a", known, () => fail("podman was asked about a saved report"))
    // A reset that removes the volume removes its report, so a volume created again under its name shows none.
    LoginReports.forget(stateRoot, "volume-a")
    assertEquals(LoginReports.saved(stateRoot, "volume-a"), None)
    LoginReports.forget(stateRoot, "volume-a")
    // A launch that waited at its prompt through a reset saves nothing: podman reports no volume, or a later one.
    LoginReports.save(stateRoot, "volume-a", report(Later, "b@example.com"), () => None)
    LoginReports.save(stateRoot, "volume-a", report(Later, "b@example.com"), () => Some(Later.plusSeconds(1)))
    assertEquals(LoginReports.saved(stateRoot, "volume-a"), None)
    // --reset-all removes every report, and keeps the lock, which lies outside their directory.
    LoginReports.save(stateRoot, "volume-b", report(Later, "b@example.com"), existing)
    LoginReports.forgetAll(stateRoot)
    assertEquals(LoginReports.saved(stateRoot, "volume-b"), None)
    LoginReports.forgetAll(stateRoot)

  directories.test("the latest report of this workspace's runs on the volume, whatever the time a log last changed"):
    logDir =>
      def run(name: String, volume: Option[String], lines: String*) =
        val directory = Files.createDirectories(logDir.resolve(name))
        volume.foreach(LoginReports.recordVolume(directory, _))
        Files.writeString(directory.resolve("proxy.log"), lines.map(line => s"2026-12-19T10:00:00Z $line\n").mkString)
      run("run-20261219T100000Z-aaaaaaaa", Some("volume-a"), report(Earlier, "a@example.com").line)
      run("run-20261219T100001Z-bbbbbbbb", Some("volume-a"), "allow x", report(Later, "b@example.com").line)
      run("run-20261219T100002Z-cccccccc", Some("volume-b"), report(Later.plusSeconds(1), "z@example.com").line)
      run("run-20261219T100003Z-dddddddd", None, report(Later.plusSeconds(2), "z@example.com").line)
      // A run-on-host proxy's log holds no report that counts.
      Files.writeString(logDir.resolve("run-20261219T100001Z-bbbbbbbb").resolve("proxy-sbt.log"),
        s"2026-12-19T10:00:00Z ${report(Later.plusSeconds(3), "h@example.com").line}\n")
      assertEquals(LoginReports.latestOfRuns(logDir, "volume-a"), Some(report(Later, "b@example.com")))
      // The podman machine's clock can run ahead of the host's, so a log can have changed before its report's instant.
      Files.setLastModifiedTime(
        logDir.resolve("run-20261219T100001Z-bbbbbbbb").resolve("proxy.log"),
        java.nio.file.attribute.FileTime.from(Earlier.minusSeconds(3600)),
      )
      assertEquals(LoginReports.latestOfRuns(logDir, "volume-a"), Some(report(Later, "b@example.com")))

  private val Hosts = LoginCatalog.Image.logins

  private def selected(settings: String) = LoginSelection.parse(settings, LoginCatalog.Image).toOption.get

  private def banner(
    stored: Option[Map[String, ReportedLogin]], settings: String, reachable: Vector[agentsandbox.egress.Login] = Hosts,
    fromFile: Set[String] = Set.empty, color: Boolean = false,
  ): Vector[String] =
    val report = stored.map(LoginReport(Instant.parse("2026-12-19T10:00:00Z"), _))
    LoginReports.bannerLines(report, selected(settings), reachable, fromFile, "F", color)

  private val Claude = ReportedLogin(Some("a@example.com"), Some("Org"), None, Some("user-1"))
  private val Codex = ReportedLogin(Some("c@example.com"), id = Some("user-2"))

  test("the banner has one line per login that the launch allows or the store has, and none for another"):
    assertEquals(
      banner(Some(Map("claude" -> Claude, "codex" -> Codex)), ""),
      Vector(
        "logins:",
        "  claude: refused, no account allowed; the store has a@example.com (user ID user-1, organization Org)",
        "  codex: refused, no account allowed; the store has c@example.com (user ID user-2)",
      ),
    )
    val settings = "claude:email=a@example.com codex:user=user-2 opencode:email=c@example.com"
    val all = Set("claude", "codex", "opencode")
    val lines = Vector(
      "  claude: a@example.com (logged in)", "  codex: user ID user-2 (logged in as c@example.com)",
      "  opencode: c@example.com",
    )
    val stored = Some(Map("claude" -> Claude, "codex" -> Codex))
    assertEquals(banner(stored, settings, fromFile = all), "logins (allowed in F):" +: lines)
    // Where the file gave only some of the accounts, each of those says that it is from the file.
    assertEquals(
      banner(stored, settings, fromFile = Set("codex")),
      Vector("logins:", lines(0), s"${lines(1)} (from F)", lines(2)),
    )
    // An allowed account is shown even where the rules allow none of the login's requests, since every launch shows
    // what the options file supplies.
    assertEquals(banner(Some(Map.empty), ""), Vector.empty)
    assertEquals(
      banner(stored, "codex:email=c@example.com", reachable = Hosts.filter(_.name == "claude")),
      Vector(
        "logins:",
        "  claude: refused, no account allowed; the store has a@example.com (user ID user-1, organization Org)",
        "  codex: c@example.com, unused: this launch allows none of the login's requests",
      ),
    )
    assertEquals(banner(stored, "", reachable = Vector.empty), Vector.empty)
    // Without a report, no account is marked.
    assertEquals(banner(None, "claude:email=a@example.com"), Vector("logins:", "  claude: a@example.com"))
    // A login that is not brokered has a line of its own (LaunchMessages.unbrokeredLoginLine).
    assertEquals(banner(Some(Map("claude" -> Claude)), "claude:no-broker"), Vector.empty)

  test("a refused login's line shows both accounts, and spells out what an attacker's names could hide"):
    val hidden = ReportedLogin(Some("a@example.com"), Some("Kenji\u2019s \u7d44\u7e54\u001b[31m"), None, Some("user-1"))
    val shown = "a@example.com (user ID user-1, organization Kenji\u2019s \u7d44\u7e54\\x1b[31m)"
    assertEquals(
      banner(Some(Map("claude" -> hidden)), "claude:email=b@example.com")(1),
      s"  claude: refused, the store has $shown, but this launch allows b@example.com",
    )
    // The ID shows only where user= accepts it.
    assertEquals(
      banner(Some(Map("opencode" -> ReportedLogin(id = Some("user-2")))), "")(1),
      "  opencode: refused, no account allowed; the store has no verified email address",
    )

  test("a login with several allowed accounts has one line, in their order, which marks the one logged in"):
    val settings = "claude:email=b@example.com claude:email=a@example.com claude:user=user-9"
    val stored = Some(Map("claude" -> Claude))
    val every = "b@example.com or a@example.com or user ID user-9"
    assertEquals(
      banner(stored, settings)(1), "  claude: b@example.com or a@example.com (logged in) or user ID user-9",
    )
    // Each setting that matches the one account is marked.
    assertEquals(
      banner(stored, "claude:user=user-1 claude:email=a@example.com")(1),
      "  claude: user ID user-1 (logged in as a@example.com) or a@example.com (logged in)",
    )
    assertEquals(
      banner(stored, "claude:email=a@example.com claude:user=user-1")(1),
      "  claude: a@example.com (logged in) or user ID user-1 (logged in as a@example.com)",
    )
    assertEquals(banner(Some(Map.empty), settings)(1), s"  claude: $every")
    // The mark is green, and each account keeps the color of its source.
    val (purple, green, off) = ("\u001b[38;5;207m", "\u001b[32m", "\u001b[0m")
    assertEquals(
      banner(stored, settings, color = true)(1),
      s"  claude: ${purple}b@example.com$off or ${purple}a@example.com$off $green(logged in)$off or " +
        s"${purple}user ID user-9$off",
    )
    assertEquals(
      banner(stored, settings, reachable = Vector.empty)(1),
      s"  claude: $every, unused: this launch allows none of the login's requests",
    )
    assertEquals(
      banner(Some(Map("claude" -> Codex)), settings)(1),
      s"  claude: refused, the store has c@example.com (user ID user-2), but this launch allows $every",
    )

  test("under --accept-any-login the banner leaves out the logins that the session may replace"):
    val stored = Some(Map("claude" -> Claude, "codex" -> Codex))
    assertEquals(
      banner(stored, "any codex:email=c@example.com"), Vector("logins:", "  codex: c@example.com (logged in)"),
    )

  test("a report that cannot be read is none, and a note says so"):
    assertEquals(
      LoginReports.readReport(throw java.nio.file.NoSuchFileException("proxy.log")),
      (None, Some("note: could not read the reported logins: proxy.log")),
    )

  test("a report counts for a volume only after the volume's creation, which podman prints in nanoseconds"):
    val created = LoginReports.createdAtOf("volume-a 1797674400150000000\n", "volume-a")
    assertEquals(created, Some(Instant.parse("2026-12-19T10:00:00.150Z")))
    assertEquals(LoginReports.createdAtOf("no such volume", "volume-a"), None)
    // Podman answers for a unique partial name, so an answer about another volume counts as none.
    assertEquals(LoginReports.createdAtOf("volume-a-backup 1797674400150000000", "volume-a"), None)
    // Earlier is at .100, Later at .200: a report from the volume's earlier instance does not count.
    assertEquals(
      LoginReports.current(Vector(report(Earlier, "a@example.com"), report(Later, "b@example.com")), created),
      Some(report(Later, "b@example.com")),
    )
    assertEquals(LoginReports.current(Vector(report(Earlier, "a@example.com")), created), None)
    assertEquals(LoginReports.current(Vector(report(Later, "b@example.com")), None), None)

  directories.test("a podman that does not report the volume's creation prevents the save, within the bound"):
    directory =>
      assume(!scala.util.Properties.isWin, "the fake podman is a shell script")
      val podman = directory.resolve("podman")
      Files.writeString(podman, "#!/bin/sh\nsleep 30\n")
      podman.toFile.setExecutable(true)
      val started = System.nanoTime()
      assertEquals(LoginReports.volumeCreatedAt(podman.toString, "volume-a", java.time.Duration.ofSeconds(1)), None)
      assert(System.nanoTime() - started < java.time.Duration.ofSeconds(10).toNanos)
      val answering = directory.resolve("podman-answering")
      Files.writeString(answering, "#!/bin/sh\necho 'volume-a 1797674400150000000'\n")
      answering.toFile.setExecutable(true)
      assertEquals(
        LoginReports.volumeCreatedAt(answering.toString, "volume-a"),
        Some(Instant.parse("2026-12-19T10:00:00.150Z")),
      )

