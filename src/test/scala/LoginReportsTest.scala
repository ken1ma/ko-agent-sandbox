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
    // A report that is already saved asks podman nothing.
    val known = LoginReports.saved(stateRoot, "volume-a").get
    LoginReports.save(stateRoot, "volume-a", known, () => fail("podman was asked about a saved report"))
    // A reset that removes the volume removes its report, so a volume created again under its name shows none.
    LoginReports.forget(stateRoot, "volume-a")
    assertEquals(LoginReports.saved(stateRoot, "volume-a"), None)
    LoginReports.forget(stateRoot, "volume-a")
    // A launch that waited at its prompt through a reset saves nothing: podman names no volume, or a later one.
    LoginReports.save(stateRoot, "volume-a", report(Later, "b@example.com"), () => None)
    LoginReports.save(stateRoot, "volume-a", report(Later, "b@example.com"), () => Some(Later.plusSeconds(1)))
    assertEquals(LoginReports.saved(stateRoot, "volume-a"), None)
    // --reset-all removes every report, the lock outside them staying.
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

  test("the banner names each login's address and names, and what this launch does at its hosts"):
    val at = Instant.parse("2026-12-19T10:00:00Z")
    val saved = LoginReport(
      at,
      Map(
        "claude" ->
          ReportedLogin(Some("a@example.com"), Some("Kenji\u2019s \u7d44\u7e54\u001b[31m"), None, Some("user-1")),
        "opencode" -> ReportedLogin(id = Some("user-2")),
        "gone" -> ReportedLogin(),
      ),
    )
    val brokered = LoginReports.bannerLines(Some(saved), LoginSelection(Vector.empty), Set.empty)
    assertEquals(
      brokered,
      Vector(
        "logins in the persistent volume's store, as last reported; a client's active account can differ:",
        "  claude: a@example.com (account ID user-1, organization Kenji\u2019s \u7d44\u7e54\\x1b[31m); no other " +
          "credential is refused at api.anthropic.com; --egress-login=claude=email=<email> declares your account",
        // The ID shows only where account-id= takes it.
        "  opencode: no verified email address; no other credential is refused at api.openai.com; " +
          "--egress-login=opencode=email=<email> declares your account",
      ),
    )
    val locked = LoginReports.bannerLines(Some(saved), LoginSelection(Vector.empty), Set("api.anthropic.com"))
    assert(locked(1).contains("; the proxy refuses this login's requests at api.anthropic.com, which is " +
      "credential-locked; --egress-login=claude=email=<email> "), locked)
    def declaring(setting: String) =
      val selection = LoginSelection.parse(s"claude=$setting", LoginCatalog.Image).toOption.get
      LoginReports.bannerLines(Some(saved), selection, Set("api.anthropic.com"))(1)
    Vector("email=a@example.com", "account-id=user-1").foreach: setting =>
      assert(declaring(setting).endsWith("; the account that this launch declares"), declaring(setting))
    Vector("email=b@example.com", "account-id=user-2").foreach: setting =>
      assert(
        declaring(setting).endsWith(s"; not the account that this launch declares, $setting: the proxy refuses the " +
          "login's requests until a sign-in to that account"),
        declaring(setting),
      )
    val off = LoginSelection.parse("claude=no-broker", LoginCatalog.Image).toOption.get
    assert(LoginReports.bannerLines(Some(saved), off, Set.empty)(1).endsWith("; not brokered in this launch"))
    // An empty store does not say that no client is signed in.
    assertEquals(
      LoginReports.bannerLines(Some(LoginReport(at, Map.empty)), off, Set.empty),
      Vector(
        "logins in the persistent volume's store: none, as last reported; a client can hold a sign-in that is not " +
          "brokered",
      ),
    )
    assertEquals(LoginReports.bannerLines(None, LoginSelection(Vector.empty), Set.empty), Vector.empty)

  test("a report that cannot be read costs the lines, and a note says so"):
    assertEquals(
      LoginReports.bannerAfterReading(LoginSelection(Vector.empty), Set.empty)(
        throw java.nio.file.NoSuchFileException("proxy.log"),
      ),
      Vector("note: could not read the reported logins: proxy.log"),
    )

  test("a report counts for a volume only after the volume's creation, which podman prints in nanoseconds"):
    val created = LoginReports.createdAtOf("volume-a 1797674400150000000\n", "volume-a")
    assertEquals(created, Some(Instant.parse("2026-12-19T10:00:00.150Z")))
    assertEquals(LoginReports.createdAtOf("no such volume", "volume-a"), None)
    // Podman answers for a unique partial name, so an answer about another volume stands for none.
    assertEquals(LoginReports.createdAtOf("volume-a-backup 1797674400150000000", "volume-a"), None)
    // Earlier is at .100, Later at .200: a report from the volume's earlier instance does not count.
    assertEquals(
      LoginReports.current(Vector(report(Earlier, "a@example.com"), report(Later, "b@example.com")), created),
      Some(report(Later, "b@example.com")),
    )
    assertEquals(LoginReports.current(Vector(report(Earlier, "a@example.com")), created), None)
    assertEquals(LoginReports.current(Vector(report(Later, "b@example.com")), None), None)

  directories.test("a podman that does not answer the volume's creation costs the save, within the bound"):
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

