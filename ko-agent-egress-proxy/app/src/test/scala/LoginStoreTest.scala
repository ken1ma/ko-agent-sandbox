package agentsandbox.egress

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}
import java.util.concurrent.{CompletableFuture, Executors, TimeUnit}
import scala.jdk.CollectionConverters.*
import scala.util.Using

object StoreFixtures:

  /** Skips a case that writes a store's file where the file system has no POSIX modes, as on Windows: the store
    * creates its file with one (VolumeLayout.replaceStoreFile), in the podman machine's Linux. */
  def assumePosix(): Unit =
    munit.Assertions.assume(
      java.nio.file.FileSystems.getDefault.supportedFileAttributeViews.contains("posix"),
      "the layout and the store set POSIX modes, which this file system lacks",
    )

/** The logins of a store, on a directory that stands for it. VolumeLayoutTest holds the store's lock in one process
  * against another. */
class LoginStoreTest extends munit.FunSuite:

  private val store = FunFixture[Path](
    _ =>
      StoreFixtures.assumePosix()
      Files.createTempDirectory("store"),
    directory => Using.resource(Files.walk(directory))(_.iterator.asScala.toVector).reverse.foreach(Files.delete),
  )

  private val Opaque = StoredLogin(
    Placeholder(TokenShape.Opaque, "sk-ant-oat01-ACCESSPH"), "sk-ant-oat01-real",
    Placeholder(TokenShape.Opaque, "REFRESHPH"), "real-refresh",
    None,
    StoredAccount(
      Some("user"), Some("org"), Some("project"), Vector("user:inference", "user:profile"), Some("a@example.com"),
      Some("Org \"é\"\n"), Some("Workspace"),
    ),
  )

  private val Jwt = StoredLogin(
    Placeholder(TokenShape.Jwt, "ACCESSSIG"), "header.claims.signature",
    Placeholder(TokenShape.Opaque, "REFRESHPH2"), "real-refresh-2",
    Some(Placeholder(TokenShape.Jwt, "IDSIG")),
    StoredAccount(),
  )

  test("an opaque placeholder is one string, and a JWT's is any header and claims with the login's signature"):
    assertEquals(Opaque.access.standingFor("anything"), Some("sk-ant-oat01-ACCESSPH"))
    assertEquals(Opaque.resolveAccess("sk-ant-oat01-ACCESSPH"), Some("sk-ant-oat01-real"))
    assertEquals(Opaque.resolveAccess("sk-ant-oat01-ACCESSPH "), None)
    assertEquals(Opaque.resolveRefresh("REFRESHPH"), Some("real-refresh"))
    assertEquals(Opaque.resolveRefresh("sk-ant-oat01-ACCESSPH"), None)
    assertEquals(Jwt.access.standingFor("header.claims.signature"), Some("header.claims.ACCESSSIG"))
    assertEquals(Jwt.access.standingFor("opaque"), None)
    // A client that kept the placeholder of an earlier refresh still holds the login's.
    assertEquals(Jwt.resolveAccess("older.claims.ACCESSSIG"), Some("header.claims.signature"))
    Vector("ACCESSSIG", "header.claims.signature", "header.claims.IDSIG", "a.b.ACCESSSIG.d").foreach: sent =>
      assertEquals(Jwt.resolveAccess(sent), None, sent)

  test("a login prints no token"):
    assert(!Opaque.toString.contains("real"), Opaque.toString)

  test("the file's text reads back as the logins that wrote it"):
    val logins = Map("claude" -> Opaque, "codex" -> Jwt)
    val text = LoginStore.text(logins)
    assertEquals(LoginStore.parse("logins", text), logins)
    assert(text.indexOf("\"claude\"") < text.indexOf("\"codex\""), text)
    assert(text.forall(char => char == '\n' || char >= 0x20 && char < 0x7f), text)
    assertEquals(LoginStore.parse("logins", LoginStore.text(Map.empty)), Map.empty[String, StoredLogin])

  private val Issued = IssuedToken(Placeholder(TokenShape.Jwt, "ISSUEDSIG"), "sk-ant-si-header.claims.real", 2_000_000L)

  private def holding(login: StoredLogin, issued: IssuedToken*) = login.copy(issued = issued.toVector)

  test("an issued token resolves beside the access token, and revokes and refreshes nothing"):
    val login = holding(Opaque, Issued)
    assertEquals(login.resolve("sk-ant-oat01-ACCESSPH"), Some("sk-ant-oat01-real"))
    assertEquals(login.resolve("sk-ant-si-header.claims.ISSUEDSIG"), Some("sk-ant-si-header.claims.real"))
    assertEquals(login.resolveAccess("sk-ant-si-header.claims.ISSUEDSIG"), None)
    assertEquals(login.resolveRefresh("sk-ant-si-header.claims.ISSUEDSIG"), None)
    assert(!login.toString.contains("real") && !Issued.toString.contains("real"))
    val another = IssuedToken(Placeholder(TokenShape.Opaque, "ANOTHER"), "another", 9_000_000L)
    val logins = Map("claude" -> holding(Opaque, Issued, another), "codex" -> Jwt)
    assertEquals(LoginStore.parse("logins", LoginStore.text(logins)), logins)

  store.test("every write drops the issued tokens that expired a day before, whichever login it changes"): directory =>
    val another = IssuedToken(Placeholder(TokenShape.Opaque, "ANOTHER"), "another", 9_000_000L)
    def at(seconds: Long) = LoginStore(directory, () => java.time.Instant.ofEpochSecond(seconds))
    val ended = Issued.ends + LoginStore.EndedKeptSeconds
    def issued() = at(0).logins()("claude").issued
    at(0).update(_ => (Map("claude" -> holding(Opaque, Issued, another)), ()))
    at(ended - 1).update(logins => (logins + ("codex" -> Jwt), ()))
    assertEquals(issued(), Vector(Issued, another))
    // A change that changes no login writes nothing, whatever ended.
    at(ended).update(logins => (logins, ()))
    assertEquals(issued(), Vector(Issued, another))
    at(ended).update(logins => (logins - "codex", ()))
    assertEquals(issued(), Vector(another))
    // A refresh, which changes only its login's other tokens, drops them too.
    at(another.ends + LoginStore.EndedKeptSeconds).update: logins =>
      (logins + ("claude" -> logins("claude").copy(accessToken = "renewed")), ())
    assertEquals(at(0).logins(), Map("claude" -> Opaque.copy(accessToken = "renewed")))

  test("a file that the proxy did not write is refused, naming the file and no token"):
    val text = LoginStore.text(Map("claude" -> Opaque))
    val issued = LoginStore.text(Map("claude" -> holding(Opaque, Issued)))
    Vector(
      issued.replace(", \"ends\": 2000000", "") -> "the login claude has an issued token without its end",
      issued.replace("\"token\": \"sk-ant-si-header.claims.real\", ", "") -> "an issued token without its value",
      text.replace("\"account\": ", "\"issued\": 7, \"account\": ") ->
        "the login claude's issued tokens are not a list",
      "" -> "no JSON object",
      "[]" -> "no JSON object",
      text.replace("\"opaque\"", "\"other\"") -> "a shape that is neither opaque nor jwt",
      text.replace("\"token\": \"sk-ant-oat01-real\"", "\"token\": \"with space\"") -> "outside visible ASCII",
      text.replace(", \"token\": \"sk-ant-oat01-real\"", "") -> "the login claude has no access token",
      text.replace("\"secret\": \"REFRESHPH\", ", "") -> "the login claude's refresh token has no secret",
      text.replace("\"scopes\": [\"user:inference\", \"user:profile\"], ", "") -> "has no scopes",
      text.replace("\"user\": \"user\"", "\"user\": 7") -> "a user is not a string",
      """{"claude": 7}""" -> "the login claude is not an object",
      """{"claude": {"access": 7}}""" -> "the login claude's access token is not an object",
    ).foreach: (broken, problem) =>
      val refusal = intercept[IllegalArgumentException](LoginStore.parse("/store/logins", broken)).getMessage
      assert(refusal.startsWith("/store/logins: ") && refusal.contains(problem), refusal)
      assert(!refusal.contains("sk-ant-oat01-real") && !refusal.contains("with space"), refusal)

  store.test("a store without a file holds no login, and a change writes the whole file"):
    directory =>
      val logins = LoginStore(directory)
      assertEquals(logins.logins(), Map.empty[String, StoredLogin])
      // A change that changes nothing writes nothing.
      assertEquals(logins.update(held => (held, held.size)), 0)
      assert(!Files.exists(directory.resolve(LoginStore.File)))
      assertEquals(logins.update(held => (held + ("claude" -> Opaque), "logged in")), "logged in")
      assertEquals(logins.logins(), Map("claude" -> Opaque))
      assertEquals(
        Files.readString(directory.resolve(LoginStore.File), UTF_8), LoginStore.text(Map("claude" -> Opaque)),
      )
      assertEquals(
        Using.resource(Files.list(directory))(_.iterator.asScala.map(_.getFileName.toString).toVector.sorted),
        Vector(VolumeLayout.StoreLockFile, LoginStore.File),
      )
      // Another handle on the directory, as another proxy's, reads the same logins.
      assertEquals(LoginStore(directory).logins(), Map("claude" -> Opaque))
      // What a proxy that died mid-write left beside the file is replaced by the next write, and no write leaves
      // a copy of the tokens beside the file.
      val leftover = directory.resolve(s"${LoginStore.File}.new")
      Files.writeString(leftover, "half a write")
      logins.update(held => (held + ("codex" -> Jwt), ()))
      assertEquals(logins.logins(), Map("claude" -> Opaque, "codex" -> Jwt))
      assert(!Files.exists(leftover))
      // A hard link to the store's file under the sibling's name is removed, never written through.
      Files.createLink(leftover, directory.resolve(LoginStore.File))
      logins.update(held => (held - "codex", ()))
      assertEquals(logins.logins(), Map("claude" -> Opaque))
      assert(!Files.exists(leftover))
      logins.update(held => (held + ("codex" -> Jwt), ()))
      logins.update(held => (held - "codex", ()))
      // A change that fails leaves the file, and the lock free for the next one.
      intercept[IllegalStateException](logins.update[Unit](_ => throw IllegalStateException("the exchange failed")))
      logins.update(held => (held - "claude", ()))
      assertEquals(logins.logins(), Map.empty[String, StoredLogin])

  store.test("a file that cannot be read is refused at every read, and a change leaves it"):
    directory =>
      Files.writeString(directory.resolve(LoginStore.File), "not the proxy's")
      val logins = LoginStore(directory)
      assert(intercept[IllegalArgumentException](logins.logins()).getMessage.contains(LoginStore.File))
      intercept[IllegalArgumentException](logins.update(held => (held + ("claude" -> Opaque), ())))
      assertEquals(Files.readString(directory.resolve(LoginStore.File)), "not the proxy's")

  store.test("threads of one process read and change the store in turn"):
    directory =>
      val logins = LoginStore(directory)
      val pool = Executors.newFixedThreadPool(8)
      try
        val tasks = (0 until 8).map: thread =>
          val task: Runnable = () =>
            (0 until 25).foreach: step =>
              if step % 5 == 0 then logins.update(held => (held + (s"login$thread" -> Opaque), ()))
              else logins.logins(): Unit
          CompletableFuture.runAsync(task, pool)
        tasks.foreach(_.get(60, TimeUnit.SECONDS))
        assertEquals(logins.logins().keySet, (0 until 8).map(thread => s"login$thread").toSet)
      finally pool.shutdownNow(): Unit

  store.test("a thread that holds the store's lock is refused a second one"):
    directory =>
      val logins = LoginStore(directory)
      intercept[IllegalStateException](logins.update(held => (held, logins.logins())))

  store.test("--reset-login drops one login under the lock, and touches nothing on an unsettled volume"): root =>
    val at = java.time.Instant.parse("2026-12-19T10:00:00Z")
    def dropped(name: String) = AgentEgressProxy.droppedLogin(root, name, () => at)
    // Without the version file, the root's entries are the sandbox's, a `store` among them.
    val legacy = Files.createDirectory(root.resolve(VolumeLayout.Store))
    Files.writeString(legacy.resolve("notes"), "the sandbox's")
    assertEquals(
      dropped("claude"),
      Right(Vector("the persistent volume's store holds no claude login", s"logins reported: $at {}")),
    )
    assertEquals(Using.resource(Files.list(legacy))(_.iterator.asScala.map(_.getFileName.toString).toSet), Set("notes"))
    Files.delete(legacy.resolve("notes"))
    Files.delete(legacy)
    Files.writeString(root.resolve(VolumeLayout.VersionFile), VolumeLayout.VersionText)
    // A `store` that is a symlink is refused, as the layout container refuses it.
    val elsewhere = Files.createTempDirectory("elsewhere")
    Files.createSymbolicLink(root.resolve(VolumeLayout.Store), elsewhere)
    assertEquals(dropped("claude").left.map(_(0)), Left(VolumeLayout.VolumeEditExit))
    assertEquals(Files.list(elsewhere).count(), 0L)
    Files.delete(root.resolve(VolumeLayout.Store))
    Files.delete(elsewhere)
    val directory = Files.createDirectory(root.resolve(VolumeLayout.Store))
    LoginStore(directory).update(logins => (logins + ("claude" -> Opaque) + ("codex" -> Jwt), ()))
    // The report's instant is read under the lock of the write that it reports: a read of the store waits for it.
    val readerDone = java.util.concurrent.CountDownLatch(1)
    var readerWaited = false
    val reportedAt = AgentEgressProxy.droppedLogin(root, "claude", () =>
      val reader = Thread(() =>
        LoginStore(directory).logins()
        readerDone.countDown())
      reader.start()
      readerWaited = !readerDone.await(300, java.util.concurrent.TimeUnit.MILLISECONDS)
      at)
    assert(readerWaited, "a read of the store finished while the reset held its lock")
    assert(readerDone.await(5, java.util.concurrent.TimeUnit.SECONDS))
    assertEquals(
      reportedAt,
      Right(
        Vector(
          "dropped the claude login from the persistent volume's store",
          s"logins reported: $at {\"codex\": {}}",
        ),
      ),
    )
    assertEquals(LoginStore(directory).logins().keySet, Set("codex"))
    assertEquals(dropped("claude").map(_.head), Right("the persistent volume's store holds no claude login"))
    assertEquals(dropped("pi"), Left((AgentEgressProxy.RefusedExit, "'pi' names no login of the catalog")))
    // `all` drops every login of the store, one that the catalog does not name included.
    LoginStore(directory).update(logins => (logins + ("claude" -> Opaque) + ("pi" -> Jwt), ()))
    assertEquals(
      dropped("all"),
      Right(
        Vector(
          "dropped the claude login from the persistent volume's store",
          "dropped the codex login from the persistent volume's store",
          "dropped the pi login from the persistent volume's store",
          s"logins reported: $at {}",
        ),
      ),
    )
    assertEquals(
      dropped("all"),
      Right(Vector("the persistent volume's store holds no login", s"logins reported: $at {}")),
    )
    // A name from the store's file prints escaped: one line per login, no control character, one report.
    val planted = "pi\nlogins reported: 2099-01-01T00:00:00Z {\"claude\": {\"email\": \"x@example.com\"}}\u001b[2J"
    LoginStore(directory).update(logins => (logins + (planted -> Jwt), ()))
    val lines = dropped("all").toOption.get
    assertEquals(lines.size, 2)
    assert(lines.forall(_.forall(char => char >= 0x20 && char < 0x7f)), lines)
    assertEquals(lines.mkString("\n").linesIterator.count(_.startsWith(LoginReport.LineHead)), 1)
    assertEquals(lines.last, s"logins reported: $at {}")
    Files.writeString(root.resolve(VolumeLayout.VersionFile), """{"layout": "9.9"}""")
    assertEquals(dropped("claude").left.map(_(0)), Left(VolumeLayout.UnknownLayoutExit))
    // The reset gives no shell on the volume, so its step is the launch, whose refusal gives one.
    Files.delete(root.resolve(VolumeLayout.VersionFile))
    Files.createDirectory(root.resolve(VolumeLayout.VersionFile))
    val irregular = dropped("claude")
    assertEquals(irregular.left.map(_(0)), Left(VolumeLayout.VolumeEditExit))
    assert(irregular.left.exists(_(1).endsWith("; launch once, which says how")), irregular)
