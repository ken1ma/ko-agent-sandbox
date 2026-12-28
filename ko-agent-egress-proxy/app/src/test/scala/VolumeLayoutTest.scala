// The persistent volume's layout and store (VolumeLayout), on a directory that stands for the volume. Two layout
// containers on one volume, and podman's `subpath` mounts, are measured with podman (doc/design.md, "The persistent
// volume's store", "Measured").

package agentsandbox.egress

import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, StandardOpenOption}
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.{CompletableFuture, TimeUnit}
import scala.jdk.CollectionConverters.*
import scala.util.{Try, Using}

import VolumeLayout.*

class VolumeLayoutTest extends munit.FunSuite:

  /** A directory that stands for a volume's root, made writable again and removed after the test, since the layout
    * leaves the root unwritable. The layout sets POSIX modes in the podman machine's Linux; on a host without them,
    * as on Windows, these cases are skipped and the parsers' cases run. */
  private val volume = FunFixture[Path](
    _ =>
      StoreFixtures.assumePosix()
      Files.createTempDirectory("volume"),
    root =>
      Using.resource(Files.walk(root))(_.iterator.asScala.toVector).filter(Files.isDirectory(_))
        .foreach(Files.setPosixFilePermissions(_, PosixFilePermissions.fromString("rwx------")))
      Using.resource(Files.walk(root))(_.iterator.asScala.toVector).reverse.foreach(Files.delete),
  )

  private def entries(directory: Path): Vector[String] =
    Using.resource(Files.list(directory))(_.iterator.asScala.map(_.getFileName.toString).toVector.sorted)

  private def write(file: Path, text: String): Path =
    Files.createDirectories(file.getParent)
    Files.writeString(file, text)

  private def writable(root: Path): Unit =
    Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxr-xr-x"))

  private def mode(path: Path): String = PosixFilePermissions.toString(Files.getPosixFilePermissions(path))

  /** A volume as a session under layout 0.0 leaves it: agent directories, a file, and entries named `home` and
    * `store`. */
  private def legacy(root: Path): Unit =
    write(root.resolve(".claude/settings.json"), "claude")
    write(root.resolve("notes.txt"), "notes")
    write(root.resolve("home/kept"), "home")
    write(root.resolve("store/kept"), "store")

  private def assertSettled(root: Path): Unit =
    assertEquals(entries(root), RootEntries.toVector.sorted)
    assertEquals(Files.readString(root.resolve(VersionFile)), VersionText)
    assertEquals(mode(root), "r-xr-xr-x")
    assertEquals(mode(root.resolve(Store)), "rwx------")

  volume.test("a volume without the version file keeps every root entry under home, home and store included"):
    root =>
      legacy(root)
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector(".claude", "home", "notes.txt", "store"))
      assertEquals(Files.readString(root.resolve("home/.claude/settings.json")), "claude")
      assertEquals(Files.readString(root.resolve("home/home/kept")), "home")
      assertEquals(Files.readString(root.resolve("home/store/kept")), "store")
      assertEquals(entries(root.resolve(Store)), Vector.empty)

  volume.test("a new volume gets the layout, and a settled one stays as it is"):
    root =>
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      write(root.resolve("home/.codex/auth.json"), "codex")
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector(".codex"))

  volume.test("a move stopped after each step completes at the next run with every entry at its path under home"):
    root =>
      // Stopped mid-move: the staging directory holds part of the entries, the root the rest, and the version file
      // went unwritten, or was written only under its temporary name.
      write(root.resolve(s"$Staging/.claude/settings.json"), "claude")
      write(root.resolve("notes.txt"), "notes")
      write(root.resolve(s"$VersionFile.new"), VersionText)
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector(".claude", s"$VersionFile.new", "notes.txt"))

  volume.test("a move stopped twice before the version file's rename completes, keeping a file of the old name"):
    root =>
      // The first run's temporary file, which the second run moved, the second run's own, and a session's file named
      // as a temporary file with a fixed name would be.
      write(root.resolve(s"$Staging/$VersionFile.1.new"), VersionText)
      write(root.resolve(s"$VersionFile.2.new"), VersionText)
      write(root.resolve(s"$VersionFile.new"), "session")
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(
        entries(root.resolve(Home)), Vector(s"$VersionFile.1.new", s"$VersionFile.2.new", s"$VersionFile.new"),
      )
      assertEquals(Files.readString(root.resolve(s"$Home/$VersionFile.new")), "session")

  volume.test("a root entry whose name is in no character set moves into home as it is"):
    root =>
      // The JVM decodes such a name with a replacement character, which no longer names the entry when encoded again.
      val created = Try(
        ProcessBuilder(
          "python3", "-c", "import os, sys; open(os.path.join(os.fsencode(sys.argv[1]), b'caf\\xe9'), 'w').write('x')",
          root.toString,
        ).inheritIO().start().waitFor(),
      )
      assume(created.toOption.contains(0), "needs python3 to create a name outside UTF-8")
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)).size, 1)

  volume.test("a staging entry that is a symlink is refused before any entry moves"):
    root =>
      write(root.resolve("z/kept"), "z")
      write(root.resolve("a"), "a")
      Files.createSymbolicLink(root.resolve(Staging), Path.of("z"))
      val refused = settle(root)
      assert(refused.left.exists(_.reason.startsWith(s"$Staging is not a directory")), refused)
      assertEquals(Files.readString(root.resolve("a")), "a")
      assertEquals(entries(root.resolve("z")), Vector("kept"))

  volume.test("a FIFO planted at the lock's name never makes the layout wait for a reader"):
    root =>
      val made = Try(ProcessBuilder("mkfifo", root.resolve(LockFile).toString).inheritIO().start().waitFor())
      assume(made.toOption.contains(0), "needs mkfifo")
      val settling = CompletableFuture.supplyAsync(() => Try(settle(root)))
      // Whether the lock on a FIFO succeeds or fails, the run ends.
      assert(Try(settling.get(10, TimeUnit.SECONDS)).isSuccess, "the layout waited on the FIFO")

  volume.test("a stop after the version file completes the layout"):
    root =>
      write(root.resolve(s"$Staging/notes.txt"), "notes")
      write(root.resolve(VersionFile), VersionText)
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector("notes.txt"))

  volume.test("a stop before the rename to home completes with the store's entries kept"):
    root =>
      write(root.resolve(s"$Staging/notes.txt"), "notes")
      write(root.resolve(VersionFile), VersionText)
      write(root.resolve(s"$Store/$PlaceholdersFile"), placeholdersText(Vector("A@anthropic" -> "p")))
      assertEquals(settle(root), Right(()))
      assertEquals(entries(root.resolve(Home)), Vector("notes.txt"))
      assertEquals(entries(root.resolve(Store)), Vector(PlaceholdersFile))

  volume.test("the layout refuses a root entry whose name is also in the staging directory, and moves nothing"):
    root =>
      write(root.resolve(s"$Staging/settings.json"), "staged")
      write(root.resolve("settings.json"), "root")
      write(root.resolve("notes.txt"), "notes")
      val refused = settle(root)
      assertEquals(refused.left.map(_.exit), Left(VolumeEditExit))
      assert(refused.left.exists(_.reason.contains(s"settings.json and $Staging/settings.json")), refused)
      assertEquals(Files.readString(root.resolve(s"$Staging/settings.json")), "staged")
      assertEquals(Files.readString(root.resolve("settings.json")), "root")
      assert(Files.exists(root.resolve("notes.txt")))
      assert(!Files.exists(root.resolve(VersionFile)))

  volume.test("every run refuses entries seeded at a settled root, and shows them and home's entry of the same name"):
    root =>
      assertEquals(settle(root), Right(()))
      write(root.resolve("home/.claude/settings.json"), "before")
      // A launcher from before the layout seeds its agent directories between the move and the mode change.
      writable(root)
      write(root.resolve(".claude/settings.json"), "since")
      write(root.resolve(".kiro/settings.json"), "since")
      for _ <- 1 to 2 do
        val refused = settle(root)
        assertEquals(refused.left.map(_.exit), Left(VolumeEditExit))
        val reason = refused.left.map(_.reason).merge.toString
        assert(reason.contains("the root holds .claude, .kiro"), reason)
        assert(reason.contains("home/.claude holds the state from before the move"), reason)
        assert(!reason.contains("home/.kiro"), reason)
        assertEquals(mode(root), "r-xr-xr-x")
      assertEquals(Files.readString(root.resolve("home/.claude/settings.json")), "before")

  volume.test("a version file of another layout is refused, and the volume stays as it is"):
    root =>
      write(root.resolve(VersionFile), """{"layout": "0.2"}""" + "\n")
      write(root.resolve("notes.txt"), "notes")
      val refused = settle(root)
      assertEquals(refused.left.map(_.exit), Left(UnknownLayoutExit))
      assert(refused.left.exists(_.reason.contains("update the launcher")), refused)
      assert(Files.exists(root.resolve("notes.txt")))

  volume.test("a version file that is a directory or a symlink is refused with the step to rename it, not an update"):
    root =>
      write(root.resolve("notes.txt"), "notes")
      write(root.resolve("target"), VersionText)
      val versionFile = root.resolve(VersionFile)
      for plant <- Vector(
          () => Files.createDirectory(versionFile), () => Files.createSymbolicLink(versionFile, Path.of("target")),
        )
      do
        plant()
        val refused = settle(root)
        assertEquals(refused.left.map(_.exit), Left(VolumeEditExit))
        assert(refused.left.exists(_.reason.endsWith("is not a regular file; rename it")), refused)
        assert(Files.exists(root.resolve("notes.txt")))
        Files.delete(versionFile)
      Files.createDirectory(root.resolve("renamed"))
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector("notes.txt", "renamed", "target"))

  volume.test("a settled volume's damaged version file is refused with the step to restore it, which keeps the store"):
    root =>
      // The shell that a refusal gives runs as uid 0, which can change the directory whatever its mode is. So the
      // mode stays as it was.
      def byHand(change: => Unit): Unit =
        val before = Files.getPosixFilePermissions(root)
        writable(root)
        change
        Files.setPosixFilePermissions(root, before)
      def damagedThenRestored(): Unit =
        byHand:
          Files.delete(root.resolve(VersionFile))
          Files.createDirectory(root.resolve(VersionFile))
        val refused = settle(root)
        assertEquals(refused.left.map(_.exit), Left(VolumeEditExit))
        val step = "replace it with a file of the one line {\"layout\": \"0.1\"}"
        assert(refused.left.exists(_.reason.endsWith(step)), refused)
        // A user who stops after the removal gets the step again, and the store stays where it is.
        byHand(Files.delete(root.resolve(VersionFile)))
        val stopped = settle(root)
        assertEquals(stopped.left.map(_.exit), Left(VolumeEditExit))
        assert(stopped.left.exists(_.reason.contains("is missing; make it a file of the one line")), stopped)
        assertEquals(entries(root.resolve(Store)), Vector("logins"))
        byHand(write(root.resolve(VersionFile), "{\"layout\": \"0.1\"}\n"))
      assertEquals(settle(root), Right(()))
      write(root.resolve(s"$Store/logins"), "token")
      damagedThenRestored()
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector.empty)
      assertEquals(entries(root.resolve(Store)), Vector("logins"))
      byHand(Files.delete(root.resolve(Home)))
      damagedThenRestored()
      assert(settle(root).left.exists(_.reason.startsWith(s"$Home is missing")))
      assertEquals(entries(root.resolve(Store)), Vector("logins"))

  volume.test("a damaged version file on a volume from before the layout is renamed, and its home and store move too"):
    root =>
      legacy(root)
      Files.createDirectory(root.resolve(VersionFile))
      val refused = settle(root)
      assertEquals(refused.left.map(_.exit), Left(VolumeEditExit))
      assert(refused.left.exists(_.reason.endsWith("is not a regular file; rename it")), refused)
      Files.move(root.resolve(VersionFile), root.resolve("renamed"))
      assertEquals(settle(root), Right(()))
      assertSettled(root)
      assertEquals(entries(root.resolve(Home)), Vector(".claude", "home", "notes.txt", "renamed", "store"))
      assertEquals(entries(root.resolve(Store)), Vector.empty)

  volume.test("a missing home, and a home that is a file, are each refused with a step that settles the volume"):
    root =>
      assertEquals(settle(root), Right(()))
      writable(root)
      Files.delete(root.resolve(Home))
      val missing = settle(root)
      assertEquals(missing.left.map(_.exit), Left(VolumeEditExit))
      assert(missing.left.exists(_.reason.startsWith(s"$Home is missing; make a directory")), missing)
      writable(root)
      write(root.resolve(Home), "kept")
      val file = settle(root)
      assertEquals(file.left.map(_.exit), Left(VolumeEditExit))
      assert(file.left.exists(_.reason.startsWith(s"$Home is not a directory; rename it, make a directory")), file)
      writable(root)
      Files.move(root.resolve(Home), root.resolve("renamed"))
      Files.createDirectory(root.resolve(Home))
      Files.move(root.resolve("renamed"), root.resolve(Home).resolve("renamed"))
      assertEquals(settle(root), Right(()))
      assertSettled(root)

  volume.test("a home or a store that is not a directory, a symlink included, is refused"):
    root =>
      write(root.resolve(VersionFile), VersionText)
      Files.createDirectory(root.resolve(Home))
      Files.createSymbolicLink(root.resolve(Store), root.resolve(Home).getFileName)
      val refused = settle(root)
      assert(refused.left.exists(_.reason.startsWith(s"$Store is not a directory")), refused)

  // ---------------------------------------------------------------------------
  // The store
  // ---------------------------------------------------------------------------

  volume.test("the store keeps the first placeholder proposed for an entry and adds entries beside it"):
    store =>
      assertEquals(keepPlaceholders(store, Vector("GH_TOKEN@github" -> "first")), Map("GH_TOKEN@github" -> "first"))
      assertEquals(
        keepPlaceholders(store, Vector("GH_TOKEN@github" -> "second", "CODEX_API_KEY@openai" -> "other")),
        Map("GH_TOKEN@github" -> "first", "CODEX_API_KEY@openai" -> "other"),
      )
      assertEquals(keepPlaceholders(store, Vector("CODEX_API_KEY@openai" -> "third")), Map(
        "GH_TOKEN@github" -> "first", "CODEX_API_KEY@openai" -> "other",
      ))
      assertEquals(entries(store), Vector(StoreLockFile, PlaceholdersFile))
      val text = Files.readString(store.resolve(PlaceholdersFile), StandardCharsets.UTF_8)
      assert(text.startsWith("# "), text)
      assert(text.endsWith("GH_TOKEN@github first\nCODEX_API_KEY@openai other\n"), text)

  volume.test("a placeholders file that does not parse is refused, naming the file"):
    store =>
      for text <- Vector("GH_TOKEN@github\n", "GH_TOKEN first\n", "A@a x\nA@a y\n", "A@a two words\n") do
        write(store.resolve(PlaceholdersFile), text)
        val refused = intercept[IllegalArgumentException](keepPlaceholders(store, Vector("A@a" -> "p")))
        assert(refused.getMessage.startsWith(store.resolve(PlaceholdersFile).toString), refused.getMessage)

  /** A JVM of its own that runs StoreLockProcess, since one JVM cannot hold a file lock against itself. The
    * classpath comes from the classes' own locations: sbt loads the test classes through class loaders of its own,
    * which `java.class.path` does not name. */
  private def storeProcess(arguments: String*): Process =
    val javaCommand = ProcessHandle.current.info.command.orElseThrow()
    val classpath = Vector(StoreLockProcess.getClass, VolumeLayout.getClass, classOf[scala.Product], Predef.getClass)
      .map(loaded => Path.of(loaded.getProtectionDomain.getCodeSource.getLocation.toURI).toString).distinct
    val main = StoreLockProcess.getClass.getName.stripSuffix("$")
    // -XX:-UsePerfData: without the flag, each JVM locks an hsperfdata file of its own, and another JVM's startup can
    // hold that lock for a moment. The JVM then prints a warning to the stdout that `printed` reads.
    val command = Vector(javaCommand, "-XX:-UsePerfData", "-cp", classpath.mkString(java.io.File.pathSeparator), main)
    ProcessBuilder((command ++ arguments)*).redirectError(ProcessBuilder.Redirect.INHERIT).start()

  private def printed(process: Process): String =
    String(process.getInputStream.readAllBytes, StandardCharsets.UTF_8).trim

  /** Starts each process in turn and runs `body` with them. Each started process is killed, and waited for, however
    * a later start or `body` ends, so the fixture removes no directory that a process still uses. */
  private def withProcesses[A](starts: Seq[() => Process])(body: Vector[Process] => A): A =
    starts match
      case Seq() => body(Vector.empty)
      case start +: rest =>
        val process = start()
        try withProcesses(rest)(others => body(process +: others))
        finally process.destroyForcibly().waitFor(): Unit

  volume.test("a store lock that another process holds keeps a proposal waiting until that process dies"):
    store =>
      withProcesses(Seq(() => storeProcess("hold", store.toString))): started =>
        val holder = started.head
        assertEquals(firstLine(holder), "locked")
        withProcesses(Seq(() => storeProcess("keep", store.toString, "A@a", "second"))): keepers =>
          val keeper = keepers.head
          assert(!keeper.waitFor(2, TimeUnit.SECONDS), "the proposal was kept while another process held the lock")
          holder.destroyForcibly().waitFor()
          assert(keeper.waitFor(60, TimeUnit.SECONDS), "the proposal still waits after the holder died")
          assertEquals(printed(keeper), "second")

  volume.test("processes that propose at once all get the one placeholder that the store keeps"):
    store =>
      withProcesses((1 to 4).map(index => () => storeProcess("keep", store.toString, "A@a", s"p$index"))): keepers =>
        val kept = keepers.map: keeper =>
          assert(keeper.waitFor(60, TimeUnit.SECONDS), "a proposal did not finish")
          printed(keeper)
        assertEquals(kept.distinct.size, 1, kept)
        assert(kept.head.matches("p[1-4]"), kept)

  private def firstLine(process: Process): String =
    java.io.BufferedReader(java.io.InputStreamReader(process.getInputStream)).readLine()

  volume.test("readers of the logins share the store's lock, and a change waits for every reader to leave"):
    store =>
      withProcesses(Seq(() => storeProcess("share", store.toString))): started =>
        val reader = started.head
        assertEquals(firstLine(reader), "locked")
        withProcesses(Seq(() => storeProcess("logins", store.toString))): readers =>
          assert(readers.head.waitFor(60, TimeUnit.SECONDS), "a read waited for another process's shared lock")
          assertEquals(printed(readers.head), "0")
        withProcesses(Seq(() => storeProcess("keep", store.toString, "A@a", "kept"))): writers =>
          val writer = writers.head
          assert(!writer.waitFor(2, TimeUnit.SECONDS), "the store changed while another process read it")
          reader.destroyForcibly().waitFor()
          assert(writer.waitFor(60, TimeUnit.SECONDS), "the change still waits after the reader died")
          assertEquals(printed(writer), "kept")

  volume.test("a read of the logins waits while another process holds the store's lock for a change"):
    store =>
      withProcesses(Seq(() => storeProcess("hold", store.toString))): started =>
        val holder = started.head
        assertEquals(firstLine(holder), "locked")
        withProcesses(Seq(() => storeProcess("logins", store.toString))): readers =>
          val reader = readers.head
          assert(!reader.waitFor(2, TimeUnit.SECONDS), "the logins were read while another process changed them")
          holder.destroyForcibly().waitFor()
          assert(reader.waitFor(60, TimeUnit.SECONDS), "the read still waits after the holder died")
          assertEquals(printed(reader), "0")

  test("a proxy's log reports each preset credential's placeholder, stamped or not"):
    val log = Vector(
      "2026-12-15T00:00:00Z brokered credentials: GH_TOKEN@api.github.com",
      s"2026-12-15T00:00:00Z ${placeholderLine("GH_TOKEN@github", "ghp_abc")}",
      placeholderLine("CODEX_API_KEY@openai", "xyz"),
    ).mkString("\n")
    assertEquals(reportedPlaceholders(log), Map("GH_TOKEN@github" -> "ghp_abc", "CODEX_API_KEY@openai" -> "xyz"))

  volume.test("a proxy with a store substitutes the stored placeholder, and one without keeps the proposed one"):
    store =>
      val entry = CredentialCatalog.entry("GH_TOKEN@github").get
      def selected(placeholder: String) =
        entry.targets.map(BrokeredCredential(_, placeholder, "value", Some(entry))) :+
          BrokeredCredential(CredentialGrammar.parseBinding("K@a.example").toOption.get, "bound", "v")
      val withStore = Map(StoreVariable -> store.toString).get
      def placeholders(credentials: Vector[BrokeredCredential]) = credentials.map(_.placeholder)
      assertEquals(placeholders(AgentEgressProxy.keepStoredPlaceholders(selected("one"), withStore)),
        Vector("one", "one", "bound"))
      assertEquals(placeholders(AgentEgressProxy.keepStoredPlaceholders(selected("two"), withStore)),
        Vector("one", "one", "bound"))
      assertEquals(placeholders(AgentEgressProxy.keepStoredPlaceholders(selected("two"), _ => None)),
        Vector("two", "two", "bound"))
      // A binding whose placeholder equals the stored one could not be told apart from the entry.
      val shared = selected("two").map: credential =>
        if credential.entry.isEmpty then credential.copy(placeholder = "one") else credential
      val refused = intercept[IllegalArgumentException](AgentEgressProxy.keepStoredPlaceholders(shared, withStore))
      assert(refused.getMessage.contains("GH_TOKEN@github and K"), refused.getMessage)

/** What VolumeLayoutTest runs in other JVMs: `hold <store>` holds the store's lock until its standard input ends,
  * as it does when the test JVM dies, and `share <store>` holds it shared; `keep <store> <entry> <placeholder>`
  * prints the placeholder that the store keeps for the entry, and `logins <store>` the count of its logins. */
object StoreLockProcess:
  def main(arguments: Array[String]): Unit =
    arguments.toList match
      case ("hold" | "share") :: store :: Nil =>
        val channel = FileChannel.open(
          Path.of(store).resolve(StoreLockFile), StandardOpenOption.CREATE, StandardOpenOption.READ,
          StandardOpenOption.WRITE,
        )
        channel.lock(0L, Long.MaxValue, arguments.head == "share"): Unit
        println("locked")
        while System.in.read() != -1 do ()
      case "logins" :: store :: Nil => println(LoginStore(Path.of(store)).logins().size)
      case "keep" :: store :: entry :: placeholder :: Nil =>
        println(keepPlaceholders(Path.of(store), Vector(entry -> placeholder))(entry))
      case _ => sys.exit(2)
