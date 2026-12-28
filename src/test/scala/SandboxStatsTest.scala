package agentsandbox.launcher

import java.nio.file.{Files, Paths}
import java.nio.file.attribute.FileTime
import java.time.{Instant, ZoneOffset}

import HostCommands.Os
import SandboxStats.*

class SandboxStatsTest extends munit.FunSuite:

  test("a count line heads each table, and is the whole section when there is nothing to tabulate"):
    assertEquals(counted(0, "live session"), "0 live sessions")
    assertEquals(counted(1, "live session"), "1 live session")
    assertEquals(counted(2, "workspace"), "2 workspaces")

  test("the live rows are this launcher's containers only, read as raw figures"):
    val id = "app-0123456789ab"
    val rows = liveContainers(
      Vector(
        s"ko-agent-sandbox-run-$id-1a2b3c4d 342800000 7213000000 8.0123",
        s"ko-agent-egress-proxy-$id-1a2b3c4d 46180000 268435456 1.2e-01",
        "some-other-container 1000000 8000000000 0",
        s"ko-agent-sandbox-run-$id-1a2b3c4d not numbers 0",
      ),
    )
    assertEquals(
      rows,
      Vector(
        LiveContainer(id, "1a2b3c4d", "sandbox", 342800000L, 7213000000L, 8.0123),
        LiveContainer(id, "1a2b3c4d", "proxy", 46180000L, 268435456L, 0.12),
      ),
    )

  test("live sessions are one row each, by combined memory, the cpu summed, named by directory"):
    val small = "small-0123456789ab"
    val big = "big-0123456789ab"
    // An idle sandbox that uses less memory than its own proxy still fills the row's first figure, because
    // the columns name roles.
    val rendered = liveTable(
      Vector(
        LiveContainer(small, "1a2b3c4d", "proxy", 40L << 20, 256L << 20, 0.12),
        LiveContainer(small, "1a2b3c4d", "sandbox", 30L << 20, (67L << 30) / 10, 8.04),
        LiveContainer(big, "5e6f7a8b", "proxy", 50L << 20, 256L << 20, 0.0),
        LiveContainer(big, "5e6f7a8b", "sandbox", 2L << 30, (67L << 30) / 10, 42.54),
      ),
      Map(big -> "/home/me/big"),
    )
    assertEquals(
      rendered,
      """2 live sessions
        |  run       sandbox     proxy        cpu  workspace
        |  5e6f7a8b  2.0 / 6.7G  50 / 256M  42.5%  /home/me/big
        |  1a2b3c4d  0.1 / 6.7G  40 / 256M   8.2%  small-0123456789ab
        |""".stripMargin,
    )
    // A session whose proxy podman did not list shows a dash in the proxy column; the table keeps the row.
    val alone =
      liveTable(Vector(LiveContainer(small, "1a2b3c4d", "sandbox", 30L << 20, (67L << 30) / 10, 8.04)), Map.empty)
    assert(alone.contains("  1a2b3c4d  0.1 / 6.7G  -      8.0%  small-0123456789ab\n"), alone)
    assertEquals(liveTable(Vector.empty, Map.empty), "0 live sessions\n")

  test("runners are the locked runner sessions, each named by its run file, one row per directory served"):
    assume(!scala.util.Properties.isWin, "the runners are --run-on-host's, which runs only on macOS")
    val root = Files.createTempDirectory("ko-agent")
    val workspaceRoot = Files.createTempDirectory("workspace")
    val nested = workspaceRoot.resolve("nested")
    val live = RunOnHostSession.publish(root, workspaceRoot, RunOnHostSession.Kind.Runner).toOption.get
    def named(session: RunOnHostSession.Session, run: String): Unit =
      Files.writeString(
        session.directory.resolve(RunOnHostSession.RunFile), s"ko-agent-sandbox-run-app-0123456789ab-$run\n",
      )
    named(live, "5e6f7a8b")
    val served = Seq(workspaceRoot -> Seq("proxy-gradle", "proxy-sbt", "server-sbt"), nested -> Seq.empty)
    for (directory, records) <- served do
      val hash = RunOnHostSession.buildHash(directory)
      RunOnHostSession.publishBuildFile(live.directory, hash, directory)
      records.foreach(record => Files.writeString(live.records.resolve(s"$record-$hash"), "1 x\n"))
    Files.writeString(live.records.resolve("daemon-gradle-4242"), "4242 x\n")
    // A runner that has served nothing yet, and a runner without a run file, which it has not written yet or could not
    // write.
    val fresh = RunOnHostSession.publish(root, workspaceRoot, RunOnHostSession.Kind.Runner).toOption.get
    named(fresh, "1a2b3c4d")
    RunOnHostSession.publish(root, workspaceRoot, RunOnHostSession.Kind.Runner).toOption.get
    // A dead runner's session, unlocked, belongs to the scavenger, not the report. A command's session is
    // no runner.
    val dead = RunOnHostSession.publish(root, workspaceRoot, RunOnHostSession.Kind.Runner).toOption.get
    dead.close()
    RunOnHostSession.publish(root, workspaceRoot, RunOnHostSession.Kind.Command).toOption.get
    assertEquals(
      runners(root),
      Vector(
        Runner("1a2b3c4d", workspaceRoot.toString, Vector.empty),
        Runner(
          "5e6f7a8b", workspaceRoot.toString,
          Vector(workspaceRoot.toString -> Vector("sbt", "gradle"), nested.toString -> Vector.empty),
        ),
        Runner("?", workspaceRoot.toString, Vector.empty),
      ),
    )
    assertEquals(
      runnerTable(Vector(
        Runner(
          "5e6f7a8b", "/home/me/big",
          Vector("/home/me/big" -> Vector("sbt", "gradle"), "/home/me/big/nested" -> Vector("mill")),
        ),
        Runner("1a2b3c4d", "/home/me/small", Vector.empty),
      )),
      """2 run-on-host directories
        |  run       runtime      directory
        |  5e6f7a8b  sbt, gradle  /home/me/big
        |  5e6f7a8b  mill         /home/me/big/nested
        |""".stripMargin,
    )
    assertEquals(runnerTable(Vector.empty), "0 run-on-host directories\n")
    assertEquals(runnerTable(Vector(Runner("1a2b3c4d", "/home/me/small", Vector("/home/me/small" -> Vector("sbt"))))),
      "1 run-on-host directory\n  run       runtime  directory\n  1a2b3c4d  sbt      /home/me/small\n")
    assertEquals(runnerTable(Vector(Runner("1a2b3c4d", "/home/me/small", Vector.empty))), "0 run-on-host directories\n")
    assertEquals(runners(root.resolve("absent")), Vector.empty)

  test("volume sizes are read back from the verbose df table, in podman's decimal units"):
    val df =
      """Images space usage:
        |
        |REPOSITORY   TAG   IMAGE ID   CREATED   SIZE   SHARED SIZE   UNIQUE SIZE   CONTAINERS
        |localhost/x  1     abc        1 day     1.2GB  0B            1.2GB         1
        |
        |Containers space usage:
        |
        |CONTAINER ID  IMAGE  COMMAND  LOCAL VOLUMES  SIZE   CREATED  STATUS  NAMES
        |
        |Local Volumes space usage:
        |
        |VOLUME NAME                                LINKS  SIZE
        |ko-agent-sandbox-persistent-app-0123456789ab  1      1.234GB
        |my-shared-volume                           0      937kB
        |empty                                      0      0B
        |""".stripMargin
    assertEquals(
      volumeSizes(df),
      Map(
        "ko-agent-sandbox-persistent-app-0123456789ab" -> 1234000000L,
        "my-shared-volume" -> 937000L,
        "empty" -> 0L,
      ),
    )
    assertEquals(decimalSize("446.2MB"), Some(446200000L))
    assertEquals(decimalSize("1.2GiB"), None)
    assertEquals(decimalSize("12"), None)

  test("the podman machine's df gives free and total bytes from its 1024-blocks"):
    val df =
      """Filesystem     1024-blocks     Used Available Capacity Mounted on
        |/dev/vda4        100000000 20000000  75000000      22% /
        |""".stripMargin
    assertEquals(dfSpace(df), Some((75000000L * 1024, 100000000L * 1024)))
    assertEquals(dfSpace(""), None)
    assertEquals(dfSpace("df: /nowhere: No such file or directory"), None)

  test("storage names each filesystem's holder, and a root's path only when the host's are split"):
    PosixPaths.assume()
    val state = HostRoot(Paths.get("/home/me/.local/state/x"), "/home (/dev/sda2)", 936L << 30, 1610L << 30)
    val cache = HostRoot(Paths.get("/home/me/.cache/x"), "/home (/dev/sda2)", 936L << 30, 1610L << 30)
    val store = HostRoot(Paths.get("/var/lib/containers"), "/var (/dev/sda3)", 30L << 30, 250L << 30)
    assertEquals(storageLines(Os.Linux, Vector(state, cache), None, color = false), Vector("storage: 58% (936G) free"))
    assertEquals(
      storageLines(Os.Linux, Vector(state, cache, store), None, color = false),
      Vector(
        "storage: 58% (936G) free at /home/me/.local/state/x, /home/me/.cache/x",
        "storage: 12% (30G) free at /var/lib/containers",
      ),
    )
    assertEquals(
      storageLines(Os.Mac, Vector(state, cache), Some((71L << 30, 100L << 30)), color = false),
      Vector("host storage: 58% (936G) free", "podman machine storage: 71% (71G) free"),
    )
    assertEquals(storageLines(Os.Windows, Vector.empty, None, color = false), Vector.empty)
    val (gray, off) = ("\u001b[38;5;245m", "\u001b[0m")
    assertEquals(
      storageLines(Os.Mac, Vector(state), Some((71L << 30, 100L << 30)), color = true),
      Vector(
        s"host storage: 58% (936G) ${gray}free$off", s"${gray}podman machine$off storage: 71% (71G) ${gray}free$off",
      ),
    )

  test("workspaces order largest first by total, volumes included, dated, and flag only a cache over 1% of free space"):
    val rendered = workspaceTable(
      Vector(
        WorkspaceUsage(
          "small-000000000000", Some("/home/me/small"), 1024, 10 * 1024, Some(0),
          Some(Instant.parse("2026-09-01T00:00:00Z")),
        ),
        WorkspaceUsage("big-000000000000", None, 0, 2L << 30, Some(0), None),
        WorkspaceUsage(
          "agents-000000000000",
          Some("/home/me/agents"),
          (15L << 20) / 10,
          445L << 20,
          Some((12L << 30) / 10),
          Some(Instant.parse("2026-09-10T08:05:30Z")),
        ),
      ),
      100L << 30,
      ZoneOffset.UTC,
    )
    // A workspace with no record, last launched before records existed, is named by its id.
    val flag = "  <- cache over 1% of free space; a --reset-run-on-host candidate"
    val expected = s"""3 workspaces
    |  total  state  cache  volume  last write        workspace
    |   2.0G      0   2.0G       0  -                 big-000000000000$flag
    |   1.7G   1.5M   445M    1.2G  2026-09-10 08:05  /home/me/agents
    |    11K   1.0K    10K       0  2026-09-01 00:00  /home/me/small
    |""".stripMargin
    assertEquals(rendered, expected)
    // At exactly 1% nothing is flagged, and an unsized volume reads as unknown, not as empty.
    val edge = workspaceTable(Vector(WorkspaceUsage("p-0", None, 0, 1L << 30, None, None)), 100L << 30)
    assert(!edge.contains("--reset-run-on-host"), edge)
    assert(edge.contains("  -  -           p-0"), edge)
    assertEquals(workspaceTable(Vector.empty, 5L << 30), "0 workspaces\n")

  test("a tree's usage is its files' bytes and its newest write, and a change to a directory's entries is a write"):
    val root = Files.createTempDirectory("tree")
    assertEquals(treeUsage(root.resolve("absent")), TreeUsage(0L, None))
    val old = Instant.parse("2026-01-01T00:00:00Z")
    val newer = Instant.parse("2026-02-01T00:00:00Z")
    val file = Files.writeString(root.resolve("a"), "12345")
    val sub = Files.createDirectories(root.resolve("sub"))
    Files.writeString(sub.resolve("b"), "123")
    Seq(file, sub, sub.resolve("b"), root).foreach(Files.setLastModifiedTime(_, FileTime.from(old)))
    assertEquals(treeUsage(root), TreeUsage(8L, Some(old)))
    // A file removed from `sub` changes the modification time of `sub`, and the tree's date follows.
    Files.setLastModifiedTime(sub, FileTime.from(newer))
    assertEquals(treeUsage(root), TreeUsage(8L, Some(newer)))

  test("a run container's name reads back as kind, workspace id and run suffix"):
    assertEquals(
      LauncherState.runContainerParts("ko-agent-sandbox-run-app-0123456789ab-1a2b3c4d"),
      Some(("sandbox-run", "app-0123456789ab", "1a2b3c4d")),
    )
    assertEquals(
      LauncherState.runContainerParts("ko-agent-egress-proxy-my.app_2-0123456789ab-1a2b3c4d"),
      Some(("egress-proxy", "my.app_2-0123456789ab", "1a2b3c4d")),
    )
    assertEquals(LauncherState.runContainerParts("ko-agent-sandbox-run-app-0123456789ab"), None)
    assertEquals(LauncherState.runContainerParts("ko-agent-self-test-app-0123456789ab-1a2b3c4d"), None)

  test("the directory behind an id is what the launch recorded while it exists, and nothing otherwise"):
    val root = Files.createTempDirectory("workspaces")
    val workspaceRoot = Files.createTempDirectory("app")
    LauncherState.recordWorkspaceRoot(root, "app-0123456789ab", workspaceRoot)
    // For a record whose directory is gone, the row falls back to the id, which is the handle --reset takes.
    LauncherState.recordWorkspaceRoot(root, "gone-0123456789ab", workspaceRoot.resolve("gone"))
    Files.createDirectories(root.resolve("odd-0123456789ab"))
    Files.writeString(root.resolve("blank-0123456789ab"), "\n")
    // A stray file under the root is not a record, because its name is no id that --reset would accept.
    Files.writeString(root.resolve(".DS_Store"), workspaceRoot.toString)
    assertEquals(workspaceDirectories(root), Map("app-0123456789ab" -> workspaceRoot.toString))
    if FileHelper.posixPermissions(root) then
      assertEquals(Files.getPosixFilePermissions(root.resolve("app-0123456789ab")).size, 2)
    assertEquals(workspaceDirectories(root.resolve("absent")), Map.empty)

  test("the workspace rows are every id holding state, a cache or a volume, once each, sorted"):
    val tls = Files.createTempDirectory("tls")
    val cache = Files.createTempDirectory("cache")
    Files.createDirectories(tls.resolve("b-0123456789ab"))
    Files.createDirectories(cache.resolve("b-0123456789ab"))
    Files.createDirectories(cache.resolve("a-0123456789ab"))
    // Strays that a root accumulates, such as Finder metadata or a hand-made directory, are no workspaces.
    Files.writeString(tls.resolve(".DS_Store"), "")
    Files.createDirectories(cache.resolve("scratch"))
    val ids = workspaceIdsUnder(
      Vector(tls, cache, tls.resolve("absent")),
      Vector("ko-agent-sandbox-persistent-c-0123456789ab", "ko-agent-sandbox-persistent-backup", "other"),
    )
    assertEquals(ids, Vector("a-0123456789ab", "b-0123456789ab", "c-0123456789ab"))
    // The test checks the contract between what --stats prints and what --reset reads: --reset accepts
    // every listed id.
    assertEquals(LauncherState.workspaceIdOperands("--reset", ids.toList), Right(ids))

  test("podman's exists answers present on 0, absent on 1, and nothing on any other exit"):
    assertEquals(LauncherState.existsAnswer(0), Some(true))
    assertEquals(LauncherState.existsAnswer(1), Some(false))
    assertEquals(LauncherState.existsAnswer(125), None)
    assertEquals(LauncherState.existsAnswer(-1), None)

  test("a reset drops the record once nothing it names remains, and keeps it while a resource does"):
    val root = Files.createTempDirectory("workspaces")
    val id = "app-0123456789ab"
    val kept = Files.createTempDirectory("cache")
    val absent = kept.resolve("absent")
    LauncherState.recordWorkspaceRoot(root, id, Paths.get("/home/me/app"))
    LauncherState.dropRecordUnless(root, id, Vector(absent, kept), volumeKept = false)
    assert(Files.exists(root.resolve(id)), "kept: one of the named directories exists")
    LauncherState.dropRecordUnless(root, id, Vector(absent), volumeKept = true)
    assert(Files.exists(root.resolve(id)), "kept: the generated volume remains")
    LauncherState.dropRecordUnless(root, id, Vector(absent), volumeKept = false)
    assert(!Files.exists(root.resolve(id)), "dropped: nothing named remains")
    LauncherState.dropRecordUnless(root, id, Vector.empty, volumeKept = false)
    LauncherState.dropRecordUnless(root.resolve("never"), id, Vector(absent), volumeKept = false)
