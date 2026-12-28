// --stats prints a read-only report, because a size seen only while resetting is seen too late.
// - The report prints the live section first, and skips that section when the podman machine is stopped, because a
//   report starts nothing.
// - The directory walk comes last. A real Coursier cache holds millions of inodes, which is why the report is an
//   action and not a line printed at every launch.

package agentsandbox.launcher

import java.io.IOException
import java.nio.file.{FileVisitResult, Files, Path, Paths, SimpleFileVisitor}
import java.nio.file.attribute.{BasicFileAttributes, FileTime}
import java.time.{Instant, ZoneId}
import java.time.format.DateTimeFormatter

import AgentSandboxLauncher.{buildMemoryHeadroom, machineMemoryLine, memoryTotal, probedMachineAvailable}
import LauncherState.{perWorkspaceStateRoots, persistentVolumes, workspacesStateRoot, runContainerParts, stateRoot}
import HostCommands.*
import FileHelper.*

object SandboxStats:

  // -------------------------------------------------------------------------
  // Counts
  // -------------------------------------------------------------------------

  /** `0 live sessions`, `1 workspace`, `3 workspaces`: the line over each table, and the whole section when there is
    * nothing to tabulate. */
  def counted(count: Int, noun: String, plural: String = ""): String =
    if count == 1 then s"1 $noun" else s"$count ${if plural.isEmpty then noun + "s" else plural}"

  // -------------------------------------------------------------------------
  // Live sessions
  // -------------------------------------------------------------------------

  /** One of this launcher's containers as `podman stats` sees it. */
  final case class LiveContainer(
    workspaceId: String,
    run: String,
    role: String,
    memoryBytes: Long,
    limitBytes: Long,
    cpuPercent: Double,
  )

  /**
   * Raw bytes and a full-precision percentage.
   * - The default `MemUsage` and `CPUPerc` are podman's own rendering: a decimal unit with four significant digits, and
   *   a percentage with two decimals. The report renders every figure itself, so all of them have one unit system and
   *   one rounding.
   * - Only the nested `ContainerStats` gives the usage in bytes, since `.MemUsage` at the top level is the rendered
   *   usage.
   */
  val StatsFormat = "{{.Name}} {{.ContainerStats.MemUsage}} {{.MemLimit}} {{.CPU}}"

  /** Only this launcher's containers, because another workload on the same podman machine or host does not belong in
    * the report. */
  def liveContainers(lines: Vector[String]): Vector[LiveContainer] =
    lines.flatMap: line =>
      line.trim.split("\\s+") match
        case Array(name, usage, limit, cpu) =>
          for
            (kind, workspaceId, run) <- runContainerParts(name)
            usageBytes <- usage.toLongOption
            limitBytes <- limit.toLongOption
            cpuPercent <- cpu.toDoubleOption
          yield
            val role = if kind == "sandbox-run" then "sandbox" else "proxy"
            LiveContainer(workspaceId, run, role, usageBytes, limitBytes, cpuPercent)
        case _ => None

  /**
   * One row per session, largest combined memory first. A row shows what the session costs: the sandbox's
   * memory, the proxy's memory, and the cpu that the two use together.
   * - The table names a workspace as the workspace table names it: by its recorded directory, or by its id where no
   *   directory is recorded.
   * - Each memory column aligns on its slash, so used and limit each read down as a column.
   * - A session missing one of its containers shows a dash in that container's column.
   */
  def liveTable(containers: Vector[LiveContainer], directories: Map[String, String]): String =
    if containers.isEmpty then counted(0, "live session") + "\n"
    else liveRows(containers, directories)

  private def liveRows(containers: Vector[LiveContainer], directories: Map[String, String]): String =
    val sessions = containers
      .groupBy(container => (container.workspaceId, container.run))
      .toVector
      .sortBy((session, group) => (-group.map(_.memoryBytes).sum, session))
    def memoryColumn(role: String): Vector[String] =
      val pairs = sessions.map: (_, group) =>
        group.find(_.role == role).map(container => humanPair(container.memoryBytes, container.limitBytes))
      val usedWidth = pairs.flatten.map(_._1.length).maxOption.getOrElse(0)
      pairs.map(_.fold("-")((used, limit) => s"${used.reverse.padTo(usedWidth, ' ').reverse} / $limit"))
    val sandbox = memoryColumn("sandbox")
    val proxy = memoryColumn("proxy")
    val rows = sessions.zipWithIndex.map:
      case (((workspaceId, run), group), index) =>
        Vector(
          run,
          sandbox(index),
          proxy(index),
          f"${group.map(_.cpuPercent).sum}%.1f%%",
          directories.getOrElse(workspaceId, workspaceId),
        )
    counted(sessions.size, "live session") + "\n" +
      table(Vector("run", "sandbox", "proxy", "cpu", "workspace"), rows, rightAligned = Set(3))

  // -------------------------------------------------------------------------
  // Run-on-host runners
  // -------------------------------------------------------------------------

  /** One live runner: its launch's run suffix, its workspace root, and, for each build directory that the runner has
    * served, the programs whose runtime the runner keeps there.
    * - A runtime is a proxy and the server or daemon that the proxy serves.
    * - A `shutdown` or an idle exit leaves the proxy without its server or daemon until the next command
    *   (RunnerRuntimes), so a runtime is not a process that is up this instant. */
  final case class Runner(run: String, workspaceRoot: String, warm: Vector[(String, Vector[String])])

  /**
   * The live runners under the session root (`RunOnHostSession.root`). Each runner is a locked runner session:
   * - its `run` file names the launch's sandbox container;
   * - its build files name the directories served;
   * - its proxy records name the programs kept warm there. The proxy lasts as long as the runtime: a server or
   *   daemon that exits on its own is replaced under the proxy (RunnerRuntimes).
   * A runner without a run file has not written it yet, or could not (RunOnHostChannel.serveMain), and the report
   * cannot name that runner's run. The method runs on macOS only, like the runners.
   */
  def runners(root: Path): Vector[Runner] =
    // `except` names the caller's own session. The report has no session, and the root is no child of itself.
    RunOnHostSession.liveRunnerSessions(root, except = root).map: session =>
      def file(name: String): Option[String] = readIfPresent(session.resolve(name)).map(_.trim).filter(_.nonEmpty)
      val run = file(RunOnHostSession.RunFile).flatMap(runContainerParts).map(_._3).getOrElse("?")
      val workspaceRoot = file(RunOnHostSession.WorkspaceFile).getOrElse("-")
      val programsByHash = childNames(session.resolve(RunOnHostSession.RecordsDir))
        .flatMap(name => RunOnHostSession.proxyRecordOf(name).map((program, hash) => hash -> program))
        .groupMap(_._1)(_._2)
      val warm = RunOnHostSession.buildDirectories(session).map: (hash, directory) =>
        directory.toString -> programsByHash.getOrElse(hash, Vector.empty).sortBy(_.ordinal).map(_.name)
      Runner(run, workspaceRoot, warm.sortBy(_._1))
    .sortBy(runner => (runner.run, runner.workspaceRoot))

  /** One row per directory that a runner has served, sorted by run. The `runtime` column names the programs whose
    * runtime the runner keeps there. A runner that has served no directory yet has no row: the runner's session is in
    * the live table, and each session has one runner. */
  def runnerTable(runners: Vector[Runner]): String =
    val rows = runners.flatMap: runner =>
      runner.warm.map: (directory, programs) =>
        Vector(runner.run, if programs.isEmpty then "none" else programs.mkString(", "), directory)
    counted(rows.size, "run-on-host directory", "run-on-host directories") + "\n" +
      (if rows.isEmpty then "" else table(Vector("run", "runtime", "directory"), rows, rightAligned = Set.empty))

  // -------------------------------------------------------------------------
  // Volumes and storage
  // -------------------------------------------------------------------------

  /**
   * Each volume's bytes out of `podman system df -v`.
   * - Only the "Local Volumes space usage" table gives a volume's size: `--format json` refuses `-v`, and
   *   `volume inspect` has no size.
   * - The figures are podman's decimal rendering read back, with four significant digits. That precision keeps the
   *   size order and the total, which are what the column exists for.
   */
  def volumeSizes(dfVerbose: String): Map[String, Long] =
    dfVerbose.linesIterator
      .dropWhile(!_.startsWith("Local Volumes space usage"))
      .flatMap: line =>
        line.trim.split("\\s+") match
          case Array(name, _, size) => decimalSize(size).map(name -> _)
          case _                    => None
      .toMap

  private val DecimalUnits = Vector("B", "kB", "MB", "GB", "TB", "PB", "EB")
  private val DecimalSize = "([0-9]+(?:\\.[0-9]+)?)(B|kB|MB|GB|TB|PB|EB)".r

  /** `1.234GB`, as podman prints sizes: powers of 1000, with `kB` in lower case. */
  def decimalSize(text: String): Option[Long] =
    text match
      case DecimalSize(number, unit) =>
        Some(Math.round(number.toDouble * Math.pow(1000, DecimalUnits.indexOf(unit))))
      case _ => None

  /** The free and total bytes of the filesystem that `df -P -k` in the podman machine reported. */
  def dfSpace(text: String): Option[(Long, Long)] =
    text.linesIterator.toVector.lastOption.map(_.trim.split("\\s+")).flatMap:
      case Array(_, total, _, available, _*) =>
        for
          totalKiB <- total.toLongOption
          availableKiB <- available.toLongOption
        yield (availableKiB * 1024, totalKiB * 1024)
      case _ => None

  /**
   * One of the launcher's host roots and the filesystem that holds the root. `filesystem` is the same string for two
   * roots on one filesystem, so the report can say how many figures there are.
   */
  final case class HostRoot(path: Path, filesystem: String, freeBytes: Long, totalBytes: Long)

  /**
   * One line per filesystem, labelled by whether the host or the podman machine holds the filesystem. The mount point
   * alone would not say whether `/home` is the host's or the podman machine's. The root's own path joins the label only
   * when the host's roots are split, because that is the one case where the path tells the lines apart.
   * The lines gray the words that AgentSandboxLauncher.machineMemoryLine grays on the line above them.
   */
  def storageLines(
    os: Os, roots: Vector[HostRoot], machine: Option[(Long, Long)], color: Boolean,
  ): Vector[String] =
    val state = lookedUp("free", color)
    val hostLabel = if os == Os.Linux then "storage" else "host storage"
    val filesystems = roots.map(_.filesystem).distinct
    val hostLines = filesystems.map: filesystem =>
      val group = roots.filter(_.filesystem == filesystem)
      val at = if filesystems.size > 1 then group.map(_.path).mkString(" at ", ", ", "") else ""
      shareLine(hostLabel, group.head.freeBytes, group.head.totalBytes, state) + at
    hostLines ++ machine.map: (free, total) =>
      shareLine(s"${lookedUp("podman machine", color)} storage", free, total, state)

  // -------------------------------------------------------------------------
  // Workspaces
  // -------------------------------------------------------------------------

  /**
   * One workspace's disk use: the launcher's state and build-cache roots, and the workspace's agent volume.
   * - `volumeBytes` is None when podman was not there to size the volume.
   * - `directory` is the recorded directory where that directory still exists. `directory` is None for a workspace
   *   last launched before the record existed, or for a workspace whose directory is gone.
   * - `lastWrite` is the newest modification under the workspace's state and cache trees, and None where neither tree
   *   exists. The volume is in podman's store, outside the walk.
   */
  final case class WorkspaceUsage(
    id: String,
    directory: Option[String],
    stateBytes: Long,
    cacheBytes: Long,
    volumeBytes: Option[Long],
    lastWrite: Option[Instant],
  ):
    def totalBytes: Long = stateBytes + cacheBytes + volumeBytes.getOrElse(0L)

  /**
   * Each workspace's recorded directory, by id, where the directory still exists. When the recorded directory is
   * missing, the table prints the id instead. A missing directory may be on an unmounted filesystem, and
   * `--reset <id>` accepts the id without that directory.
   */
  def workspaceDirectories(workspacesRoot: Path): Map[String, String] =
    childNames(workspacesRoot).filter(SandboxWorkspace.isWorkspaceId).flatMap: id =>
      readIfPresent(workspacesRoot.resolve(id)).map(_.trim).filter(_.nonEmpty)
        .filter(directory => Files.isDirectory(Paths.get(directory)))
        .map(id -> _)
    .toMap

  /** The roots that hold one entry per workspace id. The report sizes these roots into the state column. */
  private def stateDirs(os: Os): Vector[Path] =
    perWorkspaceStateRoots(os) :+ workspacesStateRoot(os)

  private def cacheDir(os: Os): Option[Path] =
    RunOnHostPrereqs.cacheRootOf(os, env).toOption.map(RunOnHostPrereqs.runOnHostCachesOf)

  /** The workspace ids found under the state or cache roots, or extracted from persistent-volume names. */
  def workspaceIds(os: Os, volumeNames: Seq[String]): Vector[String] =
    workspaceIdsUnder(stateDirs(os) ++ cacheDir(os), volumeNames)

  /** Only the names that match the id's pattern (SandboxWorkspace.WorkspaceIdPattern). A stray file under a root is
    * not a workspace, and the file's row would name an id that `--reset <id>` refuses. */
  def workspaceIdsUnder(roots: Seq[Path], volumeNames: Seq[String]): Vector[String] =
    val volumeIds = persistentVolumes(volumeNames).map(_.stripPrefix(SandboxWorkspace.PersistentVolumePrefix))
    (roots.flatMap(childNames) ++ volumeIds).filter(SandboxWorkspace.isWorkspaceId).distinct.sorted.toVector

  private val WriteFormat = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")

  /**
   * One row per workspace, largest first.
   * - The table names each workspace by its directory, where `--reset-run-on-host` runs. Where no directory is
   *   recorded, or the recorded directory is gone, the table names the workspace by its id, which `--reset <id>`
   *   takes.
   * - The table dates each workspace by its newest write, in the reader's zone, to the minute.
   * - The flag threshold is 1% of the cache filesystem's free space. The report thus says which workspace to
   *   `--reset-run-on-host`, rather than leaving a column of numbers to compare by eye. The flag reads only cache
   *   usage, because `--reset-run-on-host` removes only that cache.
   */
  def workspaceTable(
    usages: Vector[WorkspaceUsage],
    cacheFreeBytes: Long,
    zone: ZoneId = ZoneId.systemDefault,
  ): String =
    if usages.isEmpty then counted(0, "workspace") + "\n"
    else
      val rows = usages.sortBy(usage => (-usage.totalBytes, usage.id)).map: usage =>
        val flag =
          if usage.cacheBytes * 100 > cacheFreeBytes then
            "  <- cache over 1% of free space; a --reset-run-on-host candidate"
          else ""
        Vector(
          humanBytes(usage.totalBytes),
          humanBytes(usage.stateBytes),
          humanBytes(usage.cacheBytes),
          usage.volumeBytes.fold("-")(humanBytes),
          usage.lastWrite.fold("-")(write => WriteFormat.format(write.atZone(zone))),
          usage.directory.getOrElse(usage.id) + flag,
        )
      counted(usages.size, "workspace") + "\n" +
        table(
          Vector("total", "state", "cache", "volume", "last write", "workspace"), rows, rightAligned = Set(0, 1, 2, 3),
        )

  /** Columns padded to their widest cell, the header included, and rows indented two spaces. */
  private def table(header: Vector[String], rows: Vector[Vector[String]], rightAligned: Set[Int]): String =
    val all = header +: rows
    val widths = header.indices.map(column => all.map(_(column).length).max)
    all
      .map: cells =>
        cells.zipWithIndex
          .map: (cell, column) =>
            if rightAligned(column) then cell.reverse.padTo(widths(column), ' ').reverse
            else cell.padTo(widths(column), ' ')
          .mkString("  ", "  ", "")
          .stripTrailing
      .mkString("", "\n", "\n")

  // -------------------------------------------------------------------------
  // The action
  // -------------------------------------------------------------------------

  def stats(os: Os): Nothing =
    val directories = workspaceDirectories(workspacesStateRoot(os))
    val service = podmanService(os)
    service match
      case Left(reason) => System.out.print(s"live sessions and volumes: not queried; $reason\n")
      case Right(podman) =>
        machineMemoryLine(
          os,
          memoryTotal(run(podman, "info", "--format", "{{.Host.MemTotal}}")),
          probedMachineAvailable(os, podman),
          color = colorStdout,
          scale = buildMemoryHeadroom,
        ).foreach(System.out.println)
        val answer = run(podman, "stats", "--no-stream", "--format", StatsFormat)
        if !answer.ok then System.out.print(s"live sessions: podman stats failed: ${firstLine(answer.err)}\n")
        else System.out.print(liveTable(liveContainers(answer.text.linesIterator.toVector), directories))
    if os == Os.Mac then
      val uid = com.sun.security.auth.module.UnixSystem().getUid.toInt
      System.out.print(runnerTable(runners(RunOnHostSession.root(uid))))

    val volumes: Option[Map[String, Long]] = service.toOption.flatMap: podman =>
      val answer = run(podman, "system", "df", "-v")
      if answer.ok then Some(volumeSizes(answer.text))
      else
        System.out.print(s"volumes: podman system df failed: ${firstLine(answer.err)}\n")
        None

    val stateDirs = this.stateDirs(os)
    val cacheDir = this.cacheDir(os)

    // The volumes are in podman's store. The store is a host path on native Linux. Elsewhere the store is on the podman
    // machine's disk, which only the podman machine itself can size.
    val graphRoot = service.toOption.flatMap: podman =>
      val answer = run(podman, "info", "--format", "{{.Store.GraphRoot}}")
      Option.when(answer.ok)(answer.text.trim).filter(_.nonEmpty)
    val hostGraphRoot = graphRoot.filter(_ => os == Os.Linux).map(Paths.get(_))
    val hostRoots = (Vector(stateRoot(os)) ++ cacheDir ++ hostGraphRoot).flatMap(hostRoot)
    val machineSpace =
      for
        podman <- service.toOption
        root <- graphRoot
        if os != Os.Linux
        answer = run(podman, "machine", "ssh", s"df -P -k $root")
        if answer.ok
        space <- dfSpace(answer.text)
      yield space
    storageLines(os, hostRoots, machineSpace, colorStdout).foreach(System.out.println)

    val ids = workspaceIdsUnder(stateDirs ++ cacheDir, volumes.toVector.flatMap(_.keys))
    val usages = ids.map: id =>
      val state = stateDirs.map(dir => treeUsage(dir.resolve(id)))
      val cache = cacheDir.map(dir => treeUsage(dir.resolve(id)))
      WorkspaceUsage(
        id,
        directories.get(id),
        state.map(_.bytes).sum,
        cache.map(_.bytes).getOrElse(0L),
        volumes.map(_.getOrElse(SandboxWorkspace.persistentVolumeName(id), 0L)),
        (state ++ cache).flatMap(_.newestWrite).maxOption,
      )
    val cacheFreeBytes = cacheDir.flatMap(hostRoot).map(_.freeBytes).getOrElse(0L)
    System.out.print(workspaceTable(usages, cacheFreeBytes))
    sys.exit(0)

  /** The podman to ask, or the reason the live figures are not queried. A missing podman or a stopped podman machine
    * gives a note, and the report never starts the machine. */
  private def podmanService(os: Os): Either[String, String] =
    findOnPath("podman", os).map(_.toString) match
      case None => Left("podman is not on PATH")
      case Some(found) =>
        val machineDown = os != Os.Linux && {
          val machines = run(found, "machine", "list", "--format", "{{.Running}}")
          !machines.ok || !machines.text.linesIterator.map(_.trim).contains("true")
        }
        if machineDown then Left("the podman machine is not running") else Right(found)

  private def firstLine(text: String): String = text.linesIterator.nextOption().getOrElse("").trim

  /** The filesystem figures, read at the nearest existing ancestor, because the cache root does not exist before the
    * first host build. None when the filesystem does not answer. */
  private def hostRoot(path: Path): Option[HostRoot] =
    var probe = path.toAbsolutePath
    while !Files.exists(probe) && probe.getParent != null do probe = probe.getParent
    try
      val store = Files.getFileStore(probe)
      Some(HostRoot(path, store.toString, store.getUsableSpace, store.getTotalSpace)).filter(_.totalBytes > 0)
    catch case _: IOException => None

  /** A tree's regular-file bytes and the tree's newest modification, of a file or of a directory whose entries changed.
    * `newestWrite` is None for a tree that does not exist. */
  final case class TreeUsage(bytes: Long, newestWrite: Option[Instant])

  /** Continues past races and permission holes, because sizing must not fail on a tree that a session is changing. */
  def treeUsage(root: Path): TreeUsage =
    if !Files.exists(root) then TreeUsage(0L, None)
    else
      var total = 0L
      var newest: Option[FileTime] = None
      def noteWrite(attrs: BasicFileAttributes): Unit =
        val time = attrs.lastModifiedTime
        if newest.forall(_.compareTo(time) < 0) then newest = Some(time)
      Files.walkFileTree(
        root,
        new SimpleFileVisitor[Path]:
          override def preVisitDirectory(dir: Path, attrs: BasicFileAttributes) =
            noteWrite(attrs)
            FileVisitResult.CONTINUE
          override def visitFile(file: Path, attrs: BasicFileAttributes) =
            if attrs.isRegularFile then total += attrs.size()
            noteWrite(attrs)
            FileVisitResult.CONTINUE
          override def visitFileFailed(file: Path, exc: IOException) = FileVisitResult.CONTINUE,
      )
      TreeUsage(total, newest.map(_.toInstant))

  private def childNames(dir: Path): Vector[String] =
    if !Files.isDirectory(dir) then Vector.empty
    else directoryEntries(dir).map(_.getFileName.toString)
