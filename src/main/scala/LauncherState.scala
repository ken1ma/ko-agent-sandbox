// The launcher's per-user state root, with the TLS inspection files, audit logs, ruleset stamps and workspace records
// under it. This file also holds the resets that remove what launches leave (--reset, --reset-run-on-host,
// --reset-all), and the name patterns by which the resets find podman's objects.

package agentsandbox.launcher

import java.io.IOException
import java.nio.file.{Files, LinkOption, NoSuchFileException, Path, Paths}

import agentsandbox.egress.LoginReport

import AgentSandboxLauncher.*
import HostCommands.*
import Podman.*
import FileHelper.*
import ImageBuilds.*
import KoAgentFs.*
import LauncherImages.*
import SandboxWorkspace.*

object LauncherState:

  /** A reset's listing: the names, or nothing after printing why the listing failed and counting the failure. */
  private def listedCountingFailure(failed: () => Unit)(command: Seq[String]): Vector[String] =
    listedNames(command*) match
      case Right(names) => names
      case Left(err) =>
        failed()
        System.err.println(err)
        Vector.empty

  // Every launcher-made name of a workspace ends with a generated tail: the folded directory slug, the twelve-hex path
  // hash (SandboxWorkspace.workspaceIdOf), and, for per-run resources, the eight-hex run suffix.
  // - `--reset-all` matches whole names against these patterns rather than bare prefixes. The reset removes what it
  //   matches, containers by force, and a match on the prefix would also remove a user's own
  //   `ko-agent-sandbox-persistent-backup`.
  // - A name that matches a pattern does not prove that the launcher made the object, so the patterns are a reserved
  //   namespace, and SECURITY.md states them as such ("Silent changes to what you own"). The reset removes an object
  //   that a user gave a matching name, as it removes the launcher's own objects.
  // - The launcher adopts one user-supplied name, the shared volume, and refuses that name when it matches a pattern
  //   (sharedVolumeNameRefusal).

  /** Whether the whole `name` is `builder(<any workspace id>, <run suffix>)`. */
  private def isAnyWorkspaceRunNamed(builder: (String, String) => String)(name: String): Boolean =
    name.matches(builder(WorkspaceIdPattern, RunSuffixPattern))

  /**
   * Why `name` may not serve as the shared agent-state volume, or None.
   * - `--reset-all` removes every volume whose name matches the generated pattern. If a launch adopted a user-supplied
   *   name that matches, that sweep would remove a volume that it must not remove. Such a name could even be another
   *   workspace's real volume, given to share its logins.
   * - The launch, which would create and use the volume, refuses the name, because the reset would find it only when
   *   deleting the volume.
   * - The one matching name that a launch adopts is the main worktree's (mainWorktreeVolume). That name comes from the
   *   worktree's own Git metadata, not from the user, and the user agrees to it at the prompt.
   */
  def sharedVolumeNameRefusal(name: String): Option[String] =
    Option.when(name.matches(persistentVolumeName(WorkspaceIdPattern)))(
      s"--persistent-volume=$name has the launcher's generated " +
        "volume-name pattern, and --reset-all removes every volume matching it\n\n" +
        s"Choose a name outside ${persistentVolumeName("<slug>-<12 hex>")}.",
    )

  /** The volume that a launch from `main` itself mounts (SandboxWorkspace.mainWorktreeOf has the spelling). */
  def mainWorktreeVolume(main: Path, os: Os): String =
    persistentVolumeName(workspaceIdOf(main, os))

  /** What a linked worktree's `--reset` says about the main worktree's volume, which the reset leaves in place. */
  def mainWorktreeVolumeNote(main: Path, os: Os): String =
    s"note: leaving the main worktree's volume ${mainWorktreeVolume(main, os)} in place; " +
      s"run --reset in ${pathInline(main, os)} to remove it"

  def proxyContainers(names: Seq[String]): Seq[String] =
    names.filter(isAnyWorkspaceRunNamed(proxyRunContainer))

  /**
   * Run containers are --rm and normally remove themselves. A run container survives when its launcher died between
   * create and start and no reaper removed it: the reaper failed too, or the launch had none, as on Windows. This
   * filter is the resets' fallback sweep, not the primary cleanup.
   */
  def sandboxRunContainers(names: Seq[String]): Seq[String] =
    names.filter(isAnyWorkspaceRunNamed(sandboxRunContainer))

  private val RunContainerName = s"ko-agent-(sandbox-run|egress-proxy)-($WorkspaceIdPattern)-($RunSuffixPattern)".r

  /** The kind, workspace id and run suffix of a container in the namespace that the two filters above sweep, or None.
    * `--stats` reads the names back one at a time. */
  def runContainerParts(name: String): Option[(String, String, String)] =
    name match
      case RunContainerName(kind, workspaceId, suffix) => Some((kind, workspaceId, suffix))
      case _                                         => None

  /**
   * The resets deliberately leave volumes named through --persistent-volume alone. Such a volume cannot match this
   * pattern, because a matching value refuses the launch (sharedVolumeNameRefusal).
   */
  def persistentVolumes(names: Seq[String]): Seq[String] =
    names.filter(_.matches(persistentVolumeName(WorkspaceIdPattern)))

  def launcherNetworks(names: Seq[String]): Seq[String] =
    names.filter: name =>
      isAnyWorkspaceRunNamed(sandboxRunNetwork)(name) || isAnyWorkspaceRunNamed(egressRunNetwork)(name)

  def workspaceNetworks(names: Seq[String], workspaceId: String): Seq[String] =
    names.filter: name =>
      isRunNamed(sandboxRunNetwork, workspaceId)(name)
        || isRunNamed(egressRunNetwork, workspaceId)(name)

  /**
   * `--reset`'s operands: none, for the current directory's workspace, or ids as `--stats` prints them. Once a
   * workspace root is gone, only the id identifies the workspace, because the hash in the id is one-way.
   */
  def workspaceIdOperands(action: String, rest: List[String]): Either[String, Vector[String]] =
    rest.find(id => !isWorkspaceId(id)) match
      case Some(odd) =>
        Left(
          s"error: $action $odd; $odd is not a workspace id: give an id as --stats prints it, <slug>-<12 hex digits>",
        )
      case None =>
        rest.diff(rest.distinct).headOption match
          case Some(twice) => Left(s"error: $action names $twice twice")
          case None        => Right(rest.toVector)

  /**
   * `--reset` (README.md says what the reset removes). The reset leaves every other workspace's state and the built
   * images alone.
   * - The reset checks the roots against the current directory whichever workspaces are named, as `--reset-all` checks
   *   them, because the deletions happen under the roots either way.
   * - The reset resets every id before reporting any failure, so one workspace's failed step does not leave the next
   *   workspace untouched.
   */
  def resetWorkspace(os: Os, givenIds: Vector[String], sharedVolume: Option[String], sharedFrom: String): Nothing =
    val workspaceRoot = resolveWorkspaceRoot(os)
    // This check runs before the deletions below: with a state root that overlaps the workspace root, `rm -rf` would
    // delete in the workspace.
    requireStateRootOutside(os, workspaceRoot)
    val ids = if givenIds.isEmpty then Vector(workspaceIdOf(workspaceRoot, os)) else givenIds
    // Only the directory's own reset reads the main worktree, because a named id's directory is gone, with its
    // metadata.
    val mainWorktree =
      if givenIds.nonEmpty then None
      else SandboxWorkspace.mainWorktreeOf(workspaceRoot, protectedHomeDirectories(os, env).fold(fail(_), identity), os)
    val outcomes = ids.map: id =>
      // A podman that stops answering mid-way counts as one failed step of this id, not as the end of the run.
      id -> (
        try resetOne(os, workspaceRoot, id, named = givenIds.nonEmpty, mainWorktree, sharedVolume, sharedFrom)
        catch
          case ex: IOException =>
            System.err.println(s"$id: $ex")
            Reset(failures = 1, found = true)
      )
    val failures = outcomes.map(_._2.failures).sum
    if failures > 0 then fail(resetFailed(failures))
    // A typed id for which the reset found nothing is refused after its no-op sweep. A directory's own id needs no such
    // check.
    val unknown = if givenIds.isEmpty then Vector.empty else outcomes.collect { case (id, Reset(_, false)) => id }
    if unknown.nonEmpty then fail(s"error: no workspace ${unknown.mkString(", ")}; --stats lists them")
    sys.exit(0)

  /**
   * `--reset-login=<login>`, or `--reset-login=all` for every login: drops the login from the store of the volume
   * that a launch in this directory would use without the start prompt, `--persistent-volume`'s or the directory's
   * own (doc/login-brokering-internals.md, "Brokered agent logins"). A short-lived container of the proxy image writes
   * the change under the store's lock, so a session on the volume may run, and its next request finds no login.
   *
   * - The container's report of the volume's logins is saved for the next banner (LoginReports).
   * - A volume that does not exist holds no login, and the action runs no container for it.
   *   PersistentVolume.resetLoginCommand says what happens where a reset removes the volume meanwhile.
   */
  def resetLogin(os: Os, login: String, sharedVolume: Option[String], sharedFrom: String): Nothing =
    import agentsandbox.egress.LoginCatalog
    if login != LoginCatalog.AllLogins && LoginCatalog.Image.login(login).isEmpty then
      fail(
        s"error: ${CommandLine.ResetLoginAction}=$login names no login of the catalog; the logins are " +
          s"${LoginCatalog.Image.logins.map(_.name).mkString(", ")}, or ${LoginCatalog.AllLogins} for every login",
      )
    val workspaceRoot = resolveWorkspaceRoot(os)
    requireStateRootOutside(os, workspaceRoot)
    sharedVolume.flatMap(sharedVolumeNameRefusal).foreach(reason => fail(s"error: $reason"))
    val volume = sharedVolume.getOrElse(persistentVolumeName(workspaceIdOf(workspaceRoot, os)))
    System.err.println(s"persistent volume: $volume$sharedFrom")
    def endWithoutVolume(): Unit =
      val probe = run(podman, "volume", "exists", volume)
      existsAnswer(probe.exit) match
        case None => fail(stepFailure(s"could not tell whether the volume $volume exists", probe.err))
        case Some(false) =>
          val held = if login == LoginCatalog.AllLogins then "login" else s"$login login"
          println(s"the persistent volume $volume does not exist, so it holds no $held")
          sys.exit(0)
        case Some(true) => ()
    endWithoutVolume()
    val (proxyImage, overridden) = proxyImageChoice(None)
    val inspected = inspectProxyImage(proxyImage)
    if !inspected.ok then
      fail(
        imageInspectRefusal(podman, "egress proxy image", proxyImage, inspected,
          missingImageStep(proxyImage, CommandLine.ProxyImageOption, overridden)),
      )
    val proxyImageId = versionLockedProxyImageId(proxyImage, overridden, inspected.text)
    val answer = run(PersistentVolume.resetLoginCommand(podman, podmanVersionNumber, volume, proxyImageId, login)*)
    if !answer.ok then endWithoutVolume()
    val what = if login == LoginCatalog.AllLogins then "the logins" else s"the $login login"
    if !answer.ok then fail(stepFailure(s"could not drop $what from the volume $volume", answer.err))
    val (reports, said) = answer.text.linesIterator.toVector.partition(_.startsWith(LoginReport.LineHead))
    said.foreach(println)
    reports.flatMap(LoginReport.parse(_)).maxByOption(_.at).foreach: report =>
      try LoginReports.save(stateRoot(os), volume, report, () => LoginReports.volumeCreatedAt(podman, volume))
      catch case ex: IOException => System.err.println(s"note: could not save the reported logins: ${ex.getMessage}")
    sys.exit(0)

  /** The refusal that ends a reset whose steps printed their failures above. It shows no command to run: a command
    * written here could leave out the ids or `--persistent-volume`, and a bare `--reset` resets the current directory's
    * workspace instead. */
  private[launcher] def resetFailed(failures: Int): String =
    val steps = if failures == 1 then "1 reset step" else s"$failures reset steps"
    s"error: $steps failed; fix what the lines above name, then run the same command again"

  /** One workspace's reset: how many steps failed, and whether the reset found anything with the id. */
  private case class Reset(failures: Int, found: Boolean)

  /** `named` says that the id came from the command line rather than from `workspaceRoot`, the directory that the
    * reset runs in. Every failure is a counted step, never an exception, so the reset still resets the ids after this
    * one. */
  private def resetOne(
    os: Os,
    workspaceRoot: Path,
    id: String,
    named: Boolean,
    mainWorktree: Option[Path],
    sharedVolume: Option[String],
    sharedFrom: String,
  ): Reset =
    var failures = 0
    var found = false
    def remove(kind: String, name: String): Unit = if !resetRemoved(podman, kind, name) then failures += 1
    def forgetLoginReport(volume: String): Unit =
      try LoginReports.forget(stateRoot(os), volume)
      catch
        case ex: IOException =>
          failures += 1
          System.err.println(s"could not remove the saved logins of $volume: $ex")
    def deleteTree(dir: Path): Unit =
      found |= Files.exists(dir)
      try removeTree(dir)
      catch
        case ex: IOException =>
          failures += 1
          System.err.println(s"rm -rf $dir: $ex")

    // The reset removes everything that this workspace's launches created, stray or live. Removing a running session's
    // containers ends that session, which is what "reset" means.
    val listed = listedCountingFailure(() => failures += 1)
    listed(Seq(podman, "ps", "--all", "--format", "{{.Names}}"))
      .filter: name =>
        isRunNamed(proxyRunContainer, id)(name) || isRunNamed(sandboxRunContainer, id)(name)
      .foreach: name =>
        found = true
        remove("container", name)

    // The reset removes only the computed per-workspace volume, because a volume shared through --persistent-volume
    // belongs to other workspaces too.
    // A failed probe is a failed step, not an absent volume, so a failed probe does not drop the record below.
    val volume = persistentVolumeName(id)
    val volumeExists: Option[Boolean] =
      val probe = run(podman, "volume", "exists", volume)
      val answer = existsAnswer(probe.exit)
      if answer.isEmpty then
        failures += 1
        System.err.println(s"podman volume exists $volume: exit ${probe.exit} ${probe.err}".stripTrailing)
      answer
    val volumeKept = sharedVolume match
      case Some(shared) =>
        System.err.println(s"note: leaving shared volume $shared in place$sharedFrom")
        volumeExists.contains(true)
      case None =>
        val gone = volumeExists match
          case Some(true) =>
            found = true
            val removed = resetRemoved(podman, "volume", volume)
            if !removed then failures += 1
            removed
          case Some(false) => true
          case None        => false
        // The saved report of the volume's logins goes with the volume, also where a launch left only the report.
        if gone then forgetLoginReport(volume)
        false
    // The main worktree's volume, which this directory's launches may have shared, belongs to that workspace. The
    // reset leaves the volume in place like a configured shared volume, because removing it would sign the main
    // worktree and every other linked worktree out. The reset prints a note when the volume exists, so the user knows
    // what this reset did not remove, and where to run the reset that removes the volume.
    mainWorktree.foreach: main =>
      val mainVolume = mainWorktreeVolume(main, os)
      if existsAnswer(run(podman, "volume", "exists", mainVolume).exit).contains(true) then
        System.err.println(mainWorktreeVolumeNote(main, os))

    // This workspace's per-run networks. The containers went first above, so nothing still holds the networks.
    workspaceNetworks(listed(Seq(podman, "network", "ls", "--format", "{{.Name}}")), id)
      .foreach: network =>
        found = true
        remove("network", network)

    // The audit trail goes with the rest of the workspace's state, because "reset" means "as if this workspace had
    // never been opened". Copy the files out first if a session's refusals still matter.
    perWorkspaceStateRoots(os).foreach(root => deleteTree(root.resolve(id)))
    // The BPF backend's proof fixture for the workspace. The fixture's pins and cgroups go with the reconcile at the
    // next launch, once the containers above are gone (KoAgentBpf.reconcileScript).
    removeProofFixture(KoAgentBpf.fixtureDir(stateRoot(os), id), deleteTree)
    // The run-on-host cache goes too. The cache is the one store that a command can poison (SECURITY.md, "Cache
    // poisoning stops at the workspace"), and a reset that kept the cache would not mean "never opened".
    // - The reset checks the root against the directory that the reset runs in, as for every deletion under the root.
    // - A root inside that directory is a root that the directory's own workspace builds refused, so nothing of those
    //   builds is under the root. From its own directory, the reset therefore prints a note where --reset-run-on-host
    //   refuses.
    // - Every other refusal says nothing about what a usable root once held: an unset or relative override, or a root
    //   that cannot be resolved. A named workspace's builds may well have used a root that this directory happens to
    //   contain. Both cases are failed steps, and the user runs the reset again from elsewhere or with the root
    //   repaired.
    runOnHostCacheRoot(os, workspaceRoot)
      .flatMap(root => runOnHostRemoval(os, workspaceRoot, RunOnHostPrereqs.runOnHostCacheDir(root, id)))
    match
      case Right(caches) => deleteTree(caches)
      case Left(refusal @ RunOnHostPrereqs.Refusal.CacheRootInsideWorkspace(_, _)) if !named =>
        System.err.println(s"note: run-on-host cache not removed; ${cacheRootRefusalLine(refusal, os)}")
      case Left(refusal) =>
        failures += 1
        System.err.println(cacheRootRefusalLine(refusal, os))
        if named then System.err.println(s"Run --reset $id from a directory the cache root is not inside.")

    // The workspace's FUSE backend daemon and mountpoint, where the backend has been used. The step is best effort by
    // design, because with no podman machine running, nothing is mounted to tear down.
    found |= unmountKoAgentFs(os, koAgentFsUnmountScript(id))

    // The record goes last, as in --reset-all, and only after every step succeeded. The record stays while one of these
    // remains:
    // - the generated volume, which a reset with a shared volume leaves in place;
    // - a cache under a root that the step above could not use;
    // - whatever a failed step left.
    // The reset reads the cache root as --stats reads it: where --stats can show no cache, no cache keeps the record.
    val cache = RunOnHostPrereqs.cacheRootOf(os, env).toOption.map(RunOnHostPrereqs.runOnHostCacheDir(_, id))
    found |= cache.exists(Files.exists(_)) || Files.exists(workspacesStateRoot(os).resolve(id))
    if failures == 0 then
      try dropRecordUnless(workspacesStateRoot(os), id, cache.toSeq, volumeKept)
      catch
        case ex: IOException =>
          failures += 1
          System.err.println(s"record of $id: $ex")
    Reset(failures, found)

  /**
   * Removes a workspace's proof fixture directory (KoAgentBpf.fixtureDir) with `remove`, the markers first, so that a
   * removal interrupted inside the tree leaves neither a stamp nor a passed proof for it.
   * - When `dir` is a symlink, only the link is removed: the markers' paths would lie in the link's target.
   */
  private[launcher] def removeProofFixture(dir: Path, remove: Path => Unit): Unit =
    if Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS) then
      Vector(KoAgentBpf.ProofMarker, KoAgentBpf.FixtureStamp).foreach(name => remove(dir.resolve(name)))
    remove(dir)

  /**
   * Removes every workspace's proof fixture under `root` (KoAgentBpf.fixturesRoot) with removeProofFixture, and returns
   * why `root` could not be listed. An absent root holds no fixture, and a symlink at `root` is never listed.
   */
  private[launcher] def removeProofFixtures(root: Path, remove: Path => Unit): Option[String] =
    if Files.isSymbolicLink(root) then
      remove(root)
      None
    else
      val listed =
        try Right(directoryEntries(root))
        catch
          case _: NoSuchFileException => Right(Vector.empty)
          case ex: IOException        => Left(s"error: cannot list the BPF proof fixtures in $root: $ex")
      // A failed removal throws as every other removeTree step of the reset does, and is no absent root.
      listed.map(_.foreach(removeProofFixture(_, remove))).left.toOption

  /** `rm -rf`, echoed only where there is something to remove, so a reset lists what the reset removed. */
  private def removeTree(dir: Path): Unit =
    if Files.exists(dir) then
      echoCommand(Vector("rm", "-rf", dir.toString))
      deleteRecursively(dir)

  /** `podman container exists`, `volume exists` and `network exists` exit 0 for present, 1 for absent, and with another
    * code for any failure, which means neither. */
  def existsAnswer(exit: Int): Option[Boolean] = exit match
    case 0 => Some(true)
    case 1 => Some(false)
    case _ => None

  /**
   * A reset's removal of the podman `kind` (`container`, `volume` or `network`) `name`. The removal is done when the
   * removal succeeds, or when the removal failed and podman says that `name` does not exist.
   * - The reaper of a run that has just ended removes the same containers and networks. Podman tells whichever of the
   *   two loses the race that the objects are not found.
   * - When podman cannot tell whether `name` exists, the removal counts as a failure.
   */
  def resetRemoved(podman: String, kind: String, name: String): Boolean =
    val rm =
      // --volumes, as in SandboxLifecycle.removeRunResources.
      if kind == "container" then Vector(podman, "rm", "--force", "--volumes", name)
      else Vector(podman, kind, "rm", name)
    stepOk(rm*) || {
      val gone = existsAnswer(run(podman, kind, "exists", name).exit).contains(false)
      if gone then System.err.println(s"note: the $kind $name was already gone")
      gone
    }

  /**
   * `--reset-all`, which performs every workspace's `--reset`.
   * - The reset deliberately does not remove built images or the images' valid pending-cleanup journal. The
   *   image-producing actions own both, and the images are costly to rebuild (`podman image rm` removes them by hand).
   * - The reset repairs a malformed journal, because a malformed journal names no image that the launcher can safely
   *   remove.
   */
  def resetAll(os: Os): Nothing =
    // The workstation-wide deletions below run wherever the state and cache roots point. The reset resolves both roots
    // and checks them against the current directory before the first deletion.
    val workspaceRoot = resolveWorkspaceRoot(os)
    requireStateRootOutside(os, workspaceRoot)
    // Every workspace's run-on-host caches as one tree. RunOnHostPrereqs.runOnHostCachesOf says why the tree is not the
    // cache root itself. The reset removes the tree after the podman resources and the per-workspace state, and only
    // the directory records follow the tree.
    val caches = runOnHostCacheRoot(os, workspaceRoot)
      .flatMap(root => runOnHostRemoval(os, workspaceRoot, RunOnHostPrereqs.runOnHostCachesOf(root)))
      .fold(refusal => fail(cacheRootRefusalLine(refusal, os)), identity)
    val cleanupJournal = imageCleanupJournal(os)
    if Files.exists(cleanupJournal) then
      withFileLock(imageBuildLockFile(os)):
        repairImageCleanupJournal(cleanupJournal)
    var failures = 0

    val listedCounted = listedCountingFailure(() => failures += 1)
    def listed(command: String*): Vector[String] =
      echoCommand(command)
      listedCounted(command)

    def remove(kind: String, name: String): Unit = if !resetRemoved(podman, kind, name) then failures += 1

    val containers = listed(podman, "ps", "-a", "--format", "{{.Names}}")
    (proxyContainers(containers) ++ sandboxRunContainers(containers) ++
      SelfTestShare.probeContainers(containers))
      .foreach(name => remove("container", name))

    persistentVolumes(listed(podman, "volume", "ls", "--format", "{{.Name}}"))
      .foreach(name => remove("volume", name))

    launcherNetworks(listed(podman, "network", "ls", "--format", "{{.Name}}"))
      .foreach(name => remove("network", name))

    perWorkspaceStateRoots(os).foreach(removeTree)
    // Every volume's saved report of its logins, those of the user-named volumes that the reset keeps included
    // (LoginReports.forgetAll).
    try LoginReports.forgetAll(stateRoot(os))
    catch
      case ex: IOException =>
        failures += 1
        System.err.println(s"could not remove the saved logins: $ex")
    // Every workspace's BPF proof fixture, as the per-workspace reset removes one.
    removeProofFixtures(KoAgentBpf.fixturesRoot(stateRoot(os)), removeTree).foreach: reason =>
      failures += 1
      System.err.println(reason)

    // Every workspace's FUSE mount. The step is best effort, as in the per-workspace reset.
    unmountKoAgentFs(os, koAgentFsUnmountAllScript)

    removeTree(caches)

    if failures > 0 then fail(resetFailed(failures))
    // The records go last, and only after everything they locate is gone, so a volume or cache left by a failed step
    // keeps its directory in the next --stats.
    removeTree(workspacesStateRoot(os))
    removeTree(formerWorkspacesStateRoot(os))
    sys.exit(0)

  /**
   * The run-on-host cache root, refused when the root would be inside the workspace.
   * - Every action that deletes under the root makes this check, as [[requireStateRootOutside]] does for the state
   *   root, and with the same [[couldBeAWorkspace]] exemption. From an exempt directory, only the root's own
   *   resolution can refuse.
   * - The answer is canonical either way, since deletion follows the answer. [[runOnHostRemoval]] checks what the
   *   deletion's own path may resolve to.
   */
  private def runOnHostCacheRoot(os: Os, workspaceRoot: Path): Either[RunOnHostPrereqs.Refusal, Path] =
    RunOnHostPrereqs
      .cacheRootOf(os, env)
      .flatMap: root =>
        if couldBeAWorkspace(os, workspaceRoot) then
          RunOnHostPrereqs.cacheRootOutsideWorkspace(root, workspaceRoot, os, canonicalizedFuturePath)
        else
          canonicalizedFuturePath(root).left.map(RunOnHostPrereqs.Refusal.CacheRootUnusable(_))

  /**
   * A directory under the run-on-host tree that an action is about to remove, refused when the directory's canonical
   * form overlaps the workspace or the state root.
   * - A symlinked `run-on-host` or per-workspace directory places the directory wherever the link points.
   * - The workspace check has [[couldBeAWorkspace]]'s exemption. No directory is exempt from the state root check
   *   (RunOnHostPrereqs.cachePathClearOfStateRoot).
   * - The method returns `target` as given, not its canonical form, and the removal uses that path. When the directory
   *   itself is a link, only the link is removed, as `rm -rf` does. A link among the directory's ancestors is followed,
   *   and the check is for that case.
   */
  private def runOnHostRemoval(os: Os, workspaceRoot: Path, target: Path): Either[RunOnHostPrereqs.Refusal, Path] =
    for
      canonical <- canonicalizedFuturePath(target).left.map(RunOnHostPrereqs.Refusal.CacheRootUnusable(_))
      _ <-
        if couldBeAWorkspace(os, workspaceRoot) then
          RunOnHostPrereqs.cacheRootOutsideWorkspace(canonical, workspaceRoot, os, Right(_))
        else Right(canonical)
      _ <- RunOnHostPrereqs.cachePathClearOfStateRoot(canonical, stateRoot(os), os)
    yield target

  private def cacheRootRefusalLine(refusal: RunOnHostPrereqs.Refusal, os: Os): String =
    s"error: ${RunOnHostPrereqs.wording(refusal, HostCommands.displayPath(_, os))}"

  /**
   * `--reset-run-on-host` removes this workspace's run-on-host caches, which hold what the workspace's
   * `--run-on-host` commands resolved. The action removes only the caches, as one directory, so the user can free the
   * space while a session runs. `--reset` removes the caches with the rest.
   */
  def resetRunOnHost(os: Os): Nothing =
    val workspaceRoot = resolveWorkspaceRoot(os)
    requireStateRootOutside(os, workspaceRoot)
    val id = workspaceIdOf(workspaceRoot, os)
    val caches = runOnHostCacheRoot(os, workspaceRoot)
      .flatMap(root => runOnHostRemoval(os, workspaceRoot, RunOnHostPrereqs.runOnHostCacheDir(root, id)))
      .fold(refusal => fail(cacheRootRefusalLine(refusal, os)), identity)
    removeTree(caches)
    // The action asks for the generated volume as well, because a shared volume or a failed step leaves the generated
    // volume behind a --reset that removed these directories. This action needs no podman, so the record stays where
    // no podman answers.
    val state = perWorkspaceStateRoots(os).map(_.resolve(id))
    val volumeKept = findOnPath("podman", os).fold(true): found =>
      existsAnswer(run(found.toString, "volume", "exists", persistentVolumeName(id)).exit)
        .getOrElse(true)
    dropRecordUnless(workspacesStateRoot(os), id, state, volumeKept)
    sys.exit(0)

  /**
   * Per-user state, outside any workspace, because the agent must not read or rewrite anything in it.
   * %LOCALAPPDATA% is per user and not roamed.
   *
   * The launcher validates the configured value rather than adopting it:
   * - The value must be absolute. A relative value resolves against the current directory, which is the workspace
   *   root. The sandbox could then read the running sessions' TLS leaf keys in the state root, and `--reset-all`'s
   *   recursive deletions would run in the workspace.
   * - The launcher canonicalizes the value through its nearest existing ancestor, so a symlinked spelling cannot place
   *   the state root somewhere that the outside-the-workspace comparison (forbiddenStateRootReason) never sees. On a
   *   first launch the directory does not exist yet, which is why a plain toRealPath is not enough.
   * - An empty variable counts as unset, as RunOnHostPrereqs.cacheRootOf reads its own variables. An empty HOME would
   *   otherwise place the state root at `/.local/state`.
   */
  def stateRoot(os: Os): Path = stateRootOf(os, env).fold(fail(_), identity)

  def stateRootOf(os: Os, env: String => Option[String]): Either[String, Path] =
    userRootOf(
      os, env, "LOCALAPPDATA", "XDG_STATE_HOME", ".local/state",
      "The launcher's state root holds the running sessions' TLS leaf keys and the audit logs",
    ).flatMap: (variable, root) =>
      canonicalUnderUserRoot(variable, "XDG_STATE_HOME", root.resolve("ko-agent-sandbox"))

  /** `path` under a root that userRootOf returned, canonicalized, or a refusal that names `variable`, the variable that
    * the root came from. For a root under HOME, the refusal names `xdgVariable` as the one to set, because a changed
    * HOME would move every program's home directory. */
  def canonicalUnderUserRoot(variable: String, xdgVariable: String, path: Path): Either[String, Path] =
    canonicalizedFuturePath(path).left.map: reason =>
      val settable = if variable == "HOME" then xdgVariable else variable
      s"error: $variable: $reason\nFix the path named above, or set $settable to another absolute directory, then " +
        "run the launcher again."

  /**
   * A per-user root as the XDG Base Directory specification and Windows place it, and the variable that the root came
   * from: `windowsVariable` on Windows, else `xdgVariable`, else `homeRelative` under HOME.
   * - An empty variable counts as unset.
   * - A relative value is refused, since a relative value would resolve against the current directory, the workspace
   *   root. `holds` says what the root holds, and the refusal includes that text.
   * - The callers canonicalize what they resolve under the root.
   */
  def userRootOf(
    os: Os,
    env: String => Option[String],
    windowsVariable: String,
    xdgVariable: String,
    homeRelative: String,
    holds: String,
  ): Either[String, (String, Path)] =
    // The refusals show the variable's own value, so a root under HOME is resolved only after the checks.
    val (variable, configured, subdirectory) = os match
      case Os.Windows => (windowsVariable, env(windowsVariable), None)
      case _ =>
        env(xdgVariable).filter(_.nonEmpty) match
          case Some(value) => (xdgVariable, Some(value), None)
          case None        => ("HOME", env("HOME"), Some(homeRelative))
    val setIt = "set it to an absolute directory, then run the launcher again"
    configured.filter(_.nonEmpty) match
      case None => Left(s"error: $variable is not set; $setIt")
      case Some(value) =>
        val base =
          try Some(Paths.get(value))
          catch case _: java.nio.file.InvalidPathException => None
        base match
          case None => Left(s"error: $variable is not a valid path: '$value'; $setIt")
          case Some(path) if !path.isAbsolute =>
            Left(
              s"""error: $variable is '$value', which is not an absolute path
                 |$holds; a relative value would resolve against the current directory, the
                 |repository being sandboxed. Set $variable to an absolute directory, then run the launcher
                 |again.""".stripMargin,
            )
          case Some(path) => Right((variable, subdirectory.fold(path)(path.resolve)))

  /**
   * A launch's refusal of a state root whose path contains a `:` on macOS or Linux. The path of each file that the
   * launch binds from the root is part of a `--volume` value (Podman.fileBind), where podman reads a `:` as a field
   * separator. The actions that only read the root, such as --egress-log and --stats, accept it.
   */
  def unbindableStateRootReason(os: Os, stateRoot: String): Option[String] =
    Option.when(os != Os.Windows && stateRoot.contains(':'))(
      s"error: the launcher's state root $stateRoot holds a `:`, which podman reads as a --volume field separator " +
        "in the binds of the files there; point XDG_STATE_HOME at a directory whose path has none",
    )

  /**
   * Why the resolved state root may not serve this workspace, or None. The answer is a reason when the state root and
   * the workspace overlap in either direction.
   * - With a state root inside the workspace, the sandbox could read the running sessions' TLS leaf keys and the audit
   *   logs.
   * - A workspace inside the state root puts the workspace under a reset's recursive deletions, as
   *   RunOnHostPrereqs.cacheRootOutsideWorkspace refuses for the cache root.
   * - Both paths are canonical, as overlapsInAnySpelling requires: the workspace root is toRealPath-resolved, and
   *   stateRootOf canonicalized its answer.
   */
  def forbiddenStateRootReason(os: Os, stateRoot: Path, workspaceRoot: Path): Option[String] =
    Option.when(overlapsInAnySpelling(os, stateRoot, workspaceRoot))(
      s"error: the launcher's state root $stateRoot overlaps the workspace root $workspaceRoot\n" +
        "It holds the running sessions' TLS leaf keys, the audit logs and launch state, which the\n" +
        "sandbox must not access and a reset removes; point XDG_STATE_HOME (or LOCALAPPDATA) at a\n" +
        "directory outside the workspace.",
    )

  /**
   * Whether a launch could accept `dir` as this workspace's root. The containment checks ([[requireStateRootOutside]],
   * [[runOnHostCacheRoot]], OptionsFile.refusal) share this exemption:
   * - A directory that a launch itself refuses, a home or a filesystem root, cannot be a workspace root.
   * - The default state, cache and configuration layouts (`~/.local/state`, `~/.cache`, `~/.config`) are inside a home
   *   as the normal case, not a breach.
   * - When the home directories cannot be determined, the checks stay, so the launcher fails closed.
   */
  def couldBeAWorkspace(os: Os, dir: Path): Boolean =
    protectedHomeDirectories(os, env) match
      case Right(protection) => forbiddenWorkspaceRootReason(dir, protection).isEmpty
      case Left(_)           => true

  /**
   * The containment check for the actions run *from* a directory. The check refuses when the state root overlaps what
   * a launch would accept as this workspace's root. The resets, the image-producing actions, `--egress-log`,
   * `--egress-effective` and `--egress-check` call this check before they touch the state root. `--stats` reads the
   * state root without it.
   */
  def requireStateRootOutside(os: Os, workspaceRoot: Path): Unit =
    if couldBeAWorkspace(os, workspaceRoot) then
      forbiddenStateRootReason(os, stateRoot(os), workspaceRoot).foreach(fail(_))

  /**
   * Every workspace's TLS files, under the state root: each run's CA certificate, leaf and leaf key, and the cached
   * trust files. The agent can therefore neither read a leaf key nor replace what the next session trusts.
   */
  def tlsStateRoot(os: Os): Path = stateRoot(os).resolve("tls")

  /**
   * Proxy audit logs, one file per run. The directory is a sibling of tls/, never inside it, because the proxy writes
   * here, and what the proxy writes must not be stored beside the leaf keys.
   */
  def logStateRoot(os: Os): Path = stateRoot(os).resolve("log")

  /**
   * Per workspace, stamped copies of --print-ruleset dry runs. The copies are a cache and never an authority, because
   * the proxy re-resolves the ruleset at every startup. The image's `absent` answers about mount paths lie beside the
   * copies (AgentSandboxLauncher.mountPathProbeStamp).
   */
  def rulesetStateRoot(os: Os): Path = stateRoot(os).resolve("ruleset")

  /**
   * The directory that each workspace id was made from, one file per id. The hash in the id is one-way, and `--stats`
   * names a workspace by the directory that its `--reset-run-on-host` runs in.
   */
  def workspacesStateRoot(os: Os): Path = stateRoot(os).resolve("workspaces")

  /** Where launchers that called the workspace a project kept those records. Nothing reads these records, and
    * `--reset-all` removes them with the rest (TODO.md says when this directory goes). */
  def formerWorkspacesStateRoot(os: Os): Path = stateRoot(os).resolve("projects")

  /** The roots that hold a directory per workspace id, which a reset removes. The reset removes the workspaces record
    * separately (dropRecordUnless). */
  def perWorkspaceStateRoots(os: Os): Vector[Path] = Vector(tlsStateRoot(os), rulesetStateRoot(os), logStateRoot(os))

  /** Records the workspace root for its id.
    * - A launch writes the record with the first state that the launch creates, so a launch refused before that state
    *   leaves no record.
    * - Every launch rewrites the record. The id changes with the path, so a stale record cannot exist under a live id.
    * - The record remains while `--stats` finds a resource for that id. `--reset` retains the record when a shared
    *   volume or an unusable cache root prevents complete cleanup. `--reset-run-on-host` retains the record while other
    *   workspace state remains.
    * - [[dropRecordUnless]] deletes the record when no resource remains, and `--reset-all` deletes every record. */
  def recordWorkspaceRoot(workspacesRoot: Path, workspaceId: String, workspaceRoot: Path): Unit =
    Files.createDirectories(workspacesRoot)
    writePrivate(workspacesRoot.resolve(workspaceId), workspaceRoot.toString)

  /**
   * Deletes the record when none of `remaining` exists. A record without any remaining resource would keep a workspace
   * in the `--stats` list after the workspace's directory is deleted, with the path string as its size. `remaining` and
   * `volumeKept` are what the calling action leaves in place.
   */
  def dropRecordUnless(workspacesRoot: Path, workspaceId: String, remaining: Seq[Path], volumeKept: Boolean): Unit =
    val record = workspacesRoot.resolve(workspaceId)
    if !volumeKept && !remaining.exists(Files.exists(_)) && Files.exists(record) then
      echoCommand(Vector("rm", "-f", record.toString))
      Files.delete(record)
