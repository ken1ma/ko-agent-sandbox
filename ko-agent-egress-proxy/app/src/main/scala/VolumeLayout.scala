// The persistent volume's layout and its store (doc/design.md, "The persistent volume's store"):
//
// - the layout container, a short-lived run of this image with SettleFlag, mounts the whole volume and settles its
//   layout (settle);
// - the serving proxy mounts only `store`. It keeps one placeholder per preset credential there (keepPlaceholders),
//   and the volume's logins (LoginStore), both under the store's lock (storeLock).
//
// The launcher's jar compiles this file too, so the launch and the image agree on the names and the version.

package agentsandbox.egress

import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, LinkOption, NoSuchFileException, Path, StandardCopyOption, StandardOpenOption}
import java.nio.file.attribute.{BasicFileAttributes, PosixFilePermissions}
import scala.jdk.CollectionConverters.*
import scala.util.Using

object VolumeLayout:

  val Version = "0.1"

  /** The label that the launcher gives every container that it creates on the volume, with Version as its value. A
    * container without the label can mount the volume's root, as these do: one that a launcher from before the layout
    * created, or the shell that a layout refusal tells the user to open (PersistentVolume.layoutOutcome). */
  val Label = "ko-agent-sandbox.layout"

  val VersionFile = "ko-agent-sandbox-volume.json"

  /** The version file's whole text. A launcher reads any other text as a layout that it does not know, so a later
    * layout writes its own version here. */
  val VersionText: String = s"""{"layout": "$Version"}""" + "\n"

  /** The file through which layout containers exclude each other. The JDK locks a file exclusively only through a
    * descriptor open for writing, which a directory cannot have, so the lock is a file at the root. */
  val LockFile = "ko-agent-sandbox-volume.lock"

  val Home = "home"
  val Store = "store"
  val Staging = "ko-agent-sandbox-volume-staging"


  /** The layout's own root entries. A settled root holds no other. */
  val RootEntries: Set[String] = Set(VersionFile, LockFile, Home, Store)

  val SettleFlag = "--settle-volume"

  /** Where the layout container mounts the volume. */
  val VolumeMountPoint = "/volume"

  /** Where the serving proxy mounts `store`, and the variable that names it to the proxy. */
  val StoreMountPoint = "/var/lib/ko-agent-egress-proxy/store"
  val StoreVariable = "EGRESS_STORE"

  /** The layout container's exit status when the volume needs a change by hand, and when the volume's layout is
    * one that this build does not know. Neither is 2, the status for an argument that the proxy does not accept,
    * with which an image built before the layout exits. */
  val VolumeEditExit = 4
  val UnknownLayoutExit = 5

  /** Why the layout container refuses: `exit` is its status, and `reason` names each entry by its path in the
    * volume. */
  case class Refusal(exit: Int, reason: String)

  private val NoFollow = LinkOption.NOFOLLOW_LINKS
  private val RootWritable = PosixFilePermissions.fromString("rwxr-xr-x")
  private val RootSettled = PosixFilePermissions.fromString("r-xr-xr-x")
  private val StoreMode = PosixFilePermissions.fromString("rwx------")

  /**
   * Settles the layout of the volume mounted at `root` under the lock. When a run stops at any step from the move to
   * the rename of the staging directory, the next run completes that step and the steps after it.
   *
   * - On a volume without the version file that no run has settled (layout `0.0`), every root entry but the staging
   *   directory and the lock moves into the staging directory, then the version file is written, `store` is created,
   *   and the staging directory becomes `home`.
   * - With the version file, `store` is created and the staging directory renamed where either is missing.
   * - The root is left unwritable, mode `0555`, at every run that does not refuse the version file or the move, then
   *   checked for entries besides the layout's own: a session of a launcher from before the layout can seed them
   *   between the move and the mode change.
   * - `home` and `store` must be directories, not symlinks: podman resolves a `subpath` symlink inside the volume, so
   *   a `store` linked to `home` would show the sandbox the store. A missing `home` is refused, not created: no step
   *   here removes it, and with an empty one the session would start without the agents' state.
   *
   * - A launch skips this run where PersistentVolume.settledScript finds that it would change and refuse nothing. A
   *   step or refusal added here needs its check there.
   * - Paths stay as the directory listing gives them, so a name in bytes outside the filesystem encoding moves too.
   *
   * An IOException is a failure of the run, not a refusal. When a session planted a lock that is a directory under
   * layout `0.0`, the run fails that way, naming the path. A planted staging entry or version file of another kind than
   * the layout's is refused.
   */
  def settle(root: Path): Either[Refusal, Unit] =
    Using.resource(openLock(root.resolve(LockFile))): channel =>
      Using.resource(channel.lock()): _ =>
        settleLocked(root)

  /** A lock file opened for reading and writing. A write-only open of a FIFO planted at the name would wait for a
    * reader forever; a read-write open returns at once. */
  private def openLock(path: Path): FileChannel =
    FileChannel.open(path, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE, NoFollow)

  /** The attributes of `path` itself, or None when nothing is there. Any other failure is raised: Files.exists would
    * read it as absence, and a settled volume would look unversioned. */
  private def attributesOf(path: Path): Option[BasicFileAttributes] =
    try Some(Files.readAttributes(path, classOf[BasicFileAttributes], NoFollow))
    catch case _: NoSuchFileException => None

  private def present(path: Path): Boolean = attributesOf(path).isDefined

  private[egress] def isDirectory(path: Path): Boolean = attributesOf(path).exists(_.isDirectory)

  private def settleLocked(root: Path): Either[Refusal, Unit] =
    val home = root.resolve(Home)
    val store = root.resolve(Store)
    val staging = root.resolve(Staging)
    for
      versioned <- layoutOf(root)
      _ <-
        if versioned then Right(())
        else
          Files.setPosixFilePermissions(root, RootWritable)
          moveIntoStaging(root, staging).map(_ => writeVersionFile(root))
      _ = completeLayout(root, store, staging, home)
      _ <-
        if !present(home) then
          Left(
            Refusal(VolumeEditExit, s"$Home is missing; make a directory of that name, empty or with your copy of it"),
          )
        else if !isDirectory(home) then
          Left(
            Refusal(
              VolumeEditExit,
              s"$Home is not a directory; rename it, make a directory named $Home, and move the renamed entry into it",
            ),
          )
        else if !isDirectory(store) then
          Left(Refusal(VolumeEditExit, s"$Store is not a directory; move it into $Home"))
        else Right(())
      _ <- strayRefusal(root, home)
    yield ()

  /** Whether the volume has this layout's version file, or the refusal of a version file that names another layout, is
    * not a regular file, or is missing on a settled volume. An update of the launcher helps only for the first, since
    * no launcher writes the others. The root's mode says whether a run has settled the volume: only completeLayout sets
    * RootSettled, and the first proxy on the volume starts after it.
    *
    * - On a settled volume, the step restores the file. A missing file is refused too, since a user who replaces the
    *   entry can stop after removing it. Read as layout `0.0`, the volume's store, with its login tokens, would move
    *   into `home`, where the sandbox reads it.
    * - On any other volume, the step renames the entry, and the next run moves it into `home` with every other root
    *   entry. A `home` or `store` there is a session's own. */
  private[egress] def layoutOf(root: Path): Either[Refusal, Boolean] =
    val file = root.resolve(VersionFile)
    val settled = Files.getPosixFilePermissions(root) == RootSettled
    val restored = s"a file of the one line ${VersionText.trim}"
    attributesOf(file) match
      case None if !settled => Right(false)
      case None             => Left(Refusal(VolumeEditExit, s"$VersionFile is missing; make it $restored"))
      case Some(attributes) if !attributes.isRegularFile =>
        val step = if settled then s"replace it with $restored" else "rename it"
        Left(Refusal(VolumeEditExit, s"$VersionFile is not a regular file; $step"))
      case Some(_) if Files.readString(file, StandardCharsets.UTF_8) == VersionText => Right(true)
      case Some(_) =>
        Left(
          Refusal(
            UnknownLayoutExit,
            s"$VersionFile names a layout that this launcher does not know; update the launcher",
          ),
        )

  /** Moves every root entry but the staging directory and the lock into the staging directory, after refusing a
    * staging entry that is no directory, a symlink included, and a name that the staging directory already holds.
    * The refusals come before any move, so nothing is moved elsewhere or overwritten. */
  private def moveIntoStaging(root: Path, staging: Path): Either[Refusal, Unit] =
    if !present(staging) then Files.createDirectory(staging)
    else if !isDirectory(staging) then return Left(Refusal(VolumeEditExit, s"$Staging is not a directory; rename it"))
    val entries = listed(root).filterNot(name => name.toString == Staging || name.toString == LockFile)
    entries.filter(name => present(staging.resolve(name))) match
      case collided if collided.nonEmpty =>
        val both = collided.map(name => s"$name and $Staging/$name").mkString(", ")
        Left(
          Refusal(VolumeEditExit, s"the root and $Staging both hold an entry of one name: $both; rename one of each"),
        )
      case _ =>
        entries.foreach(name => Files.move(root.resolve(name), staging.resolve(name), StandardCopyOption.ATOMIC_MOVE))
        // The renames reach the disk before the version file, which says that they are done.
        syncDirectory(staging)
        syncDirectory(root)
        Right(())

  /** Writes the version file under a fresh temporary name, then renames it. A stop before the rename leaves that name
    * at an unversioned root, where the next move puts it into `home` with the session's entries; a fresh name never
    * collides there. */
  private def writeVersionFile(root: Path): Unit =
    val written = Files.createTempFile(root, s"$VersionFile.", ".new")
    writeSynced(written, VersionText)
    Files.move(written, root.resolve(VersionFile), StandardCopyOption.ATOMIC_MOVE)
    syncDirectory(root)

  /** Creates `store` and renames the staging directory to `home` where either is missing, then leaves the root
    * unwritable. A settled root is already unwritable, and its mode changes nothing else. */
  private def completeLayout(root: Path, store: Path, staging: Path, home: Path): Unit =
    val missing = !present(store) || present(staging)
    if missing then
      Files.setPosixFilePermissions(root, RootWritable)
      if !present(store) then Files.createDirectory(store, PosixFilePermissions.asFileAttribute(StoreMode))
      if present(staging) then Files.move(staging, home, StandardCopyOption.ATOMIC_MOVE)
      syncDirectory(root)
    Files.setPosixFilePermissions(root, RootSettled)

  /** Refuses a root that holds an entry besides the layout's own, naming each, and the entry of the same name in
    * `home`, which holds the state from before the move. */
  private def strayRefusal(root: Path, home: Path): Either[Refusal, Unit] =
    listed(root).filterNot(name => RootEntries(name.toString)) match
      case strays if strays.isEmpty => Right(())
      case strays =>
        val shadowed = strays.filter(name => present(home.resolve(name)))
        val homeNote =
          if shadowed.isEmpty then ""
          else
            s"; ${shadowed.map(name => s"$Home/$name").mkString(", ")} holds the state from before the move, and " +
              "the root's entry of that name only what was written since"
        Left(
          Refusal(
            VolumeEditExit,
            s"the root holds ${strays.mkString(", ")}, which a session of a launcher from before the layout wrote " +
              s"after the move$homeNote; remove each from the root, or move what you want of it into $Home",
          ),
        )

  /** The entries' names as the listing gives them, which keep their bytes when resolved again; toString is
    * only for messages. */
  private def listed(directory: Path): Vector[Path] =
    Using.resource(Files.list(directory))(_.iterator.asScala.map(_.getFileName).toVector.sortBy(_.toString))

  /** Writes `text` into the file that `file` names, which exists, in place of what it held. */
  private def writeSynced(file: Path, text: String): Unit =
    Using.resource(FileChannel.open(file, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, NoFollow)):
      channel =>
        val buffer = java.nio.ByteBuffer.wrap(text.getBytes(StandardCharsets.UTF_8))
        while buffer.hasRemaining do channel.write(buffer)
        channel.force(true)

  /** Syncs a directory's entries, through the descriptor that Linux opens for a directory read. */
  private def syncDirectory(directory: Path): Unit =
    Using.resource(FileChannel.open(directory, StandardOpenOption.READ))(_.force(true))

  // ---------------------------------------------------------------------------
  // The store
  // ---------------------------------------------------------------------------

  /** The file under whose lock a proxy reads and writes the store. The store never replaces it, so every proxy on the
    * volume locks one file. */
  val StoreLockFile = "lock"

  /**
   * The lock of one store in this process (doc/login-brokering-internals.md, "A brokered login in the store").
   *
   * - One thread at a time holds or waits for the file lock. The JDK refuses a second lock on the file from one
   *   process, shared or not, with OverlappingFileLockException.
   * - Each acquisition opens its own channel to the lock file and closes it, inside that turn. Closing any channel
   *   to a file releases every lock that the process holds on the file (fcntl(2)), which is safe only while no
   *   other thread holds one. A channel kept open would not survive an interrupt: on JDK 25 a thread interrupted
   *   while it waits for the lock leaves its channel closed.
   */
  final class StoreLock private[VolumeLayout] (file: Path):
    private val turn = java.util.concurrent.locks.ReentrantLock()

    /** Runs `body` under the file lock, shared with other processes' readers or exclusive. A thread that already
      * holds the lock is refused: its second file lock would overlap its first. */
    def holding[A](shared: Boolean)(body: => A): A =
      if turn.isHeldByCurrentThread then throw IllegalStateException(s"this thread already holds the lock on $file")
      turn.lock()
      try
        Using.resource(openLock(file)): channel =>
          Using.resource(channel.lock(0L, Long.MaxValue, shared))(_ => body)
      finally turn.unlock()

  private val StoreFileMode = PosixFilePermissions.fromString("rw-------")

  /**
   * Replaces a store's file with `text`, for a caller that holds the store's lock exclusively. The text goes to
   * the one sibling `<file>.new`, synced, which is renamed over `file`, and the directory is synced: a proxy that
   * dies mid-write, or a podman machine that stops, leaves the whole old file or the whole new one.
   *
   * - The sibling's name is fixed, so the next write removes what a dead proxy left there. A fresh name for each
   *   write would leave a copy of the store's tokens that nothing removes.
   * - The sibling is created anew for each write, never reused: a file found at its name keeps its mode, and may
   *   be a second name of `file`, which a write through it would truncate.
   * - A write that fails removes the sibling.
   */
  def replaceStoreFile(file: Path, text: String): Unit =
    val written = file.resolveSibling(s"${file.getFileName}.new")
    try
      Files.deleteIfExists(written)
      Files.createFile(written, PosixFilePermissions.asFileAttribute(StoreFileMode))
      writeSynced(written, text)
      Files.move(written, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
      syncDirectory(file.getParent)
    catch
      case ex: IOException =>
        try Files.deleteIfExists(written)
        catch case _: IOException => ()
        throw ex

  private val storeLocks = java.util.concurrent.ConcurrentHashMap[Path, StoreLock]()

  /** This process's lock of the store at `store`, which exists. Every user of one store shares it. */
  def storeLock(store: Path): StoreLock =
    storeLocks.computeIfAbsent(store.toRealPath(), directory => StoreLock(directory.resolve(StoreLockFile)))

  val PlaceholdersFile = "preset-placeholders"

  private val PlaceholdersHeader =
    "# One placeholder per preset credential that a launch on this volume selected: <name>@<preset> <placeholder>.\n" +
      s"# The egress proxy rewrites this file under the lock on $StoreLockFile.\n"

  /**
   * The placeholder of each entry in `proposed`, as `store` keeps it: the stored placeholder, or else the proposed
   * one, which the store then keeps. The read and the write run under the store's lock, so launches that start
   * together agree.
   *
   * - Entries that `proposed` does not name stay as they are.
   * - A file that does not parse is refused with IllegalArgumentException, naming the file.
   */
  def keepPlaceholders(store: Path, proposed: Vector[(String, String)]): Map[String, String] =
    storeLock(store).holding(shared = false):
      val file = store.resolve(PlaceholdersFile)
      val stored = storedText(file).fold(Vector.empty)(parsePlaceholders(file, _))
      val added = proposed.filterNot((entry, _) => stored.exists(_(0) == entry)).distinctBy(_(0))
      if added.nonEmpty then replaceStoreFile(file, placeholdersText(stored ++ added))
      (stored ++ added).toMap

  /** The text of a store's file, or None when the file does not exist. Anything else at its name is refused with
    * IllegalArgumentException. */
  def storedText(file: Path): Option[String] =
    attributesOf(file) match
      case None                                         => None
      case Some(attributes) if attributes.isRegularFile => Some(Files.readString(file, StandardCharsets.UTF_8))
      case Some(_) =>
        throw IllegalArgumentException(s"$file is not a regular file; only the egress proxy writes it")

  def placeholdersText(entries: Vector[(String, String)]): String =
    PlaceholdersHeader + entries.map((entry, placeholder) => s"$entry $placeholder\n").mkString

  /** The entries of a placeholders file, in order. Each line is `<name>@<preset> <placeholder>`, with a placeholder
    * in the value grammar, and names an entry once. */
  def parsePlaceholders(file: Path, text: String): Vector[(String, String)] =
    def refuse(problem: String) = throw IllegalArgumentException(s"$file: $problem; only the egress proxy writes it")
    val entries = text.linesIterator.filterNot(line => line.isEmpty || line.startsWith("#")).toVector.map:
      line =>
        line.split(" ", -1) match
          case Array(entry, placeholder) if entry.contains('@') =>
            CredentialGrammar.valueProblem(s"the placeholder of $entry", placeholder).foreach(refuse)
            (entry, placeholder)
          case _ => refuse("a line is not <name>@<preset> <placeholder>")
    entries.map(_(0)).diff(entries.map(_(0)).distinct).headOption.foreach(entry => refuse(s"$entry appears twice"))
    entries

  /** The line in a proxy's log that reports the placeholder that it substitutes for a preset credential, before its
    * ready line (AgentSandboxLauncher reads it). */
  def placeholderLine(entry: String, placeholder: String): String = s"$PlaceholderLineHead$entry $placeholder"

  private val PlaceholderLineHead = "preset credential placeholder: "

  /** Each preset credential's placeholder that `log` reports, by `<name>@<preset>`. */
  def reportedPlaceholders(log: String): Map[String, String] =
    log.linesIterator.map(line => LogHelper.unstamped(line).getOrElse(line)).collect:
      case line if line.startsWith(PlaceholderLineHead) => line.stripPrefix(PlaceholderLineHead).split(" ", -1)
    .collect { case Array(entry, placeholder) => entry -> placeholder }.toMap

  /** An IOException's description for a refusal: its message names the path, and its class the failure. */
  def described(ex: IOException): String = Option(ex.getMessage).fold(ex.toString)(message =>
    s"${ex.getClass.getSimpleName}: $message",
  )
