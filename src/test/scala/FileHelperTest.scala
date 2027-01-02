// Tests that state-file replacement preserves permissions and keeps mount-source names present. This
// suite also checks path resolution and lock release; DirectoryStreamsTest checks descriptor lifetime.

package agentsandbox.launcher

import java.nio.file.{Files, Path}
import java.nio.file.attribute.PosixFilePermissions

import FileHelper.*

class FileHelperTest extends munit.FunSuite:

  private def modeOf(path: Path): String =
    PosixFilePermissions.toString(Files.getPosixFilePermissions(path))

  test("a stamped entry is its own validation, so an interleaved pair misses rather than mixes"):
    // Concurrent launches of one workspace under different session options write the ruleset
    // cache without a lock. With the stamp in a file of its own, one launch's content could end up
    // under the other launch's stamp and stay there. With the stamp inside each file, the pairing
    // that a caller requires does not match, and the cache re-derives.
    val dir = Files.createTempDirectory("stamped")
    val hosts = dir.resolve("resolved.hosts")
    val warnings = dir.resolve("resolved.warnings")

    writeStamped(hosts, "stamp-a", "one\ntwo")
    writeStamped(warnings, "stamp-a", "")
    assertEquals(stampedEntry(hosts, "stamp-a"), Some("one\ntwo"))
    assertEquals(stampedEntry(warnings, "stamp-a"), Some(""))

    // The interleaving: another selection replaced the content of one file and not of the other.
    writeStamped(hosts, "stamp-b", "three")
    assertEquals(stampedEntry(hosts, "stamp-a"), None)
    assertEquals(stampedEntry(warnings, "stamp-b"), None)

    assertEquals(stampedEntry(dir.resolve("absent"), "stamp-a"), None)
    // A file holding a stamp and nothing else is an entry with empty content, not a miss.
    writeReadable(hosts, "stamp-c\n")
    assertEquals(stampedEntry(hosts, "stamp-c"), Some(""))

  test("a cache rewrite that dies between its writes leaves no stamp that names its members"):
    // The launcher's image CA bundle, prepared JDK files and agent instructions go through this
    // rewrite. The sequence is a launch of image A, an interrupted launch of image B, and a launch of
    // image A again, which must rebuild rather than serve B's members under A's stamp.
    val dir = Files.createTempDirectory("stamped-cache")
    val stamp = dir.resolve("cache.stamp")
    val member = dir.resolve("member")
    rewriteStampedCache(stamp, "image-a")(writeReadable(member, "roots of a"))
    assertEquals(firstLine(stamp), "image-a")
    intercept[IllegalStateException]:
      rewriteStampedCache(stamp, "image-b"):
        writeReadable(member, "roots of b")
        throw IllegalStateException("the launch died")
    assertNotEquals(firstLine(stamp), "image-a")
    assertNotEquals(firstLine(stamp), "image-b")

  test("a future path canonicalizes through its nearest existing ancestor"):
    val base = Files.createTempDirectory("future-path").toRealPath()
    // A path that exists already gets plain canonicalization.
    assertEquals(canonicalizedFuturePath(base), Right(base))
    // For a path that does not exist yet, the missing tail is appended to the canonicalized ancestor.
    assertEquals(canonicalizedFuturePath(base.resolve("a/b/c")), Right(base.resolve("a/b/c")))
    // A symlinked ancestor resolves, so a comparison against the answer sees the real location.
    val real = Files.createDirectories(base.resolve("real"))
    val linked = Files.createSymbolicLink(base.resolve("linked"), real)
    assertEquals(
      canonicalizedFuturePath(linked.resolve("missing/tail")),
      Right(real.resolve("missing/tail")),
    )
    // `..` in the spelling is normalized before the walk, not left to the filesystem.
    assertEquals(canonicalizedFuturePath(base.resolve("a/../b")), Right(base.resolve("b")))
    // A dangling symlink counts as present, not absent. `exists` would follow the link, call it
    // missing, and hand it back as an unchecked "future" component, which a concurrent writer could
    // create after validation. Discovery with NOFOLLOW finds the link itself, and toRealPath then
    // refuses the link.
    val dangling = Files.createSymbolicLink(base.resolve("dangling"), base.resolve("nowhere"))
    assert(canonicalizedFuturePath(dangling).isLeft)
    assert(canonicalizedFuturePath(dangling.resolve("tail")).isLeft)

  test("realPath answers None for an absent path rather than throwing"):
    assertEquals(realPath(Path.of("/definitely/not/here")), None)
    assert(realPath(Files.createTempDirectory("real-path")).isDefined)

  test("the file lock returns the body's result and can be acquired again after release"):
    val dir = Files.createTempDirectory("file-lock").toRealPath()
    val lock = dir.resolve(".lock")
    assertEquals(withFileLock(lock)(41 + 1), 42)
    assert(Files.exists(lock))
    // Cross-process exclusion is FileChannel's contract. This test checks the wrapper's release by
    // acquiring the lock again, which a leaked lock would prevent.
    assertEquals(withFileLock(lock)("again"), "again")

  test("a wait for a lock that another process holds is announced once, and only when it is long"):
    val lock = Files.createTempFile("announced-lock", ".lock")
    val announced = java.util.concurrent.LinkedBlockingQueue[String]()
    def locked(longWait: java.time.Duration): String =
      withFileLock(lock, Some(LongWait(longWait, () => announced.add("waiting"): Unit)))("locked")
    try
      assertEquals(locked(java.time.Duration.ZERO), "locked")
      assert(announced.isEmpty, "taking a free lock announces nothing")
      FileLockHolder.whileHeld(lock): release =>
        val waiter = java.util.concurrent.FutureTask(() => locked(java.time.Duration.ofMillis(20)))
        Thread.startVirtualThread(waiter)
        assertEquals(announced.poll(10, java.util.concurrent.TimeUnit.SECONDS), "waiting")
        assert(!waiter.isDone, "the announcement comes before the lock")
        release()
        assertEquals(waiter.get(10, java.util.concurrent.TimeUnit.SECONDS), "locked")
        assert(announced.isEmpty, "announced once")
      FileLockHolder.whileHeld(lock): release =>
        val waiter = java.util.concurrent.FutureTask(() => locked(java.time.Duration.ofMinutes(1)))
        Thread.startVirtualThread(waiter)
        Thread.sleep(100)
        release()
        assertEquals(waiter.get(10, java.util.concurrent.TimeUnit.SECONDS), "locked")
        assert(announced.isEmpty, "a short wait is not announced")
    finally Files.delete(lock)

  test("state-file writes set the required permissions and correct a planted mode"):
    assume(posixPermissions(Files.createTempDirectory("perm-probe")), "POSIX permissions only")
    val dir = Files.createTempDirectory("private-write").toRealPath()

    val key = dir.resolve("ca.key")
    writePrivate(key, "PRIVATE KEY")
    assertEquals(modeOf(key), "rw-------")

    val readable = dir.resolve("bundle.crt")
    writeReadable(readable, "CERT")
    assertEquals(modeOf(readable), "rw-r--r--")

    // Replacing a file does not inherit its mode. A world-writable file planted at the path is
    // replaced, not opened, so nothing carries the old permissions into the new content.
    val planted = dir.resolve("leaf.key")
    Files.createFile(planted)
    Files.setPosixFilePermissions(planted, PosixFilePermissions.fromString("rw-rw-rw-"))
    writePrivate(planted, "PRIVATE KEY")
    assertEquals(modeOf(planted), "rw-------")
    assertEquals(Files.readString(planted), "PRIVATE KEY")

    // A failed rename can leave a temporary file beside the bind source, where no launch mounts it.
    // Successful writes must leave no such files behind either.
    assertEquals(
      directoryEntries(dir).map(_.getFileName.toString).sorted,
      Vector("bundle.crt", "ca.key", "leaf.key"),
    )

  test("a tree holding a read-only file is deleted"):
    // FileHelper.deleteEntry's comment describes the Windows refusal. POSIX checks only the
    // directory's permissions, so on POSIX this tree is deleted with or without the retry.
    val tree = Files.createTempDirectory("delete-read-only")
    val run = Files.createDirectories(tree.resolve("run-0"))
    val file = Files.writeString(run.resolve("cacerts"), "x")
    assert(file.toFile.setReadOnly())
    deleteRecursively(tree)
    assert(!Files.exists(tree))

  test("a tree is deleted while another process writes a report aside in it and renames the report"):
    // The steps of KoAgentBpf.PlacementWatcher, each placed after the listing that misses it.
    val tree = Files.createTempDirectory("delete-while-written")
    val run = Files.createDirectories(tree.resolve("run-0"))
    Files.writeString(run.resolve("leaf.key"), "x")
    val aside = run.resolve("placement.tmp")
    val report = run.resolve("placement")
    var listings = 0
    deleteRecursively(
      tree,
      entry =>
        // The directory's turn comes after its entries'. The first listing has no report; the second has it aside.
        if entry == run && listings == 0 then
          listings += 1
          Files.writeString(aside, "status=timeout")
        else if entry == aside then Files.move(aside, report),
    )
    assert(!Files.exists(tree))

    // A tree that gains an entry at every listing is reported, not listed forever.
    val busy = Files.createTempDirectory("delete-while-filled")
    var added = 0
    intercept[java.nio.file.DirectoryNotEmptyException]:
      deleteRecursively(
        busy,
        entry =>
          if entry == busy then
            added += 1
            Files.writeString(busy.resolve(s"entry-$added"), "x"),
      )
    assertEquals(added, 3)
    deleteRecursively(busy)

    // An entry that another process removed first counts as removed.
    val shared = Files.createTempDirectory("delete-while-deleted")
    val first = Files.writeString(shared.resolve("a"), "x")
    val second = Files.writeString(shared.resolve("b"), "x")
    deleteRecursively(shared, entry => if entry == second then Files.delete(first))
    assert(!Files.exists(shared))

  test("a mount source's name survives every rewrite"):
    val dir = Files.createTempDirectory("replace-write").toRealPath()
    val mounted = dir.resolve("agents.md")
    writeReadable(mounted, "FIRST")

    // This test rules out the following failure. A rewrite that unlinks first leaves the name
    // missing while the rewrite produces the new content. A launch of the same workspace that
    // assembles its containers in that window dies on `statfs <path>: no such file or directory`.
    val seenMissing = java.util.concurrent.atomic.AtomicBoolean(false)
    val watcher = Thread: () =>
      while !Thread.currentThread().isInterrupted do
        if !Files.exists(mounted) then seenMissing.set(true)
    watcher.start()
    try (1 to 200).foreach(round => writeReadable(mounted, s"ROUND $round"))
    finally
      watcher.interrupt()
      watcher.join()

    assert(!seenMissing.get(), "the mount source vanished mid-rewrite")
    assertEquals(Files.readString(mounted), "ROUND 200")

  test("a rewrite that changes nothing leaves the mount source's inode alone"):
    // The test runs on POSIX only: planting a mode needs POSIX permissions, and Windows gives no
    // fileKey for the inode assertions to compare.
    assume(posixPermissions(Files.createTempDirectory("perm-probe")), "POSIX permissions only")
    val dir = Files.createTempDirectory("unchanged-write").toRealPath()
    val mounted = dir.resolve("agents.md")

    def inode(): AnyRef =
      Files.readAttributes(mounted, classOf[java.nio.file.attribute.BasicFileAttributes]).fileKey

    writeReadable(mounted, "POLICY")
    val first = inode()

    // A running session depends on this: the session's bind mount does not survive the replacement
    // through a podman machine, so identical content must not reach the rename at all.
    writeReadable(mounted, "POLICY")
    assertEquals(inode(), first, "an unchanged write replaced the file a live session had mounted")

    // A mode planted on the file is a change like any other: identical content does not exempt it.
    Files.setPosixFilePermissions(mounted, PosixFilePermissions.fromString("rw-rw-rw-"))
    writeReadable(mounted, "POLICY")
    assertEquals(modeOf(mounted), "rw-r--r--")

    val corrected = inode()
    writeReadable(mounted, "POLICY 2")
    assertNotEquals(inode(), corrected)
    assertEquals(Files.readString(mounted), "POLICY 2")
