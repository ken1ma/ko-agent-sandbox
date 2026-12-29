// The search for repositories below the workspace root: what it finds and where it does not look.

package agentsandbox.launcher

import java.nio.file.attribute.PosixFilePermissions
import java.nio.file.{Files, Path}

class RepositorySearchTest extends munit.FunSuite:

  private def withTree(entries: String*)(check: Path => Unit): Unit =
    val root = Files.createTempDirectory("repository-search")
    try
      entries.foreach: entry =>
        val path = root.resolve(entry)
        if entry.endsWith("/") then Files.createDirectories(path)
        else
          Files.createDirectories(path.getParent)
          Files.writeString(path, "")
      check(root)
    finally FileHelper.deleteRecursively(root)

  test("a directory with a .git or a HEAD is found at any depth, whatever the entry is, and the root is not"):
    withTree(
      ".git/HEAD", "HEAD", "apps/web/.git/HEAD", "lib/.git", ".build/repositories/dep/HEAD", "node_modules/pkg/HEAD",
      "target/x/HEAD", "case/head", "docs/HEADER", "docs/.github/x", "my tool/日本/HEAD",
    ): root =>
      assertEquals(
        RepositorySearch.find(root),
        Right(
          Vector(
            ".build/repositories/dep", "apps/web", "case", "lib", "my tool/日本", "node_modules/pkg", "target/x",
          ),
        ),
      )

  test("nothing in a .git or .ko-agent-sandbox is found, and no symlink is followed"):
    withTree(".git/modules/sub/HEAD", "apps/.git/logs/HEAD", ".ko-agent-sandbox/x/HEAD", "real/repo/HEAD"): root =>
      assume(!scala.util.Properties.isWin, "a symlink needs a privilege on Windows")
      Files.createSymbolicLink(root.resolve("alias"), Path.of("real"))
      Files.createDirectories(root.resolve("linked"))
      Files.createSymbolicLink(root.resolve("linked/.git"), Path.of("../real/repo"))
      assertEquals(RepositorySearch.find(root), Right(Vector("apps", "linked", "real/repo")))

  // Each of these modes hides the repository from the walk. A session can set it, and git uses the repository under the
  // first as it is, and under the others once a session has set the mode back.
  test("a directory of the user's that cannot be searched for a repository is refused"):
    withTree("closed/repo/HEAD", "open/HEAD"): root =>
      assume(!scala.util.Properties.isWin, "the test closes a directory by its mode")
      val closed = root.resolve("closed")
      try
        for mode <- Vector("--x--x--x", "r--r--r--", "---------") do
          Files.setPosixFilePermissions(closed, PosixFilePermissions.fromString(mode))
          assume(!Files.isReadable(closed) || !Files.isExecutable(closed), "root reads everything")
          val refusal = RepositorySearch.find(root).swap.getOrElse(fail(s"$mode was passed over"))
          assert(refusal.startsWith(s"error: cannot search $closed for Git repositories: "), refusal)
      finally Files.setPosixFilePermissions(closed, PosixFilePermissions.fromString("rwx------"))
