// The search for Git repositories below the workspace root, before each launch whose session or host commands can write
// the workspace. Host git uses such a repository in its own directory, and its configuration can name commands. The
// workspace policy's guard judges what this search finds (guard.rs, `check_nested`).
//
// The search runs here and not in the guard, because the guard reads the tree through the podman machine's share, where
// it takes more than twice as long (ko-agent-fs/policy/doc/git-metadata.md, "Nested and bare repositories").

package agentsandbox.launcher

import java.io.IOException
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.{FileVisitResult, Files, LinkOption, NoSuchFileException, Path, SimpleFileVisitor}

import HostCommands.shown

object RepositorySearch:

  /**
   * The directories below `workspaceRoot` that hold an entry named `.git` or `HEAD`, in any case, as paths relative to
   * the root with `/` between names. The guard reads which of them are repositories.
   * - The search enters no `.git`, whose submodules the guard finds, and no `.ko-agent-sandbox`.
   * - It follows no symlink and no junction: a target in the workspace is found at its own path, and a session cannot
   *   write one outside.
   * - A directory that cannot be read is refused where a session or the user's git can still use a repository in it:
   *   git needs only the search permission of the directories above a repository, and a session can change the mode
   *   of the user's own directories. A directory that another user owns and the user cannot search is passed
   *   over, such as a container's database.
   * - Java replaces a name's bytes that are not valid text by U+FFFD, and the guard would then look for another name,
   *   so such a path is refused.
   */
  def find(workspaceRoot: Path): Either[String, Vector[String]] =
    val found = Vector.newBuilder[Path]
    val unread = Vector.newBuilder[(Path, IOException)]
    Files.walkFileTree(
      workspaceRoot,
      new SimpleFileVisitor[Path]:
        private def note(entry: Path, name: String): Unit =
          val holder = entry.getParent
          if holder != workspaceRoot && (name.equalsIgnoreCase(".git") || name.equalsIgnoreCase("HEAD")) then
            found += holder

        override def preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult =
          val name = if dir == workspaceRoot then "" else dir.getFileName.toString
          if name.equalsIgnoreCase(".git") then note(dir, name)
          val skipped = attrs.isOther || FileRules.GuardedComponents.exists(name.equalsIgnoreCase)
          if skipped then FileVisitResult.SKIP_SUBTREE else FileVisitResult.CONTINUE

        override def visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult =
          note(file, file.getFileName.toString)
          FileVisitResult.CONTINUE

        override def visitFileFailed(file: Path, ex: IOException): FileVisitResult =
          if file == workspaceRoot then throw ex
          // The directory could not be listed, or the entry not be read, for want of its directory's search permission.
          val closed = if Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS) then file else file.getParent
          val gone = ex.isInstanceOf[NoSuchFileException]
          val excluded = file.getFileName.toString.equalsIgnoreCase(".ko-agent-sandbox")
          if !gone && !excluded && usable(closed) then unread += closed -> ex
          FileVisitResult.CONTINUE
    )
    val relative = found.result().distinct.map(workspaceRoot.relativize(_)).map: path =>
      Vector.tabulate(path.getNameCount)(path.getName(_).toString).mkString("/")
    val refusal = unread.result().headOption.map: (directory, ex) =>
      s"error: cannot search ${shown(directory.toString)} for Git repositories: ${shown(ex.toString)}\n" +
        "A session could write the configuration of a repository there, and git on your host would run its commands. " +
        "Make the directory readable and searchable by your user, then launch again."
    refusal.orElse(
      relative.find(_.contains('\uFFFD')).map: path =>
        s"error: cannot spell the path of the repository ${shown(path)} below the workspace root\n" +
          "Give it a name in UTF-8 on the host, then launch again.",
    ).toLeft(relative.sorted)

  /** Whether the user can use a repository in `directory`, or a session can make it so by a change of the mode. */
  private def usable(directory: Path): Boolean =
    Files.isExecutable(directory) || (
      try Files.getOwner(directory).getName == System.getProperty("user.name")
      catch case _: IOException => true
    )
