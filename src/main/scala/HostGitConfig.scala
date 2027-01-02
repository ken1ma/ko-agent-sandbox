// What the host's git reads as the hook directories of the repositories in, above and below the workspace root, for the
// workspace policy's guard (guard.rs, `HostConfig`), with the configuration files that a session could write. The guard
// reads only a repository's own files, and on macOS and Windows it runs in the podman machine, which does not see all
// of the host's. The host's git also follows an `include`, a `~` and the user's own configuration.
//
// The launcher asks git, and the guard decides what the answer protects (git-metadata.md, "Relocated hook
// directories").

package agentsandbox.launcher

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.StandardCharsets.{ISO_8859_1, UTF_8}
import java.nio.file.{Files, InvalidPathException, LinkOption, Path}
import java.util.concurrent.{Callable, Executors}

import scala.collection.concurrent.TrieMap
import scala.jdk.CollectionConverters.*
import scala.util.Using

import FileHelper.realPath
import HostCommands.{collectWithin, hostProcess, isUnder, shown, Os}

object HostGitConfig:

  /** One setting, with the file that sets it as git names it. A key without a value has an empty one. */
  private[launcher] case class Setting(file: String, key: String, value: String)

  /** What git reads for the repository at `directory`, spelled relative to the workspace root: `.`, `apps/web`, or
    * `../..` for one above it. guard.rs, `HostConfig`, describes the fields. */
  case class Answer(
    directory: String,
    read: Vector[String],
    configs: Vector[(String, String)],
    absent: Vector[String],
    hooksPaths: Vector[(String, String)],
    templates: Vector[(String, String)],
    worktrees: Vector[String],
    commands: Vector[(String, String)],
    links: Vector[(String, String)],
    leadsIn: Vector[String],
  )

  /** Git's answers, and the warning when there is no git to ask. */
  case class Read(answers: Vector[Answer], warning: Option[String])

  private val HooksPath = "core.hookspath"
  private val TemplateDir = "init.templatedir"
  private val Worktree = "core.worktree"
  /** The settings that can move the references (git 2.54 and later) or the objects (git 2.98) to a path, as
    * `<format>://<path>`. */
  private val Stores = Set("extensions.refstorage", "extensions.objectstorage")
  /** Whether git expands the value of `key` as a path. It takes `core.worktree` literally (setup.c,
    * `read_worktree_config`). `PathKeyPattern` selects the same keys in git. This method uses no regular
    * expression, since `.` in Java's does not match some characters that the condition of an `includeIf` can hold, such
    * as U+0085. */
  private def isPathKey(key: String): Boolean =
    key == HooksPath || key == TemplateDir || isInclude(key)
  private def isInclude(key: String): Boolean =
    key == "include.path" || key.startsWith("includeif.") && key.endsWith(".path")
  private val PathKeyPattern = raw"^(core\.hookspath|init\.templatedir|include\.path|includeif\..*\.path)$$"
  /** Git 2.52 and later read a hook or template directory with this prefix as unset while it does not exist, and
    * `--type=path` then leaves the setting out. A session could make the directory. An earlier git, and every git in an
    * include, takes the prefix as part of the path. */
  private val Optional = ":(optional)"
  private val NotOptionalPattern = raw"!^:\(optional\)"
  /** The variable that git reads before TemplateDir, without expanding its value. */
  private val TemplateVariable = "GIT_TEMPLATE_DIR"
  /** What stands for a file where a variable sets a value: `$` and the variable's name (guard.rs, `setter`). */
  private val ConfigVariables = "$GIT_CONFIG_*"
  private val FileOrigin = "file:"

  /** The variables that make git use another repository than an ordinary command in the directory does (`git rev-parse
    * --local-env-vars`, git 2.47.3), and GIT_CONFIG, which only `git config` reads. GIT_CONFIG_COUNT and
    * GIT_CONFIG_PARAMETERS stay: they set configuration for every git command in the user's shell. */
  private val RepositoryVariables = Set(
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG", "GIT_OBJECT_DIRECTORY", "GIT_DIR", "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE", "GIT_GRAFT_FILE", "GIT_INDEX_FILE", "GIT_NO_REPLACE_OBJECTS", "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX", "GIT_SHALLOW_FILE", "GIT_COMMON_DIR",
  )

  private[launcher] def namesRepository(variable: String, os: Os): Boolean =
    RepositoryVariables(inCapitals(variable, os))

  /** A variable's name to compare with one in capitals. Windows reads a name in any case, and Java's map of the
    * environment does not. */
  private def inCapitals(variable: String, os: Os): String =
    if os == Os.Windows then variable.toUpperCase(java.util.Locale.ROOT) else variable

  /** How many repositories are asked about at once (git-metadata.md, "Relocated hook directories", has the times). */
  private val AtOnce = 8
  private val Bound = java.time.Duration.ofSeconds(10)
  /** The depth at which git ends a chain of includes (config.c, `MAX_INCLUDE_DEPTH`). */
  private val IncludeDepth = 10
  /** The symlinks that LeadsIn follows on one path (guard.rs, `MAX_SYMLINK_HOPS`). */
  private val SymlinkHops = 40

  /** Asks `git` about each repository that a session's writes can concern: those that RepositorySearch `found` below
    * `workspaceRoot`, the root's own and those above it. Git is asked in the root also where that is no repository: the
    * user's own configuration, which git reads everywhere, can lead into the workspace. A git that fails is a refusal
    * (git-metadata.md, "Relocated hook directories"). `environment` edits the variables of git's process. */
  def read(
    workspaceRoot: Path, found: Vector[String], git: Option[Path], os: Os,
    environment: java.util.Map[String, String] => Unit = _ => (),
  ): Either[String, Read] =
    val above = SandboxWorkspace.ancestors(workspaceRoot).toVector
    val levels = above.indices.map(level => Vector.fill(level + 1)("..").mkString("/"))
    val directories =
      (("." -> workspaceRoot) +: levels.zip(above).toVector) ++ found.map(path => path -> workspaceRoot.resolve(path))
    val gitdirs = directories.map((name, directory) => (name, directory, gitdirsOf(directory)))
    val leadsIn = LeadsIn(workspaceRoot, os)
    val repositories = gitdirs.collect:
      case (".", directory, Vector())            => (".", directory, Vector(NoGitdir))
      case asked @ (_, _, found) if found.nonEmpty => asked
    git match
      // The warning is only for a user of git: one with a repository here or a Git configuration.
      case None =>
        val usesGit = gitdirs.exists(_(2).nonEmpty) ||
          documentedUserFiles(variables(environment, os))
            .exists(file => Files.exists(workspaceRoot.resolve(file), LinkOption.NOFOLLOW_LINKS))
        val unasked = inParallel(repositories): (name, directory, gitdirs) =>
          answer(name, directory, gitdirs, Configuration(), Vector.empty, None, workspaceRoot, leadsIn)
        Right(Read(unasked.filter(_.leadsIn.nonEmpty), Option.when(usesGit)(NoGitWarning)))
      case Some(program) =>
        val set = variables(environment, os)
        val templateVariable = set(TemplateVariable)
        val commandVariables =
          GitCommand.Variables.flatMap(name => set(name).map(Setting(s"$$$name", name.toLowerCase, _)))
        val home = set("HOME").orElse(set("USERPROFILE"))
        userFiles(program, workspaceRoot, os, environment).left.map(userFilesRefusal).flatMap: userFiles =>
          val answered = inParallel(repositories): (name, directory, gitdirs) =>
            val answered =
              try
                val named = userFiles.map(directory.resolve(_)).filter(leadsIn.file)
                configurationOf(
                  asking(program, directory, os, environment), directory, gitdirs, named, templateVariable,
                )
                  .map: configuration =>
                    val (commands, links) =
                      commandFiles(directory, gitdirs, configuration, commandVariables, home, workspaceRoot, leadsIn)
                    answer(name, directory, gitdirs, configuration, userFiles, templateVariable, workspaceRoot, leadsIn)
                      .copy(commands = commands, links = links)
              catch case ex: InvalidPathException => Left(ex.toString)
            answered.left.map(directory -> _)
          val failures = answered.collect { case Left(failure) => failure }
          Either.cond(
            failures.isEmpty,
            Read(answered.collect { case Right(answer) => answer }, None),
            "error: git could not read the configuration that names the hook directories of:\n" +
              failures.map((directory, reason) => s"  ${shown(directory.toString)}: ${shown(reason)}\n").mkString +
              "Fix the reported problem in each, then launch again.",
          )

  private def userFilesRefusal(reason: String): String =
    s"error: git could not name the configuration files that it reads: ${shown(reason)}\n" +
      "Fix what git reports, then launch again."

  /** A git that runs, with the line that its `--version` prints. */
  case class Git(program: Path, version: String)

  /** This host's git, or None where PATH has none that runs. */
  lazy val hostGit: Option[Git] =
    HostCommands.findOnPath("git", HostCommands.currentOs)
      .flatMap(runningGit(HostCommands.currentOs, _, command => answering(hostProcess(command))))

  /** The git at `program`, if it runs. Without Apple's developer tools, a Mac's `/usr/bin/git` only opens a dialog that
    * offers to install them. `xcode-select` opens none (Homebrew's `brew.sh` asks it first too). */
  private[launcher] def runningGit(os: Os, program: Path, answer: Vector[String] => HostCommands.Run): Option[Git] =
    val opensDialog = os == Os.Mac && program == Path.of("/usr/bin/git") &&
      !answer(Vector("/usr/bin/xcode-select", "--print-path")).ok
    if opensDialog then None
    else
      val version = answer(Vector(program.toString, "--version"))
      Option.when(version.ok)(Git(program, version.text.trim))

  private val NoGitWarning =
    "found no git that runs on PATH outside the workspace\n" +
      "A hook directory that your git finds through an include or your own Git configuration may be writable in this " +
      "session, and git on your host runs the hooks there. Put git on PATH, then launch again."

  /** The line of git's messages that says why it failed. */
  private def cause(said: String): String =
    val lines = said.linesIterator.filter(_.nonEmpty).toVector
    lines.find(line => line.startsWith("fatal:") || line.startsWith("error:")).orElse(lines.headOption).getOrElse("")

  /** The directories that git can take for the gitdir of a repository at `directory` (ko-agent-fs/doc/git.md, "Where
    * git looks"), as arguments of its `--git-dir`. A `.git` file that names no directory, such as a stale pointer or a
    * test's fixture, makes no repository. For another one, the argument is the directory that it names: given the file,
    * git fails at a directory that it does not accept, and the user need not fix a fixture. */
  private def gitdirsOf(directory: Path): Vector[String] =
    val dotGit = directory.resolve(".git")
    def named =
      try
        SandboxWorkspace.gitfileTarget(dotGit).flatMap(target => realPath(directory.resolve(target)))
          .filter(Files.isDirectory(_)).map(_.toString)
      catch case _: InvalidPathException => None
    val head = directory.resolve("HEAD")
    val gitdir =
      if Files.isDirectory(dotGit) then Some(".git")
      else if Files.isRegularFile(dotGit) then named
      else None
    gitdir.toVector
      ++ Option.when(Files.exists(head, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(head))(".")

  /** A `--git-dir` that never exists, with which git reads only the user's configuration. */
  private val NoGitdir = ".git/none"

  /** What git reads in one or several calls. */
  private case class Configuration(
    read: Vector[String] = Vector.empty,
    paths: Vector[Setting] = Vector.empty,
    worktrees: Vector[String] = Vector.empty,
    stores: Vector[String] = Vector.empty,
    commands: Vector[Setting] = Vector.empty,
    absent: Vector[Path] = Vector.empty,
  ):
    def ++(other: Configuration): Configuration =
      Configuration(
        read ++ other.read, paths ++ other.paths, worktrees ++ other.worktrees, stores ++ other.stores,
        commands ++ other.commands, absent ++ other.absent,
      )

  /** The files that git reads by a fixed name in every repository, whether or not they exist or set anything. Git takes
    * a relative one from the directory that it runs in. */
  private def userFiles(
    git: Path, workspaceRoot: Path, os: Os, environment: java.util.Map[String, String] => Unit,
  ): Either[String, Vector[String]] =
    val set = variables(environment, os)
    // The question needs no repository, and a broken configuration of one would fail it, so it is asked at the
    // filesystem's root. Git before 2.42 supports neither variable, and prints its usage.
    def named(variable: String): Either[String, Option[Vector[String]]] =
      val answer = running(git, workspaceRoot.getRoot, os, environment)(Vector("var", variable))
      answer.exit match
        case 0     => Right(Some(answer.text.linesIterator.filter(_.nonEmpty).toVector))
        case 1     => Right(Some(Vector.empty))
        case 129   => Right(None)
        case other => Left(if answer.err.isBlank then s"git var exited with status $other" else cause(answer.err))
    // Git shortens a `..` in the system file's name before it reads the file, and `git var` prints that name. It reads
    // the user's files under their names as they are, which `git var` shortens too. After a symlink, the two differ. So
    // the documented names count, and git's answer only where HOME is not set, as on Windows, for the home directory
    // that git finds then.
    for
      user <-
        if set("GIT_CONFIG_GLOBAL").isEmpty && set("HOME").isEmpty then named("GIT_CONFIG_GLOBAL") else Right(None)
      system <- named("GIT_CONFIG_SYSTEM")
    yield
      val systemNames = system.getOrElse(set("GIT_CONFIG_SYSTEM").map(Path.of(_).normalize.toString).toVector)
      (documentedUserFiles(set) ++ user.getOrElse(Vector.empty) ++ systemNames).distinct

  /** The variables of git's process that hold a text, under a name in capitals (inCapitals). */
  private def variables(environment: java.util.Map[String, String] => Unit, os: Os): String => Option[String] =
    val edited = java.util.HashMap[String, String](System.getenv)
    environment(edited)
    val named = edited.asScala.map((name, value) => inCapitals(name, os) -> value).toMap
    name => named.get(name).filter(_.nonEmpty)

  /** The user's files as git-config(1) names them ("FILES", "ENVIRONMENT"). */
  private[launcher] def documentedUserFiles(set: String => Option[String]): Vector[String] =
    val home = set("HOME").orElse(set("USERPROFILE"))
    set("GIT_CONFIG_GLOBAL").map(Vector(_)).getOrElse:
      set("XDG_CONFIG_HOME").orElse(home.map(_ + "/.config")).map(_ + "/git/config").toVector
        ++ home.map(_ + "/.gitconfig")

  private def running(git: Path, directory: Path, os: Os, environment: java.util.Map[String, String] => Unit)(
    arguments: Vector[String],
  ): HostCommands.Run =
    val builder = hostProcess(Vector(git.toString, "-C", directory.toString) ++ arguments)
    environment(builder.environment)
    builder.environment.keySet.removeIf(namesRepository(_, os))
    // Git's messages in English, and a pattern that reads the bytes of a key, whatever text they are.
    builder.environment.put("LC_ALL", "C")
    answering(builder)

  private def answering(builder: ProcessBuilder): HostCommands.Run =
    try
      val process = builder.start()
      process.getOutputStream.close()
      collectWithin(process, Bound, "git")
    catch case ex: IOException => HostCommands.Run(HostCommands.UnansweredExit, Array.emptyByteArray, ex.toString)

  /** `git config` in `directory` for the source and the query in its arguments, or why it failed. */
  private def asking(git: Path, directory: Path, os: Os, environment: java.util.Map[String, String] => Unit)(
    source: Vector[String], query: Vector[String],
  ): Either[String, Vector[Setting]] =
    val answer = running(git, directory, os, environment)(
      source ++ Vector("--includes", "--show-origin", "-z") ++ query,
    )
    if answer.ok then parse(answer.out)
    else Left(if answer.err.isBlank then s"git config exited with status ${answer.exit}" else cause(answer.err))

  /** What git reads for the repository at `directory`, or why git failed.
    * - `--git-dir` names the gitdir, because git otherwise ignores one that another user owns (`safe.directory`), and
    *   goes on to a repository above one that it does not accept.
    * - An `includeIf` whose condition does not hold can hold later, as `onbranch:` does after a switch. So the files of
    *   all conditions are read.
    * - An included file that git did not name as read is empty, or a session made it since. So it is read too. The same
    *   holds for `userFiles`, the user's own files that lead into the workspace.
    * - Two names of one file are two files, since a relative include starts at the name.
    * - Git copies a template's `config` into each repository that it makes, so what that file names counts too. A
    *   relative hook directory there belongs to such a repository, whose own `config` names it too, and is left out.
    *   The same holds for the configuration of a linked worktree. */
  private def configurationOf(
    ask: (Vector[String], Vector[String]) => Either[String, Vector[Setting]], directory: Path, gitdirs: Vector[String],
    userFiles: Vector[Path], templateVariable: Option[String],
  ): Either[String, Configuration] =
    def decoded(setting: Setting): Either[String, Setting] =
      strict(Vector(setting.file, setting.value)).left.map(reason => s"${setting.key}: $reason")
        .map(words => Setting(words(0), setting.key, words(1)))
    // A setting whose value starts with Optional. Git expands the rest of a directory's path, and shows by the
    // directory `.`, which exists, whether it knows the prefix.
    def asGitReadsIt(setting: Setting): Either[String, Setting] =
      if isInclude(setting.key) then Right(setting)
      else
        val asked = Vector(s"ko.known=$Optional.", s"ko.path=${setting.value.stripPrefix(Optional)}")
        ask(
          asked.flatMap(Vector("-c", _)) ++ Vector(s"--git-dir=${gitdirs.head}", "config"),
          Vector("--type=path", "--get-regexp", raw"^ko\.(known|path)$$"),
        ).flatMap: answer =>
          answer.takeRight(2) match
            case Vector(known, path) if known.value == "." =>
              strict(Vector(path.value)).map(words => setting.copy(value = words(0)))
            case Vector(_, _) => Right(setting)
            case _            => Left(UnknownForm)
    def of(source: Vector[String]): Either[String, Configuration] =
      for
        listed <- ask(source, Vector("--list"))
        (optional, pathKeys) = listed.filter(setting => isPathKey(setting.key)).partition(_.value.startsWith(Optional))
        expanded <-
          if pathKeys.isEmpty then Right(Vector.empty)
          else ask(source, Vector("--type=path", "--get-regexp", PathKeyPattern, NotOptionalPattern))
        // A session can change what git accepts as a repository between the two calls, and the second would then lack
        // the settings of a file that the first read.
        _ <- Either.cond(
          pathKeys.map(setting => setting.file -> setting.key) == expanded.map(setting => setting.file -> setting.key),
          (), "the configuration changed while git read it; launch again",
        )
        read <- strict(listed.map(_.file).distinct)
        required <- each(expanded)(decoded)
        others <- each(optional)(decoded(_).flatMap(asGitReadsIt))
        worktrees <- strict(listed.filter(_.key == Worktree).map(_.value))
        stores <- strict(listed.filter(setting => Stores(setting.key)).map(_.value))
        // Java cannot name a file that is not UTF-8 to the guard. That is a refusal only where the setting is known to
        // hold a command.
        commands <- each(
          listed.filter: setting =>
            !GitCommand.isAlias(setting.key) && GitCommand.starts(setting.key, setting.value).nonEmpty &&
              (GitCommand.holdsCommand(setting.key) || decoded(setting).isRight),
        )(decoded)
      yield Configuration(read, required ++ others, worktrees, stores.flatMap(_.split("://", 2).lift(1)), commands)
    @scala.annotation.tailrec
    def included(
      gitdir: String, pending: Vector[(Path, Int)], asked: Set[Path], sofar: Configuration,
    ): Either[String, Configuration] =
      pending.headOption match
        case None => Right(sofar)
        case Some((file, depth)) if asked(file) || depth > IncludeDepth =>
          included(gitdir, pending.tail, asked, sofar)
        case Some((file, _)) if !Files.exists(file) =>
          included(gitdir, pending.tail, asked + file, sofar.copy(absent = sofar.absent :+ file))
        case Some((file, depth)) =>
          // Without `--git-dir`, even `git config --file` fails where a `.git` file names a gitdir that git does not
          // accept.
          of(Vector(s"--git-dir=$gitdir", "config", "--file", file.toString)) match
            case Left(reason) => Left(reason)
            case Right(more) =>
              included(gitdir, pending.tail ++ unread(more).map(_ -> (depth + 1)), asked + file, sofar ++ more)
    def unread(configuration: Configuration, named: Vector[Path] = Vector.empty): Vector[Path] =
      val read = configuration.read.flatMap(originFile(directory, _)).toSet
      val includes = configuration.paths.filter(path => isInclude(path.key)).flatMap(includedFile(directory, _))
      (named ++ includes).filterNot(read)
    gitdirs.foldLeft[Either[String, Configuration]](Right(Configuration())): (sofar, gitdir) =>
      for
        configuration <- sofar
        own <- of(Vector(s"--git-dir=$gitdir", "config"))
        gitdirPath = if gitdir == "." then directory else directory.resolve(gitdir)
        all <- included(gitdir, unread(own, userFiles ++ ownFiles(gitdirPath)).map(_ -> 1), Set.empty, own)
        templates = all.paths.filter(_.key == TemplateDir).map(_.value) ++ templateVariable
        // What these files name counts for another repository or worktree than this one.
        elsewhere = templates.flatMap(templateConfig(directory, _)) ++ worktreeFiles(gitdirPath)
        others <- included(gitdir, elsewhere.map(_ -> 1), Set.empty, Configuration())
      yield configuration ++ all ++ others.copy(
        paths = others.paths.filter(path => isInclude(path.key) || path.key == HooksPath && isAbsolute(path.value)),
        worktrees = Vector.empty,
        stores = Vector.empty,
        commands = others.commands.filter(setting => candidatesOf(setting).exists(isRooted)),
      )

  /** The configuration files of the repository at `gitdir`. Git leaves them out for a gitdir that it does not accept,
    * and a session can change that after the launch: it makes an empty `refs/` again, or with `git-write` the `HEAD`
    * (git-metadata.md, "The guard's scan of a configuration file"). */
  private def ownFiles(gitdir: Path): Vector[Path] =
    val named = SandboxWorkspace.commondirTarget(gitdir).flatMap(within(gitdir, _)).flatMap(realPath)
    val common = named.getOrElse(gitdir)
    Vector(common.resolve("config"), gitdir.resolve("config.worktree")).filter(Files.isRegularFile(_))

  /** The configuration files of the linked worktrees of the repository at `gitdir`, which can be outside the
    * workspace. */
  private def worktreeFiles(gitdir: Path): Vector[Path] =
    entriesOf(gitdir.resolve("worktrees")).map(_.resolve("config.worktree")).filter(Files.isRegularFile(_)).sorted

  /** The file that an `include` or `includeIf` names, relative to the name of the file that has it. It need not
    * exist. A variable of the environment can name only an absolute one. */
  private def includedFile(directory: Path, setting: Setting): Option[Path] =
    originFile(directory, setting.file).map(_.resolveSibling(setting.value))
      .orElse(Some(directory.resolve(setting.value)).filter(_ => Path.of(setting.value).isAbsolute))

  private def isAbsolute(path: String): Boolean =
    try Path.of(path).isAbsolute
    catch case _: InvalidPathException => false

  /** The `config` of the template directory that a setting or a variable names, where there is one. */
  private def templateConfig(directory: Path, template: String): Option[Path] =
    Option.when(template.nonEmpty)(directory.resolve(template).resolve("config")).filter(Files.isRegularFile(_))

  /** The file of an origin that git printed, or None for another origin, such as a variable. */
  private def originFile(directory: Path, origin: String): Option[Path] =
    Option.when(origin.startsWith(FileOrigin))(directory.resolve(origin.stripPrefix(FileOrigin)))

  private val UnknownForm = "git config printed an answer of an unknown form; report a bug with `git --version`"

  /** `body` of each of `items`, or the first reason why one failed. */
  private def each[A, B](items: Vector[A])(body: A => Either[String, B]): Either[String, Vector[B]] =
    items.foldLeft[Either[String, Vector[B]]](Right(Vector.empty)): (sofar, item) =>
      sofar.flatMap(done => body(item).map(done :+ _))

  /** The answer of `git config --show-origin -z`: an origin, then a key and its value on a line each. The strings hold
    * a byte per character, which `strict` decodes: Git can return non-UTF-8 bytes in unrelated settings. */
  private[launcher] def parse(answer: Array[Byte]): Either[String, Vector[Setting]] =
    val fields = String(answer, ISO_8859_1).split("\u0000", -1).toVector
    if fields.last.nonEmpty || fields.size % 2 == 0 then Left(UnknownForm)
    else
      Right:
        fields.init.grouped(2).toVector.map: pair =>
          Setting(pair(0), pair(1).takeWhile(_ != '\n'), pair(1).dropWhile(_ != '\n').drop(1))

  /** The texts of strings that `parse` made, or a refusal: Java would replace an invalid UTF-8 sequence, and the
    * guard would then protect another path than the one that git uses. */
  private[launcher] def strict(texts: Vector[String]): Either[String, Vector[String]] =
    try Right(texts.map(text => UTF_8.newDecoder.decode(ByteBuffer.wrap(text.getBytes(ISO_8859_1))).toString))
    catch
      case _: CharacterCodingException => Left("a path in the configuration is not valid UTF-8; rewrite it in UTF-8")

  private def answer(
    name: String, directory: Path, gitdirs: Vector[String], configuration: Configuration, userFiles: Vector[String],
    templateVariable: Option[String], root: Path, leadsIn: LeadsIn,
  ): Answer =
    def spelled(file: Path): String = spelledIn(root, file)
    def spelledOrigin(origin: String): String = originFile(directory, origin).fold(ConfigVariables)(spelled)
    val read = configuration.read.flatMap(originFile(directory, _))
    val includes = configuration.paths.filter(path => isInclude(path.key)).flatMap: setting =>
      includedFile(directory, setting).map: file =>
        file -> originFile(directory, setting.file).fold(spelled(file))(spelled)
    def directories(key: String): Vector[(String, String)] =
      configuration.paths.filter(setting => setting.key == key && setting.value.nonEmpty)
        .map(setting => spelledOrigin(setting.file) -> setting.value).distinct
    val templates = directories(TemplateDir) ++ templateVariable.map(s"$$$TemplateVariable" -> _)
    // The guard protects a template's `config` with its directory.
    val otherwiseNamed = includes.map(_(0)) ++ templates.flatMap((_, value) => templateConfig(directory, value))
    val byName = (userFiles.map(directory.resolve(_)) ++ read).filterNot(otherwiseNamed.contains)
    val named = byName.map(file => file -> spelled(file)) ++ includes
    Answer(
      name,
      read.map(spelled).distinct,
      named.filter((file, _) => leadsIn.file(file)).map((file, source) => spelled(file) -> source).distinct,
      configuration.absent.filter(leadsIn.file).map(spelled).distinct,
      // With an empty value, git looks for hooks in the filesystem's root, and copies no template.
      directories(HooksPath).filter((_, value) => leadsIn.hooks(value)),
      templates.filter: (_, value) =>
        val template = within(directory, value).fold(value)(_.toString)
        leadsIn.hooks(template) || leadsIn.hooks(s"$template/hooks"),
      configuration.worktrees.distinct,
      Vector.empty,
      Vector.empty,
      pathsInto(directory, gitdirs, configuration, isAbove = name.startsWith(".."), leadsIn).map(spelled),
    )

  /** The files in the workspace that the commands in the settings and in the variables run, and the symlinks there that
    * lead to a program outside, such as the `python` of a virtual environment. Each comes after what sets the command.
    * Git starts the commands at the top of the worktree.
    * - In a setting that is known to hold a command, a missing file counts too, since a session could make it. In any
    *   other, only an executable file and the script of an interpreter count, and only if they exist: a path there is
    *   mostly one of data.
    * - A file below `node_modules/` stays writable, as `npm run` leaves it: a package manager replaces it. */
  private def commandFiles(
    directory: Path, gitdirs: Vector[String], configuration: Configuration, variables: Vector[Setting],
    home: Option[String], root: Path, leadsIn: LeadsIn,
  ): (Vector[(String, String)], Vector[(String, String)]) =
    val tops = (directory +: gitdirs.flatMap: gitdir =>
      configuration.worktrees.flatMap(within(directory.resolve(gitdir), _))).distinct
    def runs(file: Path, isCommand: Boolean, isInterpreter: Boolean, isPath: Boolean) =
      if Files.exists(file) then
        Files.isRegularFile(file) && (isCommand || isInterpreter || Files.isExecutable(file))
      else isCommand && isPath
    def files(candidate: GitCommand.Candidate): Vector[Path] =
      val word = candidate.word
      tops.flatMap(within(_, if word.startsWith("~/") then home.fold(word)(_ + word.drop(1)) else word)).distinct
    /** The candidates up to the script: the first that can end the search and exists, or else the first that can. */
    def searched(start: GitCommand.Start): Vector[GitCommand.Candidate] =
      def upTo(isScript: GitCommand.Candidate => Boolean) =
        Some(start.candidates.indexWhere(found => found.endsSearch && isScript(found))).filter(_ >= 0)
          .map(at => start.candidates.take(at + 1))
      upTo(files(_).exists(Files.isRegularFile(_))).orElse(upTo(_ => true)).getOrElse(start.candidates)
    val found =
      for
        setting <- configuration.commands ++ variables
        start <- GitCommand.starts(setting.key, setting.value)
        isCommand = GitCommand.holdsCommand(setting.key)
        candidate <- searched(start)
        file <- files(candidate)
        if !file.iterator.asScala.exists(_.toString == "node_modules")
        if runs(file, isCommand, start.isInterpreter, candidate.isPath)
        if leadsIn.file(file)
      yield
        val by = if setting.file.startsWith("$") then setting.file
        else originFile(directory, setting.file).fold(ConfigVariables)(spelledIn(root, _))
        leadsIn.linksOut(file) match
          case None        => Left(by -> spelledIn(root, file))
          case Some(links) => Right(links.map(by -> spelledIn(root, _)))
    val (commands, links) = found.partitionMap(identity)
    (commands.distinctBy(_(1)), links.flatten.distinctBy(_(1)))

  private def candidatesOf(setting: Setting): Vector[String] =
    GitCommand.starts(setting.key, setting.value).flatMap(_.candidates).map(_.word)

  private def isRooted(word: String): Boolean = word.startsWith("~/") || isAbsolute(word)

  /** The paths of the repository at `directory` that lead into the workspace:
    * - every link in its gitdirs, whatever its name: git finds hooks, configuration, instructions of a rebase and
    *   objects through them, and a later git can find more;
    * - a store that its configuration names;
    * - for a repository above, its gitdirs and its hook directories, except an absolute `core.hooksPath`. The guard can
    *   fail to follow those where the podman machine does not see what the host sees. */
  private def pathsInto(
    directory: Path, gitdirs: Vector[String], configuration: Configuration, isAbove: Boolean, leadsIn: LeadsIn,
  ): Vector[Path] =
    val dotGit = directory.resolve(".git")
    val located = gitdirs.map(directory.resolve(_))
    val common = located.flatMap(gitdir => SandboxWorkspace.commondirTarget(gitdir).flatMap(within(gitdir, _)))
    val gitdirPaths = (located ++ common).distinct
    val links = gitdirPaths.flatMap(linksIn(_)).filter(leadsIn.link)
    val stores = gitdirPaths.flatMap: gitdir =>
      configuration.stores.filter(leadsIn.from(gitdir, _)).flatMap(within(gitdir, _))
    val ofOneAbove =
      if !isAbove then Vector.empty
      else
        val worktrees = located.flatMap(gitdir => configuration.worktrees.flatMap(within(gitdir, _)))
        val relative = configuration.paths.filter(path => path.key == HooksPath && path.value.nonEmpty)
          .map(_.value).filterNot(isAbsolute)
        val hooks = gitdirPaths.map(_.resolve("hooks"))
          ++ relative.flatMap(value => (directory +: (gitdirPaths ++ worktrees)).flatMap(within(_, value)))
        // `.git` and the pointer in it as written, since a session could change what a link on the way names.
        val pointer = Option.when(Files.isRegularFile(dotGit))(dotGit).flatMap(SandboxWorkspace.gitfileTarget)
        hooks.filter(path => leadsIn.hooks(path.toString)) ++
          ((dotGit +: pointer.flatMap(within(directory, _)).toVector) ++ gitdirPaths).filter(leadsIn.file)
    (ofOneAbove ++ links ++ stores).distinct

  /** The links in `gitdir`, at each depth but for the directories that hold only references, logs, objects or another
    * program's data. What the launcher cannot list, git cannot read either. */
  private def linksIn(gitdir: Path): Vector[Path] =
    def isGitdir(directory: Path) = Files.exists(directory.resolve("HEAD"), LinkOption.NOFOLLOW_LINKS)
    def ofObjects(objects: Path): Vector[Path] =
      (Vector("info", "pack").map(objects.resolve(_)) ++ entriesOf(objects.resolve("info")))
        .filter(Files.isSymbolicLink(_))
    def below(directory: Path, entersAll: Boolean): Vector[Path] =
      val (links, others) = entriesOf(directory).partition(Files.isSymbolicLink(_))
      def enters(entry: Path) = entersAll || EnteredDirectories(entry.getFileName.toString)
      links ++ others.filter(entry => enters(entry) && Files.isDirectory(entry))
        .flatMap(entry => below(entry, entersAll = !isGitdir(entry))) ++
        (if entersAll then Vector.empty else ofObjects(directory.resolve("objects")))
    below(gitdir, entersAll = false).sorted

  private def entriesOf(directory: Path): Vector[Path] =
    try Using.resource(Files.newDirectoryStream(directory))(_.asScala.toVector)
    catch case _: IOException | _: java.nio.file.DirectoryIteratorException => Vector.empty

  private val EnteredDirectories =
    Set("hooks", "info", "modules", "worktrees", "rebase-merge", "rebase-apply", "sequencer")

  /** `path` from `directory`, or None for a text that is no path on this host. */
  private def within(directory: Path, path: String): Option[Path] =
    try Some(directory.resolve(path))
    catch case _: InvalidPathException => None

  /** `file` relative to `root` where it is below it. The path keeps its `..`, which relativize would shorten: after a
    * symlink, it leads elsewhere. */
  private def spelledIn(root: Path, file: Path): String =
    if !file.startsWith(root) then file.toString
    else if file == root then "."
    else file.subpath(root.getNameCount, file.getNameCount).iterator.asScala.mkString("/")

  /** What leads into the workspace at `root`. Only the host can tell for a path outside the podman machine's shares,
    * which the guard would refuse, such as that of Homebrew's system configuration. Each path is judged once, since
    * repositories share the user's configuration. */
  private class LeadsIn(root: Path, os: Os):
    private val judged = TrieMap.empty[Path, Boolean]

    def file(path: Path): Boolean =
      judged.getOrElseUpdate(
        path,
        try passesThrough(path)
        // What the launcher cannot follow, the guard judges.
        catch case _: IOException => true,
      )

    /** The symlinks in the workspace on the way to the end of `path`, if that end is outside, whether or not anything
      * is there. */
    def linksOut(path: Path): Option[Vector[Path]] =
      def real(at: Path): Path =
        realPath(at).orElse(Option(at.getParent).map(real(_).resolve(at.getFileName))).getOrElse(at)
      @scala.annotation.tailrec
      def follow(at: Path, pending: List[Path], links: Vector[Path]): Option[Vector[Path]] = pending match
        case _ if links.size > SymlinkHops            => None
        case Nil                                      => Option.when(!isUnder(real(at), root, os))(links)
        case name :: rest if name.toString == ".."    => follow(Option(at.getParent).getOrElse(at), rest, links)
        case name :: rest =>
          val entry = at.resolve(name)
          if !Files.isSymbolicLink(entry) then follow(entry, rest, links)
          else
            val target = Files.readSymbolicLink(entry)
            val from = if target.isAbsolute then target.getRoot else at
            follow(from, names(target) ++ rest, links :+ real(at).resolve(name))
      try follow(path.getRoot, names(path), Vector.empty).map(_.filter(isUnder(_, root, os)))
      catch case _: IOException => None

    /** Whether hooks at `value` can lie in the workspace. A relative path is the guard's to judge. */
    def hooks(value: String): Boolean =
      try
        val directory = root.getFileSystem.getPath(value)
        !directory.isAbsolute || file(directory) || (
          Files.isDirectory(directory) &&
            Using.resource(Files.newDirectoryStream(directory)): entries =>
              entries.asScala.exists(entry => (os == Os.Linux || Files.isSymbolicLink(entry)) && file(entry))
        )
      catch case _: IOException | _: InvalidPathException | _: java.nio.file.DirectoryIteratorException => true

    /** Whether the way from a symlink in a gitdir enters the workspace outside a `.git`, whose entries a session cannot
      * make links. */
    def link(link: Path): Boolean =
      try from(link.getParent, Files.readSymbolicLink(link).toString)
      catch case _: IOException => true

    /** Whether the way to `path` from `directory`, which is in a gitdir, enters the workspace outside a `.git`. */
    def from(directory: Path, path: String): Boolean =
      within(directory, path).forall: named =>
        val target = root.getFileSystem.getPath(path)
        def isInGitdir(at: Path) =
          at.startsWith(root) && root.relativize(at).iterator.asScala.exists(_.toString.equalsIgnoreCase(".git"))
        def entered(parent: Path, name: Path) =
          realPath(parent).map(_.resolve(name)).exists(at => isUnder(at, root, os) && !isInGitdir(at) && at != root)
        def isRoot(end: Path) = realPath(end).contains(root)
        try walk(if target.isAbsolute then named.getRoot else directory, names(target), 0, entered, isRoot)
        catch case _: IOException => true

    /** Whether the way to the absolute `path` enters the workspace, also where a symlink there leads out again: a
      * session could point that symlink elsewhere. */
    private def passesThrough(path: Path): Boolean =
      def entered(parent: Path, name: Path) = realPath(parent.resolve(name)).exists(isUnder(_, root, os))
      walk(path.getRoot, names(path), 0, entered, _ => false)

    private def names(of: Path): List[Path] = of.iterator.asScala.toList

    /** Whether `entered` holds for a name on the way from `at` through the `pending` names, or `ended` for its end. */
    @scala.annotation.tailrec
    private def walk(
      at: Path, pending: List[Path], links: Int, entered: (Path, Path) => Boolean, ended: Path => Boolean,
    ): Boolean =
      if links > SymlinkHops then true
      else pending match
        case Nil => ended(at)
        case name :: rest if name.toString == ".." =>
          walk(Option(at.getParent).getOrElse(at), rest, links, entered, ended)
        case name :: _ if entered(at, name) => true
        case name :: rest =>
          val entry = at.resolve(name)
          if !Files.isSymbolicLink(entry) then walk(entry, rest, links, entered, ended)
          else
            val target = Files.readSymbolicLink(entry)
            walk(if target.isAbsolute then target.getRoot else at, names(target) ++ rest, links + 1, entered, ended)

  /** `body` for each of `items`, AtOnce at a time, in their order. */
  private def inParallel[A, B](items: Vector[A])(body: A => B): Vector[B] =
    val pool = Executors.newFixedThreadPool(AtOnce, Thread.ofPlatform.daemon.factory)
    try items.map(item => pool.submit((() => body(item)): Callable[B])).map(_.get)
    finally pool.shutdownNow()
