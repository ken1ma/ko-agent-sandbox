// The file rules as the launcher handles them (doc/file-rules.md):
// - the defaults and the workspace's .ko-agent-sandbox/file/rule;
// - their grammar and resolution;
// - the text that the FUSE backend's daemon and the run-on-host profile receive.
//
// The launcher owns the grammar. The workspace policy reads only the resolved form
// (ko-agent-fs/policy/src/rulefile.rs), and the Seatbelt profile renders that form
// (SeatbeltProfile.fileRuleFilters).

package agentsandbox.launcher

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import scala.collection.immutable.VectorMap
import agentsandbox.egress.RepositoryDocument

import HostCommands.{Os, shown}

object FileRules:

  enum Word(val keyword: String):
    case ReadOnly extends Word("read-only")
    case Writable extends Word("writable")
    /** The entry itself, unless it is a directory: a session cannot make or write it. Only the defaults have such a
      * line; a workspace's rule file cannot (parse). */
    case ReadOnlyFile extends Word("read-only-file")

  /** One rule line: a word and a name matching at any depth, `*` within one component. */
  case class Line(word: Word, name: String):
    def text: String = s"${word.keyword} $name"

  /**
   * What the resolved set holds beyond the rule lines: the paths that the workspace policy's guard found,
   * relative to the workspace root and spelled as the host spells them.
   * - `readOnlyPaths` are directories and files served read-only as a whole.
   * - `immovablePaths` are components the session cannot rename or unlink, and can create only by `mkdir`
   *   (doc/file-rules.md, "What is read-only"). The host command's profile also refuses their `mkdir` and `rmdir`.
   * - `readOnlyUnder` holds `(directory, rest)` pairs. The directory is one that a symlink makes an
   *   interior component of a `read-only` line, and the line's rest is the pattern below it.
   * - `sources` gives, for a path of the first list or a directory of the third, the file or symlink that led the
   *   guard to it, and what that file does, such as `sets core.hooksPath`. It is no rule: only guardLines reads it.
   */
  case class Resolved(
      lines: Vector[Line],
      readOnlyPaths: Vector[String],
      immovablePaths: Vector[String],
      readOnlyUnder: Vector[(String, String)] = Vector.empty,
      sources: Map[String, (String, String)] = Map.empty,
  ):
    /** The resolved text: the form the FUSE backend's mount writes back and `--resolve` prints. */
    def text: String =
      (lines.map(_.text) ++ readOnlyPaths.map(path => s"read-only-path ${encoded(path)}") ++
        immovablePaths.map(path => s"immovable-path ${encoded(path)}") ++
        readOnlyUnder.map((path, rest) => s"read-only-under ${encoded(path)} $rest") ++
        sources.toVector.sorted.map { case (path, (file, does)) =>
          s"source ${encoded(path)} ${encoded(file)} ${encoded(does)}"
        }).map(_ + "\n").mkString

  object Resolved:
    val Empty: Resolved = Resolved(Vector.empty, Vector.empty, Vector.empty)

  /** The resolved set the launcher wrote for the run-on-host runner and its commands. */
  def readResolved(file: Path): Either[String, Resolved] =
    try parseResolved(java.nio.file.Files.readString(file, UTF_8))
    catch case ex: java.io.IOException => Left(s"error: cannot read the file rules $file: ${ex.getMessage}")

  /**
   * The lines for `workspaceRoot` without the workspace policy's guard. A host command gets these lines when no
   * launch handed it a resolved set, as in the run-on-host checks' entry. The guard's paths, a
   * relocated hook directory among them, come only from a launch's mount or `--resolve`.
   */
  def ofWorkspace(workspaceRoot: Path): Either[String, Resolved] =
    readRuleFile(SandboxWorkspace.boundaryDirOf(workspaceRoot).resolve("file")).map: file =>
      Resolved(resolve(file.fold(Vector.empty[Line])(_(1))), Vector.empty, Vector.empty)

  /** The names that the workspace policy's own rules govern: a rule line cannot contain them. The host command's
    * profile guards the same names (SeatbeltProfile), and the launcher's walks of the workspace enter
    * neither. */
  val GuardedComponents: Seq[String] = Seq(".git", ".ko-agent-sandbox")

  /**
   * The lines of `text`, with `origin` naming the text in a refusal. Comments and whitespace follow
   * egress/rule (EgressRules.normalizeRuleText). The method refuses every ambiguity:
   * - a line that is not one word and one name;
   * - a `#` inside a token;
   * - an empty, `.` or `..` component;
   * - a character outside `a`–`z`, `0`–`9`, `.`, `_`, `-` and `*`;
   * - a `.git` or `.ko-agent-sandbox` component.
   */
  def parse(text: String, origin: String, words: Vector[Word] = WorkspaceWords): Either[String, Vector[Line]] =
    val lines = EgressRules.normalizeRuleText(text).linesIterator.toVector
    val parsed = lines.map: line =>
      line.split(" ").toVector match
        case Vector(word, name) =>
          words.find(_.keyword == word) match
            case None =>
              Left(s"'$word' is neither read-only nor writable; a line is `read-only <name>` or `writable <name>`")
            case Some(known) => nameRefusal(name).toLeft(Line(known, name))
        case _ => Left("a line is one word and one name: `read-only <name>` or `writable <name>`")
    parsed.zip(lines).collectFirst { case (Left(why), line) => s"error: $origin: $line: $why" }
      .toLeft(parsed.collect { case Right(line) => line })

  /** The words of a workspace's rule file. */
  private val WorkspaceWords = Vector(Word.ReadOnly, Word.Writable)

  private def nameRefusal(name: String): Option[String] =
    val components = name.split("/", -1).toVector
    if components.exists(_.isEmpty) then
      Some("a name has no leading, trailing or doubled `/`")
    else if components.exists(component => component == "." || component == "..") then
      Some("a name has no `.` or `..` component")
    else if !name.forall(ch => (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || "._-*/".contains(ch)) then
      Some(
        "a name holds only a-z, 0-9, `.`, `_`, `-` and the wildcard `*`; the workspace policy folds case, so " +
          "write it lowercase",
      )
    else
      components.find(GuardedComponents.contains).map: guarded =>
        s"`$guarded` is protected by the workspace policy itself, and no file rule can change that"

  /** The launcher's defaults (`agentsandbox/file-rule-defaults`), before the workspace's lines. */
  lazy val Defaults: Vector[Line] =
    val stream = getClass.getResourceAsStream("/agentsandbox/file-rule-defaults")
    if stream == null then throw IllegalStateException("the launcher has no file-rule-defaults resource")
    val text =
      try String(stream.readAllBytes(), UTF_8)
      finally stream.close()
    parse(text, "the launcher's file-rule-defaults", Word.values.toVector)
      .fold(why => throw IllegalStateException(why), identity)

  /**
   * The workspace's `.ko-agent-sandbox/file/rule`, as (normalized text, lines), or None when the file
   * is absent. `fileDir` is the file's `file/` directory (SandboxWorkspace.readBoundaryRuleFiles has
   * the refusals).
   */
  def readRuleFile(fileDir: Path): Either[String, Option[(String, Vector[Line])]] =
    val grammar = RepositoryDocument.at("doc/file-rules.md")
    SandboxWorkspace.readBoundaryRuleFiles(fileDir, Vector("rule"), grammar, EgressRules.normalizeRuleText)
      .flatMap: files =>
        files.headOption match
          case None => Right(None)
          case Some((name, text)) =>
            parse(text, s".ko-agent-sandbox/file/$name").map(lines => Some((text, lines)))

  /** The lines a session gets: the defaults, then the workspace's. */
  def resolve(workspaceLines: Vector[Line]): Vector[Line] = Defaults ++ workspaceLines

  /**
   * Whether the last of `lines` that names the entry at `relative` (its components below the workspace root) or an
   * ancestor of it is a `read-only` line. A `read-only-file` line decides no directory, which is what the callers ask
   * about. A line's name matches at any depth, `*` within one component, against each
   * component as `fold` spells it. The guard's additions, such as a hook directory or a symlink's target, are
   * readOnlyByGuard's.
   */
  def readOnlyByLines(relative: Vector[String], lines: Vector[Line]): Boolean =
    val folded = relative.map(fold)
    val entries = (1 to folded.size).map(folded.take)
    def names(line: Line, entry: Vector[String]): Boolean =
      val pattern = line.name.split("/").toVector
      entry.size >= pattern.size && entry.takeRight(pattern.size).zip(pattern).forall(globMatches)
    lines.findLast(line => line.word != Word.ReadOnlyFile && entries.exists(names(line, _)))
      .exists(_.word == Word.ReadOnly)

  /**
   * Whether the guard's additions in `resolved` make the entry at `relative` read-only: a `read-only-path` naming it
   * or an ancestor, or a `read-only-under` whose rest names it or an ancestor below the directory. Both are anchored
   * at the workspace root and compared as `fold` spells each component.
   * - The guard's lines come after every rule line, so a `writable` line lifts none of them (rulefile.rs,
   *   `with_additions`).
   * - The resolved text leaves out a `writable` line that lifts part of a rest, so this method can answer true where
   *   the policy allows the write.
   */
  def readOnlyByGuard(relative: Vector[String], resolved: Resolved): Boolean =
    val folded = relative.map(fold)
    def components(path: String) = path.split("/").toVector.map(fold)
    resolved.readOnlyPaths.exists(path => folded.startsWith(components(path))) ||
      resolved.readOnlyUnder.exists: (directory, rest) =>
        val prefix = components(directory)
        val below = Option.when(folded.startsWith(prefix))(folded.drop(prefix.size))
        val pattern = rest.split("/").toVector
        below.exists(entry => entry.size >= pattern.size && entry.zip(pattern).forall(globMatches))

  /** Whether a folded component matches a rule component, whose `*` matches any run within the component. */
  private def globMatches(component: String, glob: String): Boolean =
    glob.split("\\*", -1).map(java.util.regex.Pattern.quote).mkString("(?s)", ".*", "").r.matches(component)

  /**
   * A name component as the workspace policy compares it with a rule line: the code points a filesystem may ignore
   * dropped, the letters it may compare equal to ASCII letters replaced by those, trailing `.` and space stripped,
   * ASCII lowercased. A deliberate copy of `fold` in ko-agent-fs/policy/src/policy.rs, whose comments give each
   * step's reason; the launcher has no binding to that crate.
   */
  def fold(name: String): String =
    val ignorable = Set(0x00ad, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
      0x2060, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff)
    val toAscii = Map(0x0130 -> "i", 0x0131 -> "i", 0x212a -> "k", 0x017f -> "s", 0x00df -> "ss", 0x1e9e -> "ss",
      0xfb00 -> "ff", 0xfb01 -> "fi", 0xfb02 -> "fl", 0xfb03 -> "ffi", 0xfb04 -> "ffl", 0xfb05 -> "st", 0xfb06 -> "st")
    val kept = name.codePoints.toArray.toVector.filterNot(ignorable).map: codePoint =>
      toAscii.getOrElse(codePoint, String(Character.toChars(codePoint)))
    kept.mkString.reverse.dropWhile(ch => ch == '.' || ch == ' ').reverse
      .map(ch => if ch >= 'A' && ch <= 'Z' then (ch + 32).toChar else ch)

  /**
   * The directories whose objects the FUSE backend's daemon sees as the host does, for the daemon's guard
   * (`guard.rs`, `resolve`).
   * - On native Linux, the daemon sees the whole filesystem as the host does.
   * - Elsewhere, the daemon sees the podman machine's shares as the host does (SECURITY.md,
   *   "Container, runtime and kernel escape", has the observed mounts).
   * - On Windows, that share is the workspace's own drive, which WSL mounts where the workspace's
   *   mount path says.
   */
  def hostView(os: Os, mountPath: String): Vector[String] =
    os match
      case Os.Linux   => Vector("/")
      case Os.Mac     => Vector("/Users", "/private", "/var/folders")
      case Os.Windows => Vector(mountPath.split("/").take(3).mkString("/"))

  /** Where the podman machine has the host's drives, for the guard to read the host's `C:/...` paths in its Git
    * files (`guard.rs`, `host_path`): only on Windows, the directory under which mountPathOf spells them. */
  def hostDrives(os: Os): Option[String] = Option.when(os == Os.Windows)(SandboxWorkspace.MachineDrives)

  /** What the guard reads (rulefile.rs): the host-view line, the host-drives line if any, the `git-write` line under
    * that setting, then the lines. */
  def ruleFileText(
    lines: Vector[Line],
    hostView: Vector[String],
    hostDrives: Option[String] = None,
    gitWrite: Boolean = false,
  ): String =
    (Vector(s"host-view ${hostView.mkString(" ")}") ++ hostDrives.map(drives => s"host-drives $drives")
      ++ Option.when(gitWrite)(GitWriteLine) ++ lines.map(_.text)).map(_ + "\n").mkString

  private val GitWriteLine = "git-write"

  /** Whether a text that ruleFileText wrote lets the session write Git directories. */
  def allowsGitWrite(text: String): Boolean = text.linesIterator.contains(GitWriteLine)

  /** How a line naming a repository begins. */
  val RepositoryPrefix = "repository "

  /** A text of ruleFileText with a line for each directory that RepositorySearch found and the lines of what the host's
    * git answered, in place of an earlier launch's. */
  def withRepositories(
    text: String, repositories: Vector[String], answers: Vector[HostGitConfig.Answer] = Vector.empty,
  ): String =
    val answerLines = answers.flatMap: answer =>
      val directory = encoded(answer.directory)
      s"$directory answered" +:
        (answer.read.map(file => s"$directory read ${encoded(file)}") ++
          answer.configs.map((file, source) => s"$directory config ${encoded(file)} ${encoded(source)}") ++
          answer.absent.map(file => s"$directory absent ${encoded(file)}") ++
          answer.hooksPaths.map((file, value) => s"$directory hooks-path ${encoded(file)} ${encoded(value)}") ++
          answer.templates.map((file, value) => s"$directory template ${encoded(file)} ${encoded(value)}") ++
          answer.worktrees.map(value => s"$directory worktree ${encoded(value)}") ++
          answer.commands.map((file, path) => s"$directory command ${encoded(file)} ${encoded(path)}") ++
          answer.links.map((file, path) => s"$directory link ${encoded(file)} ${encoded(path)}") ++
          answer.leadsIn.map(path => s"$directory leads-in ${encoded(path)}"))
    val lines = repositories.map(encoded) ++ answerLines
    withoutRepositories(text) + lines.map(line => s"$RepositoryPrefix$line\n").mkString

  /** The text without those lines. They describe the tree at one launch, so two launches under the same rules can
    * differ in them. */
  def withoutRepositories(text: String): String =
    text.linesIterator.filterNot(_.startsWith(RepositoryPrefix)).map(_ + "\n").mkString

  /** A path as a line of the rule text spells it, without a separator (rulefile.rs, `encoded`). */
  def encoded(path: String): String =
    path.getBytes(UTF_8).iterator.map: byte =>
      val char = (byte & 0xff).toChar
      if (char < 0x80 && char.isLetterOrDigit) || "._-/".contains(char) then char.toString else f"%%${byte & 0xff}%02X"
    .mkString

  /** The path that `encoded` wrote, or None for any other text. */
  def decoded(text: String): Option[String] =
    val bytes = java.io.ByteArrayOutputStream()
    @scala.annotation.tailrec
    def from(at: Int): Boolean =
      if at == text.length then true
      else if text(at) != '%' then
        bytes.write(text(at))
        from(at + 1)
      else
        text.slice(at + 1, at + 3).toIntOption(16) match
          case Some(byte) if at + 3 <= text.length =>
            bytes.write(byte)
            from(at + 3)
          case _ => false
    Option.when(from(0))(bytes.toString(UTF_8)).filter(path => encoded(path) == text)

  extension (digits: String)
    private def toIntOption(radix: Int): Option[Int] =
      try Some(Integer.parseInt(digits, radix))
      catch case _: NumberFormatException => None

  /**
   * The resolved set parsed from the workspace policy's output: `--resolve`'s output, or the mount
   * script's output after ResolvedMarker. The method refuses a line of any other form, which comes from
   * another ko-agent-fs version. It also refuses a rule name or rest outside the grammar, which comes from
   * another version too, because the Seatbelt profile writes names and rests into its regexes.
   */
  def parseResolved(text: String): Either[String, Resolved] =
    val lines = text.linesIterator.filter(_.nonEmpty).toVector
    def named(name: String, entry: => ResolvedEntry, line: String) =
      if nameRefusal(name).isEmpty then Right(entry) else Left(line)
    def anchored(path: String, entry: String => ResolvedEntry, line: String) = decoded(path).map(entry).toRight(line)
    val parsed = lines.map: line =>
      line.split(" ").toVector match
        case Vector("read-only-file", name) =>
          named(name, ResolvedEntry.Rule(Line(Word.ReadOnlyFile, name)), line)
        case Vector("read-only", name)             => named(name, ResolvedEntry.Rule(Line(Word.ReadOnly, name)), line)
        case Vector("writable", name)              => named(name, ResolvedEntry.Rule(Line(Word.Writable, name)), line)
        case Vector("read-only-path", path) => anchored(path, ResolvedEntry.ReadOnlyPath(_), line)
        case Vector("immovable-path", path) => anchored(path, ResolvedEntry.ImmovablePath(_), line)
        case Vector("read-only-under", path, rest) =>
          anchored(path, ResolvedEntry.ReadOnlyUnder(_, rest), line).flatMap(named(rest, _, line))
        case Vector("source", path, file, does) =>
          decoded(path).zip(decoded(file)).zip(decoded(does))
            .map { case ((path, file), does) => ResolvedEntry.Source(path, file, does) }.toRight(line)
        case _                                     => Left(line)
    parsed.collectFirst { case Left(line) => line } match
      case Some(line) =>
        Left(
          s"error: ko-agent-fs printed a file rule line this launcher cannot read: $line\n" +
            "An installed ko-agent-fs of another version prints another format; rebuild with --build.",
        )
      case None =>
        val entries = parsed.collect { case Right(entry) => entry }
        Right(
          Resolved(
            entries.collect { case ResolvedEntry.Rule(line) => line },
            entries.collect { case ResolvedEntry.ReadOnlyPath(path) => path },
            entries.collect { case ResolvedEntry.ImmovablePath(path) => path },
            entries.collect { case ResolvedEntry.ReadOnlyUnder(path, rest) => (path, rest) },
            entries.collect { case ResolvedEntry.Source(path, file, does) => path -> (file, does) }.toMap,
          ),
        )

  private enum ResolvedEntry:
    case Rule(line: Line)
    case ReadOnlyPath(path: String)
    case ImmovablePath(path: String)
    case ReadOnlyUnder(path: String, rest: String)
    case Source(path: String, file: String, does: String)

  /** The line the mount script prints before the resolved set. */
  val ResolvedMarker = "file rules resolved:"

  /** The launch lines about the workspace's rule file (HostCommands.ruleFileReport). A workspace
    * without the file gets no lines, because every launch has the defaults. The file's `writable`
    * lines, the only kind that can widen, are reported as the widening. What the guard added is printed
    * once the workspace policy has answered (guardLines). */
  def launchLines(
    workspaceFile: Option[(String, Vector[Line])],
    color: Boolean = HostCommands.colorStderr,
  ): Vector[String] =
    workspaceFile.toVector.flatMap((_, lines) => report(".ko-agent-sandbox/file/rule", lines, color))

  /** The launch lines about the rules of a running mount that a launch joins: the mount's lines beyond
    * the defaults, or all of them when the mount runs under other defaults, with the `writable` lines
    * reported as the widening. */
  def runningLaunchLines(running: Vector[Line], color: Boolean = HostCommands.colorStderr): Vector[String] =
    val beyond = if running.startsWith(Defaults) then running.drop(Defaults.size) else running
    if beyond.isEmpty then Vector("the running mount's file rules: the launcher-owned defaults")
    else report("the running mount's file rules", beyond, color)

  private def report(source: String, lines: Vector[Line], color: Boolean): Vector[String] =
    val writable = lines.filter(_.word == Word.Writable)
    HostCommands.ruleFileReport(source, lines.map(_.text), writable.map(_.text), color, joinedWritable)

  /** Joins two or more `writable` lines into one, `writable: <name>, <name>`, as EgressRules.groupedByHost
    * joins hosts. A single line stays as written. A name holds no `,` (parse). */
  private def joinedWritable(rules: Seq[String]): Seq[String] =
    val names = rules.map(_.stripPrefix(s"${Word.Writable.keyword} ")).distinct
    if names.size < 2 then rules.distinct else Vector(s"${Word.Writable.keyword}: ${names.mkString(", ")}")

  /** The rule lines of a text ruleFileText wrote, as a running mount serves them. */
  def parseRuleFileText(text: String): Either[String, Vector[Line]] =
    parseResolved(
      withoutRepositories(text).linesIterator
        .filterNot(line => line.startsWith("host-view ") || line.startsWith("host-drives ") || line == GitWriteLine)
        .mkString("\n"),
    ).map(_.lines)

  /** What the workspace policy's guard added, once the guard has answered: a line for each file or symlink that led
    * the guard to a path. Swift's package manager keeps a bare repository per dependency. So when there are more than
    * GuardPathsListed paths, the repositories in one directory share a line, which gives their count. The lines, and
    * the paths in one, are cut at the same number. */
  def guardLines(resolved: Resolved, color: Boolean = HostCommands.colorStderr): Vector[String] =
    val found = resolved.readOnlyPaths.map(path => (path, path)) ++
      resolved.readOnlyUnder.map((path, rest) => (path, s"$path/$rest"))
    def shared(path: String) = resolved.sources.get(path).map: (file, does) =>
      if found.size > GuardPathsListed && file.startsWith(s"$path/")
      then (s"${directory(path)}*${file.drop(path.length)}", does)
      else (file, does)
    val groups = inOrder(found)((path, _) => shared(path))
    val lines = groups.take(GuardPathsListed).map: (source, led) =>
      val named = if led.map(_(0)).distinct.size == 1 then resolved.sources.get(led.head(0)) else source
      val reason = named.fold("")((file, does) => " " + HostCommands.lookedUp(s"(${shown(file)} $does)", color))
      s"file rules: ${listed(led.map(_(1)))} ${if led.size == 1 then "is" else "are"} read-only$reason"
    val left = groups.drop(GuardPathsListed).map(_(1).size).sum
    lines ++ Option.when(left > 0)(s"file rules: more read-only paths: $left")

  /** `groupBy`, with the groups and the members of each in the order of `items`. */
  private def inOrder[A, K](items: Vector[A])(key: A => K): Vector[(K, Vector[A])] =
    items.foldLeft(VectorMap.empty[K, Vector[A]])((groups, item) =>
      groups.updatedWith(key(item))(members => Some(members.getOrElse(Vector.empty) :+ item)),
    ).toVector

  private def directory(path: String): String = path.take(path.lastIndexOf('/') + 1)

  private def listed(paths: Vector[String]): String =
    val grouped = if paths.size <= GuardPathsListed then paths.map(shown) else
      inOrder(paths)(directory).flatMap: (parent, entries) =>
        if parent.isEmpty || entries.size == 1 then entries.map(shown)
        else Vector(s"${entries.size} entries of ${shown(parent)}")
    val cut = if grouped.size <= GuardPathsListed then grouped else
      grouped.take(GuardPathsListed) :+ s"${grouped.size - GuardPathsListed} more"
    if cut.size == 1 then cut.head else s"${cut.init.mkString(", ")} and ${cut.last}"

  private val GuardPathsListed = 8
