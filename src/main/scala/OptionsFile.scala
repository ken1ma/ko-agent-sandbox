// The options file holds launcher options that the user writes once. Each launch reads the file, and so does each
// action that uses the options (doc/design.md, "Host resources are granted by launch options, not variables").
// This file holds the options file's location, its syntax, and its lines as the arguments that
// CommandLine.parseArguments takes. CommandLine.merge puts the command line's options over the file's options.

package agentsandbox.launcher

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.{CharacterCodingException, CodingErrorAction, StandardCharsets}
import java.nio.file.{Files, NoSuchFileException, Path}

import agentsandbox.egress.{AccountLabel, LoginSelection, LoginSetting}

import CommandLine.*
import HostCommands.{colorStderr, displayPath, lookedUp, Os}
import SandboxWorkspace.overlapsInAnySpelling

object OptionsFile:

  /**
   * `$XDG_CONFIG_HOME/ko-agent-sandbox/options`, by default `~/.config/ko-agent-sandbox/options`, and
   * `%APPDATA%\ko-agent-sandbox\options` on Windows.
   * - The file lies under the configuration roots rather than under the state root, because the user writes the
   *   file.
   * - The path is resolved and canonicalized as LauncherState.stateRootOf resolves the state root. A symlink into the
   *   workspace therefore counts as inside the workspace, and `refusal` refuses the file.
   */
  def pathOf(os: Os, env: String => Option[String]): Either[String, Path] =
    LauncherState.userRootOf(
      os, env, "APPDATA", "XDG_CONFIG_HOME", ".config", "The launcher's options file chooses each launch's grants",
    ).flatMap: (variable, root) =>
      val file = root.resolve("ko-agent-sandbox").resolve("options")
      LauncherState.canonicalUnderUserRoot(variable, "XDG_CONFIG_HOME", file)

  /** Why the file at `file` may not configure a launch from `workspaceRoot`. A repository must not choose its own
    * launch's grants, so a file inside the workspace is refused, as LauncherState.requireStateRootOutside refuses a
    * state root there. */
  def refusal(os: Os, file: Path, workspaceRoot: Path): Option[String] =
    Option.when(LauncherState.couldBeAWorkspace(os, workspaceRoot) && overlapsInAnySpelling(os, file, workspaceRoot))(
      s"error: the launcher's options file $file is inside the workspace root $workspaceRoot\n" +
        "A repository must not choose its own launch's grants; point XDG_CONFIG_HOME (or APPDATA) at a\n" +
        s"directory outside the workspace, or pass $NoOptionsFileOption.",
    )

  /** The options a file supplies to a launch or an action, and where it is. */
  case class Loaded(path: Path, options: ParsedCommandLine)

  /** The file's options for a launch or action from `workspaceRoot`, or None when there is no file. A missing file
    * causes no refusal, wherever it would be, because only a file that the launch would read can choose the launch's
    * grants. */
  def load(os: Os, workspaceRoot: Path, env: String => Option[String]): Either[String, Option[Loaded]] =
    for
      path <- pathOf(os, env)
      bytes <-
        try Right(Some(Files.readAllBytes(path)))
        catch
          case _: NoSuchFileException => Right(None)
          case ex: IOException        => Left(unreadable(path, os, ex))
      _ <- bytes.flatMap(_ => refusal(os, path, workspaceRoot)).toLeft(())
      loaded <- bytes match
        case None => Right(None)
        case Some(content) => options(content, shown(path, os), env).map(parsed => Some(Loaded(path, parsed)))
    yield loaded

  /** The refusal of an options file that exists and cannot be read, with the step for its cause. */
  private def unreadable(path: Path, os: Os, ex: IOException): String =
    // A Windows JVM refuses to read a directory with AccessDeniedException, so the directory check comes first.
    val step = ex match
      case _ if Files.isDirectory(path) => "Move the directory away, and put the options file there if you use one"
      case _: java.nio.file.AccessDeniedException =>
        "Make the file readable, and its directories searchable, by your user"
      case _ => "Fix what the exception reports"
    s"error: cannot read the options file ${shown(path, os)}: $ex\n$step, or launch with --no-options-file before " +
      "the command to skip the file."

  /**
   * The options in force for a launch or an action: the command line's options over the file's options named in
   * `used`, once `load` has read the file, unless the command line skips the file.
   */
  def inForce(commandLine: ParsedCommandLine, used: Set[String])(
    load: => Either[String, Option[Loaded]],
  ): Either[String, OptionsInForce] =
    val loaded = if commandLine.noOptionsFile then Right(None) else load
    loaded.flatMap: found =>
      val file = found.fold(NoOptions)(read => restrictedTo(read.options, used))
      merge(file, commandLine).map((parsed, supplied) => OptionsInForce(parsed, supplied, found.map(_.path)))

  def shown(path: Path, os: Os): String = displayPath(path, os)

  /** What a startup line adds after an option that the file supplied, in gray (HostCommands.lookedUp). `name` is the
    * file's path, or PathMark (OptionsInForce.fileName). */
  def fromFile(name: String, color: Boolean = colorStderr): String = s" ${lookedUp(s"(from $name)", color)}"

  /** fromFile with the values that the file supplied, for a line that also states values from elsewhere. */
  def valuesFromFile(values: Vector[String], name: String, color: Boolean = colorStderr): String =
    s" ${lookedUp(s"(${values.mkString(", ")} from $name)", color)}"

  /** The file's name in a note until StartupLines prints the line. Only a note puts it into such a line:
    * - no command-line argument, variable or path contains a NUL;
    * - a value that the user writes into the file is validated, or printed escaped (HostCommands.shown), as fileLines
    *   and LaunchMessages.sharedVolumeLine do;
    * - a login's account, whose names the provider supplies, is printed escaped (LoginReports.described). */
  val PathMark = "\u0000"

  /**
   * `line` with each PathMark replaced. The options file's path, spelled `shown`, replaces the first mark that is
   * printed, and "options file" replaces each later one. `named` is whether an earlier line showed the path, and the
   * result says it for the next line. The words stay in every note, since a redirected or pasted line has no color
   * (HostCommands, "Emphasis").
   */
  def pathOnce(line: String, shown: String, named: Boolean): (String, Boolean) =
    val later = "options file"
    line.indexOf(PathMark) match
      case -1 => (line, named)
      case first =>
        val rest = line.drop(first + PathMark.length).replace(PathMark, later)
        (line.take(first) + (if named then later else shown) + rest, true)

  /** Prints the lines of a launch or an action that can hold a note about the options file `shown`, in the order of the
    * calls, with its path in the first note only. Which line is first depends on the options that the file supplies. */
  final class StartupLines(shown: Option[String], print: String => Unit = System.err.println(_)):
    private var named = false

    def println(line: String): Unit =
      val (printed, after) = shown.fold((line, named))(pathOnce(line, _, named))
      named = after
      print(printed)

  /**
   * The file's options as one source of arguments, or the reason the file fails the launch. The reason names the file
   * as `shown`, and names the line.
   * - Each line holds one launcher option and nothing else. A line that the parser would read as the command, as its
   *   `--`, as a management action or as `--no-options-file` is refused.
   * - Each parser refusal names the line that completes the refused input: a second `--memory` names the second line.
   */
  def options(content: Array[Byte], shown: String, env: String => Option[String]): Either[String, ParsedCommandLine] =
    def at(line: Int, reason: String): String = s"error: $shown:$line: ${reason.stripPrefix("error: ")}"
    val arguments = lines(content).foldLeft[Either[String, Vector[(Int, String)]]](Right(Vector.empty)):
      case (Right(done), (number, Right(text))) =>
        argumentOf(text, env).left.map(at(number, _)).map(argument => done ++ argument.map(number -> _))
      case (Right(_), (number, Left(reason))) => Left(at(number, reason))
      case (refused, _)                       => refused
    arguments.flatMap: numbered =>
      numbered.indices.foldLeft[Either[String, ParsedCommandLine]](Right(NoOptions)): (parsed, index) =>
        parsed.flatMap: _ =>
          val (number, argument) = numbered(index)
          lineKindRefusal(argument).map(at(number, _)).toLeft(()).flatMap: _ =>
            parseArguments(numbered.take(index + 1).map(_._2).toList).left.map(at(number, _))

  /** What `allow` did: the file has the line, or the launcher left the file as it is, and why. In the second case the
    * file can still allow the account, as by its user ID. */
  enum Added:
    case Allowed(path: Path)
    case ByHand(line: String, reason: String)

  /**
   * Appends `--egress-login <setting>` to the options file, which an `--accept-any-login` launch does once the user
   * confirmed the account.
   *
   * - The read, the check and the write run under one lock (FileHelper.changingAlone), so two launchers that add one
   *   setting leave one line, and two that add different ones leave both.
   * - A file that has this setting already stays as it is. Other `email=` lines for `login` stay beside the new one,
   *   since each allows its own account.
   * - A file with a `no-broker` or a `user=` line for `login` is left alone. The first contradicts the new line. Beside
   *   the second, the address would also allow a later owner of it, which `user=` prevents (SECURITY.md, "Not
   *   defended").
   * - A file that a launch would refuse is left alone too, and so is one in which the line would not read back. `load`
   *   does not refuse a missing file inside the workspace, so `allow` asks `refusal` before it creates anything there.
   */
  def allow(
    os: Os, workspaceRoot: Path, env: String => Option[String], login: String, setting: String,
    bound: java.time.Duration = java.time.Duration.ofSeconds(5),
  ): Added =
    val line = s"${LoginSelection.OptionName} ${quotedText(setting)}"
    def deliberate(name: String, setting: LoginSetting): Boolean = name == login && (setting match
      case LoginSetting.Account(allowed) => allowed.label != AccountLabel.Email
      case LoginSetting.NoBroker         => true
    )
    def byHand(reason: String) = Added.ByHand(line, reason.stripPrefix("error: "))
    val confirmed = LoginSelection.parseValue(setting, agentsandbox.egress.LoginCatalog.Image)
    def added(path: Path, replace: Array[Byte] => Unit): Added =
      load(os, workspaceRoot, env) match
        case Left(reason) => byHand(reason)
        case Right(Some(loaded)) if confirmed.exists(loaded.options.loginSettings.contains) => Added.Allowed(path)
        case Right(Some(loaded)) if loaded.options.loginSettings.exists(deliberate) =>
          val settings = loaded.options.loginSettings.filter(deliberate).map(LoginSelection.spelled(_, _))
          byHand(s"${shown(path, os)} has ${settings.map(s"${LoginSelection.OptionName} " + _).mkString(" and ")}")
        case Right(loaded) =>
          val before = loaded.fold(Array.emptyByteArray)(_ => Files.readAllBytes(path))
          val separator = if before.isEmpty || before.last == '\n'.toByte then "" else "\n"
          val after = before ++ s"$separator$line\n".getBytes(StandardCharsets.UTF_8)
          val settings = loaded.fold(Vector.empty)(_.options.loginSettings)
          if options(after, shown(path, os), env).map(_.loginSettings) != confirmed.map(settings :+ _) then
            byHand(s"the line would not read back from ${shown(path, os)}")
          else
            replace(after)
            Added.Allowed(path)
    try
      pathOf(os, env).flatMap(path => refusal(os, path, workspaceRoot).toLeft(path)) match
        case Left(reason) => byHand(reason)
        case Right(path) =>
          FileHelper.changingAlone(path, bound)(added(path, _)).getOrElse:
            byHand(
              s"another launcher is changing ${shown(path, os)}, or one that was killed left " +
                s"${shown(FileHelper.lockBeside(path), os)}, which you can then delete",
            )
    catch case ex: IOException => byHand(s"the options file could not be written: $ex")

  /** `value` in double quotes, with the escapes that `quoted` reads. */
  private[launcher] def quotedText(value: String): String =
    value.flatMap(ch => if "\"\\$".contains(ch) then s"\\$ch" else ch.toString).mkString("\"", "", "\"")

  private def lineKindRefusal(argument: String): Option[String] =
    if argument == "--" then Some("-- ends the options on the command line; this file holds only options")
    else if argument == NoOptionsFileOption || argument.startsWith(NoOptionsFileOption + "=") then
      Some(s"$NoOptionsFileOption belongs on the command line, where it skips this file")
    else if argument == LoginSelection.AnyOption || argument.startsWith(LoginSelection.AnyOption + "=") then
      Some(s"${LoginSelection.AnyOption} belongs on the command line, for the one launch that logs in")
    else
      parseArguments(List(argument)).toOption.flatMap: parsed =>
        if parsed.action.isDefined then
          Some(s"${argument.takeWhile(_ != '=')} is a management action; give it on the command line")
        else Option.when(parsed.command.nonEmpty)(s"$argument is not an option; give a command on the command line")

  /** The file's lines with their numbers, each decoded as UTF-8 or the reason it is not. */
  private def lines(content: Array[Byte]): Vector[(Int, Either[String, String])] =
    val ends = content.indices.filter(content(_) == '\n'.toByte).toVector
    val starts = 0 +: ends.map(_ + 1)
    val bounds = starts.zip(ends :+ content.length).filter((start, end) => start < end || end < content.length)
    bounds.zipWithIndex.map:
      case ((start, end), index) =>
        val decoder = StandardCharsets.UTF_8.newDecoder()
          .onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT)
        val decoded =
          try Right(decoder.decode(ByteBuffer.wrap(content, start, end - start)).toString)
          catch case _: CharacterCodingException => Left("the line is not UTF-8 text; save the file as UTF-8")
        (index + 1, decoded)

  private def isBlank(ch: Char): Boolean = ch == ' ' || ch == '\t' || ch == '\r' || ch == '\f' || ch == '\u000b'

  /**
   * One line as the argument it holds, or None for a blank line or a comment. The argument is an option by itself, or
   * `<option>=<value>`, whether the line has an `=` or a space before the value:
   * - the whitespace around the line, the option and the value is removed;
   * - `#` outside double quotes starts a comment;
   * - each `${NAME}` in the value, unquoted or quoted, is expanded from `env`.
   */
  def argumentOf(line: String, env: String => Option[String]): Either[String, Option[String]] =
    val text = line.dropWhile(isBlank)
    if text.isEmpty || text.startsWith("#") then Right(None)
    else
      val name = text.takeWhile(ch => !isBlank(ch) && ch != '=' && ch != '#')
      val afterName = text.drop(name.length).dropWhile(isBlank)
      if name.contains('"') then
        Left(s"$name: quotes enclose a value, never an option's name; remove the quotes from the name")
      else
        afterName.headOption match
          case None | Some('#') => Right(Some(name))
          case Some('=') =>
            valueOf(afterName.drop(1).dropWhile(isBlank), env).map(value => Some(s"$name=$value"))
          case Some(_) if ValuedOptions.contains(name) || ValuedActions.contains(name) =>
            valueOf(afterName, env).flatMap(value => separateValue(name, Some(value)))
              .map(value => Some(s"$name=$value"))
          case Some(_) if name == AwsCredential.OptionName =>
            Left(s"$name takes its value only after an =; spell it $name=<profile>")
          case Some(_) => Left(s"$name takes no value, and text follows it; give each line one option")

  private def valueOf(spelled: String, env: String => Option[String]): Either[String, String] =
    if spelled.startsWith("\"") then quoted(spelled.drop(1), env) else unquoted(spelled, env)

  private def unquoted(spelled: String, env: String => Option[String]): Either[String, String] =
    val raw = spelled.takeWhile(_ != '#').reverse.dropWhile(isBlank).reverse
    if raw.contains('"') then
      Left("the unquoted value holds a \"; enclose the whole value in quotes, as in --env \"<name>=a b\"")
    else expanded(raw, env)

  /** Expands each `${NAME}` in `raw`. `raw` holds no escape, because `raw` is an unquoted value, where every
    * backslash is literal. */
  private def expanded(raw: String, env: String => Option[String]): Either[String, String] =
    val out = StringBuilder()
    @scala.annotation.tailrec
    def from(index: Int): Either[String, String] =
      if index >= raw.length then Right(out.toString)
      else if raw(index) == '$' then
        variableAt(raw, index, env) match
          case Left(reason) => Left(reason)
          case Right((value, next)) =>
            out ++= value
            from(next)
      else
        out += raw(index)
        from(index + 1)
    from(0)

  /** The value of the `${NAME}` at `index` of `text`, where `text(index)` is `$`, and the index after that `}`. */
  private def variableAt(text: String, index: Int, env: String => Option[String]): Either[String, (String, Int)] =
    if !text.startsWith("${", index) then
      Left("this $ does not start a ${NAME}; spell a literal $ as \\$ in a quoted value")
    else
      val close = text.indexOf('}', index + 2)
      if close < 0 then Left("a ${ has no closing }; spell a variable as ${NAME}")
      else
        val name = text.substring(index + 2, close)
        if name.isEmpty then Left("${} names no variable; put the variable's name between the braces")
        else env(name).toRight(s"$${$name} is not set in the launcher's environment").map(_ -> (close + 1))

  /** The value after its opening quote. The value supports the escapes `\"`, `\\` and `\$` and expands `${NAME}`. Only
    * whitespace and a comment may follow the closing quote. */
  private def quoted(text: String, env: String => Option[String]): Either[String, String] =
    val out = StringBuilder()
    @scala.annotation.tailrec
    def from(index: Int): Either[String, String] =
      if index >= text.length then Left("the quoted value has no closing \"; end the value with \"")
      else
        text(index) match
          case '"' =>
            val rest = text.drop(index + 1).dropWhile(isBlank)
            if rest.isEmpty || rest.startsWith("#") then Right(out.toString)
            else
              Left(
                "text follows the closing \"; only whitespace and a comment may follow it, so move the text inside " +
                  "the quotes or remove it",
              )
          case '\\' =>
            text.lift(index + 1) match
              case Some(escaped @ ('"' | '\\' | '$')) =>
                out += escaped
                from(index + 2)
              case _ => Left("a backslash in a quoted value escapes only \", \\ or $; spell a backslash as \\\\")
          case '$' =>
            variableAt(text, index, env) match
              case Left(reason) => Left(reason)
              case Right((value, next)) =>
                out ++= value
                from(next)
          case ch =>
            out += ch
            from(index + 1)
    from(0)

/**
 * The options in force for a launch or an action (CommandLine.merge), the options that the options file supplied, and
 * the file's path when the launcher read a file.
 */
case class OptionsInForce(
  parsed: CommandLine.ParsedCommandLine,
  supplied: Vector[CommandLine.FileSupplied],
  file: Option[Path],
  marksPath: Boolean = false,
):
  /** The options for a caller that prints every line that has a note through OptionsFile.StartupLines. */
  def forStartupLines: OptionsInForce = copy(marksPath = true)

  /** The file's name in a note, where the launcher read a file. */
  def fileName(os: HostCommands.Os = HostCommands.currentOs): Option[String] =
    file.map(path => if marksPath then OptionsFile.PathMark else OptionsFile.shown(path, os))

  /** What the line that states `option` adds when the file supplied `option`, else nothing. */
  def from(
    option: String, os: HostCommands.Os = HostCommands.currentOs, color: Boolean = HostCommands.colorStderr,
  ): String =
    fileName(os).filter(_ => supplied.exists(_.option == option)).fold("")(OptionsFile.fromFile(_, color))

  /** The values that the file supplied for `option`: every value, for a repeatable option. */
  def fileValues(option: String): Vector[String] =
    supplied.filter(_.option == option).flatMap(_.value)

  /** Who supplied a `--workspace` part in force. The merged value lists the parts a source stated, and the file's
    * parts among them are `supplied`; a part in neither is the default (CommandLine.WorkspaceValue.settings). */
  def workspacePartSource(part: String): HostCommands.ValueSource =
    if fileValues("--workspace").flatMap(_.split(",")).contains(part) then HostCommands.ValueSource.OptionsFile
    else if parsed.workspace.exists(_.parts.contains(part)) then HostCommands.ValueSource.CommandLine
    else HostCommands.ValueSource.Default

  /** Who supplied the egress profile in force. The merge leaves `egress` unset when no source names a profile. */
  def egressProfileSource: HostCommands.ValueSource =
    if supplied.exists(_.option == "--egress") then HostCommands.ValueSource.OptionsFile
    else if parsed.egress.isDefined then HostCommands.ValueSource.CommandLine
    else HostCommands.ValueSource.Default

  /** What the egress line adds after the `selected` presets: `from` when the file supplied every selected preset,
    * else the preset names that the file supplied. A preset that the command or the command line added is thus
    * not credited to the file. */
  def presetsFrom(
    selected: Vector[String], os: HostCommands.Os = HostCommands.currentOs, color: Boolean = HostCommands.colorStderr,
  ): String =
    val fromFile = fileValues(CommandLine.PresetOption)
    fileName(os).filter(_ => fromFile.nonEmpty).fold(""): name =>
      if selected.forall(fromFile.contains) then OptionsFile.fromFile(name, color)
      else OptionsFile.valuesFromFile(fromFile, name, color)

  /** The startup line of each option that the file supplied, except the options in `covered`, whose own lines name
    * the file (from). Each line tints the option's value as the file's choice (HostCommands.chosen). */
  def fileLines(
    covered: Set[String] = Set.empty,
    os: HostCommands.Os = HostCommands.currentOs,
    color: Boolean = HostCommands.colorStderr,
  ): Vector[String] =
    fileName(os).toVector.flatMap: name =>
      supplied.filterNot(entry => covered(entry.option)).map: entry =>
        val shown = entry.value.fold(entry.option): value =>
          val visible = HostCommands.chosen(HostCommands.shown(value), color, fromFile = true)
          s"${entry.option}${valueSeparator(entry.option, value)}$visible"
        shown + OptionsFile.fromFile(name, color)

  /** Prints fileLines for an action whose other lines have no note. */
  def printFileLines(os: HostCommands.Os, print: String => Unit = System.err.println(_)): Unit =
    val startupLines = OptionsFile.StartupLines(file.map(OptionsFile.shown(_, os)), print)
    forStartupLines.fileLines(os = os).foreach(startupLines.println)
