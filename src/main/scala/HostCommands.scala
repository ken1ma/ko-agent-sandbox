// Host executable resolution and execution, platform selection, launcher diagnostics, and the sizes the diagnostics
// print.
//
// - Of the code that decides about the sandbox, this object calls only EgressCredentials.scrub, which removes the
//   withheld credentials from a child's environment, and SandboxWorkspace.dataVolumeSpellings, which gives a
//   path's other spelling on macOS.
// - findOnPath enforces trusted executable resolution.

package agentsandbox.launcher

import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths}
import scala.jdk.CollectionConverters.*

object HostCommands:

  // A parameter rather than Properties.isWin at each use, so that tests exercise the Windows branches from a POSIX
  // runner.
  enum Os:
    case Linux, Mac, Windows

  def currentOs: Os =
    if scala.util.Properties.isWin then Os.Windows
    else if scala.util.Properties.isMac then Os.Mac
    else Os.Linux

  /** Prints the message on stderr and exits. A stack trace would read as a launcher bug, not as operator guidance. The
    * message is ASCII (design-win.md, "The launcher's text is ASCII"). doc/launch-refusals.md lists the refusals of a
    * launch; a change that adds or rewords one updates its entry there. */
  def fail(message: String, code: Int = 1): Nothing =
    if shuttingDown then
      val interrupted = "the launcher was interrupted, and the failure below comes from the interruption"
      System.err.println(refusal(s"$ErrorLabel $interrupted"))
    System.err.println(refusal(message))
    sys.exit(code)

  /** The refusal after a step of podman or of the podman machine failed with `error`: failedStep, as `fail` prints
    * it. */
  def stepFailure(step: String, error: String): String = s"error: ${failedStep(step, error)}"

  /** The step that failed, then its error and `next`, since the error alone may not say what to do. A step that printed
    * no error leaves nothing to fix, so the message says so and asks for another run and a report. */
  def failedStep(step: String, error: String, next: String = FixAndRunAgain): String =
    Option(error.strip).filter(_.nonEmpty) match
      case Some(printed) => s"$step\n$printed\n$next"
      case None => s"$step; the step printed no error\nRun the same command again, and report this if it recurs."

  val FixAndRunAgain = "Fix the error above, then run the same command again."

  /** A script's check that the program `command` runs is the build `sourceId` names. A `--version` that fails prints
    * its exit status and output, then versionUnrun, since a failed run says nothing about the build; any other version
    * prints its output, then `stale`. Either exits 1. */
  def versionCheck(command: String, name: String, sourceId: String, stale: String): String =
    s"""if version="$$($command --version 2>&1)"; then :; else
       |  status=$$?
       |  echo "$name --version exited with status $$status" >&2
       |  [ -z "$$version" ] || printf '%s\\n' "$$version" >&2
       |  echo "${versionUnrun(name)}" >&2
       |  exit 1
       |fi
       |case "$$version" in
       |  *" source $sourceId") ;;
       |  *) printf '%s\\n' "$$version" >&2; echo "$stale" >&2; exit 1 ;;
       |esac""".stripMargin

  /** versionCheck's last line for a `--version` of `name` that failed. */
  def versionUnrun(name: String): String =
    s"$name --version failed as shown above; run --build if the program is missing, otherwise fix that error"

  /**
   * Whether this JVM's shutdown has begun.
   *
   *   - A child podman shares the terminal's process group and dies of the same Ctrl-C. The refusal that the main
   *     thread raises on the child's exit status therefore comes from the interruption, not from the child, and `fail`
   *     says so first.
   *   - The JDK reports the state only by refusing. `addShutdownHook` and `removeShutdownHook` throw
   *     IllegalStateException once the hooks have started, and `removeShutdownHook` needs no registered hook.
   *   - The exit that `fail` then makes blocks indefinitely, by Runtime.exit's contract: "all other invocations will
   *     perform no action and block indefinitely". The JVM ends when the hooks finish, with the shutdown's own status.
   */
  def shuttingDown: Boolean =
    try
      Runtime.getRuntime.removeShutdownHook(Thread(() => ()))
      false
    catch case _: IllegalStateException => true

  def env(name: String): Option[String] =
    Option(System.getenv(name)).filter(_.nonEmpty)

  def pathLine(
    label: String,
    path: Path,
    os: Os = currentOs,
    environment: String => Option[String] = env,
    separator: String = ": ",
    tint: String => String = identity,
  ): String =
    s"$label${shellLabel(path, os, environment)}$separator${tint(displayPath(path, os, environment))}"

  /** A displayed path with a separator at its end, which shows that it names a directory. A quoted path stays as it is:
    * after the quote, PowerShell would read the separator as another argument, and inside it, a program would read a
    * Windows path's `\"` as an escaped quote. */
  def asDirectory(shown: String, os: Os): String =
    if shown.endsWith("'") || shown.endsWith("\"") then shown else shown + (if os == Os.Windows then "\\" else "/")

  /** A path inside a sentence. The shell label that pathLine puts on the line's label follows the path here instead,
    * because the sentence names a directory to act in, and cmd.exe cannot read the PowerShell form. */
  def pathInline(path: Path, os: Os = currentOs, environment: String => Option[String] = env): String =
    s"${displayPath(path, os, environment)}${shellLabel(path, os, environment)}"

  private def shellLabel(path: Path, os: Os, environment: String => Option[String]): String =
    if os == Os.Windows && needsPowerShellLiteral(windowsText(path, environment)) then " (PowerShell)" else ""

  def displayPath(
    path: Path,
    os: Os = currentOs,
    environment: String => Option[String] = env,
  ): String =
    // A Windows path under %USERPROFILE% starts with ~, which PowerShell file commands expand to %USERPROFILE%
    // (about_Automatic_Variables, "$HOME"). A quoted ~ expands too, because the command expands ~ after the parser
    // removes the quotes (about_Parsing, "Tilde (~)"). The launcher leaves translating ~ to cmd.exe users, since
    // cmd.exe leaves ~ literal. Quoting cannot suppress cmd's %NAME% expansion or delayed !NAME! expansion. Paths that
    // need those literals, or PowerShell's $ and backtick literals, get a PowerShell label at the call site.
    if os == Os.Windows then
      val text = windowsText(path, environment)
      if needsPowerShellLiteral(text) then powerShellPathArgument(text)
      else if WindowsBarePath.matches(text) then text
      else s"\"$text\""
    else
      val home = environment("HOME").filter(_.nonEmpty).flatMap: value =>
        try Some(Paths.get(value))
        catch case _: java.nio.file.InvalidPathException => None
      home.filter(directory => directory.isAbsolute && path.startsWith(directory)).map: directory =>
        val relative = directory.relativize(path).toString
        // Quoting ~ would suppress home expansion when the path is pasted into a shell.
        if relative.isEmpty then "~" else s"~/${renderArgument(relative)}"
      .getOrElse(renderArgument(path.toString))

  private val WindowsBarePath = """[A-Za-z0-9_:\\./~-]+""".r

  private val WindowsAbsolutePath = """[A-Za-z]:\\.+|\\\\.+""".r

  /** `path` with a leading `%USERPROFILE%` replaced by `~`. Windows compares path names without regard to case. */
  private def windowsText(path: Path, environment: String => Option[String]): String =
    val text = path.toString
    environment("USERPROFILE").map(_.stripSuffix("\\")).filter(WindowsAbsolutePath.matches).fold(text): home =>
      val under = text.regionMatches(true, 0, home, 0, home.length) &&
        (text.length == home.length || text.charAt(home.length) == '\\')
      if under then "~" + text.drop(home.length) else text

  private def needsPowerShellLiteral(path: String): Boolean =
    path.exists("$`%!\"\u201c\u201d\u201e".contains(_))

  private[launcher] def powerShellPathArgument(path: String): String =
    // PowerShell treats curly apostrophes as single-quote delimiters too.
    val escaped = path.flatMap: char =>
      if "'\u2018\u2019\u201a\u201b".contains(char) then s"$char$char" else char.toString
    s"'$escaped'"

  // -------------------------------------------------------------------------
  // Emphasis
  // -------------------------------------------------------------------------

  /**
   * Case is not emphasis. A value is printed as it is configured, such as `live` or `deny-unless-allowed`. The
   * banner, `--egress-effective` and the rule file then read and grep alike, and the reader is not shouted at for
   * the mode they selected.
   *
   * Color is the emphasis, and each hue has one meaning outside a headroom figure, except red, which has two:
   *
   *   - red: the launch stopped, on the first line of the refusal (stopped), or a session can make programs on the host
   *     run its commands, on `git-write` (dangerous).
   *   - orange: the launch goes on, and there is something to know.
   *     - Orange appears on the `warning:` label, or on the whole line of a warning to act on (caution).
   *     - On a grant, orange means that a boundary is weaker than the default (weakened). An option of this launch, a
   *       rule file of the workspace, or the unconfined host run that a prompt offers (RunOnHostProvisioning) can
   *       weaken the boundary.
   *     - Orange is a reminder, not an alarm. The line, or the line before it, says what weakened the boundary.
   *     - A grant's color covers the label and what it grants, such as `audio: mic`; the explanation after it stays
   *       plain. A widening rule and the prompt are colored entirely.
   *   - purple: what the user chose, on a line that states no weakened boundary (chosen). Examples are the workspace
   *     root and mode, the egress profile and presets, an upstream proxy, `--env`'s variables, brokered
   *     credentials and AWS profile. Purple is a hue of its own, so that it is never read as a severity.
   *     - A value that the options file supplied is a bluer purple (stated). The hue tells a choice made once for
   *       every launch from one made for this launch. A grant stays orange, and only its `(from …)` says so.
   *   - teal: the launcher's default, on a value that neither the command line nor the options file named (defaulted).
   *     Examples are `live,bpf` and `deny-unless-allowed` on a launch that states neither. The tint says who decided,
   *     not what was decided: a command line that spells the default gets purple. A grant has no teal, since a
   *     default weakens nothing.
   *   - gray: what is there to look up, not to read (lookedUp). Examples are the long path of the run's log
   *     directory, and the options file's `(from …)` after a value that it supplied. Words that every launch repeats
   *     beside a figure are gray too, such as `podman machine` and `available`. The reader skips this text on every
   *     ordinary launch, and the tint teaches the reader to skip it without learning to skip the lines around it.
   *     - The sentence that says what sharing the main worktree's volume shares is gray too, although the user agrees
   *       to it: the sentence is the same at every launch from a linked worktree (sharedVolumeExplained).
   *   - green: the mark `(logged in)` or `(logged in as <email>)`, after the allowed account that the volume's store is
   *     logged in to (loggedIn). The account keeps the purple of its source.
   *   - green, orange and red on a headroom figure: a measurement's scale, outside this ranking (Headroom).
   *
   * A warning's label is tinted and not its message, as sbt and mill tint only `[warn]`. A grant is tinted in the same
   * way. Besides a widening rule and the prompt (above), two kinds of line are tinted whole. They stay rare, since a
   * color that is often there stops standing out:
   *   - A warning about something that the user should fix and can fix easily, such as a launch from another directory
   *     (warnToFix). A warning that states a limit, or that some users rightly leave as it is, keeps the label only.
   *   - The first line of a refusal, so that a stopped launch is seen at once (refusal, and ko-sandbox-entrypoint in
   *     the container). On the lines below it, only a leading label is tinted: they are the detail, often another
   *     program's output or a command to copy.
   *
   * A span inside a tinted span, such as the file's source among a grant's plugins, reopens the outer color after it
   * (tinted).
   *
   * Color adds nothing the words do not say. These lines are read back from a redirected stream and from a pasted
   * transcript. The workspace and egress lines are also read from the instructions the agent is handed, where an
   * escape would be noise. In all three, the words have to be enough without the color.
   */
  def caution(text: String, color: Boolean = colorStderr): String = tinted(Orange, text, color)

  def stopped(text: String, color: Boolean = colorStderr): String = tinted(Red, text, color)

  def weakened(text: String, color: Boolean = colorStderr): String = tinted(Orange, text, color)

  /** A setting with which a session can make programs on the host run its commands. */
  def dangerous(text: String, color: Boolean = colorStderr): String = tinted(Red, text, color)

  /** A heading `<source>: <count> widening lines`, then one indented line per rule, or per group of rules that
    * `grouped` joins. Each line is tinted on its own, so that a line filtered out of a saved log still opens and
    * closes its color. */
  def wideningReport(
    source: String,
    rules: Seq[String],
    color: Boolean = colorStderr,
    grouped: Seq[String] => Seq[String] = identity,
  ): Vector[String] =
    val count = if rules.size == 1 then "1 widening line" else s"${rules.size} widening lines"
    (s"$source: $count" +: grouped(rules).map(rule => s"  $rule")).toVector.map(weakened(_, color))

  /** A launch's lines about one rule file, with each of the file's lines once.
    *
    *   - A line printed twice lengthens what is read at every launch, and a longer text is skipped.
    *   - The `widening` lines are a wideningReport joined by `grouped`.
    *   - The file's other lines follow on one line, untinted.
    *
    * @param source names the rule file, such as `.ko-agent-sandbox/egress/rule`. */
  def ruleFileReport(
    source: String,
    lines: Seq[String],
    widening: Seq[String],
    color: Boolean = colorStderr,
    grouped: Seq[String] => Seq[String] = identity,
  ): Vector[String] =
    val others = lines.filterNot(widening.contains)
    val report = if widening.isEmpty then Vector.empty else wideningReport(source, widening, color, grouped)
    val rest =
      if others.isEmpty then Vector.empty
      else if widening.isEmpty then Vector(s"$source: ${others.mkString("; ")}")
      else Vector(s"$source, other lines: ${others.mkString("; ")}")
    report ++ rest

  /** Who supplied a value that a launch line states. `Default` applies when neither source gives the value. */
  enum ValueSource:
    case CommandLine, OptionsFile, Default

  /** What the user chose, as the launch line prints it, such as `live` or `deny-unless-allowed`. Purple and orange
    * are not among the theme's sixteen colors: the theme's magenta is as often pink, and its yellow as often olive.
    * Both therefore come from the 256-color cube. */
  def chosen(text: String, color: Boolean = colorStderr, fromFile: Boolean = false): String =
    stated(text, if fromFile then ValueSource.OptionsFile else ValueSource.CommandLine, color)

  /** A value in the shade of its source, for a line whose value can be the default. The options file's is a bluer
    * purple from the cube, legible on a light and a dark background alike. */
  def stated(text: String, source: ValueSource, color: Boolean = colorStderr): String = source match
    case ValueSource.CommandLine => tinted(Purple, text, color)
    case ValueSource.OptionsFile => tinted(BluerPurple, text, color)
    case ValueSource.Default     => defaulted(text, color)

  /** The launcher's default, which no source stated: a teal from the cube, a hue of its own beside the two purples. */
  def defaulted(text: String, color: Boolean = colorStderr): String = tinted(Teal, text, color)

  /** What is there to look up, not to read. The tint is mid-gray from the cube, legible on a light and a dark
    * background alike. The theme's bright black can be either. */
  def lookedUp(text: String, color: Boolean = colorStderr): String = tinted("38;5;245", text, color)

  /** The mark on the allowed account that the store is logged in to. */
  def loggedIn(text: String, color: Boolean = colorStderr): String = tinted(Green, text, color)

  /** The scale of a headroom figure: green where the available memory is enough for the action, orange where the
    * action gets a warning, and red where the memory is short. AgentSandboxLauncher.launchMemoryHeadroom and
    * buildMemoryHeadroom each define their own scale. Only the figure has the scale's color, so the words lose
    * nothing where the escape is not rendered. */
  enum Headroom(val code: String):
    case Ample extends Headroom(Green)
    case Warned extends Headroom(Orange)
    case Short extends Headroom(Red)

  def gauged(text: String, headroom: Headroom, color: Boolean = colorStderr): String =
    tinted(headroom.code, text, color)

  /** Tints each line's leading severity label. The work goes line by line, because a block has a label on some lines
    * and not on others, such as the proxy's rule warnings or a warning's continuation. */
  def emphasized(text: String, color: Boolean = colorStderr): String =
    text.linesIterator
      .map: line =>
        if line.startsWith(ErrorLabel) then stopped(ErrorLabel, color) + line.stripPrefix(ErrorLabel)
        else if line.startsWith(WarningLabel) then caution(WarningLabel, color) + line.stripPrefix(WarningLabel)
        else line
      .mkString("\n")

  /** The message of `fail`: its first line tinted whole, and below it only labels, such as those in another program's
    * output. */
  def refusal(message: String, color: Boolean = colorStderr): String =
    val (first, below) = message.span(_ != '\n')
    stopped(first, color) + (if below.isEmpty then "" else "\n" + emphasized(below.drop(1), color))

  /** Writes every warning that the launcher writes itself, so that the label is spelled and tinted in one place. */
  def warn(message: String): Unit = System.err.println(emphasized(s"$WarningLabel $message"))

  /** A one-line warning about something that the user should fix and can fix easily ("Emphasis"). */
  def warnToFix(message: String): Unit = System.err.println(caution(s"$WarningLabel $message"))

  /** The `[y/N]` convention, stated once for every prompt. Only an explicit yes is consent. EOF and everything else
    * decline. */
  def consented(answer: Option[String]): Boolean =
    answer.map(_.trim.toLowerCase(java.util.Locale.ROOT)).exists(a => a == "y" || a == "yes")

  private val WarningLabel = "warning:"
  private val ErrorLabel = "error:"
  private val Esc = 27.toChar
  private final val Red = "31"
  private final val Green = "32"
  private final val Orange = "38;5;208"
  private final val Purple = "38;5;207"
  private final val BluerPurple = "38;5;135"
  private final val Teal = "38;5;44"

  /** A span tinted inside `text`, such as the file's source among a grant's plugins, ends with a reset. The color is
    * reopened after the span, so the rest of `text` keeps its tint. */
  private def tinted(code: String, text: String, color: Boolean): String =
    val reset = s"$Esc[0m"
    if color then s"$Esc[${code}m${text.replace(reset, s"$reset$Esc[${code}m")}$reset" else text

  /**
   * `isatty(2)` and not `System.console()`, which is null when stdin or stdout is no terminal (measured on JDK 25).
   * These lines go to stderr, and stderr is the stream a reader redirects to keep them.
   */
  lazy val colorStderr: Boolean = colorAllowed(env("NO_COLOR"), env("TERM")) && rendersEscapes(2)

  /** For what the launcher tints on stdout: the `--stats` report, `--egress-effective`'s list and the questions of
    * AgentSandboxLauncher.terminalReader. A reader is as likely to pipe stdout as to watch it, so the launcher asks
    * about stdout separately. */
  lazy val colorStdout: Boolean = colorAllowed(env("NO_COLOR"), env("TERM")) && rendersEscapes(1)

  /** A program is expected to honour `NO_COLOR` and `TERM=dumb`. The launcher reads no color variable of
    * its own; AgentSandboxLauncher.ColorVariable only passes its decision to the entrypoint. */
  def colorAllowed(noColor: Option[String], term: Option[String]): Boolean =
    noColor.isEmpty && !term.contains("dumb")

  /** A Windows console prints an escape as text unless it is asked to interpret escapes. On Windows, this check
    * therefore also asks the console to interpret them. */
  private def rendersEscapes(fd: Int): Boolean =
    if currentOs == Os.Windows then FFMHelper.kernel32.enableVirtualTerminalProcessing(fd)
    else FFMHelper.libc.isatty(fd)

  // -------------------------------------------------------------------------
  // Sizes
  // -------------------------------------------------------------------------

  private val Units = Vector("", "K", "M", "G", "T", "P", "E")

  /**
   * A size as `df -h`, `du -h` and `ls -lh` print it, a rule that a reader already knows.
   *
   *   - Bytes are printed bare. Otherwise the size is printed in the largest unit it reaches.
   *   - The figure has one decimal below 10 of that unit and none from 10 up. The figure is rounded up, so 1023.6M
   *     carries to 1.0G.
   *   - That gives two or three significant figures. The four of `podman stats` are what make `16.67MB / 268.4MB`
   *     hard to read.
   *   - Every figure the launcher prints follows this rule, and the entrypoint's `human` implements it in awk.
   */
  def humanBytes(bytes: Long): String =
    val index = unitIndex(bytes)
    figure(bytes, index) + Units(index)

  /**
   * `0.3 / 11G` as (`0.3`, `11G`).
   *
   *   - A part beside its whole reads as a ratio when both are in the whole's unit. The part is therefore rendered in
   *     that unit, rounded as any figure is, and the unit is written once, on the whole.
   *   - The part is then known to a tenth of the whole's unit, at worst a tenth of a 1.0G limit. That is the ratio's
   *     precision, on purpose, not the part's, so 30 MiB under 6.7G reads 0.1.
   */
  def humanPair(part: Long, whole: Long): (String, String) =
    val index = unitIndex(whole)
    (figure(part, index), figure(whole, index) + Units(index))

  private def unitIndex(bytes: Long): Int =
    val reached = (1 until Units.size).count(index => bytes >= (1L << (10 * index)))
    if reached == Units.size - 1 || Math.ceilDiv(bytes, 1L << (10 * reached)) < 1024 then reached
    else reached + 1

  private def figure(bytes: Long, index: Int): String =
    if index == 0 then bytes.toString
    else
      val unit = 1L << (10 * index)
      // The remainder's tenths are computed as fifths of half the unit, because bytes * 10 overflows from 0.8 EiB.
      val tenths = (bytes / unit) * 10 + Math.ceilDiv((bytes % unit) * 5, unit / 2)
      if tenths < 100 then s"${tenths / 10}.${tenths % 10}" else Math.ceilDiv(bytes, unit).toString

  /**
   * `memory: 58% (4.2G) available` or `storage: 58% (937G) free`.
   *
   *   - The share comes first, for a reader who knows the total. Beside it comes the figure that the limits
   *     and the `--reset-run-on-host` flag act on. `tint` applies to just those two.
   *   - `whole` is positive. An unknown total gets no line.
   */
  def shareLine(label: String, part: Long, whole: Long, state: String, tint: String => String = identity): String =
    val figure = f"${part * 100.0 / whole}%.0f%% (${humanBytes(part)})"
    s"$label: ${tint(figure)} $state"

  // -------------------------------------------------------------------------
  // Subprocesses
  // -------------------------------------------------------------------------

  case class Run(exit: Int, out: Array[Byte], err: String):
    def text: String = String(out, StandardCharsets.UTF_8).stripLineEnd
    def ok: Boolean = exit == 0

  /**
   * Echoes a command before it runs, as `set -x` prints it: `+ ` and then the words.
   *
   *   - Each word is shown unambiguously on the one line. A multi-line script argument thus prints as the one quoted
   *     word it is, not as lines that look like commands of their own.
   *   - The marker distinguishes echoed commands from launcher diagnostics and subprocess output.
   *   - An executable whose path an earlier line printed, such as the `using:` line of Podman.announcePodman, is
   *     shown by its bare name (echoAs). An unannounced path stays spelled out.
   */
  def echoCommand(command: Seq[String]): Unit =
    System.err.println(renderCommand(command, bareNames))

  /** Shows `path` as `name` in every later echo, once a line has printed the path. */
  def echoAs(path: String, name: String): Unit = synchronized:
    bareNames += path -> name

  @volatile private var bareNames: Map[String, String] = Map.empty

  /** Says what a command that contains a script does, in place of the command's echo. That echo would show the script
    * as one long quoted word, in base64 where the script is passed encoded (quoteFreeSh,
    * KoAgentFs.koAgentFsScriptCommand), and it would tell the user nothing. */
  def announceScript(doing: String): Unit = System.err.println(doing)

  def stepOk(command: String*): Boolean =
    echoCommand(command)
    hostProcess(command).inheritIO().start().waitFor() == 0

  /** The echoed line. `bareNames` maps each announced executable's path to the name that the echo shows. */
  def renderCommand(command: Seq[String], bareNames: Map[String, String]): String =
    "+ " + commandWords(command, bareNames)

  /** The command as its echo shows it, for an error whose command was echoed far above, or not at all. */
  def shownCommand(command: Seq[String]): String = commandWords(command, bareNames)

  def commandWords(command: Seq[String], bareNames: Map[String, String]): String =
    val words = command.toVector
    val named = words.headOption.flatMap(bareNames.get).fold(words)(_ +: words.tail)
    named.map(shellWord).mkString(" ")

  private val BareWord = "[A-Za-z0-9_@%+=:,./-]+".r

  /** The word as an unambiguous one-line display.
    *
    *   - The word is bare where sh would read it so, and single-quoted otherwise.
    *   - A character that the terminal would act on is spelled out as `shown` spells it. A backslash is spelled as
    *     `\\`, so that the two stay apart.
    *   - No shell of the supported hosts reads that spelling back. The spelling keeps the command on one physical
    *     line, so a following line is never one of its words. */
  def shellWord(word: String): String =
    if BareWord.matches(word) then word
    else "'" + shown(word.replace("\\", "\\\\")).replace("'", "'\\''") + "'"

  /**
   * One argument of a command that a prompt asks the reader to agree to.
   *
   *   - The argument is verbatim when it is one plain word, so that the usual command reads as typed.
   *   - Otherwise the argument is quoted, so that `program "a b"` and `program a b` render apart.
   *   - A character that would drive or reorder the terminal's display is spelled out instead. Such characters are a
   *     control, a bidi or other format character, and a line or paragraph separator.
   *   - The spelling is the shell's: single quotes, or `$'...'` around escapes.
   */
  def renderArgument(argument: String): String =
    if BareWord.matches(argument) then argument
    else if !argument.codePoints().anyMatch(invisible(_)) then s"'${argument.replace("'", "'\\''")}'"
    else s"$$'${shown(argument.replace("\\", "\\\\").replace("'", "\\'"))}'"

  /**
   * One line with every character of it visible on the terminal.
   *
   *   - A code point that the terminal would act on rather than show is spelled out as `\n`, `\xNN`, `\uNNNN` or
   *     `\UNNNNNNNN`. Such code points are a control, a bidi or other format character, and a line or paragraph
   *     separator.
   *   - The source of the text can therefore not erase or redraw the lines that the reader answers.
   *   - A backslash stays as it is. The line may already contain the escapes that renderArgument or shellWord wrote,
   *     and a literal backslash acts on nothing.
   */
  def shown(line: String): String =
    val visible = new StringBuilder
    line.codePoints().forEach: cp =>
      cp match
        case '\n'                                => visible ++= "\\n"
        case '\t'                                => visible ++= "\\t"
        case '\r'                                => visible ++= "\\r"
        case cp if cp < 0x80 && invisible(cp)    => visible ++= f"\\x$cp%02x"
        case cp if invisible(cp) && cp <= 0xffff => visible ++= f"\\u$cp%04x"
        case cp if invisible(cp)                 => visible ++= f"\\U$cp%08x"
        case cp                                  => visible.appendAll(Character.toChars(cp))
    visible.result()

  /** Character.getType values that the terminal would act on rather than show. shown escapes them. */
  val InvisibleTypes: Set[Int] = Set(
    Character.CONTROL,
    Character.FORMAT,
    Character.LINE_SEPARATOR,
    Character.PARAGRAPH_SEPARATOR,
    Character.SURROGATE,
    Character.PRIVATE_USE,
    Character.UNASSIGNED,
  ).map(_.toInt)

  private def invisible(codePoint: Int): Boolean = InvisibleTypes.contains(Character.getType(codePoint))

  /** A shell command that prints `text` byte for byte. The text is base64 in the script and decoded where it runs, so
    * no quote, newline or `$` in it reaches the script's own syntax. */
  def printingCommand(text: String): String =
    s"printf %s ${java.util.Base64.getEncoder.encodeToString(text.getBytes(StandardCharsets.UTF_8))} | base64 -d"

  /** A shell command that prints `label`, then the shell word `value` on the same line with its CRs and LFs as spaces,
    * for a script whose output the launcher splits into lines, which end at either. The format is fixed, since `echo`
    * expands a backslash sequence such as `\n` under dash. `label` holds no single quote. */
  def oneLineCommand(label: String, value: String): String =
    s"""printf '%s%s\\n' '$label' "$$(printf '%s' $value | tr '\\r\\n' '  ')""""

  /** A shell assignment of `text` to `variable`, byte for byte. A plain command substitution drops trailing newlines,
    * so the substitution ends with an `x`, printed only after a decode that succeeded, which the second assignment
    * removes. A decode that fails stops the script. */
  def assigningCommand(variable: String, text: String): String =
    s"""$variable="$$(${printingCommand(text)} && printf x)" && $variable="$${$variable%x}" """ +
      s"""|| { echo "base64 could not decode $variable" >&2; exit 1; }"""

  /** The ProcessBuilder for every process the launcher starts, whose PATH is childPath: podman runs programs that it
    * finds there. */
  def hostProcess(command: Seq[String]): ProcessBuilder =
    withPath(ProcessBuilder(command*), childPath, currentOs)

  /** The PATH of every process the launcher starts, or None where no entry remains. An empty PATH would not do: some
    * programs read its one empty entry as the working directory.
    * - outsideWorkspace drops the entries through which the workspace could supply a program.
    * - `podman machine ssh` runs the first `ssh` on PATH, so the system's directory comes first: on Windows that of
    *   Windows OpenSSH (design-win.md, "Every process the launcher starts finds Windows OpenSSH first"), on macOS
    *   `/usr/bin`.
    */
  lazy val childPath: Option[String] =
    val systemSsh = currentOs match
      case Os.Windows => windowsOpenSsh
      case Os.Mac     => Some(Paths.get("/usr/bin"))
      case Os.Linux   => None
    val entries =
      systemSsh.map(_.toString).toVector ++ outsideWorkspace(env("PATH").getOrElse(""), currentOs, workingDirectory())
    Option.when(entries.nonEmpty)(entries.mkString(pathSeparator(currentOs).toString))

  private def pathSeparator(os: Os): Char = if os == Os.Windows then ';' else ':'

  /** The absolute directories that `pathValue` names.
    * - On Windows, quotes belong to no name, and a separator inside them separates nothing, as Go reads them for podman
    *   (`filepath.SplitList`).
    * - Only Windows drops a space at a name's end, and Java refuses such a name there. */
  def pathDirectories(pathValue: String, os: Os): Vector[Path] =
    val quotesBefore = pathValue.scanLeft(0)((count, char) => if char == '"' then count + 1 else count)
    val separators = pathValue.indices.filter: index =>
      pathValue(index) == pathSeparator(os) && (os != Os.Windows || quotesBefore(index) % 2 == 0)
    val entries = (-1 +: separators).zip(separators :+ pathValue.length).toVector
      .map((before, end) => pathValue.slice(before + 1, end))
    entries
      .map(entry => if os == Os.Windows then entry.replace("\"", "").trim else entry)
      .filter(_.nonEmpty)
      .flatMap: entry =>
        try Some(Paths.get(entry))
        catch case _: java.nio.file.InvalidPathException => None
      .filter(_.isAbsolute)

  /** Whether `path` is in `directory`, both canonical, in either of macOS's spellings of the data volume, or through a
    * second path of the directory or, on Linux, of a directory below it, as a bind mount gives it. */
  private[launcher] def isUnder(
    path: Path, directory: Path, os: Os, mounts: => Vector[CacheOverlay.Mount] = linuxMounts,
  ): Boolean =
    def isDirectory(at: Path) =
      try Files.isSameFile(at, directory)
      catch case _: IOException => false
    SandboxWorkspace.dataVolumeSpellings(os, Seq(directory)).exists(path.startsWith) ||
      Iterator.iterate(path)(_.getParent).takeWhile(_ != null).exists(isDirectory) ||
      os == Os.Linux && CacheOverlay.containedThroughMount(path, directory, mounts)

  /** This host's mounts on Linux, and none elsewhere. A mount point's name need not be UTF-8, which
    * `Files.readString` refuses. */
  private[launcher] lazy val linuxMounts: Vector[CacheOverlay.Mount] =
    if currentOs != Os.Linux then Vector.empty
    else
      val table = Files.readAllBytes(Paths.get("/proc/self/mountinfo"))
      CacheOverlay.parseMountInfo(String(table, StandardCharsets.UTF_8))

  /** The directories of `pathValue` outside `workspace`, which is canonical, as entries of a child's PATH.
    * A child searches the directories itself, so this method judges directories where findOnPath judges the program.
    * - Each directory is named by its real path. A symlink that leads through the workspace could otherwise lead
    *   elsewhere after this check.
    * - A directory that does not resolve is left out: a symlink can lead to a workspace directory that a session has
    *   yet to create.
    * - On POSIX, no PATH entry can name a directory whose name has a `:`.
    */
  def outsideWorkspace(pathValue: String, os: Os, workspace: Path): Vector[String] =
    pathDirectories(pathValue, os).flatMap(FileHelper.realPath).filterNot(isUnder(_, workspace, os)).map(_.toString)
      .flatMap: directory =>
        if !directory.contains(pathSeparator(os)) then Some(directory)
        else Option.when(os == Os.Windows)(s"\"$directory\"")

  /** Sets the PATH of `builder`'s child, or removes it, on Windows under the name the PATH already has.
    * - The edited environment starts from the JVM's copy, so the withheld credentials are removed from it too
    *   (`EgressCredentials.withhold`).
    * - ProcessBuilder's environment compares names with case even on Windows, where only `System.getenv(String)`
    *   ignores it. A put under another spelling adds a second PATH, and a child such as podman may read either one.
    */
  def withPath(builder: ProcessBuilder, path: Option[String], os: Os): ProcessBuilder =
    val environment = EgressCredentials.scrub(builder).environment
    val names =
      if os == Os.Windows then environment.keySet.asScala.filter(_.equalsIgnoreCase("PATH")).toVector
      else Vector("PATH")
    names.foreach(environment.remove)
    path.foreach(environment.put(names.headOption.getOrElse("Path"), _))
    builder

  /** Windows OpenSSH's directory under `%SystemRoot%`, where Windows installs it, when it holds `ssh.exe`. */
  private lazy val windowsOpenSsh: Option[Path] =
    env("SystemRoot")
      .map(root => Paths.get(root, "System32", "OpenSSH"))
      .filter(directory => FileHelper.isExecutableFile(directory.resolve("ssh.exe")))

  def run(command: String*): Run = runProcess(hostProcess(command))

  /** The names a listing such as `podman ps --format {{.Names}}` prints one per line, or its stderr when it fails. */
  def listedNames(command: String*): Either[String, Vector[String]] =
    val listing = run(command*)
    Either.cond(listing.ok, listing.text.linesIterator.map(_.trim).filter(_.nonEmpty).toVector, listing.err)

  /** `run`, with `environment` set in the child's own environment. A value-less `--env=<name>` of `podman create` reads
    * from there. */
  def runWithEnvironment(environment: Map[String, String], command: String*): Run =
    // Scrubbed, because an edited environment starts from the JVM's copy, which still holds the withheld names.
    val builder = EgressCredentials.scrub(hostProcess(command))
    environment.foreach(builder.environment.put(_, _))
    runProcess(builder)

  /** The exit status of a command whose answer runWithin could not collect: the command or its output outlasted the
    * bound, or reading the output failed. */
  val UnansweredExit: Int = -1

  /**
   * `run`, ending the command and its descendants once `bound` elapses. The result then has UnansweredExit, and its
   * stderr names the command and the bound. It is for a wait that keeps other launches waiting, such as the wait for
   * the egress proxy's start, which the launch joins under the launch lock.
   * - The output is collected until the bound too. A child that outlives the command can hold its pipes open. The
   *   result is then UnansweredExit with no output, since a reader can be between a read and its copy. A read that
   *   fails gives UnansweredExit and no output too, since what was read is a prefix.
   * - A reader blocked on such a pipe stays until the child closes it: Java cannot interrupt a pipe read. The reader is
   *   a daemon thread, so it does not hold up the JVM's exit, and no caller sees its buffer.
   */
  def runWithin(bound: java.time.Duration, command: String*): Run =
    val process = hostProcess(command).start()
    process.getOutputStream.close()
    collectWithin(process, bound, shownCommand(command))

  /** runWithin's wait for a started `process`, which `described` names in a timeout. */
  private[launcher] def collectWithin(process: Process, bound: java.time.Duration, described: String): Run =
    val deadline = System.nanoTime() + bound.toNanos
    val out = Collector(process.getInputStream)
    val err = Collector(process.getErrorStream)
    val ended = process.waitFor(bound.toNanos, java.util.concurrent.TimeUnit.NANOSECONDS)
    // A forced kill can take effect after the call returns, and a killed command's pipes close once it has, unless a
    // child that escaped the kill holds them. One second bounds both waits.
    val grace = java.time.Duration.ofSeconds(1)
    if !ended then
      process.descendants().forEach(_.destroyForcibly())
      process.destroyForcibly()
      process.waitFor(grace.toNanos, java.util.concurrent.TimeUnit.NANOSECONDS)
    val readUntil = if ended then deadline else System.nanoTime() + grace.toNanos
    val collected = Vector(out, err).map(_.collected(readUntil))
    collected match
      case Vector(Right(Some(said)), Right(Some(complaint))) if ended =>
        Run(process.exitValue(), said, String(complaint, StandardCharsets.UTF_8).stripLineEnd)
      case _ if ended && collected.exists(_.isLeft) =>
        val failure = collected.collectFirst { case Left(reason) => reason }.getOrElse("")
        Run(UnansweredExit, Array.emptyByteArray, s"$described ended, but reading its output failed: $failure")
      case _ =>
        val what = if ended then s"$described ended, but its output did not end" else s"$described did not end"
        Run(UnansweredExit, Array.emptyByteArray, s"$what within ${bound.toSeconds}s")

  /**
   * Copies `stream` on a daemon thread until the stream ends. A pipe that a stray child holds open leaves the thread
   * blocked, and the daemon flag keeps it from holding up the JVM's exit. A collection past its deadline drops the
   * buffer, so a read that completes afterward is discarded rather than kept.
   */
  private final class Collector(stream: java.io.InputStream):
    private val target = java.util.concurrent.atomic.AtomicReference(java.io.ByteArrayOutputStream())
    @volatile private var failure: Option[String] = None
    private val thread = Thread: () =>
      val chunk = new Array[Byte](8192)
      try
        var read = stream.read(chunk)
        while read >= 0 && target.get != null do
          Option(target.get).foreach(_.write(chunk, 0, read))
          read = stream.read(chunk)
      catch case ex: IOException => failure = Some(Option(ex.getMessage).getOrElse(ex.toString))
    thread.setDaemon(true)
    thread.start()

    /** The bytes, once the stream ended by `deadline` (System.nanoTime); None, with the buffer dropped, when it did
      * not; the read's error when a read failed. */
    def collected(deadline: Long): Either[String, Option[Array[Byte]]] =
      thread.join(java.time.Duration.ofNanos(math.max(1, deadline - System.nanoTime())))
      if thread.isAlive then
        target.set(null)
        Right(None)
      else failure.toLeft(Some(target.get.toByteArray))

  private def runProcess(builder: ProcessBuilder): Run =
    val process = builder.start()
    // stdin is closed at once, so that a child that unexpectedly prompts reads EOF and fails loudly, rather than
    // hanging forever on a pipe that nobody writes.
    process.getOutputStream.close()
    // stderr is drained on its own thread, since either stream can fill its pipe first and block the child.
    var err: Array[Byte] = Array.emptyByteArray
    val errThread = Thread(() => err = process.getErrorStream.readAllBytes())
    errThread.start()
    val out = process.getInputStream.readAllBytes()
    errThread.join()
    Run(process.waitFor(), out, String(err, StandardCharsets.UTF_8).stripLineEnd)

  /**
   * Runs `body` on its own thread, for a launch step that overlaps the steps after it. The returned function waits
   * for the step and gives its result, or throws what it threw.
   *
   *   - `body` must not call `fail` or print. The caller does both with the result, in the launch's own order.
   *   - An exit waits for a started step, through a shutdown hook. Without the hook, a refusal on the main thread would
   *     leave the step's child with nobody reading its pipes, and the child's next write would kill it with SIGPIPE.
   *     The FUSE backend's self-test could then stop between its mount and its unmount.
   *   - A step that a shutdown overtakes does not start, since the JVM ends once the hooks finish, wherever the step
   *     is. A shutdown under way refuses the hook, and a hook run before the start closes `gate`. The returned
   *     function then blocks until the JVM ends, as `fail` does during shutdown.
   *   - `register` adds the hook. A test passes its own `register` to run the hook between the registration and the
   *     start.
   */
  def inBackground[A](
    name: String,
    register: Thread => Unit = Runtime.getRuntime.addShutdownHook(_),
  )(body: => A): () => A =
    var outcome: Option[scala.util.Try[A]] = None
    val worker = Thread(() => outcome = Some(scala.util.Try(body)), name)
    val gate = Object()
    var closed = false
    val settle = Thread: () =>
      gate.synchronized { closed = true }
      worker.join()
    val started =
      try
        register(settle)
        gate.synchronized:
          if !closed then worker.start()
          !closed
      catch case _: IllegalStateException => false
    () =>
      if !started then untilTheJvmEnds()
      worker.join()
      try Runtime.getRuntime.removeShutdownHook(settle)
      catch case _: IllegalStateException => ()
      outcome.getOrElse(throw IllegalStateException(s"$name ended without a result")).get

  /** Runs `body`, then waits for `step` (inBackground) however `body` ends, so a lock that `body` runs under outlives
    * the step. The step's own failure surfaces where the caller asks for its result. An interrupt does not end the
    * wait; the thread's interrupt status is restored after it. */
  def joiningAfter[A](step: () => Any)(body: => A): A =
    try body
    finally
      var interrupted = false
      var waiting = true
      while waiting do
        try
          step()
          waiting = false
        catch
          case _: InterruptedException => interrupted = true
          case _: Exception            => waiting = false
      if interrupted then Thread.currentThread().interrupt()

  private[launcher] def untilTheJvmEnds(): Nothing =
    while true do Thread.sleep(Long.MaxValue)
    throw IllegalStateException("the JVM outlived its shutdown")

  def runOk(command: String*): Boolean =
    try run(command*).ok
    catch case _: IOException => false

  /**
   * The launcher's working directory, canonical where possible. It is the workspace root being sandboxed, untrusted
   * by definition, and so the one directory out of which a host executable must never be resolved.
   */
  def workingDirectory(): Path =
    val here = Paths.get("").toAbsolutePath
    try here.toRealPath()
    catch case _: IOException => here.normalize()

  /**
   * Host executables resolve through PATH entries that are absolute *and* outside the workspace. The rule keeps out
   * two different path classes, and neither subsumes the other:
   *
   *   - A relative entry (`.`, `bin`, `../programs`) resolves against the working directory. The workspace would thus
   *     supply the host's podman without anybody choosing it. Invoking the returned absolute path forecloses
   *     CreateProcess's implicit current-directory search on Windows, for the same reason (prior art: Docker
   *     Sandboxes #392).
   *   - An *absolute* entry that names a directory inside the workspace also lets the workspace select the host
   *     executable, while looking deliberate. `npm run` puts an absolute `$PWD/node_modules/.bin` on PATH, and a
   *     transitive dependency can ship a `bin` entry named `podman` without running a line of its own code. Nothing
   *     about absoluteness makes the workspace's copy the user's choice, so both classes are skipped.
   *
   * The *candidate* is canonicalized, not the directory holding it, and that distinction is the rule rather than a
   * detail.
   *
   *   - `isRegularFile` and `isExecutable` follow a symlink. An innocent directory holding
   *     `podman -> <workspace>/bin/podman` would pass a check made only on the directory, and run the workspace's
   *     binary anyway.
   *   - Resolving here also fixes *what* runs. The absolute path handed to podman and to the reaper is the real file,
   *     so a link swapped afterwards cannot redirect it.
   */
  def findOnPath(name: String, pathValue: String, os: Os): Option[Path] =
    findOnPath(name, pathValue, os, workingDirectory())

  /** On the host's own PATH. */
  def findOnPath(name: String, os: Os): Option[Path] = findOnPath(name, env("PATH").getOrElse(""), os)

  /** @param ignoreUnder a candidate under this path is treated as unresolved. */
  def findOnPath(name: String, pathValue: String, os: Os, ignoreUnder: Path): Option[Path] =
    val extensions =
      if os == Os.Windows then Vector(".exe", ".com", ".bat", ".cmd")
      else Vector("")
    pathDirectories(pathValue, os).iterator
      .flatMap(dir => extensions.iterator.map(ext => dir.resolve(name + ext)))
      .flatMap(FileHelper.realPath)
      .filterNot(isUnder(_, ignoreUnder, os))
      .find(FileHelper.isExecutableFile)

  /**
   * The PATH that every script this launcher writes for a host shell runs with, named rather than inherited.
   *
   *   - Those scripts are `sh -c` text. On native Linux, they inherit the launcher's environment and its working
   *     directory, which is the workspace root. A relative entry in the inherited PATH (`.`, `bin`, `../programs`)
   *     would therefore let the workspace supply what the scripts run.
   *   - findOnPath covers the executables that the launcher itself invokes. This value covers the ones its scripts
   *     invoke.
   *   - The system directories are the whole list, and the cost is reported rather than silent. A host that keeps
   *     fusermount3 somewhere unusual, such as a Nix profile, gets a "not found" it can read, never a binary out of
   *     the workspace.
   *   - Inside a podman machine, the value is what that machine already had.
   *   - The scripts do not find the host's podman through this value (koAgentFsScriptPodman has the reason).
   *   - The value is declared here, above every script that uses it. An object's vals initialize in declaration
   *     order, so a later declaration would read as null.
   */
  val ScriptPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

  // Concatenated, not an interpolated stripMargin. stripMargin runs after interpolation, so a script line that began
  // with `|` would be silently dropped.
  def withScriptPath(script: String): String = s"export PATH=$ScriptPath\n$script"

  /** What a relay's request reader in the sandbox prints, up to `maxBytes`. A reader that reaches the cap is cut
    * there and ended. */
  def relayRequest(command: Seq[String], maxBytes: Int): Array[Byte] =
    val reader = hostProcess(command)
      .redirectError(ProcessBuilder.Redirect.DISCARD)
      .start()
    reader.getOutputStream.close()
    val bytes = reader.getInputStream.readNBytes(maxBytes)
    if bytes.length == maxBytes then reader.destroy()
    reader.waitFor()
    bytes

  /** Whether the dotted numbers that `version` starts with sort before those of `required`: `6.2.0-dev` is not older
    * than `6.2.0`, and `3.0.5.0` is not older than `3.0.5`. A version that starts with no number is not older. */
  def olderVersion(version: String, required: String): Boolean =
    import scala.math.Ordering.Implicits.{infixOrderingOps, seqOrdering}
    def numbers(text: String) = LeadingVersionNumbers.findPrefixOf(text).map(_.split('.').toVector.map(_.toInt))
    numbers(version).zip(numbers(required)).exists(_ < _)

  private val LeadingVersionNumbers = raw"\d{1,9}(?:\.\d{1,9})*".r

