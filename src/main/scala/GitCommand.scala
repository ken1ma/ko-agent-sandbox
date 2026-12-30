// The files that a command in a Git setting or in a variable runs, for HostGitConfig: git passes most commands to a
// shell at the top of the worktree. Two forms are read, a path and an interpreter with a script. A command such as
// `npm run lint` names no file.

package agentsandbox.launcher

object GitCommand:

  /** A word of a command that can name a file which the command runs.
    * - `isPath` says that the word looks like a path. Any other word, such as `build` in `sh build`, counts only where
    *   a file has that name.
    * - `endsSearch` says that the words after it belong to the script, if this file exists. Only a word that looks like
    *   a path does: in `deno run x.ts`, a session could make a file `run`, and hide the script from the next launch. */
  final case class Candidate(word: String, isPath: Boolean, endsSearch: Boolean)

  /** One program that a command starts. `isInterpreter` says that it runs a script, which its candidates include. */
  final case class Start(candidates: Vector[Candidate], isInterpreter: Boolean)

  /** The variables that hold a command, which git or its editor and pager read (git(1), git-var(1)). */
  val Variables: Vector[String] = Vector(
    "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND", "SSH_ASKPASS", "EDITOR", "VISUAL", "PAGER",
  )

  /** Whether the setting `key`, or the variable whose name it is in lower case, is known to hold a command. A setting
    * that is not on this list can hold one too, and then only an executable file or an interpreter's script counts
    * (HostGitConfig, `commandFiles`). */
  def holdsCommand(key: String): Boolean =
    key.startsWith("pager.") || CommandNames(lastName(key)) || holdsProgram(key) || Variables.contains(key.toUpperCase)

  /** Whether git starts the value of `key` as one program, without a shell (gpg-interface.c, prompt.c, connect.c). */
  private def holdsProgram(key: String): Boolean =
    ProgramNames(lastName(key)) || lastName(key) == "path" && ToolSections.exists(key.startsWith)

  private def lastName(key: String): String = key.substring(key.lastIndexOf('.') + 1)

  private val CommandNames = Set(
    "alternaterefscommand", "cccmd", "clean", "cmd", "command", "defaultkeycommand", "difffilter", "driver", "editor",
    "external", "fsmonitor", "gitproxy", "headercmd", "helper", "packobjectshook", "pager", "process", "receivepack",
    "recentobjectshook", "sendmailcmd", "smudge", "sshcommand", "textconv", "tocmd", "tunnel", "update", "uploadpack",
  )
  private val ProgramNames = Set("askpass", "program", "git_ssh", "git_askpass", "ssh_askpass")
  private val ToolSections = Vector("mergetool.", "difftool.", "browser.", "man.")

  /** An alias is a command that the user starts, as a build script is, so its script stays writable
    * (doc/file-rules.md). */
  def isAlias(key: String): Boolean = key.startsWith("alias.")

  /** The programs that the value of `key` starts, for a shell at the top of the worktree. */
  def starts(key: String, value: String): Vector[Start] =
    if holdsProgram(key) then programAt(value).toVector
    else ofShell(value.stripPrefix("!"))

  private def ofShell(text: String): Vector[Start] =
    // After a `cd`, a relative path starts elsewhere.
    commands(text).takeWhile(!_.headOption.contains("cd")).flatMap: words =>
      words.dropWhile(word => Assignment.matches(word) || Wrappers(word)) match
        case ("." | "source") +: file +: _ => Vector(Start(candidate(file, endsSearch = true).toVector, true))
        case program +: arguments          => ofProgram(program, arguments)
        case _                             => Vector.empty

  private def ofProgram(program: String, arguments: Vector[String]): Vector[Start] =
    val name = program.substring(program.lastIndexOf('/') + 1).stripSuffix(".exe")
    val itself = programAt(program).toVector
    InlineCode.collectFirst { case (interpreter, code) if interpreter.matches(name) => code }.fold(itself): code =>
      // An option for code before the script takes the script's place. One after it is the script's own.
      val (before, fromCode) = arguments.span(!code.matches(_))
      val words = wordsOf(before)
      val started = Start(itself.flatMap(_.candidates) ++ words, isInterpreter = true)
      val shellCode = fromCode.drop(1).headOption.filter(_ => Shell.matches(name) && !words.exists(_.endsSearch))
      started +: shellCode.toVector.flatMap(ofShell)

  /** The words of an interpreter's arguments that can be its script. A word after an option can be the option's value,
    * so it does not end the search. */
  private def wordsOf(arguments: Vector[String]): Vector[Candidate] =
    ("" +: arguments).zip(arguments).filterNot((_, word) => word.startsWith("-"))
      .flatMap((before, word) => candidate(word, endsSearch = !before.startsWith("-")))

  private def programAt(program: String): Option[Start] =
    candidate(program, endsSearch = false).filter(_ => program.contains("/")).map: found =>
      Start(Vector(found), isInterpreter = false)

  /** `word` as a file, or None where the text does not tell which one: the shell expands the word, or it is a URL or an
    * assignment. */
  private def candidate(word: String, endsSearch: Boolean): Option[Candidate] =
    val fromTop = TopLevel.foldLeft(word)(_.stripPrefix(_))
    Option.when(fromTop.nonEmpty && !fromTop.exists("$`*?=".contains(_)) && !fromTop.contains("://")):
      val isPath = fromTop.exists("/.".contains(_))
      Candidate(fromTop, isPath, endsSearch && isPath)

  /** What names the top of the worktree at the start of a path. */
  private val TopLevel = Vector("$(git rev-parse --show-toplevel)/", "`git rev-parse --show-toplevel`/")

  private val Assignment = "[A-Za-z_][A-Za-z0-9_]*=.*".r
  private val Wrappers = Set("exec", "env", "command")
  private val Shell = "sh|bash|dash|zsh|ksh|fish".r

  /** The interpreters, each with its options and subcommands that take code or a name in place of a script. */
  private val InlineCode = Vector(
    Shell -> "-[a-zA-Z]*c".r,
    "python[0-9.]*".r -> "-[bBdEiIOPqsSuvx]*[cm]".r,
    "perl[0-9.]*".r -> "-[acFilnpsStTuUwW0-9]*[eE]".r,
    "ruby[0-9.]*".r -> "-[aclnpswW]*e".r,
    "node|bun".r -> "-e|-p|-pe|--eval(=.*)?|--print(=.*)?".r,
    "deno".r -> "eval|task".r,
    "php[0-9.]*".r -> "-r".r,
    "pwsh".r -> "(?i)-(c|command|e|ec|encodedcommand)".r,
  )

  /** The simple commands of a shell text, each as its words without quotes. A command substitution stays in its word as
    * written. */
  private def commands(text: String): Vector[Vector[String]] =
    case class State(
      done: Vector[Vector[String]], words: Vector[String], word: Option[String], quote: Option[Char], depth: Int,
    ):
      def add(text: String): State = copy(word = Some(word.getOrElse("") + text))
      def endWord: State = copy(words = words ++ word, word = None)
      def endCommand: State =
        val ended = endWord
        ended.copy(done = ended.done :+ ended.words, words = Vector.empty)
    @scala.annotation.tailrec
    def read(rest: List[Char], state: State): State = rest match
      case Nil                                         => state.endCommand
      case '$' :: '(' :: after if !state.quote.contains('\'') =>
        read(after, state.add("$(").copy(depth = state.depth + 1))
      case char :: after if state.depth > 0 =>
        val change = if char == '(' then 1 else if char == ')' then -1 else 0
        read(after, state.add(char.toString).copy(depth = state.depth + change))
      case char :: after if state.quote.contains(char) =>
        read(after, (if char == '`' then state.add("`") else state).copy(quote = None))
      case '\\' :: char :: after if !state.quote.contains('\'') => read(after, state.add(char.toString))
      case char :: after if state.quote.nonEmpty                => read(after, state.add(char.toString))
      case (char @ ('\'' | '"')) :: after => read(after, state.add("").copy(quote = Some(char)))
      case '`' :: after                                          => read(after, state.add("`").copy(quote = Some('`')))
      case char :: after if ";&|()\n".contains(char)             => read(after, state.endCommand)
      case char :: after if char.isWhitespace                    => read(after, state.endWord)
      case char :: after                                         => read(after, state.add(char.toString))
    read(text.toList, State(Vector.empty, Vector.empty, None, None, 0)).done.filter(_.nonEmpty)
