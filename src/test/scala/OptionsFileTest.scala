// Tests the options file: its location and refusals, its syntax, the merge of its options under the
// command line's, what an action reads of the file, and the startup lines that name the file.

package agentsandbox.launcher

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path}

import AgentSandboxLauncher.{EgressCheckReads, EgressEffectiveReads, ResetReads}
import CommandLine.*
import HostCommands.{Os, ValueSource}

class OptionsFileTest extends munit.FunSuite:

  private val Shown = "~/.config/ko-agent-sandbox/options"
  private val FromFile = s" (from $Shown)"

  private def argument(line: String, env: Map[String, String] = Map.empty): Either[String, Option[String]] =
    OptionsFile.argumentOf(line, env.get)

  private def fileOptions(text: String, env: Map[String, String] = Map.empty): Either[String, ParsedCommandLine] =
    OptionsFile.options(text.getBytes(UTF_8), Shown, env.get)

  private def file(text: String): ParsedCommandLine = fileOptions(text).fold(fail(_), identity)

  private def commandLine(args: String*): ParsedCommandLine = parseArguments(args.toList).fold(fail(_), identity)

  /** The options in force with `text` as the file, and the startup lines that the merge prints. */
  private def merged(text: String, args: String*): Either[String, (ParsedCommandLine, Vector[FileSupplied])] =
    merge(file(text), commandLine(args*))

  private def inForce(text: String, args: String*): ParsedCommandLine = merged(text, args*).fold(fail(_), _._1)

  test("a line holds one option, without the whitespace and comments around it; a blank or comment line holds none"):
    Vector("", "   ", "\t\r", "# a comment", "   # indented").foreach: line =>
      assertEquals(argument(line), Right(None), line)
    assertEquals(argument("  --memory = 8g  # the limit"), Right(Some("--memory=8g")))
    assertEquals(argument("\t--nesting=same-uid\r"), Right(Some("--nesting=same-uid")))
    assertEquals(argument("--memory=8g#inside a word"), Right(Some("--memory=8g")))
    assertEquals(argument("--env-aws-cred  # the host's AWS_PROFILE"), Right(Some("--env-aws-cred")))
    assertEquals(argument("--memory="), Right(Some("--memory=")))
    assertEquals(argument("--memory=   # none"), Right(Some("--memory=")))
    // The first = separates the name; whitespace inside the value is kept.
    assertEquals(argument("--env=NAME=VALUE"), Right(Some("--env=NAME=VALUE")))
    assertEquals(argument("--env=A=b c"), Right(Some("--env=A=b c")))
    assertEquals(file("--env=NAME=VALUE").env, Vector(EnvForward("NAME", Some("VALUE"))))
    assertEquals(file("--env-aws-cred").awsCredential, Some(AwsCredential.Request(None)))
    // The value follows a space or an =, and the first = after the value's start is part of the value.
    assertEquals(argument("--memory 8g  # the limit"), Right(Some("--memory=8g")))
    assertEquals(argument("--memory \"\"  # the default"), Right(Some("--memory=")))
    assertEquals(argument("--env NAME=VALUE"), Right(Some("--env=NAME=VALUE")))
    assertEquals(argument("--env \"NAME=a #b\""), Right(Some("--env=NAME=a #b")))
    assertEquals(argument("--memory ${MEM}", Map("MEM" -> "8g")), Right(Some("--memory=8g")))
    assert(argument("--memory --nesting none").swap.exists(_.contains("the text after it starts with --")))
    assert(argument("--env-aws-cred team").swap.exists(_.contains("only after an =; spell it --env-aws-cred=")))
    assert(argument("--no-options-file yes").swap.exists(_.contains("takes no value")))
    assertEquals(
      fileOptions("--memory\n--nesting none"),
      Left(s"error: $Shown:1: --memory needs a value; spell it --memory=<size>"),
    )
    assert(argument("\"--memory\"=8g").swap.exists(_.contains("never an option's name")))

  test("a quoted value keeps whitespace and #, supports three escapes, and nothing but a comment may follow it"):
    assertEquals(argument("--env=\"NAME=a #b\"  # c"), Right(Some("--env=NAME=a #b")))
    assertEquals(argument("--env=\"A=x\\\"y\\\\z\\$w\""), Right(Some("--env=A=x\"y\\z$w")))
    assertEquals(argument("--env=\"\""), Right(Some("--env=")))
    assert(argument("--env=\"A=\\n\"").swap.exists(_.contains("escapes")), argument("--env=\"A=\\n\"").toString)
    assert(argument("--env=\"A=\\").swap.exists(_.contains("escapes")))
    // Outside quotes every backslash is literal, so a Windows path needs no quotes.
    assertEquals(argument("--claude-plugin-dir=C:\\mods\\band"), Right(Some("--claude-plugin-dir=C:\\mods\\band")))
    assert(argument("--env=NAME=\"a b\"").swap.exists(_.contains("unquoted value")))
    // The KO_CLAUDE_STATUSLINE_FORMAT line as doc/agent/claude-code.md spells it. To the file, a
    // status-line placeholder is a literal `${...}`, not a variable that the launcher expands.
    assertEquals(
      argument(
        "--env=\"KO_CLAUDE_STATUSLINE_FORMAT=\\${model.display_name} \\${effort.level} · context " +
          "\\${context_window.used_percentage.getOrElse(0)}%\"",
      ),
      Right(Some(
        "--env=KO_CLAUDE_STATUSLINE_FORMAT=${model.display_name} ${effort.level} · context " +
          "${context_window.used_percentage.getOrElse(0)}%",
      )),
    )
    assert(argument("--env=\"A=a\" b").swap.exists(_.contains("follows the closing")))
    assert(argument("--env=\"A=a").swap.exists(_.contains("has no closing")))

  test("${NAME} expands once from the launcher's environment, quoted or not; a stray $ fails"):
    val env = Map("MEM" -> "8g", "名前" -> "v", "DIR" -> "x", "V" -> "${MEM}#\"\\", "EMPTY" -> "")
    assertEquals(argument("--memory=${MEM}", env), Right(Some("--memory=8g")))
    assertEquals(argument("--memory=\"${MEM}\"", env), Right(Some("--memory=8g")))
    assertEquals(argument("--env=A=${名前}", env), Right(Some("--env=A=v")))
    assertEquals(argument("--env=\"A=\\${MEM}\"", env), Right(Some("--env=A=${MEM}")))
    assertEquals(argument("--env=P=C:\\${DIR}", env), Right(Some("--env=P=C:\\x")))
    // The parser inserts a variable's value as it is: no second expansion, comment, quote or escape inside it.
    assertEquals(argument("--env=A=${V}", env), Right(Some("--env=A=${MEM}#\"\\")))
    assertEquals(argument("--env=\"A=${V}\"", env), Right(Some("--env=A=${MEM}#\"\\")))
    assertEquals(argument("--memory=${MISSING}", env), Left("${MISSING} is not set in the launcher's environment"))
    assertEquals(argument("--memory=\"${MISSING}\"", env), Left("${MISSING} is not set in the launcher's environment"))
    // A defined, empty variable leaves the value empty, which returns the option to its default.
    assertEquals(argument("--memory=${EMPTY}", env), Right(Some("--memory=")))
    assertEquals(fileOptions("--memory=${EMPTY}", env).map(_.memory), Right(Some("")))
    assertEquals(fileOptions("--memory=${EMPTY}", env).flatMap(merge(_, NoOptions)).map(_._1.memory), Right(None))
    Vector("--env=A=$MEM", "--env=\"A=$MEM\"", "--env=A=$", "--env=A=${MEM", "--env=\"A=${MEM\"", "--env=A=${}")
      .foreach: line =>
        assert(argument(line, env).isLeft, line)
    assert(argument("--env=A=$MEM", env).swap.exists(_.contains("\\$ in a quoted value")))
    assert(argument("--env=A=${MEM", env).swap.exists(_.contains("has no closing }")))
    // `#` starts a comment inside ${ too, outside quotes.
    assert(argument("--env=A=${X#}", Map("X#" -> "1")).swap.exists(_.contains("has no closing }")))
    // Option names are not expanded.
    assertEquals(argument("--${MEM}=1", env), Right(Some("--${MEM}=1")))

  test("each refusal names the file and its line"):
    assertEquals(
      OptionsFile.options(Array[Byte]('#', '\n', 0xc3.toByte, 0x28), Shown, Map.empty.get),
      Left(s"error: $Shown:2: the line is not UTF-8 text; save the file as UTF-8"),
    )
    assertEquals(
      fileOptions("# options\n\n--env=\"A=a"),
      Left(s"error: $Shown:3: the quoted value has no closing \"; end the value with \""),
    )
    assertEquals(
      fileOptions("claude"),
      Left(s"error: $Shown:1: claude is not an option; give a command on the command line"),
    )
    assertEquals(
      fileOptions("--memory=8g\n--"),
      Left(s"error: $Shown:2: -- ends the options on the command line; this file holds only options"),
    )
    Vector("--help", "--reset", "--egress-check=pypi.org", "--egress-check pypi.org").foreach: action =>
      val name = action.takeWhile(ch => ch != '=' && ch != ' ')
      assertEquals(
        fileOptions(action),
        Left(s"error: $Shown:1: $name is a management action; give it on the command line"),
      )
    assertEquals(
      fileOptions("--frobnicate"),
      Left(s"error: $Shown:1: unknown option --frobnicate\nRun --help for the launcher actions."),
    )
    assertEquals(
      fileOptions("--no-options-file"),
      Left(s"error: $Shown:1: --no-options-file belongs on the command line, where it skips this file"),
    )
    assertEquals(fileOptions("--memory=1g\n# again\n--memory=2g"), Left(s"error: $Shown:3: --memory is given twice"))
    assertEquals(
      fileOptions("--nesting=on"),
      Left(s"error: $Shown:1: --nesting=on; the value is one of none (default), user-namespace or same-uid"),
    )
    assertEquals(
      fileOptions("--env=X\n--egress-cred=X@a.example").flatMap(merge(_, NoOptions)),
      Left("error: --env X and --egress-cred=X@a.example:Authorization; pass X to one of them"),
    )
    // No refusal shows the value of a variable that the file expands in the name's place.
    val secret = "ghp_" + "s3cret" * 6
    for option <- Vector("--egress-preset-cred=", "--egress-preset-cred "); value <- Vector(secret, s"--$secret") do
      val expanded = fileOptions(s"$option$${GH_TOKEN}@github", Map("GH_TOKEN" -> value))
      assert(expanded.isLeft && expanded.swap.forall(!_.contains("s3cret")), expanded)
    // A preset credential's name conflicts with the same name in another option, across the file and the command line.
    assertEquals(
      fileOptions("--egress-preset-cred=GH_TOKEN@github").flatMap(merge(_, commandLine("--env=GH_TOKEN"))),
      Left("error: --env GH_TOKEN and --egress-preset-cred=GH_TOKEN@github; pass GH_TOKEN to one of them"),
    )
    assertEquals(
      fileOptions("--egress-cred=GH_TOKEN@api.github.com")
        .flatMap(merge(_, commandLine("--egress-preset-cred=GH_TOKEN@github"))),
      Left(
        "error: --egress-cred=GH_TOKEN@api.github.com:Authorization and --egress-preset-cred=GH_TOKEN@github; pass " +
          "GH_TOKEN to one of them",
      ),
    )
    // A last line without a newline, and lines that end in CRLF, are read like any other.
    assertEquals(file("--memory=8g\r\n--nesting=same-uid").nesting, Some("same-uid"))

  test("--no-options-file skips the file for a launch or an action; after the command it is the command's"):
    assertEquals(commandLine("--no-options-file", "claude").noOptionsFile, true)
    assertEquals(commandLine("--no-options-file", "--reset").action, Some(("--reset", Nil)))
    assertEquals(commandLine("claude", "--no-options-file").command, List("claude", "--no-options-file"))
    assertEquals(commandLine("--", "--no-options-file").command, List("--no-options-file"))
    assertEquals(commandLine("claude", "--no-options-file").noOptionsFile, false)
    assert(parseArguments(List("--no-options-file", "--no-options-file")).swap.exists(_.contains("twice")))
    assert(parseArguments(List("--no-options-file=yes")).swap.exists(_.contains("takes no value")))
    val unread = OptionsFile.Loaded(Path.of("/unread"), file("--memory=8g"))
    def read: Either[String, Option[OptionsFile.Loaded]] = throw AssertionError("the options file was read")
    Vector(commandLine("--no-options-file", "claude"), commandLine("--no-options-file", "--reset")).foreach: skipping =>
      val options = OptionsFile.inForce(skipping, FileOptionNames.toSet)(read).fold(fail(_), identity)
      assertEquals((options.parsed.memory, options.supplied, options.file), (None, Vector.empty, None))
    val options = OptionsFile.inForce(commandLine("claude", "--no-options-file"), FileOptionNames.toSet)(
      Right(Some(unread)),
    ).fold(fail(_), identity)
    assertEquals(options.parsed.memory, Some("8g"))
    assertEquals(OptionsFile.inForce(NoOptions, Set.empty)(Left("error: unreadable")), Left("error: unreadable"))

  test("the file is under the configuration root of each OS, absolute and canonical, and never inside the workspace"):
    val base = Files.createTempDirectory("options-file").toRealPath()
    for os <- Vector(Os.Linux, Os.Mac) do
      assertEquals(
        OptionsFile.pathOf(os, Map("XDG_CONFIG_HOME" -> base.toString, "HOME" -> "/elsewhere").get),
        Right(base.resolve("ko-agent-sandbox/options")),
      )
      assertEquals(
        OptionsFile.pathOf(os, Map("XDG_CONFIG_HOME" -> "", "HOME" -> base.toString).get),
        Right(base.resolve(".config/ko-agent-sandbox/options")),
      )
    assertEquals(
      OptionsFile.pathOf(Os.Windows, Map("APPDATA" -> base.toString, "XDG_CONFIG_HOME" -> "/elsewhere").get),
      Right(base.resolve("ko-agent-sandbox").resolve("options")),
    )
    val relative = OptionsFile.pathOf(Os.Linux, Map("XDG_CONFIG_HOME" -> "config").get)
    assert(
      relative.swap.exists(reason => reason.contains("not an absolute path") && reason.contains("options file")),
      relative.toString,
    )
    assert(OptionsFile.pathOf(Os.Windows, Map("APPDATA" -> "config").get).isLeft)
    assertEquals(
      OptionsFile.pathOf(Os.Linux, Map.empty[String, String].get),
      Left("error: HOME is not set; set it to an absolute directory, then run the launcher again"),
    )

    val workspace = Files.createDirectories(base.resolve("workspace"))
    val outside = Files.createDirectories(base.resolve("config/ko-agent-sandbox")).resolve("options")
    assertEquals(OptionsFile.refusal(Os.Linux, outside, workspace), None)
    val inside = workspace.resolve(".config/ko-agent-sandbox/options")
    assert(OptionsFile.refusal(Os.Linux, inside, workspace).exists(_.contains("inside the workspace root")))
    // A configuration root linked into the workspace counts as inside the workspace, because pathOf
    // resolves the link.
    val linkTarget = Files.createDirectories(workspace.resolve("cfg"))
    val linked = Files.createSymbolicLink(base.resolve("linked-config"), linkTarget)
    val resolved = OptionsFile.pathOf(Os.Linux, Map("XDG_CONFIG_HOME" -> linked.toString).get).fold(fail(_), identity)
    assertEquals(resolved, workspace.resolve("cfg/ko-agent-sandbox/options"))
    // The load refuses such a root once there is a file to read; with no file, nothing chooses a grant.
    val linkedConfig = Map("XDG_CONFIG_HOME" -> linked.toString).get
    assertEquals(OptionsFile.load(Os.Linux, workspace, linkedConfig), Right(None))
    // A confirmed login's line creates no file there either.
    OptionsFile.allow(
      Os.Linux, workspace, linkedConfig, "claude", "claude:email=a@example.com",
    ) match
      case OptionsFile.Added.ByHand(_, why) => assert(why.contains("inside the workspace root"), why)
      case other                            => fail(other.toString)
    assert(!Files.exists(resolved))
    Files.createDirectories(resolved.getParent)
    Files.writeString(resolved, "--nesting=same-uid\n")
    assert(OptionsFile.load(Os.Linux, workspace, linkedConfig).swap.exists(_.contains("inside the workspace root")))

    // An absent file supplies nothing, a present file is parsed, and a file that cannot be read fails.
    val config = Map("XDG_CONFIG_HOME" -> base.resolve("config").toString).get
    assertEquals(OptionsFile.load(Os.Linux, workspace, config), Right(None))
    Files.writeString(outside, "--memory=8g\n")
    assertEquals(OptionsFile.load(Os.Linux, workspace, config).map(_.map(_.options.memory)), Right(Some(Some("8g"))))
    Files.delete(outside)
    Files.createDirectories(outside)
    // A directory in the file's place gets the step for a directory; every read refusal offers to skip the file.
    val directory = OptionsFile.load(Os.Linux, workspace, config).swap.getOrElse(fail("a directory must fail"))
    assert(directory.contains("cannot read") && directory.contains("Move the directory away"), directory)
    assert(directory.endsWith("or launch with --no-options-file before the command to skip the file."), directory)

  test("every option the file holds has a value that returns it to its default for one launch"):
    val everything =
      """--workspace=read-only,fuse
        |--egress=deny-all
        |--clipboard=paste
        |--audio=mic
        |--nesting=same-uid
        |--session-start=immediate
        |--env-aws-cred=team
        |--run-on-host=sbt
        |--egress-preset=aws
        |--persistent-volume=shared
        |--memory=8g
        |--image=sandbox:mine
        |--proxy-image=proxy:mine
        |--env=A=1
        |--egress-cred=X@a.example
        |--egress-preset-cred=GH_TOKEN@github
        |--egress-login claude:no-broker
        |--claude-plugin-dir=/mods/band
        |--cache-overlay=coursier""".stripMargin
    val defaults = Vector(
      "--workspace=live,bpf,no-unix-socket", "--egress=deny-unless-allowed", "--clipboard=off", "--audio=off",
      "--nesting=none", "--session-start=pause", "--env-aws-cred=", "--run-on-host=", "--egress-preset=",
      "--persistent-volume=", "--memory=", "--image=", "--proxy-image=", "--env=", "--egress-cred=",
      "--egress-preset-cred=", "--egress-login=", "--claude-plugin-dir=", "--cache-overlay=",
    )
    // Each option the file can hold has its default value here.
    assertEquals(defaults.map(_.takeWhile(_ != '=')).toSet, FileOptionNames.toSet)
    val (reset, supplied) = merged(everything, defaults*).fold(fail(_), identity)
    assertEquals(supplied, Vector.empty)
    assertEquals(
      (reset.workspaceMode, reset.egressProfile, reset.clipboardMode, reset.mic, reset.nestingMode),
      ("live", "deny-unless-allowed", "off", false, "none"),
    )
    assertEquals(reset.sessionStartMode, "pause")
    assertEquals(reset.workspaceSettings, WorkspaceSettings.Default)
    // The socket setting has its own default value, so the file's unix-socket is undone for one launch too.
    assertEquals(inForce("--workspace=unix-socket", "--workspace=no-unix-socket").workspaceSettings.unixSocket, false)
    assertEquals(
      (reset.awsCredential, reset.runOnHost, reset.persistentVolume, reset.memory),
      (None, None, None, None),
    )
    assertEquals((reset.image, reset.proxyImage), (None, None))
    assertEquals(
      (reset.env, reset.credentialBindings, reset.claudePlugins, reset.presets, reset.cacheOverlays),
      (Vector.empty, Vector.empty, Vector.empty, Vector.empty, Vector.empty),
    )
    assertEquals((reset.presetCredentials, reset.loginSettings), (Vector.empty, Vector.empty))
    // --env-aws-cred without a value still reads AWS_PROFILE.
    assertEquals(inForce("--env-aws-cred=team", "--env-aws-cred").awsCredential, Some(AwsCredential.Request(None)))
    // A repeatable option's empty value drops the file's entries; the entries after the empty value
    // still add.
    assertEquals(inForce("--env=A\n--env=B", "--env=", "--env=FOO").env, Vector(EnvForward("FOO", None)))
    // An option with fixed values still refuses an empty value, which an unset variable in a script produces.
    Vector("--workspace", "--egress", "--clipboard", "--audio", "--nesting", "--session-start").foreach: option =>
      assert(parseArguments(List(s"$option=")).isLeft, option)
      assert(fileOptions(s"$option=").swap.exists(_.startsWith(s"error: $Shown:1: ")), option)

  test("the command line's options replace the file's, repeatable ones merged by name or directory"):
    assertEquals(inForce("--memory=8g", "--memory=4g").memory, Some("4g"))
    assertEquals(inForce("--memory=8g", "claude").memory, Some("8g"))
    assertEquals(inForce("--run-on-host=sbt,mill", "--run-on-host=gradle").runOnHost, Some(Vector("gradle")))
    assertEquals(
      inForce("--env=A=1\n--env=B=2", "--env=B=3").env,
      Vector(EnvForward("A", Some("1")), EnvForward("B", Some("3"))),
    )
    assertEquals(
      inForce("--egress-cred=X@a.example\n--egress-cred=Y@a.example", "--egress-cred=X@b.example")
        .credentialBindings.map(_.spelled),
      Vector("Y@a.example:Authorization", "X@b.example:Authorization"),
    )
    assertEquals(
      inForce("--claude-plugin-dir=/a\n--claude-plugin-dir=/b", "--claude-plugin-dir=/b", "--claude-plugin-dir=/c")
        .claudePlugins,
      Vector("/a", "/b", "/c"),
    )
    // The command line's --egress-preset adds to the file's names; its empty value drops them.
    val filePresets = "--egress-preset=anthropic,openai"
    assertEquals(
      inForce(filePresets, "--egress-preset=google").presets,
      Vector("anthropic", "openai", "google"),
    )
    assertEquals(inForce(filePresets, "--egress-preset=openai").presets, Vector("anthropic", "openai"))
    assertEquals(
      inForce(filePresets, "--egress-preset=", "--egress-preset=google").presets,
      Vector("google"),
    )
    // The checks across options run on the merged set, whichever source each option comes from.
    assertEquals(
      merged("--env=X", "--egress-cred=X@a.example").map(_._1),
      Left("error: --env X and --egress-cred=X@a.example:Authorization; pass X to one of them"),
    )
    assert(merged("--env=X\n--egress-cred=X@a.example", "--env=").isRight)
    assert(merged("--env-aws-cred", "--env=AWS_SESSION_TOKEN").swap.exists(_.contains("forwards AWS_SESSION_TOKEN")))
    // The action, the command and --no-options-file come only from the command line.
    assertEquals(inForce("--memory=8g", "--reset", "x").action, Some(("--reset", List("x"))))

  test("--egress-login allows several accounts; the command line's replace the login's in the file, or drop all"):
    def refused(args: String*) = parseArguments(args.toList).swap.toOption.getOrElse(fail(s"accepted $args"))
    assertEquals(inForce("--egress-login=claude:no-broker").loginSettings,
      Vector("claude" -> agentsandbox.egress.LoginSetting.NoBroker))
    assertEquals(inForce("--egress-login=claude:no-broker", "--egress-login=").loginSettings, Vector.empty)
    assertEquals(inForce("", "--egress-login=claude:no-broker").loginSelection.spelled, "claude:no-broker")
    assertEquals(
      refused("--egress-login=claude:no-broker", "--egress-login=claude:no-broker"),
      "error: --egress-login claude:no-broker; claude:no-broker is given twice",
    )
    assertEquals(
      refused("--egress-login=pi:no-broker"),
      "error: --egress-login pi:no-broker; 'pi' names no login of the catalog; the logins are claude, codex, " +
        "opencode",
    )
    assertEquals(
      refused("--egress-login=claude:me@example.com"),
      "error: --egress-login claude:me@example.com; 'me@example.com' is not a setting of a login; " +
        "the form is <login>:email=<email>|user=<id>|no-broker",
    )
    assertEquals(
      refused("--egress-login=opencode:user=user-1"),
      "error: --egress-login opencode:user=user-1; the opencode login accepts no user=; give it as " +
        "email=<email>",
    )
    // An allowed account and no-broker replace each other per login, whichever source gives which.
    val file = "--egress-login=claude:email=me@example.com\n--egress-login codex:no-broker"
    assertEquals(
      inForce(file, "--egress-login=claude:no-broker", "--egress-login=codex:user=user-1")
        .loginSettings.map((name, setting) => s"$name:${setting.spelled}").toSet,
      Set("claude:no-broker", "codex:user=user-1"),
    )
    assertEquals(inForce(file).loginSelection.spelled, "claude:email=me@example.com codex:no-broker")
    // The options file allows several accounts, and one on the command line limits the launch to it.
    val several = s"$file\n--egress-login claude:email=other@example.com"
    assertEquals(
      inForce(several).loginSelection.spelled,
      "claude:email=me@example.com codex:no-broker claude:email=other@example.com",
    )
    assertEquals(
      inForce(several, "--egress-login=claude:email=other@example.com").loginSelection.spelled,
      "codex:no-broker claude:email=other@example.com",
    )
    assertEquals(
      fileOptions(s"$file\n--egress-login claude:no-broker").swap.toOption.map(_.split("; ", 2)(1)),
      Some("the login claude has both no-broker and an allowed account; give one of the two"),
    )
    assertEquals(
      refused("--egress-login", "claude"),
      "error: --egress-login claude; 'claude' is not <login>:email=<email>|user=<id>|no-broker",
    )
    assertEquals(commandLine("--reset-login=claude").action, Some(("--reset-login", List("claude"))))

  test("--accept-any-login comes only from the command line, and starts a session without the host's grants"):
    assert(fileOptions("--accept-any-login").swap.exists(_.contains("--accept-any-login belongs on the command line")))
    assert(parseArguments(List("--accept-any-login=claude")).swap.exists(_.contains("takes no value")))
    assert(parseArguments(List("--accept-any-login", "--accept-any-login")).swap.exists(_.contains("given twice")))
    val text = "--workspace=live\n--run-on-host=sbt\n--env X=1\n--egress-cred=K@a.example\n--clipboard=paste\n" +
      "--egress-login codex:email=me@example.com\n--persistent-volume=shared"
    val read = restrictedTo(file(text), AcceptAnyLoginReads)
    val parsed = merge(read, commandLine("--accept-any-login", "claude")).fold(fail(_), _._1)
    assertEquals(parsed.command, List("claude"))
    assertEquals(parsed.loginSelection.spelled, "any codex:email=me@example.com")
    assertEquals(parsed.workspaceSettings, WorkspaceSettings("read-only", "fuse", unixSocket = false))
    assertEquals((parsed.runOnHost, parsed.env, parsed.credentialBindings), (None, Vector.empty, Vector.empty))
    assertEquals((parsed.clipboardMode, parsed.persistentVolume), ("off", Some("shared")))
    assertEquals(
      givenOptions(commandLine("--accept-any-login", "--env=X")).filterNot(AcceptAnyLoginReads), Vector("--env"),
    )

  /** `allow` on an options file that holds `before`, or on none, and the file's text afterwards. */
  private def allowing(before: Option[String], setting: String): (OptionsFile.Added, Option[String]) =
    val root = Files.createTempDirectory("allow").toRealPath()
    val path = root.resolve("config/ko-agent-sandbox/options")
    before.foreach: text =>
      Files.createDirectories(path.getParent)
      Files.writeString(path, text)
    val env = Map("XDG_CONFIG_HOME" -> root.resolve("config").toString, "HOME" -> root.toString)
    val workspace = Files.createDirectories(root.resolve("workspace"))
    val added = OptionsFile.allow(
      Os.Linux, workspace, env.get, setting.takeWhile(_ != ':'), setting,
    )
    (added, Option.when(Files.exists(path))(Files.readString(path)))

  test("a confirmed login's setting is appended so that it reads back, with what the file had"):
    assume(!scala.util.Properties.isWin)
    val setting = "claude:email=a#$\\\"b@example.com"
    Vector(None, Some(""), Some("--memory=8g # mine"), Some("--memory=8g\n")).foreach: before =>
      val (added, text) = allowing(before, setting)
      assert(added.isInstanceOf[OptionsFile.Added.Allowed], added.toString)
      val after = text.getOrElse(fail("no file"))
      assert(after.startsWith(before.getOrElse("")), after)
      assertEquals(file(after).loginSelection.spelled, setting)
      assertEquals(file(after).memory, before.filter(_.nonEmpty).map(_ => "8g"))

  test("a file that already allows the confirmed account stays as it is, and counts as allowing it"):
    assume(!scala.util.Properties.isWin)
    val before = "--egress-login claude:email=a@example.com # mine"
    val (added, text) = allowing(Some(before), "claude:email=a@example.com")
    assert(added.isInstanceOf[OptionsFile.Added.Allowed], added.toString)
    assertEquals(text, Some(before))

  test("a file that names the login, or that a launch would refuse, stays as it is, and the user gets the line to add"):
    assume(!scala.util.Properties.isWin)
    val line = "--egress-login \"claude:email=a@example.com\""
    Vector(
      "--egress-login claude:no-broker\n" -> "options has --egress-login claude:no-broker",
      "--unknown\n" -> "unknown option",
    )
      .foreach: (before, reason) =>
        val (added, text) = allowing(Some(before), "claude:email=a@example.com")
        assertEquals(text, Some(before))
        added match
          case OptionsFile.Added.ByHand(`line`, why) => assert(why.contains(reason), why)
          case other                                    => fail(other.toString)

  test("a second account for one login joins the first one's line, under the mode that the file had"):
    assume(!scala.util.Properties.isWin)
    val root = Files.createTempDirectory("allow").toRealPath()
    val path = root.resolve("config/ko-agent-sandbox/options")
    Files.createDirectories(path.getParent)
    Files.writeString(path, "--memory=8g\n")
    Files.setPosixFilePermissions(path, java.nio.file.attribute.PosixFilePermissions.fromString("rw-r--r--"))
    val env = Map("XDG_CONFIG_HOME" -> root.resolve("config").toString, "HOME" -> root.toString)
    val workspace = Files.createDirectories(root.resolve("workspace"))
    val outcomes = Vector("a@example.com", "b@example.com").map: email =>
      OptionsFile.allow(Os.Linux, workspace, env.get, "claude", s"claude:email=$email")
    assertEquals(outcomes.map(_.isInstanceOf[OptionsFile.Added.Allowed]), Vector(true, true))
    assertEquals(
      file(Files.readString(path)).loginSelection.spelled, "claude:email=a@example.com claude:email=b@example.com",
    )
    assertEquals(
      java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(path)), "rw-r--r--",
    )

  test("what the launcher says of a file that it left as it is stays true when the file allows the account by its ID"):
    assume(!scala.util.Properties.isWin)
    val (added, text) = allowing(Some("--egress-login claude:user=user-1\n"), "claude:email=a@example.com")
    assertEquals(text, Some("--egress-login claude:user=user-1\n"))
    val skipped = OptionsFile.Added.ByHand("--egress-login \"claude:email=a@example.com\"", "this launch skipped it")
    Vector(added -> "options has --egress-login claude:user=user-1", skipped -> "this launch skipped it").foreach:
      (outcome, reason) =>
        val lines = LaunchMessages.storedLoginLines("claude", outcome, Os.Linux)
        assert(lines.head.startsWith("the claude login is stored") && lines.head.endsWith(reason), lines.toString)
        assert(lines(1).startsWith("unless the file already allows this account"), lines.toString)
        assertEquals(lines(2), "  --egress-login \"claude:email=a@example.com\"")
        assert(!lines.exists(_.contains("refuse")), lines.toString)

  test("launchers that add different logins at once keep every line, and one whose wait times out says why"):
    val (os, variable) = if scala.util.Properties.isWin then (Os.Windows, "APPDATA") else (Os.Linux, "XDG_CONFIG_HOME")
    val root = Files.createTempDirectory("allow").toRealPath()
    val path = root.resolve("config/ko-agent-sandbox/options")
    val env = Map(variable -> root.resolve("config").toString)
    val workspace = Files.createDirectories(root.resolve("workspace"))
    def allow(login: String, bound: java.time.Duration) =
      OptionsFile.allow(os, workspace, env.get, login, s"$login:email=a@example.com", bound)
    val logins = Vector("claude", "codex", "opencode")
    (1 to 20).foreach: _ =>
      Files.deleteIfExists(path)
      val start = java.util.concurrent.CountDownLatch(1)
      val outcomes = java.util.concurrent.ConcurrentHashMap[String, OptionsFile.Added]()
      val launchers = logins.map: login =>
        Thread.startVirtualThread: () =>
          start.await()
          outcomes.put(login, allow(login, java.time.Duration.ofSeconds(20)))
      start.countDown()
      launchers.foreach(_.join())
      logins.foreach(login => assertEquals(outcomes.get(login), OptionsFile.Added.Allowed(path)))
      assertEquals(file(Files.readString(path)).loginSettings.map(_(0)).sorted, logins)
      assert(!Files.exists(FileHelper.lockBeside(path)))
    val before = Files.readString(path)
    Files.createFile(FileHelper.lockBeside(path))
    allow("claude", java.time.Duration.ofMillis(50)) match
      case OptionsFile.Added.ByHand(_, why) =>
        val lock = OptionsFile.shown(FileHelper.lockBeside(path), os)
        assert(why.endsWith(s"$lock, which you can then delete"), why)
      case other                            => fail(other.toString)
    assertEquals(Files.readString(path), before)
    assert(Files.exists(FileHelper.lockBeside(path)), "another launcher's lock is not this one's to remove")

  test("--workspace merges by part: the command line's parts replace the file's, and a conflict is refused"):
    def settings(file: String, args: String*) = inForce(file, args*).workspaceSettings
    assertEquals(settings("--workspace=fuse", "--workspace=read-only"), WorkspaceSettings("read-only", "fuse", false))
    // Within one source, several --workspace options join, as their values joined with commas would.
    assertEquals(
      settings("--workspace=read-only\n--workspace=fuse", "--workspace=live", "--workspace=no-unix-socket"),
      WorkspaceSettings("live", "fuse", false),
    )
    assert(fileOptions("--workspace=unix-socket\n--workspace=fuse").swap.exists(_.contains(":2: --workspace=fuse,")))
    assertEquals(
      settings("--workspace=read-only,fuse", "--workspace=bpf"),
      WorkspaceSettings("read-only", "bpf", false),
    )
    assertEquals(settings("--workspace=fuse", "claude"), WorkspaceSettings("live", "fuse", false))
    assertEquals(
      settings("--workspace=unix-socket", "--workspace=read-only"),
      WorkspaceSettings("read-only", "bpf", true),
    )
    // The startup line credits the file with the parts it supplied that the command line left in force.
    def supplied(file: String, args: String*) = merged(file, args*).fold(fail(_), _._2)
    val fuseFromFile = Vector(FileSupplied("--workspace", Some("fuse")))
    assertEquals(supplied("--workspace=read-only,fuse", "--workspace=live"), fuseFromFile)
    assertEquals(supplied("--workspace=fuse", "--workspace=bpf"), Vector.empty)
    assertEquals(supplied("--workspace=fuse", "claude"), fuseFromFile)
    // The FUSE backend cannot honor unix-socket, whichever source states each part. The refusal names both sources.
    assertEquals(
      merged("--workspace=bpf,unix-socket", "--workspace=fuse").map(_._1),
      Left(
        "error: the options file's --workspace=bpf,unix-socket and the command line's --workspace=fuse merge to " +
          "live,fuse,unix-socket; unix-socket needs the BPF backend, because the FUSE backend cannot allow Unix " +
          "sockets in the workspace; give --workspace the bpf backend or the no-unix-socket setting",
      ),
    )
    assert(merged("--workspace=fuse", "--workspace=unix-socket").isLeft)
    // The BPF backend's refusal names a remedy that the merge then accepts, the file's unix-socket included.
    val nested = settings("--workspace=unix-socket", "claude")
    val remedy =
      "--workspace=[a-z-]+(,[a-z-]+)*".r.findFirstIn(KoAgentBpf.fuseRemedy(nested)).getOrElse(fail("no remedy"))
    assertEquals(settings("--workspace=unix-socket", remedy).spelled, "live,fuse")
    // The remedy replaces the command line's --workspace, so it states the socket setting even where the command line
    // turned the file's unix-socket off: left out, the file's setting would return.
    val overridden = settings("--workspace=unix-socket", "--workspace=bpf,no-unix-socket", "claude")
    val replacing = "--workspace=[a-z-]+(,[a-z-]+)*".r.findFirstIn(KoAgentBpf.fuseRemedy(overridden))
      .getOrElse(fail("no remedy"))
    assertEquals(replacing, "--workspace=live,fuse,no-unix-socket,no-git-write")
    assertEquals(settings("--workspace=unix-socket", replacing).spelled, "live,fuse")
    assertEquals(settings("--workspace=bpf,unix-socket", "--workspace=fuse,no-unix-socket").spelled, "live,fuse")
    // The same for the file's git-write that the command line turned off.
    val withoutGit = settings("--workspace=git-write", "--workspace=no-git-write", "claude")
    val keeping = "--workspace=[a-z-]+(,[a-z-]+)*".r.findFirstIn(KoAgentBpf.fuseRemedy(withoutGit))
      .getOrElse(fail("no remedy"))
    assertEquals(settings("--workspace=git-write", keeping).spelled, "live,fuse")

  test("a workspace part and the egress profile each have a source: the command line, the file or the default"):
    val path = Some(Path.of("/home/me/.config/ko-agent-sandbox/options"))
    val (parsed, supplied) = merged("--workspace=fuse\n--egress=deny-all", "--workspace=live").fold(fail(_), identity)
    val options = OptionsInForce(parsed, supplied, path)
    assertEquals(options.workspacePartSource("live"), ValueSource.CommandLine)
    assertEquals(options.workspacePartSource("fuse"), ValueSource.OptionsFile)
    assertEquals(options.egressProfileSource, ValueSource.OptionsFile)
    // A command line that spells a default is still the command line's; a part or profile neither source names is
    // the default's.
    val (spelled, nothing) = merged("", "--egress=deny-unless-allowed", "--workspace=bpf").fold(fail(_), identity)
    val spelledOptions = OptionsInForce(spelled, nothing, None)
    assertEquals(spelledOptions.workspacePartSource("bpf"), ValueSource.CommandLine)
    assertEquals(spelledOptions.workspacePartSource("live"), ValueSource.Default)
    assertEquals(spelledOptions.egressProfileSource, ValueSource.CommandLine)
    val (defaults, none) = merged("").fold(fail(_), identity)
    assertEquals(OptionsInForce(defaults, none, None).workspacePartSource("live"), ValueSource.Default)
    assertEquals(OptionsInForce(defaults, none, None).egressProfileSource, ValueSource.Default)

  test("the file's options are printed once, each with the file's path, and an --env only by its name"):
    PosixPaths.assume()
    val (parsed, supplied) =
      merged("--memory=8g\n--env=SECRET=hunter2\n--nesting=same-uid\n--image=i", "--image=j").fold(fail(_), identity)
    val options = OptionsInForce(parsed, supplied, Some(Path.of("/home/me/.config/ko-agent-sandbox/options")))
    def lines(color: Boolean) =
      options.fileLines(Set("--nesting"), Os.Linux, color).map(_.replace("/home/me/.config", "~/.config"))
    assertEquals(lines(color = false), Vector(s"--memory=8g$FromFile", s"--env SECRET$FromFile"))
    // The value has the options file's shade, and the source, parentheses included, is gray.
    val (file, gray, off) = ("\u001b[38;5;135m", "\u001b[38;5;245m", "\u001b[0m")
    val source = s" $gray(from $Shown)$off"
    assertEquals(
      lines(color = true),
      Vector(s"--memory=${file}8g$off$source", s"--env ${file}SECRET$off$source"),
    )
    assert(!options.fileLines(os = Os.Linux, color = false).exists(_.contains("hunter2")))
    assertEquals(options.from("--nesting", Os.Linux, color = false).replace("/home/me/.config", "~/.config"), FromFile)
    assertEquals(options.from("--image", Os.Linux, color = false), "")
    // The egress line credits the file only with the file's own preset names.
    val (withPresets, presetsSupplied) =
      merged("--egress-preset=anthropic,openai", "--egress-preset=google").fold(fail(_), identity)
    def presetsFrom(selected: String*): String =
      OptionsInForce(withPresets, presetsSupplied, Some(Path.of("/home/me/.config/ko-agent-sandbox/options")))
        .presetsFrom(selected.toVector, Os.Linux, color = false).replace("/home/me/.config", "~/.config")
    assertEquals(presetsFrom("anthropic", "openai"), FromFile)
    assertEquals(presetsFrom("anthropic", "openai", "google"), s" (anthropic, openai from $Shown)")
    assertEquals(OptionsInForce(parsed, Vector.empty, None).fileLines(color = false), Vector.empty)
    assertEquals(
      LaunchMessages.sharedVolumeLine("team", FromFile, color = false),
      s"agent state: volume team, shared by --persistent-volume=team$FromFile",
    )
    assertEquals(
      LaunchMessages.sharedVolumeLine("team", color = false),
      "agent state: volume team, shared by --persistent-volume=team",
    )

  test("a launch shows the file's path in its first note, and every later note says options file"):
    val (parsed, supplied) =
      merged("--egress=deny-unless-allowed\n--egress-preset=openai\n--env=A\n--env=C", "--egress-preset=anthropic")
        .fold(fail(_), identity)
    val read = OptionsInForce(parsed, supplied, Some(Path.of("/f/options")))
    val options = read.forStartupLines
    val name = OptionsFile.shown(Path.of("/f/options"), Os.Linux)
    def printed(lines: String*): Vector[String] =
      val seen = Vector.newBuilder[String]
      val startupLines = OptionsFile.StartupLines(Some(name), seen += _)
      lines.foreach(startupLines.println)
      seen.result()
    def from(option: String) = options.from(option, Os.Linux, color = false)
    val catalog = agentsandbox.egress.LoginCatalog.Image
    def logins(settings: String, account: agentsandbox.egress.ReportedLogin) = LoginReports.bannerLines(
      Some(agentsandbox.egress.LoginReport(java.time.Instant.EPOCH, Map("claude" -> account))),
      agentsandbox.egress.LoginSelection.parse(settings, catalog).toOption.get, catalog.logins, Set("claude"),
      options.fileName(Os.Linux).get, color = false,
    )
    // The provider's names of an account stay as they are, also where one spells the note, its mark included.
    val project = s"p (from $name)"
    val stranger = agentsandbox.egress.ReportedLogin(
      Some("b@example.com"), projectName = Some(s"$project${OptionsFile.PathMark}"),
    )
    val lines = Vector(
      "workspace: ~/w (live)",
      s"egress: deny-unless-allowed${from("--egress")}; presets anthropic, openai" +
        options.presetsFrom(Vector("anthropic", "openai"), Os.Linux, color = false),
      LaunchMessages.envLine(Seq("A", "B", "C"), _ != "B", from("--env"), color = false),
    ) ++ logins("claude:email=a@example.com", stranger)
    assertEquals(
      printed(lines*),
      Vector(
        "workspace: ~/w (live)",
        s"egress: deny-unless-allowed (from $name); presets anthropic, openai (openai from options file)",
        "env: A (from options file), B, C (from options file)",
        "logins (allowed in options file):",
        s"  claude: refused, the store has b@example.com (project $project\\x00), but this launch allows a@example.com",
      ),
    )
    // An account that spells the path does not count as its first note.
    assertEquals(printed(s"project $name)", s"--memory=8g${from("--env")}").last, s"--memory=8g (from $name)")
    // Nor does a NUL that the user wrote into the file.
    val (marked, markedSupplied) = merged(s"--memory=8g${OptionsFile.PathMark}").fold(fail(_), identity)
    val markedOptions = OptionsInForce(marked, markedSupplied, Some(Path.of("/f/options"))).forStartupLines
    assertEquals(
      printed(markedOptions.fileLines(os = Os.Linux, color = false)*), Vector(s"--memory=8g\\x00 (from $name)"),
    )
    val volume = LaunchMessages.sharedVolumeLine(s"team${OptionsFile.PathMark}", from("--env"), color = false)
    assertEquals(
      printed(volume),
      Vector(s"agent state: volume team\\x00, shared by --persistent-volume=team\\x00 (from $name)"),
    )
    // --egress-effective and --egress-check print each option's line, with the path in the first.
    val actionLines = Vector.newBuilder[String]
    read.printFileLines(Os.Linux, actionLines += _)
    val notes = actionLines.result().map(line => line.drop(line.indexOf("(from ")).stripSuffix("\u001b[0m"))
    assertEquals(notes, s"(from $name)" +: Vector.fill(supplied.size - 1)("(from options file)"))
    // An action that prints one note, such as --reset, has the path in it.
    assertEquals(read.from("--env", Os.Linux, color = false), s" (from $name)")

  test("an action reads the file's options that configure it and ignores the rest"):
    val text =
      """--persistent-volume=shared
        |--egress=deny-all
        |--egress-preset=openai
        |--egress-cred=X@a.example
        |--proxy-image=proxy:mine
        |--memory=8g
        |--env=X""".stripMargin
    def read(used: Set[String], args: String*): OptionsInForce =
      OptionsFile.inForce(commandLine(args*), used)(Right(Some(OptionsFile.Loaded(Path.of("/f"), file(text)))))
        .fold(fail(_), identity)
    val reset = read(ResetReads, "--reset")
    assertEquals(read(ResetReads, "--reset-login=claude").parsed.persistentVolume, Some("shared"))
    assertEquals(reset.parsed.persistentVolume, Some("shared"))
    assertEquals(reset.supplied.map(_.option), Vector("--persistent-volume"))
    // The file's --env and --egress-cred of one name conflict only in an action that reads both options.
    val effective = read(EgressEffectiveReads, "--egress-effective")
    assertEquals(
      (effective.parsed.egress, effective.parsed.presets, effective.parsed.proxyImage),
      (Some("deny-all"), Vector("openai"), Some("proxy:mine")),
    )
    assertEquals(effective.parsed.credentialBindings.map(_.name), Vector("X"))
    assertEquals(
      (effective.parsed.memory, effective.parsed.env, effective.parsed.persistentVolume),
      (None, Vector.empty, None),
    )
    val check = read(EgressCheckReads, "--egress-check=pypi.org")
    assertEquals((check.parsed.egress, check.parsed.proxyImage), (Some("deny-all"), Some("proxy:mine")))
    assertEquals(check.parsed.credentialBindings, Vector.empty)
    assertEquals(check.supplied.map(_.option).toSet, Set("--egress", "--egress-preset", "--proxy-image"))
    // The command line's options replace the file's for an action too.
    assertEquals(
      read(EgressCheckReads, "--egress=deny-unless-selected", "--egress-check=x").parsed.egress,
      Some("deny-unless-selected"),
    )
