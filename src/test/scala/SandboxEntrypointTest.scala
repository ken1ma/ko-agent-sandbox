// Runs the image's ENTRYPOINT as the shell script that it is, and checks:
//
// - the confinement without which a session does not start;
// - what the entrypoint seeds into a persistent volume that is fresh, that predates an agent, or that
//   two sessions open at once;
// - the agents' instruction file that the entrypoint writes from the image's text and the session's section;
// - the trust entry that the entrypoint records for the workspace, which is the working directory, in
//   each agent's own file;
// - Claude Code's own updater, which the entrypoint turns off only under a WSL kernel, keeping its plugins' updates.

package agentsandbox.launcher

import java.nio.ByteBuffer
import java.nio.file.{Files, Path}
import java.nio.file.attribute.UserDefinedFileAttributeView
import scala.jdk.CollectionConverters.*

class SandboxEntrypointTest extends munit.FunSuite:

  private val script = Path.of("container/ko-agent-sandbox/ko-sandbox-entrypoint").toAbsolutePath
  private val sh = Path.of("/bin/sh")
  private lazy val gnuMv =
    try
      val process = ProcessBuilder("mv", "--version").redirectErrorStream(true).start()
      val output = String(process.getInputStream.readAllBytes())
      process.waitFor() == 0 && output.contains("GNU coreutils")
    catch case _: java.io.IOException => false
  private lazy val jq =
    try ProcessBuilder("jq", "--version").redirectErrorStream(true).start().waitFor() == 0
    catch case _: java.io.IOException => false

  /** Every directory that the suite makes lies under this one, which the suite deletes when it ends: in a session,
    * the suite's temporary directory is `/tmp`, which is RAM. */
  private lazy val suiteRoot: Path = Files.createTempDirectory("ko-sandbox-entrypoint")

  private def temporaryDirectory(name: String): Path = Files.createTempDirectory(suiteRoot, name)

  override def afterAll(): Unit = FileHelper.deleteRecursively(suiteRoot)

  private def fixture(): (Path, Path) =
    // `mv -T` is GNU coreutils' and `jq` is the image's: the script runs only in the Debian image,
    // and this suite runs only there too.
    assume(Files.isExecutable(sh) && gnuMv && jq, "runs the entrypoint under /bin/sh with GNU mv and jq")
    val root = temporaryDirectory("fixture")
    val seed = Files.createDirectories(root.resolve("seed"))
    Vector("claude", "codex", "antigravity", "kiro", "copilot", "opencode").foreach: agent =>
      Files.createDirectory(seed.resolve(agent))
      Files.writeString(seed.resolve(agent).resolve("seeded"), agent)
    Files.createSymbolicLink(seed.resolve("copilot").resolve("copilot-instructions.md"), script)
    // opencode's seed has depth: the link sits in a subdirectory.
    Files.createDirectory(seed.resolve("opencode").resolve("config"))
    Files.createSymbolicLink(seed.resolve("opencode").resolve("config").resolve("AGENTS.md"), script)
    val home = Files.createDirectories(root.resolve("home"))
    Files.createDirectory(home.resolve("persistent-volume"))
    (seed, home)

  /**
   * Starts the entrypoint with the fixture's seed and HOME; the command that the entrypoint execs
   * prints its arguments. `/proc` is the healthy, confined fixture, and the nesting mode is `none`,
   * unless a test gives its own. The host that this suite runs on therefore never decides
   * whether a warning prints or the session starts.
   */
  private def start(
    seed: Path,
    home: Path,
    proc: Path = healthyProc(),
    path: Option[Path] = None,
    // The workspace root, where the launcher starts the session (--workdir). The entrypoint reads the
    // workspace root from its working directory.
    workspace: Path = Workspace,
    // KO_AGENT_SANDBOX_NESTING as the launcher sets it; None for a container run by hand.
    nesting: Option[String] = Some("none"),
    // What the entrypoint's `unshare -U` probe finds. The probe is refused, as under the launcher's
    // profile, unless a test says that the container creates user namespaces.
    userNamespaces: Boolean = false,
    environment: Map[String, String] = Map.empty,
    // The command that the entrypoint execs, after the script's path.
    command: Vector[String] = Vector("sh", "-c", "printf '%s ' \"$0\" \"$@\"", "a", "b c"),
  ): Process =
    val builder = ProcessBuilder((Vector(sh.toString, script.toString) ++ command)*)
    builder.directory(workspace.toFile)
    builder.environment.put("KO_SANDBOX_VOLUME_SEED", seed.toString)
    builder.environment.put("HOME", home.toString)
    // The image's CLAUDE_CONFIG_DIR, ~/.claude, links into the volume.
    builder.environment.put("CLAUDE_CONFIG_DIR", home.resolve("persistent-volume").resolve("claude").toString)
    builder.environment.put("KO_SANDBOX_PROC", proc.toString)
    builder.environment.put("KO_SANDBOX_AGENT_DOCS", agentDocs(home, session = None).toString)
    nesting.fold(builder.environment.remove("KO_AGENT_SANDBOX_NESTING"))(
      builder.environment.put("KO_AGENT_SANDBOX_NESTING", _),
    )
    val entries = path.toVector :+ fakeUnshare(refused = !userNamespaces)
    builder.environment.put("PATH", entries.map(_.toString).mkString("", ":", ":" + System.getenv("PATH")))
    // A suite run inside a session inherits its color variable and, under --audio=mic, its microphone
    // variables, so this method removes them; a test gives its own.
    MicRelay.sandboxEnvironment().foreach((name, _) => builder.environment.remove(name))
    builder.environment.remove(AgentSandboxLauncher.ColorVariable)
    // A suite run inside a session under a WSL kernel inherits the variables that the entrypoint sets there,
    // and a session's user may have set the opt-outs that the entrypoint honours.
    Vector(
      "DISABLE_AUTOUPDATER",
      "FORCE_AUTOUPDATE_PLUGINS",
      "DISABLE_UPDATES",
      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    ).foreach(builder.environment.remove)
    environment.foreach(builder.environment.put(_, _))
    builder.redirectErrorStream(true)
    builder.start()

  /** `/proc/self/status` fields of a session with nesting `none`: a seccomp filter,
    * no-new-privileges and no capabilities. */
  private val ConfinedStatus = Map("Seccomp" -> "2", "NoNewPrivs" -> "1", "CapEff" -> "0000000000000000")

  /** A `/proc` in kB, as the kernel writes it, with the pressure and `version` files present or absent,
    * and `self/status` holding `status`'s fields between lines the entrypoint does not read. */
  private def proc(
    available: Long,
    total: Long = 16L << 20,
    swapUsed: Long = 0,
    pressure: Option[String] = None,
    status: Map[String, String] = ConfinedStatus,
    version: Option[String] = None,
  ): Path =
    val root = temporaryDirectory("proc")
    Files.createDirectory(root.resolve("self"))
    Files.writeString(
      root.resolve("self").resolve("status"),
      ("Name:\tsh" +: status.toVector.map((name, value) => s"$name:\t$value") :+ "Seccomp_filters:\t1")
        .mkString("", "\n", "\n"),
    )
    Files.writeString(
      root.resolve("meminfo"),
      s"""MemTotal:       $total kB
         |MemFree:        ${available / 2} kB
         |MemAvailable:   $available kB
         |SwapTotal:      ${4L << 20} kB
         |SwapFree:       ${(4L << 20) - swapUsed} kB
         |""".stripMargin,
    )
    pressure.foreach: line =>
      Files.createDirectory(root.resolve("pressure"))
      Files.writeString(
        root.resolve("pressure").resolve("memory"),
        line + "\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
      )
    version.foreach(line => Files.writeString(root.resolve("version"), line + "\n"))
    root

  /** The kernel of a WSL2 host, as it writes /proc/version. */
  private val WslKernel =
    "Linux version 6.18.58.1-microsoft-standard-WSL2 (root@6869314ecc53) (gcc (GCC) 13.2.0) #1 SMP"

  private def healthyProc(version: Option[String] = None): Path =
    proc(available = 8L << 20, pressure = Some("some avg10=0.00 avg60=0.00 avg300=0.00 total=0"), version = version)

  /** A `df` that answers with the given free kB, on a PATH entry to put before the real one. */
  private def fakeDf(availableKb: Long): Path =
    val dir = temporaryDirectory("bin")
    val df = dir.resolve("df")
    Files.writeString(
      df,
      s"#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted on'\n" +
        s"echo 'vda 100 1 $availableKb 1% /'\n",
    )
    df.toFile.setExecutable(true)
    dir

  /** An `unshare` that answers as the kernel does under the launcher's profile (refused) or under
    * podman's default (a user namespace created), on a PATH entry before the real one. The real
    * `unshare` would probe the host that this suite runs on, not the fixture's session. */
  private def fakeUnshare(refused: Boolean): Path =
    val dir = temporaryDirectory("unshare")
    val unshare = dir.resolve("unshare")
    Files.writeString(
      unshare,
      if refused then "#!/bin/sh\necho 'unshare: unshare failed: Operation not permitted' >&2\nexit 1\n"
      else "#!/bin/sh\nexit 0\n",
    )
    unshare.toFile.setExecutable(true)
    dir

  private def finish(process: Process): (Int, String) =
    val output = String(process.getInputStream.readAllBytes())
    (process.waitFor(), output)

  /** Like `finish`, but fails a test whose entrypoint still runs after 20s: a FIFO it opens blocks it. On that failure
    * the helper ends the blocked reader before the shell, since the reader outlives the shell. */
  private def finishWithin20s(process: Process): (Int, String) =
    val finished = process.waitFor(20, java.util.concurrent.TimeUnit.SECONDS)
    if !finished then
      val descendants = process.descendants().toList.asScala
      descendants.foreach(_.destroyForcibly())
      process.destroyForcibly()
      (process.toHandle +: descendants.toVector).foreach(_.onExit().get(10, java.util.concurrent.TimeUnit.SECONDS))
    assert(finished, "the entrypoint still runs after 20s")
    finish(process)

  private def mkfifo(path: Path): Unit =
    Files.createDirectories(path.getParent)
    assertEquals(ProcessBuilder("mkfifo", path.toString).start().waitFor(), 0)

  private def isFifo(path: Path): Boolean =
    val mode = Files.getAttribute(path, "unix:mode", java.nio.file.LinkOption.NOFOLLOW_LINKS).asInstanceOf[Int]
    (mode & 0xf000) == 0x1000

  private def run(seed: Path, home: Path, workspace: Path = Workspace): (Int, String) =
    finish(start(seed, home, workspace = workspace))

  /** The image's directory of agent instructions: its text, its link to the file under `linkedHome` that the
    * entrypoint writes, and the session's section where a launch mounts one. A container run by hand has none. */
  private def agentDocs(linkedHome: Path, session: Option[String]): Path =
    val dir = temporaryDirectory("docs")
    Files.writeString(dir.resolve("AGENTS-SANDBOX.md"), "# Sandbox environment\n\nThe image's text.\n")
    Files.createSymbolicLink(dir.resolve("AGENTS.md"), instructions(linkedHome))
    session.foreach(Files.writeString(dir.resolve("AGENTS-SESSION.md"), _))
    dir

  private def instructions(home: Path): Path = home.resolve(".local/state/ko-agent-sandbox/AGENTS.md")

  /** A workspace root with a name that every agent's file must quote: a space, and for Codex a
    * double quote and a backslash, the two characters that a TOML basic string escapes. */
  private lazy val Workspace: Path =
    Files.createDirectories(temporaryDirectory("workspace").resolve("my \"app\" \\ src"))

  /** Canonicalizes every JSON file that the suite reads with jq, after `filter`: keys sorted, no
    * whitespace. */
  private def parsed(file: Path, filter: String = "."): String =
    val process = ProcessBuilder("jq", "-c", "-S", filter, file.toString).redirectErrorStream(true).start()
    val output = String(process.getInputStream.readAllBytes()).trim
    assertEquals(process.waitFor(), 0, output)
    output

  private def trustFiles(home: Path): (Path, Path, Path, Path) =
    val volume = home.resolve("persistent-volume")
    (
      volume.resolve("claude/.claude.json"),
      volume.resolve("codex/config.toml"),
      volume.resolve("antigravity/antigravity-cli/settings.json"),
      volume.resolve("copilot/config.json"),
    )

  private def entries(volume: Path): Set[String] =
    FileHelper.directoryEntries(volume).map(_.getFileName.toString).toSet

  private def setUserAttribute(path: Path, name: String): Unit =
    val attributes = Files.getFileAttributeView(path, classOf[UserDefinedFileAttributeView])
    assume(attributes != null, "the test filesystem supports user-defined attributes")
    try attributes.write(name, ByteBuffer.wrap(Array[Byte](1)))
    catch
      case _: UnsupportedOperationException | _: java.io.IOException =>
        assume(false, "the test filesystem supports user-defined attributes")

  private def userAttributes(path: Path): Set[String] =
    val attributes = Files.getFileAttributeView(path, classOf[UserDefinedFileAttributeView])
    Option(attributes).fold(Set.empty[String])(_.list().asScala.toSet)

  test("a fresh volume receives every seed directory, and the command runs with its arguments intact"):
    val (seed, home) = fixture()
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    assertEquals(output, "a b c ")
    val volume = home.resolve("persistent-volume")
    assertEquals(entries(volume), Set("claude", "codex", "antigravity", "kiro", "copilot", "opencode"))
    assertEquals(Files.readString(volume.resolve("codex").resolve("seeded")), "codex")
    assert(Files.isSymbolicLink(volume.resolve("copilot").resolve("copilot-instructions.md")))
    assert(Files.isSymbolicLink(volume.resolve("opencode").resolve("config").resolve("AGENTS.md")))

  test("the agents' instruction file is the image's text, then the session's section where the launcher mounts one"):
    val (seed, home) = fixture()
    assertEquals(run(seed, home), (0, "a b c "))
    assertEquals(Files.readString(instructions(home)), "# Sandbox environment\n\nThe image's text.\n")
    // The launcher's section begins with one empty line (AgentSandboxLauncher, sessionDocFile). A second start in
    // the same home replaces the file.
    val docs = agentDocs(home, session = Some("\n# What this session may do\n\nThe launch's text.\n"))
    val started = start(seed, home, environment = Map("KO_SANDBOX_AGENT_DOCS" -> docs.toString))
    assertEquals(finish(started), (0, "a b c "))
    val assembled = "# Sandbox environment\n\nThe image's text.\n\n# What this session may do\n\nThe launch's text.\n"
    assertEquals(Files.readString(instructions(home)), assembled)
    // The file is the one that the image's link names: a launch that forwards another HOME (--env=HOME=...) still
    // writes where every agent's instruction file leads.
    val imageHome = temporaryDirectory("image-home")
    val linked = agentDocs(imageHome, session = Some("\n# What this session may do\n\nThe launch's text.\n"))
    val forwarded = start(seed, home, environment = Map("KO_SANDBOX_AGENT_DOCS" -> linked.toString))
    assertEquals(finish(forwarded), (0, "a b c "))
    assertEquals(Files.readString(linked.resolve("AGENTS.md")), assembled)

  test("an image without its instructions costs a warning, not the launch"):
    val (seed, home) = fixture()
    val empty = temporaryDirectory("no-docs")
    val (status, output) = finish(start(seed, home, environment = Map("KO_SANDBOX_AGENT_DOCS" -> empty.toString)))
    assertEquals(status, 0, output)
    assertEquals(
      output,
      s"warning: could not write the file that $empty/AGENTS.md links to; " +
        "the agents start without the sandbox's instructions\na b c ",
    )

  test("a volume from an older image gets only the directories it lacks; the rest is untouched"):
    val (seed, home) = fixture()
    val volume = home.resolve("persistent-volume")
    Files.createDirectory(volume.resolve("claude"))
    Files.writeString(volume.resolve("claude").resolve("seeded"), "login state")
    Files.createDirectory(volume.resolve("codex"))  // present but empty, so still the agent's
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    assertEquals(Files.readString(volume.resolve("claude").resolve("seeded")), "login state")
    // Only the workspace's trust entry is added to the agent's own directory.
    assertEquals(entries(volume.resolve("codex")), Set("config.toml"))
    assertEquals(Files.readString(volume.resolve("copilot").resolve("seeded")), "copilot")

  test("seed metadata does not escape into the cross-session volume"):
    val (seed, home) = fixture()
    val privateAttribute = "ko-agent-sandbox-private-label"
    setUserAttribute(seed.resolve("copilot"), privateAttribute)
    setUserAttribute(seed.resolve("copilot").resolve("seeded"), privateAttribute)
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    val copied = home.resolve("persistent-volume").resolve("copilot")
    assert(!userAttributes(copied).contains(privateAttribute))
    assert(!userAttributes(copied.resolve("seeded")).contains(privateAttribute))

  test("sessions seeding one volume at once all succeed, and leave one copy and no staging behind"):
    val (seed, home) = fixture()
    val volume = home.resolve("persistent-volume")
    // Two workspaces, so the launches also race on a shared volume's files, not only on the seed.
    val other = temporaryDirectory("other")
    val results =
      (1 to 20).toVector.map(i => start(seed, home, workspace = if i % 2 == 0 then other else Workspace)).map(finish)
    results.foreach((status, output) => assertEquals(status, 0, output))
    assertEquals(entries(volume), Set("claude", "codex", "antigravity", "kiro", "copilot", "opencode"))
    assertEquals(entries(volume.resolve("copilot")), Set("seeded", "copilot-instructions.md", "config.json"))
    // Every launch's entry survives the other launches' entries, once: no lost update, no second
    // list element, and one Codex table per workspace, because a second table would make the TOML
    // invalid.
    val (claude, codex, antigravity, copilot) = trustFiles(home)
    val quoted = "\"" + Workspace.toString.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    assertEquals(
      parsed(claude),
      s"""{"lspRecommendationDisabled":true,""" +
        s""""projects":{"$other":{"hasCompletedProjectOnboarding":true,"hasTrustDialogAccepted":true},""" +
        s"""$quoted:{"hasCompletedProjectOnboarding":true,"hasTrustDialogAccepted":true}}}""",
    )
    // The order of the tables and lists is the order of the launches under the lock, so the test compares each
    // sorted.
    val tables = Files.readString(codex).linesIterator.filter(_.startsWith("[projects.")).toVector
    assertEquals(tables.sorted, Vector(s"[projects.$quoted]", s"""[projects."$other"]""").sorted)
    assertEquals(parsed(antigravity, ".trustedWorkspaces |= sort"), s"""{"trustedWorkspaces":["$other",$quoted]}""")
    assertEquals(parsed(copilot, ".trustedFolders |= sort"), s"""{"trustedFolders":["$other",$quoted]}""")

  test("a home with no persistent-volume — a container run by hand, not a session — still runs the command"):
    val (seed, home) = fixture()
    Files.delete(home.resolve("persistent-volume"))
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    assertEquals(output, "a b c ")
    assert(!Files.exists(home.resolve("persistent-volume")))

  test("a session without its seccomp filter, no-new-privileges or exact capabilities does not start"):
    val (seed, home) = fixture()
    val sameUid = ConfinedStatus.updated("CapEff", "0000000000040000")
    val started = Vector(
      (ConfinedStatus, Some("none")),
      (ConfinedStatus, Some("user-namespace")),
      (sameUid, Some("same-uid")),
      // A container run by hand is not a session, whatever it runs with.
      (Map("Seccomp" -> "0", "NoNewPrivs" -> "0", "CapEff" -> "00000000a80425fb"), None),
    )
    started.foreach: (status, nesting) =>
      val (code, output) = finish(start(seed, home, proc(8L << 20, status = status), nesting = nesting))
      assertEquals((code, output), (0, "a b c "), s"$status under $nesting")
    val refused = Vector(
      (ConfinedStatus.updated("Seccomp", "0"), Some("none")),
      (ConfinedStatus - "Seccomp", Some("none")), // a kernel without seccomp
      (ConfinedStatus.updated("NoNewPrivs", "0"), Some("none")),
      (sameUid, Some("none")),
      (sameUid, Some("user-namespace")),
      (ConfinedStatus, Some("same-uid")),
      (ConfinedStatus, Some("other")),
    )
    refused.foreach: (status, nesting) =>
      val (seed, home) = fixture()
      val (code, output) = finish(start(seed, home, proc(8L << 20, status = status), nesting = nesting))
      assertEquals(code, 1, s"$status under $nesting: $output")
      assert(output.startsWith("error: this session's container runs with Seccomp "), output)
      assert(!output.contains("a b c"), output)
      assert(!Files.exists(home.resolve("persistent-volume").resolve("claude")), "seeded before refusing")

  test("a refusal's first line is red where the launcher colors its own, and only that line"):
    val (seed, home) = fixture()
    val unconfined = proc(8L << 20, status = ConfinedStatus.updated("Seccomp", "0"))
    def refused(color: String) =
      finish(start(seed, home, unconfined, environment = Map(AgentSandboxLauncher.ColorVariable -> color)))
    val (code, output) = refused("1")
    assertEquals(code, 1, output)
    val lines = output.linesIterator.toVector
    assert(lines.head.startsWith("\u001b[31merror: ") && lines.head.endsWith(";\u001b[0m"), output)
    assert(lines.size > 1 && !lines.tail.exists(_.contains("\u001b")), output)
    val (_, plain) = refused("")
    assert(plain.startsWith("error: ") && !plain.contains("\u001b"), plain)

  test("a --nesting=none session whose container creates a user namespace does not start; the other modes do"):
    val (seed, home) = fixture()
    val (code, output) = finish(start(seed, home, userNamespaces = true))
    assertEquals(code, 1, output)
    assert(output.startsWith("error: this session's container can create a user namespace"), output)
    assert(!output.contains("a b c"), output)
    assert(!Files.exists(home.resolve("persistent-volume").resolve("claude")), "seeded before refusing")
    Vector("user-namespace" -> ConfinedStatus, "same-uid" -> ConfinedStatus.updated("CapEff", "0000000000040000"))
      .foreach: (nesting, status) =>
        val (seed, home) = fixture()
        val (code, output) =
          finish(start(seed, home, proc(8L << 20, status = status), nesting = Some(nesting), userNamespaces = true))
        assertEquals((code, output), (0, "a b c "), nesting)

  test("healthy memory and disk print nothing before the command"):
    val (seed, home) = fixture()
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    assertEquals(output, "a b c ")

  test("a podman machine short of memory, swapping, stalled, or out of disk is reported once, before the command"):
    val (seed, home) = fixture()
    // The sizes are as numfmt --to=iec prints them, at the rule's edges: 65 MiB in the unit of its
    // 10.6 GiB total, 9.95 MiB of swap rounding up to a whole 10, and 1023.5 MiB of disk carrying to 1.0G.
    val failing = proc(
      available = 65L << 10,
      total = (106L << 20) / 10,
      swapUsed = 10188,
      pressure = Some("some avg10=40.00 avg60=25.50 avg300=3.00 total=1"),
    )
    def hostOs(platform: String) = Map("KO_AGENT_SANDBOX_HOST_OS" -> platform)
    val (status, output) = finish(start(seed, home, failing, Some(fakeDf(1048064)), environment = hostOs("macos")))
    assertEquals(status, 0, output)
    assert(output.startsWith("warning: the podman machine is under pressure"), output)
    assert(output.contains("  0.1 of 11G memory available\n"), output)
    assert(output.contains("  10M of swap in use\n"), output)
    assert(output.contains("  memory pressure: tasks stalled on memory 25.50% of the last minute\n"), output)
    assert(output.contains("  1.0G of disk left on the podman machine\n"), output)
    assert(output.contains("podman machine set\n  --memory"), output)
    // On native Linux the figures are the host's, and no podman machine is named.
    val (_, onLinux) = finish(start(seed, home, failing, Some(fakeDf(1048064)), environment = hostOs("linux")))
    assert(onLinux.startsWith("warning: the host is under pressure"), onLinux)
    assert(onLinux.contains("  1.0G of disk left on the host\n"), onLinux)
    assert(!onLinux.contains("podman machine"), onLinux)
    // podman refuses `machine set --memory` for a WSL podman machine, so on Windows WSL's setting comes first.
    val (_, onWindows) = finish(start(seed, home, failing, Some(fakeDf(1048064)), environment = hostOs("windows")))
    assert(onWindows.startsWith("warning: the podman machine is under pressure"), onWindows)
    assert(onWindows.contains("in .wslconfig, then wsl --shutdown, which ends every WSL distribution"), onWindows)
    // With no terminal on stdin, the entrypoint does not hold, and the command still ran.
    assert(!output.contains("[Y/n]"), output)
    assert(output.endsWith("a b c "), output)

  test("swap left over from pressure that has passed is not pressure"):
    val (seed, home) = fixture()
    val lingering = proc(available = 8L << 20, total = 16L << 20, swapUsed = 1L << 20)
    val (status, output) = finish(start(seed, home, lingering))
    assertEquals(status, 0, output)
    assertEquals(output, "a b c ")
    // The same swap counts as pressure when memory is tight now: under a quarter available, but not yet
    // under 1 GiB.
    val tight = proc(available = 3L << 20, total = 16L << 20, swapUsed = 1L << 20)
    val (_, warned) = finish(start(seed, home, tight))
    assert(warned.contains("  1.0G of swap in use\n"), warned)
    assert(!warned.contains("memory available"), warned)

  test("a pressure file the kernel refuses to serve, or lacks, costs only its line"):
    val (seed, home) = fixture()
    val refused = proc(available = 512L << 10, pressure = Some("x"))
    refused.resolve("pressure").resolve("memory").toFile.setReadable(false)
    Vector(refused, proc(available = 512L << 10)).foreach: failing =>
      val (status, output) = finish(start(seed, home, failing))
      assertEquals(status, 0, output)
      assert(output.contains("memory available"), output)
      assert(!output.contains("memory pressure"), output)

  test("a fresh volume records the workspace as trusted for every agent that asks, keyed by its path"):
    val (seed, home) = fixture()
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    val (claude, codex, antigravity, copilot) = trustFiles(home)
    val quoted = "\"" + Workspace.toString.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
    assertEquals(
      parsed(claude),
      s"""{"lspRecommendationDisabled":true,""" +
        s""""projects":{$quoted:{"hasCompletedProjectOnboarding":true,"hasTrustDialogAccepted":true}}}""",
    )
    // TOML's basic string escapes the same two characters that JSON does.
    assertEquals(Files.readString(codex), s"\n[projects.$quoted]\ntrust_level = \"trusted\"\n")
    assertEquals(parsed(antigravity), s"""{"trustedWorkspaces":[$quoted]}""")
    assertEquals(parsed(copilot), s"""{"trustedFolders":[$quoted]}""")

  test("the trust entry is added to what the agent has written, and is written once"):
    val (seed, home) = fixture()
    val volume = home.resolve("persistent-volume")
    val (claude, codex, antigravity, copilot) = trustFiles(home)
    // Agent state around the entry: another workspace's entry, keys of the agent's own, and a list
    // that the agent has ordered. The directories exist, so they belong to the agent: the entrypoint
    // edits them and never seeds them.
    Files.createDirectories(claude.getParent)
    Files.writeString(
      claude,
      """{"oauthAccount":{"emailAddress":"me@example.com"},""" +
        """"projects":{"/Users/me/other":{"hasTrustDialogAccepted":true}}}""",
    )
    Files.createDirectories(codex.getParent)
    Files.writeString(codex, "model = \"o3\"\n\n[projects.\"/Users/me/other\"]\ntrust_level = \"trusted\"\n")
    Files.createDirectories(antigravity.getParent)
    Files.writeString(antigravity, """{"toolPermission":"always-proceed","trustedWorkspaces":["/Users/me/other"]}""")
    Files.createDirectories(copilot.getParent)
    Files.writeString(copilot, """{"trustedFolders":["/Users/me/zzz","/Users/me/other"]}""")
    val simple = temporaryDirectory("simple")
    val (status, output) = run(seed, home, simple)
    assertEquals(status, 0, output)
    val first = Vector(parsed(claude), Files.readString(codex), parsed(antigravity), parsed(copilot))
    assertEquals(
      first(0),
      """{"lspRecommendationDisabled":true,"oauthAccount":{"emailAddress":"me@example.com"},""" +
        """"projects":{"/Users/me/other":{"hasTrustDialogAccepted":true},""" +
        s""""$simple":{"hasCompletedProjectOnboarding":true,"hasTrustDialogAccepted":true}}}""",
    )
    assertEquals(
      first(1),
      "model = \"o3\"\n\n[projects.\"/Users/me/other\"]\ntrust_level = \"trusted\"\n" +
        s"\n[projects.\"$simple\"]\ntrust_level = \"trusted\"\n",
    )
    assertEquals(first(2), s"""{"toolPermission":"always-proceed","trustedWorkspaces":["/Users/me/other","$simple"]}""")
    assertEquals(first(3), s"""{"trustedFolders":["/Users/me/zzz","/Users/me/other","$simple"]}""")
    // A second launch of the same workspace changes nothing: no second list element, no second table,
    // and no staging file left beside the agent's file.
    val (again, output2) = run(seed, home, simple)
    assertEquals(again, 0, output2)
    assertEquals(Vector(parsed(claude), Files.readString(codex), parsed(antigravity), parsed(copilot)), first)
    assertEquals(entries(volume.resolve("claude")), Set(".claude.json"))

  test("Claude's LSP recommendations are switched off only where the user has not decided"):
    val (seed, home) = fixture()
    val (claude, _, _, _) = trustFiles(home)
    Files.createDirectories(claude.getParent)
    Files.writeString(claude, """{"lspRecommendationDisabled":false}""")
    val (status, output) = run(seed, home)
    assertEquals(status, 0, output)
    assertEquals(parsed(claude, ".lspRecommendationDisabled"), "false")

  test("Codex's table is found in every spelling, and another trust level is left as written"):
    val (seed, home) = fixture()
    val (_, codex, _, _) = trustFiles(home)
    Files.createDirectories(codex.getParent)
    val simple = temporaryDirectory("simple")
    // A literal-string key: a text search for the basic-string spelling would miss the key, and the
    // entrypoint would then define the key twice.
    Files.writeString(codex, s"[projects.'$simple']\ntrust_level = \"trusted\"\n")
    val (status, output) = run(seed, home, simple)
    assertEquals(status, 0, output)
    assertEquals(Files.readString(codex), s"[projects.'$simple']\ntrust_level = \"trusted\"\n")
    // An inline table under [projects], the third spelling.
    Files.writeString(codex, s"[projects]\n\"$simple\" = { trust_level = \"trusted\" }\n")
    val (inline, inlineOutput) = run(seed, home, simple)
    assertEquals(inline, 0, inlineOutput)
    assertEquals(Files.readString(codex), s"[projects]\n\"$simple\" = { trust_level = \"trusted\" }\n")
    // A level that Codex or the user set belongs to them; the entrypoint says so rather than overriding
    // the level.
    Files.writeString(codex, s"[projects.\"$simple\"]\ntrust_level = \"untrusted\"\n")
    val (kept, keptOutput) = run(seed, home, simple)
    assertEquals(kept, 0, keptOutput)
    assertEquals(Files.readString(codex), s"[projects.\"$simple\"]\ntrust_level = \"untrusted\"\n")
    assert(keptOutput.contains(s"marks $simple untrusted"), keptOutput)
    // A level that spells one of the entrypoint's own states is still reported as the level.
    Files.writeString(codex, s"[projects.\"$simple\"]\ntrust_level = \"irregular\"\n")
    val (spelled, spelledOutput) = run(seed, home, simple)
    assertEquals(spelled, 0, spelledOutput)
    assert(spelledOutput.contains(s"marks $simple irregular"), spelledOutput)
    assert(!spelledOutput.contains("not a regular file"), spelledOutput)
    // An inline `projects` table cannot take a table outside its braces. The entrypoint first parses
    // the document that the append would make, and leaves the file as written, with a warning. The
    // cases are an empty inline table and an inline table that holds another workspace's entry.
    for inline <- Vector("projects = {}\n", "projects = { \"/Users/me/other\" = { trust_level = \"trusted\" } }\n") do
      Files.writeString(codex, inline)
      val (status, output) = run(seed, home, simple)
      assertEquals(status, 0, output)
      assertEquals(Files.readString(codex), inline)
      assert(output.contains("inline table"), output)
    // A file that is not TOML is left alone with a warning.
    Files.writeString(codex, "[projects\n")
    val (invalid, invalidOutput) = run(seed, home, simple)
    assertEquals(invalid, 0, invalidOutput)
    assertEquals(Files.readString(codex), "[projects\n")
    assert(invalidOutput.contains("warning: could not record"), invalidOutput)

  test("an agent directory the session cannot write costs a warning, not the launch"):
    assume(System.getProperty("user.name") != "root", "root writes anywhere")
    val (seed, home) = fixture()
    val volume = home.resolve("persistent-volume")
    val claude = Files.createDirectory(volume.resolve("claude"))
    claude.toFile.setWritable(false, false)
    try
      val (status, output) = run(seed, home)
      assertEquals(status, 0, output)
      assert(output.contains(s"warning: could not record $Workspace as trusted in $claude/.claude.json"), output)
      assert(output.endsWith("a b c "), output)
      // The other agents' entries were still recorded.
      val (_, codex, _, copilot) = trustFiles(home)
      assert(Files.exists(codex) && Files.exists(copilot))
    finally claude.toFile.setWritable(true, true)

  test("Copilot's comment lines above its JSON are skipped, and its other keys kept"):
    val (seed, home) = fixture()
    val (_, _, _, copilot) = trustFiles(home)
    Files.createDirectories(copilot.getParent)
    // The fixture is the file as Copilot writes it (measured 2026-09-18): two comment lines, then the object.
    Files.writeString(
      copilot,
      "// User settings belong in settings.json.\n// This file is managed automatically.\n" +
        """{"trustedFolders":["/Users/me/other"],"firstLaunchAt":"2026-03-11T00:00:00.000Z",""" +
        """"appTipShown":true}""" + "\n",
    )
    val simple = temporaryDirectory("simple")
    val (status, output) = run(seed, home, simple)
    assertEquals(status, 0, output)
    assert(!output.contains("warning"), output)
    assertEquals(
      parsed(copilot),
      s"""{"appTipShown":true,"firstLaunchAt":"2026-03-11T00:00:00.000Z",""" +
        s""""trustedFolders":["/Users/me/other","$simple"]}""",
    )

  test("a file the agent left unreadable or unparsable costs a warning, not the launch nor the file"):
    val (seed, home) = fixture()
    val (claude, _, _, copilot) = trustFiles(home)
    Files.createDirectories(claude.getParent)
    Files.writeString(claude, "{ not json")
    // The file is unreadable, in a writable directory: a rename over the file would leave an empty
    // file where the agent's state was.
    assume(System.getProperty("user.name") != "root", "root reads anywhere")
    Files.createDirectories(copilot.getParent)
    Files.writeString(copilot, """{"trustedFolders":["/Users/me/other"]}""")
    copilot.toFile.setReadable(false, false)
    try
      val (status, output) = run(seed, home)
      assertEquals(status, 0, output)
      assert(output.contains(s"warning: could not record $Workspace as trusted in $claude"), output)
      assert(output.contains(s"warning: could not record $Workspace as trusted in $copilot"), output)
      assert(output.endsWith("a b c "), output)
      assertEquals(Files.readString(claude), "{ not json")
    finally copilot.toFile.setReadable(true, true)
    assertEquals(Files.readString(copilot), """{"trustedFolders":["/Users/me/other"]}""")
    assertEquals(entries(copilot.getParent), Set("config.json"))

  test("a FIFO at an agent's trust file costs a warning, not the launch, and no write into it"):
    val (seed, home) = fixture()
    val (claude, codex, agy, copilot) = trustFiles(home)
    Vector(claude, codex, agy, copilot).foreach(mkfifo)
    val (status, output) = finishWithin20s(start(seed, home))
    assertEquals(status, 0, output)
    for (file, agent) <- Vector(claude -> "claude", codex -> "codex", agy -> "agy", copilot -> "copilot") do
      assert(
        output.contains(s"warning: $file is not a regular file; remove it, or $agent may ask to trust $Workspace"),
        output,
      )
      assert(isFifo(file), file)
    assert(output.endsWith("a b c "), output)

  test("a trust file swapped for a FIFO after the entrypoint's check does not hold the launch"):
    // `mkdir -p` of the file's directory is the entrypoint's first command after the check. The shim turns the file
    // into a FIFO there, as another session could.
    val bin = temporaryDirectory("fifo-bin")
    val shim = bin.resolve("mkdir")
    Files.writeString(
      shim,
      """#!/bin/sh
        |if [ "$1" = -p ] && [ "$2" = "${FIFO_TARGET%/*}" ] && [ ! -p "$FIFO_TARGET" ]; then
        |    rm -f "$FIFO_TARGET"
        |    mkfifo "$FIFO_TARGET"
        |fi
        |exec /usr/bin/mkdir "$@"
        |""".stripMargin,
    )
    shim.toFile.setExecutable(true)
    // The file is absent or holds JSON at the check. The swapped file then reads as empty, the merge starts from
    // `{}`, and the rename replaces the FIFO with the entry.
    for before <- Vector(None, Some("{}")) do
      val (seed, home) = fixture()
      val (claude, _, _, _) = trustFiles(home)
      before.foreach: json =>
        Files.createDirectories(claude.getParent)
        Files.writeString(claude, json)
      val process = start(seed, home, path = Some(bin), environment = Map("FIFO_TARGET" -> claude.toString))
      val (status, output) = finishWithin20s(process)
      assertEquals(status, 0, output)
      assert(Files.isRegularFile(claude), before)
      assertEquals(parsed(claude, "[.projects[]] | map(.hasTrustDialogAccepted)"), "[true]", before)

  test("a trust file whose read stalls after the entrypoint's check costs the entry, not the launch"):
    // A `sed` shim stalls on Claude's trust file, as a FIFO swapped in after the size check would.
    val bin = temporaryDirectory("stall-bin")
    val shim = bin.resolve("sed")
    Files.writeString(
      shim,
      """#!/bin/sh
        |for argument do last=$argument; done
        |[ "$last" = "$STALL_TARGET" ] && exec sleep 60
        |exec /usr/bin/sed "$@"
        |""".stripMargin,
    )
    shim.toFile.setExecutable(true)
    val (seed, home) = fixture()
    val (claude, _, _, _) = trustFiles(home)
    Files.createDirectories(claude.getParent)
    Files.writeString(claude, "{}")
    val process = start(seed, home, path = Some(bin), environment = Map("STALL_TARGET" -> claude.toString))
    val (status, output) = finishWithin20s(process)
    assertEquals(status, 0, output)
    assert(output.contains(s"warning: could not record $Workspace as trusted in $claude"), output)
    assert(output.endsWith("a b c "), output)
    assertEquals(Files.readString(claude), "{}")

  test("a container run by hand, at /, records no workspace"):
    val (seed, home) = fixture()
    val (status, output) = run(seed, home, Path.of("/"))
    assertEquals(status, 0, output)
    val (claude, codex, antigravity, copilot) = trustFiles(home)
    Vector(claude, codex, antigravity, copilot).foreach(file => assert(!Files.exists(file), file.toString))

  test("under --audio=mic the daemon starts from the image's script, the controller restarts only while it runs, " +
    "and the directories are private"):
    val (seed, home) = fixture()
    val bin = temporaryDirectory("mic-bin")
    val records = temporaryDirectory("mic-records")
    // The daemon runs for three seconds. The controller exits at once and records each run as a line.
    Files.writeString(
      bin.resolve("pulseaudio"),
      s"#!/bin/sh\necho \"$$*\" > '${records.resolve("pulseaudio")}'\nexec sleep 3\n",
    )
    Files.writeString(
      bin.resolve("ko-sandbox-mic"),
      s"#!/bin/sh\necho \"$$*\" >> '${records.resolve("ko-sandbox-mic")}'\n",
    )
    for name <- Vector("pulseaudio", "ko-sandbox-mic") do bin.resolve(name).toFile.setExecutable(true)
    val mic = temporaryDirectory("mic").resolve("mic")
    val environment = MicRelay.sandboxEnvironment(mic.toString).toMap
    val (status, output) = finish(start(seed, home, path = Some(bin), environment = environment))
    assertEquals(status, 0, output)
    assertEquals(output, "a b c ")
    def recorded(name: String): String =
      val file = records.resolve(name)
      val deadline = System.nanoTime() + 5_000_000_000L
      while !Files.exists(file) && System.nanoTime() < deadline do Thread.sleep(20)
      Files.readString(file).trim
    assertEquals(
      recorded("pulseaudio"),
      "-n --file=/etc/ko-agent-sandbox/mic.pa --daemonize=no --disallow-module-loading=yes " +
        "--disallow-exit=yes --exit-idle-time=-1 --realtime=no --high-priority=no",
    )
    def runs(): Vector[String] = Files.readAllLines(records.resolve("ko-sandbox-mic")).asScala.toVector
    val deadline = System.nanoTime() + 5_000_000_000L
    while runs().size < 2 && System.nanoTime() < deadline do Thread.sleep(50)
    assert(runs().size >= 2, s"the controller was not started again: ${runs()}")
    assert(runs().forall(_ == s"control $mic"), runs().toString)
    // Once the daemon is gone, no controller is started again.
    Thread.sleep(4000)
    val settled = runs().size
    Thread.sleep(1500)
    assertEquals(runs().size, settled, "a controller was started after the daemon ended")
    for directory <- Vector("", "pulse-config", "pulse-state", "pulse-runtime") do
      val made = mic.resolve(directory)
      assertEquals(
        java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(made)), "rwx------",
        made.toString,
      )

  test("without --audio=mic no audio program starts"):
    val (seed, home) = fixture()
    val bin = temporaryDirectory("nomic-bin")
    val started = bin.resolve("started")
    for name <- Vector("pulseaudio", "ko-sandbox-mic") do
      Files.writeString(bin.resolve(name), s"#!/bin/sh\necho $$0 >> '$started'\n")
      bin.resolve(name).toFile.setExecutable(true)
    val (status, output) = finish(start(seed, home, path = Some(bin)))
    assertEquals(status, 0, output)
    Thread.sleep(300)
    assert(!Files.exists(started), Files.readString(started))

  test("Claude Code's own updater is off under a WSL kernel, its plugins' stays on, and the user's opt-outs win"):
    val (seed, home) = fixture()
    val workspace = temporaryDirectory("updater-workspace")
    // The kernel of a macOS podman machine, as it writes /proc/version.
    val podmanMachine = "Linux version 7.2.11-300.fc45.aarch64 (mockbuild@fedora) (gcc (GCC) 16.1.1) #1 SMP"
    def updater(version: Option[String], environment: Map[String, String] = Map.empty): String =
      val (status, output) = finish(
        start(
          seed,
          home,
          proc = healthyProc(version),
          workspace = workspace,
          environment = environment,
          command = Vector(
            "sh",
            "-c",
            "printf '%s %s' \"${DISABLE_AUTOUPDATER-unset}\" \"${FORCE_AUTOUPDATE_PLUGINS-unset}\"",
          ),
        ),
      )
      assertEquals(status, 0, output)
      output
    assertEquals(updater(Some(WslKernel)), "1 1")
    assertEquals(updater(Some(WslKernel), Map("FORCE_AUTOUPDATE_PLUGINS" -> "0")), "1 0")
    assertEquals(updater(Some(podmanMachine)), "unset unset")
    assertEquals(updater(None), "unset unset")
    // Each opt-out, non-empty in the environment, covers the plugins' updates as well, whatever its value.
    assertEquals(updater(Some(WslKernel), Map("DISABLE_AUTOUPDATER" -> "0")), "0 unset")
    assertEquals(updater(Some(WslKernel), Map("DISABLE_AUTOUPDATER" -> "1")), "1 unset")
    assertEquals(updater(Some(WslKernel), Map("DISABLE_UPDATES" -> "1")), "unset unset")
    assertEquals(updater(Some(WslKernel), Map("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" -> "1")), "unset unset")
    // An empty one is no opt-out, so the entrypoint still turns Claude Code's updater off.
    assertEquals(updater(Some(WslKernel), Map("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" -> "")), "1 1")
    val optOuts = Vector("DISABLE_AUTOUPDATER", "DISABLE_UPDATES", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
    val user = home.resolve("persistent-volume/claude/settings.json")
    val project = workspace.resolve(".claude/settings.json")
    val local = workspace.resolve(".claude/settings.local.json")
    def settings(entries: (Path, String)*)(check: => Unit): Unit =
      entries.foreach: (file, json) =>
        Files.createDirectories(file.getParent)
        Files.writeString(file, json)
      try check
      finally entries.foreach((file, _) => Files.delete(file))
    // Each opt-out, in the `env` key of each settings file.
    for file <- Vector(user, project, local); name <- optOuts do
      settings(file -> s"""{"env": {"$name": "1"}, "model": "opus"}"""):
        assertEquals(updater(Some(WslKernel)), "unset unset", s"$name in $file")
    // An empty value cancels no opt-out from another source here, and by itself opts out of nothing.
    settings(project -> """{"env": {"DISABLE_UPDATES": ""}}"""):
      assertEquals(updater(Some(WslKernel), Map("DISABLE_UPDATES" -> "1")), "unset unset")
      assertEquals(updater(Some(WslKernel)), "1 1")
    settings(user -> """{"env": {"DISABLE_UPDATES": "1"}}""", local -> """{"env": {"DISABLE_UPDATES": ""}}"""):
      assertEquals(updater(Some(WslKernel)), "unset unset")
    // An opt-out in a file whose other keys Claude Code would reject still counts.
    settings(project -> """{"model": {}, "env": {"DISABLE_UPDATES": "1"}}"""):
      assertEquals(updater(Some(WslKernel)), "unset unset")
    // The user's settings are the ones under the session's CLAUDE_CONFIG_DIR.
    val profile = temporaryDirectory("profile")
    settings(profile.resolve("settings.json") -> """{"env": {"DISABLE_UPDATES": "1"}}"""):
      assertEquals(updater(Some(WslKernel), Map("CLAUDE_CONFIG_DIR" -> profile.toString)), "unset unset")
    settings(user -> """{"env": {"DISABLE_UPDATES": "1"}}"""):
      assertEquals(updater(Some(WslKernel), Map("CLAUDE_CONFIG_DIR" -> profile.toString)), "1 1")
    // A settings file whose `env` names none of them, or is no object, or which is no JSON, opts out of nothing.
    for json <- Vector("""{"env": {"FORCE_AUTOUPDATE_PLUGINS": "0"}}""", """{"env": "1"}""", "{") do
      settings(project -> json):
        assertEquals(updater(Some(WslKernel)), "1 1", json)
    // A file that is not one settings object, an empty one included, opts out of nothing.
    for json <- Vector("", " \n", "[]", """{"env": {"DISABLE_UPDATES": "1"}} {}""") do
      settings(project -> json):
        assertEquals(updater(Some(WslKernel)), "1 1", json)

  test("a FIFO at a Claude settings path under a WSL kernel does not hold the launch"):
    val (seed, home) = fixture()
    mkfifo(home.resolve("persistent-volume/claude/settings.json"))
    assertEquals(finishWithin20s(start(seed, home, proc = healthyProc(Some(WslKernel)))), (0, "a b c "))
