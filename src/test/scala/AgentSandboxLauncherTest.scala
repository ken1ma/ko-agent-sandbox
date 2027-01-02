// Tests what the launcher itself owns: the run/reset naming that keeps workspaces apart, the configuration
// flags, the build actions, and the documents that the code must stay in step with (the --help text's
// options, SECURITY.md's forge list against the proxy's source, the bundled context).

package agentsandbox.launcher

import java.nio.file.{Files, FileSystems, LinkOption, Path, Paths}
import scala.jdk.CollectionConverters.*

import java.time.ZoneId

import AgentSandboxLauncher.*
import CommandLine.*
import ImageBuilds.*
import LauncherState.*
import LaunchMessages.*
import HostCommands.{InvisibleTypes, Os, renderArgument, shown, shownCommand, ValueSource}
import SandboxWorkspace.workspaceIdOf
import ContainerfileSources.*
import LauncherImages.*
import LauncherImages.bundledSourceId
import agentsandbox.egress.RulesetHelper.resolveRuleset

class AgentSandboxLauncherTest extends munit.FunSuite:

  private val LauncherBuiltImages = Set("local-base:1")

  /** Only the registry-held images, which most cases here are about. */
  private def remoteImagesInContainerfile(
    name: String, text: String, buildArgs: Map[String, String], localImages: Set[String], target: Option[String],
  ): Either[String, Vector[String]] =
    imageSourcesInContainerfile(name, text, buildArgs, localImages, target).map(_.remote)

  /** The workspace's mount path for appendedSection, the only part of the agent instructions that states the path. */
  private val Mount = "/Users/me/src/app"

  /** (source, options) of each `--volume=` word; the test paths contain no colon. */
  private def fileBinds(arguments: Vector[String]): Vector[(String, Vector[String])] =
    arguments.collect:
      case s"--volume=$source:$_:$options" => source -> options.split(',').toVector

  /** Each container's arguments as a launch builds them: the run's copies for the proxy and the
    * sandbox. The throwaway JDK container binds no file. */
  private def containerArguments(selinuxEnforcing: Boolean): Vector[Vector[String]] =
    val state = Paths.get("/state/workspace")
    val runFiles = state.resolve("run-1")
    Vector(
      proxyTlsArgs(ProxyTlsMaterial.Leaf(runFiles.resolve("leaf.crt"), runFiles.resolve("leaf.key")), selinuxEnforcing)
        ++ proxyLogArgs(state.resolve("proxy.log"), selinuxEnforcing),
      sandboxFileArgs(
        runFiles.resolve("sandbox-ca-bundle.crt"),
        runFiles.resolve("ca.crt"),
        Vector(runFiles.resolve("cacerts") -> "/opt/java/lib/security/cacerts"),
        runFiles.resolve("agents-session.md"),
        selinuxEnforcing,
      ),
      JdkTrust.jdkPreparationCreateCommand("podman", "image", "egress-proxy", 3128, Vector("sh")),
    )


  test("the unlisted run-on-host caches refuse the option the launch gave, a plugin or a cache overlay"):
    val reason = "the run-on-host caches /c cannot be listed: denied; make that directory readable"
    val plugin = unlistedCachesRefusal(ClaudePlugins.OptionName, "plugin", reason)
    val overlay = unlistedCachesRefusal(CacheOverlay.OptionName, "cache", reason)
    assert(plugin.startsWith("error: --claude-plugin-dir: no plugin can"), plugin)
    assert(overlay.startsWith("error: --cache-overlay: no cache can"), overlay)
    assert(overlay.endsWith("make that directory readable, then launch again"), overlay)
  test("requirePodman restarts the reads beside it once the machine runs, and asks for memory only with a scale"):
    // A probe JVM (RequirePodmanProbe), because podman resolves once per JVM from PATH and prints its `using:` line
    // once. The fake's `info` fails until `podman machine start` has run, as a stopped machine's does; PATH holds only
    // the fake, so the script uses only shell builtins.
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("require-podman").toRealPath()
    val podman = dir.resolve("podman")
    try
      Files.writeString(
        podman,
        """#!/bin/sh
          |case "$1 $2" in
          |  '--version ') echo 'podman version 6.1.1' ;;
          |  'machine start') : > "$0.started" ;;
          |  'machine ssh') : > "$0.asked"; echo 'MemAvailable: 4194304 kB' ;;
          |  info*) [ -e "$0.started" ] || { echo 'the machine is not running' >&2; exit 125; }
          |    printf 'true\n8589934592\n6.12.0\ncpu memory pids\n' ;;
          |  *) exit 9 ;;
          |esac
          |""".stripMargin,
      )
      podman.toFile.setExecutable(true)
      for scaled <- Seq(true, false) do
        Seq("started", "asked").foreach(name => Files.deleteIfExists(dir.resolve(s"podman.$name")))
        val builder = ProcessBuilder(
          (JavaWithParsedStdout.command ++ Vector("-cp", EmitRunOnHostProfile.classpathForRelaunch,
            "agentsandbox.launcher.RequirePodmanProbe", s"$podman.started", scaled.toString))*,
        )
        builder.environment().put("PATH", dir.toString)
        val process = builder.start()
        process.getOutputStream.close()
        val output = String(process.getInputStream.readAllBytes())
        val error = String(process.getErrorStream.readAllBytes())
        assertEquals(process.waitFor(), 0, error)
        assertEquals(
          output.linesIterator.toVector,
          Vector("start stopped", "discard", "start running", "read running"),
          "the launch must read only the answers of the running podman machine",
        )
        assertEquals(error.contains("podman machine memory: 50% (4.0G) available"), scaled, error)
        assertEquals(Files.exists(dir.resolve("podman.asked")), scaled, "the machine was asked for its memory")
    finally FileHelper.deleteRecursively(dir)

  test("a failed image inspect is a missing image only when podman says the image does not exist"):
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("image-inspect").toRealPath()
    // `image exists` exits 1 for a missing image, and 125 when podman cannot tell.
    def podman(exists: Int): String =
      val path = dir.resolve(s"podman-$exists")
      Files.writeString(path, s"#!/bin/sh\n[ \"$$1 $$2\" = 'image exists' ] && exit $exists\nexit 9\n")
      path.toFile.setExecutable(true)
      path.toString
    val inspected = HostCommands.Run(125, Array.emptyByteArray, "Error: the storage is locked")
    try
      val absent = imageInspectRefusal(podman(1), "sandbox image", "img:1", inspected, "Build it first.")
      assert(absent.startsWith("error: sandbox image not found: img:1\n"), absent)
      assert(absent.endsWith("Build it first."), absent)
      val unknown = imageInspectRefusal(podman(125), "sandbox image", "img:1", inspected, "Build it first.")
      assert(unknown.startsWith("error: could not inspect sandbox image img:1\nError: the storage is locked"), unknown)
      assert(!unknown.contains("Build it first."), unknown)
    finally FileHelper.deleteRecursively(dir)

  test("a live session whose inspect fails is skipped only when podman says the container is gone"):
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("live-sessions").toRealPath()
    val Ended = "ko-agent-sandbox-run-ended"
    // `container exists` exits with `exists`: 1 for a missing container, 0 for a present one, 125 when podman cannot
    // tell.
    def podman(exists: Int): String =
      val path = dir.resolve(s"podman-$exists")
      Files.writeString(
        path,
        s"""#!/bin/sh
           |case "$$1" in
           |  ps) echo $Ended ;;
           |  inspect) echo 'no such container' >&2; exit 125 ;;
           |  container) exit $exists ;;
           |  *) exit 9 ;;
           |esac
           |""".stripMargin,
      )
      path.toFile.setExecutable(true)
      path.toString
    try
      assertEquals(liveSessions(podman(1), LaunchTimings()), Right(Vector.empty))
      for exists <- Seq(0, 125) do
        val refused = liveSessions(podman(exists), LaunchTimings())
        assert(
          refused.swap.exists(_.startsWith(s"error: could not read the labels of the live session $Ended")),
          s"exists=$exists: $refused",
        )
      // A listing that fails without a message gets the rerun-and-report line, not a blank error.
      val silent = dir.resolve("podman-silent")
      Files.writeString(silent, "#!/bin/sh\nexit 1\n")
      silent.toFile.setExecutable(true)
      assertEquals(
        liveSessions(silent.toString, LaunchTimings()),
        Left(
          "error: could not list the live sessions to check them against this launch's backend; the step printed no " +
            "error\nRun the same command again, and report this if it recurs.",
        ),
      )
    finally FileHelper.deleteRecursively(dir)

  test("podman init is timed where it runs, so a join after the init ended still shows how long it took"):
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("podman-init").toRealPath()
    val podman = dir.resolve("podman")
    try
      Files.writeString(podman, "#!/bin/sh\n[ \"$1\" = init ] && sleep 0.3\n")
      podman.toFile.setExecutable(true)
      val timings = LaunchTimings()
      val task = startInit(podman.toString, "sandbox", timings)
      while !task.isDone do Thread.sleep(10)
      assert(timings.timed("waited for podman init")(task.get()).ok)
      val lines = timings.text(java.time.Instant.EPOCH).linesIterator.toVector
      val ran = lines.collectFirst { case s"ran podman init: ${millis}ms, from $_" => millis.toLong }
      assert(ran.exists(_ >= 300), lines)
      assert(lines.exists(_.startsWith("waited for podman init: ")), lines)
    finally FileHelper.deleteRecursively(dir)

  test("an SELinux-enforcing host gets every launcher file bind relabeled privately, and no file is in two containers"):
    val containers = containerArguments(selinuxEnforcing = true).map(fileBinds)
    assertEquals(containers.map(_.size), Vector(3, 4, 0), s"a bind went unparsed: $containers")
    for (source, options) <- containers.flatten do
      assertEquals(options.filter(Set("z", "Z")), Vector("Z"), s"$source has $options")
    // Z relies on this: a second container's Z would relabel the file, and the first container would lose access.
    val sharedSources = containers.flatMap(_.map(_._1).distinct).groupBy(identity).filter(_._2.size > 1).keySet
    assertEquals(sharedSources, Set.empty[String])

    val unlabeled = containerArguments(selinuxEnforcing = false).flatMap(fileBinds)
    assert(
      unlabeled.forall((_, options) => !options.exists(Set("z", "Z"))),
      s"relabeled where not enforcing: $unlabeled",
    )

    assertEquals(proxyTlsArgs(ProxyTlsMaterial.Uninspected, selinuxEnforcing = true), Vector.empty)

  test("the workspace mount is never relabeled"):
    val workspaceRoot = Paths.get("/home/user/app")
    assertEquals(
      workspaceBind(Some("/state/mountpoint"), workspaceRoot, "/home/user/app"),
      "/state/mountpoint:/home/user/app:rw",
    )
    assertEquals(workspaceBind(None, workspaceRoot, "/home/user/app"), s"$workspaceRoot:/home/user/app:ro")

  test("a variable an option replaced fails every invocation, naming the option; in a session the session's own pass"):
    val host = Map("KO_AGENT_SANDBOX_MEMORY" -> "8g", "KO_AGENT_SANDBOX_NESTING" -> "same-uid").get
    assertEquals(
      replacedVariablesRefusal(host, inSession = false),
      Some(
        "error: the launcher does not read KO_AGENT_SANDBOX_MEMORY; --memory=<size> replaces it. Unset it, and " +
          "pass --memory=8g to keep that value\n" +
          "error: the launcher does not read KO_AGENT_SANDBOX_NESTING; --nesting=none|user-namespace|same-uid " +
          "replaces it. Unset it, and pass --nesting=same-uid to keep that value",
      ),
    )
    // A session sets these for the agent, and a launcher run in that session inherits them.
    assertEquals(
      replacedVariablesRefusal(host, inSession = true),
      Some(
        "error: the launcher does not read KO_AGENT_SANDBOX_MEMORY; --memory=<size> replaces it. Unset it, and " +
          "pass --memory=8g to keep that value",
      ),
    )
    val session = Map(
      "KO_AGENT_SANDBOX_NESTING" -> "none", "KO_AGENT_SANDBOX_SESSION_START" -> "pause",
      "KO_AGENT_SANDBOX_CLIPBOARD" -> "paste", "KO_AGENT_SANDBOX_EGRESS_RULESET" -> "allow",
    ).get
    assertEquals(replacedVariablesRefusal(session, inSession = true), None)
    // The refusal does not offer back a value that the option would refuse.
    val refusal = replacedVariablesRefusal(Map("KO_AGENT_SANDBOX_CLIPBOARD" -> "on").get, inSession = false)
    assert(refusal.exists(message => message.contains("--clipboard=<mode>") && !message.contains("to keep")), refusal)
    // An exported empty variable configures nothing either, so it is refused, with no value to keep.
    assertEquals(
      replacedVariablesRefusal(Map("KO_AGENT_SANDBOX_NESTING" -> "", "KO_AGENT_SANDBOX_MEMORY" -> "").get, false),
      Some(
        "error: the launcher does not read KO_AGENT_SANDBOX_MEMORY; --memory=<size> replaces it. Unset it\n" +
          "error: the launcher does not read KO_AGENT_SANDBOX_NESTING; --nesting=none|user-namespace|same-uid " +
          "replaces it. Unset it",
      ),
    )
    Vector("KO_AGENT_SANDBOX_PERSISTENT_VOLUME", "KO_AGENT_SANDBOX_IMAGE", "KO_AGENT_SANDBOX_PROXY_IMAGE").foreach:
      variable =>
        val refused = replacedVariablesRefusal(Map(variable -> "x").get, inSession = true)
        assert(refused.exists(_.contains(variable)), s"$variable: $refused")

  test("the sandbox gets a memory limit below the total memory, and never swaps"):
    assertEquals(memoryLimit(8L << 30, None), 7L << 30)
    assertEquals(memoryLimit(2L << 30, None), MinimumMemoryLimit)
    assertEquals(memoryLimit(1L << 30, None), MinimumMemoryLimit)
    assertEquals(memoryLimit(16L << 30, Some(10L << 30)), 10L << 30)
    assertEquals(memoryLimit(16L << 30, Some(2L << 30)), 2L << 30)
    assertEquals(memoryLimit(16L << 30, Some(20L << 30)), 15L << 30)
    // Nothing available, less than the agent needs, and a total smaller than the minimum.
    assertEquals(memoryLimit(16L << 30, Some(0L)), MinimumMemoryLimit)
    assertEquals(memoryLimit(16L << 30, Some(200L << 20)), MinimumMemoryLimit)
    assertEquals(memoryLimit(512L << 20, None), 512L << 20)
    assertEquals(memoryLimit(512L << 20, Some(0L)), 512L << 20)
    assert(memoryLimit(1L, Some(0L)) > 0)
    assertEquals(
      memoryArguments(None, Some(8L << 30), None),
      Vector(s"--memory=${7L << 30}", s"--memory-swap=${7L << 30}"),
    )
    assertEquals(memoryArguments(Some("8g"), Some(16L << 30), None), Vector("--memory=8g", "--memory-swap=8g"))
    assertEquals(memoryArguments(Some(" "), Some(2L << 30), None), memoryArguments(None, Some(2L << 30), None))
    assertEquals(memoryArguments(None, None, None), Vector.empty)
    val meminfo = "MemTotal:       16000000 kB\nMemFree:          100000 kB\nMemAvailable:   10000000 kB\n"
    assertEquals(memoryAvailable(meminfo), Some(10000000L * 1024))
    assertEquals(memoryAvailable("MemTotal: 1 kB\n"), None)
    assertEquals(hostMemoryAvailable(Os.Linux, meminfo), Some(10000000L * 1024))
    assertEquals(hostMemoryAvailable(Os.Mac, meminfo), None)
    assertEquals(hostMemoryAvailable(Os.Windows, meminfo), None)
    assertEquals(memoryTotal(HostCommands.Run(0, "8589934592\n".getBytes, "")), Some(8589934592L))
    assertEquals(memoryTotal(HostCommands.Run(0, "0".getBytes, "")), None)
    assertEquals(memoryTotal(HostCommands.Run(1, "".getBytes, "not running")), None)
    val info = HostCommands.Run(0, "true\n8589934592\n7.2.5-200.fc44.aarch64\n[cpu io memory pids]\n".getBytes, "")
    assertEquals(podmanInfoField(info, 0).text, "true")
    assertEquals(memoryTotal(podmanInfoField(info, 1)), Some(8589934592L))
    assertEquals(podmanInfoField(info, 2).text, "7.2.5-200.fc44.aarch64")
    assertEquals(podmanInfoField(info, 3).text, "[cpu io memory pids]")
    assertEquals(limitControllerRefusal(Os.Windows, wsl = true, podmanInfoField(info, 3)), None)
    val wslDefault = HostCommands.Run(0, "true\n2063597568\n6.18.54.1-microsoft-standard-WSL2\n[]\n".getBytes, "")
    assert(limitControllerRefusal(Os.Windows, wsl = true, podmanInfoField(wslDefault, 3)).nonEmpty)
    val unanswered = HostCommands.Run(125, "".getBytes, "not running")
    assertEquals(memoryTotal(podmanInfoField(unanswered, 1)), None)
    assertEquals(machineKernel(Os.Mac, podmanInfoField(unanswered, 2), color = false), None)
    assert(rootfulRefusal(Os.Linux, podmanInfoField(unanswered, 0)).exists(_.contains("not running")))

  test("--build notes a podman machine OS update: in band, or to the host's podman major.minor"):
    def answer(hostVersion: String, machineVersion: String, inBand: Boolean) =
      HostCommands.Run(
        0,
        (s"""{"host":{"version":"$hostVersion"},"machine":{"current_hash":"sha256:aa","new_hash":"sha256:bb",""" +
          s""""version":"$machineVersion","inband_update_available":$inBand}}\r\n""").getBytes,
        "Pseudo-terminal will not be allocated because stdin is not a terminal.",
      )
    // The answer measured on macOS, podman 6.1.4, 2026-11-10.
    assertEquals(machineOsUpdateNote(answer("6.1.4", "6.1.4", inBand = false)), None)
    assertEquals(machineOsUpdateNote(answer("6.1.4", "6.1.2", inBand = false)), None)
    val upgrade = Some(
      "note: the podman machine's OS has an update. To install it once no sandbox session runs: " +
        "`podman machine os upgrade --restart`",
    )
    assertEquals(machineOsUpdateNote(answer("6.1.4", "6.1.4", inBand = true)), upgrade)
    assertEquals(machineOsUpdateNote(answer("6.0.2", "6.1.4", inBand = false)), upgrade)
    val failed = machineOsUpdateNote(HostCommands.Run(125, Array.emptyByteArray, "Error: no route to quay.io"))
    assertEquals(
      failed,
      Some("note: could not check the podman machine's OS for an update\nError: no route to quay.io"),
    )
    val malformed = machineOsUpdateNote(HostCommands.Run(0, """{"host":{}}""".getBytes, ""))
    assert(malformed.exists(_.endsWith("an answer without the expected fields: {\"host\":{}}")), malformed)
    val silent = machineOsUpdateNote(HostCommands.Run(0, Array.emptyByteArray, ""))
    assert(silent.exists(_.endsWith(": no JSON in its answer")), silent)

  test("a WSL older than README.md's prerequisite, or a version Wsl.version did not read, gets a warning"):
    for version <- Seq("3.0.5", "3.0.5.0", "3.1.0.0") do assertEquals(wslUpgradeWarning(Right(version)), None, version)
    assertEquals(
      wslUpgradeWarning(Right("3.0.4.0")),
      Some(
        "WSL 3.0.4.0 is older than 3.0.5. Once no sandbox session runs, update WSL, whose kernel the podman machine " +
          "runs: `wsl --update`, then `wsl --shutdown`",
      ),
    )
    assertEquals(
      wslUpgradeWarning(Left("wsl.exe is not on PATH")),
      Some(
        "could not read the WSL version, which must be 3.0.5 or later: wsl.exe is not on PATH. " +
          "To see it: `wsl --version`",
      ),
    )

  test("podman actions refuse a service that is rootful or does not say, with the fix for the OS"):
    assertEquals(rootfulRefusal(Os.Linux, HostCommands.Run(0, "true\n".getBytes, "")), None)
    val linux = rootfulRefusal(Os.Linux, HostCommands.Run(0, "false\n".getBytes, ""))
    assert(linux.exists(_.startsWith("error: podman runs rootful\n")), linux)
    assert(linux.exists(_.contains("without sudo")), linux)
    val mac = rootfulRefusal(Os.Mac, HostCommands.Run(0, "false".getBytes, ""))
    assert(mac.exists(_.contains("podman machine set --rootful=false")), mac)
    val unanswered = rootfulRefusal(Os.Windows, HostCommands.Run(125, "".getBytes, "template: bad"))
    val unansweredLine = "error: podman did not say whether it runs rootless: template: bad\n"
    assert(unanswered.exists(_.startsWith(unansweredLine)), unanswered)
    val unknown = rootfulRefusal(Os.Linux, HostCommands.Run(0, "<no value>".getBytes, ""))
    assert(unknown.exists(_.contains("did not say")), unknown)

  test("a podman info that fails after a podman machine start is reported as such, not as rootful podman"):
    val refused = machineStartedRefusal("Error: unable to connect to Podman socket")
    assert(refused.startsWith("error: podman is not usable: `podman info` failed after `podman machine start`"))
    assert(refused.contains("unable to connect") && !refused.contains("rootful"), refused)

  test("a failed machine start advises `podman machine init` only for an absent machine"):
    // The start error of a missing podman machine is podman's ErrVMDoesNotExist.
    val absent = machineStartRefusal("Cannot connect to Podman", "Error: podman-machine-default: VM does not exist")
    assert(absent.startsWith("error: podman machine could not be started: the default machine does not exist"), absent)
    assert(absent.endsWith("Create it:\n  podman machine init"), absent)
    // A podman machine that runs but does not answer keeps `podman info`'s error as the cause, and gets no init.
    val running = machineStartRefusal(
      "Cannot connect to Podman. unable to connect to Podman socket",
      "Error: unable to start \"podman-machine-default\": already running",
    )
    assert(running.contains("podman info: Cannot connect to Podman. unable to connect"), running)
    assert(running.contains("podman machine start: Error: unable to start"), running)
    assert(!running.contains("machine init"), running)
    // Errors that were not printed are not named as the cause.
    val silent = machineStartRefusal("", "  \n")
    assert(silent.contains("the step printed no error\nRun the same command again, and report"), silent)
    assert(!silent.contains("podman info:"), silent)

  test("a Windows launch refuses a podman machine without the memory or pids controller, naming WSL's remedies on WSL"):
    def answer(controllers: String) = HostCommands.Run(0, s"$controllers\n".getBytes, "")
    // The lists that `podman info --format '{{.Host.CgroupControllers}}'` printed on WSL 3.0.3 without and with
    // isolateDistroCgroup=false.
    val empty = limitControllerRefusal(Os.Windows, wsl = true, answer("[]"))
    assert(empty.exists(_.startsWith("error: the podman machine has no memory or pids cgroup controller")), empty)
    val recreate = "`podman machine stop`, `podman machine rm`, then\n   `podman machine init`"
    assert(empty.exists(_.contains(recreate)), empty)
    val resetWarning = "`podman machine reset` can replace `stop` and `rm`, but it removes every podman machine"
    assert(empty.exists(_.contains(resetWarning)), empty)
    assert(empty.exists(_.contains("isolateDistroCgroup=false")), empty)
    assert(empty.exists(_.contains("%UserProfile%\\.wslconfig, then run `wsl --shutdown`")), empty)
    assertEquals(limitControllerRefusal(Os.Windows, wsl = true, answer("[cpu io memory pids]")), None)
    val noPids = limitControllerRefusal(Os.Windows, wsl = true, answer("[cpu io memory]"))
    assert(noPids.exists(_.startsWith("error: the podman machine has no pids cgroup controller")), noPids)
    assert(empty.exists(_.contains("If yours is one, fix it in one of two ways")), empty)
    // The Hyper-V provider runs no WSL kernel: the launch is still refused, without WSL's remedies.
    val hyperV = limitControllerRefusal(Os.Windows, wsl = false, answer("[]"))
    assert(hyperV.exists(_.startsWith("error: the podman machine has no memory or pids cgroup controller")), hyperV)
    assert(hyperV.forall(refusal => !refusal.contains("podman machine rm") && !refusal.contains("wslconfig")), hyperV)
    assert(hyperV.exists(_.endsWith("report it with the output of `podman info`.")), hyperV)
    assertEquals(limitControllerRefusal(Os.Mac, wsl = false, answer("[]")), None)
    // Native Linux inside a WSL distribution runs WSL's kernel and podman without a machine.
    assertEquals(limitControllerRefusal(Os.Linux, wsl = true, answer("[]")), None)
    assertEquals(limitControllerRefusal(Os.Windows, wsl = true, answer("<no value>")), None)
    val unanswered = HostCommands.Run(125, "".getBytes, "template: bad")
    assertEquals(limitControllerRefusal(Os.Windows, wsl = true, unanswered), None)

  test("build actions ask first only when the machine's meminfo shows less available than an idle default machine has"):
    assertEquals(buildMemoryWarning(Os.Mac, None), None)
    assertEquals(buildMemoryWarning(Os.Mac, Some(3L << 30)), None)
    val warning = buildMemoryWarning(Os.Mac, Some((3L << 30) - 1))
    assert(warning.exists(_.startsWith("the podman machine has 3.0G of memory available")), warning)
    assert(warning.exists(_.contains("raise it with `podman machine set --memory`")), warning)
    // podman refuses that command for a WSL podman machine, so on Windows the warning gives WSL's own setting first.
    val onWindows = buildMemoryWarning(Os.Windows, Some(1L << 30))
    assert(onWindows.exists(_.contains("under WSL, `memory` in %UserProfile%\\.wslconfig")), onWindows)
    assert(onWindows.exists(_.contains("which ends every WSL distribution and sandbox session")), onWindows)
    assert(onWindows.exists(_.contains("under Hyper-V, `podman machine set --memory`")), onWindows)
    // Native Linux has no podman machine: the memory is the host's, and nothing resizes it.
    val onLinux = buildMemoryWarning(Os.Linux, Some(1L << 30))
    assert(onLinux.exists(_.startsWith("the host has 1.0G of memory available")), onLinux)
    assert(!onLinux.exists(_.contains("podman machine")), onLinux)
    // Each OS reads only its own source: /proc/meminfo belongs to this host only on native Linux,
    // and native Linux must not spawn the machine ssh subprocess.
    val meminfo = "MemAvailable:   2000000 kB\n"
    assertEquals(
      machineMemoryAvailable(Os.Linux, meminfo, throw AssertionError("native Linux asks no machine ssh")),
      Some(2000000L * 1024),
    )
    assertEquals(
      machineMemoryAvailable(
        Os.Mac,
        throw AssertionError("a host with a podman machine reads no host meminfo"),
        HostCommands.Run(0, meminfo.getBytes, ""),
      ),
      Some(2000000L * 1024),
    )
    val sshRefused = HostCommands.Run(255, Array.emptyByteArray, "no machine")
    assertEquals(machineMemoryAvailable(Os.Windows, "", sshRefused), None)
    assertEquals(machineMemoryAvailable(Os.Mac, "", HostCommands.Run(0, "MemTotal: 1 kB\n".getBytes, "")), None)

  test("the memory line shows the headroom, when podman reports it"):
    assertEquals(
      machineMemoryLine(Os.Mac, Some(8L << 30), Some(6L << 30), color = false),
      Some("podman machine memory: 75% (6.0G) available"),
    )
    assertEquals(
      machineMemoryLine(Os.Mac, Some(8L << 30), Some(6L << 30), color = true),
      Some(
        "\u001b[38;5;245mpodman machine\u001b[0m memory: \u001b[32m75% (6.0G)\u001b[0m " +
          "\u001b[38;5;245mavailable\u001b[0m",
      ),
    )
    // Native Linux has no podman machine: the figures are this host's, and the label is only `memory`.
    assertEquals(
      machineMemoryLine(Os.Linux, Some(8L << 30), Some(6L << 30), color = false),
      Some("memory: 75% (6.0G) available"),
    )
    assertEquals(machineMemoryLine(Os.Windows, None, Some(1L << 30), color = false), None)
    assertEquals(machineMemoryLine(Os.Mac, Some(8L << 30), None, color = false), None)

  test("every podman action prints the kernel that the containers run on, when podman reports it"):
    val release = HostCommands.Run(0, "7.2.5-200.fc44.aarch64".getBytes, "")
    val path = "/opt/podman/bin/podman"
    val version = Some(HostCommands.Run(0, "podman version 6.1.4".getBytes, ""))
    if PosixPaths.readable then
      assertEquals(
        Podman.podmanUsingLine(
          path, version, machineKernel(Os.Mac, release, color = false), Os.Mac, _ => None, color = false,
        ),
        s"using: $path 6.1.4, podman machine kernel 7.2.5-200.fc44.aarch64",
      )
    assertEquals(machineKernel(Os.Linux, release, color = false), Some("Linux kernel 7.2.5-200.fc44.aarch64"))
    assertEquals(machineKernel(Os.Windows, HostCommands.Run(0, "".getBytes, ""), color = false), None)

  test("`kernel` and the release's version are plain; whose kernel it is and the release's suffix are gray"):
    val (gray, off) = ("\u001b[38;5;245m", "\u001b[0m")
    def shown(release: String, os: Os = Os.Linux) =
      machineKernel(os, HostCommands.Run(0, release.getBytes, ""), color = true)
    val linux = s"${gray}Linux$off"
    assertEquals(shown("7.2.5-200.fc44.aarch64"), Some(s"$linux kernel 7.2.5-200$gray.fc44.aarch64$off"))
    Vector(Os.Mac, Os.Windows).foreach: os =>
      assertEquals(shown("6.12.0", os), Some(s"${gray}podman machine$off kernel 6.12.0"))
    assertEquals(
      shown("6.18.54.1-microsoft-standard-WSL2"),
      Some(s"$linux kernel 6.18.54.1$gray-microsoft-standard-WSL2$off"),
    )
    assertEquals(shown("6.12.0-1-arm64"), Some(s"$linux kernel 6.12.0-1$gray-arm64$off"))
    assertEquals(shown("6.12.0"), Some(s"$linux kernel 6.12.0"))

  test("git-write is said to have no effect only in a linked worktree, and only what to fix is colored whole"):
    val bind = SandboxWorkspace.GitdirBind(Paths.get("/main/.git"), "/main/.git", None)
    def warning(mounted: Boolean, noGit: Option[SandboxWorkspace.NoGit], gitWrite: Boolean) =
      gitWarning(Option.when(mounted)(bind), noGit, gitWrite, Os.Linux)
    assertEquals(warning(mounted = true, None, gitWrite = false), None)
    assertEquals(warning(mounted = true, None, gitWrite = true), Some(gitWriteElsewhereWarning -> true))
    val main = Paths.get("/main")
    for launchFrom <- Vector(Some(main), None); gitWrite <- Vector(true, false) do
      val below = SandboxWorkspace.NoGit.Above(main, launchFrom)
      assertEquals(
        warning(mounted = false, Some(below), gitWrite),
        Some(SandboxWorkspace.noGitWarning(below, Os.Linux) -> launchFrom.isDefined),
      )
    assertEquals(warning(mounted = false, None, gitWrite = true), None)

  test("a host git older than 2.34 gets the bisect warning, and a later one gets none"):
    assertEquals(
      oldGitBisectWarning(Some("git version 2.33.1")),
      Some(
        "host git 2.33 is older than 2.34: its `git bisect` evaluates .git/BISECT_NAMES as shell code, a file a " +
          "session may write. Do not run git bisect on the host in this workspace, or upgrade git.",
      ),
    )
    assertEquals(oldGitBisectWarning(Some("git version 2.34.0")), None)
    assertEquals(oldGitBisectWarning(Some("git version 2.51.0.windows.1")), None)
    assert(oldGitBisectWarning(Some("git version 1.9.5")).isDefined)
    assertEquals(oldGitBisectWarning(Some("xcrun: error: invalid active developer path")), None)
    // With no git on the host, nothing evaluates the state there.
    assertEquals(oldGitBisectWarning(None), None)

  test("a run-on-host line names each program whose terminal client in the root build runs on the agent's runtime"):
    val lines = runOnHostTerminalClientLines(
      Vector(RunOnHostPrereqs.Program.Sbt -> Some("2.0.9"), RunOnHostPrereqs.Program.Mill -> None),
      color = false,
    )
    assertEquals(
      lines,
      Vector(
        "  your terminal's sbt in the workspace root can run on the agent's sbt server while it lives: its sbt " +
          "2.0.9 comes before 2.1.0",
        "  your terminal's ./mill in the workspace root can run on the agent's mill daemon while it lives: its " +
          "Mill version cannot be read",
      ),
    )
    assertEquals(
      runOnHostTerminalClientLines(Vector(RunOnHostPrereqs.Program.Sbt -> None), color = false),
      Vector(
        "  your terminal's sbt in the workspace root can run on the agent's sbt server while it lives: its " +
          "`project/build.properties` holds no `sbt.version` that can be read",
      ),
    )
    assertEquals(runOnHostTerminalClientLines(Vector.empty, color = false), Vector.empty)

  test("the run-on-host lines name the programs in orange, and under --workspace=read-only say a host command writes"):
    val live = runOnHostLines(Seq("sbt", "mill"), "live", color = false)
    assertEquals(live, Vector(
      "run-on-host: sbt, mill",
      "  stops your own sbt server or mill daemon in each build it runs",
    ))
    assertEquals(
      runOnHostLines(Seq("sbt"), "live", color = true)(1),
      "  \u001b[38;5;245mstops your own sbt server in each build it runs\u001b[0m",
    )
    for
      selected <- Seq(Seq("sbt"), Seq("mill"), Seq("sbt", "gradle"), Seq("mill", "mvn"), Seq("gradle", "mvn"))
      workspaceMode <- Seq("live", "read-only")
    do
      val lines = runOnHostLines(selected, workspaceMode, color = false)
      assertEquals(lines.head, s"run-on-host: ${selected.mkString(", ")}")
      val shutdown = lines.find(_.startsWith("  stops your own"))
      assertEquals(shutdown.exists(_.contains("sbt server")), selected.contains("sbt"))
      assertEquals(shutdown.exists(_.contains("mill daemon")), selected.contains("mill"))
      assertEquals(lines.exists(_.contains("--workspace=read-only")), workspaceMode == "read-only")
    assertEquals(
      runOnHostLines(Seq("sbt"), "live", color = true).head,
      "\u001b[38;5;208mrun-on-host: sbt\u001b[0m",
    )
    val readOnly = runOnHostLines(Seq("gradle"), "read-only", color = false)
    assertEquals(readOnly.size, 2)
    assert(!readOnly.exists(_.contains("your own")), readOnly)
    assertEquals(
      readOnly(1),
      "run-on-host: --workspace=read-only refuses the session's own writes, not a host command's: " +
        "a build writes the workspace as its program does",
    )
    assert(
      runOnHostLines(Seq("gradle"), "read-only", color = true)(1)
        .startsWith("\u001b[38;5;208mrun-on-host:\u001b[0m --workspace=read-only refuses"),
    )

  test("the line of an option that weakens a boundary has an orange grant, then the options file, then a plain reason"):
    assertEquals(
      nestingLine("same-uid", color = false),
      "nesting: same-uid; user namespaces and mounts allowed, /proc unmasked, SELinux label disabled and " +
        "CAP_SYS_CHROOT added, for the whole session",
    )
    assertEquals(
      nestingLine("user-namespace", color = false),
      "nesting: user-namespace; user namespaces and mounts allowed, for the whole session",
    )
    val source = " (from ~/.config/ko-agent-sandbox/options)"
    assert(
      nestingLine("same-uid", source, color = false)
        .startsWith(s"nesting: same-uid$source; "),
    )
    assert(clipboardLine("paste", Os.Mac, source, color = false).startsWith(s"clipboard: paste$source; "))
    val unbrokered = unbrokeredLoginLine("claude", source, color = false)
    assert(unbrokered.startsWith(s"login not brokered: claude$source; a login leaves real tokens"), unbrokered)
    assert(micLine(source, color = false).startsWith(s"audio: mic$source; "))
    assertEquals(
      runOnHostLines(Seq("mvn"), "live", source, color = false),
      Vector(s"run-on-host: mvn$source"),
    )
    assertEquals(
      clipboardLine("paste", Os.Mac, color = false),
      "clipboard: paste; the agent can read an image you copy",
    )
    for os <- Seq(Os.Mac, Os.Windows) do
      assert(clipboardLine("bidirectional", os, color = false).endsWith("you copy and set your clipboard"), os)
    assert(
      clipboardLine("bidirectional", Os.Linux, color = false)
        .endsWith("you copy and set your clipboard and primary selection"),
    )
    assert(
      micLine(color = false)
        .startsWith("audio: mic; it is open for the session, and any sandbox process can record it"),
    )
    // The label and what it grants are orange; the source and the explanation stay outside the color.
    val (orange, gray, off) = ("\u001b[38;5;208m", "\u001b[38;5;245m", "\u001b[0m")
    for (line, grant) <- Seq(
        nestingLine("same-uid", color = true) -> "nesting: same-uid",
        clipboardLine("paste", Os.Mac, color = true) -> "clipboard: paste",
        unbrokeredLoginLine("claude", color = true) -> "login not brokered: claude",
        micLine(color = true) -> "audio: mic",
      )
    do
      assert(line.startsWith(s"$orange$grant$off; "), line)
      assertEquals(line.count(_ == '\u001b'), 2, line)
    assertEquals(
      clipboardLine("paste", Os.Mac, s" $gray(from F)$off", color = true),
      s"${orange}clipboard: paste$off $gray(from F)$off; the agent can read an image you copy",
    )

  test("the workspace line states the mode, and each line tints a value by its source, a default teal"):
    val source = " (from ~/.config/ko-agent-sandbox/options)"
    val commandLine = (_: String) => ValueSource.CommandLine
    assertEquals(workspaceModeClause("live", "", "/w", Os.Mac, color = false, sourceOf = commandLine), " (live)")
    assertEquals(
      workspaceModeClause("read-only", source, "/w", Os.Linux, color = false, sourceOf = commandLine),
      s" (read-only)$source",
    )
    assertEquals(
      workspaceModeClause("live", "", "/mnt/c/w", Os.Windows, color = false, sourceOf = commandLine),
      " (live at /mnt/c/w)",
    )
    val (on, file, teal, off) = ("\u001b[38;5;207m", "\u001b[38;5;135m", "\u001b[38;5;44m", "\u001b[0m")
    // Each part has the color of its source: purple for the command line, even where it states the default, a bluer
    // purple for the file, and teal for a part that neither states.
    assertEquals(
      workspaceModeClause("live,bpf", "", "/w", Os.Mac, color = true, sourceOf = commandLine),
      s" (${on}live$off,${on}bpf$off)",
    )
    assertEquals(
      workspaceModeClause("live,bpf", "", "/w", Os.Mac, color = true, sourceOf = _ => ValueSource.Default),
      s" (${teal}live$off,${teal}bpf$off)",
    )
    val sources = Map("read-only" -> ValueSource.CommandLine, "fuse" -> ValueSource.OptionsFile)
      .withDefaultValue(ValueSource.Default)
    assertEquals(
      workspaceModeClause("read-only,fuse", source, "/w", Os.Mac, color = true, sourceOf = sources),
      s" (${on}read-only$off,${file}fuse$off)$source",
    )
    // Red, whichever source gave it.
    assertEquals(
      workspaceModeClause("live,git-write", "", "/w", Os.Mac, color = true, sourceOf = commandLine),
      s" (${on}live$off,${HostCommands.dangerous("git-write", color = true)})",
    )
    assertEquals(
      workspaceModeClause("read-only,bpf", source, "/w", Os.Mac, color = true, sourceOf = sources),
      s" (${on}read-only$off,${teal}bpf$off)$source",
    )
    assertEquals(
      envLine(Vector("GH_TOKEN", "TERM"), Set("TERM"), source, color = false),
      s"env: GH_TOKEN, TERM$source",
    )
    assertEquals(
      envLine(Vector("GH_TOKEN", "TERM"), Set("TERM"), source, color = true),
      s"env: ${on}GH_TOKEN$off, ${file}TERM$off$source",
    )

  test("a program's hosts are reported in orange, joined on one line, with what a terminal acts on spelled out"):
    val silent = Seq("sbt" -> Vector.empty, "mill" -> Vector.empty)
    assertEquals(runOnHostWideningLines(silent, color = false), Vector.empty)
    assertEquals(
      runOnHostWideningLines(
        Seq("sbt" -> Vector("repo.example", "plugins.example"), "mvn" -> Vector.empty),
        color = false,
      ),
      Vector(
        ".ko-agent-sandbox/run-on-host/sbt/egress/rule: 2 widening lines",
        "  allow read: repo.example, plugins.example",
      ),
    )
    val hostile = runOnHostWideningLines(Seq("gradle" -> Vector("x.example\u001b[2K")), color = true)
    assertEquals(
      hostile,
      Vector(
        "\u001b[38;5;208m.ko-agent-sandbox/run-on-host/gradle/egress/rule: 1 widening line\u001b[0m",
        "\u001b[38;5;208m  allow https://x.example\\x1b[2K/ read\u001b[0m",
      ),
    )
    // A bidi override would show the line reordered, and a line separator would show it as two lines.
    assertEquals(
      runOnHostWideningLines(Seq("sbt" -> Vector("moc.live\u202e", "a\u2028b")), color = false).tail,
      Vector("  allow read: moc.live\\u202e, a\\u2028b"),
    )

  test("the memory figure's scale depends on the action: the session floor at a launch, the build check at a build"):
    import HostCommands.Headroom
    assertEquals(launchMemoryHeadroom(MinimumMemoryLimit), Headroom.Ample)
    assertEquals(launchMemoryHeadroom(MinimumMemoryLimit - 1), Headroom.Warned)
    assertEquals(launchMemoryHeadroom(MinimumMemoryLimit / 2), Headroom.Warned)
    assertEquals(launchMemoryHeadroom(MinimumMemoryLimit / 2 - 1), Headroom.Short)
    assertEquals(buildMemoryHeadroom(BuildMemoryWarnThreshold), Headroom.Ample)
    assertEquals(buildMemoryHeadroom(BuildMemoryWarnThreshold - 1), Headroom.Warned)
    assertEquals(buildMemoryHeadroom(MinimumMemoryLimit), Headroom.Warned)
    assertEquals(buildMemoryHeadroom(MinimumMemoryLimit - 1), Headroom.Short)
    // On a terminal only the figure has the scale's color; the state is gray.
    assertEquals(
      machineMemoryLine(Os.Linux, Some(8L << 30), Some(2L << 30), color = true),
      Some("memory: \u001b[32m25% (2.0G)\u001b[0m \u001b[38;5;245mavailable\u001b[0m"),
    )
    assertEquals(
      machineMemoryLine(Os.Linux, Some(8L << 30), Some(2L << 30), color = true, scale = buildMemoryHeadroom),
      Some("memory: \u001b[38;5;208m25% (2.0G)\u001b[0m \u001b[38;5;245mavailable\u001b[0m"),
    )
    assertEquals(
      machineMemoryLine(Os.Linux, Some(8L << 30), Some(256L << 20), color = true),
      Some("memory: \u001b[31m3% (256M)\u001b[0m \u001b[38;5;245mavailable\u001b[0m"),
    )

  test("the nesting opt-in fails closed, and its loosenings are exactly those whose cost SECURITY.md describes"):
    assertEquals(parseCommandLine(Nil).map(_.nestingMode), Right("none"))
    assertEquals(parseCommandLine(List("--nesting=none")).map(_.nestingMode), Right("none"))
    assertEquals(parseCommandLine(List("--nesting=same-uid")).map(_.nestingMode), Right("same-uid"))
    assertEquals(parseCommandLine(List("--nesting=user-namespace")).map(_.nestingMode), Right("user-namespace"))
    Vector("", "on", "off", "ON", "1", "true", "single-uid", "SAME-UID", " same-uid ", "user-namespaces", "userns")
      .foreach: value =>
        assert(parseCommandLine(List(s"--nesting=$value")).isLeft, s"'$value' was not refused")
    assertEquals(
      parseCommandLine(List("--nesting=on")),
      Left("error: --nesting=on; the value is one of none (default), user-namespace or same-uid"),
    )
    // Only `none`, the default, gets the launcher's seccomp profile, and only `same-uid` gets the loosenings.
    // Every mode sets the variable (NestingVariable gives the reason that `none` does too).
    val variable = "--env=KO_AGENT_SANDBOX_NESTING="
    val state = Paths.get("/state")
    assertEquals(
      nestingArguments("none", state),
      Vector(s"--security-opt=seccomp=${SeccompProfile.profileFile(state)}", variable + "none"),
    )
    assertEquals(nestingArguments("user-namespace", state), Vector(variable + "user-namespace"))
    assertEquals(nestingArguments("same-uid", state), NestingLoosenings :+ (variable + "same-uid"))
    assert(parseCommandLine(List("--nesting=none", "--nesting=none")).swap.exists(_.contains("twice")))
    // `same-uid` adds these three flags, and no other, to what `user-namespace` relaxes. SECURITY.md describes
    // the cost of exactly this set, so a fourth entry here needs a doc change too.
    assertEquals(
      NestingLoosenings,
      Vector("--security-opt=unmask=ALL", "--security-opt=label=disable", "--cap-add=SYS_CHROOT"),
    )

  test("the session start defaults to pausing and fails closed on anything else"):
    // `none` is among the refusals: it turns --nesting off, and --session-start does not accept another
    // option's value.
    assertEquals(parseCommandLine(Nil).map(_.sessionStartMode), Right("pause"))
    assertEquals(parseCommandLine(List("--session-start=pause")).map(_.sessionStartMode), Right("pause"))
    assertEquals(parseCommandLine(List("--session-start=immediate")).map(_.sessionStartMode), Right("immediate"))
    Vector("", "none", "off", "0", "false", "no", "PAUSE", " pause ", "now", "skip").foreach: value =>
      assert(parseCommandLine(List(s"--session-start=$value")).isLeft, s"'$value' was not refused")

  test("the hold starts on Enter or y, declines on n or EOF, and asks again on anything else"):
    // The test covers every terminal outcome over a scripted reader. The answers are consumed in
    // order, and the prompts show how many times the hold asked.
    def hold(mode: String, answers: Option[String]*): (Boolean, Vector[String]) =
      val prompts = Vector.newBuilder[String]
      val remaining = answers.iterator
      val reader = Reader(prompts += _, () => if remaining.hasNext then remaining.next() else None)
      (confirmStart(mode, Vector("claude", "--resume"), Some(reader)), prompts.result())
    assertEquals(hold("pause", Some("")), (true, Vector("\nstart: claude --resume [Y/n] ")))
    Vector("y", "Y", "yes", " YES ").foreach(answer => assertEquals(hold("pause", Some(answer))._1, true, answer))
    Vector("n", "N", "no", " No ").foreach(answer => assertEquals(hold("pause", Some(answer))._1, false, answer))
    // EOF at the prompt is a decline, never a start, because nothing was agreed to. (Stdin that was
    // never a terminal is the no-reader case below, and starts.)
    assertEquals(hold("pause")._1, false)
    assertEquals(
      hold("pause", Some("maybe"), Some("?"), Some("y")),
      (true, Vector.fill(3)("\nstart: claude --resume [Y/n] ")),
    )
    assertEquals(hold("pause", Some("maybe"))._1, false)
    assertEquals(hold("immediate", Some("n")), (true, Vector()))
    assertEquals(confirmStart("pause", Vector("claude"), None), true)

  test("the hold renders each argument unambiguously"):
    def rendered(command: String*): String =
      val prompts = Vector.newBuilder[String]
      confirmStart("pause", command, Some(Reader(prompts += _, () => Some("n"))))
      prompts.result().mkString
    assertNotEquals(rendered("program", "a b"), rendered("program", "a", "b"))
    assertEquals(rendered("program", "a b"), "\nstart: program 'a b' [Y/n] ")
    assertEquals(renderArgument("--workspace=live"), "--workspace=live")
    assertEquals(renderArgument("/usr/local/bin/x.sh"), "/usr/local/bin/x.sh")
    assertEquals(renderArgument(""), "''")
    assertEquals(renderArgument("it's"), "'it'\\''s'")
    assertEquals(renderArgument("a\"b$c"), "'a\"b$c'")
    assertEquals(renderArgument("a\nb"), "$'a\\nb'")
    assertEquals(renderArgument("\u001b[2J\u009b1m\u007f\\'"), "$'\\x1b[2J\\u009b1m\\x7f\\\\\\''")
    // Bidi overrides and isolates, which reorder what is displayed, and the Unicode line breaks.
    assertEquals(renderArgument("a\u202eb\u2066c"), "$'a\\u202eb\\u2066c'")
    assertEquals(renderArgument("a\u2028b\u2029c"), "$'a\\u2028b\\u2029c'")
    assertEquals(renderArgument("a\ud83c\udff4\udb40\udc67b"), "$'a🏴\\U000e0067b'")
    assertEquals(renderArgument("日本語 café"), "'日本語 café'")
    // A whole line shown uses the same spelling without the quoting, and keeps a backslash.
    assertEquals(shown("back\\slash\u2028line\ud83d\ude00 a\rb"), "back\\slash\\u2028line\ud83d\ude00 a\\rb")
    // Nothing rendered contains a character that the terminal would act on, whatever the argument
    // held. The test tries every code point, in an argument that already needs quoting.
    (0 to Character.MAX_CODE_POINT).foreach: cp =>
      val out = renderArgument(new String(Character.toChars(cp)) + " ")
      out.codePoints().forEach: rendered =>
        assert(!InvisibleTypes.contains(Character.getType(rendered)), f"U+$cp%04X rendered as $out")

  test("a linked worktree's sharing is confirmed as the start is, and not asked about when the launch does not hold"):
    val timings = LaunchTimings()
    def timedAnswers: Int =
      timings.text(java.time.Instant.EPOCH).linesIterator.count(_.startsWith("waited for the answer about the main"))
    def share(mode: String, answers: Option[String]*): (Boolean, Vector[String]) =
      asked(mode, color = false, answers*)
    def asked(mode: String, color: Boolean, answers: Option[String]*): (Boolean, Vector[String]) =
      val prompts = Vector.newBuilder[String]
      val remaining = answers.iterator
      val reader = Reader(prompts += _, () => if remaining.hasNext then remaining.next() else None, color)
      (confirmSharedVolume(mode, Some(reader), timings), prompts.result())
    val prompt = "\nReuse persistent volume? [Y/n] "
    val explained = sharedVolumeExplained(color = false)
    assertEquals(share("pause", Some("")), (true, Vector(explained, prompt)))
    assertEquals(share("pause", Some("y"))._1, true)
    assertEquals(share("pause", Some("n"))._1, false)
    // EOF declines, as at the hold: nothing was agreed to, so the worktree keeps its own volume.
    assertEquals(share("pause")._1, false)
    assertEquals(share("pause", Some("?"), Some("y")), (true, Vector(explained, prompt, prompt)))
    // Each of the five questions above is timed. A launch that does not hold asks nothing, so it times nothing, and the
    // worktree keeps its own volume.
    assertEquals(timedAnswers, 5)
    assertEquals(share("immediate", Some("y")), (false, Vector()))
    assertEquals(confirmSharedVolume("pause", None, timings), false)
    assertEquals(timedAnswers, 5)
    // Only the sentence that says what sharing shares is gray (HostCommands, "Emphasis").
    // The reader's `color` decides whether it is.
    val tinted = asked("pause", color = true, Some("y"))._2.head
    assert(tinted.startsWith("\nDetected a linked worktree. \u001b[38;5;245mReusing "), tinted)
    assert(tinted.endsWith("MCP state.\u001b[0m\n"), tinted)
    // The volume agreed to is the one that a launch from the main worktree mounts. A linked
    // worktree's reset names that volume with the directory whose reset removes it.
    val main = Paths.get("/src/app")
    assertEquals(mainWorktreeVolume(main, Os.Linux), s"ko-agent-sandbox-persistent-${workspaceIdOf(main, Os.Linux)}")
    assert(mainWorktreeVolumeNote(main, Os.Linux).contains(mainWorktreeVolume(main, Os.Linux)))
    if PosixPaths.readable then assert(mainWorktreeVolumeNote(main, Os.Linux).contains("run --reset in /src/app"))

  test("the clipboard defaults to off, is selected once, and fails closed on anything else"):
    assertEquals(parseCommandLine(List("claude")).map(_.clipboardMode), Right("off"))
    Vector("off", "paste", "bidirectional").foreach: mode =>
      assertEquals(parseCommandLine(List(s"--clipboard=$mode", "claude")).map(_.clipboardMode), Right(mode))
    Vector("", "on", "true", "1", "read", "copy", "both", "PASTE", " paste ").foreach: value =>
      assert(parseCommandLine(List(s"--clipboard=$value")).isLeft, s"'$value' was not refused")
    assert(parseCommandLine(List("--clipboard=paste", "--clipboard=off")).swap.exists(_.contains("twice")))
    // After the command, `--clipboard` is an argument of the command.
    assertEquals(parseCommandLine(List("claude", "--clipboard=paste")).map(_.clipboard), Right(None))

  test("--audio grants each device it names once, off grants none, and fails closed on anything else"):
    assertEquals(parseCommandLine(List("claude")).map(_.mic), Right(false))
    assertEquals(parseCommandLine(List("--audio=mic", "claude")).map(_.mic), Right(true))
    assertEquals(parseCommandLine(List("--audio=off", "claude")).map(_.audio), Right(Some(Vector.empty)))
    assertEquals(parseCommandLine(List("--audio=off", "claude")).map(_.mic), Right(false))
    assertEquals(parseCommandLine(List("--audio=mic,mic")), Left("error: --audio=mic,mic names a device twice"))
    Vector("", "speaker", "on", "MIC", "off,mic", "mic,", " mic").foreach: value =>
      assertEquals(
        parseCommandLine(List(s"--audio=$value")),
        Left(s"error: --audio=$value; the values are off (default), or mic separated by commas"),
      )
    assert(parseCommandLine(List("--audio=mic", "--audio=off")).swap.exists(_.contains("twice")))
    assert(parseCommandLine(List("--mic")).swap.exists(_.contains("unknown option --mic")))
    assertEquals(parseCommandLine(List("claude", "--audio=mic")).map(_.mic), Right(false))

  test("a clipboard mode is refused where the host cannot serve it"):
    import ClipboardRelay.{hostBackend, HostBackend}
    // findOnPath returns the real path, and macOS keeps its temp directory behind /var -> /private/var.
    val bin = java.nio.file.Files.createTempDirectory("clipboard-host").toRealPath()
    def program(name: String, body: String = ""): String =
      val path = bin.resolve(name)
      java.nio.file.Files.writeString(path, body)
      path.toFile.setExecutable(true)
      path.toString
    assertEquals(hostBackend("off", Os.Linux, ""), Right(HostBackend()))
    assert(hostBackend("paste", Os.Linux, bin.toString).isLeft)
    assert(hostBackend("paste", Os.Windows, bin.toString).isLeft)
    val noPs = hostBackend("paste", Os.Mac, bin.toString)
    assert(noPs.swap.exists(_.contains("needs ps")), noPs.toString)
    // The Windows case resolves its shell and executes nothing, so it runs on every host.
    val powershell = program("powershell.exe")
    assertEquals(
      hostBackend("paste", Os.Windows, bin.toString),
      Right(HostBackend(powershell = Some(java.nio.file.Paths.get(powershell)))),
    )
    // From here on, the test executes the fakes as shell scripts, so the rest needs a POSIX host.
    assume(!scala.util.Properties.isWin, "the fake programs are /bin/sh scripts")
    program("ps", "#!/bin/sh\nexit 0\n")
    val mutePs = hostBackend("paste", Os.Mac, bin.toString)
    assert(mutePs.swap.exists(_.contains("pid=,ppid=")), mutePs.toString)
    // A ps that answers the probed arguments with this JVM's own row, pid and parent. The test writes the
    // parent into the script, so the fake tests the parser without the host's own ps.
    val parent = ProcessHandle.current.parent.map[String](_.pid.toString).orElse("1")
    val ps = program("ps", s"#!/bin/sh\nprintf '%s %s\\n' \"$$PPID\" $parent\n")
    assertEquals(hostBackend("paste", Os.Mac, bin.toString), Right(HostBackend(ps = ps)))
    val wlPaste = program("wl-paste")
    assertEquals(hostBackend("paste", Os.Linux, bin.toString), Right(HostBackend(wlPaste = wlPaste, ps = ps)))
    assert(hostBackend("bidirectional", Os.Linux, bin.toString).isLeft, "a bidirectional clipboard without wl-copy")
    val wlCopy = program("wl-copy")
    assertEquals(
      hostBackend("bidirectional", Os.Linux, bin.toString),
      Right(HostBackend(wlPaste = wlPaste, wlCopy = wlCopy, ps = ps)),
    )
    // The backend holds every program found: the relay tries xclip first, and the Wayland pair when xclip fails.
    val xclip = program("xclip")
    assertEquals(
      hostBackend("bidirectional", Os.Linux, bin.toString),
      Right(HostBackend(xclip = xclip, wlPaste = wlPaste, wlCopy = wlCopy, ps = ps)),
    )

  test("the sandbox waits for the proxy's ready line, and a proxy that exits or stalls fails the launch"):
    // The wait reads the run's host log, and a fake podman says whether the proxy runs.
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("proxy-ready").toRealPath()
    // `readyOn`: the log to which the fake writes the proxy's ready line when it answers an inspect, so the
    // wait has asked podman before it reads the line. `stopsOn`: the container runs at the first
    // inspect and is stopped at the next, and the fake writes the ready line to that log with the second answer.
    // `unanswered`: the inspect fails for a container that `container exists` still reports.
    def podman(
      running: Boolean, logs: Option[String] = None, readyOn: Option[Path] = None, stopsOn: Option[Path] = None,
      unanswered: Boolean = false,
    ): String =
      val path = dir.resolve(
        Vector(running, logs.hashCode.toHexString, readyOn.hashCode.toHexString, stopsOn.hashCode.toHexString,
          unanswered).mkString("podman-", "-", ""),
      )
      // `logs` on a container that `--rm` already removed gets podman's own complaint and a failure.
      val relay = logs.fold("echo 'no such container' >&2; exit 125")(text => s"printf '%s' '$text' >&2")
      val readyLine = agentsandbox.egress.AgentEgressProxy.ReadyLine
      val readying = readyOn.fold("")(log => s"; echo '$readyLine' >> '$log'")
      val inspect = stopsOn match
        case Some(log) =>
          s"if [ -e '$path.asked' ]; then echo false; echo '$readyLine' >> '$log'; " +
            s"else touch '$path.asked'; echo true; echo 'sandbox-net 10.89.0.2'; fi"
        case None if unanswered => "echo 'Error: cannot connect to the podman socket' >&2; exit 125"
        case None => s"echo $running; echo 'sandbox-net 10.89.0.2'$readying"
      Files.writeString(
        path,
        s"""#!/bin/sh
           |case "$$1 $$2" in
           |  'container inspect') $inspect ;;
           |  'container exists') ${if unanswered then "exit 125" else "exit 1"} ;;
           |  'logs proxy') $relay ;;
           |  *) exit 9 ;;
           |esac
           |""".stripMargin,
      )
      path.toFile.setExecutable(true)
      path.toString
    val bound = java.time.Duration.ofSeconds(2)
    // The line is stamped as the proxy writes it, between its ruleset lines and an audit line, so the
    // wait must find the line, not the first or the last line.
    val listened = dir.resolve("listened.log")
    Files.writeString(
      listened,
      "2026-08-29T00:00:00Z allow https://a/ read\n" +
        s"2026-08-29T00:00:00Z ${agentsandbox.egress.AgentEgressProxy.ReadyLine}\n" +
        "2026-08-29T00:00:01Z allow a CONNECT -> 192.0.2.1\n",
    )
    // Whether the line arrives before the first inspect or after it, the wait returns the proxy's networks.
    assertEquals(
      awaitProxyReady(podman(running = true), "proxy", listened, bound),
      Right(ProxyReady("sandbox-net 10.89.0.2", Files.readString(listened))),
    )
    // When the line is written and the proxy is gone, the failure shows the proxy's log, not an empty
    // address list.
    val goneAfterReady = awaitProxyReady(podman(running = false), "proxy", listened, bound).swap
      .getOrElse(fail("a proxy gone after its ready line must fail"))
    assert(
      goneAfterReady.startsWith("the egress proxy exited after reporting ready; fix what the lines below report"),
      goneAfterReady,
    )
    assert(goneAfterReady.contains("allow https://a/ read"), goneAfterReady)
    // The proxy runs at one inspect and is stopped at the next, and the line arrives with that answer:
    // the networks that the first inspect read do not show that the proxy is ready.
    val stopped = dir.resolve("stopped.log")
    Files.writeString(stopped, "")
    val cached = awaitProxyReady(podman(running = true, stopsOn = Some(stopped)), "proxy", stopped, bound)
    assert(cached.swap.exists(_.startsWith("the egress proxy exited after reporting ready; ")), cached.toString)
    val later = dir.resolve("later.log")
    Files.writeString(later, "")
    assertEquals(
      awaitProxyReady(podman(running = true, readyOn = Some(later)), "proxy", later, bound).map(_.networks),
      Right("sandbox-net 10.89.0.2"),
    )
    val refused = dir.resolve("refused.log")
    Files.writeString(refused, "2026-08-29T00:00:00Z the leaf certificate names 2 hosts; the ruleset inspects 3\n")
    val reason = awaitProxyReady(podman(running = false), "proxy", refused, bound).swap
      .getOrElse(fail("a refusal must fail"))
    assert(reason.startsWith("the egress proxy exited during startup; fix what the lines below report"), reason)
    assert(reason.contains("names 2 hosts"), reason)
    val unopened = dir.resolve("unopened.log")
    Files.writeString(unopened, "")
    val podmanOnly =
      awaitProxyReady(podman(running = false, logs = Some("cannot open the log")), "proxy", unopened, bound)
    assert(podmanOnly.swap.exists(_.endsWith("cannot open the log")), podmanOnly.toString)
    // Without the host log's text, the heading follows podman's logs, and never says that the proxy exited before
    // listening.
    assert(podmanOnly.swap.exists(_.startsWith("the egress proxy exited during startup; ")), podmanOnly.toString)
    val readyRelayed = awaitProxyReady(
      podman(running = false, logs = Some(agentsandbox.egress.AgentEgressProxy.ReadyLine)), "proxy", unopened, bound,
    )
    assert(readyRelayed.swap.exists(_.startsWith("the egress proxy exited after reporting ready; ")), readyRelayed)
    val missing = awaitProxyReady(podman(running = false), "proxy", dir.resolve("missing.log"), bound)
    assert(missing.swap.exists(_.contains(s"${dir.resolve("missing.log")} is missing, and podman")), missing)
    val vanished = awaitProxyReady(podman(running = false), "proxy", unopened, bound)
    assert(vanished.swap.exists(_.contains(s"nothing was written to $unopened")), vanished.toString)
    assert(!vanished.swap.exists(_.contains("no such container")), vanished.toString)
    // The proxy may open its log and exit before its first write, so an empty log names no cause.
    assert(vanished.swap.exists(_.endsWith("podman had already removed the container and its logs")), vanished)
    // A log that cannot be read says nothing of what the proxy wrote.
    val unreadable = dir.resolve("unreadable.log")
    Files.writeString(unreadable, "the proxy's refusal\n")
    Files.setPosixFilePermissions(unreadable, java.util.Set.of())
    if !Files.isReadable(unreadable) then
      val unread = awaitProxyReady(podman(running = false), "proxy", unreadable, bound)
      assert(unread.swap.exists(_.contains(s"$unreadable could not be read (")), unread)
      assert(!unread.swap.exists(_.contains("nothing was written")), unread)
    // A log in a directory that cannot be searched is reported the same way; a type check would call it absent.
    val unsearched = Files.createDirectory(dir.resolve("unsearched"))
    val hidden = Files.writeString(unsearched.resolve("proxy.log"), "the proxy's refusal\n")
    Files.setPosixFilePermissions(unsearched, java.nio.file.attribute.PosixFilePermissions.fromString("r--------"))
    try
      if !Files.exists(hidden) then
        val unread = awaitProxyReady(podman(running = false), "proxy", hidden, bound)
        assert(unread.swap.exists(_.contains(s"$hidden could not be read (")), unread)
    finally
      Files.setPosixFilePermissions(unsearched, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
    val silent = awaitProxyReady(podman(running = true), "proxy", unopened, bound).swap
      .getOrElse(fail("a stall must fail"))
    assert(silent.startsWith("the egress proxy did not report ready within 2s; launch again"), silent)
    // The launch creates the log before the proxy starts, so a missing log is one the launch cannot observe.
    val vanishedLog = dir.resolve("vanished-log.log")
    val unobserved = awaitProxyReady(podman(running = true), "proxy", vanishedLog, bound).swap
    val unobservedStart =
      s"the launcher cannot tell whether the egress proxy is ready, because $vanishedLog is missing; keep the log"
    assert(unobserved.exists(_.startsWith(unobservedStart)), unobserved.toString)
    // A ready line written during the inspect that ends past the deadline still counts: the timeout reads again.
    val slow = dir.resolve("podman-slow")
    val lateLog = Files.writeString(dir.resolve("late.log"), "")
    Files.writeString(
      slow,
      s"""#!/bin/sh
         |case "$$1 $$2" in
         |  'container inspect') sleep 1.3; echo true; echo 'sandbox-net 10.89.0.2'
         |    if [ -e '$slow.asked' ]; then echo '${agentsandbox.egress.AgentEgressProxy.ReadyLine}' >> '$lateLog'
         |    else touch '$slow.asked'; fi ;;
         |  *) exit 9 ;;
         |esac
         |""".stripMargin,
    )
    slow.toFile.setExecutable(true)
    assertEquals(
      awaitProxyReady(slow.toString, "proxy", lateLog, bound).map(_.networks),
      Right("sandbox-net 10.89.0.2"),
    )
    // A running proxy's log that cannot be read ends the wait with the read error: the launch cannot see a ready line.
    if !Files.isReadable(unreadable) then
      val blind = awaitProxyReady(podman(running = true), "proxy", unreadable, bound).swap
        .getOrElse(fail("an unreadable log must fail"))
      assert(blind.startsWith("the launcher cannot tell whether the egress proxy is ready, because "), blind)
      assert(blind.contains(s"$unreadable could not be read (") && !blind.contains("within 2s"), blind)
    // A podman that does not answer the inspect is reported as such, not taken for a proxy that exited, though the
    // ready line is there.
    val stalling = dir.resolve("podman-stalling")
    Files.writeString(stalling, "#!/bin/sh\nexec sleep 30\n")
    stalling.toFile.setExecutable(true)
    val stalled = awaitProxyReady(stalling.toString, "proxy", listened, java.time.Duration.ofMillis(500)).swap
      .getOrElse(fail("a podman that does not answer must fail"))
    assert(stalled.startsWith(s"$PodmanStalled\n"), stalled)
    // A failed inspect of a container that podman does not report gone says nothing of the proxy's exit.
    val unasked = awaitProxyReady(podman(running = false, unanswered = true), "proxy", unopened, bound).swap
      .getOrElse(fail("a failed inspect must fail"))
    assert(unasked.startsWith("could not ask podman whether the egress proxy runs\n"), unasked)
    assert(unasked.contains("cannot connect to the podman socket") && !unasked.contains("exited"), unasked)

  test("the attached start ends its wait on a failed inspect unless podman reports the container gone"):
    assume(!scala.util.Properties.isWin, "the fake podman is a /bin/sh script")
    val dir = Files.createTempDirectory("proxy-start").toRealPath()
    // The client stays attached; the inspect fails, and `container exists` exits with `exists`.
    def podman(exists: Int): String =
      val path = dir.resolve(s"podman-$exists")
      Files.writeString(
        path,
        s"""#!/bin/sh
           |case "$$1 $$2" in
           |  'start --attach') exec sleep 30 ;;
           |  'container inspect') echo 'Error: cannot connect to the podman socket' >&2; exit 125 ;;
           |  'container exists') exit $exists ;;
           |  *) exit 9 ;;
           |esac
           |""".stripMargin,
      )
      path.toFile.setExecutable(true)
      path.toString
    val credential = agentsandbox.egress.BrokeredCredential(
      agentsandbox.egress.CredentialGrammar.parseBinding("A@api.github.com").fold(fail(_), identity), "PHa", "va",
    )
    val present = startProxyContainer(podman(0), "proxy", Seq(credential))(Right("ready")).swap
      .getOrElse(fail("a failed inspect of a present container must fail"))
    assert(present.startsWith("could not ask podman whether the egress proxy container started\n"), present)
    assert(present.contains("cannot connect to the podman socket"), present)
    // `--rm` removes a proxy that ran and exited, and the readiness wait reports why.
    assertEquals(startProxyContainer(podman(1), "proxy", Seq(credential))(Right("ready")), Right("ready"))

  test("an --accept-any-login proxy's input stays open once it is ready: it gets the answer, or only the input's end"):
    assume(!scala.util.Properties.isWin)
    val directory = Files.createTempDirectory("answered")
    val received = directory.resolve("received")
    val podman = directory.resolve("podman")
    Files.writeString(
      podman,
      s"""#!/bin/sh
         |case "$$1" in
         |  start) while read -r line; do echo "$$line" >> $received; done; echo end >> $received ;;
         |  container) echo running ;;
         |esac
         |""".stripMargin,
    )
    podman.toFile.setExecutable(true)
    def input() = startAnsweredProxy(podman.toString, "proxy")(Right(ProxyReady("", "log")))
      .fold(fail(_), _.input.getOrElse(fail("the input is not kept")))
    def receivedNow() = if Files.exists(received) then Files.readString(received) else ""
    val answered = input()
    assertEquals(receivedNow(), "")
    answered.writeLine("claude:email=a@example.com")
    val deadline = System.nanoTime() + 5_000_000_000L
    while receivedNow().isEmpty && System.nanoTime() < deadline do Thread.sleep(20)
    assertEquals(receivedNow(), "claude:email=a@example.com\n")
    answered.close()
    // A proxy that does not become ready leaves no client behind.
    val refused = startAnsweredProxy(podman.toString, "proxy")(Left("not ready"))
    assertEquals(refused, Left("not ready"))

  test("this build includes the proxy for --serve-proxy-on-host: its resources load"):
    // Class initialization reads /defaults eagerly, so nonEmpty proves that the resources are on this
    // classpath, which is the same classpath that the assembled jar packages.
    assert(agentsandbox.egress.RulesetHelper.CatalogLines.nonEmpty)

  test("the image's Maven settings name the proxy the launcher names"):
    // Maven takes no property in <port>, so the file spells the address a second time.
    val settings = Files.readString(Paths.get("container/ko-agent-sandbox/m2/settings.xml"))
    def element(name: String): Vector[String] =
      s"<$name>([^<]*)</$name>".r.findAllMatchIn(settings).map(_.group(1)).toVector
    assertEquals(element("host"), Vector(EgressProxyHost))
    assertEquals(element("port"), Vector(EgressProxyPort.toString))
    assertEquals(element("protocol"), Vector("https"))

  test("--help documents every option the options file can hold, and no KO_AGENT_SANDBOX_* variable"):
    FileOptionNames.foreach(option => assert(UsageText.contains(s"  $option"), option))
    // The launcher reads none of these variables. The variables it sets are documented where their
    // reader is: the agent instructions, for RUN_ON_HOST also the image's shim, and for AUDIO the entrypoint.
    assertEquals("KO_AGENT_SANDBOX_[A-Z_]+".r.findAllIn(UsageText).toSet, Set.empty[String])

  test("--help covers the management actions, workspace modes, egress profiles and host programs"):
    val documentedActions = "(?m)^  (--[a-z-]+)(?:[ =\\[]|$)".r
      .findAllMatchIn(UsageText).map(_.group(1)).toSet
    assertEquals(
      documentedActions,
      ManagementActions ++ FileOptionNames ++
        Set("--egress-check", ResetLoginAction, NoOptionsFileOption, agentsandbox.egress.LoginSelection.AnyOption),
    )
    Vector(WorkspaceModes, WorkspaceBackends, Vector(UnixSocketValue, NoUnixSocketValue)).foreach: pair =>
      assert(UsageText.contains(s"--workspace=${pair.mkString("|")}\n"), UsageText)
    assert(UsageText.contains(s"--clipboard=${ClipboardModes.mkString("|")}"), UsageText)
    assert(UsageText.contains(s"--nesting=${NestingModes.mkString("|")}"), UsageText)
    assert(UsageText.contains(s"--session-start=${SessionStartModes.mkString("|")}"), UsageText)
    assert(UsageText.contains(s"--egress=${agentsandbox.egress.RulesetHelper.Profiles.mkString("|")}"), UsageText)
    assert(UsageText.contains(RunOnHostPrograms.mkString(" / ")), UsageText)

  test("the proxy address is read for the right network only"):
    val output =
      "ko-agent-egress-app-abc123-1a2b3c4d 10.89.0.2\n" +
        "ko-agent-sandbox-app-abc123-1a2b3c4d 10.89.1.2\n"
    assertEquals(addressOn(output, "ko-agent-sandbox-app-abc123-1a2b3c4d"), Some("10.89.1.2"))
    assertEquals(addressOn(output, "ko-agent-egress-app-abc123-1a2b3c4d"), Some("10.89.0.2"))
    assertEquals(addressOn(output, "missing"), None)

  test("build commands run in dependency order with the pinned base tag"):
    val commands = buildCommands("podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid")
    val stageTags = sandboxStageTagCommands("podman", "1.2-3")
    assertEquals(commands.map(_.last), Vector(
      "debian-temurin",
      "debian-coursier",
      "ko-agent-sandbox",
    ) ++ stageTags.map(_.last) ++ Vector(
      "debian-graalvm",
      "ko-agent-egress-proxy",
      "ko-agent-egress-proxy",
      "ko-agent-fs",
      "ko-agent-fs",
    ))
    def building(image: String): Vector[String] =
      commands.find(command => buildOutputImages(Vector(command)) == Vector(image)).get
    val temurin = building("debian-temurin:1.2-3")
    val coursier = building("debian-coursier:1.2-3")
    val graalvm = building("debian-graalvm:1.2-3")
    val sandbox = building(SandboxImage)
    val proxyBuild = building(ProxyBuildImage)
    val proxy = building(ProxyImage)
    val fsBuild = building(KoAgentFsBuildImage)
    val fs = building(KoAgentFsImage)
    assertEquals(commands.slice(3, 3 + stageTags.size), stageTags)
    assert(!temurin.contains("--build-arg"))
    assert(proxyBuild.containsSlice(Seq("--target", "build")))
    commands.foreach(command => assert(!command.contains("--save-stages")))
    (Vector(coursier, sandbox, graalvm, proxyBuild, proxy) ++ stageTags).foreach: command =>
      assert(command.containsSlice(Seq("--build-arg", "IMG_TAG_VER=1.2-3")))
    assert(fsBuild.containsSlice(Seq("--target", "build")))
    Vector(fsBuild, fs).foreach: command =>
      assert(command.containsSlice(Seq("--build-arg", "KO_AGENT_FS_SOURCE_ID=sourceid")))
      assert(!command.exists(_.startsWith("IMG_TAG_VER=")))
    // Only the sandbox image has stages that can run at once.
    assertEquals(commands.filter(_.contains("--jobs")), Vector(sandbox))
    assert(sandbox.containsSlice(Seq("--jobs", SandboxBuildJobs)))
    // The digest is both a build arg and a --label (buildCommands gives the reason).
    assert(sandbox.containsSlice(Seq("--build-arg", "BUNDLE_ID=sandboxid")))
    assert(proxy.containsSlice(Seq("--build-arg", "BUNDLE_ID=proxyid")))
    assert(sandbox.containsSlice(Seq("--label", s"$BundleLabel=sandboxid")))
    assert(proxy.containsSlice(Seq("--label", s"$BundleLabel=proxyid")))
    (Vector(temurin, coursier, graalvm, proxyBuild, fsBuild, fs) ++ stageTags).foreach: command =>
      assert(!command.exists(_.startsWith("BUNDLE_ID=")))
      assert(!command.exists(_.startsWith(s"$BundleLabel=")))
    // debian-coursier carries the bases' identity, which --update checks; the image has no Containerfile LABEL.
    assert(coursier.containsSlice(Seq("--label", s"$BaseBundleLabel=baseid")))
    // A stage tag build with a --label would commit a new image (sandboxStageTagCommands).
    (Vector(temurin, graalvm, proxyBuild, fsBuild, fs) ++ stageTags).foreach: command =>
      assert(!command.contains("--label"))

  test("--build and --update refresh exactly the remote sources their Containerfiles use"):
    val readContainerfile: String => String = BundledBuildContext.resource
    val localImages = managedImageTags("1.2-3").toSet
    val buildCommands = ImageBuilds.buildCommands(
      "podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid",
    )
    val buildImages = remoteImagesForBuildCommands(buildCommands, readContainerfile, localImages)
    def repository(image: String): String = image.take(image.lastIndexOf(':'))
    assertEquals(
      buildImages.map(repository),
      Vector(
        "docker.io/library/debian",
        "gcr.io/distroless/base-debian13",
        "docker.io/library/rust",
      ),
    )
    assertEquals(
      remoteImagesForBuildCommands(
        updateCommands("podman", "1.2-3", "sandboxid"), readContainerfile, localImages,
      ),
      Vector.empty,
    )
    assertEquals(
      remoteImagePullCommands("podman", buildImages),
      buildImages.map(image => Vector("podman", "pull", image, "--quiet")),
    )
    val generated = buildCommands ++ updateCommands("podman", "1.2-3", "sandboxid") ++
      selfTestBuildCommands("podman", "test-rust", "sourceid", "selftestid")
    generated.foreach: command =>
      assertEquals(command.filter(_.startsWith("--pull")), Vector(NoRegistryLookup), command.mkString(" "))

  test("self-test builds refresh no remote source of their own"):
    // --self-test pulls nothing (selfTest). Pulling nothing is sound only while every remote source of its
    // Containerfile is one that --build pulls. The Rust version read from ko-agent-fs's Containerfile
    // makes the two references the same, and a base of its own here would never be refreshed.
    val readContainerfile: String => String = BundledBuildContext.resource
    val localImages = managedImageTags("1.2-3").toSet
    val context = Files.createTempDirectory("self-test-sources")
    Files.writeString(
      Files.createDirectories(context.resolve("ko-agent-fs")).resolve("Containerfile"),
      readContainerfile("ko-agent-fs/Containerfile"),
    )
    val rustVersion = pinnedRustVersion(context)
    val buildImages = remoteImagesForBuildCommands(
      ImageBuilds.buildCommands("podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid"),
      readContainerfile,
      localImages,
    )
    val selfTestImages = remoteImagesForBuildCommands(
      selfTestBuildCommands("podman", rustVersion, "sourceid", "selftestid"),
      readContainerfile,
      localImages,
    )
    assert(selfTestImages.nonEmpty)
    assert(selfTestImages.forall(buildImages.contains), s"$selfTestImages not among $buildImages")

  test("an echoed command shows each word unambiguously on one line, a script argument included"):
    import HostCommands.shellWord
    assertEquals(shellWord("/opt/podman/bin/podman"), "/opt/podman/bin/podman")
    assertEquals(shellWord("--format"), "--format")
    assertEquals(shellWord("{{.Id}}"), "'{{.Id}}'")
    assertEquals(shellWord("set -eu\npodman rm x >/dev/null"), "'set -eu\\npodman rm x >/dev/null'")
    assertEquals(shellWord("it's\tnot\\"), "'it'\\''s\\tnot\\\\'")
    assertEquals(shellWord("C:\\new"), "'C:\\\\new'")
    assertNotEquals(shellWord("\\n"), shellWord("\n"))
    assertEquals(shellWord("it's"), "'it'\\''s'")
    assertEquals(shellWord(""), "''")
    import HostCommands.renderCommand
    val pull = Vector("/opt/podman/bin/podman", "pull", "docker.io/library/debian:13.6-slim", "--quiet")
    val announced = Map("/opt/podman/bin/podman" -> "podman")
    assertEquals(renderCommand(pull, announced), "+ podman pull docker.io/library/debian:13.6-slim --quiet")
    assertEquals(
      renderCommand(pull, Map.empty),
      "+ /opt/podman/bin/podman pull docker.io/library/debian:13.6-slim --quiet",
    )
    assertEquals(renderCommand(Vector("rm", "-rf", "/a b"), announced), "+ rm -rf '/a b'")
    val script = "set -eu\nsudo sh -c 'echo user_allow_other >> /etc/fuse.conf'\n"
    val rendered = renderCommand(Vector("podman", "machine", "ssh", script), Map.empty)
    assert(!rendered.contains('\n'), rendered)
    assert(rendered.startsWith("+ podman machine ssh 'set -eu\\nsudo"), rendered)
    val inError = HostCommands.commandWords(Vector("podman", "machine", "ssh", script), Map.empty)
    assert(!inError.contains('\n'), inError)
    assert(inError.startsWith("podman machine ssh 'set -eu\\nsudo"), inError)
    assertEquals(
      HostCommands.commandWords(pull, announced),
      "podman pull docker.io/library/debian:13.6-slim --quiet",
    )

  test("a --quiet pull's verdict comes from the image id before and after"):
    val old = "sha256:7e3898f7b011a107d0ef7393d5f604a6e0c0ff05ac4f2476630a8af21059ec9b"
    val now = "sha256:e46eecd22d3291011dd3f0b1c627d5a7222406fc1429e537bf0e6a2bd9f55c92"
    assertEquals(pullVerdict(Some(old), Some(old)), "up to date")
    assertEquals(pullVerdict(Some(old), Some(now)), "tag updated; was 7e3898f7b011")
    assertEquals(pullVerdict(None, Some(now)), "tag added")
    assertEquals(pullVerdict(Some(old), None), "no local image after the pull")

  test("the optional builds run after the rest, and the first failure among them ends only the optional ones"):
    val context = Files.createTempDirectory("build-context")
    var ran = Vector.empty[String]
    def execute(dir: Path, command: Vector[String]): Int =
      assertEquals(dir, context)
      ran :+= command.last
      if command.last.startsWith("fails") then 1 else 0
    val failure = runBuilds(
      context,
      Vector(Vector("podman", "build", "sandbox")),
      optional = Vector(Vector("podman", "build", "bpf-cache"), Vector("podman", "build", "fails-bpf"),
        Vector("podman", "build", "after")),
      execute = execute,
    )
    assertEquals(ran, Vector("sandbox", "bpf-cache", "fails-bpf"), "the optional ones stop at the first failure")
    assertEquals(failure, Some(s"build failed: ${shownCommand(Vector("podman", "build", "fails-bpf"))}"))
    assert(!Files.exists(context), "the context is removed either way")
    val clean = Files.createTempDirectory("build-context")
    assertEquals(runBuilds(clean, Vector.empty, optional = Vector(Vector("podman", "build", "ok")), (_, _) => 0), None)
    assert(!Files.exists(clean))

  test("remote image parsing reads every pattern the bundled Containerfiles use"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """# a comment
          |ARG REGISTRY=example.invalid
          |ARG NAME=first
          |ARG NAME=second
          |ARG SUPPLIED
          |from ${REGISTRY}/one/${NAME}:current as build
          |FROM local-base:${SUPPLIED}
          |FROM scratch
          |ARG REGISTRY
          |# toolPermission=always-proceed is a comment here, not a directive
          |RUN --mount=type=cache,target=/build/target \
          |    --mount=type=cache,target=/usr/local/cargo/registry \
          |    cargo build
          |COPY --chown=nonroot:nonroot app /build/app
          |COPY --from=${REGISTRY}/two/program:latest /program /program
          |COPY --from=build /a /b
          |""".stripMargin,
        Map("SUPPLIED" -> "1"),
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/one/second:current", "example.invalid/two/program:latest")),
    )

  test("an image reaches the build through a mount or a continued COPY, and is refreshed too"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """FROM example.invalid/base:1 AS build
          |RUN --mount=type=bind,from=example.invalid/mounted:2,target=/m true
          |COPY \
          |  --from=example.invalid/program:3 /a /b
          |RUN --mount=type=cache,target=/build/target \
          |    --mount=type=bind,from=example.invalid/continued:4,target=/m \
          |    cargo build
          |FROM scratch
          |RUN --mount=type=bind,from=build,target=/m true
          |RUN --mount=type=bind,from=0,target=/m true
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector(
        "example.invalid/base:1",
        "example.invalid/mounted:2",
        "example.invalid/program:3",
        "example.invalid/continued:4",
      )),
    )

  test("from= in an instruction's own words is not an image source"):
    // Scanning every line for from= would make --build reach a registry for a string that a RUN
    // merely prints. Only the option words of a COPY or RUN name an image.
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """FROM example.invalid/base:1
          |RUN echo from=example.invalid/program:1
          |LABEL note="see" from=example.invalid/program:2
          |RUN cargo build --mount=type=bind,from=example.invalid/program:3
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/base:1")),
    )

  test("a FROM reads the global arguments, not a later stage's"):
    // Sharing one scope would make --build refresh two.invalid while the build itself pulls one.invalid.
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """ARG REGISTRY=one.invalid
          |FROM scratch
          |ARG REGISTRY=two.invalid
          |FROM ${REGISTRY}/program:1
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("one.invalid/program:1")),
    )
    // ko-agent-sandbox declares ARG IMG_TAG_VER twice for this (ContainerfileSources has the scope rule).
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """ARG REGISTRY=one.invalid
          |FROM ${REGISTRY}/base:1
          |ARG REGISTRY
          |ARG VERSION=2.0
          |COPY --from=${REGISTRY}/program:${VERSION} /t /t
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("one.invalid/base:1", "one.invalid/program:2.0")),
    )
    val unshared = remoteImagesInContainerfile(
      "Containerfile",
      "ARG REGISTRY=one.invalid\nFROM scratch\nCOPY --from=${REGISTRY}/program:1 /t /t\n",
      Map.empty,
      LauncherBuiltImages,
      None,
    )
    assert(unshared.swap.exists(_.contains("no value for build-image variable")), unshared.toString)

  test("a stage built on an earlier one keeps the arguments that stage declared"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """FROM scratch AS base
          |ARG REGISTRY=example.invalid
          |FROM base
          |COPY --from=${REGISTRY}/program:1 /t /t
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/program:1")),
    )
    // An unrelated stage inherits nothing, and the result still says so rather than guessing.
    val unrelated = remoteImagesInContainerfile(
      "Containerfile",
      """FROM scratch AS base
        |ARG REGISTRY=example.invalid
        |FROM scratch
        |COPY --from=${REGISTRY}/program:1 /t /t
        |""".stripMargin,
      Map.empty,
      LauncherBuiltImages,
      None,
    )
    assert(unrelated.swap.exists(_.contains("no value for build-image variable")), unrelated.toString)

  test("a short image name is identified, not discarded"):
    Vector("FROM alpine:3.20\n", "FROM scratch\nCOPY --from=busybox:1.36 /b /b\n",
      "FROM scratch\nRUN --mount=type=bind,from=busybox:1.36,target=/m true\n",
    ).foreach: text =>
      val refused = remoteImagesInContainerfile("Containerfile", text, Map.empty, LauncherBuiltImages, None)
      assert(refused.swap.exists(_.contains("unqualified image source")), s"$text -> $refused")
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        "FROM scratch AS one\nFROM local-base:1\nCOPY --from=one /a /b\nCOPY --from=0 /c /d\n",
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector.empty),
    )

  test("a reference naming its registry is refreshed, one naming a launcher image is not"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """FROM localhost/registry-held:1
          |FROM MyRegistry/uppercase-host:1
          |FROM registry.example:5000/ported:1
          |FROM localhost/local-base:1
          |FROM local-base:1
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector(
        "localhost/registry-held:1",
        "MyRegistry/uppercase-host:1",
        "registry.example:5000/ported:1",
      )),
    )
    // A declared local image is not pulled even when it is spelled with its registry.
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        "FROM registry.example/base:1\n",
        Map.empty,
        Set("registry.example/base:1"),
        None,
      ),
      Right(Vector.empty),
    )
    // Either spelling names the image whichever spelling the caller declared, so both sides of
    // the comparison use the same normalization.
    Vector(Set("localhost/base:1"), Set("base:1")).foreach: local =>
      assertEquals(
        remoteImagesInContainerfile(
          "Containerfile",
          "FROM localhost/base:1\nFROM base:1\n",
          Map.empty,
          local,
          None,
        ),
        Right(Vector.empty),
        local.toString,
      )

  test("an unnamed stage keeps its arguments for a descendant that names its position"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        """FROM scratch
          |ARG REGISTRY=example.invalid
          |FROM 0
          |ARG VERSION=2
          |FROM 1
          |COPY --from=${REGISTRY}/program:${VERSION} /t /t
          |""".stripMargin,
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/program:2")),
    )

  test("a targeted build reads only the stages it reaches"):
    val twoStages =
      """ARG REACHED=example.invalid
        |FROM ${REACHED}/base:1 AS build
        |FROM ${UNPASSED}/later:2
        |COPY --from=${UNPASSED}/program:3 /t /t
        |""".stripMargin
    val targeted = Vector(
      Vector("podman", "build", "--target", "build", "-t", "out:1", "ctx"),
    )
    assertEquals(
      remoteImagesForBuildCommands(targeted, _ => twoStages, Set.empty),
      Vector("example.invalid/base:1"),
    )
    // Without the target, the same Containerfile reaches the stage whose argument is unpassed.
    val whole = remoteImagesInContainerfile("Containerfile", twoStages, Map.empty, Set.empty, None)
    assert(whole.swap.exists(_.contains("${UNPASSED}")), whole.toString)

    val threeStages =
      """FROM example.invalid/zero:1 AS zero
        |FROM example.invalid/one:2 AS one
        |FROM example.invalid/two:3
        |""".stripMargin
    val refused =
      remoteImagesInContainerfile("Containerfile", threeStages, Map.empty, Set.empty, Some("absent"))
    assert(refused.swap.exists(_.contains("no build target stage absent")), refused.toString)
    // A later target reads every stage before it too, as an untargeted build reads every stage.
    Vector(
      Vector("zero", "0") -> Vector("example.invalid/zero:1"),
      Vector("one", "1") -> Vector("example.invalid/zero:1", "example.invalid/one:2"),
      Vector("2") -> Vector("example.invalid/zero:1", "example.invalid/one:2", "example.invalid/two:3"),
    ).foreach: (stops, expected) =>
      stops.foreach: stop =>
        assertEquals(
          remoteImagesInContainerfile("Containerfile", threeStages, Map.empty, Set.empty, Some(stop)),
          Right(expected),
          stop,
        )
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        "FROM example.invalid/only:1 AS only\n",
        Map.empty,
        Set.empty,
        Some("only"),
      ),
      Right(Vector("example.invalid/only:1")),
    )

  test("a stage alias is matched exactly, as Buildah matches it"):
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        "FROM scratch AS Build\nARG R=example.invalid\nFROM Build\nCOPY --from=${R}/t:1 /t /t\n",
        Map.empty,
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/t:1")),
    )
    val mismatched = remoteImagesInContainerfile(
      "Containerfile",
      "FROM scratch AS Build\nARG R=example.invalid\nFROM build\nCOPY --from=${R}/t:1 /t /t\n",
      Map.empty,
      LauncherBuiltImages,
      None,
    )
    assert(mismatched.swap.exists(_.contains("unqualified image source build")), mismatched.toString)
    val expanded = remoteImagesInContainerfile(
      "Containerfile",
      "ARG N=one\nFROM scratch AS ${N}\n",
      Map.empty,
      LauncherBuiltImages,
      None,
    )
    assert(expanded.swap.exists(_.contains("unsupported stage alias")), expanded.toString)

  test("remote image parsing refuses a pattern it does not resolve"):
    // podman accepts every one of these Containerfiles. Approximating them could skip a refresh
    // silently, so each one has to stop the action instead.
    Vector(
      "FROM example.invalid/base:${UNSET}\n" -> "no value for build-image variable ${UNSET}",
      "ARG V=1.0\nFROM example.invalid/base:$V\n" -> "unsupported build-image variable",
      "ARG V=1.0 # pin\nFROM example.invalid/base:${V}\n" -> "unsupported ARG instruction",
      "ARG A=1.0 B=2.0\nFROM example.invalid/base:${A}\n" -> "unsupported ARG instruction",
      "ARG V=\"1.0\"\nFROM example.invalid/base:${V}\n" -> "unsupported ARG instruction",
      "FROM --platform=linux/arm64 example.invalid/base:1\n" -> "unsupported FROM instruction",
      "ARG V=1.0 \\\n  W=2.0\n" -> "continued instruction",
      "FROM \\\n  example.invalid/base:1\n" -> "continued instruction",
      "# escape=`\nCOPY `\n  --from=example.invalid/program:1 /a /b\n" -> "unsupported parser directive",
      "# syntax=docker/dockerfile:1\nFROM example.invalid/base:1\n" -> "unsupported parser directive",
      "FROM scratch\nRUN <<EOF\nCOPY --from=example.invalid/not-an-image:1 /a /b\nEOF\n" ->
        "unsupported here-document",
    ).foreach: (text, expected) =>
      val refused = remoteImagesInContainerfile("Containerfile", text, Map.empty, LauncherBuiltImages, None)
      assert(refused.swap.exists(_.contains(expected)), s"$text -> $refused")

  test("every generated build command uses only flags the remote-source scan reads"):
    val generated = buildCommands("podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid") ++
      updateCommands("podman", "1.2-3", "sandboxid") ++
      selfTestBuildCommands("podman", "test-rust", "sourceid", "selftestid")
    generated.foreach: command =>
      val operands = command.drop(2).init
      operands.filter(_.startsWith("-")).foreach: flag =>
        assert(BuildCommandFlags.contains(flag), s"$flag in ${command.mkString(" ")}")
      operands.sliding(2).foreach:
        case Vector("--build-arg", value) =>
          assert(value.contains('='), s"--build-arg $value in ${command.mkString(" ")}")
        case _ => ()

  test("the uid/gid mapping warm-up creates a container under the launch's mapping and never starts it"):
    // podman keeps the re-owned copy per uid/gid mapping, so a warm-up under another one would warm nothing.
    val create = warmUpCreateCommand("podman", SandboxImage)
    assertEquals(create.take(2), Vector("podman", "create"))
    assertEquals(create.filter(_.startsWith("--userns")), Vector(UidGidMapping))
    assertEquals(create.last, SandboxImage)

  test("a build argument reaches only the references declared before it"):
    // podman expands an ARG that no earlier declaration named to the empty string. The scan refuses it
    // instead, so that no broken reference is built.
    val early = remoteImagesInContainerfile(
      "Containerfile",
      "FROM example.invalid/base:${LATER}\nARG LATER=default\n",
      Map("LATER" -> "override"),
      LauncherBuiltImages,
      None,
    )
    assert(early.isLeft, early.toString)
    assertEquals(
      remoteImagesInContainerfile(
        "Containerfile",
        "ARG LATER=default\nFROM example.invalid/base:${LATER}\n",
        Map("LATER" -> "override"),
        LauncherBuiltImages,
        None,
      ),
      Right(Vector("example.invalid/base:override")),
    )

  test("update rebuilds only the sandbox image, without cache, then tags its stages from that build"):
    val commands = updateCommands("podman", "1.2-3", "sandboxid")
    assert(commands.forall(_.last == "ko-agent-sandbox"), commands.toString)
    assertEquals(buildOutputImages(commands), SandboxImage +: SandboxDownloadStages.map(sandboxStageImage))
    assert(commands.head.contains("--no-cache"))
    assert(commands.head.containsSlice(Seq("--jobs", SandboxBuildJobs)))
    assert(commands.head.containsSlice(Seq("--build-arg", "BUNDLE_ID=sandboxid")))
    assert(commands.head.containsSlice(Seq("--label", s"$BundleLabel=sandboxid")))
    assertEquals(commands.tail, sandboxStageTagCommands("podman", "1.2-3"))

  test("build cleanup removes replaced ids and launcher tags from older versions"):
    val builds = buildCommands("podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid")
    assertEquals(
      buildOutputImages(builds),
      buildImageTags("1.2-3"),
    )
    assertEquals(
      staleVersionedBaseImageTags(
        Vector(
          TaggedImage("localhost/debian-temurin:1.1-2", "temurin-old"),
          TaggedImage("debian-coursier:1.1-2", "coursier-old"),
          TaggedImage("localhost/debian-graalvm:1.1-2", "graalvm-old"),
          TaggedImage("localhost/debian-temurin:1.2-3", "temurin-current"),
          TaggedImage("localhost/ko-agent-sandbox:latest", "sandbox-current"),
          TaggedImage("ko-agent-sandbox:mine", "custom-sandbox"),
          TaggedImage("ko-agent-egress-proxy:mine", "custom-proxy"),
          TaggedImage("ko-agent-self-test:latest", "self-test"),
          TaggedImage("example.invalid/ko-agent-sandbox:old", "other-project"),
        ),
        buildImageTags("1.2-3"),
      ),
      Vector(
        TaggedImage("localhost/debian-graalvm:1.1-2", "graalvm-old"),
        TaggedImage("debian-coursier:1.1-2", "coursier-old"),
        TaggedImage("localhost/debian-temurin:1.1-2", "temurin-old"),
      ),
    )
    assertEquals(
      supersededImageRemoveCommands(
        "podman",
        Vector("fs-old", "proxy-old", "base-old", "coursier-old", "temurin-old"),
        Vector("base-current", "proxy-current", "fs-current"),
      ),
      Vector(
        Vector("podman", "image", "rm", "--ignore", "fs-old"),
        Vector("podman", "image", "rm", "--ignore", "proxy-old"),
        Vector("podman", "image", "rm", "--ignore", "base-old"),
        Vector("podman", "image", "rm", "--ignore", "coursier-old"),
        Vector("podman", "image", "rm", "--ignore", "temurin-old"),
      ),
    )
    assertEquals(
      protectedImageNames(
        managedImageTags("1.2-3"),
        Vector(TaggedImage("localhost/ko-agent-self-test:latest", "self-test-old")),
      ),
      managedImageTags("1.2-3").filterNot(_ == "ko-agent-self-test:latest"),
    )

  test("an image cleanup names each kind of removal once, and the retry of images that containers use once"):
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "the stub podman is a /bin/sh script")
    val dir = Files.createTempDirectory("superseded-cleanup").toRealPath()
    val podman = dir.resolve("podman")
    Files.writeString(
      podman,
      """#!/bin/sh
        |case "$*" in
        |  "image ls"*) printf 'localhost/ko-agent-sandbox:latest\tsandbox-current\n' ;;
        |  *proxy-old) echo 'image is busy' >&2; exit 1 ;;
        |  *fs-old|*bpf-old)
        |    echo "Error: image used by 7$(printf '%063d' 0): image is in use by a container" >&2; exit 1 ;;
        |esac
        |""".stripMargin,
    )
    podman.toFile.setExecutable(true)
    val stub = podman.toString
    val captured = java.io.ByteArrayOutputStream()
    val saved = System.err
    val remaining =
      try
        System.setErr(java.io.PrintStream(captured, true))
        removeSupersededImages(
          stub,
          Vector("fs-old", "proxy-old", "bpf-old", "sandbox-current"),
          Vector("ko-agent-sandbox:latest"),
          Vector(
            TaggedImage("debian-coursier:1.1-2", "coursier-old"),
            TaggedImage("localhost/debian-temurin:1.1-2", "temurin-old"),
          ),
        )
      finally
        System.setErr(saved)
        FileHelper.deleteRecursively(dir)
    assertEquals(remaining, Vector("fs-old", "proxy-old", "bpf-old"))
    def echoed(words: String*) = HostCommands.renderCommand(stub +: words, Map.empty)
    assertEquals(
      captured.toString.linesIterator.toVector,
      Vector(
        "removing launcher tags from older builds",
        echoed("image", "untag", "coursier-old", "debian-coursier:1.1-2"),
        echoed("image", "untag", "temurin-old", "localhost/debian-temurin:1.1-2"),
        "removing launcher images from older builds",
        echoed("image", "rm", "--ignore", "fs-old"),
        s"note: keeping superseded image fs-old while container 7${"0" * 11} still uses it",
        echoed("image", "rm", "--ignore", "proxy-old"),
        "note: keeping superseded image proxy-old; podman did not remove it",
        "image is busy",
        echoed("image", "rm", "--ignore", "bpf-old"),
        s"note: keeping superseded image bpf-old while container 7${"0" * 11} still uses it",
        SupersededImageRetryNote,
      ),
    )

  test("an interrupted image cleanup is journalled in removal order"):
    def id(digit: Char): String = s"sha256:${digit.toString * 64}"

    assertEquals(
      imageListCommand("podman"),
      Vector(
        "podman",
        "image",
        "ls",
        "--no-trunc",
        "--format",
        "{{.Repository}}:{{.Tag}}\t{{.Id}}",
      ),
    )
    val journalDir = Files.createTempDirectory("image-cleanup-journal")
    val journal = journalDir.resolve("cleanup.ids")
    val interrupted = Vector(id('1'), id('2'))
    writeImageCleanupJournal(journal, interrupted)
    assertEquals(readImageCleanupJournal(journal), Right(interrupted))

    val listedBefore = imageIdsForTags(
      Vector(TaggedImage("localhost/ko-agent-fs:latest", "3" * 64)),
      Vector("ko-agent-fs:latest"),
    )
    val candidates = prepareImageCleanupJournal(
      journal,
      listedBefore :+ id('4'),
      Vector(TaggedImage("debian-temurin:old", id('5'))),
    )
    assertEquals(candidates, Vector(id('1'), id('2'), id('4'), "3" * 64, id('5')))
    assertEquals(readImageCleanupJournal(journal), Right(candidates))
    assertEquals(
      prependImageCleanupDependents(
        candidates,
        Vector(
          TaggedImage("ko-agent-self-test:latest", id('6')),
          TaggedImage("ko-agent-self-test-build:cache", id('2')),
        ),
      ),
      Vector(id('6'), id('2'), id('1'), id('4'), "3" * 64, id('5')),
    )

    Files.writeString(journal, s"${id('1')}\nshort-id\n")
    assert(validateImageCleanupIds(journal, Vector("short-id")).isLeft)
    assertEquals(repairImageCleanupJournal(journal), Vector("short-id"))
    assertEquals(readImageCleanupJournal(journal), Right(Vector(id('1'))))
    writeImageCleanupJournal(journal, Vector.empty)
    assert(!Files.exists(journal))

  test("every cleanup order is a reverse topological order of the Containerfiles' FROM graph"):
    val version = "1.2-3"
    val actions =
      buildCommands("podman", version, "baseid", "sourceid", "sandboxid", "proxyid") ++
        updateCommands("podman", version, "sandboxid") ++
        selfTestBuildCommands("podman", "1.2.3", "sourceid", "selftestid")
    val declared = managedImageTags(version)
    // child -> parent, read from the bundled Containerfiles rather than restated here.
    val edges = buildOutputImages(actions)
      .zip(imageSourcesForBuildCommands(actions, BundledBuildContext.resource, declared.toSet))
      .flatMap((child, sources) => sources.parents.map(child -> _))
      .distinct
    // One known edge shows that the parsing found the graph: the sandbox image builds on the coursier base.
    assert(edges.contains("ko-agent-sandbox:latest" -> s"debian-coursier:$version"), edges.toString)

    def precedes(order: Vector[String], first: String, second: String): Boolean =
      order.indexOf(first) >= 0 && order.indexOf(second) > order.indexOf(first)

    // The declared order lists a parent before its child.
    edges.foreach: (child, parent) =>
      assert(precedes(declared, parent, child), s"$parent must be declared before $child")

    // Every cleanup list removes the child first, whatever order podman lists the images in.
    def id(index: Int): String = f"sha256:$index%064x"
    val listing = declared.zipWithIndex.map((tag, index) => TaggedImage(s"localhost/$tag", id(index))).reverse
    val ids = listing.map(image => image.tag.stripPrefix("localhost/") -> image.id).toMap
    val journal = prependImageCleanupDependents(
      imageCleanupCandidates(Vector.empty, imageIdsForTags(listing, buildImageTags(version)), Vector.empty),
      selfTestCleanupOrder(listing),
    )
    edges.foreach: (child, parent) =>
      assert(precedes(journal, ids(child), ids(parent)), s"$child must be removed before $parent")
    // The self-test order is constructed, not inherited: a listing in the wrong order, with a
    // duplicate, still comes out leaves first and once.
    assertEquals(
      selfTestCleanupOrder(listing ++ listing.take(1)).map(_.tag),
      SelfTestImageTags.reverse.map(tag => s"localhost/$tag"),
    )

  test("the note on an image that a container still uses shows both ids, without podman's error"):
    val imageId = "sha256:" + "1" * 64
    val containerId = "2" * 64
    val error = s"Error: image used by $containerId: image is in use by a container"
    val note = supersededImageRetentionNote(imageId, error)
    assert(note.contains(s"image ${"1" * 12} while container ${"2" * 12} still uses it"), note)
    assert(!note.contains(containerId) && !note.contains("sha256"), note)
    assert(!note.contains("\n") && !note.contains("Error:"), note)

    val unexpected = supersededImageRetentionNote(imageId, "Error: storage is unavailable")
    assert(unexpected.contains("podman did not remove it"), unexpected)
    assert(unexpected.contains("Error: storage is unavailable"), unexpected)

  /** Every Containerfile the launcher bundles: the launcher's own under container/, and those of the components at
    * the repository root (build.sbt's bundling task). */
  private def bundledContainerfiles: Vector[Path] =
    FileHelper.directoryEntries(Paths.get("container")).map(_.resolve("Containerfile")).filter(Files.isRegularFile(_))
      ++ Vector(Paths.get("ko-agent-fs/Containerfile"), Paths.get("ko-agent-egress-proxy/Containerfile"))

  test("every stage that a final stage copies from has a named cache target"):
    // Without the tag, the stage's superseded image stays in storage (ImageBuilds.sandboxStageTagCommands).
    val containerRoot = Paths.get("container")
    val allContainerfiles = bundledContainerfiles
    val NamedStage = """FROM\s+\S+\s+AS\s+(\S+)""".r
    val StageCopy = """COPY\s.*--from=(\S+)\s.*""".r
    val StageMount = """(?:RUN\s+)?--mount=\S*\bfrom=([^,\s]+).*""".r
    val copiedStages = allContainerfiles.map: path =>
      val lines = Files.readAllLines(path).asScala.toVector.map(_.trim)
      val copied = lines.collect { case StageCopy(source) => source; case StageMount(source) => source }.toSet
      path -> lines.collect { case NamedStage(stage) if copied.contains(stage) => stage }
    .filter((_, stages) => stages.nonEmpty).toMap

    val commands =
      buildCommands("podman", "1.2-3", "baseid", "sourceid", "sandboxid", "proxyid") ++
        selfTestBuildCommands("podman", "1.2.3", "sourceid", "selftestid")
    val targetBuilds = commands.filter(_.contains("--target"))
    def containerfileOf(command: Vector[String]): Path =
      val fileIndex = command.indexOf("-f")
      if fileIndex >= 0 then containerRoot.resolve(command(fileIndex + 1))
      else
        val context = command.last
        val containerPath = containerRoot.resolve(context).resolve("Containerfile")
        if Files.isRegularFile(containerPath) then containerPath
        else Paths.get(context).resolve("Containerfile")
    def targetOf(command: Vector[String]): String = command(command.indexOf("--target") + 1)
    assertEquals(targetBuilds.groupMap(containerfileOf)(targetOf), copiedStages)
    assertEquals(copiedStages(containerRoot.resolve("ko-agent-sandbox/Containerfile")), SandboxDownloadStages)
    targetBuilds.foreach: command =>
      assert(buildOutputImages(Vector(command)).head.endsWith(s"-${targetOf(command)}:cache"), command.mkString(" "))

  test("every build step with a cache mount locks its caches and expires them before its commands"):
    // ko-agent-fs/Containerfile explains what a cache that a cleanup deletes file by file does to the step.
    val koAgentFsContainerfile = Paths.get("ko-agent-fs/Containerfile")
    val cachedSteps = bundledContainerfiles.flatMap: path =>
      // One line per instruction: a comment line between continued lines is not part of the instruction.
      Files.readString(path).linesIterator.filterNot(_.trim.startsWith("#")).mkString("\n")
        .replaceAll("""\\\n\s*""", "")
        .linesIterator.filter(_.contains("--mount=type=cache")).map(path -> _)
    assertEquals(
      cachedSteps.map((path, _) => path).toSet,
      Set(koAgentFsContainerfile, Paths.get("container/ko-agent-self-test/Containerfile")),
    )
    cachedSteps.foreach: (path, step) =>
      val targets = """--mount=type=cache,target=(\S+)""".r.findAllMatchIn(step).map(_.group(1)).toVector
      val descriptors = targets.indices.map(_ + 8)
      val opened = targets.zip(descriptors).map((target, descriptor) => s"$descriptor<$target").mkString(" ")
      val locked = descriptors.map(descriptor => s"flock $descriptor; ").mkString
      val caches = targets.mkString(" ")
      assert(
        step.contains(s"set -eux; exec $opened; ${locked}sh expire-build-cache.sh $caches; "),
        s"$path: $step",
      )

  test("the self-test image's build checks the dependency tree of every bundled Cargo workspace"):
    // No build that a user runs checks the trees (ko-agent-self-test/deny.toml), so a workspace that this step does
    // not name ships unchecked.
    val index = BundledBuildContext.resource("INDEX").linesIterator.toVector
    val workspaces = index.filter(_.endsWith("/Cargo.lock")).map(_.stripSuffix("/Cargo.lock")).toSet
    assertEquals(workspaces, Set("ko-agent-fs", SandboxProgramsDir))
    val selfTest = Files.readString(Paths.get("container/ko-agent-self-test/Containerfile"))
    Vector(
      "COPY ko-agent-fs .\n",
      s"COPY $SandboxProgramsDir /deny/programs\n",
      "COPY ko-agent-self-test/deny.toml /deny/deny.toml\n",
      "for workspace in /build /deny/programs; do \\\n" +
        "        cargo deny --manifest-path \"${workspace}/Cargo.toml\" --config /deny/deny.toml --locked \\\n" +
        "            check licenses bans sources; \\\n",
    ).foreach: step =>
      assert(selfTest.contains(step), step)
    // The policy file is the self-test image's, so an edit to it leaves the installed FUSE backend's identity alone.
    assert(index.contains("ko-agent-self-test/deny.toml"))
    assert(!index.exists(path => path.startsWith("ko-agent-fs/") && path.endsWith("deny.toml")), index)
    bundledContainerfiles.filterNot(_.startsWith(Paths.get("container/ko-agent-self-test"))).foreach: path =>
      assert(!Files.readString(path).linesIterator.exists(_.trim.startsWith("cargo deny")), path)

  test("the self-test image's source id covers its directory and the sandbox image's Rust programs"):
    val context = Files.createTempDirectory("self-test-source-id")
    def write(path: String, content: String): Unit =
      Files.createDirectories(context.resolve(path).getParent)
      Files.writeString(context.resolve(path), content)
    try
      write("ko-agent-self-test/deny.toml", "[licenses]")
      write(s"$SandboxProgramsDir/Cargo.lock", "version = 4")
      write("ko-agent-sandbox/ko-sandbox-entrypoint", "set -eu")
      val original = selfTestSourceId(context)
      write("ko-agent-sandbox/ko-sandbox-entrypoint", "set -u")
      assertEquals(selfTestSourceId(context), original)
      write(s"$SandboxProgramsDir/Cargo.lock", "version = 5")
      val relocked = selfTestSourceId(context)
      assertNotEquals(relocked, original)
      write("ko-agent-self-test/deny.toml", "[bans]")
      assertNotEquals(selfTestSourceId(context), relocked)
    finally FileHelper.deleteRecursively(context)

  test("the self-test identity covers its source, ko-agent-fs, BPF probe, and actual inherited sandbox image"):
    val original = selfTestBundleId("fs-source-1", "self-test-source-1", "bpf-source-1", "sandbox-image-1")
    assert(selfTestBundleId("fs-source-2", "self-test-source-1", "bpf-source-1", "sandbox-image-1") != original)
    assert(selfTestBundleId("fs-source-1", "self-test-source-2", "bpf-source-1", "sandbox-image-1") != original)
    assert(selfTestBundleId("fs-source-1", "self-test-source-1", "bpf-source-2", "sandbox-image-1") != original)
    assert(selfTestBundleId("fs-source-1", "self-test-source-1", "bpf-source-1", "sandbox-image-2") != original)

  test("the bundle version lock refuses a mismatch and recognizes an unlabeled image"):
    // The compared digests come from the jar's own bundle, one per image. Each digest must be 64 hex
    // characters, and the two must differ, or the check could not tell the two images apart.
    val sandboxId = bundledSourceId("ko-agent-sandbox")
    val proxyId = bundledEgressProxyBundleId()
    Vector(sandboxId, proxyId).foreach: id =>
      assert(id.length == 64 && id.forall(ch => ch.isDigit || (ch >= 'a' && ch <= 'f')), id)
    assert(sandboxId != proxyId)

    assertEquals(bundleMismatch("ko-agent-sandbox:latest", sandboxId, sandboxId), None)
    // podman's template yields a trailing newline, which the comparison must ignore.
    assertEquals(bundleMismatch("ko-agent-sandbox:latest", sandboxId, s"$sandboxId\n"), None)
    val stale = bundleMismatch("ko-agent-sandbox:latest", sandboxId, proxyId)
    assert(stale.exists(_.contains("rebuild with --build")), stale.toString)
    assert(stale.exists(_.startsWith("container image ko-agent-sandbox:latest")), stale.toString)
    assert(stale.exists(_.contains(sandboxId)), stale.toString)
    assert(stale.exists(_.contains(proxyId)), stale.toString)
    // The two digests start in the same column.
    val digests = stale.toVector.flatMap(_.linesIterator.drop(1))
    assertEquals(digests.map(_.trim.takeWhile(_ != ':')), Vector("launcher bundle digest", "image bundle digest"))
    assertEquals(digests(0).indexOf(sandboxId), digests(1).indexOf(proxyId))
    val unlabeled = bundleMismatch("ko-agent-sandbox:latest", sandboxId, "")
    assert(unlabeled.exists(_.contains("no bundle label")), unlabeled.toString)
    assert(unlabeled.exists(_.contains(s"$sandboxId")), unlabeled.toString)
    assert(unlabeled.exists(_.contains("(none)")), unlabeled.toString)

  test("the proxy image's version lock refuses the default name, warns for an override, and returns the Id"):
    val proxyId = bundledEgressProxyBundleId()
    val current = s"image-id\n$proxyId\n"
    assertEquals(proxyImageLock(ProxyImage, overridden = false, current), Right(("image-id", None)))
    assertEquals(proxyImageLock("ko-agent-egress-proxy:mine", overridden = true, current), Right(("image-id", None)))

    // A label of another jar's build, and no label.
    Vector("image-id\nstale\n", "image-id\n").foreach: inspect =>
      val refused = proxyImageLock(ProxyImage, overridden = false, inspect)
      assert(
        refused.left.exists(_.startsWith(s"error: container image $ProxyImage was not built from the sources")),
        refused.toString,
      )
      val warned = proxyImageLock("ko-agent-egress-proxy:mine", overridden = true, inspect)
      assert(
        warned.exists: (id, warning) =>
          id == "image-id" && warning.exists(_.startsWith("container image ko-agent-egress-proxy:mine was not built")),
        warned.toString,
      )

  test("the bases have one identity over both directories, and --build labels debian-coursier with it"):
    val temurinId = bundledSourceId("debian-temurin")
    val coursierId = bundledSourceId("debian-coursier")
    val baseId = baseBundleId(temurinId, coursierId)
    // A change in either directory changes the one label that --update reads.
    assert(baseBundleId(temurinId.reverse, coursierId) != baseId)
    assert(baseBundleId(temurinId, coursierId.reverse) != baseId)
    assert(baseBundleId(coursierId, temurinId) != baseId)

    // --build puts the label on the image that --update checks, and on no other.
    val commands = buildCommands("podman", "1.2-3", baseId, "sourceid", "sandboxid", "proxyid")
    val labelled = commands.filter(_.containsSlice(Seq("--label", s"$BaseBundleLabel=$baseId")))
    assertEquals(labelled.map(_.last), Vector("debian-coursier"))

  test("the proxy's identity covers debian-graalvm, whose GraalVM compiles it"):
    val proxySourceId = bundledSourceId("ko-agent-egress-proxy")
    val graalvmSourceId = bundledSourceId("debian-graalvm")
    val proxyId = egressProxyBundleId(proxySourceId, graalvmSourceId)
    assertEquals(bundledEgressProxyBundleId(), proxyId)
    // A change in either directory changes the label that a launch compares.
    assert(egressProxyBundleId(proxySourceId.reverse, graalvmSourceId) != proxyId)
    assert(egressProxyBundleId(proxySourceId, graalvmSourceId.reverse) != proxyId)
    assert(egressProxyBundleId(graalvmSourceId, proxySourceId) != proxyId)

  test("--update starts no pull or build on a base this jar's bundled base sources did not build"):
    assume(HostCommands.currentOs != Os.Windows, "the fake executable is a POSIX shell script")
    val expected = baseBundleId(bundledSourceId("debian-temurin"), bundledSourceId("debian-coursier"))
    val older = baseBundleId(bundledSourceId("debian-temurin").reverse, bundledSourceId("debian-coursier"))
    val jvm = Paths.get(sys.props("java.home"), "bin", "java").toString

    /** Runs the launcher's real --update in a JVM of its own, because a refusal exits the JVM. Returns
      * the exit code, stderr, and the podman calls. `label` is what the base's inspect prints; None
      * means no image. */
    def update(label: Option[String]): (Int, String, Vector[String]) =
      val root = Files.createTempDirectory("update-base-check").toRealPath()
      try
        val bin = Files.createDirectory(root.resolve("bin"))
        val podman = bin.resolve("podman")
        Files.writeString(
          podman,
          s"""#!/bin/sh
             |printf '%s\\n' "$$*" >> "$root/calls"
             |case "$$1 $$2" in
             |  "--version ") printf 'podman version 6.1.1\\n' ;;
             |  "info --format") case "$$3" in *Rootless*) printf 'true\\n' ;; *) printf '68719476736\\n' ;; esac ;;
             |  "machine ssh") printf 'MemAvailable: 60000000 kB\\n' ;;
             |  "image exists") ${if label.isDefined then "exit 0" else "exit 1"} ;;
             |  "image inspect") case "$$*" in *debian-coursier:*) printf '%s\\n' '${label.getOrElse("")}' ;; esac ;;
             |esac
             |""".stripMargin,
        )
        podman.toFile.setExecutable(true)
        // A matching base lets --update unpack its build context, into a directory that the test removes
        // with the rest.
        val builder = ProcessBuilder(
          jvm, s"-Djava.io.tmpdir=${Files.createDirectory(root.resolve("tmp"))}",
          "-cp", EmitRunOnHostProfile.classpathForRelaunch,
          "agentsandbox.launcher.AgentSandboxLauncher", "--update",
        )
        builder.directory(Files.createDirectory(root.resolve("cwd")).toFile)
        builder.environment().clear()
        builder.environment().put("PATH", bin.toString)
        builder.environment().put("HOME", Files.createDirectory(root.resolve("home")).toString)
        val process = builder.start()
        process.getOutputStream.close()
        process.getInputStream.readAllBytes()
        val error = String(process.getErrorStream.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8)
        (process.waitFor(), error, Files.readString(root.resolve("calls")).linesIterator.toVector)
      finally FileHelper.deleteRecursively(root)

    def startsImageWork(calls: Vector[String]): Boolean =
      calls.exists(call => call.startsWith("pull ") || call.startsWith("build ") || call.startsWith("image ls"))

    // The upgrade case: a base that an older jar built, under the tag that this jar also uses.
    val (olderExit, olderError, olderCalls) = update(Some(older))
    assertEquals(olderExit, 1, olderError)
    assert(olderError.contains("rebuild with --build"), olderError)
    assert(olderError.contains(s"\n  image bundle digest:    $older"), olderError)
    assert(!startsImageWork(olderCalls), olderCalls.toString)

    val (unlabeledExit, unlabeledError, unlabeledCalls) = update(Some(""))
    assertEquals(unlabeledExit, 1, unlabeledError)
    assert(unlabeledError.contains("it has no bundle label"), unlabeledError)
    assert(!startsImageWork(unlabeledCalls), unlabeledCalls.toString)

    val (absentExit, absentError, absentCalls) = update(None)
    assertEquals(absentExit, 1, absentError)
    assert(absentError.contains(s"base container image not found: debian-coursier:$ImgTagVersion"), absentError)
    assert(!startsImageWork(absentCalls), absentCalls.toString)

    // A base that this jar's sources built: the update goes on to its build.
    val (_, matchingError, matchingCalls) = update(Some(expected))
    assert(matchingCalls.exists(_.startsWith("build ")), s"$matchingCalls\n$matchingError")

  test("the bundled build context includes every Containerfile and an INDEX"):
    // The resourceGenerators task in build.sbt put these files in the jar. This test checks that the
    // launcher can find what --build unpacks.
    val index = BundledBuildContext.resource("INDEX").linesIterator.filter(_.nonEmpty).toVector
    Vector(
      "debian-temurin/Containerfile",
      "debian-coursier/Containerfile",
      "debian-graalvm/Containerfile",
      "ko-agent-sandbox/Containerfile",
      "ko-agent-egress-proxy/Containerfile",
      "ko-agent-fs/Containerfile",
      "ko-agent-self-test/Containerfile",
    ).foreach: path =>
      assert(index.contains(path), s"INDEX missing $path")
      assert(BundledBuildContext.resource(path).contains("FROM"), path)

    // The script is the only way that an agent-installed JVM reaches an inspected forge host at all,
    // because the JVM needs both the CA and the proxy. A bundle without the script is a silently
    // degraded sandbox.
    assert(index.contains("ko-agent-sandbox/ko-sandbox-jdk-use-proxy"), "ko-sandbox-jdk-use-proxy script missing")
    val useProxy = BundledBuildContext.resource("ko-agent-sandbox/ko-sandbox-jdk-use-proxy")
    assert(useProxy.contains("-importcert"), "ko-sandbox-jdk-use-proxy imports no certificate")
    assert(useProxy.contains("net.properties"), "ko-sandbox-jdk-use-proxy sets no proxy")
    // This script is the one way that a CONNECT refusal's reason reaches the sandbox, because no client
    // shows that body.
    assert(index.contains("ko-agent-sandbox/ko-sandbox-egress-check"), "ko-sandbox-egress-check script missing")
    assert(
      BundledBuildContext.resource("ko-agent-sandbox/ko-sandbox-egress-check").contains("CONNECT {host}:443"),
      "ko-sandbox-egress-check sends no CONNECT",
    )
    assert(index.contains("ko-agent-sandbox/ko-sandbox-apt-get"), "ko-sandbox-apt-get script missing")
    assert(
      BundledBuildContext.resource("ko-agent-sandbox/ko-sandbox-apt-get").contains("--download-only"),
      "ko-sandbox-apt-get does not resolve dependencies",
    )
    // The Containerfile's COPY of the script fails the build of an image whose context lacks the script.
    assert(index.contains("ko-agent-sandbox/ko-sandbox-text-width"), "ko-sandbox-text-width script missing")
    assert(
      index.contains("ko-agent-sandbox/ko-sandbox-markdown-link-check"),
      "ko-sandbox-markdown-link-check script missing",
    )
    assert(
      index.contains("ko-agent-sandbox/ko-sandbox-install-podman"),
      "ko-sandbox-install-podman script missing",
    )
    assert(
      BundledBuildContext.resource("ko-agent-sandbox/ko-sandbox-install-podman").contains("same-uid"),
      "ko-sandbox-install-podman does not check the nesting opt-in",
    )

    // ko-agent-fs is compiled from source on the user's host rather than shipped as a binary, so its
    // sources, not only its Containerfile, have to be in the jar. The policy core matters most.
    Vector(
      "ko-agent-fs/policy/src/policy.rs", "ko-agent-fs/fuse/src/fs.rs",
      "ko-agent-fs/Cargo.toml", "ko-agent-fs/Cargo.lock",
    ).foreach: path =>
      assert(index.contains(path), s"INDEX missing $path")
    assert(BundledBuildContext.resource("ko-agent-fs/policy/src/policy.rs").contains("is_dotgit_name"))
    // The sandbox image compiles its Rust programs the same way.
    Vector(
      "ko-agent-sandbox/programs/Cargo.toml", "ko-agent-sandbox/programs/Cargo.lock",
      "ko-agent-sandbox/programs/png-to-dibv5/Cargo.toml", "ko-agent-sandbox/programs/png-to-dibv5/src/main.rs",
    ).foreach: path =>
      assert(index.contains(path), s"INDEX missing $path")
    // The egress proxy's image compiles its build the same way.
    Vector(
      "ko-agent-egress-proxy/app/build.sbt", "ko-agent-egress-proxy/app/project/build.properties",
      "ko-agent-egress-proxy/app/src/main/scala/AgentEgressProxy.scala",
      "ko-agent-egress-proxy/app/src/main/resources/defaults/host",
    ).foreach: path =>
      assert(index.contains(path), s"INDEX missing $path")

    // Build output must not end up in the bundle: neither Rust's target/ nor sbt's.
    assert(!index.exists(_.split("/").contains("target")), "target leaked")

    // These directories are deliberately absent (build.sbt's bundling task, `unbundled`, gives the reasons), with
    // bpf/test/host and the policy suite's exerciser kept for the self-test image.
    val exerciser = "ko-agent-fs/bpf/test/podman/policy/exercise.c"
    Vector(
      "ko-agent-fs/doc", "ko-agent-fs/policy/doc", "ko-agent-fs/bpf/doc", "ko-agent-fs/fuse/doc",
      "ko-agent-fs/policy/probe", "ko-agent-fs/fuse/probe", "ko-agent-fs/bench",
      "ko-agent-fs/policy/examples", "ko-agent-fs/fuse/examples", "ko-agent-fs/bpf/test",
      "ko-agent-egress-proxy/app/src/test",
    ).foreach: directory =>
      val leaked = index.filter(_.startsWith(s"$directory/"))
        .filterNot(entry => entry.startsWith("ko-agent-fs/bpf/test/host/") || entry == exerciser)
      assert(leaked.isEmpty, s"$directory leaked into the jar: $leaked")
    assert(index.exists(_.startsWith("ko-agent-fs/bpf/test/host/")), "bpf/test/host missing")
    assert(index.contains(exerciser), s"$exerciser missing")

  test("ImgTagVersion names the Debian and Temurin major versions debian-temurin installs"):
    val versionArg = "ARG (DEBIAN|TEMURIN)_VERSION=([0-9]+)\\.[0-9.+]+".r
    val majors = BundledBuildContext.resource("debian-temurin/Containerfile").linesIterator.collect:
      case versionArg(name, major) => name -> major
    .toMap
    assertEquals(s"latest-${majors("DEBIAN")}-${majors("TEMURIN")}", ImgTagVersion)

  test("debian-temurin and debian-graalvm label their versions after their last RUN"):
    // A LABEL before that RUN would keep the previous version after it changes (debian-temurin's
    // Containerfile has the podman behavior).
    Vector(
      "debian-temurin" -> Vector("debian-version=${DEBIAN_VERSION}", "temurin-version=${TEMURIN_VERSION}"),
      "debian-graalvm" -> Vector("graalvm-release=${GRAALVM_RELEASE}"),
    ).foreach: (image, labels) =>
      val lines = BundledBuildContext.resource(s"$image/Containerfile").linesIterator.toVector
      val lastRun = lines.lastIndexWhere(_.startsWith("RUN "))
      labels.foreach: label =>
        val at = lines.indexOf(s"LABEL $image.$label")
        assert(at > lastRun, s"LABEL $image.$label is absent or precedes the last RUN")

  test("SECURITY.md names exactly the git-fetch hosts the proxy ships"):
    // The git-host list is written in two places: the git-fetch lines of the proxy's defaults/host, and the
    // SECURITY.md section that reasons about them. The launcher holds no copy, because the leaf's
    // names come from the image's own --print-ruleset at launch. This test scrapes both texts. The
    // test depends on SECURITY.md never writing the rest of the read-only tier as a `1. \`host\``
    // list; a sentence or a different marker keeps this test green.
    val Listed = """^1\. `([^`]+)`$""".r
    val listed = Files
      .readString(Paths.get("SECURITY.md"))
      .linesIterator
      .collect { case Listed(host) => host }
      .toVector
    val catalog = Files.readString(
      Paths.get("ko-agent-egress-proxy/app/src/main/resources/defaults/host"),
    )
    val gitHosts = "(?m)^allow https://(\\S+)/\\s+read git-fetch".r.findAllMatchIn(catalog).map(_.group(1)).toVector
    assertEquals(listed, gitHosts)

  test("every egress rule example is a complete rule file the production parser accepts, without a warning"):
    val root = Paths.get("doc/egress-rule-example")
    val examples = FileHelper.directoryEntries(root).filter(Files.isDirectory(_)).sortBy(_.getFileName.toString)
    assert(examples.nonEmpty, "no egress rule examples found")

    examples.foreach: directory =>
      val files = FileHelper.directoryEntries(directory)
      assertEquals(files.map(_.getFileName.toString), Vector("rule"), directory.toString)
      val resolved = resolveRuleset(Some("deny-unless-allowed"), None, Some(Files.readString(files.head)))
      assertEquals(resolved.warnings, Vector.empty, directory.toString)

  test("agent egress instructions use the proxy's grant vocabulary, every word and no other"):
    // The launcher writes this text, and the proxy owns the vocabulary. An agent that follows a word
    // the proxy does not define writes a rule file that fails the *next* launch, so the drift shows
    // up nowhere near the text that caused it. The test scrapes the words from the proxy's source,
    // like the git-host list above, because the launcher holds no copy of the grant words.
    val proxySource = Files.readString(
      Paths.get("ko-agent-egress-proxy/app/src/main/scala/RulesetHelper.scala"),
    )
    val grantObject = """object Grant:\n([\s\S]*?)\n\n""".r
      .findFirstMatchIn(proxySource)
      .getOrElse(fail("the proxy no longer declares its grant words in `object Grant`"))
    val words = """val (?:Read|GitFetch|WebSocket|Tunnel) = "([^"]+)"""".r
      .findAllMatchIn(grantObject.group(1)).map(_.group(1)).toSet
    assertEquals(words, Set("read", "git-fetch", "upgrade=websocket", "tunnel"))
    assert(grantObject.group(1).contains("method="), "the proxy no longer spells the method word `method=`")

    // A ruleset with no lines of its own, so every grant word found is the text's own.
    val emptyResolution = "egress profile: deny-all"
    val section = appendedSection(Mount, "live", emptyResolution, backend = "fuse")
    (words + "method=").foreach(word => assert(section.contains(s"`$word`"), s"the section does not teach `$word`"))
    val named = "`([a-z-]+)` is ".r.findAllMatchIn(section).map(_.group(1)).toSet
    assertEquals(named -- words, Set.empty[String], s"the proxy defines only $words")
    // Neither the workspace rule file's metadata nor its hostnames belong in the instructions.
    val widened = appendedSection(
      Mount,
      "live",
      emptyResolution + "\nruleset summary: 0 inspected hosts; 0 tunnel hosts; 1 widening lines\n" +
        "widening lines (1): allow https://a.example/ tunnel",
      backend = "fuse",
    )
    assert(!widened.contains("widening lines") && !widened.contains("ruleset summary"), widened)
    assert(widened.contains("egress profile: deny-all"), widened)
    val baseInstructions = Files.readString(
      Paths.get("container/ko-agent-sandbox/AGENTS-SANDBOX.md"),
    )
    assert(baseInstructions.contains("no line grants at its path"), baseInstructions)

  test("agent instructions retain the profile and consult the full ruleset without embedding it"):
    import agentsandbox.egress.RulesetHelper.{metadataLines, rulesetLines}

    val workspaceRules =
      "allow https://artifact.example/releases/ read git-fetch method=POST\n" +
        "allow https://model.example/ tunnel\n" +
        "deny https://**.blocked.example/"
    for
      profile <- agentsandbox.egress.RulesetHelper.Profiles
      preset <- Vector(None, Some("openai"), Some("anthropic,google"))
      ruleFile <- Vector(None, Some(workspaceRules))
    do
      val resolved = resolveRuleset(Some(profile), preset, ruleFile)
      val lines = rulesetLines(resolved)
      val output = (lines ++ metadataLines(resolved)).mkString("\n")
      assertEquals(EgressRules.rulesetLinesOf(output), lines.mkString("\n"))
      for
        mode <- WorkspaceModes
        programs <- Vector(Vector.empty[String], RunOnHostPrograms)
      do
        val section = appendedSection(Mount, mode, output, programs, backend = "fuse")
        assert(section.contains(lines.head), section)
        assert(section.contains("consult `$KO_AGENT_SANDBOX_EGRESS_RULESET`"), section)
        assertEquals(section, appendedSection(Mount, mode, lines.head, programs, backend = "fuse"))
        assert(!section.linesIterator.exists(_.trim.matches("(?:allow|deny) https://.*")), section)
        assert(!section.contains("ruleset summary:") && !section.contains("widening lines"), section)
        assert(!section.contains("lines below") && !section.contains("allowed below"), section)

  test("the appended section tells the agent what the workspace mode allows, so that the agent need not probe"):
    val resolution = "egress profile: deny-all"
    val readOnly = appendedSection(Mount, "read-only", resolution, backend = "fuse")
    assert(readOnly.contains("read-only"), readOnly)
    assert(readOnly.contains("--workspace=live"), readOnly)
    Vector(Vector.empty[String], RunOnHostPrograms).foreach: programs =>
      val section = appendedSection(Mount, "read-only", resolution, programs, backend = "fuse")
      assert(section.contains("temporary work"), section)
      assert(section.contains("return results in the conversation"), section)
      assert(section.contains("--workspace=live"), section)
    val liveFuse = appendedSection(Mount, "live", resolution, backend = "fuse")
    assert(liveFuse.contains("FUSE backend"), liveFuse)
    assert(liveFuse.contains("at any depth"), liveFuse)
    assert(liveFuse.contains("Symlink targets"), liveFuse)
    // Both say how to relaunch for a host the ruleset does not allow.
    Vector(readOnly, liveFuse).foreach: section =>
      assert(section.contains(".ko-agent-sandbox/egress/rule"), section)
      assert(section.contains("deny-unless-allowed"), section)
    // --run-on-host adds the run-on-host instruction. The instruction names each served program's
    // command, and only the served programs' servers, daemons and listener rules, because the channel refuses
    // the others. Without the option, a macOS session gets one discovery paragraph, because only the
    // launcher knows the platform. A session on another platform is told nothing about a command it can never have.
    val runOnHostSection =
      appendedSection(Mount, "live", resolution, Vector("sbt", "mill", "gradle", "mvn"), backend = "fuse")
    assert(runOnHostSection.contains("ko-sandbox-run-on-host sbt"), runOnHostSection)
    assert(runOnHostSection.contains("ko-sandbox-run-on-host mill"), runOnHostSection)
    assert(
      runOnHostSection.contains("The sbt server and the mill and gradle daemons stay warm across invocations"),
      runOnHostSection,
    )
    assert(runOnHostSection.replace('\n', ' ').contains("Under sbt and mvn the host grants no TCP"), runOnHostSection)
    val sbtOnly = appendedSection(Mount, "live", resolution, Vector("sbt"), backend = "fuse")
    assert(sbtOnly.contains("The sbt server stays warm"), sbtOnly)
    assert(sbtOnly.replace('\n', ' ').contains("Under sbt the host grants no TCP"), sbtOnly)
    Vector("mill", "gradle", "mvn").foreach(other => assert(!sbtOnly.contains(other), sbtOnly))
    val daemonsOnly = appendedSection(Mount, "live", resolution, Vector("mill", "gradle"), backend = "fuse")
    assert(daemonsOnly.contains("The mill and gradle daemons stay warm across invocations"), daemonsOnly)
    val millOnly = appendedSection(Mount, "live", resolution, Vector("mill"), backend = "fuse")
    assert(millOnly.contains("Under mill a build's processes can bind listeners"), millOnly)
    Vector("sbt", "gradle", "mvn", "Operation not permitted").foreach: other =>
      assert(!millOnly.contains(other), millOnly)
    // The section tells the agent to run the shutdown that a command's note asks for (RunOnHostSandbox.
    // terminalClientNote), and names no shutdown for gradle, whose daemons are in a registry of the launch's own, or
    // for mvn, which keeps none.
    def flat(section: String): String = section.replace('\n', ' ')
    val whenAsked = "When a command's output asks for "
    val afterwards =
      " before your reply ends, run it as asked: the user's own %s in that build directory would otherwise run on " +
        "this session's server or daemon."
    assert(
      flat(runOnHostSection).contains(
        whenAsked + "`ko-sandbox-run-on-host sbt shutdown` or `ko-sandbox-run-on-host mill shutdown`" +
          afterwards.format("`sbt` and `./mill`"),
      ),
      runOnHostSection,
    )
    assert(
      flat(sbtOnly).contains(whenAsked + "`ko-sandbox-run-on-host sbt shutdown`" + afterwards.format("`sbt`")),
      sbtOnly,
    )
    assert(
      flat(millOnly).contains(whenAsked + "`ko-sandbox-run-on-host mill shutdown`" + afterwards.format("`./mill`")),
      millOnly,
    )
    assert(!runOnHostSection.contains("Before you end a reply"), runOnHostSection)
    Vector(Vector("gradle"), Vector("mvn"), Vector("gradle", "mvn")).foreach: programs =>
      val section = appendedSection(Mount, "live", resolution, programs, backend = "fuse")
      assert(!section.contains("shutdown"), section)
    // The example of several commands is quoted: the JVM client hands its arguments to sbt as one
    // command line, so `compile test` is a parse error and `'compile; test'` is two commands
    // (measured on sbt 2.0.7). The instruction also names the one build that the host profile cannot
    // run, a TCP-listening test suite, and names the container as where that suite runs instead.
    assert(runOnHostSection.contains("ko-sandbox-run-on-host sbt 'compile; test'"), runOnHostSection)
    assert(!runOnHostSection.contains("sbt compile test"), runOnHostSection)
    assert(runOnHostSection.contains("Operation not permitted"), runOnHostSection)
    assert(runOnHostSection.replace('\n', ' ').contains("the last resort, not an alternative"), runOnHostSection)
    assert(runOnHostSection.replace('\n', ' ').contains("only that suite runs in the container"), runOnHostSection)
    assert(
      runOnHostSection.replace('\n', ' ').contains("Under mill and gradle a build's processes can bind"),
      runOnHostSection,
    )
    assert(runOnHostSection.contains("never rerun in the container"), runOnHostSection)
    assert(runOnHostSection.contains(RunOnHostChannel.RunOnHostVariable), runOnHostSection)
    assert(!liveFuse.contains("ko-sandbox-run-on-host"), liveFuse)
    val discoverable =
      appendedSection(Mount, "live", resolution, Vector.empty, hostCommandsAvailable = true, backend = "fuse")
    assert(discoverable.contains("absent from this session"), discoverable)
    assert(discoverable.contains("--run-on-host=sbt,mill,gradle,mvn"), discoverable)
    assert(!discoverable.contains("ko-sandbox-run-on-host sbt ..."), discoverable)
    assert(!discoverable.contains(RunOnHostChannel.RunOnHostVariable), discoverable)
    // The read-only mode's instruction differs when a host command can write the workspace (the
    // --run-on-host composition), because the blanket "do not attempt writes" would be false.
    val readOnlyWithHostCommands = appendedSection(Mount, "read-only", resolution, Vector("sbt"), backend = "fuse")
    assert(readOnlyWithHostCommands.contains("session's own writes"), readOnlyWithHostCommands)
    assert(readOnlyWithHostCommands.contains("ko-sandbox-run-on-host"), readOnlyWithHostCommands)
    assert(readOnlyWithHostCommands.contains("--workspace=live"), readOnlyWithHostCommands)
    assert(liveFuse.contains("Anything not allowed by the ruleset is refused"), liveFuse)
    assert(liveFuse.contains("adds `allow https://<host>/ read` for\na download"), liveFuse)
    assert(liveFuse.contains("or `allow https://<host>/ git-fetch` for a clone or fetch"), liveFuse)
    // A session without git, or with read-only git: the agent learns this before its first command,
    // in the paragraph that SandboxWorkspace composes (noGitInstruction, readOnlyGitInstruction).
    val paragraph = "Git does not work in this session: `.git` names a gitdir the sandbox does not have."
    val noGit = appendedSection(Mount, "live", resolution, git = Some(paragraph), backend = "fuse")
    assert(noGit.contains(s"\n\n$paragraph\n"), noGit)
    assert(!liveFuse.contains("Git does not work"), liveFuse)

  test("a live session is told which git commands work, per backend and Git setting"):
    for backend <- Vector("bpf", "fuse") do
      def section(gitWrite: Boolean) =
        appendedSection(Mount, "live", "egress profile: deny-all", backend = backend, gitWrite = gitWrite)
          .replace('\n', ' ')
      val (readOnly, writable) = (section(gitWrite = false), section(gitWrite = true))
      assert(readOnly.contains("Everything in a `.git` is read-only at any depth"), readOnly)
      assert(readOnly.contains("relaunches with `--workspace=git-write`"), readOnly)
      assert(!readOnly.contains("HEAD and the like"), readOnly)
      assert(writable.contains("(refs, objects, the index, HEAD and the like) is writable"), writable)
      assert(!writable.contains("--workspace=git-write"), writable)
      Vector(readOnly, writable).foreach(text => assert(text.contains("Git needs a `HEAD` file"), text))

  test("a bpf session is told where a Unix socket can be bound, per socket setting and share"):
    val resolution = "egress profile: deny-all"
    val bpf = appendedSection(Mount, "live", resolution, backend = "bpf")
    assert(
      bpf.contains(
        "No FIFO can be made or opened in the workspace, nor can its times be set.\nNo Unix socket can be bound",
      ),
      bpf,
    )
    assert(bpf.contains("bind under `/tmp` or the rest of `~`."), bpf)
    val sockets = appendedSection(Mount, "live", resolution, backend = "bpf", unixSocket = true)
    assert(sockets.contains("Unix sockets can be bound wherever a file can be made in the workspace"), sockets)
    assert(!sockets.contains("No Unix socket"), sockets)
    // The Windows share itself refuses every bind (doc/bpf-lsm-cgroup.md, "What is gained and what is lost").
    val windows = appendedSection(Mount, "live", resolution, backend = "bpf", unixSocket = true, windowsShare = true)
    assert(windows.contains("the share refuses a bind in the workspace with `ENOTSUP`"), windows)
    assert(!windows.contains("wherever a file can be made"), windows)
    // The FUSE backend has no socket setting, so its text says nothing of sockets.
    val fuse = appendedSection(Mount, "live", resolution, backend = "fuse")
    assert(!fuse.contains("Unix socket"), fuse)

  test("the mount-path probe tells an image entry, an unreachable ancestor and a free path apart"):
    assume(!scala.util.Properties.isWin, "the probe runs under the local sh, as the image's shell")
    // A directory imitates the image's tree: /usr/local/bin and /tmp exist, and /root exists but cannot be entered.
    val image = Files.createTempDirectory("mount-path-probe")
    Files.createDirectories(image.resolve("usr/local/bin"))
    Files.createDirectories(image.resolve("tmp"))
    Files.createDirectories(image.resolve("root"))
    Files.createSymbolicLink(image.resolve("etc"), Paths.get("usr"))
    Files.createDirectories(image.resolve("opt/node/bin"))
    Files.writeString(image.resolve("opt/node/bin/node"), "#!/bin/sh\n")
    image.resolve("opt/node/bin/node").toFile.setExecutable(true)
    // The words that podman gets after the image, run here as the image's shell would run them.
    def answer(mountPath: String): String =
      val words = mountPathProbeCommand("podman", "ko-agent-sandbox:latest", mountPath).dropWhile(_ != "sh")
      val process = ProcessBuilder(words*).redirectErrorStream(true).start()
      val output = String(process.getInputStream.readAllBytes()).trim
      assertEquals(process.waitFor(), 0, output)
      output
    assertEquals(answer(s"$image/usr/local/bin"), "entry")
    assertEquals(answer(s"$image/tmp"), "entry")
    assertEquals(answer(s"$image/etc"), "entry") // a symlink is an entry too
    assertEquals(answer(s"$image/tmp/app"), "absent") // binds into an existing directory
    assertEquals(answer(s"$image/opt/src/app"), "absent") // several missing components
    // The wrapper's unquoted expansion keeps a path with a space, a glob character and a quote one word.
    assertEquals(answer(s"$image/tmp/my app/*/it's"), "absent")
    Files.createDirectories(image.resolve("tmp/my app"))
    assertEquals(answer(s"$image/tmp/my app"), "entry")
    // An executable file is no parent: podman would fail creating the mountpoint beneath it.
    assertEquals(answer(s"$image/opt/node/bin/node/app"), s"file $image/opt/node/bin/node")
    // The command runs as the image's user, whom `/root` refuses; root itself enters anywhere.
    if !System.getProperty("user.name").equals("root") then
      image.resolve("root").toFile.setExecutable(false, false)
      try assertEquals(answer(s"$image/root/src/app"), s"unreachable $image/root")
      finally image.resolve("root").toFile.setExecutable(true, true)
    val workspaceRoot = Paths.get("/usr/local/bin")
    assertEquals(mountPathRefusal("absent\n", workspaceRoot, "/usr/local/bin", imageOverridden = false), None)
    val entry = mountPathRefusal("entry\n", workspaceRoot, "/usr/local/bin", imageOverridden = false)
    assert(entry.exists(_.contains("has an entry at /usr/local/bin")), entry.toString)
    assert(entry.exists(_.contains("/tmp/app works; /tmp does not")), entry.toString)
    val underFile = "/opt/node/bin/node/app"
    val file = mountPathRefusal("file /opt/node/bin/node\n", Paths.get(underFile), underFile, imageOverridden = false)
    assert(file.exists(_.contains("/opt/node/bin/node is a file")), file.toString)
    val unreachable = mountPathRefusal(
      "unreachable /root\n", Paths.get("/root/src/app"), "/root/src/app", imageOverridden = false,
    )
    assert(unreachable.exists(_.contains("/root cannot be entered")), unreachable.toString)
    val unanswered = mountPathRefusal("", workspaceRoot, "/usr/local/bin", imageOverridden = false)
    assert(unanswered.exists(_.contains("no answer")), unanswered.toString)
    assert(unanswered.exists(_.contains("Rebuild the image with --build.")), unanswered.toString)
    // --build refuses --image, so an image that --image chose is not sent to --build.
    val chosen = mountPathRefusal("", workspaceRoot, "/usr/local/bin", imageOverridden = true)
    assert(chosen.exists(refusal => refusal.contains("Drop --image") && !refusal.contains("--build")), chosen.toString)
    // The run sets aside the image's own entrypoint and network, and leaves nothing behind.
    val command = mountPathProbeCommand("podman", "ko-agent-sandbox:latest", "/usr/local/bin")
    assert(command.containsSlice(Vector("--rm", "--pull=never", "--network=none", "--entrypoint=")), command)
    assertEquals(command.last, "/usr/local/bin")
    // Windows argument encoding passes a double quote through unescaped (Podman.quoteFreeSh).
    assert(command.forall(word => !word.contains('"') && !word.contains('\n')), command)

  test("a reset's failed removal counts as done only when podman says the resource is gone"):
    assume(!scala.util.Properties.isWin, "the stand-in podman is a /bin/sh script")
    val dir = Files.createTempDirectory("reset-removed").toRealPath()
    try
      // Each `rm` exits with `rmExit`, and each of the three `exists` commands with `existsExit`.
      def podman(rmExit: Int, existsExit: Int): String =
        val path = dir.resolve(s"podman-$rmExit-$existsExit")
        Files.writeString(
          path,
          s"""#!/bin/sh
             |echo "$$*" >> '${dir.resolve("asked")}'
             |case "$$*" in
             |  *exists*) exit $existsExit ;;
             |  *) exit $rmExit ;;
             |esac
             |""".stripMargin,
        )
        path.toFile.setExecutable(true)
        path.toString
      assert(resetRemoved(podman(rmExit = 0, existsExit = 0), "network", "net-a"))
      assert(resetRemoved(podman(rmExit = 1, existsExit = 1), "network", "net-a"))
      assert(!resetRemoved(podman(rmExit = 1, existsExit = 0), "network", "net-a"))
      assert(!resetRemoved(podman(rmExit = 1, existsExit = 125), "volume", "vol-a"))
      assert(resetRemoved(podman(rmExit = 1, existsExit = 1), "container", "box-a"))
      // The removals are the ones that a reset makes; a container's removal is forced.
      assertEquals(
        Files.readAllLines(dir.resolve("asked")).asScala.toVector,
        Vector(
          "network rm net-a",
          "network rm net-a", "network exists net-a",
          "network rm net-a", "network exists net-a",
          "volume rm vol-a", "volume exists vol-a",
          "rm --force --volumes box-a", "container exists box-a",
        ),
      )
    finally FileHelper.deleteRecursively(dir)

  test("a run of an image reads a whole file, says when the image lacks it, and fails when the read fails"):
    assume(!scala.util.Properties.isWin, "the script runs under the local /bin/sh here")
    val dir = Files.createTempDirectory("image-files").toRealPath()
    try
      // Bytes that a line reader or a charset would change: a newline first, and a digit line inside.
      val binary = Files.write(dir.resolve("bundle.crt"), Array[Byte](10, 52, 50, 10, -1, 0, 10))
      // A podman that runs the image's command here.
      val podman = Files.writeString(dir.resolve("podman"), "#!/bin/sh\nshift 6\nexec \"$@\"\n")
      podman.toFile.setExecutable(true)
      def read(path: Path, through: Path = podman) = readImageFile(through.toString, "sha256:image", path.toString)
      assertEquals(read(binary).map(_.map(_.toVector)), Right(Some(Files.readAllBytes(binary).toVector)))
      assertEquals(read(dir.resolve("absent")), Right(None))
      assertEquals(read(dir), Right(None))
      // A read that fails after the check is the read's failure, not a missing or empty file.
      val bin = Files.createDirectory(dir.resolve("bin"))
      // A `cat` exiting with the missing file's status must still read as a failed read.
      Files.writeString(bin.resolve("cat"), s"#!/bin/sh\necho 'cat: read error' >&2\nexit $ImageFileMissing\n")
      bin.resolve("cat").toFile.setExecutable(true)
      val failingCat = Files.writeString(
        dir.resolve("podman-failing-cat"), s"#!/bin/sh\nshift 6\nPATH='$bin':$$PATH exec \"$$@\"\n",
      )
      failingCat.toFile.setExecutable(true)
      assertEquals(read(binary, failingCat), Left("cat: read error"))
      val failing = Files.writeString(dir.resolve("podman-failing"), "#!/bin/sh\nexit 125\n")
      failing.toFile.setExecutable(true)
      assertEquals(read(binary, failing), Left("podman run exited 125"))
    finally FileHelper.deleteRecursively(dir)

  test("the answer `absent` for an image's mount path is cached for that image and path, and no other answer is"):
    val dir = Files.createTempDirectory("mount-path-answer")
    try
      val file = dir.resolve("mount-path.answer")
      def answered(text: String, exit: Int = 0) = HostCommands.Run(exit, text.getBytes, "")
      cacheMountPathAnswer(file, "image-a", "/Users/me/app", answered("entry\n"))
      cacheMountPathAnswer(file, "image-a", "/Users/me/app", answered("absent\n", exit = 125))
      assertEquals(cachedMountPathAnswer(file, "image-a", "/Users/me/app"), None)
      cacheMountPathAnswer(file, "image-a", "/Users/me/app", answered("absent\n"))
      assertEquals(cachedMountPathAnswer(file, "image-a", "/Users/me/app").map(_.text), Some("absent"))
      assertEquals(cachedMountPathAnswer(file, "image-b", "/Users/me/app"), None)
      assertEquals(cachedMountPathAnswer(file, "image-a", "/Users/me/other"), None)
      // The stamp is one line whatever the path holds, so a newline in the path cannot forge the stamp's end.
      assertEquals(mountPathProbeStamp("image-a", "/tmp/a\nb").linesIterator.size, 1)
      // The probe runs against the Id that the answer is cached under, never against a name that a
      // retag can move, and a cached answer runs nothing.
      if !scala.util.Properties.isWin then
        val asked = dir.resolve("asked")
        val script = s"#!/bin/sh\nprintf '%s\\n' \"$$@\" >> '$asked'\necho absent\n"
        val podman = Files.writeString(dir.resolve("podman"), script)
        podman.toFile.setExecutable(true)
        val gitdirFile = dir.resolve("gitdir-mount-path.answer")
        assertEquals(mountPathAnswer(podman.toString, "sha256:image-c", "/repo/.git", gitdirFile).text, "absent")
        val words = Files.readAllLines(asked).asScala.toVector
        assert(words.contains("sha256:image-c") && !words.exists(_.contains(":latest")), words)
        Files.delete(asked)
        assertEquals(mountPathAnswer(podman.toString, "sha256:image-c", "/repo/.git", gitdirFile).text, "absent")
        assert(!Files.exists(asked), "a cached answer asked podman")
    finally FileHelper.deleteRecursively(dir)

  test("option parsing: the first non-option ends launcher parsing, -- is an optional escape"):
    assertEquals(
      parseCommandLine(List("--workspace=read-only", "--egress=deny-all", "claude", "--workspace=live")),
      Right(
        ParsedCommandLine(
          Some(WorkspaceValue(Some("read-only"), None, None)), Some("deny-all"), None,
          List("claude", "--workspace=live"),
        ),
      ),
    )
    // After `--` everything is the command, launcher-option lookalikes included.
    assertEquals(
      parseCommandLine(List("--", "--workspace=live", "claude")),
      Right(ParsedCommandLine(None, None, None, List("--workspace=live", "claude"))),
    )
    // No arguments launches the image's default command.
    assertEquals(parseCommandLine(Nil), Right(ParsedCommandLine(None, None, None, Nil)))
    assertEquals(parseCommandLine(Nil).map(_.workspaceMode), Right("live"))
    assertEquals(parseCommandLine(Nil).map(_.egressProfile), Right("deny-unless-allowed"))

  test("option parsing: workspace values and egress profiles are closed sets; each is selected once"):
    assert(parseCommandLine(List("--workspace=maybe")).swap.exists(_.contains("mode            read-only, live")))
    assert(parseCommandLine(List("--egress=allow-all")).isLeft)
    assertEquals(
      parseCommandLine(List("--workspace=live", "--workspace=read-only")),
      Left(
        "error: --workspace=read-only; an earlier --workspace already states live; state the mode, the backend, " +
          "the socket setting and the Git setting each in one --workspace only",
      ),
    )
    assertEquals(
      parseCommandLine(List("--workspace=read-only", "--workspace=fuse")).map(_.workspaceSettings),
      Right(WorkspaceSettings("read-only", "fuse", false)),
    )
    assertEquals(
      parseCommandLine(List("--workspace=unix-socket", "--workspace=fuse")).swap.map(_.takeWhile(_ != ';')),
      Right("error: --workspace=fuse,unix-socket"),
    )
    assert(parseCommandLine(List("--frobnicate")).swap.exists(_.contains("unknown option")))

  test("a required value follows a space or an =; a missing one is refused, and an optional one needs its ="):
    // Each option and action that requires a value reads both spellings alike, a value that it refuses included.
    for
      option <- ValuedOptions.keys ++ ValuedActions.keys
      value <- Vector("", "live", "off", "claude:no-broker", "coursier", "X@a.example")
    do
      assertEquals(
        parseArguments(List(option, value, "claude", "--memory", "8g")),
        parseArguments(List(s"$option=$value", "claude", "--memory", "8g")),
        s"$option $value",
      )
    val launch = parseCommandLine(List("--memory", "8g", "--env", "A=b=c", "claude", "--env", "X"))
    assertEquals(launch.map(_.memory), Right(Some("8g")))
    assertEquals(launch.map(_.env), Right(Vector(EnvForward("A", Some("b=c")))))
    assertEquals(launch.map(_.command), Right(List("claude", "--env", "X")))
    (ValuedOptions ++ ValuedActions).foreach: (option, form) =>
      val spelled = optionText(option, form)
      assertEquals(parseArguments(List(option)), Left(s"error: $option needs a value; spell it $spelled"))
      assertEquals(
        parseArguments(List(option, "--env=TOKEN=hunter2")),
        Left(s"error: $option needs a value, and the text after it starts with --; spell it $spelled"),
      )
      assert(parseArguments(List(option, "--", "claude")).isLeft, option)
    assertEquals(parseCommandLine(List("--memory=--x")).map(_.memory), Right(Some("--x")))
    val aws = parseCommandLine(List(AwsCredential.OptionName, "claude"))
    assertEquals(aws.map(_.command), Right(List("claude")))
    assertEquals(aws.map(_.awsCredential), Right(Some(AwsCredential.Request(None))))

  test("a message spells an option as the parser reads it back: a space where the value's form has an =, else an ="):
    Vector(
      ("--memory", "8g", "--memory=8g"), ("--memory", "", "--memory="), ("--image", "--x", "--image=--x"),
      (AwsCredential.OptionName, "team", "--env-aws-cred=team"), ("--env", "A=b", "--env A=b"), ("--env", "", "--env="),
      (agentsandbox.egress.LoginSelection.OptionName, "claude:no-broker", "--egress-login claude:no-broker"),
    ).foreach: (option, value, text) =>
      assertEquals(optionText(option, value), text)
      assertEquals(parseArguments(text.split(" ").toList), parseArguments(List(s"$option=$value")), text)

  test("option parsing: --workspace states any of its parts, in any order, once each, and is shown in one spelling"):
    def settings(value: String) = parseWorkspace(value).map(_.settings)
    assertEquals(settings("live"), Right(WorkspaceSettings("live", "bpf", unixSocket = false)))
    assertEquals(settings("bpf,live"), Right(WorkspaceSettings("live", "bpf", unixSocket = false)))
    assertEquals(settings("unix-socket,read-only,bpf"), Right(WorkspaceSettings("read-only", "bpf", unixSocket = true)))
    assertEquals(settings("live,fuse"), Right(WorkspaceSettings("live", "fuse", unixSocket = false)))
    // A value may state only one part; the other parts stay unstated.
    assertEquals(parseWorkspace("fuse"), Right(WorkspaceValue(None, Some("fuse"), None)))
    assertEquals(parseWorkspace("no-unix-socket"), Right(WorkspaceValue(None, None, Some(false))))
    assertEquals(settings("fuse"), Right(WorkspaceSettings("live", "fuse", unixSocket = false)))
    assertEquals(settings("unix-socket"), Right(WorkspaceSettings("live", "bpf", unixSocket = true)))
    // The settings always spell the backend, the default included, and the socket setting only when set.
    assertEquals(settings("bpf,unix-socket,live").map(_.spelled), Right("live,bpf,unix-socket"))
    assertEquals(settings("live,no-unix-socket").map(_.spelled), Right("live,bpf"))
    // The FUSE backend cannot honor the socket setting, so the setting is a fatal error, not a silent downgrade.
    assert(settings("live,fuse,unix-socket").swap.exists(_.contains("needs the BPF backend")))
    assertEquals(settings("fuse,no-unix-socket").map(_.spelled), Right("live,fuse"))
    assertEquals(settings("git-write").map(_.spelled), Right("live,bpf,git-write"))
    assertEquals(settings("fuse,git-write,live").map(_.gitWrite), Right(true))
    assertEquals(settings("no-git-write"), Right(WorkspaceSettings.Default))
    assert(settings("read-only,git-write").swap.exists(_.contains("git-write needs the live mode")))
    assertEquals(settings("read-only,no-git-write").map(_.spelled), Right("read-only,bpf"))
    assert(settings("git-write,no-git-write").isLeft)
    // Each part appears once, nothing unknown and nothing empty.
    assert(settings("live,live").isLeft)
    assert(settings("live,read-only").isLeft)
    assert(settings("live,bpf,fuse").isLeft)
    assert(settings("unix-socket,no-unix-socket").isLeft)
    assert(settings("live,").isLeft)
    assert(settings("").isLeft)
    assert(settings("live,sockets").isLeft)
    val grammar =
      """the parts are these, separated by commas, at most one of each kind:
        |  mode            read-only, live (default)
        |  backend         bpf (default), fuse
        |  socket setting  unix-socket, no-unix-socket (default)
        |  Git setting     git-write, no-git-write (default)""".stripMargin
    assertEquals(settings("live,sockets"), Left(s"error: --workspace=live,sockets; $grammar"))
    assertEquals(settings("live,read-only"), Left(s"error: --workspace=live,read-only; $grammar"))
    assertEquals(
      parseCommandLine(List("--workspace=unix-socket,live,bpf")).map(_.workspaceSettings),
      Right(WorkspaceSettings("live", "bpf", unixSocket = true)),
    )
    assertEquals(parseCommandLine(Nil).map(_.workspaceSettings), Right(WorkspaceSettings.Default))

  test("option parsing: --egress-preset names presets for the proxy as written, repeatable, each once"):
    def presets(args: String*): Either[String, Vector[String]] = parseCommandLine(args.toList).map(_.presets)
    assertEquals(presets("--egress-preset=aws", "claude"), Right(Vector("aws")))
    assertEquals(presets("--egress-preset=anthropic,github", "opencode"), Right(Vector("anthropic", "github")))
    assertEquals(
      presets("--egress-preset=anthropic", "--egress-preset=openai,google", "claude"),
      Right(Vector("anthropic", "openai", "google")),
    )
    assertEquals(presets("claude"), Right(Vector.empty))
    // The proxy image defines the names, and the empty value drops the names before it.
    assertEquals(presets("--egress-preset=meta"), Right(Vector("meta")))
    assertEquals(
      presets("--egress-preset=aws", "--egress-preset=", "--egress-preset=github"),
      Right(Vector("github")),
    )
    for twice <- Vector(Vector("--egress-preset=aws", "--egress-preset=aws"), Vector("--egress-preset=aws,aws")) do
      assert(presets(twice*).swap.exists(_.contains("--egress-preset=aws is given twice")), twice)
    assert(presets("--egress-preset=aws,,github").swap.exists(_.contains("separated by commas")))

  test("option parsing: --run-on-host names programs from a closed set, each once, selected once"):
    assertEquals(
      parseCommandLine(List("--run-on-host=sbt,mill", "claude")).map(_.runOnHost),
      Right(Some(Vector("sbt", "mill"))),
    )
    assertEquals(parseCommandLine(List("claude")).map(_.runOnHost), Right(None))
    assertEquals(
      parseCommandLine(List("--run-on-host=gradle", "claude")).map(_.runOnHost),
      Right(Some(Vector("gradle"))),
    )
    assertEquals(
      parseCommandLine(List("--run-on-host=ant")).map(_.runOnHost),
      Left("error: --run-on-host=ant; each program is one of sbt, mill, gradle or mvn"),
    )
    assertEquals(CommandLine.isOneOf(Vector("coursier")), "is coursier")
    assertEquals(CommandLine.isOneOf(Vector("pause", "immediate")), "is one of pause or immediate")
    assertEquals(
      CommandLine.isOneOf(Vector("pause", "immediate"), Some("pause")),
      "is one of pause (default) or immediate",
    )
    assertEquals(parseCommandLine(List("--run-on-host=")).map(_.runOnHost), Right(None))
    assert(parseCommandLine(List("--run-on-host=sbt,sbt")).swap.exists(_.contains("twice")))
    assert(
      parseCommandLine(List("--run-on-host=sbt", "--run-on-host=mill")).swap
        .exists(_.contains("twice")),
    )
    // After the command, `--run-on-host` is an argument of the command.
    assertEquals(parseCommandLine(List("claude", "--run-on-host=sbt")).map(_.runOnHost), Right(None))

  test("option parsing: --env forwards a host variable or sets one, repeatable, each name once"):
    assertEquals(
      parseCommandLine(List("--env=SBT_OPTS", "--env=FOO=a=b", "--env=EMPTY=", "claude")).map(_.env),
      Right(Vector(EnvForward("SBT_OPTS", None), EnvForward("FOO", Some("a=b")), EnvForward("EMPTY", Some("")))),
    )
    assert(parseCommandLine(List("--env=SBT_OPTS", "--env=SBT_OPTS=x")).swap.exists(_.contains("twice")))
    val nameForm = agentsandbox.egress.CredentialGrammar.EnvironmentNameForm
    assert(parseCommandLine(List("--env=1BAD")).swap.exists(_.contains(nameForm)))
    // The empty value drops the entries before it, and the later entries still add.
    assertEquals(
      parseCommandLine(List("--env=A", "--env=", "--env=FOO")).map(_.env),
      Right(Vector(EnvForward("FOO", None))),
    )
    assertEquals(
      parseCommandLine(List("--env=A", "--env=", "--env=A=x")).map(_.env),
      Right(Vector(EnvForward("A", Some("x")))),
    )
    // After the command, `--env` is an argument of the command.
    assertEquals(parseCommandLine(List("claude", "--env=X")).map(_.env), Right(Vector.empty))

  test("option parsing: --claude-plugin-dir names a directory, repeatable, as spelled"):
    assertEquals(
      parseCommandLine(List("--claude-plugin-dir=mods/status-band", "--claude-plugin-dir=/opt/questions", "claude"))
        .map(_.claudePlugins),
      Right(Vector("mods/status-band", "/opt/questions")),
    )
    assertEquals(parseCommandLine(List("claude")).map(_.claudePlugins), Right(Vector.empty))
    assertEquals(
      parseCommandLine(List("--claude-plugin-dir=a", "--claude-plugin-dir=", "--claude-plugin-dir=b"))
        .map(_.claudePlugins),
      Right(Vector("b")),
    )
    assertEquals(
      parseCommandLine(List("--claude-plugin-dir=/a", "--claude-plugin-dir=/a")),
      Left("error: --claude-plugin-dir=/a is given twice"),
    )
    assertEquals(parseCommandLine(List("claude", "--claude-plugin-dir=x")).map(_.claudePlugins), Right(Vector.empty))

  test("a forward reads the host at launch, fails on an unset name, and never replaces a boundary variable"):
    val host = Map("SBT_OPTS" -> "-Xmx2g", "EMPTY" -> "")
    // A host value is forwarded by name, so podman's argument contains no secret. An explicit value is
    // on the launch command line already, so its argument contains the value too.
    assertEquals(
      forwardedEnvironment(Vector(EnvForward("SBT_OPTS", None), EnvForward("FOO", Some("v=1"))), host.get),
      Right(Vector("--env=SBT_OPTS", "--env=FOO=v=1")),
    )
    // A variable that is set but empty has a value, which the argument contains (forwardedEnvironment
    // gives the reason); a name that the host lacks has no value.
    assertEquals(forwardedEnvironment(Vector(EnvForward("EMPTY", None)), host.get), Right(Vector("--env=EMPTY=")))
    assert(forwardedEnvironment(Vector(EnvForward("MISSING", None)), host.get).swap.exists(_.contains("not set")))
    // The host's PATH names host directories, so PATH needs a value, under any spelling.
    Vector("PATH", "Path").foreach: name =>
      assertEquals(
        forwardedEnvironment(Vector(EnvForward(name, None)), Map(name -> "/usr/bin").get),
        Left(s"error: --env $name; the host's PATH names host directories; give --env $name=<value>"),
      )
    // An explicit value never consults the host, so it need not be exported there.
    assertEquals(
      forwardedEnvironment(Vector(EnvForward("MISSING", Some("x"))), host.get),
      Right(Vector("--env=MISSING=x")),
    )
    Vector("KO_AGENT_SANDBOX_EGRESS_RULESET", "KO_AGENT_SANDBOX_NESTING", "KO_AGENT_SANDBOX_MEMORY").foreach: name =>
      val refused = forwardedEnvironment(Vector(EnvForward(name, Some("x"))), host.get)
      assert(refused.swap.exists(_.contains("KO_AGENT_SANDBOX_*")), s"$name: $refused")
    // The user may override, by name, everything else that the launcher or the image sets.
    Vector("HTTPS_PROXY", "SSL_CERT_FILE", "TZ", "PAGER", "PATH").foreach: name =>
      assertEquals(forwardedEnvironment(Vector(EnvForward(name, Some("v"))), host.get), Right(Vector(s"--env=$name=v")))

  test("each variable that tells the sandbox what is in force is KO_AGENT_SANDBOX_*, the prefix --env refuses"):
    // The refusal matches a prefix, so a variable that the launcher passes to say what is enforced
    // must start with the prefix. The interpolated `--env=$Constant=` forms are those variables; the pattern
    // does not match a `--env=${...}=` form. EgressRules's `$variable` is a variable of a rule file's text in
    // the proxy container, which --env does not forward to.
    val sources = FileHelper.directoryEntries(Paths.get("src/main/scala"))
      .filter(_.toString.endsWith(".scala")).map(Files.readString)
    val interpolated = sources.flatMap("\"--env=\\$([A-Za-z]+)".r.findAllMatchIn(_).map(_.group(1))).toSet
    // `name` stands for several variables:
    // - The sandbox's CA-bundle, proxy and AWS variables, which state nothing that is enforced.
    // - MicRelay's variables, of which the list below checks AudioVariable.
    // - upstreamProxyArgs's HTTPS_PROXY pass-through to the proxy container, a name with no value, which no
    //   sandbox receives.
    assertEquals(
      interpolated,
      Set(
        "SessionStartVariable", "NestingVariable", "ClipboardVariable", "WorkspaceVariable", "GitVariable",
        "HostOsVariable", "EgressCredVariable", "ColorVariable", "variable", "name",
      ),
    )
    Vector(
      SessionStartVariable, NestingVariable, ClipboardVariable, MicRelay.AudioVariable,
      WorkspaceVariable, GitVariable, HostOsVariable, EgressCredVariable, ColorVariable,
      "KO_AGENT_SANDBOX_EGRESS_RULESET", "KO_AGENT_SANDBOX_FILE_RULES",
    ).foreach: name =>
      assert(name.startsWith(RefusedForwardPrefix), name)
    // The variable holds only the ruleset lines. The dry run's metadata after them describes the
    // workspace's rule file and goes only to the terminal (EgressRules.rulesetLinesOf).
    assert(sources.exists(_.contains("\"--env=KO_AGENT_SANDBOX_EGRESS_RULESET=${rulesetLinesOf(")))
    // The workspace variable holds the settings in force, which the container's label holds too
    // (LaunchMount.settings), not the parsed ones: a read-only session that the BPF probe left without a policy
    // runs under the FUSE backend.
    assert(sources.exists(_.contains("Option.when(!parsed.acceptAnyLogin)(mount.settings), ")))

  test("the sandbox gets the session's facts as variables, each as the section's text states it"):
    val bpf = WorkspaceSettings("live", "bpf", unixSocket = true)
    assertEquals(
      sessionFactArguments(
        Some(bpf.copy(gitWrite = true)), linkedGitdir = false, gitUnavailable = false, Vector.empty, Os.Mac,
      ).take(2),
      Vector(
        "--env=KO_AGENT_SANDBOX_WORKSPACE=live,bpf,unix-socket,git-write",
        "--env=KO_AGENT_SANDBOX_GIT=read-write",
      ),
    )
    assertEquals(
      sessionFactArguments(Some(bpf), linkedGitdir = false, gitUnavailable = false, Vector.empty, Os.Mac),
      Vector(
        "--env=KO_AGENT_SANDBOX_WORKSPACE=live,bpf,unix-socket",
        "--env=KO_AGENT_SANDBOX_GIT=read-only",
        "--env=KO_AGENT_SANDBOX_HOST_OS=macos",
      ),
    )
    val readOnly = WorkspaceSettings("read-only", "fuse", unixSocket = false)
    val bindings = Vector("GH_TOKEN@api.github.com", "KEY@h.example/owner/?key").map: spelled =>
      agentsandbox.egress.CredentialGrammar.parseBinding(spelled).fold(reason => fail(reason), identity)
    // A linked worktree's gitdir is outside the workspace, and the read-only mount is what the session then has.
    assertEquals(
      sessionFactArguments(Some(readOnly), linkedGitdir = true, gitUnavailable = true, bindings, Os.Windows),
      Vector(
        "--env=KO_AGENT_SANDBOX_WORKSPACE=read-only,fuse",
        "--env=KO_AGENT_SANDBOX_GIT=read-only",
        "--env=KO_AGENT_SANDBOX_HOST_OS=windows",
        "--env=KO_AGENT_SANDBOX_EGRESS_CRED=GH_TOKEN@api.github.com:Authorization\nKEY@h.example/owner/?key",
      ),
    )
    assertEquals(
      sessionFactArguments(Some(readOnly), linkedGitdir = false, gitUnavailable = true, Vector.empty, Os.Linux)
        .slice(1, 3),
      Vector("--env=KO_AGENT_SANDBOX_GIT=unavailable", "--env=KO_AGENT_SANDBOX_HOST_OS=linux"),
    )
    assertEquals(
      sessionFactArguments(None, linkedGitdir = false, gitUnavailable = false, Vector.empty, Os.Linux).head,
      "--env=KO_AGENT_SANDBOX_WORKSPACE=none",
    )

  test("--build and --self-test take --no-bpf once, anywhere among their operands, on the platforms with the backend"):
    assertEquals(noBpfOperand("--build", Nil, Os.Mac), Right(false))
    assertEquals(noBpfOperand("--self-test", List("--no-bpf"), Os.Windows), Right(true))
    assertEquals(noBpfOperand("--build", List("--no-bpf"), Os.Mac), Right(true))
    assert(noBpfOperand("--build", List("--no-bpf", "--no-bpf"), Os.Mac).left.exists(_.contains("given twice")))
    assert(noBpfOperand("--build", List("--no-bpf"), Os.Linux).left.exists(_.contains("only the FUSE backend")))
    // Another operand is refused; the refusal names --no-bpf only where the platform takes it.
    assertEquals(
      noBpfOperand("--self-test", List("extra", "--no-bpf"), Os.Mac),
      Left("error: --self-test takes no argument other than --no-bpf"),
    )
    assertEquals(noBpfOperand("--self-test", List("extra"), Os.Linux), Left("error: --self-test takes no argument"))

  test("--self-test's container leaves nothing behind and has what the mount needs"):
    // A measurement that changes its subject is worth nothing, so the run binds no host path and
    // keeps no container.
    val command = selfTestRunCommand("podman", asRoot = false)
    assert(command.contains("--rm"), command.mkString(" "))
    assert(command.containsSlice(Seq("--device", "/dev/fuse")), command.mkString(" "))
    assert(command.containsSlice(Seq("--cap-add", "SYS_ADMIN")), command.mkString(" "))
    assert(command.contains("--network=none"), command.mkString(" "))
    assert(command.contains("--pull=never"), command.mkString(" "))
    assertEquals(command.last, "ko-agent-self-test:latest")
    assert(
      !command.exists(argument => argument == "-v" || argument.startsWith("--volume")),
      s"--self-test binds a host path into the container: ${command.mkString(" ")}",
    )
    assert(
      !command.exists(_.startsWith("--mount")),
      s"--self-test mounts a path into the container: ${command.mkString(" ")}",
    )
    // The root retry exists to measure the bounding-set question, not to be the default.
    assert(!command.containsSlice(Seq("--user", "0")), command.mkString(" "))
    assert(selfTestRunCommand("podman", asRoot = true).containsSlice(Seq("--user", "0")))

  test("--self-test builds its image from the bundle root against the pinned toolchain"):
    val commands = selfTestBuildCommands("podman", "1.2.3", "fsdigest", "selftestdigest")
    assertEquals(commands.size, 2)
    assertEquals(buildOutputImages(commands), SelfTestImageTags)
    commands.foreach: build =>
      assert(build.containsSlice(Seq("--build-arg", "RUST_VERSION=1.2.3")), build.mkString(" "))
      assert(build.containsSlice(Seq("--build-arg", "KO_AGENT_FS_SOURCE_ID=fsdigest")), build.mkString(" "))
      assert(build.containsSlice(Seq("--label", s"$BundleLabel=selftestdigest")), build.mkString(" "))
      assert(build.containsSlice(Seq("-f", "ko-agent-self-test/Containerfile")), build.mkString(" "))
    assert(commands.head.containsSlice(Seq("--target", "build")), commands.head.mkString(" "))
    assert(commands.head.endsWith(Seq("-t", SelfTestBuildImage, ".")), commands.head.mkString(" "))
    assert(commands.last.endsWith(Seq("-t", "ko-agent-self-test:latest", ".")), commands.last.mkString(" "))

  test("the pinned toolchain is read from the context the launcher unpacks"):
    val context = Files.createTempDirectory("pinned-rust")
    val crate = Files.createDirectories(context.resolve("ko-agent-fs"))
    Files.writeString(
      crate.resolve("Containerfile"),
      "# a comment\nARG RUST_VERSION=9.9.9\nFROM docker.io/library/rust:${RUST_VERSION}-slim\n",
    )
    assertEquals(pinnedRustVersion(context), "9.9.9")

  test("option parsing: management actions take the rest as operands"):
    assertEquals(
      parseCommandLine(List("--egress-log", "-f")),
      Right(ParsedCommandLine(None, None, Some(("--egress-log", List("-f"))), Nil)),
    )
    assertEquals(
      parseCommandLine(List("--egress=deny-unless-allowed", "--egress-effective", "--", "claude")),
      Right(
        ParsedCommandLine(
          None, Some("deny-unless-allowed"),
          Some(("--egress-effective", List("--", "claude"))), Nil,
        ),
      ),
    )
    assertEquals(
      parseCommandLine(List("--egress-check=pypi.org", "claude")),
      Right(ParsedCommandLine(None, None, Some(("--egress-check", List("pypi.org", "claude"))), Nil)),
    )
    assertEquals(
      parseCommandLine(List("--self-test", "--no-bpf")),
      Right(ParsedCommandLine(None, None, Some(("--self-test", List("--no-bpf"))), Nil)),
    )

  test("--reset takes workspace ids as --stats prints them, each once"):
    assertEquals(workspaceIdOperands("--reset", Nil), Right(Vector.empty))
    assertEquals(
      workspaceIdOperands("--reset", List("a-0123456789ab", "b-0123456789ab")),
      Right(Vector("a-0123456789ab", "b-0123456789ab")),
    )
    val path = workspaceIdOperands("--reset", List("a-0123456789ab", "/home/me/app"))
    assert(path.left.exists(_.contains("--stats prints it")), path.toString)
    val twice = workspaceIdOperands("--reset", List("a-0123456789ab", "b-0123456789ab", "a-0123456789ab"))
    assert(twice.left.exists(_.contains("names a-0123456789ab twice")), twice.toString)

  test("a failed reset tells the user to repeat the same command, never a bare --reset"):
    assertEquals(
      resetFailed(2),
      "error: 2 reset steps failed; fix what the lines above name, then run the same command again",
    )
    assert(resetFailed(1).startsWith("error: 1 reset step failed;"))

  test("a reset removes a proof fixture's markers before its tree, so an interruption leaves no passed proof"):
    val dir = Files.createDirectories(Files.createTempDirectory("fixture").resolve("app-0123456789ab"))
    Vector(KoAgentBpf.ProofMarker, KoAgentBpf.FixtureStamp).foreach(name => Files.writeString(dir.resolve(name), "x"))
    Files.createDirectories(dir.resolve("tree/.git"))
    val removed = Vector.newBuilder[Path]
    removeProofFixture(dir, path => { removed += path; FileHelper.deleteRecursively(path) })
    assertEquals(removed.result(), Vector(KoAgentBpf.ProofMarker, KoAgentBpf.FixtureStamp).map(dir.resolve) :+ dir)
    assert(!Files.exists(dir))
    FileHelper.deleteRecursively(dir.getParent)

  test("a reset removes no proof marker through a symlinked fixture or fixtures root, and reports an unlisted root"):
    assume(!System.getProperty("os.name").toLowerCase.contains("win"), "creating a symlink on Windows needs rights")
    val base = Files.createTempDirectory("fixtures").toRealPath()
    try
      val target = Files.createDirectories(base.resolve("elsewhere"))
      val markers = Vector(KoAgentBpf.ProofMarker, KoAgentBpf.FixtureStamp)
      markers.foreach(name => Files.writeString(target.resolve(name), "x"))
      val fixtures = Files.createDirectories(base.resolve("proof"))
      Files.createSymbolicLink(fixtures.resolve("app-0123456789ab"), target)
      assertEquals(removeProofFixtures(fixtures, FileHelper.deleteRecursively), None)
      assert(!Files.exists(fixtures.resolve("app-0123456789ab"), LinkOption.NOFOLLOW_LINKS))
      val linkedRoot = Files.createSymbolicLink(base.resolve("linked-proof"), base.resolve("elsewhere"))
      assertEquals(removeProofFixtures(linkedRoot, FileHelper.deleteRecursively), None)
      assert(!Files.exists(linkedRoot, LinkOption.NOFOLLOW_LINKS))
      markers.foreach(name => assert(Files.exists(target.resolve(name)), name))
      assertEquals(removeProofFixtures(base.resolve("absent"), FileHelper.deleteRecursively), None)
      val file = Files.writeString(base.resolve("a-file"), "")
      assert(removeProofFixtures(file, FileHelper.deleteRecursively).exists(_.contains("cannot list")))
      // A removal that fails is the reset's failure, not an absent root, which gives None.
      Files.createDirectories(fixtures.resolve("b-0123456789ab"))
      val failing = intercept[java.nio.file.NoSuchFileException]:
        removeProofFixtures(fixtures, path => throw java.nio.file.NoSuchFileException(path.toString))
      assert(failing.getMessage.contains("b-0123456789ab"), failing.getMessage)
    finally FileHelper.deleteRecursively(base)

  test("a launch refuses a state root containing a `:` on macOS and Linux, where podman would split its file binds"):
    for os <- Seq(HostCommands.Os.Mac, HostCommands.Os.Linux) do
      val refusal = unbindableStateRootReason(os, "/Users/me/a:b/ko-agent-sandbox")
      assert(refusal.exists(_.contains("point XDG_STATE_HOME at a directory whose path has none")), refusal.toString)
      assertEquals(unbindableStateRootReason(os, "/Users/me/.local/state/ko-agent-sandbox"), None)
    assertEquals(unbindableStateRootReason(HostCommands.Os.Windows, "C:\\Users\\me\\AppData\\Local"), None)

  test("a state root under HOME that cannot be inspected names XDG_STATE_HOME as the variable to set"):
    assume(FileSystems.getDefault.supportedFileAttributeViews.contains("posix"), "the test removes POSIX permissions")
    val locked = Files.createTempDirectory("locked-root")
    Files.setPosixFilePermissions(locked, java.util.Set.of())
    try
      val inspected = canonicalUnderUserRoot("HOME", "XDG_STATE_HOME", locked.resolve(".local/state/ko-agent-sandbox"))
      assume(inspected.isLeft, "needs a user whom a mode-000 directory refuses")
      assert(inspected.swap.exists(_.startsWith("error: HOME: cannot inspect ")), inspected.toString)
      assert(inspected.swap.exists(_.contains("set XDG_STATE_HOME to another absolute directory")), inspected.toString)
    finally
      Files.setPosixFilePermissions(locked, java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
      Files.delete(locked)

  test("the state root is absolute, canonical and outside the workspace; an empty variable is unset"):
    // A relative root is refused rather than resolved, on every platform spelling.
    assert(stateRootOf(HostCommands.Os.Linux, Map("XDG_STATE_HOME" -> "relative/state").get).isLeft)
    assert(stateRootOf(HostCommands.Os.Linux, Map("HOME" -> "relative/home").get).isLeft)
    assert(stateRootOf(HostCommands.Os.Windows, Map("LOCALAPPDATA" -> "relative").get).isLeft)
    assert(stateRootOf(HostCommands.Os.Linux, Map.empty[String, String].get).isLeft)
    // The refusal shows HOME's own value, not the root under it, and says what to set.
    val relativeHome = stateRootOf(HostCommands.Os.Linux, Map("HOME" -> "relative/home").get)
    assert(relativeHome.swap.exists(_.startsWith("error: HOME is 'relative/home', which")), relativeHome.toString)
    assert(relativeHome.swap.exists(_.contains("Set HOME to an absolute directory")), relativeHome.toString)
    // An empty variable counts as unset: the result is the default, or the refusal that nothing is set.
    assertEquals(
      stateRootOf(HostCommands.Os.Linux, Map("HOME" -> "").get),
      Left("error: HOME is not set; set it to an absolute directory, then run the launcher again"),
      "never /.local/state",
    )
    assertEquals(
      stateRootOf(HostCommands.Os.Windows, Map("LOCALAPPDATA" -> "").get),
      Left("error: LOCALAPPDATA is not set; set it to an absolute directory, then run the launcher again"),
    )

    val base = Files.createTempDirectory("state-root").toRealPath()
    assertEquals(
      stateRootOf(HostCommands.Os.Linux, Map("XDG_STATE_HOME" -> base.toString).get),
      Right(base.resolve("ko-agent-sandbox")),
    )
    assertEquals(
      stateRootOf(HostCommands.Os.Linux, Map("XDG_STATE_HOME" -> "", "HOME" -> base.toString).get),
      Right(base.resolve(".local/state/ko-agent-sandbox")),
    )
    val real = Files.createDirectories(base.resolve("real"))
    val linked = Files.createSymbolicLink(base.resolve("linked"), real)
    assertEquals(
      stateRootOf(
        HostCommands.Os.Linux,
        Map("XDG_STATE_HOME" -> linked.resolve("not-yet/state").toString).get,
      ),
      Right(real.resolve("not-yet/state/ko-agent-sandbox")),
    )

    val workspaceRoot = Files.createTempDirectory("state-root-workspace").toRealPath()
    val linux = HostCommands.Os.Linux
    assert(
      forbiddenStateRootReason(linux, workspaceRoot.resolve("state/ko-agent-sandbox"), workspaceRoot).isDefined,
    )
    assertEquals(forbiddenStateRootReason(linux, base.resolve("ko-agent-sandbox"), workspaceRoot), None)
    // The other direction: a workspace under the state root would be under a reset's deletions.
    val stateRoot = base.resolve("ko-agent-sandbox")
    assert(forbiddenStateRootReason(linux, stateRoot, stateRoot.resolve("logs/proj")).isDefined)
    // This case does not run on a Windows host, whose Path type cannot spell a POSIX absolute path.
    if !scala.util.Properties.isWin then
      val mac = HostCommands.Os.Mac
      val aliasedWorkspace = Paths.get("/System/Volumes/Data/Users/me/proj")
      val plainWorkspace = Paths.get("/Users/me/proj")
      assert(forbiddenStateRootReason(mac, plainWorkspace.resolve("state"), aliasedWorkspace).isDefined)
      assert(forbiddenStateRootReason(mac, aliasedWorkspace.resolve("state"), plainWorkspace).isDefined)
      assert(forbiddenStateRootReason(mac, plainWorkspace, aliasedWorkspace.resolve("under")).isDefined)
      assertEquals(forbiddenStateRootReason(linux, plainWorkspace.resolve("state"), aliasedWorkspace), None)

  test("the run-on-host tree a reset removes never contains the state root, whatever the roots' layout"):
    // On Windows, the state and cache roots are one directory, %LOCALAPPDATA%\ko-agent-sandbox. On
    // POSIX, XDG_STATE_HOME and XDG_CACHE_HOME can name one directory. The tree is then a sibling of
    // the images' cleanup journal and the workspace records, which is accepted. XDG_STATE_HOME can
    // also name a directory under the tree, which is refused before anything is removed
    // (ResetRecordTest runs the reset).
    val base = Files.createTempDirectory("shared-root").toRealPath()
    val shared =
      Map("LOCALAPPDATA" -> base.toString, "XDG_STATE_HOME" -> base.toString, "XDG_CACHE_HOME" -> base.toString)
    for os <- Seq(Os.Windows, Os.Linux) do
      val state = stateRootOf(os, shared.get).fold(fail(_), identity)
      val root = RunOnHostPrereqs.cacheRootOf(os, shared.get).fold(refusal => fail(refusal.toString), identity)
      assertEquals(RunOnHostPrereqs.runOnHostCachesOf(root).getParent, state, os.toString)
      val tree = RunOnHostPrereqs.runOnHostCachesOf(root)
      assertEquals(RunOnHostPrereqs.cachePathClearOfStateRoot(tree, state, os), Right(tree), os.toString)
    val nested = Map(
      "XDG_CACHE_HOME" -> base.toString,
      "XDG_STATE_HOME" -> base.resolve("ko-agent-sandbox/run-on-host").toString,
    )
    val state = stateRootOf(Os.Linux, nested.get).fold(fail(_), identity)
    val root = RunOnHostPrereqs.cacheRootOf(Os.Linux, nested.get).fold(refusal => fail(refusal.toString), identity)
    val tree = RunOnHostPrereqs.runOnHostCachesOf(root)
    assert(RunOnHostPrereqs.cachePathClearOfStateRoot(tree, state, Os.Linux).isLeft)

  test("a run's TLS mount copies are pruned only when no container names the run"):
    val names = Seq("run-1a2b3c4d", "run-ffffffff", "run-short", "ca.crt", ".lock", "run-1A2B3C4D")
    // The launcher removes only names of the run-<8 hex> pattern. It keeps the copies of a run that a
    // container names, because they are that container's mount sources.
    assertEquals(tlsRunDirsToPrune(names, Set("1a2b3c4d")), Seq("run-ffffffff"))
    assertEquals(tlsRunDirsToPrune(names, Set.empty), Seq("run-1a2b3c4d", "run-ffffffff"))
    assertEquals(tlsRunDirsToPrune(names, Set("1a2b3c4d", "ffffffff")), Seq())

  test("pruning keeps this run's own directories, which the listing may predate, and RetainedRuns logs in all"):
    val workspaceId = "p-0123456789ab"
    val state = Files.createTempDirectory("prune-ended-runs")
    try
      val logDir = Files.createDirectories(state.resolve("log"))
      val tlsDir = Files.createDirectories(state.resolve("tls"))
      val ended = (1 to EgressRules.RetainedRuns + 2).map(i => f"run-20261120T0000${i}%02dZ-$i%08x")
      val own = "run-20261121T000000Z-0000abcd"
      (ended :+ own).foreach(name => Files.createDirectories(logDir.resolve(name)))
      Vector("run-00000001", "run-0000abcd", "run-0000beef").foreach: name =>
        Files.createDirectories(tlsDir.resolve(name))
      val ownRunDirs = Set(own, "run-0000abcd")
      def present(dir: Path) = FileHelper.directoryEntries(dir).map(_.getFileName.toString).toSet
      // A failed listing prunes nothing and says so.
      val note = pruneEndedRuns(workspaceId, Left("podman failed"), logDir, tlsDir, ownRunDirs)
      assert(note.exists(_.endsWith("podman failed")), note.toString)
      assertEquals(present(logDir).size, EgressRules.RetainedRuns + 3)
      // The listing names only the run 0000beef, not this run: this run keeps its directories, and the other ended
      // runs keep the newest RetainedRuns - 1 logs.
      val listed = Right(Vector(proxyRunContainer(workspaceId, "0000beef")))
      assertEquals(pruneEndedRuns(workspaceId, listed, logDir, tlsDir, ownRunDirs), None)
      assertEquals(present(logDir), (ended.takeRight(EgressRules.RetainedRuns - 1) :+ own).toSet)
      assertEquals(present(tlsDir), Set("run-0000abcd", "run-0000beef"))
    finally FileHelper.deleteRecursively(state)

  test("a launch refused before it asks for the pruning's note still prunes, because its exit waits for the pruning"):
    val workspaceId = "p-0123456789ab"
    val state = Files.createTempDirectory("prune-on-refusal")
    try
      val logDir = Files.createDirectories(state.resolve("log"))
      val tlsDir = Files.createDirectories(state.resolve("tls"))
      val ended = (1 to EgressRules.RetainedRuns + 2).map(i => f"run-20261120T0000${i}%02dZ-$i%08x")
      ended.foreach(name => Files.createDirectories(logDir.resolve(name)))
      Files.createDirectories(tlsDir.resolve("run-00000001"))
      var exitHook: Option[Thread] = None
      startPruningEndedRuns(
        workspaceId, () => Right(Vector.empty), logDir, tlsDir, Set.empty, hook => exitHook = Some(hook),
      )
      // The refusal's exit runs the hook, and nobody asks for the note.
      exitHook.foreach(_.run())
      assertEquals(
        FileHelper.directoryEntries(logDir).map(_.getFileName.toString).toSet,
        ended.takeRight(EgressRules.RetainedRuns - 1).toSet,
      )
      assert(FileHelper.directoryEntries(tlsDir).isEmpty)
    finally FileHelper.deleteRecursively(state)

  test("a run is live while its proxy or its sandbox container exists, and unknown when the listing failed"):
    val workspaceId = "p-0123456789ab"
    val listing = Vector(
      proxyRunContainer(workspaceId, "1a2b3c4d"),
      // A sandbox whose proxy crashed: the sandbox's run keeps its files.
      sandboxRunContainer(workspaceId, "ffffffff"),
      sandboxRunContainer(workspaceId, "1a2b3c4d"),
      // Another workspace's container, a container whose id extends this one's, and a name that
      // belongs to no run.
      proxyRunContainer("q-0123456789ab", "eeeeeeee"),
      proxyRunContainer(s"$workspaceId-x", "dddddddd"),
      "ko-agent-egress-proxy-p-0123456789ab-short",
    )
    assertEquals(liveRunsOf(workspaceId, Some(listing)), Some(Set("1a2b3c4d", "ffffffff")))
    assertEquals(liveRunsOf(workspaceId, Some(Vector.empty)), Some(Set.empty[String]))
    // With unknown liveness, the launch prunes nothing, not everything.
    assertEquals(liveRunsOf(workspaceId, None), None)

  test("a run's log directory is named by its UTC start, then its run, in the pattern pruning matches"):
    val name = runLogDir(logStamp(java.time.Instant.parse("2026-10-17T02:24:46.789Z")), "8a5c5989")
    assertEquals(name, "run-20261017T022446Z-8a5c5989")
    assert(name.matches(RunLogDirPattern))

  test("reset removes exactly this workspace's per-run networks"):
    val names = Seq(
      "ko-agent-sandbox-app-abc123-1a2b3c4d",
      "ko-agent-egress-app-abc123-1a2b3c4d",
      "ko-agent-sandbox-other-def456-99aabbcc", // another workspace's
      "podman",
    )
    assertEquals(
      workspaceNetworks(names, "app-abc123"),
      Seq(
        "ko-agent-sandbox-app-abc123-1a2b3c4d",
        "ko-agent-egress-app-abc123-1a2b3c4d",
      ),
    )

  test("a directory named after another workspace's id cannot match its run filters"):
    val victimId = "app-abc123"
    assertEquals(
      workspaceNetworks(Seq("ko-agent-sandbox-app-abc123-9f8e7d6c-1a2b3c4d"), victimId),
      Seq(),
    )
    assert(!isRunNamed(proxyRunContainer, victimId)("ko-agent-egress-proxy-app-abc123-9f8e7d6c-1a2b3c4d"))
    assert(!isRunNamed(sandboxRunContainer, victimId)("ko-agent-sandbox-run-app-abc123-9f8e7d6c-1a2b3c4d"))
    // The well-formed names, with an eight-hex suffix right after the id, still match.
    assert(isRunNamed(proxyRunContainer, victimId)("ko-agent-egress-proxy-app-abc123-1a2b3c4d"))
    assert(isRunNamed(sandboxRunContainer, victimId)("ko-agent-sandbox-run-app-abc123-1a2b3c4d"))
    // The generated suffix is what the anchor assumes: exactly eight hex characters.
    assert(newRunSuffix().matches("[0-9a-f]{8}"))

  test("reset filters match exactly the launcher's reserved name patterns"):
    val id = "app-0123456789ab"
    assertEquals(
      proxyContainers(
        Seq(s"ko-agent-egress-proxy-$id-1a2b3c4d", "ko-agent-egress-proxy-manual", "other"),
      ),
      Seq(s"ko-agent-egress-proxy-$id-1a2b3c4d"),
    )
    assertEquals(
      sandboxRunContainers(
        Seq(
          s"ko-agent-sandbox-run-$id-1a2b3c4d",
          s"ko-agent-egress-proxy-$id-1a2b3c4d",
          "ko-agent-sandbox-run-mine",
        ),
      ),
      Seq(s"ko-agent-sandbox-run-$id-1a2b3c4d"),
    )
    assertEquals(
      persistentVolumes(
        Seq(
          s"ko-agent-sandbox-persistent-$id",
          "ko-agent-sandbox-persistent-backup",
          "my-shared-volume",
        ),
      ),
      Seq(s"ko-agent-sandbox-persistent-$id"),
    )
    assertEquals(
      launcherNetworks(
        Seq(
          s"ko-agent-sandbox-$id-1a2b3c4d",
          s"ko-agent-egress-$id-1a2b3c4d",
          "ko-agent-sandbox-mynet",
          "podman",
          "bridge",
        ),
      ),
      Seq(s"ko-agent-sandbox-$id-1a2b3c4d", s"ko-agent-egress-$id-1a2b3c4d"),
    )

  test("a shared volume name inside the reserved pattern is refused, ordinary names are not"):
    assertEquals(sharedVolumeNameRefusal("my-shared-volume"), None)
    assertEquals(sharedVolumeNameRefusal("ko-agent-sandbox-persistent-backup"), None)
    val reserved = sharedVolumeNameRefusal("ko-agent-sandbox-persistent-app-0123456789ab")
    assert(reserved.exists(_.contains("--reset-all")), reserved.toString)
    assert(reserved.exists(_.contains("Choose a name")), reserved.toString)

  test("per-run resources are named apart from every other resource"):
    val sandbox = sandboxRunContainer("app-0123456789ab", "1a2b3c4d")
    val proxy = proxyRunContainer("app-0123456789ab", "1a2b3c4d")
    assertEquals(sandbox, "ko-agent-sandbox-run-app-0123456789ab-1a2b3c4d")
    assertEquals(proxy, "ko-agent-egress-proxy-app-0123456789ab-1a2b3c4d")
    assertEquals(
      sandboxRunNetwork("app-0123456789ab", "1a2b3c4d"),
      "ko-agent-sandbox-app-0123456789ab-1a2b3c4d",
    )
    assertEquals(
      egressRunNetwork("app-0123456789ab", "1a2b3c4d"),
      "ko-agent-egress-app-0123456789ab-1a2b3c4d",
    )
    // Each reset filter must sweep only its own kind of container, never the other kind.
    assertEquals(proxyContainers(Seq(sandbox, proxy)), Seq(proxy))
    assertEquals(sandboxRunContainers(Seq(sandbox, proxy)), Seq(sandbox))

  test("TZ is a tzdata name or a POSIX offset, whose sign is the reverse of ISO's"):
    assertEquals(posixTz(ZoneId.of("Asia/Tokyo")), "Asia/Tokyo")
    assertEquals(posixTz(ZoneId.of("America/St_Johns")), "America/St_Johns")
    assertEquals(posixTz(ZoneId.of("UTC")), "UTC")
    assertEquals(posixTz(ZoneId.of("Z")), "UTC")
    assertEquals(posixTz(ZoneId.of("GMT+09:00")), "UTC-9")
    assertEquals(posixTz(ZoneId.of("UTC-03:30")), "UTC+3:30")
    assertEquals(posixTz(ZoneId.of("+05:45")), "UTC-5:45")
    assertEquals(posixTz(ZoneId.of("+05:45:30")), "UTC-5:45")
    assertEquals(posixTz(ZoneId.of("-00:00:30")), "UTC")

object RequirePodmanProbe:
  /** Runs requirePodman as on macOS against the fake podman on PATH. Prints each start of the reads beside `podman
    * info` with whether the podman machine ran then (the marker file in the first argument), each discard, and the
    * reads taken. The second argument says whether the check has a memory scale. */
  def main(args: Array[String]): Unit =
    val machineStarted = Paths.get(args(0))
    val reads = BesideInfo.Restartable[String](
      () => {
        val state = if Files.exists(machineStarted) then "running" else "stopped"
        println(s"start $state")
        state
      },
      _ => println("discard"),
    )
    val scale = Option.when(args(1).toBoolean)(launchMemoryHeadroom(_))
    requirePodman(Os.Mac, scale, refuseRootful = false, beside = reads)
    println(s"read ${reads.started}")
