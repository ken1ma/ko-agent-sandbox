package agentsandbox.launcher

import java.nio.file.{Files, Path}

import SbtInBuild.*

/** project/KoAgentSandboxHelper.scala in a build of its own, under an sbt server that the variable marks as a launch's
  * run-on-host server, as a terminal's `sbt` meets one. No launch is needed: the variable alone selects the refusal. */
class KoAgentSandboxHelperTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(5, "min")

  // sbt 1's plain `sbt` runs a JVM of its own, so only its thin client meets a launch's server; sbt 2's `sbt` is a thin
  // client already. Both take --client.
  for sbtVersion <- Seq("2.1.4", "1.13.2") do
    test(s"under sbt $sbtVersion, a refused task beside a slower one reaches the client before the server ends"):
      // `SbtInBuild.sbtOnPath` looks for `sbt` on `PATH`, so it misses `sbt.bat` on Windows. The refusal guards nothing
      // there.
      assume(
        HostCommands.currentOs != HostCommands.Os.Windows,
        "--run-on-host is macOS only, so a Windows host has no run-on-host sbt server for this refusal to stop",
      )
      assume(sbtOnPath.isDefined, "needs sbt on PATH")
      // A server started from a host command would be confined as the launch's own, which refuses another server.
      assume(!sys.env.contains(RunOnHostSandbox.HostCommandVariable), "runs outside a run-on-host command")
      val build = Files.createTempDirectory("ko-agent-sandbox-helper")
      try
        Files.createDirectories(build.resolve("project"))
        Files.copy(Path.of("project/KoAgentSandboxHelper.scala"), build.resolve("project/KoAgentSandboxHelper.scala"))
        Files.writeString(build.resolve("project/build.properties"), s"sbt.version=$sbtVersion\n")
        Files.writeString(build.resolve("build.sbt"),
          """lazy val slow = taskKey[Unit]("sleeps longer than the refusal's delay")
            |slow := Thread.sleep(5000)
            |lazy val dist = taskKey[Unit]("refused in a run-on-host server")
            |dist := KoAgentSandboxHelper.outsideHostCommand("dist", KoAgentSandboxHelper.BuildsWhatYouRun)(
            |  Def.task(println("built"))
            |).value
            |""".stripMargin)
        // The first client starts the server, which inherits the variable; the second, as a terminal's, does not.
        val marked = Map(RunOnHostSandbox.HostCommandVariable -> "1")
        val (started, startOutput) = runSbt(build, marked, "--client", "show name")
        assertEquals(started, 0, startOutput)
        val (refused, output) = runSbt(build, Map.empty, "--client", "all dist slow")
        // Any failure, not only exit 1: the server ends while `slow` runs, and sbtn 2.1.0 leaves SIGPIPE at its default
        // action, so a client write that reaches the closed connection ends the client with 141 (128 + 13).
        assert(refused != 0, s"exit $refused\n$output")
        val refusal = "dist: your sbt command reached an sbt server that ko-agent-sandbox's run-on-host started"
        assert(output.contains(refusal), output)
        assert(output.contains("Stopping that server: run your sbt command again in a host terminal."), output)
        assert(serverEnded(build), "the server left its portfile")
        val (built, builtOutput) = runSbt(build, Map.empty, "--client", "dist")
        assertEquals(built, 0, builtOutput)
        assert(builtOutput.contains("built"), builtOutput)
      finally
        runSbt(build, Map.empty, "--client", "shutdown")
        serverEnded(build)
        FileHelper.deleteRecursively(build)
