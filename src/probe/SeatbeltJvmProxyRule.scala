#!/usr/bin/env -S scala shebang
//> using scala 3.10.1
//> using file ../test/scala/HostDriver.scala
//> using file ../test/scala/RunOnHostIdle.scala
//> using file ../test/scala/RunOnHostChecks.scala

/*
  Measures whether a JVM under the generated profile reaches the build proxy through the standard proxy properties.
  doc/seatbelt.md, "Network", records the answers.

  Run the probe on the macOS HOST, from the repository root, on each new macOS or JDK release, because either release
  can change the JVM's path to the proxy under the profile. JAVA_HOME must name a JDK that Coursier installed, as for
  a launch:

      src/probe/SeatbeltJvmProxyRule.scala

  - The probe refuses to start while a run-on-host runner claims this worktree, since it runs an unconfined sbt here.
  - It renders this repository's sbt profile with the current code (EmitRunOnHostProfile), which grants the JDK that
    JAVA_HOME names, and runs that JDK's java under it. The measured JVM gets no JAVA_TOOL_OPTIONS, JDK_JAVA_OPTIONS or
    _JAVA_OPTIONS from the probe's environment, so that each row sets only the properties it names.
  - The profile grants port 51234 (EmitRunOnHostProfile's proxy port). The probe starts the run-on-host proxy there,
    unconfined, as the launcher's --serve-proxy-on-host from the classpath that the emit copies.

  The rows separate the failures that the run-on-host checks cannot tell apart:

  - with the properties and a live proxy, the JVM must fetch, and the proxy must log one CONNECT for it;
  - without the properties, the profile must deny the direct path: the JVM must fail before the probe's timeout;
  - with the properties and no proxy, the connect must fail with "Connection refused", which proves that the profile
    allows the port and that nothing listened.

  The two rows with the properties also set java.net.preferIPv4Stack, as a command's environment does
  (RunOnHostSandbox). An INFO row fetches without it: macOS 26 denied that connect, and macOS 27.2.1 admits it.

  The probe prints the report, and writes it, the profile and the logs of the emit and the proxy to a directory of its
  own under log/seatbelt-jvm-proxy-rule/. It exits 1 when a row fails.
*/

import java.nio.file.{Files, Path, StandardCopyOption}
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

import scala.jdk.CollectionConverters.*

import agentsandbox.launcher.HostDriver
import agentsandbox.launcher.HostDriver.*
import agentsandbox.launcher.RunOnHostChecks.{SystemPathsFile, removeTree}
import agentsandbox.launcher.RunOnHostIdle

object SeatbeltJvmProxyRule:

  val ProxyPort = 51234
  val ProxyProperties = Seq("-Dhttps.proxyHost=127.0.0.1", s"-Dhttps.proxyPort=$ProxyPort")
  val PreferIPv4 = "-Djava.net.preferIPv4Stack=true"
  /** The variables through which the JDK's launcher adds options that a row does not name. */
  val JavaOptionVariables = Set("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")
  /** HostDriver.run's status for a command that it killed at the timeout. */
  val TimedOut = -1
  val Fetch: String =
    """public class F {
      |    public static void main(String[] args) throws Exception {
      |        var in = new java.net.URL("https://repo1.maven.org/maven2/").openStream();
      |        System.out.println("fetched " + in.readAllBytes().length + " bytes");
      |    }
      |}
      |""".stripMargin

  enum Must:
    case Fetch, BeDenied, BeRefused, Measure

  def main(args: Array[String]): Unit =
    orExit(Either.cond(sys.props("os.name") == "Mac OS X", (), "Run this on macOS."))
    orExit(Either.cond(args.isEmpty, (), "usage: src/probe/SeatbeltJvmProxyRule.scala"))
    val root = orExit(repositoryRoot("src/main/scala/SeatbeltProfile.scala")).toRealPath()
    val java = orExit(sys.env.get("JAVA_HOME").filter(_.nonEmpty).map(Path.of(_, "bin", "java"))
      .filter(Files.isExecutable(_)).toRight("JAVA_HOME must name a JDK that Coursier installed"))
    val uid = com.sun.security.auth.module.UnixSystem().getUid.toInt
    orExit(RunOnHostIdle.requireIdle(RunOnHostIdle.supervisorRoot(uid), Seq(root)))
    val stamp = LocalDateTime.now.format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HHmmss"))
    val logs = Files.createTempDirectory(Files.createDirectories(root / "log" / "seatbelt-jvm-proxy-rule"), s"$stamp-")
    val transcript = Transcript(logs / "report.log")
    // Under the workspace, not /tmp: the profile grants reads here, and the JVM must read F.java through the profile.
    // The java launcher silently treats an unreadable source path as a class name.
    val work = Files.createTempDirectory(Files.createDirectories(root / "target" / "seatbelt-jvm-proxy-rule"), "run.")
    val run = Run(root, java, logs, work, transcript)
    runMeasured(transcript, run)(run.measure())

  class Run(root: Path, java: Path, logs: Path, work: Path, transcript: Transcript) extends AutoCloseable:
    // In the work directory, which the cleanup removes: the emit copies the test classpath's jars beside the profile.
    private val profile = work / "sbt.sb"
    private val source = work / "F.java"
    private val proxyLog = logs / "proxy.log"
    // The lock orders the proxy's start against the cleanup, which a signal runs on another thread: a proxy started
    // after the cleanup would keep port 51234 with no process left to end it.
    private val lock = Object()
    private var proxy: Option[Process] = None
    private var closed = false
    @volatile private var sessionTmp: Option[Path] = None

    def measure(): Int =
      Files.writeString(source, Fetch)
      emitProfile().flatMap(startProxy) match
        case Left(status) => status
        case Right(()) =>
          row(Must.Fetch, "with props, proxy live", PreferIPv4 +: ProxyProperties)
          // Counted before the measurement below, which adds a CONNECT of its own whenever it reaches the proxy.
          val connects = Files.readAllLines(proxyLog).asScala.count(_.contains("allow repo1.maven.org CONNECT"))
          transcript.check(f"${"proxy CONNECTs for that fetch (must be 1)"}%-44s  $connects", connects == 1)
          row(Must.Measure, "with props, no preferIPv4Stack, proxy live", ProxyProperties)
          row(Must.BeDenied, "no props (control: direct)", Seq())
          stopProxy()
          row(Must.BeRefused, "with props, proxy stopped", PreferIPv4 +: ProxyProperties)
          transcript.log("")
          transcript.log(s"PASS ${transcript.passed}  FAIL ${transcript.failed}")
          if transcript.failed == 0 then 0 else 1

    /** Writes the profile, and gives the classpath that the emit copied. Records the command temporary directory that
      * the emit created only for this run (EmitRunOnHostProfile.newSessionTmp), which the cleanup removes. */
    private def emitProfile(): Either[Int, String] =
      transcript.log("emitting this repository's sbt profile")
      // --server keeps the emitter's sbt from leaving a server in this worktree (RunOnHostProfileIterate.scala,
      // runEmitter).
      val emit = HostDriver.run(Seq("sbt", "--server", "-batch",
        s"Test/runMain agentsandbox.launcher.EmitRunOnHostProfile \"$profile\" $SystemPathsFile sbt \"$root\""),
        cwd = root)
      Files.writeString(logs / "emit.log", emit.text)
      val env = Path.of(s"$profile.env")
      sessionTmp = Option.when(Files.isRegularFile(env))(Files.readAllLines(env).asScala).getOrElse(Nil)
        .collectFirst { case line if line.startsWith("SESSION_TMP=") => Path.of(line.stripPrefix("SESSION_TMP=")) }
      val classpath = emit.text.linesIterator.collectFirst:
        case line if line.startsWith("classpath: ") => line.stripPrefix("classpath: ")
      val emitted = emit.ok && Files.isRegularFile(profile) && classpath.nonEmpty
      if emitted then Files.copy(profile, logs / "sbt.sb", StandardCopyOption.REPLACE_EXISTING)
      transcript.gate(s"the profile is emitted (${logs / "emit.log"})", emitted).map(_ => classpath.get)

    /** The run-on-host proxy, as RunOnHostProxy.startProxy invokes it, unconfined: preferIPv4Stack on its command line,
      * and a closed environment that passes on only the upstream proxy. */
    private def startProxy(classpath: String): Either[Int, Unit] =
      val builder = ProcessBuilder(java.toString, PreferIPv4, "-cp", classpath,
        "agentsandbox.launcher.AgentSandboxLauncher", "--serve-proxy-on-host", "sbt")
        .redirectErrorStream(true).redirectOutput(proxyLog.toFile)
      builder.environment.clear()
      Seq("HTTPS_PROXY", "https_proxy").foreach(name => sys.env.get(name).foreach(builder.environment.put(name, _)))
      builder.environment.putAll(Map(
        "EGRESS_PROFILE" -> "deny-unless-allowed",
        "EGRESS_RULE" -> "deny defaults\nallow https://repo1.maven.org/ read",
        "EGRESS_BIND" -> s"127.0.0.1:$ProxyPort",
      ).asJava)
      val started = lock.synchronized:
        if !closed then proxy = Some(builder.start())
        !closed
      val listening = started && within(15)(Files.readString(proxyLog).contains(s"listening on :$ProxyPort"))
      transcript.gate(s"the proxy listens on :$ProxyPort ($proxyLog)", listening)

    private def stopProxy(): Unit = lock.synchronized:
      proxy.foreach: process =>
        process.destroy()
        process.waitFor()
      proxy = None

    /** `java F.java` under the profile, with the properties given and no option variable inherited. */
    private def row(must: Must, label: String, properties: Seq[String]): Unit =
      val output = HostDriver.run(
        Seq("/usr/bin/sandbox-exec", "-f", profile.toString, java.toString) ++ properties :+ source.toString,
        timeoutSeconds = Some(120), environment = sys.env -- JavaOptionVariables, inheritEnvironment = false)
      val lines = output.text.linesIterator.filter(_.nonEmpty).toVector
      // sandbox-exec's own message, on the first line, is the only sign of a profile that it cannot compile.
      val detail =
        if output.ok then lines.lastOption.getOrElse("")
        else lines.find(line => line.contains("Exception") || line.contains("Error")).orElse(lines.headOption)
          .getOrElse(s"exit ${output.status}").take(100)
      val text = f"$label%-44s  $detail"
      must match
        case Must.Fetch     => transcript.check(text, output.ok)
        case Must.BeDenied  => transcript.check(text, !output.ok && output.status != TimedOut)
        case Must.BeRefused => transcript.check(text, !output.ok && output.has("Connection refused"))
        case Must.Measure   => transcript.info(text)

    def close(): Unit =
      lock.synchronized:
        closed = true
        stopProxy()
      // The pattern limits the cleanup to a directory that the emit made, as MillJvmId.scala's cleanup does.
      sessionTmp.filter(_.toString.matches("/private/tmp/ko-agent-[^/]*-accept/[^/]+/tmp"))
        .foreach(tmp => removeTree(tmp.getParent))
      removeTree(work)
