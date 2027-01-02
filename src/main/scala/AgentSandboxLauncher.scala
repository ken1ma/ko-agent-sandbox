// Run Claude Code, Codex, Antigravity, Kiro CLI, Copilot CLI or OpenCode inside a rootless podman container.
//
// One launcher serves Linux, macOS, WSL and native Windows. This file records the decisions, the flags and the
// sequence of steps, and SECURITY.md holds the threat model. Each neighbouring file holds the whole of one concern:
//
//   HostCommands.scala          host executable resolution and execution, platform selection, diagnostics and
//                               the sizes they print
//   FileHelper.scala            state-file reads, replacement writes, locks, path resolution, directory scans
//   LauncherImages.scala        the images this launcher owns: names, identity, inventory, cleanup
//   ImageBuilds.scala           --build, --update and --self-test: build commands, context, lock
//   ContainerfileSources.scala  the remote images the bundled Containerfiles name, for the refresh
//   SandboxLifecycle.scala      the handover to podman, and both paths that remove a run's proxy
//   LaunchTimings.scala         the run's launch.log and quit.log: how long each part of the launch and of the
//                               cleanup took
//   EgressRules.scala           the workspace's egress rules, their resolution, the audit log, and the
//                               --egress-* actions
//   LauncherState.scala         the state root, and the resets with the name patterns they sweep
//   CommandLine.scala           the session options, the management actions, the merge of the options
//                               file's under the command line's, and the --env forwards
//   OptionsFile.scala           the options file: location, syntax, refusals
//   AwsCredential.scala         --env-aws-cred: the AWS CLI's temporary credentials, resolved on the host
//   ClaudePlugins.scala         --claude-plugin-dir: host plugin directories run as Claude Code's managed plugins
//   LaunchMessages.scala        the weakened-boundary lines and the agent instructions' appended section
//   KoAgentFs.scala             the FUSE backend: build, install, identity, mount lifecycle
//   KoAgentBpf.scala            the BPF cgroup-LSM backend of --workspace=<mode>,bpf: build, install, the
//                               probe, the launch's attach and proof, the teardown and the reconcile
//   SandboxWorkspace.scala      the workspace root: real path, refusals, identity, mount guards
//   PersistentVolume.scala      the persistent volume's layout: the podman it needs, the layout container, the
//                               mounts of `home` and the egress proxy's `store`
//   InspectionCa.scala          the CAs the launcher creates
//   JdkTrust.scala              making the image's JVM use the proxy: locate, prepare, mount
//   FFMHelper.scala             the downcalls into libc and kernel32
//   FileRules.scala             the file rules: defaults, the workspace's rule file, grammar, resolution
//   HostGitConfig.scala         what the host's git reads as the repositories' hook directories
//   EgressCredentials.scala     --egress-cred: the bindings, their values, placeholders and proxies
//   ClipboardRelay.scala        the host clipboard offered to the sandbox: the protocol and both relays
//   MicRelay.scala              the host microphone under --audio=mic: the recorders, the probe and both relays
//   SandboxStats.scala          --stats: the read-only resource report
//   SelfTestShare.scala         --self-test's share rows, the host-writer/session-reader direction
//   SeatbeltProfile.scala       the Seatbelt profiles of a host command and the run-on-host proxy, as SBPL
//   RunOnHost*.scala            --run-on-host: the channel and runner (RunOnHostChannel), the
//                               supervisor (RunOnHostSandbox), the prerequisites, provisioning,
//                               session lifecycle, proxy, inspection files, sbt server and its
//                               shutdown, mill and Gradle daemons, and the runtime descriptor
//                               another launch attaches to; RunnerRuntimes.scala keeps the
//                               runtimes a launch's commands share
//
// This file is the canonical description of what the boundary is made of:
//
//   Host
//    |
//    +-- workspace root (the current directory) --> the same path (Windows: /mnt/<drive>/...)
//    |     (SandboxWorkspace.mountPathOf). --workspace selects the mount:
//    |      - live, the default, mounts the ko-agent-fs mountpoint RW, with Git
//    |        entries and launcher configuration protected (mountKoAgentFs).
//    |        Under the bpf backend, live mounts the raw tree RW, and a BPF
//    |        policy on the container's cgroup enforces the same protections
//    |        (KoAgentBpf).
//    |      - read-only binds the raw tree with podman's `ro` option. Under the
//    |        bpf backend, a policy also refuses every write on the share.
//    |
//    +-- .ko-agent-sandbox: the egress rules, the file rules and each
//    |      run-on-host program's egress rules, read on the host. The
//    |      workspace mode keeps a session from writing the next session's
//    |      rules.
//    |
//    +-- podman named volume's home ----> ~/persistent-volume RW/persistent
//    |                                       (~/.claude, ~/.config/anthropic, ~/.codex,
//    |                                        ~/.gemini, ~/.kiro, ~/.local/share/kiro-cli,
//    |                                        ~/.copilot and opencode's XDG directories
//    |                                        are symlinks into it). A session's sandbox
//    |                                        does not mount the volume's store, beside
//    |                                        home: only its egress proxy does
//    |                                        (PersistentVolume.scala)
//    |
//    +-- --cache-overlay (opt-in): a host cache --> its kind's directory, ~/.cache/coursier/v1,
//    |      through podman's `:O` overlay. The session reads the cache, and its writes go to an
//    |      upper layer that podman removes with the container (CacheOverlay.scala; SECURITY.md,
//    |      "Cache overlay")
//    |
//    +-- --run-on-host (macOS only): ko-sandbox-run-on-host relays a command
//    |      request to a host-side supervisor, which runs a build tool under a
//    |      Seatbelt profile. The profile grants the workspace (`.git` and
//    |      .ko-agent-sandbox denied), per-workspace build caches, one
//    |      Coursier JDK, a session directory, and the build's own loopback
//    |      egress proxy, and nothing else (RunOnHostSandbox.scala,
//    |      RunOnHostChannel.scala; SECURITY.md, "Run on host")
//    |
//    X-- ~/.ssh, the SSH agent's socket     NOT EXPOSED
//    X-- ~/.aws                             NOT EXPOSED
//    X-- ~/.config                          NOT EXPOSED
//    X-- podman/Docker socket               NOT EXPOSED
//    X-- rest of host filesystem            NOT EXPOSED
//
//   Internet
//    |
//    +-- egress proxy ------------------> the hosts --egress=<profile> allows, CONNECT :443 only
//    |                                       (EgressRules.scala; the flags are below)
//    |                                    inspected hosts: TLS-inspected reads plus named grants;
//    |                                       git push refused unless a line grants POST at the repository
//    X-- everything else                    NO ROUTE
//
// The rest of /home/nonroot is an anonymous podman volume: build caches work, and they disappear with the container.
//
// The entrypoint records the workspace's mount path as trusted for Claude Code, Codex, Antigravity and Copilot at
// every launch (ko-sandbox-entrypoint). A mounted workspace's own agent configuration, MCP servers included, therefore
// takes effect without a trust dialog. The container, not that dialog, is the boundary: whatever the configuration
// names runs inside the container, never in a host-side helper.
//
// The launcher accepts no podman arguments. Podman merges most flags rather than replacing them, so a caller-supplied
// --volume or --cap-add could silently reopen the boundary. The launcher parses only its session options and
// management actions (CommandLine.parseArguments). The first non-option is the command, and the launcher forwards
// everything from there verbatim to the container.

package agentsandbox.launcher

import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, Paths, StandardCopyOption}
import java.time.{Instant, ZoneId, ZoneOffset}
import java.time.format.DateTimeFormatter
import agentsandbox.egress.{
  AgentEgressProxy, BrokeredCredential, CredentialBinding, CredentialCatalog, CredentialGrammar, Login, LoginCatalog,
  LoginSelection, RepositoryDocument, X509Helper,
}
import agentsandbox.egress.LogHelper.sha256Hex

import CommandLine.*
import JdkTrust.*
import EgressRules.*
import HostCommands.*
import Podman.*
import FileHelper.*
import ImageBuilds.*
import KoAgentFs.*
import LauncherImages.*
import LauncherState.*
import LaunchMessages.*
import SandboxWorkspace.*
import SandboxLifecycle.*

object AgentSandboxLauncher:

  // These values must agree with the UID and GID that the Containerfile creates.
  val ContainerUid = 65532
  val ContainerGid = 65532

  /** podman keeps an image's re-owned copy per uid/gid mapping, and the build makes the sandbox's and the proxy's copy
    * for this one (ImageBuilds.warmUpUidGidMappingCopies): a container of those images under another uid/gid mapping
    * copies the image again. */
  val UidGidMapping = s"--userns=keep-id:uid=$ContainerUid,gid=$ContainerGid"

  // -------------------------------------------------------------------------
  // Run resource names
  //
  // These functions are pure and unit-tested: they name this run's containers and networks. LauncherState.scala
  // decides which podman objects the resets may touch, and SandboxWorkspace.scala holds the workspace's own identity
  // and guards.
  // -------------------------------------------------------------------------

  /**
   * What a session may nest inside itself, as `--nesting` selects it:
   * - `none`, the default, runs under the launcher's seccomp profile (SeccompProfile), which refuses creating a user
   *   namespace and every mount syscall.
   * - `user-namespace` runs under podman's default profile, which allows both.
   * - `same-uid` also grants the listed loosenings for the whole session, so a rootless container runtime runs, at
   *   the cost that SECURITY.md describes ("No containers inside the sandbox by default").
   *
   * Each loosening of `same-uid` has a measured reason:
   * - `unmask=ALL`: a nested pid namespace must mount a fresh /proc, and the kernel refuses that mount while the
   *   masked entries remain mounted on /proc. Measured: a bare unshare fails with EPERM with the masks in place, with
   *   SELinux permitting the mount and SYS_CHROOT granted.
   * - `label=disable`: SELinux denies that mount for plain container_t (EACCES, reproduced by a bare unshare with no
   *   runtime involved).
   *   - The narrower candidate is container_engine_t, container-selinux's type for containers that run containers.
   *     That type permits the mount but cannot exec the `--init` that podman injects. Measured: "exec
   *     /run/podman-init: Permission denied" at session start.
   *   - Any future candidate must therefore be probed with --init in the run.
   * - `SYS_CHROOT`: layer unpack chroots, and the seccomp profile compiled for a no-capability container answers
   *   chroot with EPERM, even for root in a nested user namespace. The measured failure is every pull's "after
   *   fallback to chroot: operation not permitted".
   *   - Inner podman 6.0.2 behaves identically to the 5.4.2 that the recipe installs: the vendored unpack is the same
   *     code, and this outer container's filter decides.
   * - /dev/fuse is deliberately absent: nested storage runs on kernel-native overlay in the user namespace. Measured:
   *   the container rootfs mounts as `overlay`, and the test matrix passes with the fuse-overlayfs binary removed.
   *
   * The session's environment always holds the resolved mode, `none` included, so an agent reads one variable with
   * one spelling instead of also handling an unset variable.
   *
   * The value `same-uid` is named for what is deliberately not loosened: no-new-privileges stays. That flag blocks
   * setuid newuidmap, so a nested runtime maps only the uid that this session already runs as. Images that switch
   * USER or chown to a second uid fail by design, and this repository's own images are among them.
   */
  final val NestingVariable = "KO_AGENT_SANDBOX_NESTING"
  val NestingLoosenings =
    Vector("--security-opt=unmask=ALL", "--security-opt=label=disable", "--cap-add=SYS_CHROOT")

  /**
   * How the sandbox addresses the proxy: a name that `--add-host` puts in /etc/hosts, so no resolver is involved, and
   * the port that the proxy listens on. The host and the port are separate values, not only parts of a URL, because a
   * JVM reads them from two properties (JdkTrust.jdkJavaOpts).
   */
  val EgressProxyHost = "egress-proxy"
  val EgressProxyPort = AgentEgressProxy.ListenPort

  /** The proxy variables that a process behind a proxy gets, in the sandbox container and in a host command alike.
    * - Both spellings are set, since traditional programs read lowercase, and loopback is exempt.
    * - HTTP_PROXY is set although plain HTTP is refused, so the proxy log records an http:// attempt, instead of the
    *   attempt failing as an unexplained resolution error. */
  def proxyVariables(proxyUrl: String): Vector[(String, String)] =
    Vector("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy").map(_ -> proxyUrl)
      ++ Vector("NO_PROXY", "no_proxy").map(_ -> "localhost,127.0.0.1")

  /** The variables that name a PEM bundle, set in the sandbox container and in a host command alike (SECURITY.md,
    * "Who holds the CA key"). run-on-host-internals.md lists which programs read each variable ("The command's lifetime
    * and environment"). */
  val CaBundleVariables: Vector[String] =
    Vector("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO")

  def isProxyReadyLine(line: String): Boolean = AgentEgressProxy.readyPort(line).contains(AgentEgressProxy.ListenPort)

  /** The bound covers a JVM start in a loaded podman machine or on a loaded Linux host. The launch fails a proxy that
    * stays silent past the bound, rather than waiting for it. */
  val EgressProxyReadyBound: java.time.Duration = java.time.Duration.ofSeconds(30)

  /** The readiness bound of a session's proxy, which reads the volume's logins before its ready line: the read waits
    * while another proxy on the volume refreshes a login, for up to the refresh's bound (LoginBrokering,
    * RefreshExchangeMillis). */
  val SessionProxyReadyBound: java.time.Duration =
    EgressProxyReadyBound.plusMillis(agentsandbox.egress.LoginBrokering.RefreshExchangeMillis.toLong)

  /** The reason of a proxy start in which a podman call gave no answer: it outlasted its bound, or its output could
    * not be read (runWithin). */
  val PodmanStalled =
    "podman did not answer about the egress proxy; launch again once `podman ps` answers within seconds"

  /** The next step of a proxy start that failed with the proxy's own output, which may name a cause the user can fix,
    * such as a rule, or none. */
  private val ProxyOutputStep =
    "fix what the lines below report, then launch again; report them if they name no cause you can fix"

  /**
   * Waits for the proxy to report ready, or fails with what the proxy wrote.
   * - `podman start` returns once the process is spawned, and says nothing about whether the process stayed up. A
   *   proxy that refuses at start, such as for a leaf whose names differ from its inspected set, would otherwise leave
   *   a sandbox with no egress and the reason in a log that nobody was shown.
   * - The method reads the run's host log, the file that the proxy tees to before the proxy does anything else. The
   *   method reads until AgentEgressProxy.ReadyLine comes from a proxy that is still running, or the container stops
   *   running, or `bound` elapses. Each failure reports what the proxy wrote.
   * - The method reads the file rather than `podman logs`, because the container is `--rm`. A proxy that refuses at
   *   once is gone, with its output, before a follower attaches, and the file outlives the container.
   *
   * - A log that cannot be read ends the wait: the log is the only sign of readiness, so the launch cannot tell
   *   whether the proxy is ready. A missing log ends the wait too, since the launch creates the log before the proxy's
   *   container and the proxy writes through that file's bind.
   *
   * When the proxy is ready, the method returns ProxyReady: the proxy's networks as ProxyNetworksFormat prints them,
   * from an inspect that found the proxy running, so the launch need not ask podman for the networks again, and the log
   * text that contains the ready line.
   */
  def awaitProxyReady(
    podman: String,
    container: String,
    log: Path,
    bound: java.time.Duration,
  ): Either[String, ProxyReady] =
    val deadline = System.nanoTime() + bound.toNanos
    // A direct read, since a type check first would answer false for a log it cannot inspect.
    def written: Either[String, String] =
      try Right(Files.readString(log))
      catch
        case _: java.nio.file.NoSuchFileException => Left(s"$log is missing")
        case ex: IOException                      => Left(s"$log could not be read ($ex)")
    def holdsReady(text: String): Boolean = text.linesIterator.exists(isProxyReadyLine)
    def unobserved(reason: String): Either[String, ProxyReady] =
      Left(
        s"the launcher cannot tell whether the egress proxy is ready, because $reason; keep the log in place and " +
          "readable by your user, then launch again",
      )
    def gone: Boolean = containerGone(podman, container, bound)
    def inspect(): ProxyState =
      val state = runWithin(
        bound, podman, "container", "inspect", "--format", s"{{.State.Running}}{{println}}$ProxyNetworksFormat",
        container,
      )
      val lines = state.text.linesIterator
      if state.exit == UnansweredExit then ProxyState.Unknown(s"$PodmanStalled\n${state.err}")
      else if state.ok && lines.nextOption().exists(_.trim == "true") then ProxyState.Running(lines.mkString("\n"))
      else if !state.ok && !gone then
        ProxyState.Unknown(failedStep("could not ask podman whether the egress proxy runs", state.err))
      else ProxyState.Stopped
    // The ready line must come from a proxy that is still running. A proxy that is gone after writing the line is a
    // failure with its log, not an address that the launch cannot find.
    def exitedAfterReady(text: String): Either[String, ProxyReady] =
      Left(s"$ProxyExitedAfterReady; $ProxyOutputStep\n$text")
    // A ready line pairs with the latest inspect that found the proxy running, or, before any, with a new inspect.
    def readied(text: String, latest: Option[ProxyState]): Either[String, ProxyReady] =
      latest.orElse(Some(inspect())) match
        case Some(ProxyState.Running(networks)) => Right(ProxyReady(networks, text))
        case Some(ProxyState.Unknown(reason))   => Left(reason)
        case _                                  => exitedAfterReady(text)
    // The last write may arrive after the liveness answer, so the method reads once more to tell which exit this is.
    // - If the proxy could not open its log, the refusal may appear only in podman's logs. `--rm` may also have
    //   removed the container, and the refusal with it, before this read. A log that is missing or cannot be read says
    //   nothing of what the proxy wrote.
    // - A log without the ready line does not show that the proxy exited before listening either: the proxy binds its
    //   socket before it writes its startup lines, and an audit-log failure ends it between the two
    //   (AgentEgressProxy.serve).
    // - The heading and the text shown under it come from this one read.
    def exited(): Either[String, ProxyReady] =
      val last = written
      val (heading, reason) = last match
        case Right(text) if holdsReady(text) => (ProxyExitedAfterReady, text)
        case Right(text) if text.nonEmpty    => (ProxyExitedStarting, text)
        case _ =>
          val logState = last.fold(identity, _ => s"nothing was written to $log")
          val relayed = runWithin(bound, podman, "logs", container)
          // The proxy writes to stderr, and podman's logs relay both streams.
          val relayedText = Vector(relayed.text, relayed.err).map(_.strip).filter(_.nonEmpty).mkString("\n")
          val heading =
            if relayed.ok && relayedText.linesIterator.exists(isProxyReadyLine) then ProxyExitedAfterReady
            else ProxyExitedStarting
          heading -> (
            if relayed.exit == UnansweredExit then s"$PodmanStalled\n${relayed.err}"
            else if relayed.ok && relayedText.nonEmpty then relayedText
            else if relayed.ok then s"$logState, and podman's logs of $container hold nothing"
            else if gone then s"$logState, and podman had already removed the container and its logs"
            else s"$logState, and podman's logs of $container failed:\n${relayed.err}"
          )
      Left(s"$heading; $ProxyOutputStep\n$reason")
    var latest: Option[ProxyState] = None
    var outcome: Option[Either[String, ProxyReady]] = None
    while outcome.isEmpty do
      val read = written
      if read.exists(holdsReady) then outcome = Some(readied(read.merge, latest))
      else
        val state = inspect()
        latest = Some(state)
        state match
          case ProxyState.Unknown(reason) => outcome = Some(Left(reason))
          case ProxyState.Stopped         => outcome = Some(exited())
          case ProxyState.Running(networks) =>
            if read.isLeft then outcome = Some(unobserved(read.merge))
            else if System.nanoTime() >= deadline then
              // The ready line may have arrived during this inspect, so the timeout reads again.
              val last = written
              outcome = Some(
                if last.exists(holdsReady) then Right(ProxyReady(networks, last.merge))
                else if last.isLeft then unobserved(last.merge)
                else
                  Left(
                    s"the egress proxy did not report ready within ${bound.toSeconds}s; launch again, and report the " +
                      s"lines below if it recurs\n${last.merge}",
                  ),
              )
            // Each pass asks podman once, and the pause bounds how late the launch notices a proxy that is ready.
            // - The loop reads the log only between inspects, and pairs a ready line with the latest completed
            //   inspect's answer, about this pause older than the read.
            // - A line read during an inspect would pair with an answer a whole inspect older, or wait for the inspect
            //   in flight and gain no more than this pause.
            else Thread.sleep(50)
    outcome.get

  /** One inspect of the proxy's container. */
  private enum ProxyState:
    case Running(networks: String)
    case Stopped
    /** podman did not answer within the bound, or an inspect failed for a container that podman does not report gone:
      * neither says whether the proxy runs, so the wait ends with this reason. */
    case Unknown(reason: String)

  /** A running proxy's networks as ProxyNetworksFormat prints them, and its log text that contains the ready line.
    * `input` is its standard input under --accept-any-login (startAnsweredProxy). */
  case class ProxyReady(networks: String, log: String, input: Option[ProxyInput] = None)

  /** The standard input of a proxy, which `client`, the attached `podman start`, keeps open. Its end tells the proxy
    * that no answer comes (LoginBrokering.settleHeld), also when this process is killed. */
  final class ProxyInput private[AgentSandboxLauncher] (client: Process, threads: Vector[Thread]):
    def writeLine(line: String): Unit =
      client.getOutputStream.write(s"$line\n".getBytes(StandardCharsets.UTF_8))
      client.getOutputStream.flush()

    def close(): Unit =
      client.destroy()
      client.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)
      threads.foreach(_.join(java.time.Duration.ofSeconds(1)))
      try client.getOutputStream.close() catch case _: IOException => ()

  private val ProxyStartFailed = "could not start the egress proxy container"

  private val ProxyExitedStarting = "the egress proxy exited during startup"

  private val ProxyExitedAfterReady = "the egress proxy exited after reporting ready"

  /** Whether podman reports the container missing. `container exists` answers 1 for a missing container, and 125 when
    * podman could not tell, which says nothing about the container. */
  private def containerGone(podman: String, container: String, bound: java.time.Duration): Boolean =
    runWithin(bound, podman, "container", "exists", container).exit == 1

  /**
   * Starts the proxy container and waits for the proxy (`awaitReady`).
   * - With bindings, the start is attached. The bindings are written to the attached `podman start`'s standard input,
   *   which podman pipes to the proxy. The launch ends that client once the proxy is ready or gone, and
   *   `--sig-proxy=false` keeps podman from passing the signal on (SECURITY.md, "Who holds a brokered value";
   *   src/probe/podman-attach-stdin.sh).
   * - The remote client leaves `--sig-proxy` out of its help but honours the flag (podman's
   *   `cmd/podman/containers/start.go`).
   * - The client's output is the proxy's own output, which the log also contains.
   * - EgressProxyReadyBound limits each podman call (runWithin), as `bound` limits awaitProxyReady's own calls, since
   *   the launch joins the start under the launch lock (createUnderLaunchLock).
   */
  def startProxyContainer[Ready](
    podman: String,
    container: String,
    credentials: Seq[BrokeredCredential],
  )(awaitReady: => Either[String, Ready]): Either[String, Ready] =
    if credentials.isEmpty then
      val started = runWithin(EgressProxyReadyBound, podman, "start", container)
      if !started.ok then Left(failedStep(ProxyStartFailed, started.err))
      else awaitReady
    else
      startAttached(podman, container, CredentialGrammar.bindingBytes(credentials))(awaitReady).map: (ready, input) =>
        input.close()
        ready

  /** Starts the proxy container of an --accept-any-login launch as startProxyContainer does with bindings, and leaves
    * the proxy's standard input open for the user's answer (LoginConfirmation). */
  def startAnsweredProxy(podman: String, container: String)(
    awaitReady: => Either[String, ProxyReady],
  ): Either[String, ProxyReady] =
    startAttached(podman, container, Array.emptyByteArray)(awaitReady).map((ready, input) =>
      ready.copy(input = Some(input)),
    )

  /** An attached start that writes `first` to the proxy, and leaves the client running once the proxy is ready. */
  private def startAttached[Ready](podman: String, container: String, first: Array[Byte])(
    awaitReady: => Either[String, Ready],
  ): Either[String, (Ready, ProxyInput)] =
    val client =
      try
        Right(
          hostProcess(Seq(podman, "start", "--attach", "--interactive", "--sig-proxy=false", container))
            .redirectOutput(ProcessBuilder.Redirect.DISCARD)
            .start(),
        )
      catch case ex: IOException => Left(failedStep(ProxyStartFailed, ex.toString))
    client.flatMap: process =>
      // The write runs on its own thread, because a client that never reads would block the write, and the wait is
      // bounded.
      val writing = Thread.startVirtualThread: () =>
        try
          process.getOutputStream.write(first)
          process.getOutputStream.flush()
        catch case _: IOException => ()
      // The end of what podman writes when the start itself fails, which is enough. Once the client is attached, the
      // output is the proxy's own, for as long as the client runs.
      var said = ""
      val reading = Thread.startVirtualThread: () =>
        try
          val chunk = Array.ofDim[Byte](4096)
          Iterator.continually(process.getErrorStream.read(chunk)).takeWhile(_ >= 0).foreach: count =>
            process.synchronized { said = (said + String(chunk, 0, count, StandardCharsets.UTF_8)).takeRight(4096) }
        catch case _: IOException => ()
      val input = ProxyInput(process, Vector(writing, reading))
      var kept = false
      try
        val ready = awaitStarted(podman, container, process, () => process.synchronized(said)).flatMap(_ => awaitReady)
        kept = ready.isRight
        ready.map(_ -> input)
      finally if !kept then input.close()

  /**
   * Waits until the attached start moves the container out of `created`. The client runs on its own, and
   * awaitProxyReady treats a container that is not running as an exited proxy, so awaitProxyReady would misread a
   * container that is still `created`. A container that already exited has run, and awaitProxyReady reports why from
   * its log. A container that podman reports gone has run too, since `--rm` removes it after its run. A failed inspect
   * of a container still present ends the wait, since it says nothing about the start.
   */
  private def awaitStarted(
    podman: String,
    container: String,
    client: Process,
    said: () => String,
  ): Either[String, Unit] =
    val deadline = System.nanoTime() + EgressProxyReadyBound.toNanos
    var outcome: Option[Either[String, Unit]] = None
    while outcome.isEmpty do
      val state =
        runWithin(EgressProxyReadyBound, podman, "container", "inspect", "--format", "{{.State.Status}}", container)
      if state.exit == UnansweredExit then outcome = Some(Left(s"$PodmanStalled\n${state.err}"))
      else if !state.ok then
        outcome = Some(
          if containerGone(podman, container, EgressProxyReadyBound) then Right(())
          else Left(failedStep("could not ask podman whether the egress proxy container started", state.err)),
        )
      else if state.text.trim != "created" then outcome = Some(Right(()))
      else if !client.isAlive then
        outcome = Some(Left(failedStep(ProxyStartFailed, said())))
      else if System.nanoTime() >= deadline then
        outcome = Some(
          Left(
            s"the egress proxy container did not start within ${EgressProxyReadyBound.toSeconds}s; launch again, " +
              "and report it if it recurs",
          ),
        )
      else Thread.sleep(50)
    outcome.get

  /**
   * Everything a launch prints, such as the workspace mode, the egress rules and every warning, stays on screen only
   * until the agent starts, because claude's fullscreen TUI and codex both clear the screen as they start.
   * - The launcher therefore waits for input after printing the launch information and before starting the agent. The
   *   launcher's comments call this wait the hold.
   * - `--session-start=immediate` skips that wait, for a user who knows the lines. Without a terminal, the launcher
   *   cannot wait for input.
   * - The variable tells the session the mode: the entrypoint waits for input after its own warning unless the mode is
   *   `immediate`.
   */
  final val SessionStartVariable = "KO_AGENT_SANDBOX_SESSION_START"

  /** Set where the launcher colors its own lines (colorStderr), so that the entrypoint colors its refusals too. */
  final val ColorVariable = "KO_AGENT_SANDBOX_COLOR"

  /** The clipboard mode inside the sandbox, which `--clipboard` selects (CommandLine.ClipboardModes). */
  final val ClipboardVariable = "KO_AGENT_SANDBOX_CLIPBOARD"

  /**
   * The variables that an option replaced, each with that option.
   * - A shell profile that exported such a variable would otherwise configure nothing, silently, so the launcher
   *   refuses each variable in its environment.
   * - The launcher refuses the variables that it sets inside the sandbox (`inSandbox`) only on the host, because a
   *   launcher run in a session inherits them from the session.
   * - The option names are CommandLine's `final val` constants, inlined here, so this object's initializer does not
   *   initialize CommandLine.
   */
  val ReplacedVariables: Vector[(String, String, Boolean)] = Vector(
    ("KO_AGENT_SANDBOX_MEMORY", "--memory", false),
    ("KO_AGENT_SANDBOX_PERSISTENT_VOLUME", PersistentVolumeOption, false),
    ("KO_AGENT_SANDBOX_IMAGE", "--image", false),
    ("KO_AGENT_SANDBOX_PROXY_IMAGE", ProxyImageOption, false),
    (NestingVariable, "--nesting", true),
    (SessionStartVariable, "--session-start", true),
    (ClipboardVariable, "--clipboard", true),
  )

  /** Why the environment fails every invocation of the launcher. The reason names each replaced variable that the
    * environment sets, and the option to pass instead. The reason repeats the variable's value only when the option
    * accepts it. `env` is the raw environment, so an exported empty variable is refused too, since it configures
    * nothing either. */
  def replacedVariablesRefusal(env: String => Option[String], inSession: Boolean): Option[String] =
    val refused = ReplacedVariables.filterNot((_, _, inSandbox) => inSession && inSandbox).flatMap:
      (variable, option, _) =>
        env(variable).map: value =>
          val valid = value.nonEmpty && parseArguments(List(s"$option=$value")).isRight && !value.contains('\n')
          val keep = if valid then s", and pass $option=$value to keep that value" else ""
          s"error: the launcher does not read $variable; $option=${ValuedOptions(option)} replaces it. Unset it$keep"
    Option.when(refused.nonEmpty)(refused.mkString("\n"))

  /** Whether this process runs inside a sandbox session, which the image's `/etc/ko-agent-sandbox` shows. A host does
    * not have that directory (src/probe/PodmanMachineMemoryReclaim.scala makes the same check). */
  def inSandboxSession(os: Os): Boolean = os == Os.Linux && Files.isDirectory(Paths.get("/etc/ko-agent-sandbox"))

  /**
   * The user's decision whether to start, after the printed workspace and egress lines.
   * - Enter or y starts, n declines, EOF at the prompt counts as n, and any other answer asks again.
   * - Ctrl-C ends the JVM through the shutdown hook, which is the same outcome as n.
   * - The prompt shows the full command, since the command's arguments are part of what the user agrees to.
   * - With no reader, because there is no terminal or the mode is not pause, the launch starts without asking.
   * - When the method returns, the prompt's line has ended: by the user's Enter, or by the method itself at EOF, which
   *   echoes nothing.
   */
  def confirmStart(mode: String, command: Seq[String], reader: Option[Reader]): Boolean =
    startPrompt(mode, reader) match
      case None         => true
      case Some(reader) => agreed(reader, s"\nstart: ${command.map(renderArgument).mkString(" ")} [Y/n] ")

  /** The reader that the start prompt asks through, if the prompt asks at all. A consent that the user gives at that
    * prompt depends on this reader, such as joining a mount under other file rules (KoAgentFs.joinUnderOtherRules). */
  def startPrompt(mode: String, reader: Option[Reader]): Option[Reader] = reader.filter(_ => mode == "pause")

  /**
   * Whether a launch from a linked worktree shares its main worktree's agent-state volume.
   * - The user answers as at confirmStart's prompt. Where confirmStart would not ask either, the worktree keeps its own
   *   volume.
   * - The launch prints no line about the result: the answer is on the screen, and SECURITY.md, "What the persistent
   *   volume holds", says which volume a launch without the prompt mounts.
   * - The launch asks below the lines that show the two directories, before anything else is printed or created.
   * - The default is yes, unlike at the provisioning prompt, which asks about an unconfined host run. The launch is
   *   from the repository that the main worktree checks out, and the volume shares the same user's logins for that
   *   repository.
   */
  def confirmSharedVolume(mode: String, reader: Option[Reader], timings: LaunchTimings): Boolean =
    startPrompt(mode, reader).exists: reader =>
      timings.timed("waited for the answer about the main worktree's persistent volume"):
        reader.prompt(sharedVolumeExplained(reader.color))
        agreed(reader, "\nReuse persistent volume? [Y/n] ")

  /** The launch prints this text once before the question, not with each repeat of the question. The text is one line,
    * and the terminal wraps it. */
  def sharedVolumeExplained(color: Boolean): String =
    val consequence =
      "Reusing the main worktree's persistent volume shares agent credentials, history, configuration and MCP state."
    s"\nDetected a linked worktree. ${lookedUp(consequence, color)}\n"

  /** One yes-or-no question. y agrees, n declines, EOF declines and closes the line, and any other answer asks again.
    * `enter` is the answer that an empty line gives, yes by default, or None where it asks again too. */
  private[launcher] def agreed(reader: Reader, prompt: String, enter: Option[Boolean] = Some(true)): Boolean =
    reader.prompt(prompt)
    reader.readLine() match
      case None =>
        reader.prompt("\n")
        false
      case Some(answer) =>
        val decided = answer.trim.toLowerCase(java.util.Locale.ROOT) match
          case ""          => enter
          case "y" | "yes" => Some(true)
          case "n" | "no"  => Some(false)
          case _           => None
        decided match
          case Some(yes) => yes
          case None      => agreed(reader, prompt, enter)

  /** What a question is printed to and its answer read from. readLine returns None at EOF. `color` is whether the
    * stream that `prompt` writes to is tinted. */
  final case class Reader(prompt: String => Unit, readLine: () => Option[String], color: Boolean = false)

  /**
   * The process's terminal, if stdin is one. Every prompt of the launcher asks through this reader.
   * - The method checks isTerminal, not only null, because a console provider may return a Console for a redirected
   *   stream. Waiting for an answer from a pipe would hang a scripted launch instead of skipping the question.
   * - On Temurin 25.0.4.1's default provider, System.console() is null when stdin or stdout is redirected (measured
   *   2026-10-08), so the two checks agree there.
   * - The console writes to stdout, so stdout decides the reader's `color`.
   */
  def terminalReader: Option[Reader] =
    Option(System.console()).filter(_.isTerminal).map: console =>
      Reader(text => console.printf("%s", text), () => Option(console.readLine()), colorStdout)

  /** The proxy streams bodies independently of their total size. Eight concurrent TLS downloads throttled to 1 MiB/s
    * peaked near 60 MB, while sequential multi-gigabyte transfers remained bounded. Even if the 64 MiB heap cap were
    * entirely additional to the measured peak, the 256 MiB limit would retain about 135 MiB for native and workload
    * overhead. */
  val ProxyMemoryLimit = "256m"

  /** `podman info --format '{{.Host.MemTotal}}'`, in bytes, or None when podman did not answer with a total. */
  def memoryTotal(answer: HostCommands.Run): Option[Long] =
    if !answer.ok then None else answer.text.trim.toLongOption.filter(_ > 0)

  /**
   * The sandbox's default memory limit.
   * - The limit is 1 GiB under the total memory of whichever runs the containers: the podman machine, or the host
   *   on native Linux. Podman, the FUSE backend's daemon and the kernel need that 1 GiB to keep answering while the
   *   sandbox is at its limit.
   * - The limit is no more than the memory available there at launch, where that figure is known
   *   (hostMemoryAvailable), since a native host is already running everything else.
   * - One limit cannot bound the sum: two sessions in one podman machine or on one Linux host, or a host workload that
   *   increases after the launch, still add up past the limit. `--memory` is for that case.
   *
   * The one exception to the available bound is MinimumMemoryLimit, or the total where it is smaller than that. The
   * limit never goes below that floor:
   * - Podman reads `--memory=0` as no limit at all. A host with nothing available would otherwise get no limit exactly
   *   when it has no memory to spare.
   * - A sandbox limited to less than its agent needs dies before the agent prints anything.
   * - With under 1 GiB available, the sandbox may therefore still take 1 GiB. The entrypoint's warning tells the user
   *   that memory was that short.
   * - A podman machine or Linux host under 2 GiB gets the same floor.
   */
  def memoryLimit(machineTotal: Long, availableAtLaunch: Option[Long]): Long =
    val fromTotal = machineTotal - (1L << 30)
    val bounded = availableAtLaunch.fold(fromTotal)(Math.min(fromTotal, _))
    Math.max(bounded, Math.min(MinimumMemoryLimit, machineTotal))

  /** What the agent CLIs and one modest build need to start at all. */
  val MinimumMemoryLimit: Long = 1L << 30

  /**
   * MemAvailable of this host, in bytes: what podman's containers can take before the host itself reclaims.
   * - The figure exists only where the launcher shares the kernel with the containers, on native Linux.
   * - On a podman machine, `podman info` reports MemFree, which a warm page cache makes meaningless, and the
   *   host's other programs do not run in the podman machine.
   */
  def hostMemoryAvailable(os: Os, meminfo: => String): Option[Long] =
    os match
      case Os.Linux => memoryAvailable(meminfo)
      case _        => None

  /** `MemAvailable:` out of a `/proc/meminfo`, in bytes. */
  def memoryAvailable(meminfo: String): Option[Long] =
    meminfo.linesIterator
      .map(_.trim.split("\\s+"))
      .collectFirst { case Array("MemAvailable:", kb, _*) => kb.toLongOption }
      .flatten
      .map(_ * 1024)

  /**
   * Warn before the image builds when the podman machine, or the host on Linux, has less than this amount available.
   * - The threshold lies below the cold-build peak that the warning quotes, on purpose. A 4 GiB podman machine, the
   *   size on which the threshold was chosen, idles near 3.3–3.6 GiB available. A threshold of that size trips at
   *   idle, and users learn to ignore such a warning.
   * - 3 GiB distinguishes the two machine states. The launcher does not warn on an idle 4 GiB machine, and warns once
   *   running sessions use substantial memory, the state in which a build degrades every session on the machine.
   * - The user decides, not the launcher, through a `[y/N]` prompt rather than a refusal. The builder's own heap is
   *   limited (the proxy Containerfile), so proceeding risks a slow or OOM-killed build rather than a frozen machine.
   *   The user at the console may accept that risk. No is the default, because the sessions that the build would harm
   *   may not be that user's.
   * - With no console, nobody can be asked, and the build proceeds with the warning. One instant of MemAvailable is
   *   too noisy to stop automation on.
   */
  val BuildMemoryWarnThreshold: Long = 3L << 30

  /**
   * A session launch does not build images, so the launch's headroom follows the agent's minimum memory allowance.
   * Below that allowance, the entrypoint warns about the shortage (memoryLimit explains the floor). Below half the
   * allowance, even starting the agent may exhaust available memory.
   */
  def launchMemoryHeadroom(available: Long): Headroom =
    if available >= MinimumMemoryLimit then Headroom.Ample
    else if available >= MinimumMemoryLimit / 2 then Headroom.Warned
    else Headroom.Short

  /**
   * Image builds and --stats share this scale, so the report helps the user decide whether the podman machine or Linux
   * host has room for an image build. BuildMemoryWarnThreshold explains the build threshold. Below MinimumMemoryLimit,
   * even an agent session may exhaust available memory.
   */
  def buildMemoryHeadroom(available: Long): Headroom =
    if available >= BuildMemoryWarnThreshold then Headroom.Ample
    else if available >= MinimumMemoryLimit then Headroom.Warned
    else Headroom.Short

  def buildMemoryWarning(os: Os, available: Option[Long]): Option[String] =
    available.filter(_ < BuildMemoryWarnThreshold).map: bytes =>
      // podman refuses `machine set --memory` for a WSL podman machine, whose memory is WSL's own setting.
      val (owner, remedy) = os match
        case Os.Linux => ("the host", "exit running sandbox sessions and other programs")
        case Os.Mac =>
          ("the podman machine",
            "exit running sandbox sessions, or raise it with `podman machine set --memory` (podman machine stopped)")
        case Os.Windows =>
          ("the podman machine",
            "exit running sandbox sessions, or raise it: under WSL, `memory` in %UserProfile%\\.wslconfig, then " +
              "`wsl --shutdown`,\n  which ends every WSL distribution and sandbox session; under Hyper-V, " +
              "`podman machine set --memory`\n  (podman machine stopped)")
      s"$owner has ${humanBytes(bytes)} of memory available; a cold image build peaks near 3.3G\n  $remedy"

  /** After requirePodman's check, a launch, `--build`, `--update` and `--self-test` each print the memory headroom
    * once, below the `using:` line.
    * - The figure is what the memory limit and the build's memory check act on, and the line shows the figure before
    *   they act.
    * - The line tints the figure on the action's scale (launchMemoryHeadroom, buildMemoryHeadroom), and grays
    *   the words that are the same at every launch: whose memory it is, as machineKernel does on the line above, and
    *   `available`.
    * - A missing figure prints nothing. */
  def machineMemoryLine(
    os: Os,
    total: Option[Long],
    available: Option[Long],
    color: Boolean = colorStderr,
    scale: Long => Headroom = launchMemoryHeadroom,
  ): Option[String] =
    val label = if os == Os.Linux then "memory" else s"${lookedUp("podman machine", color)} memory"
    for
      totalBytes <- total
      availableBytes <- available
    yield shareLine(
      label,
      availableBytes,
      totalBytes,
      lookedUp("available", color),
      gauged(_, scale(availableBytes), color),
    )

  /** The kernel release that the containers run on, for the end of the `using:` line, so that a bug report that pastes
    * the launch's output shows the kernel. On Windows the podman machine runs WSL's kernel. None when `podman info`
    * gave no release.
    * - `kernel` and the release's version stay plain, since the user upgrades by them. Whose kernel it is, which is the
    *   same at every launch, is gray (lookedUp).
    * - The suffix from the first `.` or `-` that a letter follows is gray too: `.fc44.aarch64`,
    *   `-microsoft-standard-WSL2`, Debian's `-arm64`. */
  def machineKernel(os: Os, answer: HostCommands.Run, color: Boolean = colorStderr): Option[String] =
    val owner = if os == Os.Linux then "Linux" else "podman machine"
    Option.when(answer.ok)(answer.text.trim).filter(_.nonEmpty).map: release =>
      val version = kernelVersion(release)
      val suffix = release.drop(version.length)
      s"${lookedUp(owner, color)} kernel $version${if suffix.isEmpty then "" else lookedUp(suffix, color)}"

  /** The release before the suffix that machineKernel grays: `6.18.54.1` of `6.18.54.1-microsoft-standard-WSL2`. */
  def kernelVersion(release: String): String =
    release.take(KernelReleaseSuffix.findFirstMatchIn(release).fold(release.length)(_.start))

  private val KernelReleaseSuffix = "[.-][A-Za-z].*$".r

  /**
   * MemAvailable where the image builds run: this host on native Linux, and elsewhere the podman machine through
   * `podman machine ssh`.
   * - Only `podman machine ssh` gives a machine's figure, since `podman info` offers only MemFree
   *   (hostMemoryAvailable says why MemFree is meaningless).
   * - None, for a missing field or a refused ssh, skips the warning rather than blocking a build.
   */
  def machineMemoryAvailable(os: Os, meminfo: => String, machineSsh: => HostCommands.Run): Option[Long] =
    os match
      case Os.Linux => memoryAvailable(meminfo)
      case _        => Some(machineSsh).filter(_.ok).flatMap(answer => memoryAvailable(answer.text))

  /**
   * `--memory-swap` equal to `--memory` forbids swap. A limit exists to prevent the thrashing that swap causes, and
   * podman's default for `--memory-swap`, twice the memory, allows swap. An explicit limit gets the same treatment, for
   * the same reason.
   */
  def memoryArguments(
    explicit: Option[String],
    machineTotal: Option[Long],
    availableAtLaunch: Option[Long],
  ): Vector[String] =
    explicit.map(_.trim).filter(_.nonEmpty) match
      case Some(value) => Vector(s"--memory=$value", s"--memory-swap=$value")
      case None =>
        machineTotal.map(memoryLimit(_, availableAtLaunch)).toVector.flatMap: bytes =>
          Vector(s"--memory=$bytes", s"--memory-swap=$bytes")

  /**
   * The prefix of the variables that the launcher sets inside the sandbox to say what is in force
   * (CommandLine.RefusedForwardPrefix), and of RunOnHostSandbox.HostCommandVariable, which it sets in a host command's
   * environment. No variable with this prefix configures the launcher. A variable that the launcher sets for one of its
   * own components has another prefix, `KO_AGENT_<component>_`, as KO_AGENT_FS_SOURCE_ID and
   * RunOnHostSandbox.carrierName have.
   */
  final val LauncherVariablePrefix = "KO_AGENT_SANDBOX_"

  /**
   * The proxy's address on one named network, out of the per-network listing that ProxyNetworksFormat prints as
   * `<network> <ip>` lines.
   */
  val ProxyNetworksFormat =
    "{{range $net, $conf := .NetworkSettings.Networks}}{{$net}} {{$conf.IPAddress}}{{println}}{{end}}"

  def addressOn(networksOutput: String, network: String): Option[String] =
    networksOutput.linesIterator
      .find(_.startsWith(network + " "))
      .map(_.drop(network.length + 1).trim)
      .filter(_.nonEmpty)

  /**
   * The sandbox container's name, which the reaper waits on. The suffix keeps concurrent sandboxes in one workspace
   * distinct.
   */
  def sandboxRunContainer(workspaceId: String, suffix: String): String =
    s"ko-agent-sandbox-run-$workspaceId-$suffix"

  /**
   * The proxy container's name, which shares the sandbox's run suffix. Each run gets its own proxy, which is removed
   * with its sandbox (SandboxLifecycle.scala has the reason).
   */
  def proxyRunContainer(workspaceId: String, suffix: String): String =
    s"ko-agent-egress-proxy-$workspaceId-$suffix"

  /**
   * This run's internal network, which the sandbox joins, with no gateway. The network is per run like the proxy
   * (createNetwork says why nothing is reused).
   */
  def sandboxRunNetwork(workspaceId: String, suffix: String): String =
    s"ko-agent-sandbox-$workspaceId-$suffix"

  /** This run's outbound network, the proxy's route out. The network is per run, as above. */
  def egressRunNetwork(workspaceId: String, suffix: String): String =
    s"ko-agent-egress-$workspaceId-$suffix"

  /** This run's disambiguator: always exactly eight hex characters (RunSuffixPattern), which lets isRunNamed anchor
    * on the suffix. */
  def newRunSuffix(): String =
    java.util.UUID.randomUUID().toString.take(8)

  val RunSuffixPattern = "[0-9a-f]{8}"

  /** The run's directory of mount sources under the workspace's TLS state. */
  def tlsRunDir(suffix: String): String = s"run-$suffix"

  /**
   * The run's directory of logs under the workspace's log directory.
   * - The launch's start (logStamp) comes first, so a sorted listing is chronological (runLogDirsToPrune).
   * - The run suffix comes last, so pruning matches a live run by the name's end, as tlsRunDirsToPrune does.
   */
  def runLogDir(stamp: String, suffix: String): String = s"run-$stamp-$suffix"

  val RunLogDirPattern: String = runLogDir("[0-9]{8}T[0-9]{6}Z", RunSuffixPattern)

  /**
   * The launch's start in its run's log directory name, in UTC. The audit lines in that directory's `proxy.log` are
   * UTC (SECURITY.md, "The audit line grammar"), and a local stamp would sort an older run after a newer one across
   * the end of daylight saving or a change of the host's zone.
   */
  def logStamp(now: Instant): String =
    DateTimeFormatter.ofPattern("uuuuMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(now)

  /**
   * Whether `name` is `builder(workspaceId, <run suffix>)`, the anchored form of a bare prefix check.
   * - The anchor matters because hex is slug-legal, and a slug may be 32 characters. A directory literally named after
   *   another workspace's id yields resources that extend this workspace's prefix, and a --reset here would end that
   *   other workspace's live sessions.
   * - With the suffix anchored, a name matches exactly one workspace.
   * - The method takes the builder, so the builders above state the name pattern once.
   */
  def isRunNamed(builder: (String, String) => String, workspaceId: String)(name: String): Boolean =
    val prefix = builder(workspaceId, "")
    name.startsWith(prefix) && name.drop(prefix.length).matches(RunSuffixPattern)

  /**
   * The check that every podman-talking action runs first: a client that runs, and a podman that answers and, where
   * `refuseRootful`, runs rootless (rootfulRefusal). Where `requireLimits`, that podman can also apply the session's
   * limits (limitControllerRefusal).
   *
   *   - On macOS and Windows the answer comes from the podman server in the podman machine. This check starts a
   *     stopped podman machine but never creates or resizes one, which is the boundary that SECURITY.md draws
   *     ("Silent changes to what you own"). `machine init` therefore stays the one manual step of a fresh install,
   *     and the next action, usually --build, brings the podman machine up itself.
   *   - The check gives the total memory, which the launch reuses: the podman machine's, or the host's on native
   *     Linux. Changing a podman machine's total (`podman machine set --memory`) needs that machine stopped.
   *   - With `memoryScale`, the check asks for the available memory while `podman info` runs, and prints it on that
   *     scale (machineMemoryLine). On macOS and Windows the question goes through `podman machine ssh`, a second round
   *     trip to the machine. When the check starts the machine, it asks again. An action that runs no session and
   *     builds no image gives no scale: the little that it runs needs no figure.
   *   - The check prints the `using:` line once `podman info` has reported the kernel (machineKernel), and without the
   *     kernel before a failure that `podman info` causes.
   *   - The caller's own reads (`beside`) start with the memory probe, and are discarded and started again with it
   *     when the machine was stopped.
   */
  def requirePodman(
    os: Os,
    memoryScale: Option[Long => Headroom] = None,
    refuseRootful: Boolean = true,
    requireLimits: Boolean = false,
    beside: BesideInfo = BesideInfo.Nothing,
  ): Option[Long] =
    val podman = unannouncedPodman
    podmanProbeFailure.foreach: probe =>
      fail(
        s"""error: $podman does not run
           |$probe
           |
           |Reinstall it: https://podman.io/docs/installation""".stripMargin,
        127,
      )
    def availableMemory(): Option[Long] = memoryScale.flatMap(_ => probedMachineAvailable(os, podman))
    val awaitAvailable = memoryScale.fold(() => None)(_ => inBackground("memory probe")(availableMemory()))
    val awaitWslVersion = Option.when(os == Os.Windows)(inBackground("WSL version probe")(Wsl.version()))
    beside.start()
    val answered = run(podman, "info", "--format", PodmanInfoFormat)
    val (info, available) =
      if answered.ok then (answered, awaitAvailable())
      else
        os match
          case Os.Linux =>
            announcePodman(None)
            fail(
              "error: " + failedStep(
                "podman is not usable: `podman info` failed",
                answered.err,
                "Fix what the error reports, then check that `podman info` succeeds when run as your normal user, " +
                  "without sudo.",
              ),
            )
          case _ =>
            // The probe's answer is discarded, since a stopped podman machine gives no answer. The check waits for the
            // probe to end first, so that the probe does not overlap the start, and does the same with the caller's
            // reads.
            awaitAvailable()
            beside.discard()
            System.err.println("podman info failed; starting the podman machine in case it is stopped")
            val started = run(podman, "machine", "start")
            if !started.ok then
              announcePodman(None)
              fail(machineStartRefusal(answered.err, started.err))
            beside.start()
            val again = run(podman, "info", "--format", PodmanInfoFormat)
            // A failed answer has no fields, and reading them would blame rootful podman for a connection error.
            if !again.ok then
              announcePodman(None)
              fail(machineStartedRefusal(again.err))
            (again, availableMemory())
    val kernel = podmanInfoField(info, 2)
    announcePodman(machineKernel(os, kernel))
    // The WSL provider's kernel release ends in `-microsoft-standard-WSL2`; the Hyper-V provider runs no WSL.
    val wsl = kernel.text.contains("WSL")
    if wsl then awaitWslVersion.flatMap(await => wslUpgradeWarning(await())).foreach(warn)
    if refuseRootful then rootfulRefusal(os, podmanInfoField(info, 0)).foreach(fail(_))
    if requireLimits then limitControllerRefusal(os, wsl, podmanInfoField(info, 3)).foreach(fail(_))
    val total = memoryTotal(podmanInfoField(info, 1))
    memoryScale.flatMap(scale => machineMemoryLine(os, total, available, scale = scale)).foreach(System.err.println)
    total

  /** The refusal when `podman info` failed and `podman machine start` could not repair it. The start names no
    * machine, so podman starts its default machine, and says `<name>: VM does not exist` when that one is absent
    * (ErrVMDoesNotExist in podman's pkg/machine/define/errors.go). Another machine may exist, but the launcher's
    * `podman machine ssh` names none either, so the launcher can use only the default machine. Any other start error,
    * such as a machine that already runs, leaves the info error as the cause. */
  def machineStartRefusal(infoError: String, startError: String): String =
    if startError.contains("VM does not exist") then
      s"""error: podman machine could not be started: the default machine does not exist
         |$startError
         |
         |The launcher runs in podman's default machine. Create it:
         |  podman machine init""".stripMargin
    else
      val printed = Vector("podman info" -> infoError, "podman machine start" -> startError)
        .collect { case (command, error) if error.strip.nonEmpty => s"$command: ${error.strip}" }
      "error: " + failedStep(
        "podman is not usable, and podman machine start did not make it usable",
        printed.mkString("\n"),
        "Fix what the errors above report, then run the launcher again.",
      )

  /** The refusal when `podman machine start` succeeded and `podman info` still failed. */
  def machineStartedRefusal(infoError: String): String =
    stepFailure("podman is not usable: `podman info` failed after `podman machine start` succeeded", infoError)

  /** README.md's prerequisite for the WSL provider. */
  val MinimumWsl = "3.0.5"

  /** The warning for a WSL older than MinimumWsl, or for a version that Wsl.version did not read. A WSL podman machine
    * runs, so its WSL is expected to report a version. */
  def wslUpgradeWarning(version: Either[String, String]): Option[String] =
    version match
      case Left(reason) =>
        Some(s"could not read the WSL version, which must be $MinimumWsl or later: $reason. To see it: `wsl --version`")
      case Right(read) =>
        Option.when(olderVersion(read, MinimumWsl))(
          s"WSL $read is older than $MinimumWsl. Once no sandbox session runs, ${KoAgentBpf.WslUpgrade}",
        )

  /**
   * Reads of the podman machine that a caller of requirePodman runs in parallel with `podman info`, once podman
   * resolves.
   * - `start` starts the reads in the background (inBackground), and must neither print nor touch `podman`, whose
   *   first use prints the `using:` line before requirePodman knows the kernel; the reads use `unannouncedPodman`.
   * - A stopped machine answers none of them. requirePodman then calls `discard`, which waits for the started reads
   *   and drops their answers, and calls `start` again once the machine runs.
   */
  trait BesideInfo:
    def start(): Unit
    def discard(): Unit

  object BesideInfo:
    val Nothing: BesideInfo = new BesideInfo:
      def start(): Unit = ()
      def discard(): Unit = ()

    /** Reads that `begin` starts. The caller uses the last set started (`started`). */
    final class Restartable[A](begin: () => A, settle: A => Unit) extends BesideInfo:
      @volatile private var current: Option[A] = None
      def start(): Unit = current = Some(begin())
      def discard(): Unit =
        current.foreach(settle)
        current = None
      def started: A = current.getOrElse(throw IllegalStateException("requirePodman did not start the reads"))

  /** What requirePodman asks `podman info`, in one call: rootlessness, MemTotal, the kernel release, then the cgroup
    * controllers, one line each. */
  val PodmanInfoFormat =
    "{{.Host.Security.Rootless}}{{println}}{{.Host.MemTotal}}{{println}}{{.Host.Kernel}}{{println}}" +
      "{{.Host.CgroupControllers}}"

  /** Line `index` of a PodmanInfoFormat answer, as the answer that a format of that field alone would give. */
  def podmanInfoField(answer: HostCommands.Run, index: Int): HostCommands.Run =
    val line = answer.text.linesIterator.drop(index).nextOption().getOrElse("")
    answer.copy(out = line.getBytes(StandardCharsets.UTF_8))

  /**
   * SECURITY.md's "The containers run rootless" as a condition of every podman action except the actions that only
   * read or remove.
   * - A rootful podman maps `--userns=keep-id` one to one onto the host's uids (podman's `GetKeepIDMapping`). The
   *   agent's uid is then the host's 65532, and the container's root is the host's root.
   * - An answer other than `true` refuses too, because rootlessness is then unknown.
   */
  def rootfulRefusal(os: Os, answer: HostCommands.Run): Option[String] =
    val reported = if answer.ok then answer.text.trim else ""
    Option.when(reported != "true"):
      val what =
        if reported == "false" then "podman runs rootful"
        else s"podman did not say whether it runs rootless: ${answer.err}"
      val fix = os match
        case Os.Linux =>
          "Run the launcher as your normal user, without sudo, and point CONTAINER_HOST or\n" +
            "`podman system connection default` at that user's podman."
        case _ =>
          "Switch the podman machine to rootless; what root's podman holds stays in its separate store:\n" +
            "  podman machine set --rootful=false"
      s"error: $what\nThe sandbox needs rootless podman. $fix"

  /**
   * A launch's refusal of a podman machine on Windows whose answer lists no `memory` or `pids` controller, which the
   * proxy's and the sandbox's `--memory` and `--pids-limit` need. `wsl` says that the machine runs WSL's kernel.
   * - Under WSL 3's default `isolateDistroCgroup=true`, a machine that podman older than 6.2.0 created gives rootless
   *   podman no controllers, and podman then fails the proxy's start with `crun: open memory.max for writing` (podman
   *   issue 29966). That error names no fix. A machine that podman 6.2.0 creates runs WSL's own systemd and lists the
   *   controllers.
   * - The launcher refuses only on Windows: no other OS has shown the empty list. Native Linux inside a WSL
   *   distribution runs podman without a machine, so its WSL kernel does not cause a refusal.
   * - Only the WSL provider's refusal gives the remedies, which are WSL's; no Hyper-V machine has shown the empty list.
   * - An answer that is not a `[...]` list causes no refusal; the container's own error then shows.
   */
  def limitControllerRefusal(os: Os, wsl: Boolean, answer: HostCommands.Run): Option[String] =
    val listed = Option.when(answer.ok)(answer.text.trim).filter(text => text.startsWith("[") && text.endsWith("]"))
    val controllers = listed.map(_.drop(1).dropRight(1).split("\\s+").filter(_.nonEmpty).toSet)
    val missing = controllers.toVector.flatMap(present => Vector("memory", "pids").filterNot(present))
    Option.when(os == Os.Windows && missing.nonEmpty):
      s"error: the podman machine has no ${missing.mkString(" or ")} cgroup controller, so podman cannot apply the " +
        s"session's memory and PID limits.\n" +
        (if wsl then OldWslMachineRemedy
         else "No fix is known for a podman machine outside WSL; report it with the output of `podman info`.")

  /** The WSL setting that gives rootless podman in the podman machine its cgroup controllers ("Environment
    * evidence"). */
  val WslCgroupSetting: String =
    """Add `isolateDistroCgroup=false` under `[wsl2]` in %UserProfile%\.wslconfig, then run `wsl --shutdown`.
      |The setting applies to every WSL 2 distribution of the Windows user.""".stripMargin

  /** The two ways to give a podman machine that podman older than 6.2.0 created its controllers ("Environment
    * evidence"). */
  val OldWslMachineRemedy: String =
    """A WSL podman machine that podman older than 6.2.0 created lacks them. If yours is one, fix it in one of two ways:
      |1. Recreate the machine with podman 6.2.0 or later: `podman machine stop`, `podman machine rm`, then
      |   `podman machine init`. This deletes the machine's images and volumes, the sandboxes' persistent
      |   volumes included.
      |   `podman machine reset` can replace `stop` and `rm`, but it removes every podman machine.
      |""".stripMargin + WslCgroupSetting.linesIterator.mkString("2. ", "\n   ", "")

  def probedMachineAvailable(os: Os, podman: String): Option[Long] =
    machineMemoryAvailable(
      os,
      readIfPresent(Paths.get("/proc/meminfo")).getOrElse(""),
      run(podman, "machine", "ssh", "cat /proc/meminfo"),
    )

  /** The sandbox and proxy images that the launcher runs, and whether `--image` or `--proxy-image` chose them. That
    * choice turns a version-lock mismatch from a refusal into a warning. */
  def sandboxImageChoice(chosen: Option[String]): (String, Boolean) = imageChoice(chosen, SandboxImage)
  def proxyImageChoice(chosen: Option[String]): (String, Boolean) = imageChoice(chosen, ProxyImage)
  private def imageChoice(chosen: Option[String], default: String): (String, Boolean) =
    chosen.fold((default, false))(image => (image, true))

  /** The next step for an image that podman does not have. `--build` builds only the default images and refuses
    * `--image` and `--proxy-image`, so an image that `option` chose needs its own pull or build. */
  def missingImageStep(image: String, option: String, overridden: Boolean): String =
    if overridden then s"Pull or build $image, or drop $option to run the image this launcher builds."
    else "Build it first: run this launcher with --build."

  /** The refusal after an inspect of `image` failed. The image is missing only when `podman image exists` exits 1; any
    * other answer leaves the inspect's error, such as a storage or connection failure, as the cause. `absentStep`
    * follows the not-found heading. */
  def imageInspectRefusal(podman: String, subject: String, image: String, inspected: Run, absentStep: String): String =
    if run(podman, "image", "exists", image).exit == 1 then
      s"error: $subject not found: $image\n${inspected.err}\n\n$absentStep"
    else stepFailure(s"could not inspect $subject $image", inspected.err)

  /** The next step for an image whose answer this launcher cannot read, such as an image of another build. */
  def otherBuildImageStep(option: String, overridden: Boolean): String =
    if overridden then s"Drop $option to run the image this launcher builds."
    else "Rebuild the image with --build."

  /** The proxy image's Id, then its bundle label: the answer that proxyImageLock reads. */
  def inspectProxyImage(proxyImage: String, podman: String = Podman.podman): Run =
    run(podman, "image", "inspect", "--format", s"{{.Id}}{{println}}$BundleLabelTemplate", proxyImage)

  /** The sandbox image's Id, its bundle label and its environment, one per line; launchImages reads them. */
  def inspectSandboxImage(image: String, podman: String): Run =
    run(
      podman, "image", "inspect",
      "--format",
      "{{.Id}}{{println}}" + // imageId: every run of the image and every cache stamp below
        s"$BundleLabelTemplate{{println}}" + // the version lock
        "{{range .Config.Env}}{{println .}}{{end}}", // JdkTrust's JAVA_HOME
      image,
    )

  /**
   * The version lock on the egress proxy image, for a launch and the egress actions alike. The launcher parses this
   * image's --print-ruleset output and environment interface, so a mismatched default image must not get as far as a
   * cryptic parse failure.
   * - Left is the refusal.
   * - Right is the Id to run the image by, and the warning that an overridden image gets in place of the refusal
   *   (bundleMismatch has the refuse-versus-warn reasoning).
   */
  def proxyImageLock(
    proxyImage: String,
    overridden: Boolean,
    inspect: String,
  ): Either[String, (String, Option[String])] =
    val proxyImageId = inspect.linesIterator.nextOption().getOrElse("")
    val label = inspect.linesIterator.drop(1).nextOption().getOrElse("")
    bundleMismatch(proxyImage, bundledEgressProxyBundleId(), label) match
      case Some(mismatch) if !overridden => Left(s"error: $mismatch")
      case mismatch                      => Right((proxyImageId, mismatch))

  /** proxyImageLock's Id, after printing its warning. proxyImageLock's refusal ends the launcher. */
  def versionLockedProxyImageId(proxyImage: String, overridden: Boolean, inspect: String): String =
    proxyImageLock(proxyImage, overridden, inspect) match
      case Left(refusal) => fail(refusal)
      case Right((proxyImageId, warning)) =>
        warning.foreach(warn)
        proxyImageId

  /**
   * The per-run TLS mount-source directories that a launch may sweep: the directories named for a run
   * (`run-<8 hex>`) whose suffix no container's name contains.
   * - `liveRuns` is a listing taken under the workspace lock, and a launch creates its proxy under that lock before
   *   releasing the lock. A directory that another launch can see therefore belongs to a run with a container, or to
   *   a launch that died, and never to a launch in flight.
   * - The reaper deliberately does not remove these directories, so the reaper's argument list stays fixed. The next
   *   launch's sweep and the resets remove them.
   */
  def tlsRunDirsToPrune(names: Seq[String], liveRuns: Set[String]): Seq[String] =
    names
      .filter(_.matches(tlsRunDir(RunSuffixPattern)))
      .filterNot(name => liveRuns.contains(name.stripPrefix(tlsRunDir(""))))

  /**
   * Removes the retained logs and the TLS mount copies of `workspaceId`'s runs whose suffix no name in `containers`
   * contains, rather than letting them accumulate; the resets remove the rest. Returns the note for a failed listing,
   * after which nothing is pruned (prepareRunFiles says why).
   * - `ownRunDirs`, this run's directories, are left out. The listing may predate this run's proxy, and
   *   runLogDirsToPrune keeps one fewer than RetainedRuns, so this run's directory brings the count to RetainedRuns.
   * - The names of a run's log directory and of its containers end with the same run suffix.
   */
  def pruneEndedRuns(
    workspaceId: String,
    containers: Either[String, Vector[String]],
    logDir: Path,
    tlsDir: Path,
    ownRunDirs: Set[String],
  ): Option[String] =
    liveRunsOf(workspaceId, containers.toOption).foreach: live =>
      def others(dir: Path) = directoryEntries(dir).map(_.getFileName.toString).filterNot(ownRunDirs)
      runLogDirsToPrune(others(logDir), RetainedRuns, live).foreach(name => deleteRecursively(logDir.resolve(name)))
      tlsRunDirsToPrune(others(tlsDir), live).foreach(name => deleteRecursively(tlsDir.resolve(name)))
    containers.left.toOption.map: err =>
      "note: could not list this workspace's containers; keeping every retained log and run file\n" + err

  /**
   * Lists the containers with `list` and prunes with pruneEndedRuns, in the background. The returned function returns
   * the pruning's note.
   * - A launch refused before it asks for the note still prunes, since its exit waits for the step (inBackground).
   *   Otherwise each refused launch would add a log directory that nothing prunes.
   * - The pruning deletes only other runs' directories, so it does not race the run's own files.
   * - The caller holds the workspace's TLS lock until the step ends, on an exception too (joiningAfter). The lock
   *   releases at the process's end after `fail`, whose exit waits for the step. A pruning that outlived the lock
   *   could delete what a later launch created after the listing.
   */
  def startPruningEndedRuns(
    workspaceId: String,
    list: () => Either[String, Vector[String]],
    logDir: Path,
    tlsDir: Path,
    ownRunDirs: Set[String],
    register: Thread => Unit = Runtime.getRuntime.addShutdownHook(_),
  ): () => Option[String] =
    inBackground("this workspace's container listing and pruning", register):
      pruneEndedRuns(workspaceId, list(), logDir, tlsDir, ownRunDirs)

  /** The run suffixes of `workspaceId` for which `containerNames` has the run's proxy or its sandbox. None when the
    * listing failed, so that nothing is pruned (prepareRunFiles says why either container counts). */
  def liveRunsOf(workspaceId: String, containerNames: Option[Vector[String]]): Option[Set[String]] =
    containerNames.map: names =>
      Vector(proxyRunContainer, sandboxRunContainer)
        .flatMap(builder => names.filter(isRunNamed(builder, workspaceId)).map(_.stripPrefix(builder(workspaceId, ""))))
        .toSet

  /**
   * Creates the network fresh every run. The name includes a random run suffix, so nothing can already have the name,
   * nothing is ever reused, and the launcher need not check an existing network's properties before the boundary
   * depends on them. When the creation fails, the launch fails with podman's own reason.
   */
  def createNetwork(network: String, internal: Boolean): Unit =
    networkCreated(network, internal).foreach(fail(_))

  /** Creates the network, and returns createNetwork's refusal instead of failing, for a background step. */
  def networkCreated(network: String, internal: Boolean): Option[String] =
    val created =
      if internal then run(podman, "network", "create", "--internal", network)
      else run(podman, "network", "create", network)
    Option.when(!created.ok)(stepFailure(s"could not create the network $network", created.err))

  /**
   * The question that a run of the image answers about the workspace's mount path (mountPathRefusal):
   * - `entry` when the image has something at the path, which the bind would cover: `/tmp`, `/usr/local/bin`, or a
   *   directory that the image gains later;
   * - `file <path>` when the nearest ancestor that the image has is not a directory, such as `/opt/node/bin/node`, so
   *   nothing can be mounted beneath it;
   * - `unreachable <dir>` when that ancestor is a directory that the sandbox user cannot enter, such as `/root`, so
   *   nothing mounted beneath it can be reached;
   * - `absent` otherwise. Podman creates the missing directories of a bind target inside the read-only root, so a
   *   path where the image has nothing needs no preparation.
   * The launcher asks the image rather than a list, so no list goes stale. Only a Linux host can have a workspace at a
   * path that the image has: the image has nothing at `/Users/…` and `/mnt/<drive>/…`.
   */
  val MountPathProbeScript: String =
    """p=$1
      |if [ -e "$p" ] || [ -L "$p" ]; then echo entry; exit 0; fi
      |while [ "$p" != / ]; do
      |  p=${p%/*}; [ -n "$p" ] || p=/
      |  if [ -e "$p" ] || [ -L "$p" ]; then
      |    if [ ! -d "$p" ]; then echo "file $p"
      |    elif [ -x "$p" ]; then echo absent
      |    else echo "unreachable $p"; fi
      |    exit 0
      |  fi
      |done
      |echo absent""".stripMargin

  /** The command passes `--entrypoint=` and `--network=none`, because the probe needs neither the image's own program
    * nor egress (readImageFile has the same form). */
  def mountPathProbeCommand(podman: String, image: String, mountPath: String): Vector[String] =
    Vector(podman, "run", "--rm", "--pull=never", "--network=none", "--entrypoint=", image) ++
      quoteFreeSh(MountPathProbeScript, mountPath)

  /** A status that podman does not give (125 to 127, "podman run", "Exit Status"). */
  val ImageFileMissing = 3

  /** The file at `$1`, or the status ImageFileMissing when the image has no readable file there. A failed read exits
    * 1, since the image's `cat` may exit with any status, ImageFileMissing included. */
  val ImageFileScript: String =
    s"""if [ -f "$$1" ] && [ -r "$$1" ]; then cat "$$1" || exit 1; else exit $ImageFileMissing; fi"""

  /**
   * The file at `path` in `imageId`, None when the image has no readable file there, or Left the run's stderr when the
   * run or the read failed.
   * - The run passes `--entrypoint=`, because the answer must be only the script's stdout, whatever ENTRYPOINT the
   *   image declares (JdkTrust.jdkMounts gives the reason).
   */
  def readImageFile(podman: String, imageId: String, path: String): Either[String, Option[Array[Byte]]] =
    val read = run(
      Vector(podman, "run", "--rm", "--pull=never", "--network=none", "--entrypoint=", imageId)
        ++ quoteFreeSh(ImageFileScript, path)*
    )
    if read.ok then Right(Some(read.out))
    else if read.exit == ImageFileMissing then Right(None)
    else Left(Option(read.err.strip).filter(_.nonEmpty).getOrElse(s"podman run exited ${read.exit}"))

  /**
   * The stamp under which an image's answer about `mountPath` is cached. The probe reads only the image, so the answer
   * is valid while the image Id, the probe script and the path are the ones that the probe ran with. The path is
   * hashed, because the stamp is one line.
   */
  def mountPathProbeStamp(imageId: String, mountPath: String): String =
    s"$imageId ${sha256Hex(MountPathProbeScript)} ${sha256Hex(mountPath)}"

  /** The probe's `absent` from `file`, when `absent` was cached for this image and path. */
  def cachedMountPathAnswer(file: Path, imageId: String, mountPath: String): Option[HostCommands.Run] =
    stampedEntry(file, mountPathProbeStamp(imageId, mountPath))
      .filter(_ == "absent")
      .map(answer => HostCommands.Run(0, answer.getBytes(StandardCharsets.UTF_8), ""))

  /** The probe, asked of `imageId`, the Id under which the answer is cached, and never of a name (launch's `imageId`
    * says why). */
  def probeMountPath(podman: String, imageId: String, mountPath: String): HostCommands.Run =
    run(mountPathProbeCommand(podman, imageId, mountPath)*)

  /** The image's answer about `mountPath`: cached in `file`, or probed now and cached when `absent`. */
  def mountPathAnswer(podman: String, imageId: String, mountPath: String, file: Path): HostCommands.Run =
    cachedMountPathAnswer(file, imageId, mountPath).getOrElse:
      val asked = probeMountPath(podman, imageId, mountPath)
      cacheMountPathAnswer(file, imageId, mountPath, asked)
      asked

  /** Caches `answer` in `file` when the answer is `absent`. On every other answer the launcher refuses the launch, and
    * the next launch asks again. */
  def cacheMountPathAnswer(file: Path, imageId: String, mountPath: String, answer: HostCommands.Run): Unit =
    if answer.ok && answer.text.trim == "absent" then
      writeStamped(file, mountPathProbeStamp(imageId, mountPath), "absent")

  /** Why the workspace root cannot be mounted at `mountPath` in the image, read from the probe's answer, or None. */
  def mountPathRefusal(
    answer: String,
    workspaceRoot: Path,
    mountPath: String,
    imageOverridden: Boolean,
  ): Option[String] =
    val refusing = s"error: refusing to mount $workspaceRoot at $mountPath\n\n"
    answer.trim match
      case "absent" => None
      case "entry" =>
        Some(
          refusing +
            s"The sandbox image has an entry at $mountPath, which the workspace's mount would cover, and the\n" +
            "container relies on what the image has there. Move the workspace root to a path where the image\n" +
            "has nothing (/tmp/app works; /tmp does not) and run this again.",
        )
      case s"file $path" =>
        Some(
          refusing +
            s"In the sandbox image, $path is a file, so nothing can be mounted beneath it. Move the workspace\n" +
            "root elsewhere and run this again.",
        )
      case s"unreachable $dir" =>
        Some(
          refusing +
            s"In the sandbox image, $dir cannot be entered by the sandbox user, so nothing mounted beneath\n" +
            "it is reachable. Move the workspace root elsewhere and run this again.",
        )
      case other =>
        Some(
          s"error: the sandbox image gave no answer about $mountPath\n$other\n" +
            s"${otherBuildImageStep("--image", imageOverridden)} If that does not help, report it.",
        )

  // -------------------------------------------------------------------------
  // Main
  // -------------------------------------------------------------------------

  /** The `--help` text, extracted from README.md's Reference block by build.sbt. */
  val UsageText: String =
    val stream = getClass.getResourceAsStream("/agentsandbox/usage.txt")
    if stream == null then fail("error: usage.txt is missing from this jar; rebuild it")
    try String(stream.readAllBytes(), StandardCharsets.UTF_8)
    finally stream.close()

  def usage(): Nothing =
    println(UsageText)
    sys.exit(0)

  def main(args: Array[String]): Unit =
    // The private actions come before the ordinary parse and appear in no usage text, because they are not launch
    // options, and nothing outside this codebase uses them. Each private action re-invokes the launcher's own
    // executable, jar or native image (RunOnHostSandbox.selfInvocation).
    // - --serve-proxy-on-host hosts the named program's egress proxy, configured by the EGRESS_* environment as in
    //   the container.
    // - --serve-run-on-host is the session's command runner (RunOnHostChannel).
    // - --run-command-on-host runs one channel request as the runner's own child.
    args.headOption match
      case Some("--serve-proxy-on-host") if args.length == 2 =>
        val program = RunOnHostPrereqs.Program.named(args(1)).getOrElse(fail(s"error: no host command '${args(1)}'"))
        agentsandbox.egress.AgentEgressProxy.serve(Some(RunOnHostProxy.ruleSettings(program)))
      case Some("--serve-run-on-host")  => RunOnHostChannel.serveMain(args.toSeq.drop(1))
      case Some("--run-command-on-host")  => RunOnHostSandbox.runCommandMain(args.toSeq.drop(1))
      case _                            => launcherMain(args)

  /**
   * The options that an action reads, from the command line and the options file alike. The action ignores the file's
   * other options, and refuses other options on its command line.
   * - `--reset` leaves the shared volume in place, as a launch mounts it.
   * - `--egress-check` sends no credential, so it reads neither `--egress-cred` nor `--egress-preset-cred`.
   */
  val ResetReads: Set[String] = Set(PersistentVolumeOption)
  val EgressEffectiveReads: Set[String] =
    Set(
      "--egress", PresetOption, "--egress-cred", EgressCredentials.PresetCredentialOption, LoginSelection.OptionName,
      ProxyImageOption,
    )
  val EgressCheckReads: Set[String] =
    EgressEffectiveReads - "--egress-cred" - EgressCredentials.PresetCredentialOption - LoginSelection.OptionName

  /**
   * Whether KoAgentBpf.NoBpfOption is among an action's operands. Any other operand is refused. On native Linux the
   * option is refused too, since native Linux has only the FUSE backend and the option would select nothing.
   */
  def noBpfOperand(action: String, operands: List[String], os: Os): Either[String, Boolean] =
    val (stated, others) = operands.partition(_ == KoAgentBpf.NoBpfOption)
    if stated.sizeIs > 1 then Left(s"error: $action: ${KoAgentBpf.NoBpfOption} is given twice")
    else if stated.nonEmpty && os == Os.Linux then
      Left(
        s"error: $action: native Linux has only the FUSE backend, so ${KoAgentBpf.NoBpfOption} selects nothing; " +
          "drop it",
      )
    else if others.nonEmpty && os == Os.Linux then Left(s"error: $action takes no argument")
    else if others.nonEmpty then Left(s"error: $action takes no argument other than ${KoAgentBpf.NoBpfOption}")
    else Right(stated.nonEmpty)

  private def launcherMain(args: Array[String]): Unit =
    replacedVariablesRefusal(name => Option(System.getenv(name)), inSandboxSession(currentOs)).foreach(fail(_))

    val commandLine = parseArguments(args.toList).fold(fail(_), identity)

    // The action refusals below read only the command line.
    def inForce(used: Set[String]): OptionsInForce =
      OptionsFile.inForce(commandLine, used)(
        OptionsFile.load(currentOs, resolveWorkspaceRoot(currentOs), name => Option(System.getenv(name))),
      ).fold(fail(_), identity)

    // The actions that read no session option refuse such an option rather than ignoring it, because an option must not
    // silently configure nothing.
    val givenOnCommandLine =
      givenOptions(commandLine) ++ Option.when(commandLine.acceptAnyLogin)(LoginSelection.AnyOption)
    def refuseGiven(action: String, readable: Set[String] = Set.empty): Unit =
      val named = givenOnCommandLine.filterNot(readable)
      if named.nonEmpty then
        val them = if named.size == 1 then "it" else "them"
        fail(s"error: $action reads no ${named.mkString(" or ")} option; drop $them")
    def noSessionOptions(action: String): Unit = refuseGiven(action)

    commandLine.action match
      case Some(("--help", _)) =>
        noSessionOptions("--help")
        usage()

      case Some(("--build", rest)) =>
        noSessionOptions("--build")
        val noBpf = noBpfOperand("--build", rest, currentOs).fold(fail(_), identity)
        requirePodman(currentOs, Some(buildMemoryHeadroom(_)))
        confirmMemoryForBuilds(currentOs)
        build(currentOs, noBpf)

      case Some(("--update", rest)) =>
        noSessionOptions("--update")
        if rest.nonEmpty then fail("error: --update takes no further arguments")
        requirePodman(currentOs, Some(buildMemoryHeadroom(_)))
        confirmMemoryForBuilds(currentOs)
        update(currentOs)

      case Some(("--reset", rest)) =>
        refuseGiven("--reset", ResetReads)
        val givenIds = workspaceIdOperands("--reset", rest).fold(fail(_), identity)
        val options = inForce(ResetReads)
        // The resets remove only what has this launcher's names, so the resets run under a rootful podman too.
        requirePodman(currentOs, refuseRootful = false)
        resetWorkspace(currentOs, givenIds, options.parsed.persistentVolume, options.from(PersistentVolumeOption))

      case Some((ResetLoginAction, login :: rest)) =>
        refuseGiven(ResetLoginAction, ResetReads)
        if rest.nonEmpty then fail(s"error: $ResetLoginAction=$login takes no further arguments")
        val options = inForce(ResetReads)
        requirePodman(currentOs)
        resetLogin(currentOs, login, options.parsed.persistentVolume, options.from(PersistentVolumeOption))

      // This action has no id form. `--reset <id>` removes the cache of a workspace that no longer exists, and this
      // action is for a workspace whose directory the user can run it from.
      case Some(("--reset-run-on-host", rest)) =>
        noSessionOptions("--reset-run-on-host")
        if rest.nonEmpty then fail("error: --reset-run-on-host takes no further arguments")
        resetRunOnHost(currentOs)

      // This action reads no options file. The reset removes only volumes that the launcher named (persistentVolumes),
      // so no shared volume is there to leave in place.
      case Some(("--reset-all", rest)) =>
        noSessionOptions("--reset-all")
        if rest.nonEmpty then fail("error: --reset-all takes no further arguments")
        requirePodman(currentOs, refuseRootful = false)
        resetAll(currentOs)

      // This action calls no requirePodman(). The report is read-only and reads host directories either way, and prints
      // a note in place of the live section when podman or the podman machine does not answer.
      case Some(("--stats", rest)) =>
        noSessionOptions("--stats")
        if rest.nonEmpty then fail("error: --stats takes no further arguments")
        SandboxStats.stats(currentOs)

      // This action calls no requirePodman() here. With no arguments, the action reads host files only, and the
      // retained logs are documented as readable after every container is gone. EgressRules.egressLog asks for podman
      // on the branch that needs it.
      case Some(("--egress-log", rest)) =>
        noSessionOptions("--egress-log")
        egressLog(currentOs, rest)

      case Some(("--self-test", rest)) =>
        noSessionOptions("--self-test")
        val noBpf = noBpfOperand("--self-test", rest, currentOs).fold(fail(_), identity)
        requirePodman(currentOs, Some(buildMemoryHeadroom(_)))
        selfTest(currentOs, noBpf)

      case Some(("--egress-effective", rest)) =>
        refuseGiven("--egress-effective", EgressEffectiveReads)
        val options = inForce(EgressEffectiveReads)
        options.printFileLines(currentOs)
        import options.parsed
        requirePodman(currentOs)
        egressEffective(
          currentOs, parsed.egressProfile, parsed.presets, parsed.proxyImage, rest, parsed.credentialBindings,
          parsed.presetCredentials, parsed.loginSelection,
        )

      case Some(("--egress-check", operands)) =>
        refuseGiven("--egress-check", EgressCheckReads)
        val host = operands.headOption.filter(_.nonEmpty).getOrElse(
          fail("error: --egress-check names no host; pass the host to check as --egress-check=<host>"),
        )
        val options = inForce(EgressCheckReads)
        options.printFileLines(currentOs)
        import options.parsed
        requirePodman(currentOs)
        egressCheck(currentOs, parsed.egressProfile, parsed.presets, parsed.proxyImage, host, operands.tail)

      // Reaching this case means that CommandLine.ManagementActions and this match drifted.
      case Some((action, _)) => fail(s"error: unhandled action $action")

      case None if commandLine.acceptAnyLogin =>
        refuseGiven(LoginSelection.AnyOption, AcceptAnyLoginReads + LoginSelection.AnyOption)
        if terminalReader.isEmpty then
          fail(
            s"error: ${LoginSelection.AnyOption} asks whether the session's login is yours, and this launch has no " +
              "terminal to ask on; launch from a terminal",
          )
        launch(inForce(AcceptAnyLoginReads))

      case None => launch(inForce(FileOptionNames.toSet))

  /** The TLS material that a proxy mounts: the leaf and its key, when the ruleset inspects a host. */
  enum ProxyTlsMaterial:
    case Leaf(certificate: Path, key: Path)
    case Uninspected

  def proxyTlsArgs(material: ProxyTlsMaterial, selinuxEnforcing: Boolean): Vector[String] =
    material match
      case ProxyTlsMaterial.Leaf(certificate, key) =>
        Vector(
          fileBind(certificate, "/etc/ko-agent-egress-proxy/leaf.crt", "ro", selinuxEnforcing),
          fileBind(key, "/etc/ko-agent-egress-proxy/leaf.key", "ro", selinuxEnforcing),
          s"--env=${AgentEgressProxy.CertificateVariable}=/etc/ko-agent-egress-proxy/leaf.crt",
          s"--env=${AgentEgressProxy.PrivateKeyVariable}=/etc/ko-agent-egress-proxy/leaf.key",
        )
      case ProxyTlsMaterial.Uninspected => Vector.empty

  /** With bindings, the container is created with `--interactive`, because `podman start` cannot open the container's
    * standard input later (podman-start(1)). So is one under --accept-any-login, which reads the user's answer there
    * and takes no bindings (CommandLine.AcceptAnyLoginReads). Otherwise there are no arguments. */
  def proxyCredentialArgs(credentials: Seq[BrokeredCredential], acceptAnyLogin: Boolean = false): Vector[String] =
    if acceptAnyLogin then Vector("--interactive")
    else if credentials.isEmpty then Vector.empty
    else Vector("--interactive", s"--env=${CredentialGrammar.StdinVariable}=${CredentialGrammar.StdinValue}")

  /** Each brokered name, set to its placeholder in the sandbox as an explicit value, since the host's value is the
    * secret. */
  def placeholderArgs(credentials: Seq[BrokeredCredential]): Vector[String] =
    credentials.toVector.map(credential => s"--env=${credential.binding.name}=${credential.placeholder}").distinct

  def proxyLogArgs(hostLogFile: Path, selinuxEnforcing: Boolean): Vector[String] =
    val containerLogFile = "/var/log/ko-agent-egress-proxy/proxy.log"
    Vector(
      fileBind(hostLogFile, containerLogFile, "rw", selinuxEnforcing),
      s"--env=${AgentEgressProxy.LogFileVariable}=$containerLogFile",
    )

  /** Where the image's entrypoint reads the session's section of the agent instructions (ko-sandbox-entrypoint). */
  val SessionDocPath = "/etc/ko-agent-sandbox/AGENTS-SESSION.md"

  /**
   * The files that the launcher mounts into the sandbox, over the image's own or beside them.
   * - The bundle replaces the image's bundle.
   * - The variables cover programs with a trust store of their own (certifi, Node's roots).
   * - The JDK files cover the JVM, which reads neither.
   *
   * The CA on its own is for ko-sandbox-jdk-use-proxy, which gives this file to a JVM that the agent installs itself:
   * the launcher cannot configure that JVM. The file adds no exposure, because the same certificate is already inside
   * the bundle. The file only saves the script from extracting the certificate.
   */
  def sandboxFileArgs(
    caBundle: Path,
    caCertificate: Path,
    jdkFiles: Vector[(Path, String)],
    sessionDoc: Path,
    selinuxEnforcing: Boolean,
  ): Vector[String] =
    val sandboxCaBundle = "/etc/ssl/certs/ca-certificates.crt"
    Vector(
      fileBind(caBundle, sandboxCaBundle, "ro", selinuxEnforcing),
      fileBind(caCertificate, SandboxEgressProxyCaPath, "ro", selinuxEnforcing),
    ) ++ CaBundleVariables.map(name => s"--env=$name=$sandboxCaBundle")
      ++ jdkFiles.map((file, at) => fileBind(file, at, "ro", selinuxEnforcing))
      :+ fileBind(sessionDoc, SessionDocPath, "ro", selinuxEnforcing)

  /**
   * The workspace's `--volume` value, which is never relabeled.
   * - A FUSE mountpoint must not be relabeled.
   * - Under `--workspace=read-only`, launchWorkspace's SELinux check established that the tree is already
   *   container-readable, and relabeling would write to the host's tree, which this mode must not do.
   */
  def workspaceBind(fuseMountpoint: Option[String], workspaceRoot: Path, mountPath: String): String =
    fuseMountpoint match
      case Some(mountpoint) => s"$mountpoint:$mountPath:rw"
      case None             => s"$workspaceRoot:$mountPath:ro"

  /**
   * Whether the directory's own SELinux context already allows container reads, so a plain bind mount needs no
   * relabel. Such a context has a container type with no MCS categories.
   * - A context with categories, as a previous run's `:Z` leaves, is private to the container it was assigned to and
   *   unreadable to a new container, so the context does not count.
   * - The method checks only the root. A partially labeled tree fails at runtime with EACCES on the files without the
   *   label, and the user must finish labeling the tree on the host.
   * - The method fails closed: it returns false for a missing stat, an unreadable context and an unexpected context.
   *
   * stat resolves through findOnPath like every host executable, because this method runs before the sandbox exists,
   * and the working directory is the workspace root.
   */
  def selinuxContainerReadable(dir: Path): Boolean =
    findOnPath("stat", Os.Linux).exists: stat =>
      val context = run(stat.toString, "-c", "%C", dir.toString)
      val parts = if context.ok then context.text.trim.split(":") else Array.empty[String]
      parts.length == 4 && parts.lift(2).exists(Set("container_file_t", "container_share_t"))

  /**
   * The zone as a POSIX `TZ` value.
   * - A tzdata name passes through.
   * - A fixed offset is spelled `UTC-9`. The JVM falls back to a fixed offset, such as `GMT+09:00`, on a host whose
   *   zone the JVM cannot map to a name. POSIX reads the sign the other way round from ISO: `TZ=GMT+09:00` is nine
   *   hours *behind* UTC to every native program, while the JVM would read the value as ahead.
   * - Seconds are dropped. glibc honours `UTC-5:45:30`, but a JVM reads the value as `+05:45` (measured on Java 25), so
   *   passing seconds on would give the sandbox's own programs two different offsets. No zone has had a seconds offset
   *   for over fifty years.
   */
  def posixTz(zone: ZoneId): String =
    val offset = zone.normalized() match
      case fixed: ZoneOffset => Some(fixed.getTotalSeconds)
      case _                 => None
    offset match
      case None | Some(0) if ZoneId.getAvailableZoneIds.contains(zone.getId) => zone.getId
      case None                                                              => "UTC"
      case Some(0)                                                           => "UTC"
      case Some(total) =>
        val magnitude = math.abs(total) / 60
        val sign = if total > 0 then "-" else "+"
        if magnitude == 0 then "UTC"
        else s"UTC$sign${magnitude / 60}" + (if magnitude % 60 == 0 then "" else f":${magnitude % 60}%02d")

  /** What a launch reads and refuses before it checks the workspace root: the options and where each option came
    * from, what the options select on the host, and the run-on-host rule files. */
  private case class LaunchSettings(
    options: OptionsInForce,
    credentials: Vector[BrokeredCredential],
    image: String,
    imageOverridden: Boolean,
    proxyImage: String,
    proxyImageOverridden: Boolean,
    nesting: String,
    sessionStartMode: String,
    clipboard: String,
    clipboardHost: ClipboardRelay.HostBackend,
    /** The recorder candidates under --audio=mic, in probe order. */
    mic: Option[Vector[MicRelay.Recorder]],
    forwardedEnv: Vector[String],
    awsCredential: Option[AwsCredential.Resolved],
    runOnHost: Vector[String],
    workspaceRoot: Path,
    boundaryDir: Path,
    programRules: Vector[(RunOnHostPrereqs.Program, Vector[String])],
  )

  private case class LaunchWorkspace(
    homeProtection: HomeProtection,
    mainWorktree: Option[Path],
    mountPath: String,
    selinuxEnforcing: Boolean,
    workspaceSlug: String,
    workspaceId: String,
    persistentVolume: String,
    claudePlugins: Vector[ClaudePlugins.Plugin],
  )

  private case class LaunchImages(
    imageId: String,
    imageEnv: String,
    proxyImageId: String,
    mountPathAnswerFile: Path,
    cachedMountPath: Option[HostCommands.Run],
    mountPathProbe: HostCommands.Run,
  )

  private case class LaunchRules(
    ruleFiles: Vector[(String, String)],
    workspaceFileRules: Option[(String, Vector[FileRules.Line])],
    fileRuleLines: Vector[FileRules.Line],
    fileRulesInForce: Boolean,
    fileRulesText: String,
    readOnlyFileRules: Option[FileRules.Resolved],
    presets: Option[String],
    rulesetCacheDir: Path,
    rulesetText: String,
    rulesetWarnings: String,
    inspectedHosts: Vector[String],
    reachableLogins: Vector[Login],
    egressLine: String,
    sessionCredentials: Vector[BrokeredCredential],
  )

  private case class RunNames(
    proxyContainer: String,
    sandboxContainer: String,
    sandboxNetwork: String,
    egressNetwork: String,
  )

  /** The FUSE backend's mountpoint for a live session, the probe's answer where the BPF backend serves this run
    * (KoAgentBpf), and the file rules that the session runs under. */
  private case class LaunchMount(
    fuseWorkspace: Option[KoAgentFsPrepared],
    bpf: Option[KoAgentBpf.Facts],
    /** The settings that this run runs under. They differ from the asked settings where the probe left a read-only
      * session without a policy. */
    settings: CommandLine.WorkspaceSettings,
    joinedRules: Option[RunningMount],
    sessionRuleLines: Vector[FileRules.Line],
    sessionRulesText: String,
  )

  private case class GitAccess(
    noGit: Option[NoGit],
    mountedGitdir: Option[GitdirBind],
    gitdirBindRefusal: Option[String],
    gitInstruction: Option[String],
  )

  /** The launch, phase by phase. Each phase takes the earlier phases' results and imports by name the values that its
    * body reads from them. The cleanup and the hold stay here, because the cleanup reads `heldLineClosed`, and the hold
    * sets it. */
  def launch(read: OptionsInForce): Unit =
    val timings = LaunchTimings()
    val options = read.forStartupLines
    val os = currentOs
    val parsed = options.parsed
    val settings = timings.timed("read the settings")(launchSettings(options, os))
    // The launch's first lines: the options that the file supplied, except those that another line states (ownLines),
    // so each option is printed once.
    val startupLines = OptionsFile.StartupLines(options.file.map(OptionsFile.shown(_, os)))
    options.fileLines(ownLines(settings, parsed), os).foreach(startupLines.println)
    val workspace = timings.timed("resolved the workspace"):
      launchWorkspace(parsed, settings, startupLines, timings, os)
    import parsed.command
    import settings.{workspaceRoot, runOnHost, sessionStartMode}
    import workspace.{mountPath, workspaceId}
    val workspaceSettings = parsed.workspaceSettings
    // The repositories below the workspace root, for the guard (RepositorySearch). The search runs beside every step
    // up to the guard's own, and only for a launch whose session or host commands write the workspace.
    val searching = Option.when(workspaceSettings.live || runOnHost.nonEmpty):
      inBackground("repository search"):
        timings.timed("searched the workspace for repositories")(RepositorySearch.find(workspaceRoot))
    lazy val foundRepositories =
      searching.fold(Vector.empty[String]): await =>
        timings.timed("waited for the repository search")(await()).fold(fail(_), identity)
    val repositories = () => foundRepositories
    // Git's answers about those repositories (HostGitConfig). This step waits for the search, whose result it needs,
    // and also runs beside the launch's other steps.
    val readingConfig = searching.map: await =>
      inBackground("host git configuration"):
        val found = await().getOrElse(Vector.empty)
        timings.timed("asked git for the repositories' hook directories"):
          HostGitConfig.read(workspaceRoot, found, HostGitConfig.hostGit.map(_.program), os)
    lazy val hostGitConfig =
      readingConfig.fold(HostGitConfig.Read(Vector.empty, None)): await =>
        val read = timings.timed("waited for git's answers")(await()).fold(fail(_), identity)
        // Printed before the guard runs, whose refusal of an include the warning explains.
        read.warning.foreach(warn)
        read
    // The images' inspects and the backends' checks run beside `podman info` (LaunchReads). The launch reads each
    // answer at the step that uses it, so the lines and refusals come in step order.
    val koAgentFsSourceId = Option.when(workspaceSettings.fuseMounted)(bundledKoAgentFsSourceId())
    val reads = BesideInfo.Restartable[LaunchReads](
      () =>
        startLaunchReads(
          settings, workspaceSettings, mountPath, workspace.persistentVolume, koAgentFsSourceId, timings, os,
        ),
      _.settle(),
    )
    val memoryOwner = if os == Os.Linux then "host" else "podman machine"
    val machineMemory = timings.timed(s"checked podman and the $memoryOwner's memory"):
      requirePodman(os, Some(launchMemoryHeadroom(_)), requireLimits = true, beside = reads)
    val LaunchReads(awaitImage, awaitProxyImage, awaitSettledCheck, startedBpfChecks, startedKoAgentFsChecks) =
      reads.started
    // Before the layout container, which would move the volume's entries for a mount that this podman refuses.
    PersistentVolume.podmanRefusal(podmanVersionNumber).foreach(fail(_))
    // The reconcile's shell connects once the podman machine runs, and the reconcile starts about 0.7s later.
    val reconcileShell = Option.when(workspaceSettings.bpf)(MachineShell.start(podman, os))
    // The shell for the guard's answer that the start prompt shows. It connects this early for the same reason.
    val prompted = startPrompt(sessionStartMode, terminalReader).nonEmpty
    val guardShell = Option.when(prompted && workspaceSettings.live)(MachineShell.start(podman, os))
    val cacheOverlays = timings.timed("resolved the cache overlays"):
      resolveCacheOverlays(parsed, settings, workspace, os)

    // One suffix ties this run's containers, networks and log directory together in podman output and the retained
    // logs.
    val runSuffix = newRunSuffix()
    val logDir = logStateRoot(os).resolve(workspaceId)
    val runLogs = logDir.resolve(runLogDir(logStamp(Instant.now()), runSuffix))
    // The launch prints the log directory's path before the directory exists. prepareRunFiles creates the directory
    // while the pruning runs, which skips this run's own directory, and a launch refused earlier has written nothing
    // there, unless its BPF reconcile recorded a removal (KoAgentBpf.logRemoved). Creating the directory here would let
    // each refused launch's empty directory count toward the RetainedRuns that pruning keeps.
    System.err.println(pathLine("log", runLogs, os, tint = shown => lookedUp(asDirectory(shown, os))))

    val images = timings.timed("checked the images")(launchImages(settings, workspace, awaitImage, awaitProxyImage, os))
    // The persistent volume's layout settles beside the rules and the run's files, and the proxy's create waits for it
    // (prepareRunFiles), since podman refuses a `subpath` mount of a missing subdirectory (PersistentVolume.settle).
    val settlingVolume = inBackground("persistent volume layout"):
      if awaitSettledCheck.exists(await => PersistentVolume.settled(await())) then Right(())
      else
        timings.timed("settled the persistent volume's layout"):
          PersistentVolume.settle(
            podman, images.proxyImageId,
            PersistentVolume.Context(workspace.persistentVolume, settings.image, settings.proxyImageOverridden),
          )
    val awaitVolume = () =>
      timings.timed("waited for the persistent volume's layout")(settlingVolume()).fold(fail(_), identity)
    val rules = timings.timed("resolved the egress and file rules"):
      launchRules(parsed, settings, workspace, images, repositories, () => hostGitConfig.answers, os)
    import rules.{fileRuleLines, fileRulesText, sessionCredentials}

    // -----------------------------------------------------------------------
    // This run's egress proxy
    // -----------------------------------------------------------------------
    //
    // The sandbox joins an internal network with no gateway. The sandbox's peers on that network are this run's proxy,
    // whose second interface has the route out, and podman's resolver, which answers only the run's names
    // (SECURITY.md, "DNS").
    // - The network is a boundary, not a configuration hint. Removing the proxy env variables below does not restore
    //   Internet access. The removal only makes the failure harder to diagnose.
    // - Every resource here is per run (SandboxLifecycle, "Removing what the run created").

    val names = RunNames(
      proxyRunContainer(workspaceId, runSuffix),
      sandboxRunContainer(workspaceId, runSuffix),
      // The network is per run, not per workspace, so concurrent sessions cannot reach each other. A compromised proxy
      // reaches the Internet and its own sandbox, never a neighbour with a wider ruleset.
      sandboxRunNetwork(workspaceId, runSuffix),
      egressRunNetwork(workspaceId, runSuffix),
    )
    import names.{egressNetwork, proxyContainer, sandboxContainer, sandboxNetwork}

    // The launch reads the BPF backend's probe now.
    // - A live session that the backend cannot serve is refused with what the podman machine lacks, each line with its
    //   remedy.
    // - A read-only session runs under only the raw `ro` bind, and the launch prints a note. The no-root policy is the
    //   read-only mode's defence against a descriptor that a live session passes, and the bind refuses the session's
    //   own writes either way (ko-agent-fs/bpf/doc/architecture.md, "The hooks", `file_receive`).
    val bpfFacts: Option[KoAgentBpf.Facts] = startedBpfChecks.flatMap: awaitChecks =>
      val checks = timings.timed("waited for the BPF backend's probe")(awaitChecks())
      if !checks.ok then
        fail(
          stepFailure("the BPF backend's probe did not run in the podman machine", checks.err) + " " +
            KoAgentBpf.fuseRemedy(workspaceSettings),
        )
      val facts = KoAgentBpf.parseFacts(checks.text)
      val missing = KoAgentBpf.requirementFailures(facts, os, KoAgentBpf.bundledSourceId(), bundledKoAgentFsSourceId())
      if missing.isEmpty then Some(facts)
      else if workspaceSettings.live then
        val heading = s"error: --workspace=${workspaceSettings.spelled} cannot run on this podman machine:"
        val reasons = missing.map(line => s"  - $line")
        fail(((heading +: reasons) :+ KoAgentBpf.fuseRemedy(workspaceSettings)).mkString("\n"))
      else
        System.err.println(
          ("note: the read-only session runs under only podman's `ro` bind; the BPF backend needs:" +:
            missing.map(line => s"  - $line")).mkString("\n"),
        )
        None
    if bpfFacts.isEmpty then reconcileShell.foreach(_.close())
    val backendLogFile = runLogs.resolve("ko-agent-bpf.log")
    // The backend's reconcile runs in every launch under `bpf` whose probe passes (ko-agent-fs/bpf/doc/architecture.md,
    // "Lifecycle", step 7), under the launch lock, so the reconcile does not mistake the pins of a launch in flight for
    // an orphan's.
    // - The reconcile runs beside the launch's next steps, none of which takes the launch lock. `FileChannel.lock`
    //   refuses a second holder in one JVM, so the launch joins it before createUnderLaunchLock.
    // - The reconcile saves its notes before it releases the lock, so the saves keep the reconciles' order, and an exit
    //   that waits for the reconcile (inBackground) saves them too. The start prompt does not wait for the reconcile;
    //   the notes print before this launch's prompt or the next launch's (printReconcileNotes).
    // - The reconcile does not touch this run, which has no record or attach cgroup until the launch script.
    val reconciling = bpfFacts.zip(reconcileShell).map: (facts, shell) =>
      val asked = System.nanoTime()
      inBackground("ko-agent-bpf reconcile"):
        withFileLock(KoAgentBpf.launchLockFile(stateRoot(os))):
          timings.since("waited for the launch lock before the reconcile", asked)
          val reconciled =
            timings.timed("ran the BPF backend's reconcile")(shell.run(KoAgentBpf.reconcileScript(facts.manager)))
          val notes = KoAgentBpf.ReconcileNotes.of(reconciled)
          KoAgentBpf.logRemoved(backendLogFile, notes)
          // A note that cannot be saved is lost, which costs less than refusing the launch over it.
          try KoAgentBpf.saveReconcileNotes(stateRoot(os), notes)
          catch case _: IOException => ()
    // What this run is, for its labels and for the comparison with the live sessions. A read-only session that the
    // probe left without a policy is a FUSE backend session with no socket setting, whatever was asked. A live `bpf`
    // session beside it is therefore refused, as it would be beside any other FUSE backend session.
    val effectiveSettings =
      if workspaceSettings.bpf && bpfFacts.isEmpty then
        workspaceSettings.copy(backend = "fuse", unixSocket = false)
      else workspaceSettings

    // The launch checks the FUSE backend before any volume is assembled, and mounts the FUSE backend once the
    // sandbox container exists (the lifecycle banner above koAgentFsMountScript has the layout).
    // - The FUSE backend enforces every live session that selects `fuse`, on every platform.
    // - Under the bpf backend, the policy's teardown replaces the reap (KoAgentBpf.teardownScript).
    //
    // The reap is derived from the mode rather than from the mount, so the reap exists before the mount does. The
    // mount script writes this session's marker as its first act (KoAgentFs, koAgentFsMountScript), and a failure after
    // that would otherwise leave the marker to a later reap. Only live sessions have a mount to reap.
    val fuseReap =
      if workspaceSettings.fuseMounted then
        val scriptPodman = koAgentFsScriptPodman(podman, os)
        Some(inPodmanNamespaces(scriptPodman, koAgentFsReapScript(scriptPodman, workspaceId, sandboxContainer)))
      else bpfFacts.map(facts => KoAgentBpf.teardownScript(sandboxContainer, facts.manager))

    // This workspace's TLS and trust state, and this run's own copies of the files that podman will mount.
    // - The launch derives the shared state under the workspace lock further down.
    // - A container mounts the per-run copy. A later launch's legitimate rewrite, such as for a rebuilt image or an
    //   edited rule file, therefore cannot take a mounted file from a session that is already running.
    // - A bind mount does not survive its source's inode being replaced, and the session has no fallback for these
    //   files.
    val tlsDir = tlsStateRoot(os).resolve(workspaceId)
    createPrivateDirectories(tlsDir)
    val runFiles = tlsDir.resolve(tlsRunDir(runSuffix))

    // Everything this run creates, in one place. The shutdown hook and the resident teardown both run exactly this
    // function, so the two cannot drift into removing different sets.
    //
    // The notice starts with a newline unless the launcher knows that the cursor is at the start of a line.
    // - The terminal echoes a Ctrl-C as `^C` and stops there, a signal leaves the cursor wherever it was, and a child
    //   may end mid-line. The hook cannot see any of these.
    // - The launcher knows it only after the start prompt, whose line the user's Enter or confirmStart itself ends.
    // - In every other case the newline may print an empty line, after a refusal too.
    var heldLineClosed = false
    val resourceSteps = ResourceSteps()
    val removeWhatThisRunCreated = () =>
      // Podman takes about a second on cleanup, whether a launch was refused, interrupted, or ended normally through
      // the resident path. The notice reports progress, so the pause does not look like a hang.
      System.err.println((if heldLineClosed then "" else "\n") + "removing the sandbox")
      val began = Instant.now()
      val quitTimings = LaunchTimings()
      // Best effort, as on the reaper's path. The reap removes this run's session marker now, not only when a later
      // reap finds the run's container gone, and unmounts if no other session uses the mount. The shell connects while
      // the containers are removed.
      val teardownShell = fuseReap.map(script => (script, MachineShell.start(podman, os)))
      quitTimings.timed("waited for the launch's steps")(resourceSteps.settle())
      removeRunResources(
        podman, sandboxContainer, proxyContainer, Seq(sandboxNetwork, egressNetwork),
        () => teardownShell.foreach((script, shell) => shell.run(script)), quitTimings,
      )
      // This run's mount-source copies. The reaper deliberately does not remove them, so the reaper's argument list
      // stays fixed. A run that the reaper cleans up leaves its copies to the next launch's liveness sweep, or to a
      // reset.
      try quitTimings.timed("deleted the run's files")(deleteRecursively(runFiles))
      catch case _: Exception => ()
      quitTimings.writeQuit(runLogs.resolve("quit.log"), began)

    // The launch arms the cleanup before the first resource that this run owns: the run's networks, then its files
    // under the workspace lock below.
    // - What precedes the cleanup is this workspace's ruleset cache, which outlives every run by design.
    // - From here on, this process is the only one that knows what to remove, and every refusal below ends the JVM
    //   rather than raising (SandboxLifecycle, armRunCleanup).
    val cleanup = armRunCleanup(removeWhatThisRunCreated)

    // The launch reads the FUSE backend's checks, started above, and prepares its mountpoint now. The mount itself
    // happens once the sandbox container exists (mountKoAgentFs has the reason), which is after the proxy and the hold.
    val fuseWorkspace = startedKoAgentFsChecks.map: (sourceId, awaitChecks) =>
      timings.timed("waited for the FUSE backend's checks and prepared its mountpoint"):
        prepareKoAgentFs(podman, os, workspaceId, sourceId, awaitChecks())
    // After an edit of file/rule, the launch joins a live mount under other file rules under the mount's rules, which
    // an earlier session of the workspace accepted. The start prompt below is the consent.
    val joinedRules = joinUnderOtherRules(
      fuseWorkspace.flatMap(_.running),
      fileRulesText,
      prompted,
    ).fold(fail(_), identity)
    val (sessionRuleLines, acceptedRulesText) = joinedRules match
      // With this launch's repositories: when the sessions on that mount end while the prompt waits, the mount script
      // makes a new mount from this text.
      case Some(running) => (FileRules.parseRuleFileText(running.rules).fold(fail(_), identity), running.rules)
      case None          => (fileRuleLines, fileRulesText)
    val sessionRulesText = FileRules.withRepositories(acceptedRulesText, repositories(), hostGitConfig.answers)
    // What the guard protects, for the lines before the start prompt (doc/design.md, "What may move across the start
    // prompt"). The backend's step after the prompt resolves again, and enforces that answer.
    // - A launch that joins a mount runs under what the mount's guard resolved.
    // - The run takes no image-build lock, which a `--build` can hold for minutes. A binary that the build replaces
    //   meanwhile gives a wrong preview at worst, since the later step repeats the build check under the lock.
    val runningMount = fuseWorkspace.flatMap(_.running)
    val previewing = guardShell.filter(_ => runningMount.isEmpty).map: shell =>
      val script = koAgentFsResolveScript(mountPath, bundledKoAgentFsSourceId(), sessionRulesText)
      inBackground("file rules preview"):
        timings.timed("resolved the file rules for the start prompt")(shell.run(script))
    if previewing.isEmpty then guardShell.foreach(_.close())
    val previewed = () =>
      previewing.map(await => resolvedBy(os, timings.timed("waited for the file rules preview")(await())))
        .orElse(runningMount.filter(_ => prompted).flatMap(_.resolved))
        .orElse(rules.readOnlyFileRules)

    // -----------------------------------------------------------------------
    // Networks
    // -----------------------------------------------------------------------
    //
    // The two creates run beside each other and beside the run's files. prepareRunFiles waits for them before the
    // proxy's create, the networks' first use.
    val creatingNetworks = Vector(("internal", sandboxNetwork, true), ("egress", egressNetwork, false)).map:
      (kind, network, internal) =>
        val started = System.nanoTime()
        resourceSteps.start(s"$kind network create"):
          try networkCreated(network, internal)
          finally timings.since(s"created the $kind network", started)
    val awaitNetworks = () =>
      timings.timed("waited for the networks")(creatingNetworks.map(await => await())).flatten.foreach(fail(_))

    // -----------------------------------------------------------------------
    // This run's logs
    // -----------------------------------------------------------------------
    //
    // The proxy appends the audit log through a bind-mounted host file, so the record outlives the per-run container.
    // - The launch does not use --log-opt path=, because conmon interprets that path inside the podman machine.
    // - The mount is a single file. The run's directory would hand the proxy this run's other logs, and the
    //   workspace's log directory would hand the proxy every previous session's record.
    // - The file is owner-only, because refusal lines contain full URLs, and a URL can contain a secret.
    createPrivateDirectories(logDir)

    val hostLogFile = runLogs.resolve("proxy.log")
    val channelLogFile = runLogs.resolve("run-on-host.log")
    val micLogFile = runLogs.resolve("mic.log")
    val launchLogFile = runLogs.resolve("launch.log")

    val git =
      if parsed.acceptAnyLogin then GitAccess(None, None, None, None)
      else timings.timed("read the workspace's Git layout")(gitAccess(settings, workspace, images, rules, os))
    // Only a live session writes the workspace, so only a live session's sbt can replace the host's server address file
    // (SbtBuildVolumes). The walk runs beside the run's files and the proxy's start, and writes nothing.
    val awaitSbtVolumes = Option.when(parsed.workspaceMode == "live"):
      val started = System.nanoTime()
      inBackground("sbt build walk"):
        try SbtBuildVolumes.plan(workspaceRoot, sessionRuleLines, os)
        finally timings.since("found the workspace's sbt builds", started)
    val sandboxFiles = timings.timed("prepared the run's files"):
      prepareRunFiles(
        parsed, settings, effectiveSettings, workspace, images, rules, names, git, tlsDir, runFiles, logDir, runLogs,
        hostLogFile, awaitNetworks, awaitVolume, os,
      )

    // The proxy starts during the start prompt, and the launch joins it just before the sandbox's create, the first
    // step that needs the proxy's address (createUnderLaunchLock). A launch through an upstream proxy joins it before
    // the launch lines instead. Under --session-start=immediate the start then also runs beside the listing of the live
    // sessions and the BPF backend's launch script.
    // - When the proxy fails, the launcher refuses the launch after Enter. The refusal ends the launch, so no TUI
    //   clears it.
    // - The start is a resource step, so a Ctrl-C or a declined prompt waits for the start before removing the proxy.
    val startingProxy = resourceSteps.start("egress proxy start"):
      timings.timed("started the egress proxy and waited until it was ready"):
        def awaitReady =
          timings.timed("waited for the egress proxy's ready line"):
            awaitProxyReady(podman, proxyContainer, hostLogFile, SessionProxyReadyBound)
        if parsed.acceptAnyLogin then startAnsweredProxy(podman, proxyContainer)(awaitReady)
        else startProxyContainer(podman, proxyContainer, sessionCredentials)(awaitReady)

    val mount =
      LaunchMount(fuseWorkspace, bpfFacts, effectiveSettings, joinedRules, sessionRuleLines, sessionRulesText)
    val sbtVolumes = awaitSbtVolumes.map: await =>
      timings.timed("waited for the sbt build walk")(await())
    // A launch through an upstream proxy prints the proxy's own transport line, which the user must see before the
    // prompt (doc/design.md, "What may move across the start prompt"). Only that launch waits for the start here.
    val transportLine = Option.when(upstreamProxyArgs(env).nonEmpty):
      upstreamTransportLine(
        () => timings.timed("waited for the egress proxy's transport line")(startingProxy()).map(_.log),
        settings.proxyImageOverridden,
      ).fold(reason => fail(s"error: $reason"), identity)
    val shownRules = previewed()
    printLaunchLines(
      parsed, settings, workspace, rules, mount, git, shownRules, cacheOverlays, transportLine, startupLines, os,
    )
    sbtVolumes.flatMap(planned => SbtBuildVolumes.skippedWarning(planned.skipped, os)).foreach(warn)
    val createCommand = sandboxCreateCommand(
      parsed, settings, workspace, images, rules, names, mount, git, cacheOverlays, sandboxFiles, machineMemory,
      startupLines, os,
    )

    // Before the hold, the launch offers the run that provisions each executable whose absence would make the first
    // mill, gradle or mvn command refuse (RunOnHostProvisioning). The reader is the hold's reader, so a launch without
    // the hold prints the warnings and asks nothing.
    if runOnHost.nonEmpty then timings.timed("checked the run-on-host programs"):
      RunOnHostProvisioning.run(
        workspaceRoot,
        RunOnHostPrereqs.Program.values.filter(program => runOnHost.contains(program.name)).toSet,
        name => Option(System.getenv(name)),
        terminalReader.filter(_ => sessionStartMode == "pause"),
      )

    // The first script in the podman machine after the hold, the BPF backend's launch script or the mounts' identities,
    // gets a shell that connects while the prompt waits. Under --session-start=immediate nothing waits, and the shell
    // gains little.
    val afterHoldShell = MachineShell.start(podman, os)

    // The hold comes first, then the create, the reaper, the mount, and the start.
    // - The hold comes before the container exists. A Ctrl-C there is then an ordinary shutdown: the hook waits for the
    //   proxy's start, removes this run's proxy and networks, and the launch ends. A launcher killed outright at the
    //   prompt leaves no created container behind.
    // - The reaper comes right after the create, so a created-but-never-started sandbox has its remover
    //   (SandboxLifecycle, ReaperScript) from the first instant, where a reaper runs.
    //   - Where no reaper runs, on Windows or after a failed POSIX spawn, the launcher stays resident. A resident
    //     launcher killed outright leaves the created container, and with it the marker and the mount, to a reset, as
    //     it leaves the proxy.
    // - The mount comes after both, because the FUSE backend's reap recognizes this session by asking podman for its
    //   container by name (KoAgentFs, koAgentFsReapScript).
    //   - Written after the create, the session marker is never on disk without the container.
    //   - A launcher that dies during the mount leaves the marker to the reap that follows the reaper's removal of the
    //     container.
    // - The cost: the notes below print after the user's answer, and the TUI then clears them with the rest. The notes
    //   say that the reaper could not be spawned, or which branch the mount took.
    printReconcileNotes(os)
    val started = timings.timed("waited for the answer to the start prompt"):
      confirmStart(sessionStartMode, if command.isEmpty then Vector("bash") else command, terminalReader)
    if !started then
      afterHoldShell.close()
      heldLineClosed = true
      sys.exit(0)
    reconciling.foreach(awaitReconcile => timings.timed("waited for the BPF backend's reconcile")(awaitReconcile()))

    // The launch creates the sbt builds' mount points only once the user has chosen to start, and just before the
    // create under the launch lock, so that a directory has the least time to change between the check and podman's
    // mount, and the guard's additions are known under the BPF backend (createUnderLaunchLock). A build that changed
    // since the walk keeps sharing project/target; the TUI clears the note with the rest.
    val sbtVolumeMounts = (guard: FileRules.Resolved) =>
      sbtVolumes.toVector.flatMap: planned =>
        val (mounts, changed) = SbtBuildVolumes.prepare(planned, guard, os)
        SbtBuildVolumes.skippedWarning(changed, os).foreach(warn)
        mounts
    lazy val proxyReady =
      timings.timed("waited for the egress proxy")(startingProxy()).fold(reason => fail(s"error: $reason"), identity)
    // The credentials with the placeholders that the session's proxy reported, which the volume's store keeps for
    // preset credentials (EgressCredentials.withReported). The sandbox and the run-on-host commands see these.
    lazy val brokered = EgressCredentials.withReported(settings.credentials, proxyReady.log).fold(fail(_), identity)
    // --add-host supplies the one name that the sandbox must resolve (sandboxCreateCommand). The address is read back
    // from podman, so no subnet is reserved. The preset credentials' placeholders follow.
    val proxyArguments = () =>
      // The start report goes to the next launch's banner; this launch's banner printed before the proxy started.
      // A report that cannot be saved costs a banner that is one launch late, less than refusing the launch.
      agentsandbox.egress.LoginReport.latestIn(proxyReady.log).foreach: report =>
        val volume = workspace.persistentVolume
        try LoginReports.save(stateRoot(os), volume, report, () => LoginReports.volumeCreatedAt(podman, volume))
        catch case ex: IOException => System.err.println(s"note: could not save the reported logins: ${ex.getMessage}")
      val proxyIp = addressOn(proxyReady.networks, sandboxNetwork)
        .getOrElse(
          fail(
            s"error: could not determine the egress proxy's address on $sandboxNetwork; launch again, and report " +
              "it if it recurs",
          ),
        )
      s"--add-host=$EgressProxyHost:$proxyIp" +: placeholderArgs(brokered.filter(_.entry.isDefined))
    val createWithLimit =
      createCommand.copy(commandLineLimit = Option.when(os == Os.Windows)(SbtBuildVolumes.WindowsCommandLineLimit))

    val confirmLogin = () =>
      for
        input <- proxyReady.input
        reader <- terminalReader
      do
        // A user can detach from podman, or podman can lose the attachment, and the sandbox then still runs.
        def sessionEnded =
          run(podman, "rm", "--force", "--volumes", sandboxContainer)
          containerGone(podman, sandboxContainer, EgressProxyReadyBound)
        LoginConfirmation.settle(
          sessionEnded, hostLogFile, reader, input.writeLine, () => input.close(),
          (login, setting) => allowedLines(workspace, hostLogFile, login, setting, options, os),
        ).foreach(System.err.println)

    startSandbox(
      parsed, settings, workspace, rules, names, mount, git, createWithLimit, sbtVolumeMounts, proxyArguments,
      () => brokered, confirmLogin, fuseReap, shownRules, runFiles, channelLogFile, micLogFile,
      backendLogFile, launchLogFile,
      afterHoldShell, timings, cleanup, os,
    )

  /** Saves the volume's login report for the banner, and adds the confirmed login's account to the options file.
    * Returns the lines that tell the user what to do next. */
  private def allowedLines(
    workspace: LaunchWorkspace,
    proxyLog: Path,
    login: String,
    setting: String,
    options: OptionsInForce,
    os: Os,
  ): Vector[String] =
    val volume = workspace.persistentVolume
    // The proxy has stored the login by now. Without the report, only the next banner lacks the login.
    val note =
      try
        LoginReports.latestIn(proxyLog).foreach: report =>
          LoginReports.save(stateRoot(os), volume, report, () => LoginReports.volumeCreatedAt(podman, volume))
        None
      catch
        case ex: (IOException | java.io.UncheckedIOException) =>
          Some(s"note: could not save the reported logins: ${ex.getMessage}")
    val added =
      if options.parsed.noOptionsFile then
        OptionsFile.Added.ByHand(
          s"${LoginSelection.OptionName} ${OptionsFile.quotedText(setting)}",
          s"this launch skipped the options file, under $NoOptionsFileOption",
        )
      else
        OptionsFile.allow(
          os, resolveWorkspaceRoot(os), name => Option(System.getenv(name)), login, setting,
        )
    note.toVector ++ storedLoginLines(login, added, os)

  /**
   * Prints the reconcile notes that the reconciles saved, this launch's own included when its reconcile has ended,
   * right before the start prompt. The prompt does not wait for the reconcile, which can end a second after the run's
   * files are ready. A refused session recurs in each reconcile, so its line prints at most one launch late.
   * - A launch under the FUSE backend prints the notes too, since they concern the podman machine.
   * - A host that has never saved notes gets no state directory from the check.
   */
  private def printReconcileNotes(os: Os): Unit =
    val file = KoAgentBpf.reconcileNotesFile(stateRoot(os))
    if Files.exists(file) then
      try KoAgentBpf.takeReconcileNotes(stateRoot(os)).printed.foreach(System.err.println)
      catch
        case ex: IOException =>
          System.err.println(s"note: could not read the BPF backend's reconcile notes in $file: ${ex.getMessage}")

  /** The options that another launch line states when in force. That line names the options file when the option came
    * from the file. The lines are the grants' orange lines, the shared agent-state volume's line, the workspace and
    * egress lines, and those of `--env` and the credentials. */
  private def ownLines(settings: LaunchSettings, parsed: ParsedCommandLine): Set[String] =
    Set(
      Some("--workspace"),
      Some("--egress"),
      Some(PresetOption),
      Option.when(parsed.env.nonEmpty)("--env"),
      Option.when(settings.credentials.exists(_.entry.isEmpty))("--egress-cred"),
      Option.when(settings.credentials.exists(_.entry.isDefined))(EgressCredentials.PresetCredentialOption),
      Option.when(settings.awsCredential.nonEmpty)(AwsCredential.OptionName),
      Option.when(parsed.loginSettings.nonEmpty)(LoginSelection.OptionName),
      Option.when(settings.clipboard != "off")("--clipboard"),
      Option.when(settings.mic.nonEmpty)(AudioOption),
      Option.when(settings.nesting != "none")("--nesting"),
      Option.when(settings.runOnHost.nonEmpty)("--run-on-host"),
      Option.when(parsed.persistentVolume.nonEmpty)(PersistentVolumeOption),
      Option.when(parsed.claudePlugins.nonEmpty)(ClaudePlugins.OptionName),
      Option.when(parsed.cacheOverlays.nonEmpty)(CacheOverlay.OptionName),
    ).flatten

  /** The `--workspace` settings in force, spelled as the option's value: `live,bpf`, `read-only,fuse`. `none` where no
    * workspace is mounted, under --accept-any-login. */
  final val WorkspaceVariable = "KO_AGENT_SANDBOX_WORKSPACE"

  /** What git can do in the session: `read-write` with `git-write`; `read-only` without it, and in a linked worktree,
    * whose main gitdir is mounted read-only; `unavailable` where the sandbox does not have the gitdir. With
    * `read-write`, the workspace policy still protects entries such as `config`, and the workspace may hold no
    * repository. */
  final val GitVariable = "KO_AGENT_SANDBOX_GIT"

  /** The brokered credentials' targets, one per line as `--egress-cred` spells a binding, without their values: a
    * preset credential gives a line per target of its entry. The launcher sets the variable only when the launch has
    * a brokered credential. */
  final val EgressCredVariable = "KO_AGENT_SANDBOX_EGRESS_CRED"

  /** The host's platform: `linux`, `macos` or `windows`. */
  final val HostOsVariable = "KO_AGENT_SANDBOX_HOST_OS"

  /** The facts that the "What this session may do" section states in words (LaunchMessages.appendedSection), as
    * variables: a script cannot read a fact out of the section's text. */
  def sessionFactArguments(
    workspace: Option[WorkspaceSettings],
    // Whether the main worktree's gitdir is mounted, which a linked worktree's git reads.
    linkedGitdir: Boolean,
    gitUnavailable: Boolean,
    brokered: Vector[CredentialBinding],
    os: Os,
  ): Vector[String] =
    val git =
      if gitUnavailable && !linkedGitdir then "unavailable"
      else if !linkedGitdir && workspace.forall(_.gitWrite) then "read-write"
      else "read-only"
    val hostOs = os match
      case Os.Linux   => "linux"
      case Os.Mac     => "macos"
      case Os.Windows => "windows"
    Vector(
      s"--env=$WorkspaceVariable=${workspace.fold("none")(_.spelled)}",
      s"--env=$GitVariable=$git",
      s"--env=$HostOsVariable=$hostOs",
    ) ++ Option.when(brokered.nonEmpty)(s"--env=$EgressCredVariable=${brokered.map(_.spelled).mkString("\n")}")

  /** The `podman create` arguments of a nesting mode: the profile for `none`, and the loosenings for `same-uid`.
    * NestingVariable says what each mode allows, and why the variable is set for `none` too. */
  def nestingArguments(nesting: String, stateRoot: Path): Vector[String] =
    val variable = s"--env=$NestingVariable=$nesting"
    nesting match
      case "none"     => Vector(SeccompProfile.createArgument(stateRoot), variable)
      case "same-uid" => NestingLoosenings :+ variable
      case _          => Vector(variable)

  private def launchSettings(options: OptionsInForce, os: Os): LaunchSettings =
    val parsed = options.parsed
    // The credentials resolve first, before any check that starts a process (the clipboard's `ps` below). From here
    // the values are in this process's memory, and no process that it starts inherits them
    // (EgressCredentials.withhold).
    val credentials =
      EgressCredentials.resolve(
        parsed.credentialBindings, name => Option(System.getenv(name)), entries = parsed.presetCredentials,
      ).fold(fail(_), identity)
    EgressCredentials.withholdingRefusal(credentials.map(_.binding), os).foreach(fail(_))
    EgressCredentials.withhold(credentials.map(_.binding.name).distinct, os)

    val (image, imageOverridden) = sandboxImageChoice(parsed.image)
    val (proxyImage, proxyImageOverridden) = proxyImageChoice(parsed.proxyImage)

    val nesting = parsed.nestingMode
    // This check runs before anything is created, because a launch under podman's default profile would have a weaker
    // boundary.
    if nesting == "none" then SeccompProfile.missingReason(stateRoot(os)).foreach(fail(_))
    val sessionStartMode = parsed.sessionStartMode
    val clipboard = parsed.clipboardMode
    val pathValue = env("PATH").getOrElse("")
    val mic = Option.when(parsed.mic)(MicRelay.recorders(os, pathValue).fold(fail(_), identity))
    // The reaper ends the microphone relay's tree with the same proven ps as the clipboard relay's tree.
    val clipboardHost =
      ClipboardRelay.hostBackend(clipboard, os, pathValue).fold(fail(_), identity) match
        case backend if mic.nonEmpty && os != Os.Windows && backend.ps.isEmpty =>
          backend.copy(ps = ClipboardRelay.probedPs(MicOption, os, pathValue).fold(fail(_), identity))
        case backend => backend
    // The launch reads the raw environment, not HostCommands.env. HostCommands.env reads an empty variable as unset,
    // which is right for the launcher's own settings and wrong here, where set-but-empty is a value to forward.
    val forwardedEnv = forwardedEnvironment(parsed.env, name => Option(System.getenv(name))).fold(fail(_), identity)
    // The values stay in this process's memory and reach podman and the runner as a host value does: in an
    // environment, never in an argument (forwardedEnvironment, RunOnHostChannel.spawnRunner).
    val awsCredential = parsed.awsCredential.map: request =>
      AwsCredential.resolve(
        request, name => Option(System.getenv(name)), name => findOnPath(name, os),
        command => run(command*), Instant.now(),
        forwardRegion = !parsed.env.exists(_.name == AwsCredential.RegionName),
      ).fold(fail(_), identity)

    KoAgentBpf.placementRefusal(parsed.workspaceSettings, os, parsed.nestingMode).foreach(fail(_))

    // --run-on-host is macOS only (run-on-host-internals.md, "Why only macOS"). Elsewhere there is no Seatbelt backend,
    // and on Linux a container build already runs at host speed on host memory.
    val runOnHost = parsed.runOnHost.getOrElse(Vector.empty)
    if runOnHost.nonEmpty && os != Os.Mac then
      fail("error: --run-on-host is available on macOS only; on this host, run those programs in the container")

    val workspaceRoot = resolveWorkspaceRoot(os)
    // This check runs before any read of the boundary configuration. boundaryDirRefusal has the refused forms, and
    // SECURITY.md has the reason.
    val boundaryDir = boundaryDirOf(workspaceRoot)
    boundaryDirRefusal(boundaryDir).foreach(fail(_))

    // The launch reads the selected programs' rule files before anything is created. A binding is checked against the
    // files below, and the launch's widening report prints them (LaunchMessages.runOnHostWideningLines). The runner
    // reads the files again at a program's first command.
    val programRules = RunOnHostPrereqs.Program.values.toVector.filter(program => runOnHost.contains(program.name))
      .map: program =>
        RunOnHostPrereqs.readProgramRules(workspaceRoot, program).fold(fail(_), program -> _)
    LaunchSettings(
      options, credentials, image, imageOverridden, proxyImage, proxyImageOverridden, nesting, sessionStartMode,
      clipboard, clipboardHost, mic,
      forwardedEnv, awsCredential, runOnHost, workspaceRoot, boundaryDir, programRules,
    )

  private def launchWorkspace(
    parsed: ParsedCommandLine, settings: LaunchSettings, startupLines: OptionsFile.StartupLines,
    timings: LaunchTimings, os: Os,
  ): LaunchWorkspace =
    import parsed.workspaceMode
    import settings.{workspaceRoot, sessionStartMode}
    // -----------------------------------------------------------------------
    // Refuse obviously wrong workspace roots
    // -----------------------------------------------------------------------
    val homeProtection = protectedHomeDirectories(os, env).fold(fail(_), identity)
    homeProtection.warnings.foreach(warn)
    forbiddenWorkspaceRootReason(workspaceRoot, homeProtection).foreach: reason =>
      fail(s"error: refusing to mount ${pathInline(workspaceRoot, os)}\n\n$reason")
    forbiddenStateRootReason(os, stateRoot(os), workspaceRoot).foreach(fail(_))
    unbindableStateRootReason(os, stateRoot(os).toString).foreach(fail(_))

    // -----------------------------------------------------------------------
    // Shared agent state
    // -----------------------------------------------------------------------
    //
    // Separate volumes keep settings and MCP commands written by one workspace out of another workspace's sessions
    // (SECURITY.md, "What the persistent volume holds"). The user therefore logs in separately for each workspace.
    // - --persistent-volume opts into sharing that state across workspaces through the named volume. The launch says
    //   so on a line of its own, whichever source gave the option.
    // - A linked worktree may instead share its main worktree's volume. The user agrees to that right here, below the
    //   two lines that show both directories, and before the `using:` line, because the question is only about those
    //   two lines.
    val sharedVolume = parsed.persistentVolume.map: shared =>
      sharedVolumeNameRefusal(shared).foreach(reason => fail(s"error: $reason"))
      shared
    // The launch finds the main worktree under the option too, where nothing is asked, because the read-only git mount
    // reads the main worktree.
    val mainWorktree = SandboxWorkspace.mainWorktreeOf(workspaceRoot, homeProtection, os)
    // The container has the workspace at the same path, so neither side translates paths
    // (SandboxWorkspace.mountPathOf). Once the image is known, below, the launch asks what the image has at that path,
    // or reads the cache of an earlier answer, still before any per-workspace resource exists.
    val mountPath = mountPathOf(os, workspaceRoot, MountedPath.WorkspaceRoot).fold(fail(_), identity)
    // The label says workspace while the path is the root: the root is the whole workspace until `--add-dir`
    // (TODO.md) adds directories beside it.
    if parsed.acceptAnyLogin then
      System.err.println(s"workspace: not mounted, under ${chosen(LoginSelection.AnyOption)}")
    else startupLines.println(
      pathLine("workspace", workspaceRoot, os, tint = chosen(_)) +
        workspaceModeClause(
          parsed.workspaceSettings.spelled, settings.options.from("--workspace", os), mountPath, os,
          sourceOf = settings.options.workspacePartSource,
        ),
    )
    mainWorktree.foreach(main => System.err.println(pathLine("main git worktree", main, os)))
    sharedVolume.foreach: shared =>
      startupLines.println(sharedVolumeLine(shared, settings.options.from(PersistentVolumeOption, os)))
    val sharedWithMain: Option[Path] = mainWorktree.filter(_ => sharedVolume.isEmpty).filter: _ =>
      confirmSharedVolume(sessionStartMode, terminalReader, timings)

    // The launch detects SELinux this early, because the read-only mode's refusal below must come before any resource
    // exists. Every fileBind reads the value again further down. The check asks for Enforcing specifically, because
    // permissive and disabled hosts read every mount unrelabeled, and relabeling there would be a host-metadata write
    // with no benefit.
    val selinuxEnforcing = os == Os.Linux &&
      findOnPath("getenforce", os)
        .exists(path => run(path.toString).text.trim == "Enforcing")

    // A plain bind mount on an SELinux-enforcing host is readable to the container only after :Z relabels the
    // workspace. The relabel is a recursive host-metadata write, which the read-only mode must not make. The launch
    // refuses rather than relabels, unless the tree already has a shared container-accessible context, where a plain
    // read-only bind needs no host write.
    if !parsed.acceptAnyLogin && workspaceMode == "read-only" && selinuxEnforcing
      && !selinuxContainerReadable(workspaceRoot)
    then
      val shownRoot = pathInline(workspaceRoot, os)
      fail(
        s"""error: --workspace=read-only cannot mount $shownRoot on this SELinux-enforcing host
           |Reading a plain bind mount here requires relabeling the workspace (:Z), a recursive
           |host-metadata write that --workspace=read-only never makes. Use --workspace=live,fuse, whose FUSE
           |mount needs no relabel, or relabel the workspace yourself and launch again:
           |  chcon -R -t container_file_t -l s0 $shownRoot
           |The level s0 clears any categories that a previous :Z assigned to one container.""".stripMargin,
      )

    // -----------------------------------------------------------------------
    // Per-workspace identity
    // -----------------------------------------------------------------------
    //
    // The identity names this workspace root and suffixes everything that podman holds for the workspace. The
    // directory name alone would collide, and two workspace roots called `app` must not share credentials or a
    // ruleset, so the hash covers the whole path. Moving a workspace yields new resources and new logins.
    val workspaceSlug = slugOf(workspaceRoot.getFileName.toString)
    val workspaceId = workspaceIdOf(workspaceRoot, os)
    // -----------------------------------------------------------------------
    // Persistent volume
    // -----------------------------------------------------------------------
    //
    // The volume this session mounts ("Shared agent state", above).
    val persistentVolume = sharedVolume
      .orElse(sharedWithMain.map(mainWorktreeVolume(_, os)))
      .getOrElse(persistentVolumeName(workspaceId))
    // The launch checks the plugin directories on the host here, before anything is created, as it reads the rule
    // files. The directories are bound into the sandbox unrelabeled, so the launch checks on an enforcing host whether
    // the container can read them, as it does for the workspace.
    val claudePlugins =
      if parsed.claudePlugins.isEmpty then Vector.empty
      else
        ClaudePlugins.resolve(
          parsed.claudePlugins,
          ClaudePlugins.SessionWritten(workspaceRoot, "the workspace, which the session writes")
            +: hostCommandWrites(os, ClaudePlugins.OptionName, "plugin").fold(fail(_), identity),
          os,
          directory => !selinuxEnforcing || selinuxContainerReadable(directory),
        ).fold(fail(_), identity)
    LaunchWorkspace(
      homeProtection, mainWorktree, mountPath, selinuxEnforcing, workspaceSlug, workspaceId, persistentVolume,
      claudePlugins,
    )

  /**
   * The `--cache-overlay` caches, checked before any resource exists (CacheOverlay.resolve). The protected directories:
   * - the workspace and the directories that `--run-on-host` commands write, which the session changes;
   * - the launcher's state, which holds the running sessions' TLS leaf keys and the audit logs;
   * - podman's storage: the client's `containers` directory, which holds a podman machine's disk images, and on native
   *   Linux the roots that `podman info` reports. A machine keeps its own roots in the machine, where no host path
   *   names them.
   *   - podman finds the client's directory under a non-empty `XDG_DATA_HOME`, else under the home that a non-empty
   *     `HOME` names (go.podman.io/storage's `homedir`), which can differ from the JVM's `user.home`. Each candidate
   *     is protected.
   */
  private def resolveCacheOverlays(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    os: Os,
  ): Vector[CacheOverlay.Resolved] =
    if parsed.cacheOverlays.isEmpty then Vector.empty
    else
      val homes = (Vector("HOME", "USERPROFILE").flatMap(env) :+ System.getProperty("user.home")).filter(_.nonEmpty)
      val dataHomes = (env("XDG_DATA_HOME").filter(_.nonEmpty).toVector ++ homes.map(_ + "/.local/share"))
        .flatMap(text => scala.util.Try(Paths.get(text)).toOption).distinct
      val podmanRoots =
        if os != Os.Linux then Vector.empty
        else
          val needs = s"error: ${CacheOverlay.OptionName} needs podman's storage roots"
          val answer = run(podman, "info", "--format", PodmanStorageFormat)
          if !answer.ok then
            fail(failedStep(s"$needs, and `podman info` failed", answer.err))
          podmanStorageRoots(answer.text).fold(
            reason =>
              fail(
                s"$needs, which this launcher cannot read from `podman info --format '$PodmanStorageFormat'`: " +
                  s"$reason\nLaunch without ${CacheOverlay.OptionName}, and report the answer with the output of " +
                  "`podman --version`.",
              ),
            identity,
          )
      val sessionWritten = hostCommandWrites(os, CacheOverlay.OptionName, "cache").fold(fail(_), identity)
        .map(written => CacheOverlay.Protected(written.directory, written.what))
      // On Linux a bind mount can show a protected directory's contents at another path (CacheOverlay.refusal).
      val mounts = HostCommands.linuxMounts
      val protectedDirectories =
        (CacheOverlay.Protected(settings.workspaceRoot, "the workspace, which the session writes") +: sessionWritten)
          ++ Vector(CacheOverlay.Protected(
            stateRoot(os),
            "the launcher's state, which holds the running sessions' TLS leaf keys and the audit logs",
          ))
          ++ (dataHomes.map(_.resolve("containers")) ++ podmanRoots).map(CacheOverlay.Protected(_, "podman's storage"))
      parsed.cacheOverlays.map: request =>
        CacheOverlay.resolve(
          request, os, name => Option(System.getenv(name)), workspace.homeProtection, protectedDirectories,
          directory => !workspace.selinuxEnforcing || selinuxContainerReadable(directory),
          directory => os != Os.Linux || CacheOverlay.sessionCanCreateOnLinux(directory),
          mounts,
        ).fold(fail(_), identity)

  /** The store as JSON, whose strings keep every character of a path, a trailing space or a newline included. */
  val PodmanStorageFormat = "{{json .Store}}"

  /** The graph root, run root and volume path of `podman info --format {{json .Store}}`. */
  def podmanStorageRoots(json: String): Either[String, Vector[Path]] =
    JsonText.parse(json.trim).flatMap: store =>
      val roots = Vector("graphRoot", "runRoot", "volumePath").map: key =>
        store.field(key).collect { case JsonText.Json.Str(value) if value.nonEmpty => value }.toRight(key)
      roots.collect { case Left(key) => key } match
        case Vector() => Right(roots.collect { case Right(value) => Paths.get(value) })
        case missing  => Left(s"the store has no ${missing.mkString(", ")}")

  /**
   * The directories outside the workspace that `--run-on-host` commands write (SeatbeltProfile.render's grants):
   * - the caches under the launcher's cache root, where each cache lies once a symlink is followed
   *   (RunOnHostPrereqs.writtenCacheDirectories);
   * - every session's `tmp/` under the host commands' root.
   * The method returns the whole cache root and the whole host commands' root, because a reset removes the cache tree,
   * and the host commands' root holds every session's directory. The method returns them whether or not the launch runs
   * host commands, because a reset would also remove a plugin there. Where the caches cannot be found, the Left refuses
   * every directory given to `option`, called a `what`, because none can be shown to lie outside the caches.
   */
  private def hostCommandWrites(
    os: Os,
    option: String,
    what: String,
  ): Either[String, Vector[ClaudePlugins.SessionWritten]] =
    val caches = RunOnHostPrereqs.cacheRootOf(os, env).toOption match
      case None => Right(Vector.empty)
      case Some(cacheRoot) =>
        RunOnHostPrereqs.writtenCacheDirectories(cacheRoot)
          .left.map(reason => unlistedCachesRefusal(option, what, reason))
          .map: written =>
            ClaudePlugins.SessionWritten(
              cacheRoot, s"the launcher's cache directory $cacheRoot, which --run-on-host commands write",
            ) +: written.map: cache =>
              ClaudePlugins.SessionWritten(cache, s"the --run-on-host cache $cache, which host commands write")
    val sessions = Option.when(os == Os.Mac):
      val root = RunOnHostSession.root(com.sun.security.auth.module.UnixSystem().getUid.toInt)
      ClaudePlugins.SessionWritten(root, s"the host commands' directory $root, which --run-on-host commands write")
    caches.map(_ ++ sessions)

  /** hostCommandWrites' refusal of `option`, which gives a `what`, when the run-on-host caches cannot be listed. */
  private[launcher] def unlistedCachesRefusal(option: String, what: String, reason: String): String =
    s"error: $option: no $what can be shown to lie outside the run-on-host caches: $reason, then launch again"

  /** The podman machine's answers that a launch reads beside `podman info` (requirePodman's `beside`). */
  private final case class LaunchReads(
    image: () => Run,
    proxyImage: () => Run,
    settledCheck: Option[() => Run],
    bpfChecks: Option[() => Run],
    fuseChecks: Option[(String, () => Run)],
  ):
    /** Waits for every read and drops its answer, a failure included. */
    def settle(): Unit =
      (Vector(image, proxyImage) ++ settledCheck ++ bpfChecks ++ fuseChecks.map(_._2)).foreach: await =>
        try await()
        catch case _: Exception => ()

  /**
   * Starts a launch's LaunchReads, each timed on its own.
   * - The check that finds the persistent volume settled (PersistentVolume.settledScript). A launch with
   *   `--proxy-image` runs the layout container instead, whose answer also refuses an image from before the layout.
   * - The BPF backend's capability probe (KoAgentBpf.checksScript): the launch reads the probe's answer before anything
   *   of the run exists.
   * - The FUSE backend's read-only checks: prepareKoAgentFs reads the checks' answer once the run's cleanup is armed.
   */
  private def startLaunchReads(
    settings: LaunchSettings,
    workspaceSettings: CommandLine.WorkspaceSettings,
    mountPath: String,
    persistentVolume: String,
    koAgentFsSourceId: Option[String],
    timings: LaunchTimings,
    os: Os,
  ): LaunchReads =
    val podman = unannouncedPodman
    def timedRead(what: String, name: String)(body: => Run): () => Run =
      val started = System.nanoTime()
      inBackground(name):
        try body
        finally timings.since(what, started)
    LaunchReads(
      timedRead("inspected the sandbox image", "sandbox image inspect")(inspectSandboxImage(settings.image, podman)),
      timedRead("inspected the proxy image", "proxy image inspect")(inspectProxyImage(settings.proxyImage, podman)),
      Option.when(!settings.proxyImageOverridden)(
        timedRead("checked whether the persistent volume is settled", "persistent volume check"):
          val script = PersistentVolume.settledScript(koAgentFsScriptPodman(podman, os), persistentVolume)
          run(koAgentFsScriptCommand(podman, os, script)*),
      ),
      Option.when(workspaceSettings.bpf)(timedRead("ran the BPF backend's probe", "ko-agent-bpf checks")(
        run(koAgentFsScriptCommand(podman, os, KoAgentBpf.checksScript(mountPath))*),
      )),
      koAgentFsSourceId.map: sourceId =>
        (sourceId, timedRead("ran the FUSE backend's checks", "ko-agent-fs checks")(
          koAgentFsChecks(podman, os, sourceId),
        )),
    )

  /** The images' checks, from the inspects that the launch started beside `podman info` (LaunchReads). */
  private def launchImages(
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    awaitImage: () => Run,
    awaitProxyImage: () => Run,
    os: Os,
  ): LaunchImages =
    import settings.{image, imageOverridden, workspaceRoot}
    import workspace.{mountPath, workspaceId}
    // -----------------------------------------------------------------------
    // Sandbox image
    // -----------------------------------------------------------------------
    //
    // The launch pulls no image implicitly, because image rollout is separate from running an agent.
    val imageInspected = awaitImage()
    if !imageInspected.ok then
      fail(
        imageInspectRefusal(podman, "sandbox image", image, imageInspected, missingImageStep(image, "--image",
          imageOverridden)),
      )
    val imageInspect = imageInspected.text
    // Every later run of the image uses this Id rather than `image`. A build or a retag can move the name after this
    // inspect, the version lock checks this Id, and the caches below are stamped with it. The launch uses the proxy
    // image's Id the same way.
    val imageId = imageInspect.linesIterator.nextOption().getOrElse("")
    val imageLabel = imageInspect.linesIterator.drop(1).nextOption().getOrElse("")
    val imageEnv = imageInspect.linesIterator.drop(2).mkString("\n")

    // The launch refuses a mount path at which the image has an entry, or which the sandbox user cannot reach, before
    // the FUSE backend's preparation, the networks and the TLS state, so a refusal writes nothing (mountPathRefusal has
    // the cases).
    //   - The probe is a run of the image, 0.2s on a macOS podman machine (2026-09-18). The probe's `absent` is
    //     therefore cached per image Id, and written once the workspace's cache directory exists below.
    //   - On a cache miss, the probe runs beside the sandbox image's version lock and the wait for the proxy image's
    //     inspect. The probe's refusals come between theirs.
    val mountPathAnswerFile = rulesetStateRoot(os).resolve(workspaceId).resolve("mount-path.answer")
    val cachedMountPath = cachedMountPathAnswer(mountPathAnswerFile, imageId, mountPath)
    val awaitMountPathProbe = cachedMountPath.fold(
      inBackground("mount path probe")(probeMountPath(podman, imageId, mountPath)),
    )(answer => () => answer)

    // A jar upgrade must never run silently against images that an earlier jar built. The launch checks before any
    // resource exists, and bundleMismatch has the refuse-versus-warn reasoning.
    bundleMismatch(image, bundledSourceId("ko-agent-sandbox"), imageLabel).foreach: mismatch =>
      if imageOverridden then warn(mismatch)
      else fail(s"error: $mismatch")

    import settings.{proxyImage, proxyImageOverridden}

    // The proxy side of the version lock above (proxyImageLock).
    val proxyInspected = awaitProxyImage()

    val mountPathProbe = awaitMountPathProbe()
    if !mountPathProbe.ok then
      fail(stepFailure(s"could not ask $image about $mountPath", mountPathProbe.err))
    mountPathRefusal(mountPathProbe.text, workspaceRoot, mountPath, imageOverridden).foreach(fail(_))

    if !proxyInspected.ok then
      val step =
        "The sandbox has no route to the Internet of its own: every connection goes through this\nproxy.\n" +
          missingImageStep(proxyImage, ProxyImageOption, proxyImageOverridden)
      fail(imageInspectRefusal(podman, "egress proxy image", proxyImage, proxyInspected, step))
    val proxyImageId = versionLockedProxyImageId(proxyImage, proxyImageOverridden, proxyInspected.text)
    LaunchImages(imageId, imageEnv, proxyImageId, mountPathAnswerFile, cachedMountPath, mountPathProbe)

  private def launchRules(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    images: LaunchImages,
    repositories: () => Vector[String],
    gitAnswers: () => Vector[HostGitConfig.Answer],
    os: Os,
  ): LaunchRules =
    import parsed.{command, egressProfile, workspaceMode}
    import settings.{boundaryDir, credentials, programRules, workspaceRoot, runOnHost}
    import workspace.{mountPath, workspaceId}
    import images.{cachedMountPath, imageId, mountPathAnswerFile, mountPathProbe, proxyImageId}
    // -----------------------------------------------------------------------
    // This workspace's boundary configuration
    // -----------------------------------------------------------------------
    //
    // The launch reads the workspace's egress/ here on the host, and hands the rules to the proxy at startup.
    // readRuleFiles has the forms, and SECURITY.md has the reason. The workspace mode itself keeps a session from
    // writing the next session's rules: the read-only mode's `ro` bind of the raw tree, or the live mode's backend,
    // which refuses writes under `.ko-agent-sandbox`.
    val ruleFiles = readRuleFiles(boundaryDir.resolve("egress")).fold(fail(_), identity)

    // The workspace files that a host program executes on an event (FileRules). The launch reads them as it reads the
    // egress rules, and resolves them to what the workspace policy and the Seatbelt profile enforce. The workspace
    // policy's guard adds to the rules at the FUSE backend's mount, or in the BPF backend's launch script. Under
    // --workspace=read-only with --run-on-host, where no daemon runs, `ko-agent-fs --resolve` adds to them.
    val workspaceFileRules = FileRules.readRuleFile(boundaryDir.resolve("file")).fold(fail(_), identity)
    val fileRuleLines = FileRules.resolve(workspaceFileRules.fold(Vector.empty[FileRules.Line])(_(1)))
    val fileRulesInForce = workspaceMode == "live" || runOnHost.nonEmpty
    val fileRulesText =
      FileRules.ruleFileText(
        fileRuleLines, FileRules.hostView(os, mountPath), FileRules.hostDrives(os), parsed.workspaceSettings.gitWrite,
      )
    val readOnlyFileRules = Option.when(workspaceMode == "read-only" && runOnHost.nonEmpty)(
      resolveFileRules(
        podman, os, mountPath, FileRules.withRepositories(fileRulesText, repositories(), gitAnswers()),
      ),
    )

    // The presets that the launch selects (EgressRules.launchPresets), and the one warning that the launcher
    // prints itself.
    val presets = launchPresets(parsed.presets, command.headOption, egressProfile).fold(fail(_), identity)
    if presets.isEmpty then noPresetLine(command.headOption.orElse(Some("bash")), egressProfile).foreach(warn)

    // The launch validates the rules before anything is created. Invalid rules would otherwise appear as "could not
    // determine the egress proxy's address" after the --rm proxy died, with the reason buried in the proxy's log.
    // - The launch caches the result like the CA bundle below, under the stamp below, and writes only a success.
    // - Enforcement never reads this cache. The proxy re-resolves the same variables at startup, so corruption can at
    //   worst misprint the banner, never widen what is enforced.
    val rulesetCacheDir = rulesetStateRoot(os).resolve(workspaceId)
    createPrivateDirectories(rulesetCacheDir)
    recordWorkspaceRoot(workspacesStateRoot(os), workspaceId, workspaceRoot)
    if cachedMountPath.isEmpty then cacheMountPathAnswer(mountPathAnswerFile, imageId, mountPath, mountPathProbe)

    val resolvedHostsFile = rulesetCacheDir.resolve("resolved.hosts")
    val resolvedWarningsFile = rulesetCacheDir.resolve("resolved.warnings")
    // The stamp covers everything that the dry run reads:
    // - the image;
    // - the selected options: the profile, and the preset variable's value as the proxy receives it, so no selection
    //   and a value that the proxy would refuse never share a stamp;
    // - the files, hashed into the stamp's one line because they are multi-part.
    // The stamp is the first line of each cached file rather than a file of its own, and a hit needs both files to
    // hold the stamp. Concurrent launches of one workspace under different session options write here without a lock,
    // and a stamp beside the content could end up describing the other launch's content (FileHelper.stampedEntry).
    val rulesetStamp =
      s"$proxyImageId $egressProfile ${presets.getOrElse("")} ${parsed.loginSelection.spelled} " +
        sha256Hex(ruleFiles.map((name, text) => s"$name: $text").mkString("\n"))

    // The launch caches the dry run's warnings beside the hosts, so every launch reports an idle denial or an
    // unreachable preset, not only the launch that missed the cache.
    // - stampedEntry gives back exactly what was cached, with the trailing newline removed, so a hit and a miss yield
    //   one string.
    val cachedRuleset =
      (stampedEntry(resolvedHostsFile, rulesetStamp).filter(_.nonEmpty),
        stampedEntry(resolvedWarningsFile, rulesetStamp))
    val (rulesetText, rulesetWarnings) =
      cachedRuleset match
        case (Some(hosts), Some(warnings)) => (hosts, warnings)
        case _ =>
          val resolved = resolvedRuleset(podman, proxyImageId, egressProfile, presets, ruleFiles, parsed.loginSelection)
          if !resolved.ok then
            fail(rulesetRefusal(resolved))
          val warnings = resolved.err.linesIterator.filter(_.startsWith("warning:")).mkString("\n")
          writeStamped(resolvedHostsFile, rulesetStamp, resolved.text)
          writeStamped(resolvedWarningsFile, rulesetStamp, warnings)
          (resolved.text, warnings)

    // The leaf's names, from the dry run (inspectedHostsOf). A ruleset change reissues the leaf (prepareRunFiles). An
    // empty list means no leaf and no inspection material.
    val inspectedHosts = inspectedHostsOf(rulesetText, settings.proxyImageOverridden).fold(fail(_), identity)
    // The launch builds the banner now, so a dry run whose result the banner cannot show fails the launch before its
    // proxy starts.
    val egressLine = egressBanner(
      rulesetText, settings.options.from("--egress", os),
      settings.options.presetsFrom(presets.toVector.flatMap(_.split(",")), os),
      presetsFromFile = settings.options.fileValues(PresetOption).toSet,
      profileFrom = settings.options.egressProfileSource,
      proxyImageOverridden = settings.proxyImageOverridden,
    ).fold(fail(_), identity)

    // Each binding needs a proxy that inspects the binding's host: the session's proxy, or a selected program's proxy,
    // which inspects every host of the program's rules (RunOnHostSandbox.credentialHosts).
    EgressCredentials.checkHosts(
      parsed.credentialBindings, inspectedHosts.toSet, tunnelHostsOf(rulesetText).toSet,
      programRules.map((program, hosts) => program.name -> RunOnHostSandbox.credentialHosts(program, hosts)).toMap,
      egressProfile,
    ).fold(fail(_), identity)
    checkCredentialCatalog(rulesetText, parsed.presetCredentials, settings.proxyImageOverridden).fold(fail(_), identity)
    checkLoginCatalog(rulesetText, settings.proxyImageOverridden).fold(fail(_), identity)
    def dryRunLogins(head: String) =
      dryRunLoginsOf(rulesetText, head, settings.proxyImageOverridden).fold(fail(_), identity)
    val reachableLogins = dryRunLogins(LoginCatalog.ReachableLineHead)
    val exchangingLogins = dryRunLogins(LoginCatalog.ExchangingLineHead)
    if parsed.acceptAnyLogin then nothingToAccept(parsed.loginSelection, exchangingLogins).foreach(fail(_))
    EgressCredentials.checkPresetHosts(
      parsed.presetCredentials, inspectedHosts.toSet, tunnelHostsOf(rulesetText).toSet, egressProfile,
      presets.toVector.flatMap(_.split(",")).toSet,
    ).fold(fail(_), identity)
    val sessionCredentials = EgressCredentials.bindingsFor(credentials, inspectedHosts.toSet)
    LaunchRules(
      ruleFiles, workspaceFileRules, fileRuleLines, fileRulesInForce, fileRulesText, readOnlyFileRules, presets,
      rulesetCacheDir, rulesetText, rulesetWarnings, inspectedHosts, reachableLogins, egressLine, sessionCredentials,
    )

  private def gitAccess(
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    images: LaunchImages,
    rules: LaunchRules,
    os: Os,
  ): GitAccess =
    import settings.workspaceRoot
    import workspace.{homeProtection, mainWorktree, mountPath, selinuxEnforcing}
    import images.imageId
    import rules.rulesetCacheDir
    val noGit = SandboxWorkspace.noGit(workspaceRoot, homeProtection, os)
    // A linked worktree's main gitdir, bound read-only where the container can follow the pointer there
    // (SandboxWorkspace.linkedGitdirBind) and can read the directory once bound:
    // - the image must have nothing at the target, which the workspace root's probe, asked again of this path, checks;
    // - on an SELinux-enforcing host, the directory must have a container-readable label, which the launcher never
    //   gives a workspace (SECURITY.md, "the workspace's SELinux labels");
    // - the repository must not set the extension that the image's git refuses
    //   (SandboxWorkspace.setsRelativeWorktrees).
    // The launch prints each refusal with the git warning, since the warning alone would read as a linked worktree that
    // this launcher does not recognize.
    val gitdirBind = noGit.collect { case NoGit.Gitdir(_, _, _) => () }
      .flatMap(_ => mainWorktree.flatMap(main => SandboxWorkspace.linkedGitdirBind(workspaceRoot, main, os)))
    val gitdirBindRefusal: Option[String] = gitdirBind.flatMap: bind =>
      if SandboxWorkspace.setsRelativeWorktrees(bind.source) then
        Some(
          "the repository sets extensions.relativeWorktrees, which the sandbox image's git does not know; " +
            "git there would refuse the repository",
        )
      else if selinuxEnforcing && !selinuxContainerReadable(bind.source) then
        Some(
          s"${pathInline(bind.source, os)} has no container-readable SELinux label; " +
            s"chcon -R -t container_file_t -l s0 ${pathInline(bind.source, os)} gives it one for the next launch",
        )
      else
        val probe = mountPathAnswer(podman, imageId, bind.target, rulesetCacheDir.resolve("gitdir-mount-path.answer"))
        Option.when(!probe.ok || probe.text.trim != "absent"):
          s"it cannot be mounted at ${bind.target} in the sandbox image"
    val mountedGitdir = gitdirBind.filter(_ => gitdirBindRefusal.isEmpty)
    val gitInstruction = mountedGitdir
      .map(SandboxWorkspace.readOnlyGitInstruction(_, mountPath))
      .orElse(noGit.map(SandboxWorkspace.noGitInstruction(_, mountPath)))
    GitAccess(noGit, mountedGitdir, gitdirBindRefusal, gitInstruction)

  /** Prepares this workspace's TLS state and agent instructions, this run's copies of what the containers mount, and
    * the proxy container, all under the workspace lock. Returns the sandbox container's file arguments. */
  private def prepareRunFiles(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    // The workspace settings in force, which differ from the parsed ones where the probe left a read-only session
    // without a policy (effectiveSettings).
    workspaceSettings: WorkspaceSettings,
    workspace: LaunchWorkspace,
    images: LaunchImages,
    rules: LaunchRules,
    names: RunNames,
    git: GitAccess,
    tlsDir: Path,
    runFiles: Path,
    logDir: Path,
    runLogs: Path,
    hostLogFile: Path,
    awaitNetworks: () => Unit,
    awaitVolume: () => Unit,
    os: Os,
  ): Vector[String] =
    import parsed.{egressProfile, workspaceMode}
    import settings.{image, runOnHost}
    import workspace.{claudePlugins, mountPath, persistentVolume, workspaceId, workspaceSlug, selinuxEnforcing}
    import images.{imageEnv, imageId, proxyImageId}
    import rules.{inspectedHosts, presets, ruleFiles, rulesetText, sessionCredentials}
    import names.{egressNetwork, proxyContainer, sandboxNetwork}
    import git.gitInstruction
    // -----------------------------------------------------------------------
    // This run's TLS inspection CA, and this run's mount sources
    // -----------------------------------------------------------------------
    //
    // Each run creates the CA that its sandbox trusts for TLS inspection, and never writes the CA's key: the key signs
    // this run's leaf in memory and ends with this JVM. The proxy gets only the leaf and the leaf's own key
    // (SECURITY.md, "Who holds the CA key", has the reasoning).
    //
    // The steps run under the workspace lock, because the caches below are check-then-act over shared files.
    // - The lock spans the checks through the per-run copies and the proxy's create, so what this run mounts is one
    //   launch's consistent set.
    // - The lock cannot span further, because podman resolves bind sources at container *start*, after the hold. The
    //   per-run copies protect the mounts once the lock is released.
    // - A launch that died while it wrote a cache left the cache's stamp empty, so the next launch rebuilds the cache
    //   (FileHelper.rewriteStampedCache).
    val imageBundleFile = tlsDir.resolve("image-ca-bundle.crt")
    val imageBundleStampFile = tlsDir.resolve("image-ca-bundle.stamp")

    withFileLock(tlsDir.resolve(".lock")):
      // Which of this workspace's runs still have a container, for every pruning decision that this launch makes.
      // - The launch lists the containers under the lock and in every state. A run's mount copies are created under
      //   this lock, and the run's proxy is created before the lock is released. A run whose mount copies another
      //   launch can see therefore has a container in that launch's listing, or died before creating one.
      // - The run's log directory is created under this lock too, unless the BPF backend's reconcile made it earlier
      //   (KoAgentBpf.logRemoved). Until that run's proxy exists, another launch keeps the directory only while it is
      //   among the newest (EgressRules.runLogDirsToPrune).
      // - A launcher that died between its create and start left a created container, which keeps the files until a
      //   reset removes it.
      // - A failed listing prunes nothing. Unknown liveness must not read as "no live runs" and delete a running
      //   session's files out from under it.
      // - A run is live while either of its containers exists. The proxy writes the run's logs, and so do the runner
      //   and the relay, which serve the sandbox container. The mount copies serve both containers. A run whose proxy
      //   crashed while its sandbox lives on must keep its files.
      // - The listing and the pruning run beside this run's files and the proxy's create, each a podman round trip
      //   (startPruningEndedRuns).
      val pruning = startPruningEndedRuns(
        workspaceId,
        () => listedNames(podman, "ps", "--all", "--format", "{{.Names}}"),
        logDir, tlsDir, Set(runLogs.getFileName.toString, runFiles.getFileName.toString),
      )

      // The lock outlives the pruning on every path (startPruningEndedRuns).
      val prepared = joiningAfter(pruning):
        createPrivateDirectories(runLogs)
        writePrivate(hostLogFile, "")
        LoginReports.recordVolume(runLogs, persistentVolume)

        // This run's directory comes first, because the copies below are written into it.
        createPrivateDirectories(runFiles)

        val ca =
          try InspectionCa.create(workspaceSlug)
          catch case ex: Exception => fail(s"error: could not create this run's inspection CA\n$ex\nReport this error.")
        val caCertFile = runFiles.resolve("ca.crt")
        writeReadable(caCertFile, ca.certificatePem)

        // A ruleset that inspects nothing gets no leaf.
        val leafFiles = Option.when(inspectedHosts.nonEmpty):
          val leafCertFile = runFiles.resolve("leaf.crt")
          val leafKeyFile = runFiles.resolve("leaf.key")
          try
            val leaf = X509Helper.issueLeaf(inspectedHosts, ca.certificate, ca.privateKey)
            writePrivate(leafKeyFile, leaf.privateKeyPem)
            writePrivate(leafCertFile, leaf.certificatePem)
          catch case ex: Exception =>
            fail(s"error: could not issue this run's inspection certificate\n$ex\nFix the error above, or report it.")
          (leafCertFile, leafKeyFile)

        // The sandbox's trust is the image's own CA bundle, plus this run's CA. The workstation's bundle is a different
        // set entirely. The launch re-reads the image's bundle when the image changes, and the stamp records the image
        // (imageId comes from the sandbox image's inspect).
        //
        val bundleStale =
          readIfPresent(imageBundleFile).forall(_.isEmpty) || firstLine(imageBundleStampFile) != imageId
        val imageBundlePath = "/etc/ssl/certs/ca-certificates.crt"
        if bundleStale then
          val imageFile = readImageFile(podman, imageId, imageBundlePath)
            .fold(failed => fail(stepFailure(s"reading the CA bundle out of $image failed", failed)), identity)
          val imageBundle = imageFile.filter(_.nonEmpty)
            .getOrElse:
              val why =
                if imageFile.isEmpty then s"no readable file at $imageBundlePath" else s"$imageBundlePath is empty"
              val step =
                if settings.imageOverridden then
                  s"Use an image with a CA bundle at $imageBundlePath, or drop --image to run the image this " +
                    "launcher builds."
                else "Rebuild it with --build."
              fail(s"error: could not read the CA bundle out of $image\n$why\n$step")
          rewriteStampedCache(imageBundleStampFile, imageId):
            writeReadable(imageBundleFile, String(imageBundle, StandardCharsets.US_ASCII).stripLineEnd + "\n")
        val bundleFile = runFiles.resolve("sandbox-ca-bundle.crt")
        writeReadable(bundleFile, Files.readString(imageBundleFile) + ca.certificatePem)

        // The JVM reads a `cacerts` keystore and no proxy variable, so the bundle above and the HTTPS_PROXY family do
        // not affect the JVM. JdkTrust.scala handles the JVM's trust and proxy, and an empty answer means that the
        // image ships no JDK.
        val jdkFileMounts =
          jdkMounts(podman, imageId, imageEnv, tlsDir, runFiles, ca.certificate, EgressProxyHost, EgressProxyPort)

        // The session's instructions point to the ruleset environment variable rather than embed the host list in
        // every prompt. The image's entrypoint writes the file that every installed agent's instruction file links to:
        // the image's own text, then this section (ko-sandbox-entrypoint).
        // - The section begins with one empty line, which separates it from the image's text.
        val sessionDocFile = runFiles.resolve("agents-session.md")
        val lockedHosts = CredentialCatalog.lockedHostsOf(rulesetText)
        val allowedLogins = parsed.loginSelection.allowed(LoginCatalog.Image).map(_(0))
          .filter(_.apiHosts.exists(form => lockedHosts(form.host)))
        val brokeredLogins = parsed.loginSelection.brokered(LoginCatalog.Image).logins
        writeReadable(
          sessionDocFile,
          appendedSection(
            mountPath, workspaceMode, rulesetText, runOnHost, os == Os.Mac && !parsed.acceptAnyLogin, gitInstruction,
            settings.credentials.filter(_.entry.isEmpty).map(_.binding),
            presets = settings.credentials.flatMap(_.entry).distinct,
            locked =
              EgressCredentials.lockedHostsOf(settings.credentials, lockedHosts, brokeredLogins),
            allowed = allowedLogins,
            backend = workspaceSettings.backend,
            unixSocket = workspaceSettings.unixSocket,
            gitWrite = workspaceSettings.gitWrite,
            windowsShare = os == Os.Windows,
            acceptAnyLogin = parsed.acceptAnyLogin,
          ).stripPrefix("\n"),
        )

        // The container's own `.git` pointer, where the host's pointer has a path that does not exist in the container
        // (SandboxWorkspace.GitdirBind). podman mounts it after the workspace, since it orders mounts by the depth of
        // their destination (`sortMounts`, libpod/util.go).
        val gitPointerArgs = git.mountedGitdir.flatMap(_.pointer).toVector.map: pointer =>
          val pointerFile = runFiles.resolve("git-pointer")
          writeReadable(pointerFile, s"gitdir: $pointer\n")
          fileBind(pointerFile, s"$mountPath/.git", "ro", selinuxEnforcing)

        // This run's copies, made while the lock still holds, so no concurrent launch's rewrite can happen between a
        // staleness check above and a copy below.
        // - A file that this run wrote into its own directory is mounted where it is.
        // - A copy keeps its source's mode: the leaf key stays owner-only, and the run directory itself allows only
        //   this user.
        def carried(source: Path): Path =
          if source.startsWith(runFiles) then source
          else
            val target = runFiles.resolve(source.getFileName)
            Files.copy(
              source, target,
              StandardCopyOption.COPY_ATTRIBUTES, StandardCopyOption.REPLACE_EXISTING,
            )
            target

        // The proxy gets the leaf and its key only.
        // - The CA key is never written.
        // - A ruleset that inspects nothing gets no material, because the proxy refuses material that it has nothing to
        //   inspect with.
        // - --userns makes an owner-only key readable as uid 65532. Without --userns, the key would have to be
        //   world-readable on the host. The userns flag itself stays on the create call, because the proxy writes its
        //   owner-only log file through the same mapping.
        val proxyTls = proxyTlsArgs(
          leafFiles.fold(ProxyTlsMaterial.Uninspected)(ProxyTlsMaterial.Leaf(_, _)),
          selinuxEnforcing,
        )

        // The host plugins' marketplace manifest and managed drop-in are this run's own files (ClaudePlugins.scala has
        // the layout). The plugin directories are bound where they are.
        val marketplaceRoot = runFiles.resolve(ClaudePlugins.RunFilesDirectory)
        val pluginDropIn = runFiles.resolve(ClaudePlugins.DropInFile)
        ClaudePlugins.writeRunFiles(marketplaceRoot, pluginDropIn, claudePlugins)

        val preparedSandboxFiles = sandboxFileArgs(
          carried(bundleFile), carried(caCertFile),
          jdkFileMounts.map((file, at) => (carried(file), at)), carried(sessionDocFile),
          selinuxEnforcing,
        )
          ++ ClaudePlugins.mountArgs(marketplaceRoot, pluginDropIn, claudePlugins, selinuxEnforcing)
          ++ gitPointerArgs
          // The JDK files' settings again, as `-D` options, for the JVMs that read no file (JdkTrust.scala).
          ++ javaHomeOf(imageEnv).map(home =>
            s"--env=KO_AGENT_SANDBOX_JAVA_OPTS=${jdkJavaOpts(home, EgressProxyHost, EgressProxyPort)}"
          ).toVector

        // -----------------------------------------------------------------------
        // Proxy container
        // -----------------------------------------------------------------------
        //
        // A session keeps the ruleset that it started with, and the next launch re-reads the rules.
        // - The proxy is --rm, so a proxy whose process exits removes itself.
        // - The audit-log bind and the persistent volume's `store` are the proxy's only writable paths, because the
        //   native executable needs no scratch filesystem.
        // - The launch creates the proxy here, still under the lock. No sweep that lists under the lock (the top of
        //   this block) then sees this run's files above without a container of the run. A launch that dies before this
        //   create leaves files without a container, and that sweep exists for those files.
        // - The launch starts the proxy once the lock is released.
        // - Of the persistent volume, the proxy mounts only `store`, whether or not it keeps a placeholder there, so no
        //   `podman volume rm` removes the volume while the launch waits at its start prompt.
        // - The proxy joins the egress network before the internal one, so that `forwarding` stays 0 on the internal
        //   network's bridge. netavark 2 sets the networks up in the order of the options.
        //   - netavark keeps other networks out of an internal one by setting `forwarding` to 0 on its bridge. For a
        //     network that is not internal, such as the egress network, netavark turns on the global setting. When the
        //     global setting changes from 0 to 1, Linux sets `forwarding` to 1 on every bridge that exists
        //     (https://github.com/containers/netavark/issues/1543).
        //   - If the proxy joined the internal network first, a container on a network that is not internal could reach
        //     the proxy of the first session in a fresh rootless network namespace (doc/evidence/run-on-host.md,
        //     "Builds through a session's published proxy").
        awaitNetworks()
        awaitVolume()
        val proxyCreated = run(
          Vector(
            podman, "create",
            s"--name=$proxyContainer",
            "--rm",
            "--pull=never",
            "--init",
            s"--network=$egressNetwork",
            s"--network=$sandboxNetwork",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--read-only",
            "--read-only-tmpfs=false", // Do not add writable tmpfs mounts to the read-only root.
          ) ++
            // memoryArguments says why the equal limits disable podman's default swap allowance.
            memoryArguments(Some(ProxyMemoryLimit), None, None) ++ Vector(
              "--pids-limit=512",
              "--http-proxy=false",
              UidGidMapping,
              PersistentVolume.LabelArgument,
            ) ++ PersistentVolume.storeArguments(persistentVolume)
            ++ rulesetEnvArgs(egressProfile, presets, ruleFiles) ++ loginEnvArgs(parsed.loginSelection)
            ++ upstreamProxyArgs(env) ++ proxyCredentialArgs(sessionCredentials, parsed.acceptAnyLogin)
            ++ proxyTls ++ proxyLogArgs(hostLogFile, selinuxEnforcing) ++ Vector(proxyImageId)*
        )
        if !proxyCreated.ok then
          fail(stepFailure("could not create the egress proxy container", proxyCreated.err))

        preparedSandboxFiles
      pruning().foreach(System.err.println)
      prepared

  /**
   * The warning for a host git older than 2.34, whose `git bisect` is a shell script that runs `eval` over
   * `.git/BISECT_NAMES`. The workspace policy lets a session write that file, since git 2.34 and later read the file
   * as data (`ko-agent-fs/policy/src/policy.rs`, `classify_within_gitdir`).
   * - The warning applies to every launch with `git-write`. Its session writes the gitdir of any repository below
   *   the root, whether or not the root's own git works.
   */
  def oldGitBisectWarning(versionLine: Option[String]): Option[String] =
    versionLine.flatMap: line =>
      raw"git version (\d+)\.(\d+)".r
        .findFirstMatchIn(line)
        .map(found => (found.group(1).toInt, found.group(2).toInt))
        .collect:
          case (major, minor) if major < 2 || (major == 2 && minor < 34) =>
            s"host git $major.$minor is older than 2.34: its `git bisect` evaluates .git/BISECT_NAMES as " +
              "shell code, a file a session may write. Do not run git bisect on the host in this workspace, " +
              "or upgrade git."

  /** The warning for `git-write` in a linked worktree, whose main gitdir is mounted read-only. */
  val gitWriteElsewhereWarning: String =
    s"${CommandLine.GitWriteValue} has no effect on this directory's own repository, whose Git directory lies " +
      "outside the workspace. For git commands that write in a session, launch from the main worktree."

  /** The launch's warning about git in the session, if any, with whether its whole line is colored (HostCommands,
    * "Emphasis").
    * - A linked worktree whose main gitdir is mounted gets no warning without `git-write`: git is then read-only in
    *   every launch.
    * - With `git-write`, the user chose what a linked worktree does not give, and a launch elsewhere gives it.
    * - Where git does not work at all, noGitWarning covers `git-write` too, and names the directory to launch from, if
    *   there is one. gitWriteElsewhereWarning would name a wrong one for a submodule, whose git works from its
    *   superproject. */
  def gitWarning(
    mountedGitdir: Option[GitdirBind], noGit: Option[NoGit], gitWrite: Boolean, os: Os,
  ): Option[(String, Boolean)] =
    mountedGitdir match
      case Some(_) => Option.when(gitWrite)(gitWriteElsewhereWarning -> true)
      case None    => noGit.map(cause => noGitWarning(cause, os) -> cause.launchFrom.isDefined)

  private def printLaunchLines(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    rules: LaunchRules,
    mount: LaunchMount,
    git: GitAccess,
    shownRules: Option[FileRules.Resolved],
    cacheOverlays: Vector[CacheOverlay.Resolved],
    transportLine: Option[String],
    startupLines: OptionsFile.StartupLines,
    os: Os,
  ): Unit =
    import settings.{awsCredential, credentials}
    import rules.{
      egressLine, fileRulesInForce, inspectedHosts, reachableLogins, workspaceFileRules, ruleFiles, rulesetText,
      rulesetWarnings,
    }
    import mount.{joinedRules, sessionRuleLines}
    import git.{gitdirBindRefusal, mountedGitdir, noGit}
    // Every launch prints the egress profile with its relevant state, as the workspace line prints the workspace mode.
    // - First come the dry run's counts, which are the proxy's own answers to exactly what is enforced.
    // - Then come the lines of the egress rule file, each once (HostCommands.ruleFileReport), so rules that arrived
    //   with the repository never take effect unseen.
    // - Each line tints what the user chose. A line that states a boundary weaker than the default tints its grant
    //   instead (HostCommands.weakened).
    val options = settings.options
    // The git warning qualifies the workspace line's mode: the mount is sound, and git either is not there, or
    // cannot write the main worktree's gitdir although the mode says `git-write`. Where git is not there, the warning
    // applies to every mode, since what git needs is absent from the container under each mode.
    gitWarning(mountedGitdir, noGit, parsed.workspaceSettings.gitWrite, os).foreach: (warning, toFix) =>
      if toFix then warnToFix(warning) else warn(warning)
    gitdirBindRefusal.foreach: reason =>
      System.err.println(s"note: the main worktree's gitdir is not mounted; $reason")
    if parsed.workspaceSettings.gitWrite then oldGitBisectWarning(HostGitConfig.hostGit.map(_.version)).foreach(warn)
    joinedRules match
      case Some(running) =>
        warn(joinWarning(running))
        FileRules.runningLaunchLines(sessionRuleLines).foreach(System.err.println)
      case None => if fileRulesInForce then FileRules.launchLines(workspaceFileRules).foreach(System.err.println)
    shownRules.map(FileRules.guardLines(_)).getOrElse(Vector.empty).foreach(System.err.println)
    startupLines.println(egressLine)
    EgressRules.launchLines(ruleFiles, rulesetText).foreach(System.err.println)
    // The transport, when this launch passed HTTPS_PROXY. The line is the proxy's own line, from the proxy's own parse,
    // so what is on the screen is what is used, never a launcher-side reading of the variable.
    transportLine.foreach: transport =>
      System.err.println(transport.replace("upstream proxy", chosen("upstream proxy")))
    if rulesetWarnings.nonEmpty then System.err.println(emphasized(rulesetWarnings))
    if inspectedHosts.isEmpty then
      System.err.println("egress tls inspection: this ruleset inspects no hosts; no leaf issued")
    // The line prints only names, because a value may be a secret. Without this line, the user could not tell a
    // variable of `--env` from the image's own variables.
    if parsed.env.nonEmpty then
      val fromFile = options.fileValues("--env").toSet
      val source = options.from("--env", os)
      startupLines.println(envLine(parsed.env.map(_.name), fromFile, source))
    awsCredential.foreach: resolved =>
      val source = options.from(AwsCredential.OptionName, os)
      startupLines.println(AwsCredential.bannerLine(resolved, Instant.now(), fromFile = source.nonEmpty) + source)
    // The line is tinted as a loosening. The plugins are code that runs in the session without a tool call, chosen on
    // the host, which the image's allowManagedHooksOnly otherwise keeps out (SECURITY.md).
    // - A plugin counts as the file's when the file names the plugin's directory.
    // - The command line supplies a directory that both sources spell alike (CommandLine.merge).
    // - A directory spelled otherwise is a second plugin of that name, which ClaudePlugins.resolve refuses.
    if workspace.claudePlugins.nonEmpty then
      val fromFile =
        options.fileValues(ClaudePlugins.OptionName).flatMap(spelled => realPath(Path.of(spelled))).toSet
      val source = options.from(ClaudePlugins.OptionName, os)
      val sourceOf = (plugin: ClaudePlugins.Plugin) => if fromFile(plugin.directory) then source else ""
      startupLines.println(ClaudePlugins.bannerLine(workspace.claudePlugins, sourceOf))
    val loginsFromFile = options.fileValues(LoginSelection.OptionName).map(_.takeWhile(_ != ':')).toSet
    val loginSource = (login: String) =>
      if loginsFromFile(login) then options.from(LoginSelection.OptionName, os) else ""
    LoginCatalog.Image.logins.map(_.name).filterNot(parsed.loginSelection.brokers).foreach: login =>
      startupLines.println(unbrokeredLoginLine(login, loginSource(login)))
    val (report, note) = if reachableLogins.isEmpty then (None, None) else reportedLogins(workspace, os)
    note.foreach(System.err.println)
    if parsed.acceptAnyLogin then System.err.println(AnyLoginLine)
    LoginReports.bannerLines(
      report, parsed.loginSelection, reachableLogins, loginsFromFile,
      options.fileName(os).getOrElse(""),
    ).foreach(startupLines.println)
    if !parsed.acceptAnyLogin then
      reachableLogins
        .filter(login => parsed.loginSelection.brokers(login.name))
        .filter(agentNeedsLogin(_, parsed.command.headOption, credentials.map(_.binding.host).toSet))
        .flatMap: login =>
          agentLoginWarning(
            login, parsed.loginSelection.accounts.getOrElse(login.name, Vector.empty),
            report.flatMap(_.logins.get(login.name)),
          )
        .foreach(warn)
    if credentials.nonEmpty then
      val fromFile = options.fileValues("--egress-cred").toSet
      val presetsFromFile = options.fileValues(EgressCredentials.PresetCredentialOption).toSet
      val source = options.from("--egress-cred", os)
      val presetSource = options.from(EgressCredentials.PresetCredentialOption, os)
      val sourceOf = (credential: BrokeredCredential) =>
        credential.entry match
          case Some(entry) => if presetsFromFile(entry.spelled) then presetSource else ""
          case None        => if fromFile(credential.binding.spelled) then source else ""
      EgressCredentials.bannerLines(credentials, sourceOf, locked = CredentialCatalog.lockedHostsOf(rulesetText))
        .foreach(startupLines.println)
      System.err.println(s"note: ${EgressCredentials.SubstitutionNote}")
    // The line is tinted as a loosening: the session reads a host directory outside the workspace.
    cacheOverlays.foreach: overlay =>
      val fromFile = options.fileValues(CacheOverlay.OptionName).exists(_.takeWhile(_ != ':') == overlay.kind.name)
      val source = if fromFile then options.from(CacheOverlay.OptionName, os) else ""
      startupLines.println(CacheOverlay.line(overlay, source, os))

  /** The latest report of the volume's logins, for the banner: the saved one, or one that this workspace's earlier runs
    * on the volume logged since. When a report cannot be read or saved, the result has a note instead of a report. */
  private def reportedLogins(
    workspace: LaunchWorkspace,
    os: Os,
  ): (Option[agentsandbox.egress.LoginReport], Option[String]) =
    val volume = workspace.persistentVolume
    LoginReports.readReport:
      // A report from before the volume's creation belongs to an earlier volume of its name (LoginReports.current).
      val createdAt = LoginReports.volumeCreatedAt(podman, volume)
      val saved = LoginReports.current(LoginReports.saved(stateRoot(os), volume), createdAt)
      val fromRuns = LoginReports.current(
        LoginReports.latestOfRuns(logStateRoot(os).resolve(workspace.workspaceId), volume),
        createdAt,
      )
      fromRuns.foreach: report =>
        LoginReports.save(stateRoot(os), volume, report, () => LoginReports.volumeCreatedAt(podman, volume))
      (saved ++ fromRuns).maxByOption(_.at)

  /** The sandbox container's `podman create`: the options, then the image and the command. The split lets the start
    * add the options that are known only once the backend's steps ran (KoAgentBpf).
    * - `sbtVolumes` are the container paths of the sbt builds' volumes. Where `commandLineLimit` caps the command
    *   line, `withOptions` keeps the volumes that fit the complete command (SbtBuildVolumes.fitting). */
  final case class CreateCommand(
    options: Vector[String],
    imageAndCommand: Vector[String],
    sbtVolumes: Vector[String] = Vector.empty,
    commandLineLimit: Option[Int] = None,
  ):
    def withOptions(more: Vector[String]): Vector[String] =
      options ++ more ++ SbtBuildVolumes.arguments(fittingVolumes(more)) ++ imageAndCommand

    def fittingVolumes(more: Vector[String]): Vector[String] =
      SbtBuildVolumes.fitting(options ++ more ++ imageAndCommand, sbtVolumes, commandLineLimit)

    /** The launch's warning when the command line leaves volumes out, naming each. */
    def leftOutWarning(more: Vector[String]): Option[String] =
      val leftOut = sbtVolumes.drop(fittingVolumes(more).size)
      Option.when(leftOut.nonEmpty):
        val heading = s"the podman command line has no room for these ${leftOut.size} sbt builds' project/target " +
          s"volumes (${RepositoryDocument.at("doc/limitations.md")}, \"sbt in a build made during a session\"):"
        (heading +: leftOut.map(path => s"  $path")).mkString("\n")

  /** The sandbox container's `podman create`. The method prints each loosening that the command contains. */
  private def sandboxCreateCommand(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    images: LaunchImages,
    rules: LaunchRules,
    names: RunNames,
    mount: LaunchMount,
    git: GitAccess,
    cacheOverlays: Vector[CacheOverlay.Resolved],
    sandboxFiles: Vector[String],
    machineMemory: Option[Long],
    startupLines: OptionsFile.StartupLines,
    os: Os,
  ): CreateCommand =
    import parsed.{command, workspaceMode}
    import settings.{
      awsCredential, clipboard, credentials, forwardedEnv, mic, nesting, programRules, workspaceRoot, runOnHost,
      sessionStartMode,
    }
    import workspace.{mountPath, persistentVolume}
    import images.imageId
    import rules.{fileRulesInForce, rulesetText}
    import names.{sandboxContainer, sandboxNetwork}
    import mount.{bpf, fuseWorkspace, sessionRuleLines}
    import git.mountedGitdir
    // -----------------------------------------------------------------------
    // How the sandbox reaches it
    // -----------------------------------------------------------------------
    //
    // --dns=none: proxied programs CONNECT by name and never resolve. The effective no-external-DNS property comes from
    // the internal network.
    // - --dns=none is defence in depth, not a fix for a known hole. SECURITY.md has the measurement. Do not remove the
    //   flag in the belief that it closes a hole.
    // - The launch adds --add-host once the proxy is ready, just before the create (createUnderLaunchLock).
    // - proxyVariables has the variables.
    val egressProxyUrl = s"http://$EgressProxyHost:$EgressProxyPort"

    val egressArgs = Vector(
      s"--network=$sandboxNetwork",
      "--dns=none",
    ) ++ proxyVariables(egressProxyUrl).map((name, value) => s"--env=$name=$value") ++ Vector(

      // Keep the proxy's resolved rules available on demand.
      // - Metadata about the workspace's rule file is printed only on the terminal. The agent needs the grants actually
      //   in force (rulesetLinesOf).
      // - Revealing the rules grants no access. An agent could discover the rules by probing, slowly and noisily, and
      //   mistake refusals for a broken environment in the meantime.
      s"--env=KO_AGENT_SANDBOX_EGRESS_RULESET=${rulesetLinesOf(rulesetText)}",

      // The entrypoint holds its memory and disk warning on screen under the same setting as confirmStart, for the same
      // reason: the TUI clears the warning otherwise.
      s"--env=$SessionStartVariable=$sessionStartMode",
      s"--env=$ColorVariable=${if colorStderr then "1" else ""}",
    ) ++ sandboxFiles

    // The rule lines that limit the session's writes, for the agent to consult on a refusal. What the workspace
    // policy's guard adds comes later, at the FUSE backend's mount or in the BPF backend's launch script, and is not
    // among these lines.
    val fileRuleArgs = Option.when(fileRulesInForce)(
      s"--env=KO_AGENT_SANDBOX_FILE_RULES=${sessionRuleLines.map(_.text).mkString("\n")}",
    ).toVector

    // The settings are the mount's, which the container's label also records, never the parsed ones.
    val sessionFacts =
      sessionFactArguments(
        Option.when(!parsed.acceptAnyLogin)(mount.settings), mountedGitdir.nonEmpty, git.noGit.nonEmpty,
        credentials.map(_.binding), os,
      )

    // The launch prints the nesting line in every session to which a nesting loosening applies, because a weaker
    // boundary must never apply silently.
    if nesting != "none" then startupLines.println(nestingLine(nesting, settings.options.from("--nesting", os)))
    val nestedArgs = nestingArguments(nesting, stateRoot(os))

    // The clipboard line prints for the same reason.
    // - The launch sets WAYLAND_DISPLAY, because Claude Code and Copilot copy through wl-copy only when they see a
    //   display. Otherwise they copy through OSC 52, which Terminal.app ignores.
    // - The value names the shim, so nothing mistakes the value for a compositor.
    val clipboardArgs = clipboard match
      case "off" => Vector.empty
      case mode =>
        startupLines.println(clipboardLine(mode, os, settings.options.from("--clipboard", os)))
        Vector(s"--env=$ClipboardVariable=$mode") ++
          (if mode == "bidirectional" then Vector("--env=WAYLAND_DISPLAY=ko-sandbox-clipboard") else Vector.empty)

    // The microphone line prints for the same reason. The entrypoint starts the daemon that these variables configure.
    val micArgs =
      if mic.isEmpty then Vector.empty
      else
        startupLines.println(micLine(settings.options.from(AudioOption, os)))
        MicRelay.sandboxEnvironment().map((name, value) => s"--env=$name=$value")

    // The run-on-host lines print for the same reason: host-native execution is authority that a container session does
    // not otherwise have. SECURITY.md, "Run on host", describes the limits of that authority.
    val runOnHostArgs =
      if runOnHost.isEmpty then Vector.empty
      else
        runOnHostLines(runOnHost, workspaceMode, settings.options.from("--run-on-host", os))
          .foreach(startupLines.println)
        runOnHostTerminalClientLines(RunOnHostSandbox.rootTerminalClients(runOnHost, workspaceRoot))
          .foreach(System.err.println)
        runOnHostWideningLines(programRules.map((program, hosts) => program.name -> hosts)).foreach(System.err.println)
        Vector(s"--env=${RunOnHostChannel.RunOnHostVariable}=${runOnHost.mkString(",")}")

    // -----------------------------------------------------------------------
    // Workspace bind mount
    // -----------------------------------------------------------------------
    //
    // Under the bpf backend, a live session binds the raw tree writable. The policy attached to the container's cgroup
    // enforces the protections that the FUSE backend enforces elsewhere (KoAgentBpf). No launch binds the tree this way
    // without the policy attached and verified (startSandbox's order).
    val workspaceVolume =
      if parsed.acceptAnyLogin then Vector.empty
      else if bpf.isDefined && workspaceMode == "live" then Vector("--volume", s"$workspaceRoot:$mountPath:rw")
      else Vector("--volume", workspaceBind(fuseWorkspace.map(_.mountpoint), workspaceRoot, mountPath))

    // -----------------------------------------------------------------------
    // Memory limit
    // -----------------------------------------------------------------------
    //
    // The Coursier OOM in container/debian-coursier/Containerfile demonstrates why memoryLimit
    // leaves memory for podman and the kernel, which every session needs responsive. For diagnosis, see
    // "The whole podman machine degrades" in ko-agent-fs/fuse/doc/troubleshooting.md.
    val explicitMemory = parsed.memory.map(_.trim).filter(_.nonEmpty)
    val availableMemory = hostMemoryAvailable(os, readIfPresent(Paths.get("/proc/meminfo")).getOrElse(""))
    if machineMemory.isEmpty && explicitMemory.isEmpty then
      val memoryOwner = if os == Os.Linux then "host" else "podman machine"
      warn(s"podman info reports no $memoryOwner memory; the sandbox runs without a memory limit")
    val memoryArgs = memoryArguments(explicitMemory, machineMemory, availableMemory)

    // -----------------------------------------------------------------------
    // The sandbox container: create, arm the reaper, then attach
    // -----------------------------------------------------------------------
    //
    // The launch runs create and then start --attach rather than one `podman run`, so the reaper's `podman wait` has a
    // container to bind to before anything watches the container. A launcher killed between the two leaves a
    // never-started stray. The reaper removes the stray after a bounded wait, and the resets sweep the rest.
    val options = Vector(
      podman, "create",

      // What the reaper waits on. The container is --rm, so a session normally leaves nothing behind with this name.
      s"--name=$sandboxContainer",
      "--rm",
      "-it",

      "--pull=never",
      "--init",

      // Map the invoking rootless podman user to our fixed non-root user, so files created in the workspace remain
      // owned by the host user.
      UidGidMapping,
      s"--user=$ContainerUid:$ContainerGid",

      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",

      // /tmp and /var/tmp stay writable through podman's --read-only-tmpfs default, which is the writability that
      // AGENTS-SANDBOX.md promises the agents.
      "--read-only",

      // The limit defends against accidental or hostile fork bombs. Raise the limit if a particular parallel build
      // genuinely needs more.
      "--pids-limit=2048",

      // Do not inherit the host's proxy variables, because egressArgs passes the sandbox's own explicitly.
      "--http-proxy=false",
    ) ++ nestedArgs ++ clipboardArgs ++ micArgs ++ runOnHostArgs ++ egressArgs ++ fileRuleArgs ++ sessionFacts
      ++ Vector(

      // The host's zone, because the JVM resolves the zone on every platform that the launcher runs on. The image
      // ships tzdata, and nothing else sets a zone. Without this variable, a commit made in the sandbox has the offset
      // +0000, and the agent's date changes at the wrong hour.
      s"--env=TZ=${posixTz(ZoneId.systemDefault())}",
    ) ++ forwardedEnv ++ awsCredential.toVector.flatMap(_.names.map(name => s"--env=$name"))
      // A preset credential's placeholder comes once the proxy reports it (createUnderLaunchLock's proxyArguments).
      ++ placeholderArgs(credentials.filter(_.entry.isEmpty))
      // The deliberate host exposure. What the agent writes here is untrusted input to host programs (SECURITY.md, "The
      // workspace").
      ++ workspaceVolume
      ++ mountedGitdir.toVector.flatMap(bind => Vector("--volume", s"${bind.source}:${bind.target}:ro")) ++ Vector(

      // The home volume is anonymous and removed on exit, so caches work without becoming cross-session attack state.
      "--mount", s"type=volume,dst=$ContainerHome",
    ) ++ cacheOverlays.map(_.volumeArg) ++ Vector(

      // This volume persists auth and config: ~/.claude, ~/.config/anthropic, ~/.codex, ~/.gemini, ~/.kiro,
      // ~/.copilot, ~/.local/share/kiro-cli and opencode's XDG directories are symlinks into it. The volume is
      // podman-owned storage, not a bind mount into the host HOME. The sandbox mounts only the volume's `home`, and
      // never the egress proxy's `store` beside it (PersistentVolume).
      "--mount", PersistentVolume.homeMount(persistentVolume, ContainerHome),
      PersistentVolume.LabelArgument,

      // Chromium treats podman's 64 MB /dev/shm default as fatal, and agy's browser automation needs more. The size is
      // not a host RAM reservation.
      "--shm-size=512m",
    ) ++ memoryArgs ++ Vector("--workdir", if parsed.acceptAnyLogin then ContainerHome else mountPath)
    CreateCommand(options, imageId +: command.toVector)

  /**
   * The backend's steps, then the settings that every sandbox container carries as labels (KoAgentBpf.labelArguments),
   * and the comparison with the live sessions.
   * - The comparison runs under the launch lock, from the listing until this run's container exists. The backend and
   *   the socket setting must equal those of every live session that shares the volume or a raw mount
   *   (ko-agent-fs/bpf/doc/architecture.md, "The hooks", `file_receive`).
   * - `prepare` runs the backend's steps 1 to 3 where the backend serves this run, under the lock too. Another
   *   launcher's reconcile treats a session with pins and no container as an orphan
   *   (ko-agent-fs/bpf/doc/architecture.md, "Lifecycle", step 7).
   * - `identities` gives each path's identity in the podman machine, as the labels record it.
   * - `sbtVolumeMounts` creates the sbt builds' mount points after `prepare`, given the guard's additions that the
   *   backend's steps resolved (SbtBuildVolumes.prepare).
   * - On native Linux no backend but the FUSE backend runs, so no identity is read, and no live session is compared.
   * - The listing runs beside `prepare` (liveSessions), and the launch reads it after `prepare`, so a failed backend
   *   step still refuses first.
   * - `proxyArguments` waits for the proxy's start, which therefore runs beside the listing and `prepare`. The
   *   start's podman calls have a bound (startProxyContainer), so the wait holds the launch lock for a bounded time.
   *   Every measured launch with a start prompt finished the start before Enter (doc/design.md, "What may move across
   *   the start prompt").
   */
  private def createUnderLaunchLock(
    createCommand: CreateCommand,
    sbtVolumeMounts: FileRules.Resolved => Vector[String],
    proxyArguments: () => Vector[String],
    settings: CommandLine.WorkspaceSettings,
    nesting: String,
    persistentVolume: String,
    mountPaths: Vector[String],
    settingsFixed: Boolean,
    prepare: () => Option[KoAgentBpf.Launched],
    identities: Option[KoAgentBpf.Launched] => Vector[String] => Map[String, String],
    environment: Map[String, String],
    timings: LaunchTimings,
    os: Os,
  ): (Option[KoAgentBpf.Launched], HostCommands.Run) =
    def bpfOptions(launched: Option[KoAgentBpf.Launched]): Vector[String] =
      launched.toVector.flatMap: done =>
        Vector(s"--cgroup-parent=${done.parent}", "--restart=no", s"--label=${KoAgentBpf.CgroupLabel}=${done.cgroup}")
    if os == Os.Linux then
      val command = createCommand.copy(sbtVolumes = sbtVolumeMounts(FileRules.Resolved.Empty))
      val options = KoAgentBpf.labelArguments(settings, persistentVolume, Vector.empty, None) ++ proxyArguments()
      command.leftOutWarning(options).foreach(warn)
      val created = timings.timed("created the container"):
        runWithEnvironment(environment, command.withOptions(options)*)
      return (None, created)
    val asked = System.nanoTime()
    withFileLock(KoAgentBpf.launchLockFile(stateRoot(os))):
      timings.since("waited for the launch lock", asked)
      val listing = inBackground("live sessions listing")(liveSessions(podman, timings))
      val launched = prepare()
      val live = timings.timed("waited for the live sessions' listing")(listing()).fold(fail(_), identity)
      val paths = (mountPaths ++ live.flatMap(_.mounts.map(_.path))).distinct
      val known = timings.timed("read the mounts' identities")(identities(launched)(paths))
      val mine = mountPaths.map: path =>
        val identity = known.getOrElse(
          path,
          fail(s"error: the podman machine gave no identity for $path; launch again, and report this if it recurs"),
        )
        if identity == KoAgentBpf.IdentityGone then
          fail(
            s"error: the podman machine finds nothing at $path, which this launch mounts; restore it, then launch " +
              "again",
          )
        KoAgentBpf.identityError(identity).foreach: error =>
          fail(
            s"error: the podman machine could not inspect $path, which this launch mounts:\n${error.strip}\n" +
              "Fix what the error reports, then launch again.",
          )
        KoAgentBpf.RawMount(path, identity)
      KoAgentBpf.refusalBeside(
        settings, nesting, persistentVolume, mine, live, known.get, settingsFixed,
      )
        .foreach(reason => fail(reason))
      val command = createCommand.copy(
        sbtVolumes = sbtVolumeMounts(launched.map(_.resolved).getOrElse(FileRules.Resolved.Empty)),
      )
      val options =
        KoAgentBpf.labelArguments(settings, persistentVolume, mine, None) ++ bpfOptions(launched) ++ proxyArguments()
      command.leftOutWarning(options).foreach(warn)
      val created = timings.timed("created the container"):
        runWithEnvironment(environment, command.withOptions(options)*)
      (launched, created)

  /**
   * The live sessions, each with its labels, or the refusal that createUnderLaunchLock makes.
   * - A container that is gone by its inspect is not a live session. A session can end without the launch lock, and the
   *   listing runs beside the launch script, which takes seconds.
   * - The method neither prints nor calls `fail`, since it runs in the background (inBackground).
   */
  private[launcher] def liveSessions(
    podman: String,
    timings: LaunchTimings,
  ): Either[String, Vector[KoAgentBpf.LiveSession]] =
    val listed = System.nanoTime()
    val sessions =
      listedNames(podman, "ps", "--all", "--filter", "name=ko-agent-sandbox-run-", "--format", "{{.Names}}")
        .left.map: err =>
          stepFailure("could not list the live sessions to check them against this launch's backend", err)
        .flatMap: names =>
          names.foldLeft[Either[String, Vector[KoAgentBpf.LiveSession]]](Right(Vector.empty)): (found, name) =>
            found.flatMap: sessions =>
              val inspected = run(podman, "inspect", "--format", KoAgentBpf.LabelsFormat, name)
              if inspected.ok then Right(sessions :+ KoAgentBpf.liveSessionOf(name, inspected.text))
              // `container exists` answers 1 for a missing container, and 125 when podman could not tell.
              else if run(podman, "container", "exists", name).exit == 1 then Right(sessions)
              else Left(stepFailure(s"could not read the labels of the live session $name", inspected.err))
    timings.since(s"listed and inspected ${sessions.fold(_ => 0, _.size)} live sessions", listed)
    sessions

  /** `podman init` of the created container, in the background and timed there. The launch joins the init after the
    * relays and the runner, so the join's wait can be shorter than the init. */
  private[launcher] def startInit(
    podman: String,
    container: String,
    timings: LaunchTimings,
  ): java.util.concurrent.FutureTask[Run] =
    val task = java.util.concurrent.FutureTask(() => timings.timed("ran podman init")(run(podman, "init", container)))
    Thread.startVirtualThread(task)
    task

  /** What follows the hold: the create, the reaper, the FUSE backend's mount and the command runner, then the handover
    * to the sandbox. */
  private def startSandbox(
    parsed: ParsedCommandLine,
    settings: LaunchSettings,
    workspace: LaunchWorkspace,
    rules: LaunchRules,
    names: RunNames,
    mount: LaunchMount,
    git: GitAccess,
    createCommand: CreateCommand,
    sbtVolumeMounts: FileRules.Resolved => Vector[String],
    proxyArguments: () => Vector[String],
    brokered: () => Vector[BrokeredCredential],
    confirmLogin: () => Unit,
    fuseReap: Option[String],
    // The guard's answer that the lines before the start prompt showed.
    shownRules: Option[FileRules.Resolved],
    runFiles: Path,
    channelLogFile: Path,
    micLogFile: Path,
    backendLogFile: Path,
    launchLogFile: Path,
    machineShell: MachineShell,
    timings: LaunchTimings,
    cleanup: RunCleanup,
    os: Os,
  ): Nothing =
    import settings.{awsCredential, clipboard, clipboardHost, mic, workspaceRoot, runOnHost}
    import workspace.{mountPath, persistentVolume, workspaceId}
    import rules.readOnlyFileRules
    import names.{egressNetwork, proxyContainer, sandboxContainer, sandboxNetwork}
    import mount.{bpf, fuseWorkspace, sessionRulesText}
    val workspaceSettings = mount.settings
    // The AWS values go into the create's own environment, where the create's value-less `--env=<name>` reads them. The
    // launch checks the values again here, since the hold above may have outlasted them.
    awsCredential.flatMap(AwsCredential.expiredSince(_, Instant.now())).foreach(message => fail(message))

    // The backend's steps 1 to 3 (ko-agent-fs/bpf/doc/architecture.md, "Lifecycle") run before the container exists:
    // the attach cgroup, the policy attached from the preloaded set or loaded, the read-back and the proof.
    // - The steps run in one script in the podman machine. A failure names the step, and the launch ends with nothing
    //   bound writable.
    // - The script runs under the image-build lock, as the FUSE backend's mount does, so a --build that replaces the
    //   binaries waits.
    // The gitdir bind's source is spelled as the podman machine spells it, as the workspace root is (mountPathOf).
    val gitdirSource =
      git.mountedGitdir.map(bind => mountPathOf(os, bind.source, MountedPath.MainGitdir).fold(fail(_), identity))
    val mountPaths = if parsed.acceptAnyLogin then Vector.empty else mountPath +: gitdirSource.toVector
    def backendSteps(facts: KoAgentBpf.Facts): KoAgentBpf.Launched =
      def stateMountPath(path: Path): String = mountPathOf(os, path, MountedPath.StateEntry).fold(fail(_), identity)
      val fixture = stateMountPath(KoAgentBpf.fixtureRoot(stateRoot(os), workspaceId))
      val placement = stateMountPath(KoAgentBpf.placementFile(runFiles))
      val script = KoAgentBpf.launchScript(
        sandboxContainer, workspaceSettings, facts, mountPath, fixture, placement, sessionRulesText, persistentVolume,
        gitdirSource, Vector.empty, bundledKoAgentFsSourceId(), KoAgentBpf.bundledSourceId(), os,
      )
      val asked = System.nanoTime()
      val ran = ImageBuilds.holdingImageBuildLock(os):
        timings.since("waited for the image-build lock", asked)
        timings.timed("ran the launch script")(machineShell.run(script))
      if !ran.ok then fail(KoAgentBpf.launchFailure(workspaceSettings, os, ran.text, ran.err), ran.exit)
      // A reason from FileRules.parseResolved has its own prefix and step; the others are answers this launcher did not
      // expect.
      KoAgentBpf.parseLaunched(ran.text).fold(
        reason =>
          if reason.startsWith("error: ") then fail(s"$reason\n${ran.text}")
          else fail(s"error: $reason; launch again, and report the output below if it recurs\n${ran.text}"),
        identity,
      )
    // The identities that the labels record: the launch script's identities where the backend ran, else identities
    // read now.
    val identities: Option[KoAgentBpf.Launched] => Vector[String] => Map[String, String] = launched =>
      paths =>
        if paths.isEmpty then Map.empty
        else launched.map(_.identities).filter(known => paths.forall(known.contains)).getOrElse:
          val asked = machineShell.run(KoAgentBpf.identScript(paths))
          if !asked.ok then fail(stepFailure("the podman machine did not report the mounts' identities", asked.err))
          KoAgentBpf.parseIdentities(asked.text)
    val (launched, created) = createUnderLaunchLock(
      createCommand, sbtVolumeMounts, proxyArguments, workspaceSettings, settings.nesting, persistentVolume,
      mountPaths, parsed.acceptAnyLogin,
      () => bpf.map(backendSteps), identities, awsCredential.map(_.environment).getOrElse(Map.empty), timings, os,
    )
    if !created.ok then
      fail(
        stepFailure("could not create the sandbox container", created.err) +
          KoAgentBpf.createFailureNote(os, created.err).filter(_ => bpf.isDefined).fold("")(note => s"\n$note"),
      )
    // Step 4's placement check (ko-agent-fs/bpf/doc/architecture.md, "Lifecycle", step 4). `podman init` makes the
    // container now, so the podman machine's watcher reads the container's cgroup while the launch goes on, from the
    // proxy's check below. The start waits for the verdict.
    val initializing = launched.map(_ => startInit(podman, sandboxContainer, timings))
    // The proxy reported ready before the prompt, and the launch has not asked since. A proxy that stopped meanwhile
    // leaves the sandbox without egress, and `podman volume rm --force` stops it with the volume: another launch can
    // then create and settle a volume of that name, which this sandbox has just mounted. From the create on, the
    // sandbox holds the volume, so a running proxy here mounts the volume that the sandbox mounts.
    // An inspect that fails for a proxy that podman does not report gone says nothing of whether it runs.
    val proxyState = timings.timed("checked that the egress proxy runs"):
      run(podman, "container", "inspect", "--format", "{{.State.Running}}", proxyContainer)
    if !proxyState.ok && run(podman, "container", "exists", proxyContainer).exit != 1 then
      fail(stepFailure("could not ask podman whether the egress proxy runs", proxyState.err))
    if proxyState.text.trim != "true" then
      fail(
        "error: the egress proxy stopped before the sandbox started; `podman volume rm --force` of the persistent " +
          "volume is one cause; launch again, and report it if it recurs",
      )
    launched.foreach: done =>
      appendTimestamped(backendLogFile, KoAgentBpf.stepsLogLine(done))
      if done.preloaded then
        appendTimestamped(backendLogFile, "a program set for the next launch is being verified in the background")
      appendTimestamped(backendLogFile, KoAgentBpf.machineStepsLogLine(done))

    // The status file lies in this run's own directory, where the reaper's microphone job reports its probe.
    val micJob = mic.filter(_ => os != Os.Windows).map: recorders =>
      MicJob(runFiles.resolve("mic.status"), micLogFile, recorders)

    // A failed spawn is not fatal. The handover takes the resident path (handOver), which is the model that Windows
    // always uses.
    // - An --accept-any-login launch arms none: the reaper removes the proxy once the sandbox stops, and the proxy then
    //   holds the login that the user confirms (confirmLogin).
    val reaperArmed =
      os != Os.Windows && !parsed.acceptAnyLogin && timings.timed("spawned the reaper"):
        spawnReaper(
          podman, sandboxContainer, proxyContainer, sandboxNetwork, egressNetwork,
          fuseReap.map(_ => koAgentFsTeardownMode(os)).getOrElse("none"),
          fuseReap.getOrElse(""),
          clipboard,
          clipboardHost,
          micJob,
        )
    if os != Os.Windows && !parsed.acceptAnyLogin && !reaperArmed then
      // A failed spawn is fatal when the user asked for a relay. Without the relay, every paste in the sandbox would
      // wait for the clipboard shim's bound, and dictation would record nothing. The cleanup hook removes what was
      // created, the never-started sandbox included (removeRunResources).
      if clipboard != "off" then
        fail(
          s"error: could not spawn the proxy reaper, which serves --clipboard=$clipboard; launch again, or without it",
        )
      if mic.nonEmpty then
        fail(s"error: could not spawn the proxy reaper, which serves $MicOption; launch again, or without it")
      System.err.println("note: could not spawn the proxy reaper; staying resident to remove the proxy on exit")
    clipboardHost.powershell.foreach: powershell =>
      timings.timed("started the clipboard relay"):
        ClipboardRelay.startResident(powershell, podman, sandboxContainer, clipboard)

    // The launch probe runs before the sandbox starts, and the first recorder that delivers bytes becomes the session's
    // recorder.
    // A launch whose microphone cannot record fails here, and its cleanup hook removes what was made.
    mic.foreach: recorders =>
      val probing = System.nanoTime()
      val notice = () =>
        System.err.println("mic: answer macOS's microphone permission prompt; the launch waits up to a minute")
      def recording(label: String, silent: Boolean): Unit =
        System.err.println(s"mic: recording with $label")
        if silent then warn(MicRelay.silenceWarning(os))
      micJob match
        case Some(job) =>
          MicRelay.awaitProbe(job.status, os, notice) match
            case MicRelay.ProbeOutcome.Recording(label, silent) => recording(label, silent)
            case MicRelay.ProbeOutcome.Failed(reasons) => fail(MicRelay.failureMessage(reasons, os))
        case None =>
          MicRelay.probeResident(recorders, MicRelay.probeBoundSeconds(os), micLogFile) match
            case Right(kept) =>
              recording(kept.recorder.label, kept.silent)
              MicRelay.startResident(kept, podman, sandboxContainer, micLogFile)
            case Left(reasons) =>
              val diagnosis = findOnPath("powershell", os)
                .map(MicRelay.windowsDiagnostics).getOrElse(Vector.empty)
              fail(MicRelay.failureMessage(reasons, os, diagnosis))
      timings.since("probed the microphone", probing)

    // The launch prints the mount's branch here, not on the workspace line above. The user should not have to infer
    // "joined" from silence, and which branch the mount took is known only now.
    val mountedFileRules = fuseWorkspace.map: prepared =>
      val (joined, resolved) = timings.timed("mounted the FUSE backend"):
        mountKoAgentFs(podman, os, prepared, workspaceId, mountPath, sandboxContainer, sessionRulesText)
      System.err.println(
        if joined then "FUSE backend: joined the existing mount for this workspace"
        else "FUSE backend: mounted",
      )
      resolved
    val resolvedFileRules = mountedFileRules.orElse(launched.filter(_ => workspaceSettings.live).map(_.resolved))
      .orElse(readOnlyFileRules)
    // Printed again only where the prompt showed another answer, or no prompt showed one.
    resolvedFileRules.filterNot(shownRules.contains).map(FileRules.guardLines(_)).getOrElse(Vector.empty)
      .foreach(System.err.println)

    // The command runner starts detached like the reaper, because the runner must outlive the exec below. The runner
    // ends itself when the sandbox stops. A session that asked for the channel and cannot have it is a failed launch,
    // as with the clipboard above.
    if runOnHost.nonEmpty then
      // The file lies in this run's own directory and is removed with it. The runner and each command read the file
      // there.
      val runnerFileRules = runFiles.resolve("file-rules.resolved")
      resolvedFileRules.foreach(resolved => writePrivate(runnerFileRules, resolved.text))
      if !timings.timed("spawned the command runner")(RunOnHostChannel.spawnRunner(
          podman, sandboxContainer, workspaceRoot, runOnHost, channelLogFile, mountPath,
          // A host command gets a brokered name with its placeholder, as the sandbox does.
          forwards = parsed.env ++ awsCredential.toVector.flatMap(_.forwards) ++ brokered().map(credential =>
            EnvForward(credential.binding.name, Some(credential.placeholder)),
          ).distinct,
          fileRules = resolvedFileRules.map(_ => runnerFileRules),
          credentials = brokered(),
        ))
      then fail("error: could not spawn the command runner, which serves --run-on-host; launch again, or without it")

    launched.zip(initializing).foreach: (done, task) =>
      val initialized = timings.timed("waited for podman init")(task.get())
      val waiting = System.nanoTime()
      val report = KoAgentBpf.placementFile(runFiles)
      val placed = KoAgentBpf.confirmPlacement(
        workspaceSettings, initialized, KoAgentBpf.awaitPlacement(report), done.cgroup,
      )
      timings.since("waited for the placement report", waiting)
      placed match
        case Right(_) =>
          appendTimestamped(
            backendLogFile,
            s"the container lies below the attach cgroup, confirmed after " +
              s"${(System.nanoTime() - waiting) / 1_000_000}ms of waiting",
          )
        case Left(error) => fail(error)

    // Separate the launch diagnostics from the agent's terminal UI.
    System.err.println()

    timings.write(launchLogFile, Instant.now())
    val session = Vector(podman, "start", "--attach", "--interactive", sandboxContainer)
    if parsed.acceptAnyLogin then
      // No later step of this launch needs the shell, and the launcher would hold it for the whole session.
      machineShell.close()
      val status = stayResident(session, cleanup)
      confirmLogin()
      sys.exit(status)
    else handOver(session, viaExec = reaperArmed, cleanup = cleanup)
