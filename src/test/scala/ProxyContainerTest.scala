// Inspects the egress proxy's own container from the host. The suite checks the hardening rows that
// no session can see, because from inside the sandbox the proxy is reachable and opaque, which is
// the proxy's purpose.
//
// The suite runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *ProxyContainerTest"

package agentsandbox.launcher

import java.io.IOException
import java.net.{ServerSocket, Socket}
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import scala.jdk.CollectionConverters.*

import agentsandbox.egress.{
  CredentialGrammar, LogHelper, LoginStore, Placeholder, ReportedLogin, StoredAccount, StoredLogin, TokenShape,
  VolumeLayout,
}

import HostCommands.*
import Podman.*
import WithPodman.{*, given}

class ProxyContainerTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(10, "min")

  test("this run's proxy is hardened, on its own networks, holding only this run's material"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var session: Option[Session] = None
    try
      val live = launch(workspace, workspace.resolve("session.log"))
      session = Some(live)
      val proxy = live.proxy

      // Podman expands `--cap-drop=ALL` into a concrete list. EffectiveCaps reports what the
      // process can use, including any capability added back by another flag.
      assertEquals(inspect(proxy, "{{.EffectiveCaps}}"), "[]", "effective capabilities")
      assert(
        inspect(proxy, "{{.HostConfig.SecurityOpt}}").contains("no-new-privileges"),
        s"no-new-privileges is not set: ${inspect(proxy, "{{.HostConfig.SecurityOpt}}")}",
      )
      assertEquals(inspect(proxy, "{{.HostConfig.ReadonlyRootfs}}"), "true", "read-only rootfs")
      assertEquals(inspect(proxy, "{{.HostConfig.Memory}}"), (256L << 20).toString, "memory limit")
      assertEquals(
        inspect(proxy, "{{.HostConfig.MemorySwap}}"),
        (256L << 20).toString,
        "combined memory and swap limit",
      )
      assertEquals(inspect(proxy, "{{json .HostConfig.Tmpfs}}"), "{}", "explicit tmpfs mounts")
      // Without a binding, the proxy's standard input is closed, and nothing tells the proxy to read one.
      assertEquals(inspect(proxy, "{{.Config.OpenStdin}}"), "false", "open standard input")
      assert(!inspect(proxy, "{{range .Config.Env}}{{println .}}{{end}}").contains("EGRESS_CREDS"))
      assert(
        inspect(proxy, "{{json .Config.CreateCommand}}").contains("\"--read-only-tmpfs=false\""),
        "podman's implicit writable temporary filesystems are not disabled",
      )
      assertEquals(
        inspect(proxy, "{{json .Config.Entrypoint}}"),
        "[\"/usr/local/bin/ko-agent-egress-proxy\"]",
        "native entrypoint",
      )

      // The two builds spell the ready line separately. This session launched, so the launcher's
      // spelling matched the image's. The test asserts the match here, so that a drift fails this
      // test rather than every launch at the launch's bound.
      val said = run(podman, "logs", proxy).err
      assert(
        said.linesIterator.exists(AgentSandboxLauncher.isProxyReadyLine),
        s"the proxy image's ready line is not the launcher's:\n$said",
      )

      // Exactly this run's two networks: the internal network that the proxy shares with its sandbox,
      // and the proxy's own route out. A proxy on any third network would be reachable from somewhere
      // nobody chose.
      val attached = inspect(proxy, "{{range $net, $conf := .NetworkSettings.Networks}}{{$net}}\n{{end}}")
        .linesIterator.map(_.trim).filter(_.nonEmpty).toVector.sorted
      assertEquals(attached, Vector(live.egressNetwork, live.sandboxNetwork).sorted)

      // The listing above comes from a map, so the order is read from the create command. The launcher's comment at
      // "Proxy container" says why the egress network comes first.
      val networkOptions = inspect(proxy, "{{range .Config.CreateCommand}}{{println .}}{{end}}")
        .linesIterator.map(_.trim).filter(_.startsWith("--network=")).toVector
      assertEquals(
        networkOptions,
        Vector(s"--network=${live.egressNetwork}", s"--network=${live.sandboxNetwork}"),
      )

      // The mounts are the leaf certificate with its own key, this run's audit log, and the persistent
      // volume's store, which the proxy writes (VolumeLayout.keepPlaceholders). The run's CA key is never
      // written: SECURITY.md's argument ("Who holds the CA key") rests on that. An earlier run's log
      // would give this proxy a record that the proxy never wrote.
      val binds = inspect(proxy, "{{range .HostConfig.Binds}}{{println .}}{{end}}")
        .linesIterator.map(_.trim).filter(_.nonEmpty).toVector
      val sources = binds.map(_.takeWhile(_ != ':'))
      val writableMounts = inspect(proxy, "{{range .Mounts}}{{if .RW}}{{println .Destination}}{{end}}{{end}}")
        .linesIterator.map(_.trim).filter(_.nonEmpty).toVector

      assert(sources.exists(_.endsWith("leaf.crt")), s"no leaf certificate is mounted: $binds")
      assert(sources.exists(_.endsWith("leaf.key")), s"no leaf key is mounted: $binds")
      assert(!sources.exists(_.endsWith("ca.key")), s"a CA key is mounted under the default profile: $binds")
      val written = writtenCaKeys(live)
      assert(written.isEmpty, s"SECURITY: a CA private key is written on the host: $written")
      assertEquals(
        writableMounts.sorted,
        Vector(VolumeLayout.StoreMountPoint, "/var/log/ko-agent-egress-proxy/proxy.log").sorted,
      )

      val logs = sources.filter(_.endsWith(".log"))
      assertEquals(logs.size, 1, s"expected exactly this run's audit log, got $logs")
      assert(
        logs.head.contains(live.suffix),
        s"the mounted log ${logs.head} belongs to another run, not ${live.suffix}",
      )

    finally
      session.foreach(stop)
      discard(workspace)

  /** Every file named `ca.key` in the workspace's TLS state, where the run's files are. */
  private def writtenCaKeys(live: Session): Vector[java.nio.file.Path] =
    val tls = LauncherState.tlsStateRoot(currentOs).resolve(live.id)
    val walk = java.nio.file.Files.walk(tls)
    try walk.filter(_.getFileName.toString == "ca.key").toList.asScala.toVector
    finally walk.close()

  /**
   * A CONNECT proxy on this host for the proxy container to leave through. The host proxy records
   * each request head, dials the authority itself and relays the bytes, which is an upstream proxy's
   * whole contract.
   *
   *  - The host proxy binds on every interface, because the container reaches this host by the name
   *    that podman gives it, never by loopback.
   *  - The host proxy dials the origin directly, so this test needs a host with a direct route out.
   *  - On Windows, the host proxy's port is fixed, because the firewall rule names the port.
   *  - The host proxy tunnels only to a public address on port 443, which is all the test asks of it.
   *    A client that the rule lets in from elsewhere reaches neither this host's services nor this
   *    host's network.
   */
  private class HostProxy:
    private val server = ServerSocket(if currentOs == Os.Windows then WindowsUpstreamPort else 0, 8)
    val port: Int = server.getLocalPort
    val received = AtomicReference(Vector.empty[String])
    private val accepting = Thread.startVirtualThread: () =>
      try
        while true do
          val client = server.accept()
          Thread.startVirtualThread(() => serve(client))
      catch case _: IOException => ()

    private def serve(client: Socket): Unit =
      try
        val head = agentsandbox.egress.HTTPHelper.readHttpHeader(client.getInputStream, 64 * 1024)
        received.updateAndGet(_ :+ String(head, StandardCharsets.ISO_8859_1))
        val request = agentsandbox.egress.HTTPHelper.ConnectRequest.parse(head)
        val address = java.net.InetAddress.getByName(request.host)
        if request.port != 443 || !agentsandbox.egress.IPAddrHelper.isPublicDestination(address) then
          throw IOException(s"refused: ${request.host}:${request.port}")
        val origin = Socket(address, request.port)
        try
          val established = "HTTP/1.1 200 Connection established\r\n\r\n"
          client.getOutputStream.write(established.getBytes(StandardCharsets.US_ASCII))
          client.getOutputStream.flush()
          agentsandbox.egress.AgentEgressProxy.tunnel(client, origin)
        finally origin.close()
      catch case _: Exception => ()
      finally client.close()

    def close(): Unit =
      server.close()
      accepting.join()

  test("HTTPS_PROXY and a forward reach their containers by name; origin connections go through the upstream proxy"):
    requireTestWithPodman()

    val upstream = HostProxy()
    val workspace = scratchWorkspace()
    var session: Option[Session] = None
    try
      val endpoint = s"http://host.containers.internal:${upstream.port}"
      val value = s"http://alice:s3cret@host.containers.internal:${upstream.port}"
      val basic = "Basic " + Base64.getEncoder.encodeToString("alice:s3cret".getBytes(StandardCharsets.UTF_8))
      val live = launchWith(
        workspace, workspace.resolve("session.log"),
        Vector("--egress=deny-unless-allowed", "--env=FORWARDED_TOKEN"),
        "HTTPS_PROXY" -> value, "FORWARDED_TOKEN" -> "f0rwarded-s3cret",
      )
      session = Some(live)

      // The value-less pass-through resolved on this platform: the variable is in the proxy's
      // environment, and the create command contains only the variable's name.
      val environment = inspect(live.proxy, "{{range .Config.Env}}{{println .}}{{end}}")
      assert(environment.linesIterator.contains(s"HTTPS_PROXY=$value"), environment)
      val created = inspect(live.proxy, "{{json .Config.CreateCommand}}")
      assert(created.contains("\"--env=HTTPS_PROXY\"") && !created.contains("s3cret"), created)

      // A host value forwarded with --env reaches the sandbox the same way: in the sandbox's environment,
      // and in the sandbox's create command only by name (SECURITY.md, "Credential theft").
      val sandboxEnvironment = inspect(live.container, "{{range .Config.Env}}{{println .}}{{end}}")
      assert(sandboxEnvironment.linesIterator.contains("FORWARDED_TOKEN=f0rwarded-s3cret"), sandboxEnvironment)
      val sandboxCreated = inspect(live.container, "{{json .Config.CreateCommand}}")
      assert(
        sandboxCreated.contains("\"--env=FORWARDED_TOKEN\"") && !sandboxCreated.contains("f0rwarded-s3cret"),
        sandboxCreated,
      )

      // The banner shows the endpoint from the proxy's own parse, and never shows the credential.
      val banner = live.output
      assert(banner.contains(s"egress transport: upstream proxy $endpoint -> "), banner)
      assert(!banner.contains("s3cret") && !banner.contains("alice"), banner)

      // The proxy reaches an inspected host through the tunnel. The proxy opens the tunnel to a numeric
      // address, never to the name, and sends the credential only on that CONNECT. The sandbox's own
      // variables still name this run's proxy.
      val checked = exec(live, "ko-sandbox-egress-check", "docs.python.org")
      val firewall =
        if currentOs == Os.Windows then
          s"\nWithout an inbound rule for TCP port $WindowsUpstreamPort, the firewall drops the connection to " +
            "this test's upstream proxy (development.md, \"On Windows x64\")."
        else ""
      assert(checked.ok, s"${checked.text}\n${checked.err}$firewall")
      assert(checked.text.startsWith("CONNECT docs.python.org:443: 200; HEAD / -> HTTP/1.1"), checked.text)
      val heads = upstream.received.get
      assert(heads.nonEmpty, "the upstream proxy saw no CONNECT")
      heads.foreach: head =>
        assert(head.matches("(?s)CONNECT (\\d+\\.\\d+\\.\\d+\\.\\d+|\\[[0-9a-f:]+\\]):443 HTTP/1\\.1\\r\\n.*"), head)
        assert(!head.contains("docs.python.org"), head)
        assert(head.contains(s"Proxy-Authorization: $basic\r\n"), head)
      assertEquals(exec(live, "sh", "-c", "echo $HTTPS_PROXY").text, "http://egress-proxy:3128")

      // The audit line records the origin's address, not the upstream proxy's, and the log holds
      // the credential nowhere.
      val audit = run(podman, "logs", live.proxy).err
      val checkLine = ".* allow docs.python.org HEAD / id=[0-9]+ client=ko-sandbox-egress-check -> [0-9a-f.:]+"
      assert(audit.linesIterator.exists(_.matches(checkLine)), audit)
      assert(!audit.contains("s3cret") && !audit.contains(basic), audit)
    finally
      session.foreach(stop)
      upstream.close()
      discard(workspace)

  /** The value appears nowhere that podman records: the containers' inspections and logs, and the launch's output. */
  private def assertNotRecorded(live: Session, value: String): Unit =
    for container <- Vector(live.proxy, live.container) do
      val inspected = run(podman, "inspect", container)
      assert(inspected.ok && !inspected.text.contains(value), s"$container's inspection holds the value")
      val logged = run(podman, "logs", container)
      assert(!logged.text.contains(value) && !logged.err.contains(value), s"$container's logs hold the value")
    assert(!live.output.contains(value), live.output)

  /** After the stopped session `live`, no file under the state root, in the workspace or in the persistent volume
    * holds the value. The assertion is the openai/codex #30971 check, over every agent's state directory. */
  private def assertNotKept(live: Session, workspace: java.nio.file.Path, value: String): Unit =
    val bytes = value.getBytes(StandardCharsets.US_ASCII)
    def holding(root: java.nio.file.Path): Vector[java.nio.file.Path] =
      if !java.nio.file.Files.exists(root) then Vector.empty
      else
        val walked = java.nio.file.Files.walk(root)
        try
          walked.iterator.asScala.filter(java.nio.file.Files.isRegularFile(_))
            .filter(file => contains(java.nio.file.Files.readAllBytes(file), bytes)).toVector
        finally walked.close()
    assertEquals(holding(LauncherState.stateRoot(currentOs)), Vector.empty)
    assertEquals(holding(workspace), Vector.empty)
    val volume = run(podman, "volume", "export", s"ko-agent-sandbox-persistent-${live.id}")
    assert(volume.ok, volume.err)
    assert(!contains(volume.out, bytes), "the persistent volume holds the value")

  test("a preset credential reaches the proxy as its entry, which the proxy substitutes at each target"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var session: Option[Session] = None
    val value = "ghp_" + "s3cret" * 6
    try
      val live = launchWith(
        workspace, workspace.resolve("session.log"),
        Vector("--egress=deny-unless-allowed", "--egress-preset-cred=GH_TOKEN@github"),
        "GH_TOKEN" -> value,
      )
      session = Some(live)

      val placeholder = execSh(live, "printf %s \"$GH_TOKEN\"").text
      assertEquals(placeholder.length, value.length)
      assertNotEquals(placeholder, value)
      val bannerLine = "preset credential: GH_TOKEN@github -> api.github.com (Authorization), github.com " +
        "(Authorization)"
      assert(live.output.contains(bannerLine), live.output)

      // GitHub answers the made-up token with 401; the audit line shows that the value replaced the placeholder.
      val requested = execSh(
        live,
        "curl -sS -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $GH_TOKEN\" https://api.github.com/user",
      )
      assert(requested.ok, s"${requested.text}\n${requested.err}")
      // Git sends the token as Basic's password at github.com, the entry's other target.
      val fetched = execSh(
        live,
        "curl -sS -o /dev/null -w '%{http_code}' -u \"x-access-token:$GH_TOKEN\" " +
          "'https://github.com/octocat/Hello-World.git/info/refs?service=git-upload-pack'",
      )
      assert(fetched.ok, s"${fetched.text}\n${fetched.err}")
      val audit = run(podman, "logs", live.proxy).err
      assert(
        audit.contains(
          "brokered credentials: GH_TOKEN@api.github.com:Authorization GH_TOKEN@github.com:Authorization",
        ),
        audit,
      )
      assert(audit.linesIterator.exists(line => line.contains("allow api.github.com GET /user inject=GH_TOKEN")), audit)
      assert(
        audit.linesIterator.exists(line =>
          line.contains("allow github.com GET /octocat/Hello-World.git/info/refs?service=git-upload-pack ")
            && line.contains("inject=GH_TOKEN"),
        ),
        audit,
      )
      // The placeholder appears only on the line that reports it to the launcher (VolumeLayout.placeholderLine).
      assert(!audit.contains(value), audit)
      assertEquals(
        audit.linesIterator.filter(_.contains(placeholder)).map(line => LogHelper.unstamped(line).getOrElse(line))
          .toVector,
        Vector(VolumeLayout.placeholderLine("GH_TOKEN@github", placeholder)),
      )
      assertNotRecorded(live, value)

      stop(live)
      session = None
      assertNotKept(live, workspace, value)

      // A rotated value keeps the placeholder that the volume's store holds, so a copy that a client kept still works.
      val rotated = launchWith(
        workspace, workspace.resolve("session-2.log"),
        Vector("--egress=deny-unless-allowed", "--egress-preset-cred=GH_TOKEN@github"),
        "GH_TOKEN" -> ("ghp_" + "r0tated" * 5 + "x"),
      )
      session = Some(rotated)
      assertEquals(execSh(rotated, "printf %s \"$GH_TOKEN\"").text, placeholder)
    finally
      session.foreach(stop)
      discard(workspace)

  /** A log that the launcher wrote in the session's run directory. */
  private def runLog(session: Session, name: String): String =
    val runs = EgressRules.runLogDirs(LauncherState.logStateRoot(currentOs).resolve(session.id))
    Files.readString(runs.find(_.getFileName.toString.endsWith(s"-${session.suffix}")).get.resolve(name))

  test("the sandbox sees the volume's home at ~/persistent-volume, and cannot see the proxy's store beside it"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var session: Option[Session] = None
    try
      val volume = SandboxWorkspace.persistentVolumeName(launcherId(workspace))
      // A volume of the earlier layout: the sandbox's files at the root, among them entries named home and store.
      assert(runOk(podman, "volume", "create", volume))
      val seeded = run(
        podman, "run", "--rm", "--pull=never", AgentSandboxLauncher.UidGidMapping, "--entrypoint=sh",
        "--mount", s"type=volume,src=$volume,dst=/volume", LauncherImages.SandboxImage,
        "-c", "mkdir -p /volume/.claude /volume/home /volume/store && echo kept > /volume/home/marker",
      )
      assert(seeded.ok, seeded.err)
      val live = launch(workspace, workspace.resolve("session.log"))
      session = Some(live)
      val listed = execSh(live, "ls -A ~/persistent-volume; cat ~/persistent-volume/home/marker")
      assert(listed.ok, listed.err)
      assert(listed.text.linesIterator.contains(".claude"), listed.text)
      assert(listed.text.linesIterator.contains("kept"), listed.text)
      assert(!listed.text.contains(VolumeLayout.VersionFile), listed.text)
      assertEquals(
        inspect(live.proxy, s"{{index .Config.Labels `${VolumeLayout.Label}`}}"), VolumeLayout.Version,
      )
      assertEquals(
        inspect(live.container, s"{{index .Config.Labels `${VolumeLayout.Label}`}}"), VolumeLayout.Version,
      )
      // podman refuses to remove the volume while the launch's containers use it.
      assert(!runOk(podman, "volume", "rm", volume), "podman removed the volume of a running session")
      val layoutStep = "settled the persistent volume's layout: "
      assert(runLog(live, "launch.log").contains(layoutStep), "no layout container moved the volume")
      stop(live)
      session = None
      // Elsewhere the reaper removes what the run created, and writes no log.
      if currentOs == Os.Windows then
        assert(runLog(live, "quit.log").linesIterator.exists(_.startsWith("the cleanup: ")), "the cleanup's log")

      // The settled volume skips the layout container, and the session sees the same home. The first run's containers
      // go first: the reaper can remove one between the check's listing and its inspect, which runs the layout
      // container.
      for container <- Vector(live.container, live.proxy) do
        eventually(assertEquals(run(podman, "container", "exists", container).exit, 1, s"$container is still there"))
      val again = launch(workspace, workspace.resolve("session-2.log"))
      session = Some(again)
      val timings = runLog(again, "launch.log")
      assert(!timings.contains(layoutStep), timings)
      assertEquals(execSh(again, "cat ~/persistent-volume/home/marker").text.trim, "kept")
      stop(again)
      session = None
    finally
      session.foreach(stop)
      discard(workspace)

  test("--reset-login drops the store's logins beside a running session, and each report is saved for the banner"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    val volume = SandboxWorkspace.persistentVolumeName(launcherId(workspace))
    def saved() = LoginReports.saved(LauncherState.stateRoot(currentOs), volume).map(_.logins)
    var session: Option[Session] = None
    try
      // The first launch settles the layout, so that the volume has a store to seed.
      val settling = launch(workspace, workspace.resolve("session.log"))
      session = Some(settling)
      stop(settling)
      session = None
      val login = StoredLogin(
        Placeholder(TokenShape.Opaque, "sk-ant-oat01-PLACEHOLDER"), "sk-ant-oat01-notreal",
        Placeholder(TokenShape.Opaque, "REFRESHPLACEHOLDER"), "notreal",
        None, StoredAccount(user = Some("user"), email = Some("a@example.com")),
      )
      // The store's JSON is passed base64-encoded, since a Windows command line loses its quotes (quoteFreeSh).
      val logins = LoginStore.text(Map("claude" -> login)).getBytes(StandardCharsets.UTF_8)
      val seeding = quoteFreeSh(
        s"""umask 077 && printf %s "$$1" | base64 -d > /store/${LoginStore.File}""",
        Base64.getEncoder.encodeToString(logins),
      )
      val seeded = run(
        Vector(
          podman, "run", "--rm", "--pull=never", "--network=none", AgentSandboxLauncher.UidGidMapping, "--entrypoint=",
          "--mount", s"type=volume,src=$volume,dst=/store,subpath=${VolumeLayout.Store}", LauncherImages.SandboxImage,
        ) ++ seeding*
      )
      assert(seeded.ok, seeded.err)

      // The launch saves its proxy's start report only once podman has reported the volume's creation.
      val live = launch(workspace, workspace.resolve("session-2.log"))
      session = Some(live)
      assertEquals(saved(), Some(Map("claude" -> ReportedLogin(Some("a@example.com"), id = Some("user")))), live.output)

      val (dropped, droppedOutput) = resetLogin(workspace, "all")
      assert(dropped, droppedOutput)
      assert(
        droppedOutput.linesIterator.contains("dropped the claude login from the persistent volume's store"),
        droppedOutput,
      )
      assertEquals(saved(), Some(Map.empty[String, ReportedLogin]), droppedOutput)
      for (login, answer) <- Vector(
          "all" -> "the persistent volume's store holds no login",
          "claude" -> "the persistent volume's store holds no claude login",
        )
      do
        val (ok, output) = resetLogin(workspace, login)
        assert(ok && output.linesIterator.contains(answer), output)
      // A volume that a reset removed after the action found it: podman refuses the mount, and creates no volume.
      if podmanVersionNumber.exists(!olderVersion(_, PersistentVolume.NoCreatePodman)) then
        val gone = s"$volume-gone"
        val refused = run(
          PersistentVolume.resetLoginCommand(podman, podmanVersionNumber, gone, LauncherImages.ProxyImage, "all")*,
        )
        assert(!refused.ok, refused.text)
        assertEquals(run(podman, "volume", "exists", gone).exit, 1)
    finally
      session.foreach(stop)
      discard(workspace)
    // The reset that discards the workspace removes its volume, and the report with it.
    assertEquals(saved(), None)

  test("a brokered value reaches the proxy only by its attached start, and the proxy runs on without that client"):
    requireTestWithPodman()

    val workspace = scratchWorkspace()
    var session: Option[Session] = None
    val value = "br0kered-s3cret-value"
    try
      val live = launchWith(
        workspace, workspace.resolve("session.log"),
        Vector("--egress=deny-unless-allowed", "--egress-cred=BROKERED_TOKEN@docs.python.org"),
        "BROKERED_TOKEN" -> value,
      )
      session = Some(live)

      // The launcher ended the attached podman start once the proxy was ready, and --sig-proxy=false kept
      // the signal from the proxy (src/probe/podman-attach-stdin.sh measures this on macOS and native Linux).
      assertEquals(inspect(live.proxy, "{{.State.Running}}"), "true", "the proxy after its client ended")
      assertEquals(inspect(live.proxy, "{{.Config.OpenStdin}}"), "true", "open standard input")
      val environment = inspect(live.proxy, "{{range .Config.Env}}{{println .}}{{end}}")
      assert(environment.linesIterator.contains("EGRESS_CREDS=stdin"), environment)

      assertNotRecorded(live, value)

      // The sandbox holds the placeholder, which the proxy substitutes only on the bound host.
      val placeholder = execSh(live, "printf %s \"$BROKERED_TOKEN\"").text
      assertEquals(placeholder.length, CredentialGrammar.UnformattedPlaceholderLength)
      assertNotEquals(placeholder, value)
      val bannerLine =
        s"brokered credential: BROKERED_TOKEN -> docs.python.org (Authorization), placeholder $placeholder"
      assert(live.output.contains(bannerLine), live.output)
      val requested = execSh(
        live,
        "curl -sS -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $BROKERED_TOKEN\" " +
          "https://docs.python.org/3/",
      )
      assert(requested.ok, s"${requested.text}\n${requested.err}")
      val audit = run(podman, "logs", live.proxy).err
      assert(audit.contains("brokered credentials: BROKERED_TOKEN@docs.python.org:Authorization"), audit)
      val substituted =
        ".* allow docs.python.org GET /3/ inject=BROKERED_TOKEN id=[0-9]+ client=curl/[0-9.]+ cred=1 -> [0-9a-f.:]+"
      assert(audit.linesIterator.exists(_.matches(substituted)), audit)
      assert(!audit.contains(value) && !audit.contains(placeholder), audit)

      stop(live)
      session = None
      assertNotKept(live, workspace, value)
    finally
      session.foreach(stop)
      discard(workspace)

  // The port that the firewall rule allows (development.md, "On Windows x64").
  private val WindowsUpstreamPort = 58036

  private def contains(haystack: Array[Byte], needle: Array[Byte]): Boolean =
    haystack.indices.exists(start => haystack.startsWith(needle, start))
