package agentsandbox.egress

import java.net.InetAddress
import java.nio.charset.StandardCharsets

import AgentEgressProxy.*
import HTTPHelper.readHttpHeader
import TLSHelper.*
import TransportHelper.*

/** What the suites that drive the relay share: loopback socket pairs, a test CA's leaf, and one connection over the
  * whole inspected path. */
object RelayFixtures:

  def ascii(value: String): Array[Byte] = value.getBytes(StandardCharsets.US_ASCII)

  def socketPair(): (java.net.Socket, java.net.Socket) =
    val server = java.net.ServerSocket(0, 1, InetAddress.getLoopbackAddress)
    val connecting = java.net.Socket(InetAddress.getLoopbackAddress, server.getLocalPort)
    val accepted = server.accept()
    server.close()
    (connecting, accepted)

  /** An origin reached directly, for a relay over plain sockets. */
  def plainOrigin(socket: java.net.Socket): OriginSocket =
    OriginSocket(socket, socket, InetAddress.getLoopbackAddress)

  /** The leaf that the tests' TLS servers present, naming each host that they serve, and a client context that
    * trusts the CA it chains to. */
  def testTls(): (TlsInspection, javax.net.ssl.SSLContext) =
    val hosts = Set(
      "docs.example", "proxy.corp.example", "chatgpt.com", "auth.openai.com", "api.anthropic.com",
      "api.openai.com", "platform.claude.com",
    )
    val (ca, caKey) = X509HelperTest.testCa(java.time.Instant.now(), days = 825)
    val directory = java.nio.file.Files.createTempDirectory("test-leaf")
    val leaf = X509Helper.issueLeaf(hosts.toVector.sorted, ca, caKey)
    val (certificateFile, keyFile) = X509HelperTest.writePem(directory, "leaf", leaf.certificate, leaf.privateKey)
    val inspection =
      try TlsInspection.load(certificateFile, keyFile, hosts)
      finally Vector(certificateFile, keyFile, directory).foreach(java.nio.file.Files.deleteIfExists)
    val clientContext = javax.net.ssl.SSLContext.getInstance("TLS")
    clientContext.init(null, X509HelperTest.trusting(ca).getTrustManagers, null)
    (inspection, clientContext)

  def writeFlushed(socket: java.net.Socket, text: String): Unit =
    socket.getOutputStream.write(ascii(text))
    socket.getOutputStream.flush()

  /**
   * One connection over the whole inspected path between a TLS client that `send` drives and a TLS origin that
   * `serve` drives, each socket closed when its function returns. Returns the audit lines. The proxy's TLS client to
   * the origin uses the default context (TlsInspection.connect), which this method sets to the test CA's context for
   * the call.
   *
   * One call runs at a time in the test JVM: the default context and System.err are the process's, and two suites
   * call this method.
   */
  def inspectedExchange(
    host: String,
    credentials: Vector[BrokeredCredential],
    scopes: Map[String, Set[String]],
    send: java.net.Socket => Unit,
    serve: java.net.Socket => Unit,
    lock: Option[CredentialLock] = None,
    logins: Option[LoginBrokering] = None,
    // The proxy's end of the TCP connection to the origin, and the origin's end.
    originPair: (java.net.Socket, java.net.Socket) = socketPair(),
    // Puts an HTTPS upstream proxy's TLS layer under the origin's. After `serve`, `servedLayer` gets its far end.
    viaTlsUpstream: Boolean = false,
    servedLayer: Option[java.net.Socket] => Unit = _ => (),
  ): Vector[String] = synchronized:
    val (inspection, clientContext) = testTls()
    val (proxySide, clientSide) = socketPair()
    val (transport, originSide) = originPair
    val origin = Thread.startVirtualThread: () =>
      try
        val layer = Option.when(viaTlsUpstream)(inspection.accept(originSide, Array.emptyByteArray))
        val tls = inspection.accept(layer.getOrElse(originSide), Array.emptyByteArray)
        try
          serve(tls)
          servedLayer(layer)
        finally tls.close()
      catch case _: Exception => ()
    val client = Thread.startVirtualThread: () =>
      try
        val tls = clientContext.getSocketFactory.createSocket(clientSide, host, 443, true)
        try send(tls)
        finally tls.close()
      catch case _: Exception => ()
    val log = java.io.ByteArrayOutputStream()
    val savedErr = System.err
    val savedDefault = javax.net.ssl.SSLContext.getDefault
    System.setErr(java.io.PrintStream(log, true))
    javax.net.ssl.SSLContext.setDefault(clientContext)
    try
      val upstream = Option.when(viaTlsUpstream):
        verifiedClient(transport, "proxy.corp.example", 443, autoClose = true, sni = true, applicationProtocol = None)
      runInspectedConnection(
        proxySide, OriginSocket(upstream.getOrElse(transport), transport, InetAddress.getLoopbackAddress), host,
        TlsClientHello(Array.emptyByteArray, Some(host), echPresent = false), inspection, scopes, _ => false,
        RuleSettings.Session(RulesetHelper.DefaultProfile, Vector.empty, clearsDefaults = false), () => (),
        credentials, lock = lock, logins = logins,
      )
    finally
      javax.net.ssl.SSLContext.setDefault(savedDefault)
      System.setErr(savedErr)
      transport.close()
      client.join(java.time.Duration.ofSeconds(10))
      origin.join(java.time.Duration.ofSeconds(10))
      // The TLS layers do not own their sockets (TlsInspection), so closing a layer leaves its socket open.
      Vector(proxySide, clientSide, originSide).foreach(_.close())
    String(log.toByteArray, StandardCharsets.UTF_8).linesIterator.toVector

  /** How the proxy ended its connection to the origin while the client stayed connected: for each TLS layer, the
    * origin's first, whether its close_notify arrived, then whether the TCP connection ended. `clientStayed` is
    * false when the client left before the origin had looked at each. */
  case class OriginClose(notified: Vector[Boolean], tcpEnded: Boolean, clientStayed: Boolean = true)

  /** One request that the origin answers with `answer` without closing, and how the proxy then closes.
    *
    * The bytes pass through a relay that keeps the end of the proxy's TCP connection to itself. So a TLS layer at the
    * origin ends only by a close_notify, which the JDK does not tell from a plain end of the connection otherwise.
    * The client leaves after half of the time for which the proxy would wait for it (drainClient), so a close that
    * comes only after that wait fails the comparison. */
  def originClose(
    host: String,
    scopes: Map[String, Set[String]],
    request: String,
    answer: String,
    viaTlsUpstream: Boolean,
    logins: Option[LoginBrokering] = None,
  ): OriginClose =
    val (transport, relayIn) = socketPair()
    val (relayOut, originSide) = socketPair()
    val tcpEnded = java.util.concurrent.CountDownLatch(1)
    val seen = java.util.concurrent.CountDownLatch(1)
    val close = java.util.concurrent.atomic.AtomicReference(OriginClose(Vector.empty, tcpEnded = false))
    val stepMillis = DrainTimeoutMillis / 8
    Thread.startVirtualThread: () =>
      try relayIn.getInputStream.transferTo(relayOut.getOutputStream)
      catch case _: java.io.IOException => ()
      finally tcpEnded.countDown()
    Thread.startVirtualThread: () =>
      try relayOut.getInputStream.transferTo(relayIn.getOutputStream)
      catch case _: java.io.IOException => ()
    def notified(layer: java.net.Socket): Boolean =
      layer.setSoTimeout(stepMillis)
      try layer.getInputStream.read() == -1
      catch case _: java.io.IOException => false
    def note(more: OriginClose => OriginClose): Unit = close.updateAndGet(more(_))
    try
      inspectedExchange(
        host, Vector.empty, scopes,
        send = tls =>
          writeFlushed(tls, request)
          val stayed = seen.await(DrainTimeoutMillis / 2, java.util.concurrent.TimeUnit.MILLISECONDS)
          note(_.copy(clientStayed = stayed)),
        serve = tls =>
          readHttpHeader(tls.getInputStream, 64 * 1024)
          tls.getInputStream.readNBytes(request.length - request.indexOf("\r\n\r\n") - 4)
          writeFlushed(tls, answer)
          val inner = notified(tls)
          note(_.copy(notified = Vector(inner))),
        logins = logins,
        originPair = (transport, originSide),
        viaTlsUpstream = viaTlsUpstream,
        servedLayer = layer =>
          layer.map(notified).foreach(outer => note(now => now.copy(notified = now.notified :+ outer)))
          val ended = tcpEnded.await(stepMillis, java.util.concurrent.TimeUnit.MILLISECONDS)
          note(_.copy(tcpEnded = ended))
          seen.countDown(),
      )
      close.get
    finally Vector(relayIn, relayOut).foreach(_.close())
