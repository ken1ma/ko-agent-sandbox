package agentsandbox.egress

import java.net.InetAddress
import java.nio.charset.StandardCharsets

import AgentEgressProxy.*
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
  ): Vector[String] = synchronized:
    val (inspection, clientContext) = testTls()
    val (proxySide, clientSide) = socketPair()
    val (transport, originSide) = socketPair()
    val origin = Thread.startVirtualThread: () =>
      try
        val tls = inspection.accept(originSide, Array.emptyByteArray)
        try serve(tls)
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
      runInspectedConnection(
        proxySide, OriginSocket(transport, transport, InetAddress.getLoopbackAddress), host,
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
