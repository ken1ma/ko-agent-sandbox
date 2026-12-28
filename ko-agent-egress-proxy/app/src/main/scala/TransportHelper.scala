// How the proxy reaches an authorized origin address: directly, or through the upstream proxy that HTTPS_PROXY
// names.
//
// - The ruleset decides before either transport runs. Neither transport resolves a name: both take the addresses
//   that resolvePublic vetted.
// - The upstream proxy is a transport that the host user's environment selected, never an authority. The upstream
//   proxy cannot add a destination, and a failure through it is a 502, never a direct retry (SECURITY.md, "Egress
//   proxy").

package agentsandbox.egress

import java.io.IOException
import java.net.{Inet6Address, InetAddress, InetSocketAddress, Socket, UnknownHostException}
import java.nio.charset.StandardCharsets
import java.time.Duration
import java.util.Base64
import javax.net.ssl.SSLSocket
import scala.annotation.tailrec

import HTTPHelper.*
import IPAddrHelper.*
import TLSHelper.verifiedClient

object TransportHelper:

  /** The proxy, and the launcher that passes the variable through, read these names in this order
    * (upstreamProxyVariable). */
  val UpstreamProxyVariables = Vector("HTTPS_PROXY", "https_proxy")

  /** How the transport line a proxy logs at its start begins (EgressRules.transportLineOf). */
  val TransportLineHead = "egress transport: "

  /** The upstream proxy variable this environment sets, and its value: an empty one is unset. */
  def upstreamProxyVariable(read: String => Option[String]): Option[(String, String)] =
    UpstreamProxyVariables.iterator.flatMap(name => read(name).filter(_.nonEmpty).map(name -> _)).nextOption()

  /** A connected origin socket, the TCP connection under it, and the vetted address behind it.
    *
    * - The address is kept apart from the socket, because through the upstream proxy the socket's peer is the
    *   proxy, and the audit line records the origin reached.
    * - `transport` is `socket` itself, except through an HTTPS upstream proxy, where `socket` is the proxy's TLS
    *   layer over `transport`. I/O blocked in a TLS layer ends with the transport (relayInspected). */
  case class OriginSocket(socket: Socket, transport: Socket, address: InetAddress):
    /** Closes the upstream proxy's TLS layer, when there is one, with a close_notify and without waiting for the
      * peer, then closes the transport. */
    def close(): Unit =
      socket match
        case tls: SSLSocket => closeTlsOutput(tls, transport)
        case _              => ()
      closeQuietly(transport)

  /** No origin socket. `attempted` holds the vetted addresses actually tried, in order: every one for the direct
    * dial, and through the upstream proxy only those up to the refusal that ended the attempt. So the audit line's
    * `tried` lists only addresses that were tried. */
  class TransportFailure(val attempted: Vector[InetAddress], message: String) extends IOException(message)

  trait OriginTransport:
    /** `addresses` are resolvePublic's answer for one authorized host, tried in order. */
    def connect(addresses: Vector[InetAddress], port: Int): OriginSocket

    /** The startup line naming this run's transport (SECURITY.md, "The audit line grammar"). */
    def summary: String

  /** The dial loop: each address in turn, the last failure reported when none connects. */
  def dial(addresses: Vector[InetAddress], port: Int): Socket =
    @tailrec
    def loop(remaining: List[InetAddress], lastFailure: Option[IOException]): Socket =
      remaining match
        case Nil =>
          throw lastFailure.getOrElse(IOException("no resolved address could be connected"))

        case address :: rest =>
          val socket = Socket()
          try
            socket.connect(InetSocketAddress(address, port), AgentEgressProxy.ConnectTimeoutMillis)
            socket.setTcpNoDelay(true)
            socket
          catch
            case ex: IOException =>
              closeQuietly(socket)
              loop(rest, Some(ex))

    loop(addresses.toList, None)

  object Direct extends OriginTransport:
    def connect(addresses: Vector[InetAddress], port: Int): OriginSocket =
      val socket =
        try dial(addresses, port)
        catch case ex: IOException => throw TransportFailure(addresses, ex.getMessage)
      OriginSocket(socket, socket, socket.getInetAddress)

    val summary = s"${TransportLineHead}direct"

  /**
   * The upstream proxy as `variable` (HTTPS_PROXY or its lowercase) spelled it, parsed once at startup.
   *
   * - `host` is the normalized name, or a literal as written.
   * - `authorization` is the whole `Proxy-Authorization` value, `Basic` and the encoded credential. This field is
   *   the one place that holds the credential.
   * - Nothing here prints the credential: `spelled` is the endpoint without userinfo, and every refusal names the
   *   part that is wrong, never the value.
   */
  case class UpstreamEndpoint(
    variable: String,
    tls: Boolean,
    host: String,
    literal: Option[InetAddress],
    port: Int,
    authorization: Option[String],
  ):
    def spelled: String =
      val authority = if host.contains(':') then s"[$host]" else host
      s"${if tls then "https" else "http"}://$authority:$port"

    /** Resolved once, before `bind`, and reused throughout the run.
      *
      * - A private address is fine here, since reaching the upstream proxy is the feature.
      * - Loopback is fine too: a run-on-host proxy runs on the host, where the variable may legitimately point to
      *   loopback. In the container, loopback is the container's own, and connecting fails there per request, naming
      *   the endpoint. */
    def resolve(): Vector[InetAddress] =
      literal match
        case Some(address) => Vector(address)
        case None =>
          try InetAddress.getAllByName(host).toVector
          catch
            case ex: UnknownHostException =>
              throw IOException(s"the upstream proxy $spelled does not resolve: ${ex.getMessage}")

  object UpstreamEndpoint:

    def configured(read: String => Option[String]): Option[UpstreamEndpoint] =
      upstreamProxyVariable(read).map((variable, value) => parse(value, variable))

    def parse(value: String, variable: String): UpstreamEndpoint =
      def refuse(problem: String): Nothing =
        throw IllegalArgumentException(s"$variable $problem; the form is http[s]://[user:password@]host:port")

      if value.exists(ch => ch.isWhitespace || isForbiddenControl(ch)) then
        refuse("contains whitespace or a control character")

      val (tls, afterScheme) =
        if value.startsWith("http://") then (false, value.drop("http://".length))
        else if value.startsWith("https://") then (true, value.drop("https://".length))
        else refuse("does not start with http:// or https://")

      if afterScheme.exists(ch => ch == '?' || ch == '#') then refuse("carries a query or fragment")
      val (authority, path) = afterScheme.indexOf('/') match
        case -1 => (afterScheme, "")
        case i  => (afterScheme.substring(0, i), afterScheme.substring(i))
      if path != "" && path != "/" then refuse("carries a path")

      val (userinfo, hostPort) = authority.lastIndexOf('@') match
        case -1 => (None, authority)
        case i  => (Some(authority.substring(0, i)), authority.substring(i + 1))

      val (hostText, portText) =
        if hostPort.startsWith("[") then
          hostPort.indexOf("]:") match
            case -1 => refuse("has a bracketed host without a port after it")
            case i  => (hostPort.substring(1, i), hostPort.substring(i + 2))
        else
          hostPort.lastIndexOf(':') match
            case -1                              => refuse("has no port; the port must be explicit")
            case i if hostPort.indexOf(':') != i => refuse("has an IPv6 literal without brackets")
            case i                               => (hostPort.substring(0, i), hostPort.substring(i + 1))
      if hostText.isEmpty then refuse("has an empty host")
      val port =
        parseDecimal(portText)
          .filter(p => 1 <= p && p <= 65535)
          .map(_.toInt)
          .getOrElse(refuse("has no port; the port must be explicit"))

      val (host, literal) =
        if hostPort.startsWith("[") then
          val address =
            try InetAddress.ofLiteral(hostText)
            catch case _: IllegalArgumentException => refuse("has a bracketed host that is not an IPv6 literal")
          if !address.isInstanceOf[Inet6Address] then refuse("has a bracketed host that is not an IPv6 literal")
          (hostText, Some(address))
        else if isIpLiteral(hostText) then
          val address =
            try InetAddress.ofLiteral(hostText)
            catch case _: IllegalArgumentException => refuse("has a host that is neither a hostname nor an IP literal")
          (hostText, Some(address))
        else
          val name =
            try normalizeHost(hostText)
            catch case ex: BadRequest => refuse(s"has a host that is not a hostname: ${ex.getMessage}")
          (name, None)

      UpstreamEndpoint(variable, tls, host, literal, port, userinfo.map(basicAuthorization(_, refuse)))

    /** RFC 7617: `user:password`, each part decoded from the URL's percent-encoding. The user-id holds no `:`,
      * since `:` is the separator. The credential is UTF-8, as curl sends it. */
    def basicAuthorization(userinfo: String, refuse: String => Nothing): String =
      val (user, password) = userinfo.indexOf(':') match
        case -1 => (userinfo, "")
        case i  => (userinfo.substring(0, i), userinfo.substring(i + 1))
      if user.isEmpty then refuse("has userinfo with an empty user")
      val decodedUser = percentDecode(user, refuse)
      if decodedUser.contains(':') then refuse("has a user containing ':'")
      val credential = s"$decodedUser:${percentDecode(password, refuse)}"
      if credential.exists(isForbiddenControl) then refuse("has a credential containing a control character")
      "Basic " + Base64.getEncoder.encodeToString(credential.getBytes(StandardCharsets.UTF_8))

    /** Decodes escapes to their bytes, and everything else, a literal non-ASCII character included, to its UTF-8
      * bytes. So the two spellings of one credential decode alike. */
    def percentDecode(text: String, refuse: String => Nothing): String =
      val out = java.io.ByteArrayOutputStream()
      @tailrec
      def loop(i: Int): Unit =
        if i < text.length then
          if text.charAt(i) == '%' then
            val hex = Option.when(i + 3 <= text.length)(text.substring(i + 1, i + 3))
            val byte = hex.filter(_.forall(ch => Character.digit(ch, 16) >= 0)).map(Integer.parseInt(_, 16))
            out.write(byte.getOrElse(refuse("has a malformed percent-escape in its userinfo")))
            loop(i + 3)
          else
            val codePoint = text.codePointAt(i)
            out.write(Character.toString(codePoint).getBytes(StandardCharsets.UTF_8))
            loop(i + Character.charCount(codePoint))
      loop(0)
      String(out.toByteArray, StandardCharsets.UTF_8)

  /**
   * One CONNECT to the upstream proxy per origin address. The CONNECT names the vetted numeric address, never the
   * hostname: a hostname would let the upstream proxy resolve it to an address that the private-range check never
   * saw.
   * The tunnel socket then carries the same TLS that the direct socket would: the client's own hello without
   * inspection, and otherwise the inspected connection with the origin's name as SNI.
   */
  class UpstreamProxy(val endpoint: UpstreamEndpoint, val proxyAddresses: Vector[InetAddress]) extends OriginTransport:

    val summary = s"${TransportLineHead}upstream proxy ${endpoint.spelled} -> " +
      s"${proxyAddresses.map(_.getHostAddress).mkString(" ")} (${endpoint.variable})"

    def connect(addresses: Vector[InetAddress], port: Int): OriginSocket =
      @tailrec
      def loop(
        remaining: List[InetAddress],
        attempted: Vector[InetAddress],
        lastFailure: Option[IOException],
      ): OriginSocket =
        remaining match
          case Nil =>
            throw TransportFailure(
              attempted,
              lastFailure.fold("no resolved address could be connected")(_.getMessage),
            )

          case address :: rest =>
            val outcome =
              try tunnelTo(address, port)
              catch case ex: IOException => throw TransportFailure(attempted :+ address, ex.getMessage)
            outcome match
              case Right(origin) => origin
              case Left(ex)      => loop(rest, attempted :+ address, Some(ex))

      loop(addresses.toList, Vector.empty, None)

    /** Left is the retryable outcome: the upstream proxy could not reach this address, like a failed direct
      * connect, so the next address is tried. Anything else ends the attempt. */
    private def tunnelTo(address: InetAddress, port: Int): Either[IOException, OriginSocket] =
      val transport =
        try dial(proxyAddresses, endpoint.port)
        catch case ex: IOException => throw IOException(s"upstream proxy ${endpoint.spelled}: ${ex.getMessage}")
      val link =
        if !endpoint.tls then transport
        else
          try secure(transport)
          catch
            case ex: IOException =>
              closeQuietly(transport)
              throw IOException(s"upstream proxy ${endpoint.spelled}: ${ex.getMessage}")

      // A failed attempt closes the transport, never the TLS link. Closing the link waits on the upstream proxy
      // (closeTlsOutput), and nothing is owed to the upstream proxy after a refusal.
      try
        link.setSoTimeout(AgentEgressProxy.HandshakeTimeoutMillis)
        writeAscii(link.getOutputStream, connectRequest(address, port))
        val head = finalResponseHead(link, interimRead = 0)
        head.status match
          // Content-Length and Transfer-Encoding are ignored here, as RFC 9112 §6.3 requires: the tunnel starts
          // right after the head.
          case status if status / 100 == 2 =>
            link.setSoTimeout(0)
            Right(OriginSocket(link, transport, address))
          case 407 =>
            throw IOException("upstream proxy authentication required")
          case status @ (502 | 503 | 504) =>
            closeQuietly(transport)
            Left(IOException(s"upstream proxy returned $status"))
          case status =>
            throw IOException(s"upstream proxy returned $status")
      catch
        case ex: IOException =>
          closeQuietly(transport)
          throw ex

    def connectRequest(address: InetAddress, port: Int): String =
      val authority = address match
        case v6: Inet6Address => s"[${v6.getHostAddress}]:$port"
        case v4               => s"${v4.getHostAddress}:$port"
      s"CONNECT $authority HTTP/1.1\r\nHost: $authority\r\n" +
        endpoint.authorization.fold("")(value => s"Proxy-Authorization: $value\r\n") +
        "\r\n"

    /** The final head, past the interim heads that RFC 9110 §15.2 lets precede it. A 101 is the exception: a 101
      * switches the connection to a protocol that this CONNECT never offered, so the 101 ends the attempt as the
      * final answer it is. */
    @tailrec
    private def finalResponseHead(link: Socket, interimRead: Int): HttpResponseHead =
      val head = responseHead(link)
      if !head.interim || head.status == 101 then head
      else if interimRead == AgentEgressProxy.MaxInterimResponses then
        throw IOException(
          s"upstream proxy sent more than ${AgentEgressProxy.MaxInterimResponses} interim responses to the CONNECT",
        )
      else finalResponseHead(link, interimRead + 1)

    private def responseHead(link: Socket): HttpResponseHead =
      val bytes =
        try readHttpHeader(link.getInputStream, AgentEgressProxy.MaxHttpHeaderBytes)
        catch
          case _: ClosedWithoutRequest => throw IOException("upstream proxy closed before answering the CONNECT")
          case ex: BadRequest          => throw IOException(s"upstream proxy response head: ${ex.getMessage}")
      HttpResponseHead.parse(bytes, "upstream proxy response head")

    /** The endpoint's own TLS, verified for the name or literal that HTTPS_PROXY spelled, against the default trust
      * store: the image's public roots, or for a run-on-host proxy the roots of the launcher's own runtime. The
      * verification happens before the CONNECT is sent, the credential included. */
    private def secure(socket: Socket): SSLSocket =
      verifiedClient(
        socket, endpoint.host, endpoint.port, autoClose = true, sni = endpoint.literal.isEmpty,
        applicationProtocol = None,
      )

  /** The transport a run uses, chosen from its environment: direct unless HTTPS_PROXY is set. A parse refusal is an
    * IllegalArgumentException, and a failed endpoint resolution is an IOException. Both end the start before
    * `bind`. */
  def originTransport(read: String => Option[String]): OriginTransport =
    UpstreamEndpoint.configured(read) match
      case None           => Direct
      case Some(endpoint) => UpstreamProxy(endpoint, endpoint.resolve())

  def closeQuietly(socket: Socket): Unit =
    try socket.close()
    catch case _: IOException => ()

  /** Ends this hop's side of a TLS layer, waiting on the peer for DrainTimeoutMillis at most. close_notify goes
    * out, and the transport ends the rest; whoever opened the transport closes it.
    *
    * - SSLSocket.close is never called on a layer. JDK 25's SSLSocket.close waits for these, each for as long as
    *   the idle timeout:
    *   - the peer's close_notify, under the socket timeout (bruteForceCloseInput, deplete);
    *   - under TLS 1.2, the input lock that a read still blocked in the layer holds (waitForClose).
    * - close_notify itself waits for the output lock, which a write blocked in the layer holds. close_notify also
    *   waits for the transport's send buffer, which a peer that stopped reading leaves full (SSLSocketOutputRecord
    *   writes the alert synchronously).
    * - Past the deadline, the transport is closed under the layer, which ends the write. */
  def closeTlsOutput(tls: SSLSocket, transport: Socket): Unit =
    val sending = Thread.startVirtualThread: () =>
      try tls.shutdownOutput()
      catch case _: IOException => ()
    if !sending.join(Duration.ofMillis(AgentEgressProxy.DrainTimeoutMillis)) then closeQuietly(transport)

  /**
   * The close that must not read as a completed response: no close_notify, and a RST in place of the FIN (linger
   * 0). The peer's stack reports the RST as a reset. A FIN would give the EOF that a close-delimited body, or a TLS
   * client lenient about a missing close_notify, takes for the end.
   * Closing the TLS layer over the socket afterwards sends nothing.
   */
  def abortiveClose(socket: Socket): Unit =
    try
      socket.setSoLinger(true, 0)
      socket.close()
    catch case _: IOException => ()
