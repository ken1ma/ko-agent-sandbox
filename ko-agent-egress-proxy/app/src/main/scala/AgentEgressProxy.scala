// The egress proxy: the listening loop, the steps from CONNECT to tunnel, and the one-request inspected connection.
//
// The other files hold the rest:
//
// - RulesetHelper.scala: the ruleset and its decisions;
// - LogHelper.scala: the audit log's form; RequestAudit.scala: an inspected request's fields past the target;
// - RulePath.scala: a rule's path, and the spelling of a request path that is compared with it;
// - Refusals.scala: the refusal types, advice and response wording; RepositoryDocument.scala: how a message names a
//   document of the repository;
// - HTTPHelper.scala: HTTP handling;
// - TLSHelper.scala: TLS handling; CertificateHelper.scala: the certificates as PEM text;
// - GitHelper.scala: git protocol knowledge;
// - CredentialGrammar.scala: brokered credentials; CredentialRewrite.scala: their rewrite; CredentialCatalog.scala:
//   the preset credentials; CredentialLock.scala: the refusal at a credential-locked host;
// - VolumeLayout.scala: the persistent volume's layout, which SettleFlag settles, and the store;
// - LoginCatalog.scala: the agents' logins; LoginStore.scala: a volume's logins; TokenBody.scala and
//   LoginExchange.scala: a token request's and response's body, and what the proxy decides about each;
//   LoginBrokering.scala: what a run does with those decisions; LoginHold.scala: the login that a run holds until the
//   user confirms it; LoginSelection.scala: the launch's setting per login; LoginReport.scala: the report of a
//   volume's logins;
// - IPAddrHelper.scala: hostname and address vetting;
// - TransportHelper.scala: how a vetted address is reached, directly or through the upstream proxy that
//   HTTPS_PROXY names.
//
// The proxy issues no certificate. The launcher compiles X509Helper.scala in to issue the leaf, and the file sits in
// the proxy's sources because the proxy's tests issue their leaves with it.

package agentsandbox.egress

import java.io.{EOFException, FileInputStream, FileOutputStream, IOException, InputStream, OutputStream, PrintStream}
import java.net.{InetAddress, InetSocketAddress, ServerSocket, Socket, SocketException}
import java.nio.file.{AccessDeniedException, NoSuchFileException, Path}
import java.time.{Duration, Instant}
import java.security.GeneralSecurityException
import java.util.concurrent.{CountDownLatch, Executors, Semaphore}
import scala.annotation.tailrec
import scala.util.control.NonFatal

import CredentialRewrite.*
import HTTPHelper.*
import IPAddrHelper.*
import LogHelper.*
import Refusals.*
import RulesetHelper.*
import TLSHelper.*
import TransportHelper.*

object AgentEgressProxy:

  val ListenPort = 3128

  /** Printed after `bind` and after every other startup line, so a reader that saw this line has a proxy accepting
    * connections.
    *
    * - Every refusal of the startup, one for a failed write to the audit log included, ends the process before this
    *   line (serve).
    * - The launcher starts the sandbox only after this spelling, which follows the stamp that every line here
    *   starts with (AgentSandboxLauncher.isProxyReadyLine). ProxyContainerTest checks that the two match.
    * - The line prints the bound port, so a caller that set EGRESS_BIND with port 0 reads its ephemeral port from
    *   this line. */
  def readyLine(port: Int) = s"$ReadyText$port"
  private val ReadyText = "ko-agent-egress-proxy listening on :"
  val ReadyLine = readyLine(ListenPort)

  private val ReadyPort = s"${java.util.regex.Pattern.quote(ReadyText)}(\\d+)".r

  /** The port out of a ready line, stamped or not (RunOnHostProxy.awaitProxyPort,
    * AgentSandboxLauncher.isProxyReadyLine). */
  def readyPort(line: String): Option[Int] =
    LogHelper.unstamped(line).getOrElse(line) match
      case ReadyPort(port) => port.toIntOption
      case _               => None

  val ConnectTimeoutMillis = 10_000
  val HandshakeTimeoutMillis = 10_000
  val MaxHttpHeaderBytes = 16 * 1024
  val MaxClientHelloBytes = 64 * 1024
  val MaxConcurrentConnections = 256

  /*
   * An inspected connection is one HTTP request and its response, so this timeout bounds inactivity rather than
   * total duration. A `git clone` of a large repository transfers continuously and never approaches the timeout,
   * while GitHub can legitimately take minutes counting objects before the first byte.
   */
  val InspectedIdleTimeoutMillis = 300_000

  /** Interim responses read past before a final one: a CONNECT's (TransportHelper) or an inspected request's
    * (relayInspected). The bound is a count, because the timeouts bound each read and not the exchange. */
  val MaxInterimResponses = 8

  /** The pause after a failed accept, before the next accept. A failure that persists, such as the process at its
    * descriptor limit, then costs a line per pause in the audit log and no CPU, while connections wait in the listen
    * backlog. A failure that passes delays the next accept by this much. */
  val AcceptFailurePauseMillis = 100

  val CertificateVariable = "EGRESS_TLS_CERTIFICATE"
  val PrivateKeyVariable = "EGRESS_TLS_PRIVATE_KEY"
  val LogFileVariable = "EGRESS_LOG_FILE"
  val BindVariable = "EGRESS_BIND"

  val executor = Executors.newVirtualThreadPerTaskExecutor()
  val connectionSlots = Semaphore(MaxConcurrentConnections)

  val PrintRulesetFlag = "--print-ruleset"

  /** The exit status of a refused configuration, such as --print-ruleset's refusal of a rule or a preset. */
  val RefusedExit = 2
  val SourcesFlag = "--sources"
  val CheckHostFlag = "--check-host"
  val ResetLoginFlag = "--reset-login"

  def main(args: Array[String]): Unit =
    args.toList match
      case Nil                                       => serve()
      case PrintRulesetFlag :: Nil                   => printRuleset(sources = false)
      case PrintRulesetFlag :: SourcesFlag :: Nil    => printRuleset(sources = true)
      case CheckHostFlag :: host :: Nil              => checkHost(host)
      case VolumeLayout.SettleFlag :: root :: Nil    => settleVolume(Path.of(root))
      case ResetLoginFlag :: root :: login :: Nil    => resetLogin(Path.of(root), login)
      case _ =>
        System.err.println(
          s"ko-agent-egress-proxy takes no arguments, $PrintRulesetFlag [$SourcesFlag] to " +
            s"resolve the ruleset, print it, and exit, $CheckHostFlag <host> to report " +
            s"one host's ruleset decision and current DNS resolution, ${VolumeLayout.SettleFlag} <directory> to " +
            s"settle the persistent volume's layout there, or $ResetLoginFlag <directory> <login>|" +
            s"${LoginCatalog.AllLogins} to drop a login, or every login, from the volume's store there",
        )
        sys.exit(2)

  /** The layout container's run (VolumeLayout.settle): prints nothing once the layout is settled, or the refusal,
    * and exits with the refusal's status. A failed step exits 1 with the step's error. */
  def settleVolume(root: Path): Unit =
    val settled =
      try VolumeLayout.settle(root)
      catch
        case ex: IOException =>
          System.err.println(s"could not settle the persistent volume's layout: ${VolumeLayout.described(ex)}")
          sys.exit(1)
    settled match
      case Right(())    => ()
      case Left(refusal) =>
        System.err.println(refusal.reason)
        sys.exit(refusal.exit)

  /**
   * The container of the launcher's --reset-login (doc/login-brokering-internals.md, "Brokered agent logins"): drops
   * the login from the store of the volume mounted at `root`, under the store's exclusive lock, so a session on the
   * volume may run meanwhile. Prints what it did, then the volume's logins as a report (LoginReport), which the
   * launcher saves for the banner.
   *
   * - A volume without `store` holds no login: a launch has not settled its layout yet.
   * - A volume whose version file names an unknown layout is refused, as the layout container refuses it.
   */
  def resetLogin(root: Path, name: String): Unit =
    droppedLogin(root, name, () => java.time.Instant.now()) match
      case Right(lines) => lines.foreach(println)
      case Left((exit, reason)) =>
        System.err.println(reason)
        sys.exit(exit)

  /**
   * resetLogin's lines, or its exit status and reason.
   *
   * - `name` is a login of the catalog, or LoginCatalog.AllLogins for every login that the store holds.
   * - The lines name the store: a client's own credentials file can still hold real tokens, from before brokering or
   *   from a launch without it, and the action does not read that file.
   * - A volume of layout `0.0` holds no store: its root's entries are the sandbox's, a `store` among them
   *   (doc/design.md, "The persistent volume's store"), so the action touches nothing there. A settled volume without
   *   its version file is refused (VolumeLayout.layoutOf).
   * - `store` must be a directory, not a symlink, as the layout container requires.
   * - The report's instant is read under the lock of the write or of the read it reports, so it orders with the
   *   reports of the proxies on the volume (LoginReport).
   */
  def droppedLogin(root: Path, name: String, now: () => java.time.Instant): Either[(Int, String), Vector[String]] =
    val every = name == LoginCatalog.AllLogins
    def report(logins: Map[String, StoredLogin]) = LoginReport.of(now(), logins).line
    def none(reported: String) =
      Vector(s"the persistent volume's store holds no ${if every then "" else s"$name "}login", reported)
    // `all` drops every login that the store holds, including logins that the image's catalog no longer names.
    def dropped(logins: Map[String, StoredLogin]) =
      if every then logins.keys.toVector.sorted else Vector(name).filter(logins.contains)
    val what = if every then "the logins" else s"the $name login"
    if !every && LoginCatalog.Image.login(name).isEmpty then
      Left((RefusedExit, s"'$name' names no login of the catalog"))
    else
      try
        // The steps on the volume's own entries need a shell on the volume, which only a launch's refusal gives.
        VolumeLayout.layoutOf(root).left.map: refusal =>
          val shell = if refusal.exit == VolumeLayout.VolumeEditExit then "; launch once, which says how" else ""
          (refusal.exit, refusal.reason + shell)
        .flatMap: versioned =>
          val directory = root.resolve(VolumeLayout.Store)
          if !versioned then Right(none(report(Map.empty)))
          else if !VolumeLayout.isDirectory(directory) then
            Left((VolumeLayout.VolumeEditExit, s"${VolumeLayout.Store} is not a directory; launch once to settle it"))
          else
            Right(LoginStore(directory).update: logins =>
              val names = dropped(logins)
              if names.isEmpty then (logins, none(report(logins)))
              else
                val kept = logins -- names
                // A name outside the catalog came from the store's file, so it prints escaped, as the report has it:
                // it adds no line, such as a report of its own, and no control character.
                val shown = names.map(each => TokenBody.jsonString(each).drop(1).dropRight(1))
                val said = shown.map(each => s"dropped the $each login from the persistent volume's store")
                (kept, said :+ report(kept)))
      catch
        case ex: IOException              => Left((1, s"could not drop $what: ${VolumeLayout.described(ex)}"))
        case ex: IllegalArgumentException => Left((1, s"could not drop $what: ${ex.getMessage}"))

  /*
   * The dry run behind --egress-effective and every launch: no port, no log. The launcher runs this pure
   * computation with --network=none to read back what would be enforced.
   *
   * - The launcher also reads the leaf certificate's names from the ruleset lines.
   * - Warnings (RulesetHelper, `resolveRuleset`) go to stderr, so the data lines pipe cleanly.
   * - The dry run refuses a tunnel at a host of each login that EGRESS_LOGIN leaves brokered, which the launch's
   *   proxy would refuse at its start. The dry run has no store, so only the selection decides the refusal, and a
   *   --print-ruleset without the variable refuses for every login of the catalog.
   *
   * The dry run receives no inspection material, so these counts describe the configured treatments. serve()
   * reports actual inspection separately: a standalone image without material forwards even the configured inspected
   * hosts without inspection.
   */
  def printRuleset(sources: Boolean): Unit =
    try
      val resolved = configuredRuleset()
      val selection = LoginSelection.configured(LoginCatalog.Image, variable => Option(System.getenv(variable)))
      LoginSelection.tunnelProblem(selection.brokered(LoginCatalog.Image), resolved.tunnelHosts)
        .foreach(problem => throw IllegalArgumentException(LoginSelection.tunnelRefusal(problem)))
      rulesetLines(resolved).foreach(println)
      metadataLines(resolved).foreach(println)
      println(CredentialCatalog.DigestLine)
      println(LoginCatalog.DigestLine)
      println(CredentialCatalog.lockedLine(resolved.scopesOf))
      LoginCatalog.reachabilityLines(resolved.scopesOf).foreach(println)
      if sources then sourceLines(resolved).foreach(println)
      resolved.warnings.foreach(warning => System.err.println(s"warning: $warning"))
    catch
      case ex: IllegalArgumentException =>
        System.err.println(ex.getMessage)
        sys.exit(RefusedExit)

  /*
   * One host's decision under the resolved ruleset, plus the current DNS resolution as evidence. The two are
   * separate, because the ruleset's decision is fixed per run, while a connection resolves and validates the
   * destination again when it is made.
   * The launcher's --egress-check runs this through a one-shot container on a network built as the session's egress
   * network is. So the check resolves the host as the session's proxy does, never as the launcher's host does.
   */
  def checkHost(rawHost: String): Unit =
    val resolved =
      try configuredRuleset()
      catch
        case ex: IllegalArgumentException =>
          System.err.println(ex.getMessage)
          sys.exit(2)

    val host =
      try normalizeHost(rawHost)
      catch
        case ex: BadRequest =>
          System.err.println(s"'$rawHost' is not a hostname: ${ex.getMessage}")
          sys.exit(2)

    // The decision is authorizeRequest's, which decides a CONNECT too, so this diagnostic cannot disagree with
    // enforcement. For an IPv4-literal target, a denied host and a non-allowed host, the check prints the reason that
    // a CONNECT would get. Only for an accepted host does the check look up more: its resolved lines, one per scope.
    val decisions =
      try
        val authorized = authorizeRequest(ConnectRequest(host, 443), resolved, resolved.sessionSettings)
        ruleLines(authorized, resolved.hosts(authorized))
      catch case ex: Refusal => Vector(s"refused: ${ex.getMessage}")
    decisions.foreach(decision => println(s"ruleset: $host $decision"))

    val addresses =
      try
        val resolved = resolvePublic(host)
        println(s"resolves: ${resolved.map(_.getHostAddress).mkString(" ")}")
        resolved
      catch
        case ex: Refusal =>
          println(s"resolves: refused: ${ex.getMessage}")
          Vector.empty
        case ex: IOException =>
          println(s"resolves: failed: ${ex.getMessage}")
          Vector.empty

    // The check uses the transport that a launch would use, through the same parser, resolution and CONNECT. The check
    // opens one tunnel to the first vetted address and closes the tunnel before any TLS. One tunnel is enough to say
    // whether the upstream proxy allows a numeric CONNECT to this host, without asking the origin anything.
    UpstreamEndpoint.configured(variable => Option(System.getenv(variable))).foreach: endpoint =>
      val transport =
        try UpstreamProxy(endpoint, endpoint.resolve())
        catch
          case ex: (IllegalArgumentException | IOException) =>
            println(s"upstream proxy: refused: ${ex.getMessage}")
            sys.exit(2)
      println(transport.summary.stripPrefix(TransportLineHead))
      addresses.headOption.foreach: address =>
        try
          transport.connect(Vector(address), 443).close()
          println(s"upstream tunnel: established to ${address.getHostAddress}")
        catch case ex: IOException => println(s"upstream tunnel: failed: ${ex.getMessage}")

  def configuredRuleset(read: String => Option[String] = variable => Option(System.getenv(variable))): ResolvedEgress =
    resolveRuleset(read(ProfileVariable), read(PresetVariable), read(RuleVariable))

  /**
   * EGRESS_BIND is the listen address: `<ip-literal>:<port>`, IPv6 in brackets, port 0 for an ephemeral port read
   * back from the ready line.
   *
   * - Unset means the wildcard on ListenPort, which the container's own network namespace makes safe.
   * - A hostname is refused: this is a bind address, and a name would make where the proxy listens depend on the
   *   environment's resolver.
   */
  def parseBind(value: Option[String]): InetSocketAddress =
    value.filter(_.nonEmpty) match
      case None => InetSocketAddress(ListenPort)
      case Some(spelled) =>
        def refuse(): Nothing = throw IllegalArgumentException(
          s"$BindVariable is '$spelled'; the form is <ip-literal>:<port>, IPv6 in brackets, port 0 for ephemeral",
        )
        val (address, portText) = spelled match
          case s if s.startsWith("[") =>
            s.indexOf("]:") match
              case -1 => refuse()
              case i  => (s.substring(1, i), s.substring(i + 2))
          case s =>
            s.lastIndexOf(':') match
              case -1                       => refuse()
              case i if s.indexOf(':') != i => refuse() // an unbracketed IPv6 literal
              case i                        => (s.substring(0, i), s.substring(i + 1))
        val port = parseDecimal(portText).filter(p => 0 <= p && p <= 65535).map(_.toInt).getOrElse(refuse())
        val literal =
          try InetAddress.ofLiteral(address)
          catch case _: IllegalArgumentException => refuse()
        InetSocketAddress(literal, port)

  /** Serves the ruleset that the environment configures. `hostCommand` is set for a host command's proxy. */
  def serve(hostCommand: Option[RuleSettings.HostCommand] = None): Unit =
    /*
     * Everything reported goes to stderr and, with EGRESS_LOG_FILE set, to that host file too.
     *
     * - This setup comes first, so the startup lines reach the log, and the setup fails loudly. An enforcement point
     *   whose audit trail cannot be written should not start, and an enforcement point whose log stops being
     *   written serves nothing more (Run.requireAuditLog).
     * - Where a file is set, the file is the log. stderr is then a copy that podman removes with the container, and
     *   stderr's failed writes are not kept.
     * - Without a file, stderr is the log: a run-on-host proxy's starter redirects stderr into a file.
     * - The sink is the descriptor, not System.err: that PrintStream catches the failure before keepingFirstFailure
     *   could keep it.
     */
    val processStderr = FileOutputStream(java.io.FileDescriptor.err)
    val firstLogFailure = java.util.concurrent.atomic.AtomicReference[IOException]()
    def logFailure = Option(firstLogFailure.get)
    val sinks = Option(System.getenv(LogFileVariable)).filter(_.nonEmpty) match
      case Some(path) =>
        teeOutput(
          keepingFirstFailure(processStderr, java.util.concurrent.atomic.AtomicReference[IOException]()),
          keepingFirstFailure(FileOutputStream(path, true), firstLogFailure),
        )
      case None => keepingFirstFailure(processStderr, firstLogFailure)
    System.setErr(PrintStream(stampLines(sinks, () => Instant.now()), true))

    /*
     * The ruleset resolves before the port is bound. A malformed ruleset or bind address is then a container that
     * fails to start with the one-line reason; a stack trace would read as a proxy bug.
     * A launch gets no ruleset refusal here, since the launcher dry-runs the ruleset's variables first. The standalone
     * image does. A launch still ends here for what the dry run does not read: an HTTPS_PROXY that does not parse, a
     * store that the proxy cannot read, or inspection material that cannot be read or names a set other than the one
     * this ruleset inspects.
     */
    val (run, bind) =
      try
        val resolved = configuredRuleset()
        val inspection = loadInspection(resolved)
        val credentials = keepStoredPlaceholders(
          readCredentials(resolved, inspection.isDefined, FileInputStream(java.io.FileDescriptor.in)),
        )
        // After the ruleset, the inspection material and the credentials, so that their refusals are reported before an
        // endpoint that the proxy cannot resolve.
        val transport =
          try originTransport(variable => Option(System.getenv(variable)))
          catch
            case ex: IOException =>
              System.err.println(ex.getMessage)
              sys.exit(2)
        // The launcher's dry run refuses a tunnel at a brokered login's host too (printRuleset), so a launch never
        // gets that refusal here.
        val selection = LoginSelection.configured(LoginCatalog.Image, variable => Option(System.getenv(variable)))
        val logins = LoginBrokering.configured(
          selection.brokered(LoginCatalog.Image),
          inspection.isDefined,
          resolved.tunnelHosts,
          accounts = selection.accounts,
          inspectedHosts = resolved.inspected,
          any = selection.any,
        )
        if selection.any && credentials.nonEmpty then
          throw IllegalArgumentException(
            s"${LoginSelection.Variable} accepts a login to any account, and the launcher's answer comes on the " +
              s"standard input that ${CredentialGrammar.StdinVariable} reads; set one of the two",
          )
        (
          Run(
            resolved, inspection, transport, () => logFailure, credentials, logins = logins,
            acceptAnyLogin = selection.any, hostCommand = hostCommand,
          ),
          parseBind(Option(System.getenv(BindVariable))),
        )
      catch
        case ex: IllegalArgumentException =>
          System.err.println(ex.getMessage)
          sys.exit(2)

        case ex: (IOException | GeneralSecurityException) =>
          System.err.println(inspectionLoadFailure(ex))
          sys.exit(2)

    // Before the ready line: the launcher reads the log once the ready line is written, and relays this line.
    System.err.println(run.transport.summary)

    val server = ServerSocket()
    server.setReuseAddress(true)
    server.bind(bind)

    val lines = rulesetLines(run.resolved)
    lines.foreach(System.err.println)
    // The digest gives the audit log one stable, grep-able line that names the ruleset this run enforced. Two runs'
    // digests can be compared without diffing the lines above.
    System.err.println(s"ruleset digest: ${sha256Hex(lines.mkString("\n"))}")
    metadataLines(run.resolved).foreach(System.err.println)
    System.err.println(CredentialCatalog.DigestLine)
    System.err.println(LoginCatalog.DigestLine)
    run.resolved.warnings.foreach(warning => System.err.println(s"warning: $warning"))
    System.err.println(run.inspectionSummary)
    if run.credentials.nonEmpty then
      System.err.println(s"brokered credentials: ${run.credentials.map(_.binding.spelled).mkString(" ")}")
    CredentialLock.logLine(run.locks, CredentialCatalog.Image).foreach(System.err.println)
    run.credentials.flatMap(credential => credential.entry.map(entry => (entry.spelled, credential.placeholder)))
      .distinct.foreach((entry, placeholder) => System.err.println(VolumeLayout.placeholderLine(entry, placeholder)))

    // Before the ready line, so that the launcher reads the report with the placeholders.
    try run.logins.foreach(_.reportLogins())
    catch
      case ex: StoreFailure =>
        System.err.println(s"cannot read the logins in the store: ${ex.message}")
        sys.exit(2)

    logFailure.foreach: ex =>
      System.err.println(s"${auditLogFailure(ex)}; not starting")
      sys.exit(2)

    // Last: the launcher (AgentSandboxLauncher.awaitProxyReady) and the host runner (RunOnHostProxy.awaitProxyPort)
    // act on the ready line as soon as it is written. So the ready line comes after every line whose failed write
    // exits above.
    System.err.println(readyLine(server.getLocalPort))

    // The launcher keeps this input open through the session, writes the user's answer, and closes it. A launcher that
    // ends without an answer closes it too, which discards the held login.
    run.logins.filter(_ => run.acceptAnyLogin).foreach: logins =>
      Thread.ofPlatform().daemon().start: () =>
        val answer =
          try Option(java.io.BufferedReader(java.io.InputStreamReader(System.in)).readLine())
          catch case _: IOException => None
        logins.settleHeld(answer)

    acceptForever(server, run)

  /*
   * A launch supplies the leaf and its key exactly when the ruleset inspects a host.
   *
   * - Both absent, with a ruleset that inspects a host, means that the image runs on its own, with inspection off, and
   *   says so.
   * - Material for a ruleset that inspects nothing is an error, not a narrower ruleset. The launcher never issues a
   *   leaf for such a ruleset, so supplied material means that the two disagree about what this ruleset is
   *   (SECURITY.md, "Who holds the CA key").
   */
  def loadInspection(
    resolved: ResolvedEgress,
    read: String => Option[String] = variable => Option(System.getenv(variable)),
  ): Option[TlsInspection] =
    (read(CertificateVariable).filter(_.nonEmpty), read(PrivateKeyVariable).filter(_.nonEmpty)) match
      case (Some(certificate), Some(key)) =>
        if resolved.inspected.isEmpty then
          throw IllegalArgumentException(
            s"$CertificateVariable is set, but this ruleset inspects no host; " +
              "with nothing to inspect the material can only be a mistake",
          )
        Some(TlsInspection.load(Path.of(certificate), Path.of(key), resolved.inspected))
      case (None, None) => None
      case _ => throw IllegalArgumentException(s"$CertificateVariable and $PrivateKeyVariable must be set together")

  /**
   * The brokered credentials, read from `in` only with EGRESS_CREDS=stdin (CredentialGrammar.readBindings), and only
   * before the ready line. A binding whose host this proxy does not inspect is refused, and so is a binding without the
   * material to inspect its host. Either binding would show as a 401 inside the sandbox, with nothing in the log to
   * explain it.
   *
   * A preset credential keeps the targets whose host this proxy inspects: a run-on-host proxy receives an entry when
   * its program's rules allow one of the entry's hosts (RunOnHostSandbox.credentialsFor). The launch refuses an entry
   * with a host that the session's proxy does not inspect, so that proxy keeps every target.
   */
  def readCredentials(
    resolved: ResolvedEgress,
    inspecting: Boolean,
    in: => InputStream,
    read: String => Option[String] = variable => Option(System.getenv(variable)),
  ): Vector[BrokeredCredential] =
    read(CredentialGrammar.StdinVariable).filter(_.nonEmpty) match
      case None => Vector.empty
      case Some(CredentialGrammar.StdinValue) =>
        val credentials = CredentialGrammar.readBindings(in) match
          case Right(bindings) => bindings
          case Left(reason) => throw IllegalArgumentException(s"cannot read the brokered credentials: $reason")
        val (preset, bound) = credentials.partition(_.entry.isDefined)
        bound.find(credential => !resolved.inspected.contains(credential.binding.host)).foreach: credential =>
          throw IllegalArgumentException(
            s"${credential.binding.spelled}: this proxy does not inspect ${credential.binding.host}, " +
              "so nothing would be substituted there",
          )
        val kept = credentials.filter(credential =>
          credential.entry.isEmpty || resolved.inspected.contains(credential.binding.host),
        )
        preset.flatMap(_.entry).distinct.find(entry => !kept.exists(_.entry.contains(entry))).foreach: entry =>
          throw IllegalArgumentException(
            s"${entry.spelled}: this proxy inspects none of ${entry.hosts.mkString(", ")}, so nothing would be " +
              "substituted",
          )
        if credentials.nonEmpty && !inspecting then
          throw IllegalArgumentException(
            s"brokered credentials need TLS inspection; set $CertificateVariable and $PrivateKeyVariable",
          )
        kept
      case Some(other) =>
        throw IllegalArgumentException(
          s"${CredentialGrammar.StdinVariable} is '$other'; " +
            s"the only value it accepts is ${CredentialGrammar.StdinValue}",
        )

  /**
   * The credentials with each preset credential's placeholder as the volume's store keeps it, where EGRESS_STORE
   * names the store (VolumeLayout.keepPlaceholders). The launcher proposes each placeholder, and the store keeps the
   * first one proposed on the volume, so a copy that a client kept from an earlier session still works.
   *
   * - Without the variable, as in a run-on-host proxy, which receives the placeholders that the session's proxy
   *   reported, each proposed placeholder stays.
   * - A stored placeholder equal to another credential's is refused: the proxy could not tell which value it stands
   *   for.
   */
  def keepStoredPlaceholders(
    credentials: Vector[BrokeredCredential],
    read: String => Option[String] = variable => Option(System.getenv(variable)),
  ): Vector[BrokeredCredential] =
    val proposed = credentials.flatMap(credential => credential.entry.map(_.spelled -> credential.placeholder)).distinct
    read(VolumeLayout.StoreVariable).filter(_.nonEmpty) match
      case Some(store) if proposed.nonEmpty =>
        val kept =
          try VolumeLayout.keepPlaceholders(Path.of(store), proposed)
          catch
            case ex: IOException =>
              throw IllegalArgumentException(
                s"cannot keep the preset credentials' placeholders in $store: ${VolumeLayout.described(ex)}",
              )
        val replaced = credentials.map(credential =>
          credential.entry.fold(credential)(entry => credential.copy(placeholder = kept(entry.spelled))),
        )
        val byRecord = replaced.map(credential =>
          credential.entry.fold(credential.binding.name)(_.spelled) -> credential.placeholder,
        ).distinct
        byRecord.groupBy(_(1)).collectFirst { case (_, records) if records.size > 1 => records.map(_(0)) }.foreach:
          records =>
            throw IllegalArgumentException(
              s"${records.mkString(" and ")} would share one placeholder, which the volume's store keeps; launch " +
                "without one of them",
            )
        replaced
      case _ => credentials

  /**
   * What loadInspection throws for material that cannot be read or parsed. A missing file and a denied one get
   * their reason spelled out, since the JDK's message for both is only the path.
   * For a denied file, that path misleads: podman mounts a file that the container cannot read without
   * complaint, so the path exists on the host and in the container.
   */
  def inspectionLoadFailure(ex: IOException | GeneralSecurityException): String =
    val reason = ex match
      case denied: AccessDeniedException =>
        s"${denied.getFile}: permission denied; check the file's mode and owner against this " +
          "container's user, and on an SELinux-enforcing host the file's label"
      case missing: NoSuchFileException => s"${missing.getFile}: no such file"
      case _                            => ex.getMessage
    s"cannot load the TLS inspection material: $reason"

  case class Run(
    resolved: ResolvedEgress,
    inspection: Option[TlsInspection],
    transport: OriginTransport,
    // Set by serve(): the first write to the log that failed. The log is the file where one is set, else stderr.
    auditLogFailure: () => Option[IOException] = () => None,
    credentials: Vector[BrokeredCredential] = Vector.empty,
    audit: RequestAudit = RequestAudit(),
    // The logins that this run brokers, on its volume's store (LoginBrokering.configured).
    logins: Option[LoginBrokering] = None,
    // Whether the launch is one with --accept-any-login.
    acceptAnyLogin: Boolean = false,
    // Set where the proxy serves a host command, not a session.
    hostCommand: Option[RuleSettings.HostCommand] = None,
  ):
    val rules: RuleSettings = hostCommand.getOrElse(resolved.sessionSettings)

    /** The refusal at each credential-locked host of this run (CredentialLock.locks). */
    lazy val locks: Map[String, CredentialLock] =
      CredentialLock.locks(
        CredentialCatalog.Image, resolved.scopesOf, credentials, logins.fold(Vector.empty)(_.catalog.logins),
      )

    /**
     * Refuses for the rest of the run once a line failed to be written to the log: a log that resumed would lack
     * the lines between, and nothing in the log would say so.
     *
     * - The proxy calls this before it authorizes a connection, and again after the connection's `allow` line and
     *   before its first relayed byte. So no connection is served whose line was not written.
     * - A connection already past that point continues to its end, and the log may lack its later lines, such as an
     *   `error` or a `chunked-end` line (SECURITY.md, "Egress proxy").
     */
    def requireAuditLog(): Unit =
      auditLogFailure().foreach: ex =>
        throw Refusal(Refusals.auditLogFailure(ex), RefusalAdvice.auditLog(rules), "proxy_internal_error")

    def inspectionSummary: String =
      inspection match
        case Some(_) =>
          s"tls inspection: active for the ${resolved.inspected.size} inspected hosts"
        case None =>
          "tls inspection: off; every allowed host is an opaque, writable tunnel"

  @tailrec
  def acceptForever(server: ServerSocket, run: Run): Unit =
    /*
     * A failed accept must not take the proxy down: every agent behind the proxy would lose network access until
     * someone noticed. A closed listening socket is the one unrecoverable case, and it ends the loop rather than
     * spinning on it.
     */
    val accepted =
      try Some(server.accept())
      catch
        case ex: IOException =>
          System.err.println(s"accept failed: ${ex.getMessage}")
          if !server.isClosed then Thread.sleep(AcceptFailurePauseMillis)
          None

    accepted.foreach(client => dispatch(client, run))

    if !server.isClosed then acceptForever(server, run)

  def dispatch(client: Socket, run: Run): Unit =
    if !connectionSlots.tryAcquire() then
      try respondQuietly(client, 503, "Service Unavailable", "connection_limit_reached")
      finally closeQuietly(client)
    else
      try
        executor.execute(() =>
          try handle(client, run)
          finally connectionSlots.release(),
        )
      catch
        case NonFatal(ex) =>
          // The permit was acquired above and this connection will never run.
          connectionSlots.release()
          closeQuietly(client)
          System.err.println(s"could not start connection handler: ${ex.getMessage}")

  def handle(client: Socket, run: Run): Unit =
    // The audit context, filled in as the proxy parses the request: a `-` in the line marks a value that the proxy did
    // not read, because the connection ended first or the request was malformed. The host is the target as the sandbox
    // requested it until the ruleset allows it, and the normalized name from then on. auditLine has the grammar.
    var host = "-"
    var addresses = Vector.empty[InetAddress]
    try
      // An IO failure while reading the request is the client's, not the origin's. The failure is rethrown as a
      // BadRequest, so the log does not record a 502 against an origin that the proxy never dialled.
      val request =
        try
          client.setSoTimeout(HandshakeTimeoutMillis)
          client.setTcpNoDelay(true)
          ConnectRequest.parse(
            readHttpHeader(client.getInputStream, MaxHttpHeaderBytes),
          )
        catch
          case ex: IOException =>
            throw BadRequest(s"unreadable CONNECT request: ${ex.getMessage}")

      host = request.host
      // Before the ruleset: a failed log is a reason to refuse every host, whatever this host's rules are.
      run.requireAuditLog()
      host = authorizeRequest(request, run.resolved, run.rules)
      addresses = resolvePublic(host)
      val origin = run.transport.connect(addresses, request.port)

      try runEstablishedTunnel(client, origin, host, run)
      finally origin.close()

    catch
      case _: ClosedWithoutRequest =>
        System.err.println(auditLine("error", host, "-", "", "client closed before sending a request"))

      case ex: BadRequest =>
        // Parse failures keep `-` in the method field: outside a tunnel, the field holds only `-` or CONNECT, so a
        // refused method appears only in the text.
        System.err.println(auditLine("deny", host, "-", "", ex.getMessage))
        // After a failed log write, every request is answered with that reason, this one included. The run-on-host
        // supervisor asks with a request that is not a CONNECT, so a proxy that is still logging records no refused
        // host for the request (RunOnHostProxy.unwritableProxyLog).
        try
          run.requireAuditLog()
          respondQuietly(client, 400, "Bad Request", "http_request_error", Some(ex.getMessage), bodyless = true)
        catch
          case refusal: Refusal =>
            respondQuietly(
              client, 403, "Forbidden", refusal.proxyError, Some(refusal.getMessage), Some(refusal.advice),
            )

      case ex: Refusal =>
        System.err.println(auditLine("deny", host, "CONNECT", "", ex.getMessage))
        // A failed CONNECT may carry a body (RFC 9110 §9.3.6 forbids one only on a 2xx). Clients discard the body.
        // The image's ko-sandbox-egress-check reads the body, so this refusal's reason reaches the sandbox through that
        // program.
        respondQuietly(client, 403, "Forbidden", ex.proxyError, Some(ex.getMessage), Some(ex.advice))

      case ex: IOException =>
        val stage = ex match
          case failure: TransportFailure => s"tried ${failure.attempted.map(_.getHostAddress).mkString(" ")}:"
          case _ if addresses.isEmpty    => "resolution:"
          case _                         => s"resolved ${addresses.map(_.getHostAddress).mkString(" ")}:"
        System.err.println(auditLine("error", host, "CONNECT", "", s"$stage ${ex.getMessage}"))
        // The body carries the stage, as a refusal's body carries its reason. The ruleset allowed this host, so the
        // agent's next step is to report what failed, and only ko-sandbox-egress-check shows the body.
        val proxyError = if stage == "resolution:" then "dns_error" else "destination_unavailable"
        respondQuietly(client, 502, "Bad Gateway", proxyError, Some(s"$stage ${ex.getMessage}"))

      case NonFatal(ex) =>
        System.err.println(
          auditLine("error", host, "CONNECT", "", s"internal: ${ex.getClass.getSimpleName}: ${ex.getMessage}"),
        )
        // Only the class: the message of an exception that nobody planned for may hold what the sandbox should not
        // read, and the log has the message.
        respondQuietly(
          client, 500, "Internal Server Error", "proxy_internal_error",
          Some(s"internal: ${ex.getClass.getSimpleName}"), bodyless = true,
        )

    finally
      closeQuietly(client)

  def runEstablishedTunnel(
    client: Socket,
    origin: OriginSocket,
    connectHost: String,
    run: Run,
  ): Unit =
    writeAscii(client.getOutputStream, "HTTP/1.1 200 Connection Established\r\n\r\n")

    try
      val hello =
        TlsClientHello.read(
          client.getInputStream,
          MaxClientHelloBytes,
        )

      // A tunnel host is opaque. Every other allowed host is inspected with its lines' scopes (Ruleset.scopesOf),
      // unless this run has no material at all.
      val inspecting = run.inspection.filter(_ => !run.resolved.tunnelHosts.contains(connectHost))

      validateTlsIdentity(connectHost, hello, opaqueTunnel = inspecting.isEmpty)

      inspecting match
        case Some(inspection) =>
          runInspectedConnection(
            client, origin, connectHost, hello, inspection,
            run.resolved.scopesOf(connectHost),
            run.resolved.allows,
            run.rules,
            run.requireAuditLog,
            run.credentials,
            run.audit,
            run.locks.get(connectHost),
            run.logins,
          )

        case None =>
          System.err.println(
            auditLine("allow", connectHost, "CONNECT", "", s"-> ${origin.address.getHostAddress}"),
          )
          run.requireAuditLog()

          /*
           * TlsClientHello.read consumed the records needed to inspect the ClientHello. Those exact bytes go out
           * unchanged before the switch to an opaque bidirectional tunnel.
           */
          origin.socket.getOutputStream.write(hello.wireBytes)
          origin.socket.getOutputStream.flush()

          client.setSoTimeout(0)
          origin.socket.setSoTimeout(0)

          tunnel(client, origin.socket)

    catch
      /*
       * HTTP 200 has already been sent, so an HTTP error response would be protocol garbage at this point. The proxy
       * fails closed by dropping the tunnel.
       */
      case ex: BadTls =>
        System.err.println(auditLine("deny", connectHost, "CONNECT", "", ex.getMessage))

      case ex: BadRequest =>
        System.err.println(auditLine("deny", connectHost, "CONNECT", "", ex.getMessage))

      case ex: Refusal =>
        System.err.println(auditLine("deny", connectHost, "CONNECT", "", ex.getMessage))

      case ex: IOException =>
        System.err.println(auditLine("error", connectHost, "CONNECT", "", s"tunnel: ${ex.getMessage}"))

      case NonFatal(ex) =>
        System.err.println(
          auditLine(
            "error", connectHost, "CONNECT", "",
            s"internal: ${ex.getClass.getSimpleName}: ${ex.getMessage}",
          ),
        )

  /*
   * One request and its response, then the connection ends, and both peers are told.
   *
   * - The response ends where its framing says, or at the origin's close when it has none. The proxy then closes the
   *   origin's connection at once (relayInspected). toOriginBytes says which requests also ask the origin to close.
   * - The response reaches the client with this proxy's own `Connection: close`, whatever the origin's hop said
   *   (toClientBytes).
   * - Keeping the connection alive would mean agreeing with the origin about where each message ends: the exact
   *   disagreement that request smuggling exploits.
   * - After the response, the proxy only drains the client (drainClient) and never answers the client again.
   * - The exception is a granted WebSocket handshake: its checked 101 hands the connection to relayStream, which
   *   parses nothing more.
   *
   * The cost is a handshake per request. Under git's protocol v2, a `git fetch` costs one for the discovery, one for
   * the list of refs when git asks for it, and one for each round of negotiation.
   */
  def runInspectedConnection(
    client: Socket,
    origin: OriginSocket,
    host: String,
    hello: TlsClientHello,
    inspection: TlsInspection,
    hostScopes: Map[String, Set[String]],
    allowed: String => Boolean,
    rules: RuleSettings,
    requireAuditLog: () => Unit,
    credentials: Vector[BrokeredCredential] = Vector.empty,
    audit: RequestAudit = RequestAudit(),
    lock: Option[CredentialLock] = None,
    logins: Option[LoginBrokering] = None,
  ): Unit =
    val clientTls = inspection.accept(client, hello.wireBytes)

    // The in-tunnel audit context, like handle()'s: `-` until the request head parses. The allow line prints only
    // after the origin leg connects, so a failing request's method and target must go on the deny or error line, or
    // they would never be recorded.
    var method = "-"
    var target = ""
    // The allow line's id, which every later line of the request repeats, so that a failure names its request.
    var allowId: Option[Long] = None
    def why(text: String): String = allowId.fold(text)(id => s"id=$id $text")

    try
      try
        // The credentials are substituted before authorization and framing, so the decision and the origin see the same
        // head: a `service` parameter whose value is substituted is read with its new value (GitHelper). Keep the
        // substitution first: a check that read the head before the substitution would judge a request that the origin
        // never receives. The credential lock is the exception: it judges the credentials that the sandbox sent, and
        // the substitution changes only a placeholder, never the method, the path or an Upgrade that the lock also
        // reads.
        // A read failure is rethrown as handle() rethrows an unreadable CONNECT: the failure is the client's, not an
        // origin's.
        val raw =
          try readHttpHeader(clientTls.getInputStream, MaxHttpHeaderBytes)
          catch case ex: IOException => throw BadRequest(s"unreadable request head: ${ex.getMessage}")
        val asSent = HttpRequestHead.parse(raw)
        val login = logins.map(_.Request(host))
        val placeholders = login.fold(Vector.empty)(_.placeholders)
        method = asSent.method
        target = asSent.printedTarget(credentials, placeholders.map(_.substitute))
        lock.foreach(_.check(asSent, placeholders))
        // A brokered login's placeholder becomes the real token in the place that the login names.
        val substituted = asSent.withCredentials(host, credentials, login.fold(Vector.empty)(_.substitutes))
        val head = substituted.head

        authorizeInspectedRequest(host, head, hostScopes, allowed, rules)
        // After the authorization, so that a WebSocket handshake that no line grants keeps its 426, which sends Codex
        // to HTTP, whose refusal then shows the accounts.
        login.foreach(_.checkLogin(asSent))
        login.foreach(_.checkRoute(head, substituted.injected))
        // A token or revoke request is read whole and decided here, so that a refused one reaches no origin.
        val checked = login.flatMap:
          _.checkedRequest(head.withoutHopHeaders, substituted.injected, () => wholeRequestBody(clientTls, head))

        val originTls = inspection.connect(origin.socket, host)

        try
          val injected = Option.when(substituted.injected.nonEmpty)(s"inject=${substituted.injected.mkString(",")} ")
          val printedMethod = method
          val printedTarget = target

          /** Prints the request's `allow` line, with the `login=` field of a checked request's decision. The line
            * comes after the origin leg connects, so a request that never reaches the origin gets no id. */
          def allow(mark: Option[String]): Long =
            val fields = audit.allowFields(asSent, head.bodyFraming)
            allowId = Some(fields.id)
            System.err.println(
              auditLine(
                "allow", host, printedMethod, printedTarget,
                s"${injected.getOrElse("")}${fields.text}${mark.fold("")(field => s"$field ")}-> " +
                  origin.address.getHostAddress,
              ),
            )
            requireAuditLog()
            fields.id

          // A checked request's line waits for its exchange (relayInspected): a refresh or a revoke is decided again
          // under the store's lock, and goes out under that decision's mark or not at all.
          if checked.isEmpty then allow(None)
          val switched = relayInspected(
            clientTls, originTls, origin, head,
            relayed =>
              if head.bodyFraming == BodyFraming.Chunked then
                allowId.foreach: id =>
                  System.err.println(RequestAudit.chunkedEndLine(host, printedMethod, printedTarget, id, relayed)),
            checked,
            mark => allow(mark),
          )
          for
            replaced <- checked.map(_.echoes).filter(_ > 0)
            id <- allowId
          do System.err.println(RequestAudit.tokenEchoLine(host, printedMethod, printedTarget, id, replaced))
          if switched then
            val streamed = relayStream(clientTls, client, originTls, origin.transport)
            allowId.foreach: id =>
              System.err.println(RequestAudit.webSocketEndLine(host, printedMethod, printedTarget, id, streamed))
        finally closeTlsOutput(originTls, origin.transport)

      catch
        case _: ClosedWithoutRequest =>
          // Logged even so: a connection that completed the TLS handshake must not vanish without a line. No
          // response goes out, since the peer is gone.
          System.err.println(
            auditLine("error", host, method, target, "client closed before sending a request"),
          )

        case ex: TruncatedResponse =>
          System.err.println(auditLine("error", host, method, target, why(s"relay: ${ex.getMessage}")))
          abortiveClose(client)

        // A client that half-closed after a short body still reads this 502. A client that reset receives nothing.
        case ex: ClientFailure =>
          System.err.println(auditLine("error", host, method, target, why(s"client: ${ex.getMessage}")))
          respondInsideTls(clientTls, method, 502, "Bad Gateway", "http_protocol_error", ex.getMessage)

        case ex: BadRequest =>
          System.err.println(auditLine("deny", host, method, target, why(ex.getMessage)))
          respondInsideTls(clientTls, method, 400, "Bad Request", "http_request_error", ex.getMessage)

        case ex: Refusal =>
          System.err.println(auditLine("deny", host, method, target, why(ex.getMessage)))
          val (status, reason) = if ex.upgradeRequired then (426, "Upgrade Required") else (403, "Forbidden")
          respondInsideTls(clientTls, method, status, reason, ex.proxyError, ex.getMessage, Some(ex.advice))

        // The provider has acted on the request, so the answer is not a 403 (ResponseRefused).
        case ex: ResponseRefused =>
          System.err.println(auditLine("deny", host, method, target, why(ex.getMessage)))
          respondInsideTls(
            clientTls, method, 502, "Bad Gateway", ex.proxyError, ex.getMessage, Some(ex.advice),
          )

        // As handle() answers an internal failure: only the class, since the message names the store's path.
        case ex: StoreFailure =>
          System.err.println(auditLine("error", host, method, target, why(s"store: ${ex.getMessage}")))
          respondQuietly(
            clientTls, 500, "Internal Server Error", "proxy_internal_error",
            Some(s"internal: ${ex.getClass.getSimpleName}"), bodyless = true,
          )

        case ex: IOException =>
          System.err.println(auditLine("error", host, method, target, why(s"origin: ${ex.getMessage}")))
          respondInsideTls(clientTls, method, 502, "Bad Gateway", originProxyError(ex), ex.getMessage)

    finally closeTlsOutput(clientTls, client)

  /*
   * Parses the final response's framing before forwarding its head, while an invalid head can still be reported as
   * a 502. Body relay failures require TruncatedResponse's abortive close.
   *
   * `origin.transport` is the TCP connection under every TLS layer of the origin leg (OriginSocket).
   * Closing the transport is what ends I/O blocked in a layer. The layer's own close cannot end that I/O
   * (closeTlsOutput), and over a socket that the layer does not own (TlsInspection), the layer's close does not
   * close the transport either.
   */
  // Socket rather than SSLSocket: nothing here is TLS-specific, since the sockets arrive already inside the tunnel.
  // Plain sockets also let the tests run the relay on loopback pairs.
  // True when the origin switched a granted WebSocket handshake to its stream, which the caller relays
  // (relayStream). An `Upgrade` in `head` is one that authorizeInspectedRequest granted.
  //
  // With `checked`, the proxy reads the request's answer whole (LoginBrokering.CheckedRequest): the decision
  // runs the exchange, and nothing of the final response reaches the client before the decision returns the body
  // to forward. A response that the decision refuses ends in ResponseRefused. `announce` prints the request's
  // `allow` line as the exchange sends the request, with the mark of the decision that the request goes out under.
  def relayInspected(
    clientTls: Socket,
    originTls: Socket,
    origin: OriginSocket,
    head: HttpRequestHead,
    // Called once for a request with a body: from the upload's thread when the body ends, or from this method, once a
    // body that this hop read whole is written, or when the write of the head or of that body fails.
    bodyRelayed: BodyRelayed => Unit = _ => (),
    checked: Option[CheckedRequest] = None,
    announce: Option[String] => Unit = _ => (),
  ): Boolean =
    val originTransport = origin.transport
    val toOrigin = originTls.getOutputStream
    val fromOrigin = originTls.getInputStream
    val toClient = clientTls.getOutputStream

    clientTls.setSoTimeout(InspectedIdleTimeoutMillis)
    originTls.setSoTimeout(InspectedIdleTimeoutMillis)

    val framing = head.bodyFraming
    val upgrade = head.values("Upgrade").headOption

    // Set by `send`, on the relay's thread: the upload of a body that the client still sends.
    var upload: Option[Upload] = None

    // The interim heads of an exchange whose request body this hop sends whole, kept until its decision returns.
    // Such an exchange may run under the store's exclusive lock (LoginBrokering): a write to the client there
    // could outlast the exchange's bound, and a failed one would abandon an exchange whose answer the store needs.
    // A client that still sends its body gets each interim head at once: it may wait for the origin's `100`.
    var retaining = false
    val retained = Vector.newBuilder[Array[Byte]]

    /** Sends `request`'s head, then `whole` where this hop read the body whole, or else the client's body as it
      * arrives, on the upload's thread. */
    def send(request: HttpRequestHead, whole: Option[Array[Byte]]): Unit =
      try
        toOrigin.write(upgrade.fold(request.toOriginBytes)(request.toOriginUpgradeBytes))
        whole.foreach(toOrigin.write)
        toOrigin.flush()
      catch
        case ex: IOException =>
          if framing != BodyFraming.Empty then bodyRelayed(BodyRelayed(0, complete = false))
          throw ex
      if framing != BodyFraming.Empty then
        whole match
          case Some(bytes) => bodyRelayed(BodyRelayed(bytes.length, complete = true))
          case None =>
            upload = Some(Upload(clientTls.getInputStream, toOrigin, originTransport, framing, bodyRelayed))

    if checked.isEmpty then send(head, None)

    /** Ends the origin's connection once its response is whole, before the wait for the client's end (drainClient),
      * so that this proxy closes first (toOriginBytes says why). The upload has ended by then, so no write to the
      * origin is cut off. */
    def closeOrigin(): Unit =
      closeTlsOutput(originTls, originTransport)
      origin.close()

    /** A response head to the client, before any of the response body. */
    def headToClient(bytes: Array[Byte]): Unit =
      try
        toClient.write(bytes)
        toClient.flush()
      catch case ex: IOException => throw ClientFailure(ex.getMessage)

    /** The upload's failure instead of the origin's, when the upload failed first. Malformed chunking from the client
      * gives a 400, not the origin's 502, and the client's broken connection gives an error line of the client's. */
    def failed(ex: IOException): Exception =
      upload.flatMap(_.failureBeforeAnswer) match
        case Some(bad: BadRequest) => bad
        case Some(broken)          => ClientFailure(s"request body: ${broken.getMessage}")
        case None                  => ex

    def responseHead(): HttpResponseHead =
      val bytes =
        try readHttpHeader(fromOrigin, MaxHttpHeaderBytes)
        catch
          case _: ClosedWithoutRequest => throw failed(IOException("origin closed before the response head"))
          case ex: BadRequest          => throw failed(IOException(s"origin response head: ${ex.getMessage}"))
          case ex: IOException         => throw failed(ex)
      HttpResponseHead.parse(bytes)

    /** Every interim head reaches the client, the origin's 100 among them. None is this proxy's own, except the
      * `100` for a body that this hop reads whole (wholeRequestBody).
      *
      * - The Expect went to the origin unchanged (toOriginBytes drops only this hop's headers). So a client that holds
      *   its body back for a 100 that the origin never sends does what it would do when connected to that origin
      *   directly: it sends the body on its own timer, which is 1s for curl.
      * - A 101 to a request without an Upgrade is refused before it is forwarded: what follows a 101 is no longer
      *   HTTP.
      * - A 101 to a granted handshake ends the HTTP exchange once its `Sec-WebSocket-Accept` matches the key. An
      *   origin that answers 101 without computing the value would let the client send requests that this proxy
      *   neither authorizes nor logs.
      * - The 101 must also name the WebSocket in its own `Upgrade`, since toClientUpgradeBytes writes the client's
      *   pair: the client cannot check what the origin switched to. */
    @tailrec
    def finalResponseHead(interimRead: Int = 0): HttpResponseHead =
      val response = responseHead()
      if response.status == 101 then
        if upgrade.isEmpty then
          throw IOException("origin answered 101 Switching Protocols to a request sent without Upgrade")
        val key = head.values("Sec-WebSocket-Key").head
        if response.values("Sec-WebSocket-Accept") != Vector(webSocketAccept(key)) then
          throw IOException("origin answered 101 without the Sec-WebSocket-Accept of the handshake's key")
        if !response.values("Upgrade").map(_.toLowerCase(java.util.Locale.ROOT)).sameElements(Vector("websocket")) then
          throw IOException("origin answered 101 without Upgrade: websocket")
        response
      else if !response.interim then
        upload.foreach(_.originAnswered())
        response
      else if interimRead == MaxInterimResponses then
        throw IOException(s"origin sent more than $MaxInterimResponses interim responses")
      else
        // Before a checked response, an interim head goes without a framing header too, which HTTP forbids on it.
        val interim =
          if checked.isDefined then response.toClientBytesWhole(None) else response.toClientBytes(BodyFraming.Empty)
        if retaining then retained += interim else headToClient(interim)
        finalResponseHead(interimRead + 1)

    /** A checked request's exchange: the request, asking for a body without a content coding, and the final
      * response read whole. The response's head waits in `answered` for the decision. */
    var answered: Option[(HttpResponseHead, BodyFraming)] = None
    val exchange = new OriginExchange:
      def run(
        body: Option[Array[Byte]], mark: Option[String], withinMillis: Option[Int], maxBytes: Int,
      ): WholeResponse =
        if answered.isDefined then throw IllegalStateException("a checked request runs one exchange")
        retaining = body.isDefined
        announce(mark)
        within(withinMillis, originTransport):
          val asked = head.withoutHopHeaders.acceptingIdentity
          send(body.fold(asked)(bytes => asked.withWholeBody(bytes.length)), body)
          val response = finalResponseHead()
          val responseFraming = response.bodyFraming(head.method)
          val bytes =
            try readWhole(fromOrigin, responseFraming, maxBytes)
            catch
              case _: BodyTooLong =>
                throw ResponseRefused(
                  s"token response: a body longer than $maxBytes bytes", "http_response_body_size",
                )
              case ex: EOFException => throw IOException(s"origin response body: ${ex.getMessage}")
              case ex: BadRequest   => throw IOException(s"origin chunking unparseable: ${ex.getMessage}")
          if bytes.nonEmpty && response.coded then
            throw ResponseRefused("token response: a body with a content coding", "http_response_content_coding")
          answered = Some((response, responseFraming))
          WholeResponse(response.status, response.values("Content-Type"), bytes)

    try
      checked match
        case Some(write) =>
          val body =
            try write.answer(exchange)
            catch
              // The interim heads go to the client whatever ends the exchange, before the proxy's own answer.
              case NonFatal(ex) =>
                try retained.result().foreach(headToClient)
                catch case _: ClientFailure => ()
                throw ex
          val (response, responseFraming) =
            answered.getOrElse(throw IllegalStateException("a checked request's decision ran no exchange"))
          retained.result().foreach(headToClient)
          // The body's length is this hop's own: a rewrite changes it, and the origin may have chunked the body.
          headToClient(response.toClientBytesWhole(Option.when(responseFraming != BodyFraming.Empty)(body.length)))
          try
            toClient.write(body)
            toClient.flush()
          catch case ex: IOException => throw TruncatedResponse(s"client: ${ex.getMessage}")
          if upload.forall(_.ended(DrainTimeoutMillis)) then
            closeOrigin()
            drainClient(clientTls)
          false

        case None =>
          val response = finalResponseHead()
          if response.status == 101 then
            headToClient(response.toClientUpgradeBytes(upgrade.get))
            true
          else
            val responseFraming = response.bodyFraming(head.method)

            headToClient(response.toClientBytes(responseFraming))
            val bodyToClient = ClientOutput(toClient)
            try
              forwardResponseBody(fromOrigin, bodyToClient, responseFraming)
              bodyToClient.flush()
            catch
              case ex: ClientWriteFailure => throw TruncatedResponse(s"client: ${ex.getMessage}")
              case ex: IOException        => throw TruncatedResponse(ex.getMessage)
            // The client's input belongs to the upload until the upload ends. An upload still running means that
            // the client uploads past the final head or holds a body back after it, and the proxy closes that
            // client's connection without draining it.
            if upload.forall(_.ended(DrainTimeoutMillis)) then
              closeOrigin()
              drainClient(clientTls)
            false
    finally
      // Whatever ends this, an upload still blocked on writing to an origin that stopped reading would hold the TLS
      // layer's close for its whole deadline (closeTlsOutput). So the transport is closed first.
      if !upload.forall(_.ended(0)) then closeQuietly(originTransport)

  /**
   * Runs `exchange`, and with a limit closes `transport` when it lasts longer: a read's own timeout bounds each
   * read, not the exchange, and closing the transport is what ends I/O blocked in a TLS layer (relayInspected). An
   * exchange that fails after the limit is a timed-out origin.
   */
  private def within[A](limitMillis: Option[Int], transport: Socket)(exchange: => A): A =
    limitMillis match
      case None => exchange
      case Some(limit) =>
        val expired = java.util.concurrent.atomic.AtomicBoolean(false)
        val watch = Thread.startVirtualThread: () =>
          try
            Thread.sleep(limit)
            expired.set(true)
            closeQuietly(transport)
          catch case _: InterruptedException => ()
        try exchange
        catch
          case _: IOException if expired.get =>
            throw java.net.SocketTimeoutException(s"no whole response within $limit ms")
        finally watch.interrupt()

  /** The `100` that this hop sends for a body that it reads whole: the origin sees nothing until the body has
    * arrived, so no `100` of the origin's would come. The field says that the origin did not send it
    * (doc/design.md, "Proxy-Status on the proxy's own responses"). */
  val OwnContinue = s"HTTP/1.1 100 Continue\r\nProxy-Status: ${Refusals.ProxyStatusMember}\r\n\r\n"

  /**
   * The body of a token or revoke request, read whole before any of the request is forwarded, so that the proxy
   * decides and substitutes on the bytes that it sends (doc/login-brokering-internals.md, "The checks of a brokered
   * login's traffic").
   *
   * - A body over TokenBody.MaxBytes is refused: at once for a declared length, and for a chunked body when the
   *   bytes read pass the bound.
   * - A failed read is the client's, as an upload's is (relayInspected).
   */
  def wholeRequestBody(clientTls: Socket, head: HttpRequestHead): Array[Byte] =
    def tooLong = Refusal(s"token request: a body longer than ${TokenBody.MaxBytes} bytes", RefusalAdvice.loginBody)
    val framing = head.bodyFraming
    framing match
      case BodyFraming.Length(count) if count > TokenBody.MaxBytes => throw tooLong
      case _                                                        => ()
    try
      clientTls.setSoTimeout(InspectedIdleTimeoutMillis)
      if head.expectsContinue then writeAscii(clientTls.getOutputStream, OwnContinue)
      readWhole(clientTls.getInputStream, framing, TokenBody.MaxBytes)
    catch
      case _: BodyTooLong  => throw tooLong
      case ex: IOException => throw ClientFailure(s"request body: ${ex.getMessage}")

  /**
   * The request body, sent to the origin as the client sends it, on its own thread, so that the origin's answer is
   * read meanwhile.
   *
   * - An origin's refusal before or during the upload (RFC 9112 §9.5) reaches the client at once, and the client
   *   then stops.
   * - After the final head, nothing more goes to the origin. A write to an origin that answered and closed resets
   *   the connection, and a reset destroys the unread part of the answer. The proxy still reads the client's
   *   bytes, so that none is unread when the client's connection closes.
   * - A write that the origin refuses is left for the origin's answer, or its absence, to report.
   * - A failure before the answer closes the origin's transport. So the head read reports the failure
   *   (failureBeforeAnswer) instead of waiting out the origin's own timeout for a body that stopped coming.
   * - The thread reports the payload bytes that reached the origin's TLS layer, and whether every byte of the body
   *   did (`bodyRelayed`). The report precedes the failure's publication, so a body's end line precedes the error
   *   line that the failure causes.
   */
  private final class Upload(
    fromClient: InputStream,
    toOrigin: OutputStream,
    originTransport: Socket,
    framing: BodyFraming,
    bodyRelayed: BodyRelayed => Unit,
  ):
    @volatile private var answered = false
    private var failure: Option[Exception] = None
    // Only the upload's thread touches these three.
    private var refused = false
    private var withheld = false
    private var payloadBytes = 0L

    /** True when the bytes went to the origin. A refused or skipped write marks the body withheld. */
    private def sent(buffer: Array[Byte], offset: Int, length: Int): Boolean =
      val going = !answered && !refused
      if going then
        try toOrigin.write(buffer, offset, length)
        catch case _: IOException => refused = true
      val wrote = going && !refused
      if !wrote then withheld = true
      wrote

    private val toOriginUntilAnswered = new OutputStream:
      override def write(byte: Int): Unit = write(Array(byte.toByte), 0, 1)

      override def write(buffer: Array[Byte], offset: Int, length: Int): Unit = sent(buffer, offset, length)

      override def flush(): Unit =
        if !answered && !refused then
          try toOrigin.flush()
          catch
            case _: IOException =>
              refused = true
              withheld = true

    /** The body's payload, as distinct from the chunk framing that toOriginUntilAnswered carries. */
    private val payloadUntilAnswered = new OutputStream:
      override def write(byte: Int): Unit = write(Array(byte.toByte), 0, 1)

      override def write(buffer: Array[Byte], offset: Int, length: Int): Unit =
        if sent(buffer, offset, length) then payloadBytes += length

      override def flush(): Unit = toOriginUntilAnswered.flush()

    private val thread = Thread.startVirtualThread: () =>
      var bodyEnded = false
      var failed: Option[Exception] = None
      try
        forwardRequestBody(fromClient, toOriginUntilAnswered, framing, payloadUntilAnswered)
        toOriginUntilAnswered.flush()
        bodyEnded = true
      catch case ex: (IOException | BadRequest) => failed = Some(ex)
      finally bodyRelayed(BodyRelayed(payloadBytes, complete = bodyEnded && !withheld))
      failed.foreach: ex =>
        synchronized:
          failure = Some(ex)
          if !answered then closeQuietly(originTransport)

    def originAnswered(): Unit = synchronized { answered = true }

    def failureBeforeAnswer: Option[Exception] = synchronized(if answered then None else failure)

    def ended(withinMillis: Int): Boolean = thread.join(Duration.ofMillis(withinMillis))

  val DrainTimeoutMillis = 2_000

  /**
   * Consumes whatever the client still sends, until its EOF, bounded. Closing with unread bytes in the receive
   * buffer turns the close into an RST, and an RST destroys the just-written response's unread tail in the client's
   * stack.
   *
   * - A request pipelined past `Connection: close` arrives here and is discarded unanswered.
   * - A client that still sends at the cap gets the RST.
   */
  def drainClient(clientTls: Socket): Unit =
    try
      clientTls.setSoTimeout(DrainTimeoutMillis)
      val buffer = new Array[Byte](8 * 1024)

      @tailrec
      def loop(remaining: Int): Unit =
        if remaining > 0 then
          val read = clientTls.getInputStream.read(buffer, 0, math.min(buffer.length, remaining))
          if read >= 0 then loop(remaining - read)

      loop(64 * 1024)
    catch case _: IOException => ()

  /**
   * A WebSocket's bytes both ways after a checked 101, parsed no further.
   *
   * - When either direction ends, both transports close. A WebSocket peer may never end the other direction, so a
   *   half-close as tunnel() keeps would leave the connection open.
   * - No idle limit applies: InspectedIdleTimeoutMillis would end a dictation during which the origin sends nothing.
   *   A tunnel has no idle limit either.
   */
  def relayStream(
    clientTls: Socket,
    clientTransport: Socket,
    originTls: Socket,
    originTransport: Socket,
  ): StreamRelayed =
    clientTls.setSoTimeout(0)
    originTls.setSoTimeout(0)

    def pump(in: InputStream, out: OutputStream): Long =
      val buffer = new Array[Byte](RelayBufferBytes)
      var written = 0L
      try
        var read = in.read(buffer)
        while read >= 0 do
          out.write(buffer, 0, read)
          out.flush()
          written += read
          read = in.read(buffer)
      catch case _: IOException => ()
      finally
        closeQuietly(clientTransport)
        closeQuietly(originTransport)
      written

    // Taken before either pump runs: a socket that the other pump closed refuses to hand out a stream.
    val (fromClient, toOrigin) = (clientTls.getInputStream, originTls.getOutputStream)
    val (fromOrigin, toClient) = (originTls.getInputStream, clientTls.getOutputStream)
    val sent = java.util.concurrent.atomic.AtomicLong()
    val sending = Thread.startVirtualThread(() => sent.set(pump(fromClient, toOrigin)))
    val received = pump(fromOrigin, toClient)
    sending.join()
    StreamRelayed(sent.get, received)

  def tunnel(client: Socket, origin: Socket): Unit =
    val done = CountDownLatch(2)

    def pump(
      in: InputStream,
      out: OutputStream,
      halfClose: () => Unit,
    ): Unit =
      try
        in.transferTo(out)
        out.flush()
      catch
        case _: SocketException => ()
        case _: IOException     => ()
      finally
        try halfClose()
        catch case _: IOException => ()
        done.countDown()

    executor.execute(() =>
      pump(
        client.getInputStream,
        origin.getOutputStream,
        () => origin.shutdownOutput(),
      ),
    )

    executor.execute(() =>
      pump(
        origin.getInputStream,
        client.getOutputStream,
        () => client.shutdownOutput(),
      ),
    )

    try done.await()
    catch
      case _: InterruptedException =>
        Thread.currentThread().interrupt()
