#!/usr/bin/env -S scala shebang
//> using scala 3.10.1
//> using file ../test/scala/HostDriver.scala

/*
  Measures which SBPL spelling admits a TCP connect to a loopback port, and whether the profile's spelling admits a
  dual-stack connect's v4-mapped address. SeatbeltProfile's proxy rule encodes the answers, and doc/seatbelt.md,
  "Network", records them.

  Run the probe on the macOS HOST, from the repository root, on each new macOS release, because a release can change
  how SBPL treats the spellings and the controls:

      src/probe/SeatbeltLoopbackRule.scala

  The probe listens on an ephemeral port of 127.0.0.1. Each row connects to it under a profile of its own:
  `(deny default)`, reads and executes everywhere, and the row's rule. A native program makes every connect, never a
  JVM: bash's /dev/tcp, or python3 with a socket as the JDK makes it.

  - PASS or FAIL: the rows that something depends on. The profile's spelling, (remote ip "localhost:PORT"), must
    connect. The no-rule and wrong-port controls must be denied with EPERM, from bash's AF_INET socket and from the
    v4-mapped socket alike. The python3 AF_INET row must connect, or the python3 rows measure nothing.
  - INFO: the other spellings, and the v4-mapped connect under the profile's spelling, which macOS 26 denies and
    macOS 27.2.1 admits.

  The probe prints the report, and writes it and each row's profile to a directory of its own under
  log/seatbelt-loopback-rule/. It exits 1 when a row fails.
*/

import java.net.InetSocketAddress
import java.net.StandardProtocolFamily
import java.nio.channels.ServerSocketChannel
import java.nio.file.{Files, Path}
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter

import agentsandbox.launcher.HostDriver
import agentsandbox.launcher.HostDriver.*

object SeatbeltLoopbackRule:

  val Denied = "Operation not permitted"

  /** A connect that prints the errno when it fails. With AF_INET6 and ::ffff:127.0.0.1 it is the connect of a
    * dual-stack JVM: the JDK clears IPV6_V6ONLY and maps an IPv4 address (Net.c socket0,
    * NET_InetAddressToSockaddr). */
  val PythonConnect: String =
    """import socket, sys
      |family = getattr(socket, sys.argv[1])
      |s = socket.socket(family)
      |if family == socket.AF_INET6:
      |    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
      |try:
      |    s.connect((sys.argv[2], int(sys.argv[3])))
      |except OSError as ex:
      |    sys.exit(f"{ex.errno} {ex.strerror}")
      |""".stripMargin

  enum Must:
    case Connect, BeDenied, Measure

  /** One connect under a profile whose only network rule is `rule`. */
  case class Row(must: Must, label: String, rule: String, command: Seq[String])

  def connectRow(transcript: Transcript, profile: Path, row: Row): Unit =
    Files.writeString(profile,
      s"""(version 1)
         |(deny default)
         |(allow process-exec* (subpath "/"))
         |(allow file-read* (subpath "/"))
         |${row.rule}
         |""".stripMargin)
    val output = HostDriver.run(Seq("/usr/bin/sandbox-exec", "-f", profile.toString) ++ row.command,
      timeoutSeconds = Some(30))
    val firstLine = output.text.linesIterator.find(_.nonEmpty).getOrElse(s"exit ${output.status}").take(70)
    val text = f"${row.label}%-48s  ${if output.ok then "connects" else firstLine}"
    row.must match
      case Must.Connect  => transcript.check(text, output.ok)
      case Must.BeDenied => transcript.check(text, !output.ok && output.has(Denied))
      case Must.Measure  => transcript.info(text)

  def main(args: Array[String]): Unit =
    orExit(Either.cond(sys.props("os.name") == "Mac OS X", (), "Run this on macOS."))
    orExit(Either.cond(args.isEmpty, (), "usage: src/probe/SeatbeltLoopbackRule.scala"))
    val root = orExit(repositoryRoot("src/main/scala/SeatbeltProfile.scala"))
    val python = orExit(onPath("python3").toRight("no python3 on PATH"))
    val stamp = LocalDateTime.now.format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HHmmss"))
    val logs = Files.createTempDirectory(Files.createDirectories(root / "log" / "seatbelt-loopback-rule"), s"$stamp-")
    val transcript = Transcript(logs / "report.log")
    val listener = Listener()
    runMeasured(transcript, listener)(measure(transcript, logs, python, listener.port))

  def measure(transcript: Transcript, logs: Path, python: Path, port: Int): Int =
    val bash = Seq("/bin/bash", "-c", s"exec 3<>/dev/tcp/127.0.0.1/$port")
    def pythonConnect(family: String, address: String) =
      Seq(python.toString, "-c", PythonConnect, family, address, port.toString)
    val mapped = pythonConnect("AF_INET6", "::ffff:127.0.0.1")
    def rule(filter: String) = s"(allow network-outbound $filter)"
    val profileRule = rule(s"""(remote ip "localhost:$port")""")
    val wrongPort = rule("""(remote ip "localhost:1")""")

    val rows = Vector(
      Row(Must.BeDenied, "bash, no rule (control)", "", bash),
      Row(Must.Measure, """(remote tcp "localhost:PORT")""", rule(s"""(remote tcp "localhost:$port")"""), bash),
      Row(Must.Connect, """(remote ip "localhost:PORT"), the profile's""", profileRule, bash),
      Row(Must.Measure, """(remote tcp "127.0.0.1:PORT")""", rule(s"""(remote tcp "127.0.0.1:$port")"""), bash),
      Row(Must.Measure, """(remote ip "127.0.0.1:PORT")""", rule(s"""(remote ip "127.0.0.1:$port")"""), bash),
      Row(Must.Measure, """(remote ip "*:PORT")""", rule(s"""(remote ip "*:$port")"""), bash),
      Row(Must.BeDenied, "bash, wrong port (control)", wrongPort, bash),
      Row(Must.Connect, "python3 AF_INET 127.0.0.1 (control)", profileRule, pythonConnect("AF_INET", "127.0.0.1")),
      Row(Must.Measure, "python3 AF_INET6 ::ffff:127.0.0.1", profileRule, mapped),
      Row(Must.BeDenied, "mapped, no rule (control)", "", mapped),
      Row(Must.BeDenied, "mapped, wrong port (control)", wrongPort, mapped),
    )
    transcript.log(s"Listening on 127.0.0.1:$port; PORT below is that port.")
    rows.zipWithIndex.foreach((row, index) => connectRow(transcript, logs / f"row-${index + 1}%02d.sb", row))
    transcript.log("")
    transcript.log(s"PASS ${transcript.passed}  FAIL ${transcript.failed}")
    if transcript.failed == 0 then 0 else 1

  /** An unconfined IPv4 listener on an ephemeral port, which accepts and closes every connection, so that no row waits
    * on a full backlog. */
  class Listener extends AutoCloseable:
    private val channel = ServerSocketChannel.open(StandardProtocolFamily.INET)
    channel.bind(InetSocketAddress("127.0.0.1", 0))
    val port: Int = channel.getLocalAddress.asInstanceOf[InetSocketAddress].getPort
    private val acceptor = Thread(() =>
      try while true do channel.accept().close()
      catch case _: java.io.IOException => ()
    )
    acceptor.setDaemon(true)
    acceptor.start()
    def close(): Unit = channel.close()
