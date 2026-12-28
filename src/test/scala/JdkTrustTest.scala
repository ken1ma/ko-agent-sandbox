// Tests how JVMs reach the proxy: locating the image's JDK, the -D spelling of what
// ko-sandbox-jdk-use-proxy writes into a JDK's files, the script's refusal of a shared JDK, its check of
// a JDK it already prepared, and the run's CA added to a store.
// SessionBoundaryTest exercises the script itself, on the image's JDK that the script prepared.

package agentsandbox.launcher

import java.io.{ByteArrayInputStream, ByteArrayOutputStream}
import java.nio.file.{Files, Path, Paths}
import java.security.KeyStore
import java.security.cert.Certificate
import scala.jdk.CollectionConverters.*

import JdkTrust.*

class JdkTrustTest extends munit.FunSuite:

  test("the -D words state every fact ko-sandbox-jdk-use-proxy writes, plus the trust store"):
    // The two spellings state one route: the file for the JVMs that read it, and the -D words for
    // the JVMs that read no file. A key in only one spelling makes one kind of JVM reach the proxy
    // and the other kind miss it. The test reads the script's spelling from the script's source,
    // because the JDK's ProxySelector consumes the properties block that the script appends.
    val properties = proxyProperties("egress-proxy", 3128)
    val script = Files.readString(Paths.get("container/ko-agent-sandbox/ko-sandbox-jdk-use-proxy"))
    val appended = script.linesIterator
      .filter(line => line.matches("""https?\.proxy(Host|Port)=.*"""))
      .map(_.replace("$PROXY_HOST", "egress-proxy").replace("$PROXY_PORT", "3128"))
    assertEquals(appended.toVector, properties.map((key, value) => s"$key=$value"))
    val words = jdkJavaOpts("/opt/jdk", "egress-proxy", 3128).split(" ").toVector
    assertEquals(
      words,
      properties.map((key, value) => s"-D$key=$value") :+ "-Djavax.net.ssl.trustStore=/opt/jdk/lib/security/cacerts",
    )

  test("a failed ko-sandbox-jdk-use-proxy copies nothing, even into a destination the image already has"):
    assume(!scala.util.Properties.isWin, "runs the receiving shell, which a POSIX host has")
    val work = Files.createTempDirectory("jdk-prepare")
    val jdk = work.resolve("jdk")
    Files.createDirectories(jdk.resolve("lib/security"))
    Files.createDirectories(jdk.resolve("conf"))
    Files.writeString(jdk.resolve("lib/security/cacerts"), "unprepared")
    Files.writeString(jdk.resolve("conf/net.properties"), "unprepared")
    // The words that podman gets after the image, with a stub ko-sandbox-jdk-use-proxy first on PATH.
    def prepare(stubExit: Int, prepared: java.nio.file.Path): Int =
      val bin = Files.createTempDirectory(work, "bin")
      val stub = Files.writeString(bin.resolve("ko-sandbox-jdk-use-proxy"), s"#!/bin/sh\nexit $stubExit\n")
      stub.toFile.setExecutable(true)
      val builder = ProcessBuilder(Podman.quoteFreeSh(prepareScript(prepared.toString), jdk.toString)*)
      builder.environment.put("PATH", s"$bin:${System.getenv("PATH")}")
      builder.redirectErrorStream(true).start().waitFor()
    val existing = Files.createDirectories(work.resolve("existing"))
    // The status tells the image's failure from podman's own.
    assertEquals(prepare(stubExit = 1, existing), PreparationFailed)
    assertEquals(FileHelper.directoryEntries(existing), Vector.empty)
    val fresh = work.resolve("fresh")
    assertEquals(prepare(stubExit = 0, fresh), 0)
    assertEquals(
      FileHelper.directoryEntries(fresh).map(_.getFileName.toString).sorted,
      Vector("cacerts", "net.properties"),
    )

  test("ko-sandbox-jdk-use-proxy refuses a JDK on the persistent volume, by any path, before it writes"):
    assume(!scala.util.Properties.isWin, "runs the script, which a POSIX host can")
    // Sessions share the volume, and each trusts its own CA, so this session's import would break the others.
    val home = Files.createTempDirectory("jdk-home").toRealPath()
    def jdkAt(dir: Path): Path =
      Files.createDirectories(dir.resolve("bin"))
      Files.createDirectories(dir.resolve("conf"))
      Files.writeString(dir.resolve("bin/keytool"), "#!/bin/sh\nexit 0\n").toFile.setExecutable(true)
      Files.writeString(dir.resolve("conf/net.properties"), "unprepared\n")
      dir
    val onVolume = jdkAt(home.resolve("persistent-volume/jdk"))
    val link = Files.createSymbolicLink(home.resolve("linked-jdk"), Paths.get("persistent-volume/jdk"))
    val script = Paths.get("container/ko-agent-sandbox/ko-sandbox-jdk-use-proxy").toAbsolutePath.toString
    def prepare(jdk: Path, javaOpts: String = "-Dhttps.proxyHost=egress-proxy"): HostCommands.Run =
      val environment = Map(
        "HOME" -> home.toString, "HTTPS_PROXY" -> "http://egress-proxy:3128", "KO_AGENT_SANDBOX_JAVA_OPTS" -> javaOpts,
      )
      HostCommands.runWithEnvironment(environment, "sh", script, jdk.toString)
    for jdk <- Seq(onVolume, link) do
      val refused = prepare(jdk)
      assert(!refused.ok && refused.err.contains("is on the persistent volume"), s"$jdk: ${refused.err}")
      assert(refused.err.contains("KO_AGENT_SANDBOX_JAVA_OPTS"), refused.err)
    // Without the variable, from an image that declares no JDK, the refusal says to use a JDK outside the volume.
    val withoutOptions = prepare(onVolume, javaOpts = "")
    assert(withoutOptions.err.contains("outside ~/persistent-volume"), withoutOptions.err)
    assertEquals(Files.readString(onVolume.resolve("conf/net.properties")), "unprepared\n")
    // A JDK elsewhere in the home passes the check and reaches the script's next step.
    val elsewhere = jdkAt(home.resolve("jdk"))
    Files.delete(elsewhere.resolve("conf/net.properties"))
    val passed = prepare(elsewhere)
    assert(passed.err.contains("net.properties") && !passed.err.contains("persistent volume"), passed.err)

  test("ko-sandbox-jdk-use-proxy finds the proxy already set whatever the JDK's java prints to stdout"):
    assume(!scala.util.Properties.isWin, "runs the script, which a POSIX host can")
    val home = Files.createTempDirectory("jdk-home").toRealPath()
    try
      val jdk = home.resolve("jdk")
      Files.createDirectories(jdk.resolve("bin"))
      Files.createDirectories(jdk.resolve("conf"))
      // The script checks for keytool first and uses it only after the proxy step, which this test reads.
      Files.writeString(jdk.resolve("bin/keytool"), "#!/bin/sh\nexit 0\n").toFile.setExecutable(true)
      // The warning that a HotSpot JVM on Linux prints when another JVM's startup holds its hsperfdata lock.
      Files.writeString(jdk.resolve("bin/java"), "#!/bin/sh\necho '[warning][perf,memops] Cannot use file " +
        "/tmp/hsperfdata_u/1 because it is locked by another process'\nexec \"$REAL_JAVA\" \"$@\"\n")
        .toFile.setExecutable(true)
      val script = Paths.get("container/ko-agent-sandbox/ko-sandbox-jdk-use-proxy").toAbsolutePath.toString
      val netProperties = jdk.resolve("conf/net.properties")
      def prepare(): HostCommands.Run = HostCommands.runWithEnvironment(
        Map(
          "HOME" -> home.toString, "HTTPS_PROXY" -> "http://egress-proxy:3128",
          "REAL_JAVA" -> Paths.get(sys.props("java.home"), "bin", "java").toString,
        ),
        "sh", script, jdk.toString,
      )
      val prepared = "https.proxyPort = 3128\nhttp.proxyHost=egress-proxy\nhttp.proxyPort 3128\n" +
        "https.proxyHost:egress-proxy\n"
      Files.writeString(netProperties, prepared)
      val again = prepare()
      assert(again.text.contains(s"egress proxy already set: $netProperties"), again.text + again.err)
      assertEquals(Files.readString(netProperties), prepared)
      // Another proxy's values still get the block appended.
      Files.writeString(netProperties, prepared.replace("3128", "8080"))
      val other = prepare()
      assert(other.text.contains(s"egress proxy added to $netProperties"), other.text + other.err)
      assert(Files.readString(netProperties).endsWith("https.proxyPort=3128\n"))
    finally FileHelper.deleteRecursively(home)

  test("the JDK's home comes from the image's own declaration, or is absent"):
    // The reasons that the store is merged and that JAVA_HOME comes from the image are in SECURITY.md
    // ("Who holds the CA key"). podman image inspect prints Config.Env one entry per line.
    val env = "PATH=/usr/bin\nJAVA_HOME=/usr/lib/jvm/temurin-25-jdk-arm64\nLANG=C.UTF-8"
    assertEquals(javaHomeOf(env), Some("/usr/lib/jvm/temurin-25-jdk-arm64"))
    // An image with no JDK yields an absence, not an error: the image has nothing to merge a CA into.
    assertEquals(javaHomeOf("PATH=/usr/bin\nLANG=C.UTF-8"), None)
    assertEquals(javaHomeOf(""), None)
    assertEquals(javaHomeOf("JAVA_HOME="), None)
    // The reader matches the whole name, not another variable whose name happens to end in JAVA_HOME.
    assertEquals(javaHomeOf("XJAVA_HOME=/nope"), None)

  test("withTrusted keeps the store's entries and type, and replaces an earlier run's CA under the script's alias"):
    val password = "changeit".toCharArray
    def storeOf(kind: String, entries: (String, Certificate)*): Array[Byte] =
      val store = KeyStore.getInstance(kind)
      store.load(null, null)
      entries.foreach((alias, certificate) => store.setCertificateEntry(alias, certificate))
      val bytes = ByteArrayOutputStream()
      store.store(bytes, password)
      bytes.toByteArray
    val publicCa = InspectionCa.create("public").certificate
    val earlierRun = InspectionCa.create("earlier run").certificate
    val thisRun = InspectionCa.create("this run").certificate
    for kind <- Seq("PKCS12", "JKS") do
      val file = Files.createTempFile("cacerts", "")
      try
        Files.write(file, storeOf(kind, "public" -> publicCa, TrustAlias -> earlierRun))
        val written = KeyStore.getInstance(kind)
        written.load(ByteArrayInputStream(withTrusted(file, thisRun)), password)
        assertEquals(written.aliases().asScala.toSet, Set("public", TrustAlias), kind)
        assertEquals(written.getCertificate("public"), publicCa, kind)
        assertEquals(written.getCertificate(TrustAlias), thisRun, kind)
      finally Files.delete(file)
