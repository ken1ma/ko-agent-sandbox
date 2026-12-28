// The launch's side of the persistent volume's layout (PersistentVolume): the podman floor, the containers that the
// launch refuses beside it, the check that skips the layout container, that container's command and answers, and the
// mounts of `home` and `store`.
// VolumeLayoutTest, among the proxy's suites, runs the layout container's steps on a directory.

package agentsandbox.launcher

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path}
import java.nio.file.attribute.PosixFilePermissions

import agentsandbox.egress.VolumeLayout

import HostCommands.Run

class PersistentVolumeTest extends munit.FunSuite:

  private val context = PersistentVolume.Context("vol", "sandbox-image", proxyImageOverridden = false)

  private def answer(exit: Int, out: String = "", err: String = "") =
    Run(exit, out.getBytes(StandardCharsets.UTF_8), err)

  test("a podman before 5.4.0, or one whose version the launch cannot read, is refused before the layout"):
    for version <- Vector("4.9.3", "5.3.2") do
      val refusal = PersistentVolume.podmanRefusal(Some(version))
      assert(refusal.exists(_.startsWith(s"error: podman $version cannot mount part of a volume")), refusal)
      assert(refusal.exists(_.endsWith(s"upgrade podman to ${Podman.MinimumPodman} or later")), refusal)
    assert(PersistentVolume.podmanRefusal(None).exists(_.contains("cannot read podman's version")))
    for version <- Vector("5.4.0", "5.4.0-dev", "6.2.1") do
      assertEquals(PersistentVolume.podmanRefusal(Some(version)), None)
    assertEquals(Podman.versionOf(Some(answer(0, "podman version 5.4.0\n"))), Some("5.4.0"))
    assertEquals(Podman.versionOf(Some(answer(0, "podman, a tool\n"))), None)
    assertEquals(Podman.versionOf(Some(answer(1, "podman version 5.4.0\n"))), None)

  test("a container on the volume without this layout's label is refused and named"):
    val labels = Vector(
      "ko-agent-sandbox-run-a" -> VolumeLayout.Version, "ko-agent-sandbox-run-old" -> "", "other" -> "0.2",
    )
    assertEquals(PersistentVolume.unlabeled(labels), Vector("ko-agent-sandbox-run-old", "other"))
    assertEquals(PersistentVolume.unlabeled(Vector.empty), Vector.empty)
    val refusal = PersistentVolume.unlabeledRefusal("vol", Vector("ko-agent-sandbox-run-old"))
    assert(refusal.startsWith("error: ko-agent-sandbox-run-old uses the persistent volume vol"), refusal)
    assert(refusal.contains("podman rm --force <name>"), refusal)
    assert(!PersistentVolume.LabelFormat.contains("\""), PersistentVolume.LabelFormat)

  test("the layout container mounts the whole volume without a network, under the sandbox's uid and the label"):
    val command = PersistentVolume.layoutCommand("podman", "vol", "proxy-id")
    for argument <- Vector(
        "--network=none", "--rm", "--pull=never", "--cap-drop=ALL", "--read-only", AgentSandboxLauncher.UidGidMapping,
        s"--timeout=${PersistentVolume.LayoutTimeoutSeconds}",
        s"--label=${VolumeLayout.Label}=${VolumeLayout.Version}",
        s"type=volume,src=vol,dst=${VolumeLayout.VolumeMountPoint}",
      )
    do assert(command.contains(argument), command)
    assertEquals(command.takeRight(3), Vector("proxy-id", VolumeLayout.SettleFlag, VolumeLayout.VolumeMountPoint))

  test("--reset-login's container creates no volume that a reset removed meanwhile, where podman can refuse to"):
    def mount(version: Option[String]) =
      PersistentVolume.resetLoginCommand("podman", version, "vol", "proxy-id", "claude").find(_.startsWith("type="))
    val whole = s"type=volume,src=vol,dst=${VolumeLayout.VolumeMountPoint}"
    assertEquals(mount(Some("6.2.1")), Some(s"$whole,nocreate"))
    assertEquals(mount(Some("6.0.0")), Some(s"$whole,nocreate"))
    assertEquals(mount(Some("5.8.0")), Some(whole))
    assertEquals(mount(None), Some(whole))

  private def mode(path: Path, permissions: String): Unit =
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions)): Unit

  /** Runs settledScript on a volume that VolumeLayout.settle settled and `change` then changed. The fake podman prints
    * the volume's name and root, and runs `listing` for `ps` and `label` for a container's label. `programs` are shell
    * texts that the script finds before the system's programs of those names, with the volume's root in `$root`.
    * Returns whether the script found the volume settled, and whether a VolumeLayout.settle after it accepts the
    * volume. */
  private def checked(
    listing: String = "echo labeled",
    label: String = s"echo ${VolumeLayout.Version}",
    inspected: String = "echo \"vol $root\"",
    programs: Vector[(String, String)] = Vector.empty,
  )(change: Path => Unit): (Boolean, Boolean) =
    assume(HostCommands.currentOs == HostCommands.Os.Linux, "the script runs in Linux, with its stat")
    val dir = Files.createTempDirectory("settled-volume")
    val root = Files.createDirectory(dir.resolve("root"))
    try
      assertEquals(VolumeLayout.settle(root), Right(()))
      mode(root, "rwxr-xr-x")
      change(root)
      val bin = Files.createDirectory(dir.resolve("bin"))
      val podman =
        s"""calls='$dir/listings'
           |case "$$1 $$2" in
           |  "ps --all") echo >> "$$calls"; $listing ;;
           |  "container inspect") $label ;;
           |  "volume inspect") $inspected ;;
           |  *) exit 125 ;;
           |esac""".stripMargin
      for (name, text) <- programs :+ ("podman" -> podman) do
        mode(Files.writeString(bin.resolve(name), s"#!/bin/sh\nroot='$root'\n$text\n"), "rwx------")
      val script = PersistentVolume.settledScript(bin.resolve("podman").toString, "vol")
      val answer = HostCommands.run("/bin/sh", "-c", script.replaceFirst("^export PATH=", s"export PATH=$bin:"))
      (PersistentVolume.settled(answer), scala.util.Try(VolumeLayout.settle(root)).toOption.exists(_.isRight))
    finally
      mode(root, "rwxr-xr-x")
      FileHelper.deleteRecursively(dir)

  private val sealRoot: Path => Unit = mode(_, "r-xr-xr-x")

  test("a settled volume skips the layout container, whose run would accept it"):
    assertEquals(checked()(sealRoot), (true, true))
    assertEquals(checked(listing = ":")(sealRoot), (true, true), "no container uses the volume")

  test("a volume that the layout container would change or refuse is left to it"):
    def replaced(name: String)(replacement: Path => Any)(root: Path): Unit =
      val entry = root.resolve(name)
      Files.delete(entry)
      replacement(entry): Unit
    def linked(entry: Path): Any = Files.createSymbolicLink(entry, Path.of(VolumeLayout.Home))
    def withNul(entry: Path): Any = Files.writeString(entry, VolumeLayout.VersionText + "\u0000")
    def linkedVersion(root: Path): Unit =
      Files.move(root.resolve(VolumeLayout.VersionFile), root.resolve("home/version"))
      Files.createSymbolicLink(root.resolve(VolumeLayout.VersionFile), Path.of("home/version")): Unit
    val changes = Vector[(String, Path => Unit, Boolean)](
      ("no version file", replaced(VolumeLayout.VersionFile)(_ => ()), false),
      ("another version", replaced(VolumeLayout.VersionFile)(Files.writeString(_, "{\"layout\": \"0.2\"}\n")), false),
      ("a version file with a NUL", replaced(VolumeLayout.VersionFile)(withNul), false),
      ("a linked version file", linkedVersion, false),
      ("no lock at a root that takes none", replaced(VolumeLayout.LockFile)(_ => ()), false),
      ("no store", replaced(VolumeLayout.Store)(_ => ()), true),
      ("a store linked to home", replaced(VolumeLayout.Store)(linked), false),
      ("a store that is a file", replaced(VolumeLayout.Store)(Files.writeString(_, "")), false),
      ("a home that is a file", replaced(VolumeLayout.Home)(Files.writeString(_, "")), false),
      ("a hidden stray entry", root => Files.createDirectory(root.resolve(".claude")): Unit, false),
      ("a stray entry that spells two names", root => Files.writeString(root.resolve("home\nstore"), ""): Unit, false),
    )
    for (what, change, accepted) <- changes do
      val (skipped, taken) = checked(): root =>
        change(root)
        sealRoot(root)
      assert(!skipped, s"$what: the check found the volume settled")
      assertEquals(taken, accepted, s"$what: the layout container's answer")
    assertEquals(checked()(_ => ()), (false, true), "a writable root")

  test("a container without the layout's label, or a podman that does not answer, leaves the volume to the layout"):
    val second = "[ \"$(wc -l < \"$calls\")\" -lt 2 ] || "
    val answers = Vector(
      "an unlabeled container" -> checked(label = "echo")(sealRoot),
      "a container of another layout" -> checked(label = "echo 0.2")(sealRoot),
      "an unlabeled container only in the second listing" ->
        checked(listing = second + "echo old", label = "echo")(sealRoot),
      "a failed first listing" -> checked(listing = "exit 125")(sealRoot),
      "a failed second listing" -> checked(listing = second + "exit 125")(sealRoot),
      "a failed label" -> checked(label = s"echo ${VolumeLayout.Version}; exit 125")(sealRoot),
      "no volume" -> checked(inspected = "exit 1")(sealRoot),
      "a settled volume whose name only begins with this one's" ->
        checked(inspected = "echo \"vol-old $root\"")(sealRoot),
      "a root that the machine lacks" -> checked(inspected = "echo vol /nonexistent")(sealRoot),
      "a listing that fails after the layout's entries" ->
        checked(programs = Vector("ls" -> "/bin/ls \"$@\"; exit 2"))(sealRoot),
    )
    for (what, (skipped, _)) <- answers do assert(!skipped, s"$what: the check found the volume settled")
    assert(!PersistentVolume.settled(answer(1, out = "persistent volume: settled\n")), "a failed script")

  test("a root that another launch's layout container is repairing is left to the layout"):
    // The repair begins once the script has read the mode of a sealed root without `store`, and stops before it seals
    // the root again.
    val repair = "/usr/bin/stat \"$@\" || exit; [ \"$2\" != %a ] || { chmod 755 \"$root\"; mkdir -p \"$root/store\"; }"
    val (skipped, _) = checked(programs = Vector("stat" -> repair)): root =>
      Files.delete(root.resolve(VolumeLayout.Store))
      sealRoot(root)
    assert(!skipped, "the check accepted a writable root")

  test("the sandbox mounts the volume's home and the proxy its store, each by subpath"):
    assertEquals(
      PersistentVolume.homeMount("vol", "/home/nonroot"),
      "type=volume,src=vol,dst=/home/nonroot/persistent-volume,subpath=home",
    )
    assertEquals(
      PersistentVolume.storeArguments("vol"),
      Vector(
        "--mount", s"type=volume,src=vol,dst=${VolumeLayout.StoreMountPoint},subpath=store",
        s"--env=${VolumeLayout.StoreVariable}=${VolumeLayout.StoreMountPoint}",
      ),
    )

  test("each layout container answer becomes a settled volume or a refusal with its next step"):
    assertEquals(PersistentVolume.layoutOutcome(answer(0), context), Right(()))
    val edit =
      PersistentVolume.layoutOutcome(answer(VolumeLayout.VolumeEditExit, err = "the root holds .claude"), context)
    assert(edit.left.exists(_.startsWith("error: the persistent volume vol needs a change by hand: the root")), edit)
    assert(edit.left.exists(_.contains("--volume vol:/volume sandbox-image")), edit)
    // A name that a session wrote reaches the terminal with its control and format characters spelled out.
    val planted = PersistentVolume.layoutOutcome(
      answer(VolumeLayout.VolumeEditExit, err = "the root holds a\u001b[2J\u202eb\nrun this"), context,
    )
    assert(planted.left.exists(_.contains("a\\x1b[2J\\u202eb\\nrun this")), planted)
    assert(!planted.left.exists(_.takeWhile(_ != '\n').exists(char => char == '\u001b' || char == '\u202e')), planted)
    // podman exits with 255 when --timeout ends the container, and keeps its own message.
    val timedOut = PersistentVolume.layoutOutcome(answer(255, err = "Error: timed out"), context)
    assert(timedOut.left.exists(_.contains("\nError: timed out\n")), timedOut)
    assert(timedOut.left.exists(_.endsWith("end those sessions, then launch again.")), timedOut)
    val killed = PersistentVolume.layoutOutcome(answer(137, err = "killed"), context)
    assert(killed.left.exists(outcome => outcome.contains("killed") && !outcome.contains("outlasted")), killed)
    val unknown =
      PersistentVolume.layoutOutcome(answer(VolumeLayout.UnknownLayoutExit, err = "update the launcher"), context)
    assertEquals(unknown, Left("error: the persistent volume vol: update the launcher"))
    // An image that does not know SettleFlag exits with 2, as the proxy refuses an unknown argument.
    val other = PersistentVolume.layoutOutcome(answer(2, err = "takes no arguments"), context)
    assert(other.left.exists(_.endsWith("Rebuild the image with --build.")), other)
    val overridden = PersistentVolume.layoutOutcome(answer(2), context.copy(proxyImageOverridden = true))
    assert(overridden.left.exists(_.endsWith("Drop --proxy-image to run the image this launcher builds.")), overridden)
    val failed = PersistentVolume.layoutOutcome(answer(1, err = "could not settle: IOException"), context)
    assert(failed.left.exists(_.startsWith("error: could not settle the layout of the persistent volume vol\n")),
      failed)
