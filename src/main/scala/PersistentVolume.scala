// The persistent volume's layout as a launch settles it (doc/design.md, "The persistent volume's store"):
// the podman that the layout needs, the check that finds the volume settled, the volume's create, the check of the
// containers that use the volume, the layout container's run, and the mounts of `home` and `store`. VolumeLayout.scala,
// in the proxy's sources, holds the layout itself and the layout container's steps.

package agentsandbox.launcher

import agentsandbox.egress.LogHelper.sha256Hex
import agentsandbox.egress.{AgentEgressProxy, VolumeLayout}

import HostCommands.*

object PersistentVolume:

  /** The release whose `--mount type=volume` takes `subpath=`
    * (https://github.com/containers/podman/blob/v5.4.0/RELEASE_NOTES.md). An older client would let the layout
    * container move the volume's entries, then refuse the sandbox's mount of `home`, so no launcher could start a
    * session on that volume. */
  val MinimumPodman = "5.4.0"

  /** Every container that the launcher creates on the volume carries this label. */
  val LabelArgument = s"--label=${VolumeLayout.Label}=${VolumeLayout.Version}"

  /** The sandbox's mount of the volume's `home` at `~/persistent-volume`, so the paths inside the sandbox are those of
    * the earlier layout. */
  def homeMount(volume: String, containerHome: String): String =
    s"type=volume,src=$volume,dst=$containerHome/persistent-volume,subpath=${VolumeLayout.Home}"

  /** The serving proxy's mount of the volume's `store`, and the variable that names the mount to the proxy. The proxy
    * never sees `home`. */
  def storeArguments(volume: String): Vector[String] =
    Vector(
      "--mount",
      s"type=volume,src=$volume,dst=${VolumeLayout.StoreMountPoint},subpath=${VolumeLayout.Store}",
      s"--env=${VolumeLayout.StoreVariable}=${VolumeLayout.StoreMountPoint}",
    )

  /**
   * Why this podman cannot run the layout, from its `podman --version` answer, or None.
   * - The launch checks only the client. On macOS and Windows the server in the podman machine mounts what the client
   *   parses, and podman supports only a server of the client's version (podman-machine-init(1)).
   * - A version that the launch cannot read is refused too, since the launch cannot then tell whether the client
   *   parses `subpath=`.
   */
  def podmanRefusal(version: Option[String]): Option[String] =
    val needs = s"which the persistent volume's layout needs from podman $MinimumPodman"
    version match
      case None =>
        Some(
          "error: the launcher cannot read podman's version from `podman --version`, so it cannot tell whether " +
            s"podman mounts part of a volume, $needs; upgrade podman to ${Podman.MinimumPodman} or later",
        )
      case Some(found) if olderVersion(found, MinimumPodman) =>
        Some(
          s"error: podman $found cannot mount part of a volume, $needs; upgrade podman to ${Podman.MinimumPodman} or " +
            "later",
        )
      case _ => None

  /** A container's layout label as `podman container inspect` prints it, empty where the container has none.
    * `podman ps --format` cannot read it: there `.Labels` is no map that `index` takes. */
  val LabelFormat: String = LauncherImages.labelTemplate(VolumeLayout.Label)

  /** The containers whose layout label, as LabelFormat printed it, is not this layout's. */
  def unlabeled(labels: Vector[(String, String)]): Vector[String] =
    labels.collect { case (name, label) if label.trim != VolumeLayout.Version => name }

  def unlabeledRefusal(volume: String, names: Vector[String]): String =
    s"error: ${names.mkString(", ")} uses the persistent volume $volume without the label of the volume's layout, as " +
      "a container of an older launcher does. It can mount the volume's root, where the egress proxy's store lies; " +
      "end that session, or " +
      s"remove the container with `podman rm --force <name>`, then launch again"

  private val SettledLine = "persistent volume: settled"

  /**
   * Prints SettledLine when the layout container would change nothing on the volume and refuse nothing, and nothing
   * otherwise. The launch then skips `settle`, whose podman calls and container take seconds on Windows. Every
   * difference and every failed read leaves the volume to `settle`, which repairs or refuses it.
   *
   * - The checks are those of VolumeLayout.settle on a volume with the version file, plus the root's mode, which that
   *   run sets. PersistentVolumeTest runs both on the same directories.
   * - The containers are listed before the checks and after them, as in `settle`: another launch can settle the volume
   *   while a launcher from before the layout starts a session that mounts its root.
   * - The entries are listed before the mode and after it. A layout container creates each missing entry before it
   *   makes the root unwritable, so a root that held them all and then had the mode is one whose repair has ended. Only
   *   a session that began while the root was writable adds an entry, so the listing after the mode shows it.
   * - `podman volume inspect` takes a unique part of a name too, so the script compares the name that it answers.
   * - Each answer is read by an assignment of its own, whose status is the command's: `ls` prints the entries that it
   *   read before an error.
   *
   * @param podman the podman that the script calls (KoAgentFs.koAgentFsScriptPodman)
   */
  def settledScript(podman: String, volume: String): String =
    import VolumeLayout.{Home, LockFile, RootEntries, Store, Version, VersionFile, VersionText}
    val versionBytes = VersionText.getBytes(java.nio.charset.StandardCharsets.UTF_8)
    withScriptPath(
      s"""set -u
         |${assigningCommand("podman", podman)}
         |${assigningCommand("volume", volume)}
         |${assigningCommand("entries", RootEntries.toVector.sorted.mkString("\n"))}
         |labeled() {
         |  names="$$("$$podman" ps --all --filter "volume=$$volume" --format '{{.Names}}')" || return 1
         |  for name in $$names; do
         |    label="$$("$$podman" container inspect --format '$LabelFormat' "$$name")" || return 1
         |    [ "$$label" = '$Version' ] || return 1
         |  done
         |}
         |directory() { [ -d "$$1" ] && [ ! -L "$$1" ]; }
         |file() { [ -f "$$1" ] && [ ! -L "$$1" ]; }
         |labeled || exit 0
         |inspected="$$("$$podman" volume inspect --format '{{.Name}} {{.Mountpoint}}' "$$volume")" || exit 0
         |root="$${inspected#"$$volume "}"
         |[ "$$inspected" = "$$volume $$root" ] || exit 0
         |exact() { listed="$$(LC_ALL=C ls -A "$$root")" && [ "$$listed" = "$$entries" ]; }
         |exact || exit 0
         |mode="$$(stat -c %a "$$root")" && [ "$$mode" = 555 ] || exit 0
         |exact || exit 0
         |directory "$$root/$Home" && directory "$$root/$Store" && file "$$root/$LockFile" || exit 0
         |file "$$root/$VersionFile" || exit 0
         |size="$$(stat -c %s "$$root/$VersionFile")" && [ "$$size" = ${versionBytes.length} ] || exit 0
         |sum="$$(sha256sum < "$$root/$VersionFile")" && [ "$$sum" = '${sha256Hex(VersionText)}  -' ] || exit 0
         |labeled || exit 0
         |echo '$SettledLine'""".stripMargin,
    )

  /** Whether settledScript found the volume settled. */
  def settled(answer: Run): Boolean = answer.ok && answer.text.linesIterator.contains(SettledLine)

  /**
   * How long the layout container may run before conmon kills it. The steps rename entries without copying them, so a
   * run takes about half a second. A wait without the bound has no end: a session of the volume can hold a record lock
   * on a hard link to the layout's lock that a session from before the layout made and that the layout's move put into
   * `home`, and the launch would wait for the container under the workspace lock.
   */
  val LayoutTimeoutSeconds = 60

  /** `podman run`'s status when `--timeout` ended the container, as podman's own tests expect it
    * (https://github.com/containers/podman/blob/v5.4.0/test/system/030-run.bats). Podman answers 255 for some other
    * failures too, so the refusal offers the timeout's cause as a possibility. */
  private val TimeoutExit = 255

  /** The container of --reset-login: the proxy image's ResetLoginFlag run, mounted as the layout container is, so
    * that it reads a volume whose layout no launch has settled too. It carries the layout's label, so a launch beside
    * it does not refuse it as a container from before the layout.
    *
    * A reset can remove the volume after the action found it, and podman creates a missing named volume. `nocreate`
    * makes podman refuse instead. A podman from before NoCreatePodman does not parse the option, so there the action
    * can leave an empty volume behind. */
  def resetLoginCommand(
    podman: String, version: Option[String], volume: String, proxyImageId: String, login: String,
  ): Vector[String] =
    val noCreate = version.exists(!olderVersion(_, NoCreatePodman))
    onWholeVolume(podman, volume, proxyImageId, if noCreate then ",nocreate" else "") ++
      Vector(AgentEgressProxy.ResetLoginFlag, VolumeLayout.VolumeMountPoint, login)

  /** The layout container: the proxy image's SettleFlag run, with the whole volume mounted, no network, and the
    * sandbox's uid mapping, so that what it creates is the sandbox's and the proxy's own. */
  def layoutCommand(podman: String, volume: String, proxyImageId: String): Vector[String] =
    onWholeVolume(podman, volume, proxyImageId) ++ Vector(VolumeLayout.SettleFlag, VolumeLayout.VolumeMountPoint)

  /** The release whose `--mount type=volume` takes `nocreate`
    * (https://github.com/containers/podman/blob/v6.0.0/pkg/specgenutil/volumes.go). */
  val NoCreatePodman = "6.0.0"

  private def onWholeVolume(
    podman: String, volume: String, proxyImageId: String, mountOptions: String = "",
  ): Vector[String] =
    Vector(
      podman, "run",
      "--rm",
      s"--timeout=$LayoutTimeoutSeconds",
      "--pull=never",
      "--network=none",
      "--cap-drop=ALL",
      "--security-opt=no-new-privileges",
      "--read-only",
      "--read-only-tmpfs=false",
      "--http-proxy=false",
      AgentSandboxLauncher.UidGidMapping,
      LabelArgument,
      "--mount", s"type=volume,src=$volume,dst=${VolumeLayout.VolumeMountPoint}$mountOptions",
      proxyImageId,
    )

  /** What the launch needs to word the layout container's answers: the volume, the sandbox image for a shell in the
    * volume, and whether `--proxy-image` named the image that ran the container. */
  case class Context(volume: String, sandboxImage: String, proxyImageOverridden: Boolean)

  /** The layout container's answer as the launch reports it: nothing once the layout is settled, or the refusal. The
    * statuses are VolumeLayout's, and 2 is the proxy's refusal of an argument that it does not know. The answer
    * names entries that a session wrote, so the terminal shows its control and format characters spelled out
    * (HostCommands.shown). */
  def layoutOutcome(answer: Run, context: Context): Either[String, Unit] =
    import context.*
    val reason = shown(answer.err.strip)
    answer.exit match
      case 0 => Right(())
      case VolumeLayout.VolumeEditExit =>
        Left(
          s"error: the persistent volume $volume needs a change by hand: $reason\nMake it in a shell on the volume, " +
            s"`podman run --rm -it --user 0 --entrypoint sh --volume $volume:/volume $sandboxImage`, under /volume, " +
            "then launch again.",
        )
      case VolumeLayout.UnknownLayoutExit => Left(s"error: the persistent volume $volume: $reason")
      case 2 =>
        Left(
          "error: the egress proxy image does not settle the persistent volume's layout, so it is not this " +
            s"launcher's build\n$reason\n" +
            AgentSandboxLauncher.otherBuildImageStep(CommandLine.ProxyImageOption, proxyImageOverridden),
        )
      case status =>
        val timedOut = Option.when(status == TimeoutExit)(
          s"\nIf the container outlasted its ${LayoutTimeoutSeconds}s bound, a session that uses the volume may hold " +
            "the layout's lock: end those sessions, then launch again.",
        )
        Left(stepFailure(s"could not settle the layout of the persistent volume $volume", reason) + timedOut.mkString)

  /**
   * Settles the volume's layout before the serving proxy starts and the sandbox's container exists, since podman
   * refuses a `subpath` mount of a missing subdirectory. Gives the refusal, if any.
   *
   * - The volume is created first, with `--ignore`, so concurrent first launches share one. `--ignore` covers only
   *   podman's first lookup: a create that loses the race still fails with "already exists" (podman 6.1.4,
   *   `libpod/runtime_volume_common.go`, `newVolume`), and the launch goes on with the volume then.
   * - The containers on the volume are listed before the layout container and after it: one without the layout's
   *   label mounts the root, where the store lies. A container that starts after the second listing meets the
   *   unwritable root (VolumeLayout.settle).
   * - The method neither prints nor calls `fail`, since it runs in the background (inBackground).
   */
  def settle(podman: String, proxyImageId: String, context: Context): Either[String, Unit] =
    import context.volume
    // A container that is gone by its inspect uses the volume no longer. `container exists` answers 1 for a missing
    // container, and 125 when podman could not tell.
    def labelOf(name: String): Either[String, Option[(String, String)]] =
      val inspected = run(podman, "container", "inspect", "--format", LabelFormat, name)
      if inspected.ok then Right(Some(name -> inspected.text))
      else if run(podman, "container", "exists", name).exit == 1 then Right(None)
      else
        Left(
          stepFailure(s"could not read the labels of $name, which uses the persistent volume $volume", inspected.err),
        )
    def checkContainers(): Either[String, Unit] =
      listedNames(podman, "ps", "--all", "--filter", s"volume=$volume", "--format", "{{.Names}}") match
        case Left(err) =>
          Left(stepFailure(s"could not list the containers that use the persistent volume $volume", err))
        case Right(names) =>
          names.foldLeft[Either[String, Vector[(String, String)]]](Right(Vector.empty)): (found, name) =>
            found.flatMap(labels => labelOf(name).map(labels ++ _))
          .flatMap: labels =>
            unlabeled(labels) match
              case refused if refused.isEmpty => Right(())
              case refused                    => Left(unlabeledRefusal(volume, refused))
    val created = run(podman, "volume", "create", "--ignore", volume)
    for
      _ <-
        if created.ok || created.err.contains("already exists") then Right(())
        else Left(stepFailure(s"could not create the persistent volume $volume", created.err))
      _ <- checkContainers()
      _ <- layoutOutcome(run(layoutCommand(podman, volume, proxyImageId)*), context)
      _ <- checkContainers()
    yield ()
