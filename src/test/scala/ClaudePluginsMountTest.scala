// Tests --claude-plugin-dir against real sessions: the session starts with each plugin mounted under the generated
// marketplace root, both read-only.
//
// The suite runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *ClaudePluginsMountTest"

package agentsandbox.launcher

import java.nio.file.{Files, Path}

import ClaudePlugins.*
import FileHelper.deleteRecursively
import WithPodman.*

class ClaudePluginsMountTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  private def plugin(parent: Path, name: String): Path =
    val directory = parent.resolve(name)
    Files.createDirectories(directory.resolve(ManifestFile).getParent)
    Files.writeString(directory.resolve(ManifestFile), s"""{ "name": "$name" }""")
    directory

  test("a session starts with two plugins mounted read-only, under every mode"):
    requireTestWithPodman()
    val plugins = Files.createTempDirectory("claude-plugins").toRealPath()
    val workspace = scratchWorkspace()
    try
      val names = Vector("status-band", "questions")
      val directories = names.map(plugin(plugins, _))
      labelForContainers(plugins)
      for mode <- Vector("live", "read-only") do
        val options = Vector(workspaceOption(mode), "--egress=deny-unless-allowed")
          ++ directories.map(directory => s"$OptionName=$directory")
        val session = launchWith(workspace, workspace.resolve(s"$mode.log"), options)
        try
          for name <- names do
            val at = s"$MountRoot/$name"
            val manifest = exec(session, "cat", s"$at/$ManifestFile")
            assertEquals(manifest.text, s"""{ "name": "$name" }""", s"$mode: $name; ${manifest.err}")
          val mountOptions = exec(session, "cat", "/proc/self/mountinfo").text.linesIterator.map(_.split(' '))
            .map(fields => unescapeMountinfo(fields(4)) -> fields(5).split(',').toSet).toMap
          for at <- MountRoot +: DropInPath +: names.map(name => s"$MountRoot/$name") do
            assert(mountOptions.get(at).exists(_.contains("ro")), s"$mode: $at is not a read-only mount")
        finally stop(session)
    finally
      discard(workspace)
      deleteRecursively(plugins)
