// Hands this JVM's process over to `env`, as a launch hands over to podman. HostCommandsTest runs this program in a JVM
// of its own, because the handover replaces the process. The cleanup prints only where no handover replaced it.

package agentsandbox.launcher

object HandOverToEnv:
  def main(args: Array[String]): Unit =
    val cleanup = SandboxLifecycle.armRunCleanup(() => println("resident"))
    SandboxLifecycle.handOver(Vector("/usr/bin/env"), viaExec = true, cleanup)
