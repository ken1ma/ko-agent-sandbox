# Tests

Run the commands in this section from the repository root.

## launcher

1. On the host, run the container-launching suites against the jar and images from
   [Build the launcher and images](../README.md#build-the-launcher-and-images). `test` and
   `testFull` skip these suites:

       sbt testWithPodman

    1. `testOnly` patterns can follow, quoted with the command:
       `sbt "testWithPodman *RunTopologyTest"`.
    1. The test that the inspected tunnel refuses an owner-signed upload is skipped unless
       `SIGNED_PUT_URL` holds a presigned S3 PUT URL for a bucket you own.

        1. The case's header in `src/test/scala/EgressSessionTest.scala` has the commands that sign
           the URL and the test command, which uses `sbt --server` so the variable reaches the
           tests.

1. On the host, start a sandbox with the default egress rules:

       java -jar dist/ko-agent-sandbox.jar --no-options-file --session-start=immediate bash

   Inside that session, run `sbt testFull`, which also runs `SessionBoundaryTest`.

1. `testFull` runs every test every time, while `test` is incremental.
1. `-- --tests=REGEX` after a suite runs only the tests whose names match. Write each space in the
   name as `.`, since sbt splits the argument at spaces:
   `sbt "testOnly agentsandbox.launcher.SandboxWorkspaceTest -- --tests=a.session.without.git.*"`.

## egress-proxy

The root build's `test` and `testFull` run the proxy's suites before the launcher's;
`sbt egressProxy/testOnly '*X509HelperTest'` selects among them. The suites fork and bind
listeners, so under `ko-sandbox-run-on-host` they fail; run them in a session, as the launcher's
own listening suites. The proxy's directory is also a build of its own, the one the container
image runs:

    (cd ko-agent-egress-proxy/app; sbt testFull)

## ko-agent-fs

    java -jar dist/ko-agent-sandbox.jar --self-test

1. `--self-test` runs two suites on any machine with podman: the suite that needs no mount, and the
   suite that mounts the real FUSE backend in a privileged container. On macOS and Windows it then
   runs the BPF backend's corpus against the installed backend.
1. [testing.md](../ko-agent-fs/doc/testing.md) documents how to run either suite directly.


# Probes

Write a probe that runs on the host as a standalone Scala CLI script, not as a shell or PowerShell
script, as `src/probe/PodmanMachineMemoryReclaim.scala` and the drivers under
`ko-agent-fs/bpf/test/podman` are:

- One file serves macOS and Windows. Its first line, `#!/usr/bin/env -S scala shebang`, runs it on
  macOS, so commit the file with its executable bit set. On Windows, run `scala shebang <file>`.
- Pin the build's Scala version with `//> using scala`.
- Parse what a host's tools print in Scala. Shell and PowerShell scripts meet quirks in that
  parsing: macOS's `/bin/sh` is bash 3.2, and Windows PowerShell 5.1 decodes a native command's
  output with the console's code page and returns a one-item array as that item.
- Write the header as a block comment with its content indented, so that its commands copy and
  paste without a comment marker.
- In a session, compile or run a probe with `--workspace` under `~`, such as
  `scala $KO_AGENT_SANDBOX_JAVA_OPTS compile --workspace ~/.cache/probe <file>`. Otherwise Scala
  CLI writes `.scala-build` beside the script, and the host's Scala CLI reports the container's
  jars as missing.

# Test environments

## On macOS

We develop on macOS, so tests run there without extra setup.


## On Linux aarch64

### tart VM

    brew trust --formula openai/tools/softnet  # tart's only dependency; it has none of its own
    brew install openai/tools/tart

    # Fedora 45 currently packages Podman 6.1.1 and OpenJDK 25.0.4
    # https://hotspot-nocache.fedoraproject.org/server/download/beta/
    (cd ~/Downloads; curl -fLO https://download.fedoraproject.org/pub/fedora/linux/releases/test/45_Beta/Server/aarch64/iso/Fedora-Server-dvd-aarch64-45_Beta-1.3.iso)

    # create a VM
    tart create --linux fedora-45-beta-1.3
    tart set fedora-45-beta-1.3 --cpu 8 --memory 16384 --disk-size 200
    tart run --disk ~/Downloads/Fedora-Server-dvd-aarch64-45_Beta-1.3.iso fedora-45-beta-1.3

### Fedora 45

1. In the VM
    1. Install Fedora 45
    1. English (United States)
    1. User Creation
        1. User name: admin
        1. Password: admin (the installer calls it weak; press Done twice)
    1. Installation Destination (keep the default, Automatic; press Done)
    1. Reboot System

1. On the host: when the VM shows the login prompt, stop `tart run` with Ctrl-C, then

       tart run --no-graphics fedora-45-beta-1.3

1. From another terminal: connect to the VM

       # set up ssh public key authentication
       [ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -y -f ~/.ssh/id_ed25519 > ~/.ssh/id_ed25519.pub
       ssh-copy-id -i ~/.ssh/id_ed25519.pub admin@$(tart ip fedora-45-beta-1.3)

       # ssh to the VM
       ssh admin@$(tart ip fedora-45-beta-1.3)

1. In the VM: upgrade the packages and skip the GRUB menu wait

       sudo dnf upgrade -y

       # GRUB hides its menu while `sudo grub2-editenv list` shows `boot_success=1`
       sudo grub2-editenv - set menu_auto_hide=1
       systemctl --user edit grub-boot-success.timer

    1. Insert the following

           [Timer]
           # clear the default of 2min
           OnActiveSec=
           # set `boot_success=1` as soon as `admin` logs in
           OnActiveSec=0

    1. Shut down the VM

           sudo poweroff

### The test image

1. On the host: clone the VM

       tart clone fedora-45-beta-1.3 ko-agent-test-fedora-45
       tart run --no-graphics ko-agent-test-fedora-45

1. Connect

       ssh admin@$(tart ip ko-agent-test-fedora-45)

1. In the VM: set up

       sudo dnf install -y java-25-openjdk-headless git

       curl -fsSL "https://github.com/coursier/launchers/raw/master/cs-$(uname -m)-pc-linux.gz" | gzip -d > cs
       chmod +x cs
       ./cs setup --apps cs,scala,scalac,sbt,sbtn,scalafmt
       exit  # log in again to load ~/.bash_profile

    1. `podman` and `passt` are already installed.
        1. Rootless podman uses `pasta` from the `passt` package for networking.
    1. `--apps` lists coursier's default apps without two redundant launchers.
        1. `scala-cli` is omitted: the Scala distribution behind `scala` bundles the same Scala CLI
           native image.
        1. `coursier` is omitted: it is the JAR-based fallback, and `cs` has a native launcher for
           both aarch64 and x86_64.

### Set up the sandbox

#### Clone the repository

In the VM:

    git clone https://github.com/ken1ma/ko-agent-sandbox.git
    cd ko-agent-sandbox

Alternatively, on the host: copy the worktree

    rsync -a --delete --exclude target . admin@$(tart ip ko-agent-test-fedora-45):ko-agent-sandbox

#### In the VM

1. Append `user_allow_other` to `/etc/fuse.conf`, on a line of its own; the leading newline ends
   a last line that lacks one, and fusermount3 ignores the blank line it may leave

       sudo sh -c 'printf "\nuser_allow_other\n" >> /etc/fuse.conf'

   Without this, `--build` skips the FUSE backend's self-test, and a launch is refused with a
   command that appends the line.

1. Build the container images

       sbt dist && java -jar dist/ko-agent-sandbox.jar --build

1. Run the sandbox. Native Linux has only the FUSE backend:

       java -jar dist/ko-agent-sandbox.jar --workspace=live,fuse bash


## On Linux x86_64


## On Windows x64

1. We use EC2.
1. QEMU on Apple silicon does not work: QEMU TCG is very slow and does not support the nested
   virtualization podman needs. The
   [Windows 11 Enterprise 25H2 x64 Evaluation](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise)
   itself runs for 90 days without a product key.
1. Run the suites as Administrator, or with Developer Mode on: many of them create symlinks, which
   Windows otherwise refuses.
1. In an Administrator PowerShell, allow the podman machine to reach TCP port 58036, where
   `ProxyContainerTest`'s upstream proxy listens:

   ```powershell
   New-NetFirewallRule -DisplayName 'ko-agent-sandbox upstream proxy test' -Direction Inbound `
     -Protocol TCP -LocalPort 58036 -InterfaceAlias 'vEthernet (WSL*)' -Action Allow
   ```

   `Remove-NetFirewallRule -DisplayName 'ko-agent-sandbox upstream proxy test'` removes the rule.

    1. Without the rule, the firewall drops a container's connections to a host listener no rule
       allows, and the case fails with `Connect timed out`.
    1. The rule is limited to the WSL interface, since the test proxy accepts any client.
    1. A rule naming the listener's `java.exe` instead let no connection through (measured
       2026-10-27).
1. When a run aborts with `ZipFile invalid LOC header`, or the server fails to start with
   `Could not create lock for \\.\pipe\sbt-server-…`, run `sbt shutdownall`, then `sbt dist`.

    1. An earlier sbt server is still running, and the thin client cannot reach it.
       `sbt shutdownall` ends that server; `sbt shutdown` does not.
    1. `sbt dist` is needed because the next start recompiles.
