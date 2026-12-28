# Tests

Run the commands in this section from the repository root.

A test that compares a child JVM's stdout starts that JVM with `-XX:-UsePerfData`. Otherwise, on
Linux, another JVM's startup can make it print this warning there:

    [warning][perf,memops] Cannot use file /tmp/hsperfdata_<user>/<pid> because it is locked by another process

The launcher's suites take the command from `JavaWithParsedStdout.command`, and ko-review's from
`HelperFixture.JavaCommand`.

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

1. On the host, start a sandbox with the default egress rules and the presets whose hosts
   `SessionBoundaryTest` expects inspected:

       java -jar dist/ko-agent-sandbox.jar --no-options-file --session-start=immediate \
           --egress-preset=anthropic,openai bash

   Inside that session, run `sbt testFull`, which also runs `SessionBoundaryTest`.

1. `testFull` runs every test every time, while `test` is incremental.
1. `ClipboardBitmapTest` builds the sandbox image's PNG converter with `cargo`, and is skipped
   where `cargo` is absent. Its first build downloads the crates that
   `container/ko-agent-sandbox/programs/Cargo.lock` names.
1. `-- --tests=REGEX` after a suite runs only the tests whose names match. Write each space in the
   name as `.`, since sbt splits the argument at spaces:
   `sbt "testOnly agentsandbox.launcher.SandboxWorkspaceTest -- --tests=a.session.without.git.*"`.

## egress-proxy

The root build's `test` and `testFull` run the proxy's suites before the launcher's;
`sbt egressProxy/testOnly '*X509HelperTest'` selects among them. The suites fork and bind
listeners, so under `ko-sandbox-run-on-host` they fail; run them in a session, as you run the
launcher's own suites that bind listeners. The proxy's directory is also a build of its own, the one
the container image runs:

    (cd ko-agent-egress-proxy/app; sbt testFull)

## ko-agent-fs

    java -jar dist/ko-agent-sandbox.jar --self-test

1. `--self-test` runs two suites on any host with podman: the suite that needs no mount, and the
   suite that mounts the real FUSE backend in a privileged container. On macOS and Windows it then
   runs the BPF backend's corpus against the installed backend.
1. [testing.md](../ko-agent-fs/doc/testing.md) documents how to run either suite directly.
1. After changing a `Cargo.toml` or the `Cargo.lock` of `ko-agent-fs` or of
   `container/ko-agent-sandbox/programs`, or `container/ko-agent-self-test/deny.toml`, run
   `sbt dist` and then `--self-test`.
    1. The self-test image's build is the one step that checks the two dependency trees with
       `cargo deny`, and no build that a user runs repeats the check.
    1. `--self-test` builds from the sources that the jar bundles, so a run without `sbt dist`
       checks the trees as they were when the jar was assembled.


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

1. Fedora 45 packages Podman 6.2.1 and OpenJDK 25.0.5 as of 2026-12

### tart VM

    brew trust --formula openai/tools/softnet  # tart's only dependency; it has none of its own
    brew install openai/tools/tart

    # https://fedoraproject.org/misc/#everything
    curl -fLO https://download.fedoraproject.org/pub/fedora/linux/releases/45/Everything/aarch64/iso/Fedora-Everything-netinst-aarch64-45-1.4.iso

    # create a VM
    tart create fedora-45 --linux  # TODO should be named fedora45
    tart set    fedora-45 --cpu 8 --memory 16384 --disk-size 200  # 4, 4096, and 50GB by default
    tart run    fedora-45 --disk Fedora-Everything-netinst-aarch64-45-1.4.iso

1. Fedora Everything (the default file system is btrfs) with Minimal Install is used because
   Fedora Minimal uses ext4
1. `tart run` needs `--net-bridged=en1` for network access when AWS VPN Client is connected
    1. where `route -n get default | grep interface` prints `en1`
1. When an automatically selected mirror is too slow and Software is stuck in Setting up...,
   append this GRUB boot parameter: ` inst.repo=https://fedora.osuosl.org/linux/releases/45/Everything/aarch64/os/`
    1. Press `e` instead of `Enter` on `Install Fedora 45`, then append to the line that starts with `linux`

### Fedora 45

1. In the VM
    1. Select `Install Fedora 45`
    1. Language: English (United States)
    1. Root Account: Keep disabled
    1. User Creation:
        1. Username: `admin`
        1. Password: `admin`
    1. Software Selection
        1. Keep only `Fedora Custom Operating System` selected (which replaces Minimal Install)
    1. Installation Destination
        1. Click Done to keep the default automatic partitioning (btrfs)
    1. Begin Installation
    1. Reboot System

1. Type ESC at the GRUB menu and `halt`, then snapshot

       tart clone fedora-45 fedora-45-minimal-0

1. To launch

       tart run --no-graphics fedora-45

    1. When you add `--net-bridged=en1`, `tart ip` below needs `--resolver=arp`

1. From another terminal: connect to the VM

       # set up ssh public key authentication
       [ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -y -f ~/.ssh/id_ed25519 > ~/.ssh/id_ed25519.pub
       ssh-copy-id -i ~/.ssh/id_ed25519.pub admin@$(tart ip fedora-45)

       # ssh to the VM
       ssh admin@$(tart ip fedora-45)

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
           # prevent systemd from delaying timer execution (default 1min)
           AccuracySec=1us

    1. Shut down the VM

           sudo poweroff

1. Install the packages

       sudo dnf install -y podman java-25-openjdk-headless git

1. In the VM

       curl -fsSL "https://github.com/coursier/launchers/raw/master/cs-$(uname -m)-pc-linux.gz" | gzip -d > cs
       chmod +x cs
       ./cs setup --apps cs,scala,scalac,sbt,sbtn,scalafmt
       # Should we add ~/.local/share/coursier/bin to your PATH via ~/.profile, ~/.bash_profile? [Y/n] Y
       exit  # log in again to load ~/.bash_profile

    1. `--apps` above lists coursier's default apps without two redundant launchers.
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

    rsync -a --delete --exclude target . admin@$(tart ip fedora-45):ko-agent-sandbox

#### In the VM

1. Build the container images

       sbt dist && java -jar dist/ko-agent-sandbox.jar --build

1. Run the sandbox. Native Linux has only the FUSE backend:

       java -jar dist/ko-agent-sandbox.jar --workspace=fuse bash


## On Linux x86_64

### Lima

    brew install lima qemu

    limactl start \
        --name=ubuntu26-x86 \
        --vm-type=qemu \
        --arch=x86_64 \
        --cpus=8 \
        --memory=16 \
        --disk=200 \
        --plain \
        template:ubuntu-26.10

1. `--plain` disables the guest agent, host filesystem mounts, dynamic port forwarding and
   automatic containerd installation, making the VM closer to a standalone Linux host.
   The `lima-additional-guestagents` package is therefore unnecessary.
1. https://github.com/lima-vm/lima-hybrid-hypervisor may improve x86_64 emulation performance.

### Ubuntu 26

    ssh -F ~/.lima/ubuntu26-x86/ssh.config lima-ubuntu26-x86

    sudo apt update
    sudo apt upgrade -y
    sudo reboot

1. Install the packages

       sudo apt update
       sudo apt install -V -y podman openjdk-27-jdk-headless

    1. Java 25: sbt crashed twice with QEMU, probably due to JDK-8358821

1. Configure subordinate UIDs and GIDs for rootless Podman.
   Lima's `--plain` mode does not configure them
   ([lima#3001](https://github.com/lima-vm/lima/issues/3001)).

       sudo usermod \
           --add-subuids 100000-165535 \
           --add-subgids 100000-165535 \
           "$(id -un)"

1. The remaining steps should be the same as Fedora.

    1. Use `sbt --server dist` for the initial build to bypass the thin client's 300s server startup timeout.

1. To stop the VM

       limactl stop ubuntu26-x86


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
1. When a BPF suite refuses to run for lack of free space on the host drive, compact the podman
   machine's disk in an Administrator PowerShell. This ends every sandbox session and stops every
   WSL distribution, and keeps the images and volumes:

   ```powershell
   $lxss = Get-ChildItem HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss
   $machine = $lxss | Where-Object { $_.GetValue('DistributionName') -eq 'podman-machine-default' }
   $disk = ($machine.GetValue('BasePath') -replace '^\\\\\?\\') + '\ext4.vhdx'
   (Get-Item $disk).Length / 1GB
   podman machine ssh df -h /
   ```

   Go on when the file is much larger than the `Used` column:

   ```powershell
   podman machine ssh sudo fstrim -av
   podman machine stop
   wsl --shutdown
   $script = "$env:TEMP\compact-vdisk.txt"
   "select vdisk file=`"$disk`"", 'attach vdisk readonly', 'compact vdisk', 'detach vdisk' |
     Set-Content -Encoding ascii $script
   diskpart /s $script
   podman machine start
   ```

    1. Deleting images does not by itself free space on the host drive: the disk file grows with use
       and does not shrink by itself
       (https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/compact-vdisk).
    1. On 2026-12-19 this took the file from 47 GiB to 22 GiB, with 20 GiB used in the podman
       machine.
