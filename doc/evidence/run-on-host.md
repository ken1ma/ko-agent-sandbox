# Run on Host — recorded measurements

This document records the measurements that a new release of a program, of macOS or of podman can
change. [run-on-host-internals.md](../run-on-host-internals.md) keeps each measurement that a
mechanism depends on beside that mechanism.

## The run-on-host checks

The four checks under `src/test/run-on-host/` measure `--run-on-host` on a macOS host. On macOS
27.2.1 arm64 with Temurin 25.0.5.1, sbt 2.1.4, 1.13.2 and 1.12.13 (started by the `sbt` script
2.1.2), Mill 1.4.2 and 1.1.10, Gradle 9.9.4 and 8.14.9, Maven 3.10.3 and podman 6.2.1 on libkrun,
every row passes and none is skipped:

| Check | Rows | Time | Date |
|---|---|---|---|
| `SeatbeltCheck.scala` | 442 | 34s | 2026-12-30 |
| `BuildsCheck.scala` | 41 | 1min 38s | 2026-12-30 |
| `CommandLifecycleCheck.scala` | 6 | 55s | 2026-12-30 |
| `ChannelCheck.scala` | 45 | 7min 10s | 2026-12-30 |

- Each time runs from the `== host` line of the check's `transcript.log` to its `passed=` line. It
  includes the setup, which emits the profiles, and excludes the time in which Scala CLI compiles
  the check.
- In `ChannelCheck`, the mill 1.1.10 group takes the longest: one of its rows waits two minutes,
  the runner's limit for a busy daemon of yours (`RunOnHostMillDaemons.ForeignIdleDeadlineMillis`).

## Memory

An `sbt test` of this project takes about 2 GB inside the podman machine. That measurement is why
`--run-on-host` exists ([run-on-host.md](../run-on-host.md), "Why use it").

- Every session on the podman machine shares the machine's total memory.
  - podman's built-in default for a macOS podman machine is 2 GiB. containers.conf (`[machine]`
    `memory`) or `podman machine init --memory` sets another size for a new machine, and
    `podman machine set --memory` changes a stopped machine's size.
  - A WSL podman machine has WSL's memory, half the host's by default.
- A session gets the podman machine's memory minus 1 GiB (README, `--memory`): about 1 GiB on
  podman's default, and 3 GiB on a 4 GiB machine. The agent, the build and the session's other
  processes share that memory.
- Whether the podman machine gives memory back to macOS depends on libkrun. From 1.19.0, libkrun
  frees the pages the podman machine reports free with MADV_FREE, which macOS reclaims under memory
  pressure (containers/libkrun pull 703).
- A measurement with libkrun 1.19.0 (podman 6.1.4, macOS 26.4.1) on a freshly restarted 12 GiB
  podman machine (`src/probe/PodmanMachineMemoryReclaim.scala`, 2026-11-02):
  - The build grew the podman machine's process from 5.5 GiB to 13.7 GiB of resident memory. The
    process held 14.3 GiB at the end of the ten minutes after the build.
  - A minute of `memory_pressure -l warn` then lowered the resident size to 4.8 GiB. The process's
    compressed memory rose from 0 to 8.3 GiB of that 9.5 GiB decrease, and the remaining 1.2 GiB
    is consistent with discarded pages.
  - Swap stayed level at 1.4 GiB throughout.
  - In the podman machine, `Cached` grew from 2.2 GiB to 4.9 GiB and `MemFree` fell from 9.1 GiB to
    6.1 GiB, so the podman machine kept the build's page cache.
- A measurement with podman 6.1.2 on the same podman machine size (2026-09-22) showed the same
  pattern: 6.8 GiB grown, 6.6 GiB compressed under pressure, and 1.7 GiB dropped.
- So the process keeps the memory that a build made it take until macOS is short of memory. Under
  pressure, growth in the process's compressed memory matched most of its resident decrease, and the
  remainder is consistent with discarded pages.
- A measurement with WSL 3.0.3.0 (kernel 6.18.54.1, podman 6.1.4, Windows Server 2025,
  `autoMemoryReclaim` unset) on a freshly started podman machine
  (`src/probe/PodmanMachineMemoryReclaim.scala`, 2026-11-03):
  - WSL had 7.6 GiB, its default, while `podman machine inspect` reported 2 GiB.
  - The build grew the VM process's working set from 1.0 GiB to a peak of 7.8 GiB, and the
    process held 7.0 GiB when the build exited.
  - Within the ten minutes after the build, the working set fell back to 1.0 GiB, and Windows'
    free memory rose from 2.5 GiB to 9.4 GiB.
  - In WSL's `/proc/meminfo`, read in the podman machine, `Cached` fell from 4.4 GiB to 0.2 GiB and
    `MemFree` rose from 2.6 GiB to 7.1 GiB over the same ten minutes.
  - The control run with `autoMemoryReclaim=disabled` is not measured, so this run does not
    attribute the return to that setting.
- So WSL returned the build's memory to Windows without host pressure, and WSL's kernel
  dropped its page cache.

## Fetches through an inspecting proxy

Measured through a sandbox session's proxy, which inspects the same hosts as a host command's proxy
does, with a handshake per request:

| program | resolved | result |
|---|---|---|
| sbt 2.0.9 | `spark-sql` 3.5.1, `update`, empty Coursier cache | 1960 files, 240 MB, 36s  |
| mill 1.0.6, JVM launcher | the same, `app.resolvedMvnDeps`, its own runtime included | 4040 files, 336 MB, 55s  |
| Gradle 9.7.1 | `src/test/run-on-host/fixtures/gradle`, `test`, the distribution present | 32 files, 6s  |
| Maven 3.9.16 | `src/test/run-on-host/fixtures/mvn`, `test`, the distribution's download included | 418 files, 14 MB, 37s  |

## Builds through a session's published proxy

Measured on macOS 27.2.1 with podman 6.2.1, netavark 2.1.0 and podman's default port forwarder,
rootlessport. The measured proxy and sandboxes were containers of their own, not a session's, with
the launcher's networks and restrictions. The proxy's port was published on the host's `127.0.0.1`.

**Pipes.** Builds of the run-on-host checks' fixtures, each with empty caches, ran through a proxy
on the host and through the published one, three times each. The table gives what was left of the 64
MiB that `limitations.md`, "Pipes as small as 8 KiB", describes, beside the launcher's sessions that
were running meanwhile:

| The launcher's sessions | Free before | Free after the last build | New pipes under 64 KiB |
|---|---|---|---|
| none (2026-12-31) | 63 MiB | 12 MiB | 0 of 853 |
| eight (2027-01-02) | 24 MiB | 11 MiB | 51 of 1437, each 8 KiB |

- A container made one new pipe each second and read its size. The small pipes came during one run
  of sbt alone and three runs of two concurrent sbt builds, all through the published proxy.
- With eight sessions, the free amount was back to 24 MiB four minutes after the last build. Without
  sessions, it was 30 MiB after five minutes, and 31 MiB once the published proxy was gone.

**Time.** In the last round with eight sessions, the published proxy made no clear difference:

| Build | Host's proxy | Published proxy |
|---|---|---|
| sbt | 19.3s | 19.6s |
| two sbt builds at once | 21.9s | 24.0s |
| Mill | 20.0s | 16.8s |
| Maven | 8.2s | 8.2s |
| Gradle | 7.9s | 6.3s |

The first two rounds do not show which proxy is faster: on both sides, one build took about seven
times as long. In those rounds, two builds through the published proxy paused for 74s and 123s, for
a reason not found.

**Who reaches the published port** (2026-12-31), in eight cases, which differ in whether the
rootless network namespace is fresh, which session starts first, and which network the proxies join
first:

- A client on the host reached the proxy in every case, and the proxy saw its own address as the
  client's. Its own sandbox's connections came from that sandbox's address.
- A second session's sandbox reached the proxy through its own network's gateway in one case: a
  fresh namespace, the second session started first, and the proxies joined the internal network
  first. The proxy saw that sandbox's address.
  - In the two cases with a fresh namespace where the proxies joined the internal network first,
    `forwarding` was 1 on the internal bridge of the session that started first. In the other six
    cases, it was 0 on every internal bridge. `AgentSandboxLauncher`, "Proxy container", has the
    cause, and why the launcher makes the proxy join the egress network first.
  - In the one case where `forwarding` was 1 on the published proxy's own internal bridge, a
    container on a network that is not internal also reached that proxy at its internal address. The
    second session's sandbox did not, since it has no route there.
  - netavark's firewall rules for internal networks, merged after 2.1.0, also keep a container on
    another network from the proxy's internal address. They do not keep it from a published port
    (https://github.com/containers/netavark/pull/1522).
- An unrelated container, on a network that is not internal, reached the proxy through the podman
  machine's own address in every case. In the six cases where the proxy's record shows that
  connection, it came from the same address as the host's client, so checking the address cannot
  tell the two apart.
- Neither of the host's two other addresses answered at the port.

## Mill without a daemon

Measured on Mill 1.3.0 with the fixture through a launch's runner, under the client profile with
the runner's daemon unused (2026-10-19): the first `__.compile` took 71s, then `__.test` 4.0s,
and a `__.compile` with nothing to compile 5.8s. A warm daemon's times are unmeasured.

## Gradle releases

The Gradle wrapper of `src/test/run-on-host/fixtures/gradle` names Gradle 9.9.4. The run-on-host
checks also run the Gradle rows on a copy whose wrapper names the last Gradle 8 release, 8.14.9.
"The run-on-host checks" above has the totals.

- Gradle 8.14 through 8.14.3 fail on JDK 25, the JDK the launcher requires. Each fails compiling
  the build script with "Unsupported class file major version 69", so `--run-on-host` needs
  8.14.4 or later.
- Gradle's compatibility matrix lists Java 25 only from 9.1.0
  (https://docs.gradle.org/current/userguide/compatibility.html). 8.14.4 supports Java 25 only in
  part: it moves Groovy to 3.0.25 and ASM to 9.8, and leaves full support out of scope
  (https://github.com/gradle/gradle/issues/36420).
