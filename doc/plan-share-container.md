# Plan: several sessions in one sandbox container

`--share-container` lets the launches of one workspace run their commands in one sandbox container,
behind one proxy. Each launch otherwise creates its own sandbox container, proxy container and two
networks (`design.md`, "Terminology", run).

By the user's decision of 2026-12-14, the plan stops after its measurement, and nothing in it is
built. In the runs measured, one shared sandbox used 24 MB less than separate sessions with two
`claude` agents and 78 MB less with four ("Measure first"), which is small. A user who runs
several sessions sets `--memory` on each launch instead:

- The limits' sum counts each session's proxy at its 256 MiB limit (`ProxyMemoryLimit`).
- The sum stays at least 1 GiB below the podman machine's memory. On a machine of 2 GiB or more,
  the default limit leaves that 1 GiB to podman, the FUSE backend's daemon and the kernel
  (`AgentSandboxLauncher.memoryLimit`).
- Where the sessions' work does not fit, the user runs fewer sessions or gives the podman machine
  more memory.

The plan serves a host that is short of memory and a user who runs several sessions at once:

- One memory limit covers every session of the container. Separate sessions each get the podman
  machine's memory minus 1 GiB by default (README, `--memory`), so two of them can exhaust the
  podman machine.
- Each further session costs no proxy container, no networks, and no reaper, clipboard relay or
  runner on the host.
- Each session still runs its own agent. In one macOS session (2026-12-13), the container of an
  idle Claude Code was charged 87 MB (`/sys/fs/cgroup/memory.current`).

## Measure first

No later step of "Delivery order" starts before this measurement. It estimates the gain and cannot
isolate it: a further session adds its agent, its builds, its proxy and podman's own processes
together, and a shared proxy still forwards every session's requests.

- [ ] Run the same work twice, with two and then with four agents:
  - as separate sessions, one launch for each agent;
  - as one session, whose further agents the user starts on the host with
    `podman exec -it <the session's sandbox container> <agent>`.
  - The runs below did not record the agents' work, so whether it matched is unknown.
- [x] In each run, record every container's usage in bytes with
  `podman stats --no-stream --format '{{.Name}} {{.ContainerStats.MemUsage}}'`, the figure that
  `SandboxStats.StatsFormat` reads.
  - Use the raw figures, because `--stats` rounds each usage in its limit's unit
    (`HostCommands.humanPair`).
  - The estimate is the difference between the two runs' sums. Neither figure shows what podman
    itself holds for a session's two containers and two networks.
  - Record the podman machine's `MemAvailable` beside them, as the kernel's own estimate and not
    as a term of the difference. The runs below did not record it.
- [x] Decide from the estimate. The plan stops, as its opening records.
  - If it is small beside the sandbox containers' usage, the single memory limit is what the plan
    still gives. Weigh a `--memory` on each launch that keeps the limits' sum below the podman
    machine's memory, which needs no change to the launcher.
  - If the proxy is most of it, weigh one proxy per workspace with a sandbox container per
    session. That form keeps every separation that "What the sessions of a shared sandbox share"
    lists except the proxy's. Each sandbox then needs a network of its own, so that concurrent
    sessions still cannot reach one another through a network (SECURITY.md, "A session reaching
    another workspace, or persisting outside declared state").

Measured on 2026-12-14, in bytes:

- One agent in each form, on an Apple silicon Mac, each launch with
  `--run-on-host=sbt,mill --clipboard=paste`. The first launch ran `claude`. The second ran `bash`
  with `--egress-preset=anthropic`, and the user started `claude` in it with `podman exec`.
- Two and then four separate `claude` sessions of this repository's workspace, on an M1 Ultra Mac
  with 128 GB of memory. The first two sessions stayed running while the user launched
  `feb92dbf` and `749f8950`.
- One session of the same workspace on the same Mac that ran `bash`, first with no agent and then
  with two and four `claude` agents that `podman exec` started.

| Run                | Session    |      Proxy |     Sandbox |
| ------------------ | ---------- | ---------: | ----------: |
| one, launched      | `246ae40c` | 16,105,472 |  65,110,016 |
| one, `podman exec` | `d9cf1e79` | 15,626,240 |  58,425,344 |
| two separate       | `4720225a` | 16,551,936 |  60,375,040 |
|                    | `663d7d5b` | 15,937,536 |  58,552,320 |
| four separate      | `4720225a` | 15,941,632 |  59,076,608 |
|                    | `663d7d5b` | 15,974,400 |  60,211,200 |
|                    | `feb92dbf` | 15,929,344 |  60,211,200 |
|                    | `749f8950` | 16,109,568 |  59,146,240 |
| shared, no agent   | `b1f05585` |  6,275,072 |   9,400,320 |
| shared, two        | `b1f05585` | 16,252,928 | 111,230,976 |
| shared, four       | `b1f05585` | 17,293,312 | 207,290,368 |

- A proxy container uses 15.6 to 17.3 MB with one or more agents behind it, and 6.3 MB with none.
  A separate sandbox container uses 58.4 to 65.1 MB. The shared one uses 9.4 MB without an agent,
  and 49.5 to 50.9 MB more for each agent on average.
- The difference between the forms is 24 MB for two agents and 78 MB for four, 16 % and 26 % of
  the separate sums. The further proxies account for 60 to 68 % of it, the further sandbox
  containers for the rest.

| Agents | Separate sum | Shared sum  | Difference |
| -----: | -----------: | ----------: | ---------: |
| two    |  151,416,832 | 127,483,904 | 23,932,928 |
| four   |  302,600,192 | 224,583,680 | 78,016,512 |

## What a launch does

`--share-container=off|on`, a session option; `off` is the default. With these two values, the
command line can turn off what the options file turns on (README, "Options file").

- A launch with `--share-container=on` joins the live shared sandbox whose workspace root is its
  own. Where none is live, the launch creates one.
- A launch under `off` never joins a sandbox, and no launch joins the sandbox it creates.
- Each launch prints whether it created a shared sandbox or joined one, and names the run.
- The container ends when its last session ends, whichever session that is.

### What a join compares

The command and `--session-start` are the joining launch's own. Everything else is the
container's, fixed when it was created. A launch joins only when what it resolved equals what the
creating launch resolved, values included. Every session therefore runs under what its own launch
resolved: a changed rule file still applies at the next launch (`design.md`, "Design principles to
preserve"), and the runtime of a launch that forwards a secret never runs the commands of
a launch that does not (`RunOnHostRuntimeDescriptor.scala`). The launch compares each of these:

- **The options**, other than `--session-start`, spelled as the options file spells them.
- **The forwards**: the names and the values of `--env`, and the credentials that
  `--env-aws-cred` resolved. A join after an AWS login was refreshed is refused.
- **The preset selection**, as a set. The selection depends on the command
  (`EgressRules.launchPresets`): a `claude` launch and a `codex` launch share a container only when
  `--egress-preset` names both agents' presets.
- **The proxy's transport**: direct, or the upstream proxy that `HTTPS_PROXY` names
  (`egress-proxy.md`, "Through an upstream proxy").
- **The resolved rules**: the egress ruleset, the file rules and each `--run-on-host` program's
  rules.
  - In a shared run, the runner takes the program rules from what the creating launch read, and
    never reads the file again. Each of its readers follows that: a proxy's creation, Maven's
    for each command included; the credentials selected for Maven (`RunOnHostChannel.scala`);
    and the comparison before a command attaches to another launch's sbt server or mill daemon
    (`RunnerRuntimes.attached`).
  - That revises a recorded decision only for a shared run: "A rule-file edit takes effect when a
    proxy is next created" (`run-on-host-internals.md`). There an edit takes effect once the
    container's sessions have ended. Otherwise a warm proxy, such as Gradle's, could keep a host
    that a joining launch's file no longer names.
- **The images** of the sandbox and the proxy, by id. A join after `--update` is refused.
- **The host directories that the container mounts**, in order: the workspace root, a linked
  worktree's main gitdir, each `--cache-overlay` directory as resolved, which `COURSIER_CACHE` can
  move, and each `--claude-plugin-dir` with the managed configuration that names it. A mount that
  one side lacks is a difference.
- **The agent-state volume.** From a linked worktree, the answer at the volume's prompt
  (`confirmSharedVolume`) must name the volume that the container mounts.

The creating launch records what the comparison needs in a file in the run's directory, which no
container mounts. A secret value enters that file only in a hash, as a runtime descriptor holds
the forwarded values (`RunOnHostRuntimeDescriptor.scala`). A launch finds the record only under
its own state root (`LauncherState.stateRoot`), and joins no container whose record it does not
find. Two launches with different resolved state roots therefore never share a container or a
lock.

One value is not compared. An `--egress-cred` value travels by pipe and is held only in memory
(SECURITY.md, "Who holds a brokered value"), so the record does not hold even its hash. The proxy
keeps the value that the creating launch bound. A joining launch issues no placeholder of its
own: its session sees the creating launch's, which is an exception to one placeholder for each
launch (`egress-proxy.md`, "Brokered credentials"). A value that changed on the host reaches no
proxy until the container ends, and a joining launch says so for each binding. The step that
builds the option revises that section for both.

A refused join names what differs and prints no forwarded value, no brokered value and no upstream
proxy's credential. It gives the remedies that apply:

- launch with the container's setting;
- end the container's sessions;
- launch with `--share-container=off`. The refusal leaves this out for `--workspace`'s backend and
  `unix-socket` setting, which every live session of the workspace fixes (README, "Sessions").

## What the sessions of a shared sandbox share

Concurrent sessions of a workspace already share the workspace mount and the agent-state volume
(README, "Sessions"). In a shared sandbox the sessions also share each of the following.

- **Processes.** One PID namespace and one uid: a session can signal another session's processes
  and read their environment. In one session (2026-12-13), a shell that
  the agent started read `/proc/<pid>/environ` of a process that `podman exec` had started, and
  could signal it. An agent's `pkill java` ends the other's build.
- **Processes that outlive their session.** A background process that a session leaves behind runs
  on, with the workspace and the proxy, until the last session ends. In a container of its own,
  such a process ends with its session.
- **The network namespace.** One loopback: two test suites that bind the same port collide. One
  proxy: one ruleset, one audit log, whose lines do not name the session, and one set of
  `--egress-cred` bindings.
- **The home directory, `/tmp` and `/dev/shm`.** Caches and temporary files that one session writes
  are input to the others, and are removed with the last session.
- **The limits.** One memory limit, one PID limit and, under the BPF backend, one policy.
- **Host commands.** One runner, which runs one command at a time (`run-on-host-internals.md`:
  "The runner runs one command at a time by design"). The sessions' host commands therefore
  queue, those of different build directories too. Separate sessions queue only on one build
  directory's lock (`RunOnHostSession.buildLockFile`).
- **The failure domain.** A container that the kernel's OOM killer, a `podman` command or a reset
  ends takes every session with it.

## Design

### The container outlives its first command

A sandbox container runs `ko-sandbox-entrypoint <command>` under podman's init, so it ends with
that command (`AgentSandboxLauncher.scala`, "The sandbox container: create, arm the reaper, then
attach"). A shared sandbox instead runs a holder that does nothing, and every session, the
creating launch's included, is a `podman exec --interactive --tty` into it. "To settle before
building" still decides between this form and a container that ends with its first command.

- A session is live while its `podman exec` client runs on the host. The container's own processes
  do not decide the container's lifetime: a process that an agent left behind would keep the
  container, the proxy and its credentials running after every terminal closed.
- Each launch takes a shared lock on a file in the run's directory and execs podman while holding
  it, as `RunOnHostSession.lockedSpawn` holds a build lock across its command. The kernel releases
  the lock however the client dies, so nothing counts sessions.
- The run's reaper (`SandboxLifecycle.ReaperScript`) removes the container once it holds that
  lock exclusively, and keeps the lock until the container is gone. A `podman wait` still ends
  the reaper when the container ends first.

A process that `podman exec` starts runs under the container's confinement: in one session
(2026-12-13), the runner's reader, which the launcher starts so, showed the agent's `Seccomp`,
`NoNewPrivs`, `CapEff`, uid and cgroup in `/proc/<pid>/status` and `/proc/<pid>/cgroup`. The
memory limit, the PID limit and a BPF policy attached above that cgroup therefore cover a joined
session.

### From create to joinable

On macOS and Windows, a launch holds the launch lock from its listing of the live sessions until
its container exists (`createUnderLaunchLock`); on native Linux no launch takes that lock. A
launch then arms the reaper and starts the container. Without more, a second launch could find a
container that is not yet running, or one whose reaper never started.

Launches under `--share-container=on` therefore take one more lock on every host, the workspace's
sharing lock. A launch holds it from its first look at the containers until it holds a run's lock
and, when it creates, until its container is ready. No launch joins a container that is not
ready, and no two launches create at once.

- The lock is one file for each workspace, in a directory under the state root that no reset
  removes, and the file is never deleted. A reset that unlinked it would let the next launch lock
  a new file beside a launch that still holds the old one, as `RunOnHostSession.buildLockFile`
  records for the build locks.

Under the sharing lock, a launch examines every shared sandbox of its workspace root whose record
its state root holds, all of them before it creates:

- **It can take the run's lock exclusively.** No session and no creating launch holds the run: a
  creating launch was killed, or the reaper has not removed the run. The launch removes the run's
  objects (`SandboxLifecycle.removeRunResources`). `SandboxLifecycle.scala` leaves such a proxy in
  place, "because a concurrent launcher mid-start looks the same"; the lock distinguishes the two
  cases.
- **It can take the run's lock shared, and not exclusively.** A session holds the run, so the
  container is ready: a creating launch admits no other launch before then. The launch compares
  ("What a join compares"), joins, or is refused.
- **It can take neither.** The reaper holds the lock to remove the container. The launch leaves
  the run to the reaper.

A launch that found no container to join creates one, in this order:

1. It takes the shared lock on its run's lock file, and creates the containers as every launch
   does.
2. It spawns the reaper and starts the holder.
3. It waits on the host, for a bounded time, until the holder has run its steps. The holder's last
   step writes a file, which the launch reads through `podman exec`. No session exists yet that
   could write that file.
4. It releases the sharing lock and execs its own session.

A failure in steps 1 to 3, a failed reaper spawn included, removes what the launch created and
fails the launch. No other launch holds the run then.

- A launch without `--share-container` survives a failed reaper spawn when it asked for neither
  the clipboard relay nor the microphone relay: it stays resident and removes the run's objects
  when its podman exits (`SandboxLifecycle.handOver`). Under sharing, that removal would remove the
  container while other sessions use it.
- A launch that stays resident for another reason removes nothing of a shared sandbox at its
  podman's exit.

After step 4, the reaper and a later launch remove a run only while holding its lock exclusively,
so neither removes a container that a session uses. The reaper also ends, and removes the proxy and
the networks, when the container ends first.

### The entrypoint's steps, split

`ko-sandbox-entrypoint` runs every step once, before the one command. In a shared sandbox:

- The holder's start runs the confinement check first, as the entrypoint does, so that a refused
  container seeds nothing (`SandboxEntrypointTest`). It then runs the steps that the container
  needs once: the instruction file, the volume's seed, the workspace's trust entries and the
  microphone's daemon. Its last step writes the file that the creating launch waits for.
- Each session's exec runs the confinement check again, since each exec is a process that podman
  starts anew, then the memory and disk warning with its hold, then the command.

### The host's helpers

The reaper and the runner start detached from the launch (`SandboxLifecycle.spawnReaper`,
`RunOnHostChannel.spawnRunner`). The reaper runs the clipboard and microphone relays until the
container stops, and the runner serves while the container runs (`RunOnHostChannel.serve`). A
joining launch starts none of them.

## Delivery order

1. "Measure first", and the decision whether to continue.
2. `--share-container=on` on macOS and Linux: the holder, the two locks, the reaper's removal, the
   split entrypoint, the run's record and its comparison, the launch's lines.
3. Windows, where the launcher stays resident and removes the run's objects when its own podman
   exits (`SandboxLifecycle.handOver`).

Each step revises the statements it changes:

- README, "Sessions": "Each `--workspace=live,bpf` session runs under its own policy", and the
  option's reference text.
- SECURITY.md: "The networks and proxy are per run", "The rest of the sandbox home is discarded
  on exit", and a section of its own for "What the sessions of a shared sandbox share".
- `design.md`, "Terminology": the proxy and the runner as one per session, and the run and the
  session as two views of one launch.
- `cloud-credentials.md` and `run-on-host-internals.md`, where a relaunch applies a refreshed
  login or an edited rule file: a join is refused until the container's sessions end. The second
  also records the program rules that a shared run's runner keeps.
- `SandboxLifecycle.scala`: "Runs share nothing, so removal needs no coordination".
- `--stats`, whose live table calls each run's row a session (`SandboxStats.liveTable`).

## To settle before building

- [ ] Decide whether the container may instead end with the creating launch's command, which
  needs no holder and no lock. Closing or restarting the first agent then ends every other
  session, so the user keeps one terminal open as the container's owner.
- [ ] Choose the run lock's holder on each host. `lockedSpawn` uses `/usr/bin/perl`, which macOS
  ships. Measure whether a lock that the launcher takes survives its `execvp` on Linux and macOS,
  and what the resident launcher does on Windows.
- [ ] List every input of the two `podman create` commands, of the proxy's environment and of the
  runner's start, and place each under "What a join compares" or among what the joining launch
  brings. That section's list comes from reading, not from such a pass.
- [ ] Measure what remains of a session after its terminal closes: which of its processes the
  closing pty ends, and which run on. Decide whether the launch ends the rest, for example by the
  session id that the exec's first process leads.
- [ ] Decide whether `--pids-limit=2048` serves several agents and their builds, from the task
  count of a container during a build.
- [ ] Under `--run-on-host`, measure what the one queue costs two sessions that build in different
  build directories at once, and decide whether the plan accepts it.
- [ ] Decide whether `--stats` and the audit log name a run's sessions, which the lock does not
  count.

## Rejected

- **A launch from another worktree of the repository joining the container.** By the user's
  decision of 2026-12-13, a container holds the one workspace root that its creating launch named.
  - A container's mounts are fixed when it is created. `podman update` changes resource limits,
    the environment, health checks and the restart policy, and no mount
    (https://github.com/containers/podman/blob/main/docs/source/markdown/podman-update.1.md.in).
    Under `--nesting=none` the session mounts nothing (`SeccompProfile.scala`), and no record of
    a BPF policy changes under a running program (`../ko-agent-fs/bpf/doc/architecture.md`,
    "Lifecycle").
  - The creating launch would therefore mount each worktree that a later launch may join. Each
    session could then write worktrees that its launch did not name.
- **podman's list of exec sessions as what tells the reaper that no session is left.**
  `podman container inspect` lists them as `ExecIDs`, and the runner's reader and the relays'
  readers are exec sessions too. `podman exec --no-session` would keep a helper out of the list.
  - podman 6.2.0, the README's minimum, offers that option only to a local client, and refuses it
    beside `--detach-keys`, which the runner and the clipboard relay pass (`Podman.ExecWithInput`)
    (https://github.com/containers/podman/blob/v6.2.0/cmd/podman/containers/exec.go).
  - podman on macOS is a remote client
    (https://github.com/containers/podman/blob/main/docs/source/markdown/podman.1.md).
