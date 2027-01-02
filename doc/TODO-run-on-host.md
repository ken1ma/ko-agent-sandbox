# TODO — run on host

This file lists the remaining work on `--run-on-host` (`run-on-host.md`), under the criteria that
`TODO.md` states for its own items.

## The session's egress rules for host commands

- [ ] Carry out `plan-run-on-host-rules.md`, so that one rule file and `--egress` decide what both
  the sandbox and host commands reach, except the grants of a preset, which only the sandbox gets.

## Host process observations without helper processes

- [ ] Start no `ps`, `pgrep` or `lsof` under `--run-on-host`, where `RunOnHostSession.HostProcesses`
  starts them by absolute path. Make the kernel calls behind those programs through the JDK's
  foreign-function API instead, as `src/probe/ProcArgs.java` calls `sysctl`.
  - A helper inherits the environment of the runner or supervisor that starts it, and a call does
    not.
  - `ps` and `pgrep` read `sysctl` `kern.proc` and `kern.procargs2`; `lsof` reads libproc's
    `proc_pidinfo` and `proc_pidfdinfo`.
  - The registration script's `ps` runs inside the leader's perl and needs a different replacement.

## Two possible gaps in ending a session's daemons

- [ ] `RunOnHostGradleDaemons.record` deletes a daemon's record once the group's leader is gone.
  Find out whether a worker or a test executor can outlive a killed daemon. If one can, keep the
  record until `RunOnHostSession.groupIsDead`, since no process may outlive its record.
- [ ] `RunOnHostSbtServerShutdown.writeAll`: stop at the caller's `deadline`, which bounds the
  connect and every read. The loop has no bound while the socket's buffer is full.

## What a host command reads of other processes

`seatbelt.md`, "Processes", has `SeatbeltProfile.ProcessReadRule` and its
measurement.

- [ ] Measure the older `kern.procargs` call under the rule; the probe reads only `kern.procargs2`.
- [ ] Start the launcher's own processes (the runner, each supervisor and `podman`) with a
  controlled environment: a fixed set of variables and the `--env` forwards, and nothing else from
  the launching shell. The profile's rule is the boundary, and the controlled environment limits
  what a gap in the rule exposes.
  - `podman`'s set starts from the variables its manual documents (podman(1), "Environment
    Variables"), among them `CONTAINERS_CONF`, `CONTAINER_CONNECTION`, `CONTAINER_HOST`,
    `CONTAINER_SSHKEY`, `PODMAN_CONNECTIONS_CONF`, `TMPDIR` and the `XDG_*` directories. `podman`'s
    client also reads `CONTAINER_PROXY` (`pkg/bindings/connection.go`), which that page does not
    list, so the page is not the whole set.
- [ ] Decide which operations to deny among those that `(deny default)` leaves allowed, other than
  `process-info-pidinfo`.
  - `(deny default)` leaves `process-info*`, `nvram*`, `iokit-get-properties` and
    `file-map-executable` allowed (Firefox's `SandboxPolicyContent.h`: "These are not included in
    (deny default)"; Chromium's `renderer.sb` denies the first three as "allowed by default").
  - Of these, the command profile has a rule only for `process-info-pidinfo`, which
    `ProcessReadRule` denies outside the command's sandbox.
  - The probe's `ops` mode measures a family by omitting the family's allow rule under
    `(deny default)`. `(deny default)` denies none of these operations, so the mode cannot show that
    the JDK works without `file-map-executable` (`seatbelt.md`, "What the JDK needs") or
    `process-info*`.
- [ ] Measure, under the rendered profile, the other routes to another process's arguments,
  environment or memory. The profile grants none of these routes by name:
  - a task port (`task_for_pid` and its read, inspect and name flavors);
  - the process service `com.apple.sysmond` behind `pgrep`. The profile's one Mach service is the
    resolver's (`SeatbeltProfile.MachServices`), and `pgrep` fails under the profile with
    "sysmond service not found".

## The profile probe's confined sbt in this worktree

- [ ] `RunOnHostProfileIterate.scala`'s `runCommand` fails under the rendered profile after
  `emit`, which runs an unconfined sbt in the same worktree. The cause is not found.
  - `sbt about` stops at `Compile / previousCompile` with `Operation not permitted` on
    `target/out/jvm/scala-3.8.4/ko-agent-sandbox-build/zinc/inc_compile_3.zip`, then prints
    "failed to connect to server" (2026-10-03).
  - `narrow` runs the same function in this worktree; `mach` runs it in its fixture.

## Forked sbt tests under `--run-on-host`

sbt 2 connects to a forked test JVM on JDK 16 or later through a Unix socket under
`$XDG_RUNTIME_DIR`, or else under `java.io.tmpdir`, which the command profile permits: ko-review's
forked suites start on the host. Two configurations bind a TCP listener for the fork instead, and
the profile grants sbt no listener (`run-on-host-internals.md`, "Network"):

- sbt 1, whose `ForkTests` binds a port on every address:
  https://github.com/sbt/sbt/blob/v1.13.1/main-actions/src/main/scala/sbt/ForkTests.scala#L82
- sbt 2.1 with `testPersistentWorker := true`:
  https://github.com/sbt/sbt/blob/v2.1.0/main-actions/src/main/scala/sbt/internal/WorkerExchange.scala#L205

- [ ] Add a forked-test row for each configuration to the run-on-host checks and run them on macOS.
  Record the outcome in "Network"; if the fork fails, say there what a build with
  `Test / fork := true` does instead.

## What the container allows and a host command's profile denies

A host command's profile starts from `(deny default)`. Comparing it with the container found three
denials with no recorded reason. The profile grants them, and SeatbeltCheck has rows for each:
reads under `.git` and `.ko-agent-sandbox`, running programs from the run-on-host caches, and
signals to the command's own processes. Writes to `.git`'s listed state have an entry of their own,
below. Listeners and other processes' arguments stay denied for the reasons in `SECURITY.md`, "Run
on host".

- [ ] Check every SBPL operation that the profile leaves under `(deny default)` against what the
  container allows. For each one the container allows, grant it with a SeatbeltCheck row, or record
  why it stays denied. Chromium's and WebKit's profiles show which operations are in use.
  - Not yet checked: POSIX shared memory and semaphores (`ipc-posix-*`), pseudo-terminals,
    `file-ioctl`, and the Mach services beyond those that the profile grants.

## The system git under a command's profile on macOS

- [ ] Grant what `/usr/bin/git`, Xcode's shim, needs under a command's profile, as
  `SeatbeltProfile.SystemPaths.txt` grants a system path that a build measurably needs. This
  repository's suite needs it: under `ko-sandbox-run-on-host sbt koReview/test`, every test that
  runs `git init` fails, 84 of them in CodexReviewTest, ClaudeReviewTest and PatchesTest, and the
  root project's `Test / test` runs those tests.
  - Each fails with "xcode-select: error: unable to read data link at '/var/select/developer_dir',
    expected symbolic link (Operation not permitted)", although the file grants
    `/private/var/select`.
  - Open: which entries the shim needs. The failing suite reproduces the denial. On the host,
    `src/probe/RunOnHostProfileIterate.scala paths "/usr/bin/git --version"` searches the candidate
    entries; a likely one is the developer directory that the link points to, such as
    `/Library/Developer/CommandLineTools`, as executable.
  - Use `ops` only where granting every candidate still fails. It rewrites the tracked
    `src/probe/seatbelt-runtime-operations.txt`, which `paths` reads.
  - Not chosen: Homebrew's git. A command's `PATH` holds only the JDK and the system directories
    (`RunOnHostSandbox.scala`, `PATH`), the profile grants nothing under `/opt/homebrew`, and only
    some Macs have Homebrew, under `/usr/local` on Intel ones.

## The profile's rule for a file named `HEAD`

- [ ] Run `src/probe/seatbelt-semantics.sh` and `SeatbeltCheck` on macOS, and add their answers for
  `HEAD` to `seatbelt.md`, "Paths". No run has measured a write to a `HEAD` that exists.
- [ ] Run the `HEAD` rows on a case-sensitive APFS volume too. Check there whether a file rule's
  lowercase pattern, such as `makefile`, protects `Makefile`. If not, spell every file rule's
  pattern in both cases, as the pattern for `HEAD` is (`SeatbeltProfile.fileRuleFilters`).

## Writable Git state under `--run-on-host`

With `git-write`, the agent writes the Git state that the workspace policy lists: refs, objects, the
index, HEAD and the like. A host command's profile denies every write under `.git`, so a build or
test that commits, tags or stages in the workspace's repository fails on the host and works in the
container.

- [ ] With `git-write`, grant a host command the writes that the workspace policy allows under
  `.git`, and keep config, hooks and the other frozen entries denied. Take the entries from the
  policy, not from a copy, and handle the same cases as the policy, such as a symlink at `objects`
  that leads back into the workspace (`SECURITY.md`, "The host's git executing what the sandbox
  wrote"; `ko-agent-fs/policy/doc/git-metadata.md`). Add SeatbeltCheck rows for a granted write and
  a frozen one.

## Symlinks that host commands create

A host command can create a symlink in the workspace that leads outside it, which the session's
backends refuse (`SECURITY.md`, "Run on host"). sbt 2 does so by design: its `target/` outputs link
into its store in the run-on-host cache.

No profile of Chromium (`sandbox/policy/mac`), WebKit (`Source/WebKit/*/…sb.in`), Nix or Codex
filters on a link's target. WebKit's process profiles and Chromium's WebNN profile refuse every new
link with `(deny file-write-create (vnode-type SYMLINK))`, and Chromium's network profile does so
unless a parameter allows it. That rule would break sbt 2.

- [ ] After each command, remove the links that it created whose target resolves outside the
  workspace and the run-on-host caches, and report each one. Add a ChannelCheck row with a planted
  `x -> ~/.ssh`.
  - A walk of the whole workspace finds this repository's links in 0.3s, measured in a session
    over 6,773 entries. Two thirds of those entries are build output under `target/`, so the walk
    grows with a project's build output.
  - Per-file FSEvents events may limit the check to the paths that the command changed; whether
    their flags identify a created symlink has not been looked up. Nothing in this repository uses
    FSEvents yet: the supervisor would need a binding to `FSEventStream`, through FFM or a library.

## GitHub Packages under sbt and mill

A build that resolves from GitHub Packages' Maven registry needs two hosts and a token. Each piece
exists, but no run has measured sbt or mill resolving from that registry:

- The program's rule file can allow `maven.pkg.github.com` and the host to which its 302 redirects a
  download: `mavenregistryv2prod.blob.core.windows.net`, by a 2024 report
  (https://github.com/orgs/community/discussions/119679).
- GitHub requires a token even for a public package
  (https://docs.github.com/en/packages/learn-github-packages/about-permissions-for-github-packages).
  - `--egress-cred=GH_TOKEN@maven.pkg.github.com/<owner>/` sets `GH_TOKEN` to its placeholder in
    host commands (`AgentSandboxLauncher.scala`, "A host command gets a brokered name"). The
    program's proxy replaces the placeholder with the token.
  - A host command cannot read a credential file under `HOME`, such as `~/.sbt/.credentials` or
    Coursier's `credentials.properties`, and gets no `SBT_CREDENTIALS` or `COURSIER_CREDENTIALS`
    (`run-on-host-internals.md`, "The command's lifetime and environment"). So the build must read
    the token from `GH_TOKEN`.

- [ ] Resolve a private GitHub Packages artifact under `--run-on-host=sbt` and under
  `--run-on-host=mill`, with both hosts in each program's rule file. `TODO.md`'s `--egress-cred`
  row checks the sbt run's binding. Record for each program:
  - the build setting that passes `GH_TOKEN` to the resolver: sbt's `credentials`, and Mill's, which
    is not yet read;
  - the host that the 302 redirects to. If the redirect is refused, add that host instead;
  - whether the redirected request carries an `Authorization` header, which the report says the
    blob store answers with a 400. How Coursier treats credentials on a redirect to another host is
    not yet read.
- [ ] Then give the recipe in `run-on-host.md`, "Configuration": the rule file's two lines, the
  binding, and each program's build setting.

## Deferred — read grants a user adds to a host command's profile

The `curl` that macOS ships does not run under a command's profile: LibreSSL stops at
`fopen('/private/etc/ssl/openssl.cnf')`, `Operation not permitted` (`run-on-host-internals.md`, "The
command's lifetime and environment"). The launcher grants a system path only where a build
measurably needs it (`SeatbeltProfile.SystemPaths.txt`), and no build here runs `curl`.

- [ ] A way for a user to add a read grant, only once a build of theirs needs such a program:
  `/private/etc/ssl/openssl.cnf` is the first case.
  - Where the grant is stated decides who can widen a profile:
    - a file under `.ko-agent-sandbox/run-on-host/` arrives with the repository, as the program's
      rule file does, so the launch prints the file as it prints that rule file's hosts;
    - only the user sets a launch option.
  - The grant covers reads of single files, never a write, an exec or a directory. A grant for a
    path under the user's home is refused: the profile confines a host command by denying it those
    files.
  - Before choosing the form, measure that `curl` fetches from an allowed host with that one file
    granted. `BuildsCheck`'s "CA bundle variables" rows print what `curl` does, and whether `curl`
    then reads `CURL_CA_BUNDLE` or `SSL_CERT_FILE`.

## Deferred — Node for ScalablyTyped and scalajs-bundler under `--run-on-host`

Both plugins run `npm install` from the sbt JVM, which a host command cannot do (read from the
code, not measured):

- The command's `PATH` is the JDK's `bin` and the system directories, and the profile executes
  nothing else, so no Homebrew, nvm or asdf `node` or `npm` is found or run
  (`RunOnHostSandbox.scala`, the command's environment; `SeatbeltProfile.SystemPaths.txt`).
- `HOME` passes through, so npm's cache is `~/.npm`, which the profile does not grant.
- The plugins, read at scalajs-bundler `2d9cbce` and ScalablyTyped Converter `c2c414f`:
  - scalajs-bundler runs `npm install` (or `yarn`) by name in its install directory under the target
    (`ExternalCommand.scala`). scalajs-bundler runs `node` for bundling (`JSBundler.scala`) and for
    tests under jsdom (`JSDOMNodeJSEnv.scala`), so it needs Node at every build, not only at
    install.
  - ScalablyTyped runs `npm install` (or `yarn`) by name in `<crossTarget>/scalablytyped-npm`
    (`NpmInstall.scala`). Under its external-npm plugin, it calls the project's own `externalNpm`
    task instead, which returns a directory holding `package.json` and `node_modules`
    (`docs/plugin-no-bundler.md`). ScalablyTyped publishes what it converts to the Ivy home's
    `local` (`Utils.IvyLocal`), which the run-on-host cache holds.

- [ ] Measure the workaround that needs no change here: ScalablyTyped's external-npm plugin, with
  `externalNpm` returning a directory in which the session ran `npm install` in the container.
  Record whether the conversion then runs on the host without Node.
- [ ] Grant a Node that a host command may run, only once a build needs it on the host, in the way
  that the mill launcher is granted:
  - a Node distribution the user provisions, read-only and executable, on the command's `PATH`,
    never the host's `PATH`;
  - npm's cache in the workspace's run-on-host cache (`npm_config_cache`), not `~/.npm`;
  - the registry allowed in the sbt program's egress rule. A command's environment already sets
    `HTTPS_PROXY` and `NODE_EXTRA_CA_CERTS` (`run-on-host-internals.md`, the CA variables' table).
    npm's use of the proxy and of HTTP/1.1 through the inspecting proxy is still to be measured;
  - what `npm install` then runs on the host: the lifecycle scripts of every package, under the
    command's profile. SECURITY.md's "Run on host" should state that beside the limit that it
    already states for `node_modules`.

## Deferred — a bound on a silent host command

The runner's progress bound limits the start of an sbt server and of a mill daemon
(`run-on-host-internals.md`, "The channel and the command", "`mill`"). A command that stalls after
its server or daemon is up, or a Maven command at any point, stays silent until the agent gives up.
Nothing bounds such a command: not the supervisor, not the runner, whose writers end only when their
requester ends, and not the shim, which reads output to EOF. One design would bound it, but needs a
measurement first:

- [ ] A generic bound in the runner: no output for N seconds ends the command through the same
  SIGTERM, so the command's logs are kept. A stderr line gives the bound and the run's
  `run-on-host.log`.
  - Silence is measured where the command's bytes are read, and time the pump spends blocked on a
    slow requester does not count.
  - N must exceed a healthy silence: a module compiling, a large download (which the proxy logs
    once, at its start) or a slow test. A value below a healthy silence does not fail only once: the
    rerun hits the same silence, and the workspace cannot build on the host until the constant
    changes.
  - Five minutes is the smallest value defensible without measurement.

A time-to-first-output limit would miss stalls after the JVM prints its `_JAVA_OPTIONS` banner.

## Deferred — a container mill or gradle beside the host's daemon

Under `--run-on-host`, the host's mill daemon keeps its lock and `socketPort` in the workspace's
`out/mill-daemon`. A `./mill` run in the container without `MILL_OUTPUT_DIR` uses the same `out/`.
The rules allow the bootstrap's downloads by default, so an agent can run it.

- [ ] Measure, on a small mill build with a host daemon up, what the container's `./mill` does
  with the host's lock and port, and what the host's next command does with what the container
  left.
  - The same run measures a cold compile with and without `MILL_OUTPUT_DIR` under `~/.cache`.
    `../ko-agent-fs/fuse/doc/troubleshooting.md` ("Everything works but slowly") says that this is
    not measured.
  - If the two conflict, the run-on-host text that the launcher appends is the place to tell an
    agent to set the variable.
- [ ] Measure the same conflict for gradle. The two sides' daemon registries are separate: the
  host's registry is under the runner's temporary directory (`RunOnHostSandbox.gradleCommand`),
  and the container's registry is in its gradle user home. But both builds use the workspace's
  `build/` and the locks under its `.gradle/`, and the rules allow `./gradlew`'s download by
  default.

## Deferred — an idle bound for the sbt server

The runner sets no idle bound on its sbt server. The server lives until the launch ends, until
`ko-sandbox-run-on-host sbt shutdown`, or until sbt's own `serverIdleTimeout` of seven days
(`run-on-host.md`, "Startup cost"). A terminal user keeps a warm server on purpose, so the memory of
the server's heap is an accepted cost. Mill's daemon exits after Mill's own thirty minutes.

The design, if a launch ever needs one:

- The runner keeps the bound, and a launch option selects it. An environment variable cannot
  select it, since the command's environment is closed by design.
- Thirty minutes, Mill's default, is the value to start from.
- Idle time counts from the end of the last sbt command, never from the server's start.
- The runner's serve loop blocks in the handshake reader between requests, so the bound needs a
  timer thread. That thread is the only one that retires runtimes outside the serial dispatch, and
  these rules keep it from racing with the dispatch:
  - one lock covers the runner's runtime state;
  - a request takes the lock, marks the runtime busy and cancels its pending expiry before the
    command receives the runtime, and re-arms the expiry when the command ends;
  - each re-arming increments an idle generation kept with the runtime;
  - an expiry records the generation it was armed with. Under the lock, the expiry retires the
    runtime only if that instance is idle and its generation is still the expiry's own. So a
    cancelled callback that had left its sleep before a request re-armed the timer does nothing,
    and a timer that outlives a retired runtime does nothing to the replacement.

The bound's tests: a request arriving as the timer fires, that late callback, and a stale timer
after replacement, each leaving one consistent runtime.

## Deferred — readable session directory names under `--run-on-host`

- [ ] Name the sessions `runner-<random>` and `command-<random>` instead of `r<random>` and
  `s<random>` (`RunOnHostSession.Kind`), once the path length allows it.
  - The session's `tmp/` hosts sbt's boot socket. `RunOnHostPrereqs.SessionTmpMaxLength` leaves
    that path 53 characters, of which the root and Java's 20-digit temp-directory name take 51.
  - The longer names need one of two changes:
    - sbt's boot socket comes to need fewer than its 50 characters past the directory. The fix
      that the thin-client entry requests only turns the crash into a message, and lifts no length
      (`upstream-issues.md`, "The JVM thin client crashes instead of reporting a long boot-socket
      path").
    - The session names get a shorter random part of their own, with the collision retry that
      `Files.createTempDirectory` does.
- [ ] Name the root after the launcher and the feature,
  `/private/tmp/ko-agent-sandbox-run-on-host-<uid>` in place of `/private/tmp/ko-agent-<uid>`
  (`RunOnHostSession.root`), under the same budget. Otherwise a second host feature that keeps
  state under `/private/tmp` would share a root whose name identifies neither feature.

## Deferred — the per-command supervisor process under `--run-on-host`

- [ ] Re-evaluate the supervisor, the `--run-command-on-host` process the runner starts for each
  request (`RunOnHostSandbox.runCommandMain`; `run-on-host-internals.md`, "The channel and the
  command").
  - What it buys:
    - the runner cancels with a SIGTERM to one process, whose shutdown hook ends exactly the
      command's process groups and removes its directory;
    - a command's death, whatever its cause, is confined to its own process and never ends the
      runner and its warm servers;
    - the run-on-host checks drive one command's whole lifecycle as `RunOnHost` with no runner,
      which is how `BuildsCheck` and `CommandLifecycleCheck` measure the supervisor.
  - What it costs:
    - one more JVM start per command, about a third of a second in the jar form and tens of
      milliseconds as the native image;
    - a second code path for the command's runtime, the supervisor's own under Maven.
  - The alternative is the same work in a runner thread, with cancellation done by hand. Decide
    with the measured cost per command, and with what the run-on-host checks would drive instead.
