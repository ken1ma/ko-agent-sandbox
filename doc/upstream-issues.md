# Issues to report upstream

Each entry is written as the report to submit and holds only what upstream needs. A submitted
entry keeps only the link and what the posted report lacks. Each group says where this project
handles the issue.

## sbt/sbt

Found while measuring the `--run-on-host` build sandbox. `run-on-host-internals.md` and the code it
points to say what this project does about each issue. The exception is sbtn's restricted-method
warning: it came from a terminal's `sbt`, and this project does nothing about it.

### Quoted JVM options are copied into arguments

**Versions:** sbt runner 2.0.8, Temurin 25.0.4 on macOS; also reproduced on Linux.

**Reproducer:** from an sbt project, print the JVM properties without starting the build:

```sh
JAVA_TOOL_OPTIONS='-Djava.io.tmpdir="/tmp"' \
    sbt --server -J-XshowSettings:properties -J--dry-run
```

**What happens:** `java.io.tmpdir` is `"/tmp"`, including the quotes.

- An actual build fails when ipcsocket loads its native library, because the quoted path is not
  absolute.
- A value containing spaces can prevent the JVM from starting.
- `--jvm-client` and `JDK_JAVA_OPTIONS` have the same problem.

**Why:** the runner assigns `java_tool_options=($JAVA_TOOL_OPTIONS)` and
`jdk_java_options=($JDK_JAVA_OPTIONS)`, then passes the arrays to Java.

- Shell expansion splits words without interpreting quotes within them.
- These arguments override the values the JVM already parsed correctly from its environment.
- The script's `findProperty` also splits quoted environment values without unquoting them when it
  selects the preloaded cache directory.

**Expected:** preserve the JVM's parsing of its environment options, including quoted paths;
the script's cache lookup should agree with the JVM's value.

### The JVM thin client crashes instead of reporting a long boot-socket path

**Title:** `--jvm-client` dies with `Trace/BPT trap: 5` when `java.io.tmpdir` is over 52 characters
on macOS

**Versions:** sbt 2.0.7, Temurin 25.0.4, macOS 26 on Apple silicon.

**Reproducer:**

```sh
t=/private/tmp/$(printf 'y%.0s' $(seq 43)); mkdir -p "$t"      # 56 characters
JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=$t" sbt --jvm-client -batch about
echo "exit $?"                                                  # 133
```

With 39 `y`s in place of 43 (52 characters), the same command runs. With the 56-character value
and `XDG_RUNTIME_DIR=/private/tmp/kt`, the command also runs, which isolates the boot socket as the
cause.

**What happens:** the `java` process exits on `SIGTRAP`. The crash report names
`libsystem_c.dylib: detected buffer overflow` in `__memcpy_chk`, with no Java frames.

**Why:**

- `BootServerSocket.socketLocation` builds
  `<XDG_RUNTIME_DIR or java.io.tmpdir>/.sbt/sbt-socket<farmHash>/sbt-load.sock`, about 50
  characters past the directory.
- A UNIX-domain socket path on macOS is at most 104 bytes, including the terminator.
- `Server.scala` checks the *server* socket against `maxSocketLength` and fails with "socket file
  absolute path too long … define a short SBT_GLOBAL_SERVER_DIR".
- The boot socket, and the client's connect to it through `ipcsocket`'s JNI, have no such check.
  The C library's fortified `memcpy` catches the overrun and kills the process.

**Expected:** the message the server socket already gives, naming `XDG_RUNTIME_DIR` as the setting,
from whichever side sees the path first.

**Related:** #3932 (`SBT_GLOBAL_SERVER_DIR` for long server-socket paths), #6887 / #6907
(`XDG_RUNTIME_DIR` for the boot socket).

### sbtn exits 0 with nothing run when it cannot start its server

**Title:** sbtn reports success and runs nothing when the server fork dies

**Versions:** sbt 2.0.7, Temurin 25.0.4, macOS 26 on Apple silicon.

**Reproducer:** run `sbt -batch compile` (sbtn, the default client) in an environment where the
forked server cannot start. A `sandbox-exec` profile that denies the `java` which the re-invoked
sbt script resolves from `PATH` reproduces the failure deterministically. sbtn prints:

```text
[info] entering thin client - BEEP WHIRR
[info] starting sbt server in the background
[info] use 'sbt shutdown' to shutdown the server
[info]
```

The client then exits 0. Nothing was compiled, nothing more is printed, no server log exists, and
`sbt --jvm-client -batch shutdown` afterwards says no server is running.

**Expected:** a nonzero exit and a message naming the failed server start. `--jvm-client` in the
same environment either completes the command or fails with output. Success with no work is the
one behavior that automation cannot detect.

### No one-shot mode: sbt 2 runs every build through a server

**Title:** Feature: a one-shot mode that runs the build in-process and touches no server

**Versions:** sbt 2.0.7.

**Context:** a wrapper that confines builds (CI sandbox, `sandbox-exec` profile) cannot safely build
a project whose portfile belongs to a developer's live server.

- The thin client attaches to whatever server `project/target/active.json` names. The build then
  runs with *that* server's environment, outside the wrapper's confinement.
- The portfile cannot be relocated:
  - the build directory is always the working directory;
  - `project/target/active.json` is fixed (`NetworkClient.scala`, `CommandExchange.scala`);
  - `--no-server` still requires a server to connect to.
- So the wrapper's only safe options are to refuse the build or to shut the developer's server
  down.

**Request:** a mode that runs the command queue in-process, holds the project exclusively for the
duration, and writes no portfile. `mill --no-daemon` provides this property. Confining wrappers
could then coexist with a developer's live server instead of ending it.

**Related:** #8030, where a one-shot-style `sbt "show scalaVersion"` leaves a hanging server and
surprises users. A true one-shot mode would resolve that issue too.

### sbtn prints JEP 472's restricted-method warning on every run

**Title:** sbtn built with GraalVM 25 warns that `JLineNativeLoader` called `System::load`

**Versions:** sbt 2.1.2 with its `sbtn-universal-apple-darwin` on macOS; also
`sbtn-aarch64-pc-linux` from sbt 2.1.1 on Linux.

**Reproducer:** in a terminal, from any sbt 2 project, run `sbt about`.

**What happens:** sbtn prints this before its own output:

```text
WARNING: A restricted method in java.lang.System has been called
WARNING: java.lang.System::load has been called by org.jline.nativ.JLineNativeLoader in an unnamed module (file:<sbt home>/bin/sbtn-universal-apple-darwin)
WARNING: Use --enable-native-access=ALL-UNNAMED to avoid a warning for callers in this module
WARNING: Restricted methods will be blocked in a future release unless native access is enabled
```

- Run without a terminal, with its output piped, sbtn prints no warning.
- `sbt --jvm-client about` prints no warning. The runner passes `--enable-native-access=ALL-UNNAMED`
  to the JVMs it starts.

**Why:** #10073 builds sbtn with GraalVM for Java 25, and `sbtClientProj`'s `nativeImageOptions`
has no `--enable-native-access`. sbt 2.1.0's `build.sbt` built sbtn with GraalVM for Java 23.

**Expected:** no warning. GraalVM 25 documents `--enable-native-access` as a `native-image` build
option, so adding `--enable-native-access=ALL-UNNAMED` to `nativeImageOptions` should remove the
warning. I have not built sbtn with it.
https://github.com/oracle/graal/blob/release/graal-vm/25.0/docs/reference-manual/native-image/BuildOptions.md

**Related:** #7634, the same warning from sbt's JVM.

## sbt/sbt-assembly

Found when `sbt dist` ran while a launcher ran from the jar that `dist` wrote. This project's `dist`
copies the assembly jar to the jar that you run (`build.sbt`, at `dist`).

### A failed jar write leaves the old jar marked up to date

**Title:** `assembly` saves its cache key before it writes the jar, so after a failed write it
reports the old jar as up to date

**Versions:** sbt-assembly 2.5.0, sbt 2.0.12, Oracle Java 25.0.2 on Windows.

**Reproducer:** in a project with this `build.sbt`, the plugin, and
`src/main/scala/Hello.scala` holding
`@main def hello(): Unit = { println("one"); scala.io.StdIn.readLine() }`:

```scala
scalaVersion := "3.8.4"
assembly / assemblyOutputPath := baseDirectory.value / "out" / "app.jar"
```

1. Run `sbt assembly`.
2. In a second terminal, run `java -jar out\app.jar`, which prints `one` and waits.
3. Change `"one"` to `"two"` in `Hello.scala`, and run `sbt assembly`. It fails.
4. Press Enter in the second terminal, so that the program exits.
5. Run `sbt assembly`, then `java -jar out\app.jar`.

**What happens:** step 5 logs `Assembly jar up to date`, and the jar prints `one`. Every later
`assembly` keeps the old jar until an input changes again or the jar is deleted.

- Step 3 saves `assembly-cacheKey-3.8.4` 1.3s before it finishes writing the new jar, which it
  leaves as `out\zipfstmp<digits>.tmp`.
- Step 3 cannot delete `app.jar`, because the running JVM holds it open without delete sharing.
  sbt's `IO.delete` ignores the failure. The jar file system's own delete then fails the task with
  `java.nio.file.FileSystemException: …\out\app.jar: The process cannot access the file because it
  is being used by another process`, thrown by `Files.delete` in `ZipFileSystem.sync`, under
  `ZipFileSystem.close` and `Assembly.createJar`. The run printed the Japanese text of that message.

**Why:** `AssemblyCache.cachedAssembly` passes `Tracked.inputChanged` a function that has not built
the jar yet. `inputChanged` saves the new key as soon as that function returns, and the build runs
afterwards, when `cacheBlock(inputs)(())` applies the result.

**Expected:** save the cache key only after the jar is written, or delete the saved key when the
build fails. Deleting the leftover temporary jar would also help.

## scalameta/munit

This project prints the clue through the test listener in `build.sbt`.

### A skipped test's `assume` clue is not printed

**Title:** The clue of a failed `assume` is not shown for the skipped test

**Versions:** munit 1.3.6, sbt 2.0.8, Scala 3.9.0 and 3.7.3.

**Reproducer:**

```scala
class BodyTest extends munit.FunSuite:
  test("body assumption")(assume(false, "needs lychee on PATH"))

class FixtureTest extends munit.FunSuite:
  private val directory = FunFixture[String](
    setup = _ => { assume(false, "needs python3 with wcwidth"); "x" },
    teardown = _ => (),
  )
  directory.test("fixture assumption")(_ => ())
```

**What happens:** `sbt test` prints that each test was skipped, but not why:

```text
==> s BodyTest.body assumption skipped 0.001s
==> s FixtureTest.fixture assumption skipped 0.006s
```

A reader cannot tell a skip that belongs to the platform from a missing prerequisite, or learn
which command would run the test.

**Why:** `EventDispatcher.testAssumptionFailure` receives the `Failure` and logs the test's name
and ` skipped`, without the exception's message:
https://github.com/scalameta/munit/blob/v1.3.6/junit-interface/src/main/java/munit/internal/junitinterface/EventDispatcher.java

The exception is not lost. The `ErrorEvent` passed to sbt carries the exception, and an sbt
`TestsListener` that reads `event.detail.throwable` prints the clue in both cases above.

**Expected:** the clue on the skipped test's line, or on a line after it:

```text
==> s BodyTest.body assumption skipped 0.001s: needs lychee on PATH
==> s FixtureTest.fixture assumption skipped 0.006s: needs python3 with wcwidth
```

The test stays skipped and the run's totals do not change.

**Not verified:** reproduced under sbt only, not under Mill, Gradle or Maven.

## containers/libkrun

Found when MicRelayTest, run in a sandbox session, kept FIFOs in the workspace, which on
the macOS podman machine is the `/Users` share. This project keeps the test's FIFOs out of the
workspace, and refuses a session's FIFO in the workspace ("This project's guard until the fix",
below).

### Setting a FIFO's times blocks the macOS virtio-fs server

**Title:** macOS passthrough `setattr` opens the file without `O_NONBLOCK`, so a time change on a
FIFO hangs the whole share

**Versions:** podman 6.1.2 with the libkrun provider (krunkit), macOS on Apple silicon; libkrun's
`main` read on 2026-10-14.

**Reproducer (inferred, not run, since it hangs every process that touches the share):** in the
guest, on a virtio-fs share of a macOS directory:

```sh
mkfifo f && touch f
```

**What happens:** a test that created FIFOs on the share and wrote through one hung the podman
machine, four times out of four:

- every process touching `/Users` blocked unkillably;
- `podman kill` timed out waiting for the container's exit file;
- `podman machine stop` fell back to a hard stop.

The request that blocked the share was not traced. The hypothesis of 2026-10-25 is below, under
"Why mere use triggers it".

**Why:**

- `setattr` changes times on an inode it holds by path with
  `libc::open(c_path, O_SYMLINK | O_CLOEXEC)` and `futimens`
  (`src/devices/src/virtio/fs/macos/passthrough.rs`).
- On macOS, a read-only open of a FIFO waits for a writer. The guest's readers and writers use the
  guest's own pipe, so none of them ever opens the host's FIFO.
- One `fs worker` thread serves each share (`worker.rs`). Every later request on the share waits
  behind the blocked open.

**Expected:** open with `O_NONBLOCK` there, as `grab_unlinked_fd` and the truncate path already
do, or change the times by path (`utimensat` with `AT_SYMLINK_NOFOLLOW`) without opening.

**Why mere use triggers it**: a hypothesis from Linux 7.2's source, read 2026-10-25. The last item
contradicts it, and `TODO.md`, "A FIFO in the workspace hangs the podman machine", has the research.

- A write through a FIFO updates the FIFO's times, which marks the inode dirty (`fs/pipe.c`,
  `fifo_pipe_write`, `file_update_time`).
- The guest's FUSE client flushes the changed times at writeback as a `SETATTR` with
  `FATTR_MTIME` (`fs/fuse/file.c`, `fuse_write_inode`; `fs/fuse/dir.c`, `fuse_flush_times`).
- No process calls `utimensat`, so a FIFO that is merely written through reaches the passthrough's
  `setattr` seconds later.
- Against it: FUSE sets `S_NOCMTIME` on every inode that is not a regular file (`fs/fuse/inode.c`,
  `fuse_iget`), and `file_update_time` then changes no time (`fs/inode.c`; both read in 7.2.5).

**This project's guard until the fix** (`TODO.md`, "A FIFO in the workspace hangs the podman
machine", has the decision):

- The FUSE backend refuses `mknod` of a FIFO and a time change on a FIFO
  (`../ko-agent-fs/fuse/src/fs.rs`).
- The BPF backend's hooks refuse the same two operations, and any open of a FIFO, by the inode's
  type (`../ko-agent-fs/bpf/doc/architecture.md`, "The policy").

## containers/podman

Found when `CacheOverlayLifecycleTest` ran `--cache-overlay` on the macOS podman machine. This
project refuses the option on macOS until the fix (`design.md`, "A cold Coursier cache, and the
host's as an opt-in overlay").

### A macOS podman machine cannot select its virtio-fs permission semantics

**Title:** podman machine (libkrun) shares host folders only with krunkit's default `simplified`
permission semantics, so an `:O` overlay of a host folder shows every lower file as the container
root's

**Versions:** podman 6.1.4 with the libkrun provider (krunkit), macOS on Apple silicon; podman
6.2.0 and `main`, libkrun `main` and krunkit `main` read on 2026-11-18.

**Reproducer (the steps of the failing test; not run in this form):** with a directory `~/lower`
that holds `sub/f`, owned and writable by the macOS user:

```sh
podman run --rm --userns=keep-id:uid=1000,gid=1000 --user 1000:1000 \
    -v "$HOME/lower:/data:O" alpine sh -c 'ls -ln /data /data/sub; echo y > /data/sub/f'
```

**What happens:** `/data` itself is owned by 1000, but `sub` and `f` show as `0 0` with modes 755
and 644, and the write fails with `Permission denied`. A plain `-v "$HOME/lower:/data"` shows the
same entries as 1000.

**Why:**

- krunkit passes `permissionSemantics=simplified` unless told otherwise (krunkit's
  `docs/usage.md`), and libkrun's macOS server then reports every file as owned by the requesting
  guest process (`PermissionSemantics::LinuxSimplified`, `src/devices/src/virtio/fs/mod.rs`).
- The overlay accesses its lower layer with the credentials it stashed at mount time
  (`Documentation/filesystems/overlayfs.rst`, "Permission model"). The OCI runtime mounts it as the
  container's root, so the share reports root as the owner of every lower entry.
- buildah's `pkg/overlay` chowns the upper root to the source's owner, so only the mount point
  belongs to the container user.
- podman builds the device with `VirtioFsNew(sharedDir, mountTag)` (vendored
  `github.com/crc-org/vfkit/pkg/config/virtio.go`), so neither a user nor podman can pick other
  semantics.

**Expected:** let podman machine choose the share's permission semantics, so a host folder keeps one
owner, whichever process asks:

- krunkit's `permissionSemantics=complete`, available from krunkit 1.3.0; or
- libkrun's `LinuxSimplifiedFixedOwner` with the podman machine's user as the owner, once krunkit
  exposes it. libkrun's commit `f816259419` adds it and measures a faster share than `simplified`: a
  63,224-file tree walks in 3.1s instead of 17s, because attributes stay cacheable.

**This project's guard until the fix:** `--cache-overlay` refuses on macOS
(`CacheOverlay.MacRefusal`).

## openai/codex, anthropic-experimental/sandbox-runtime, google-gemini/gemini-cli

This entry is one report for each project's macOS Seatbelt profile. This project's own profile
closes the gap with the rule below (`SeatbeltProfile.ProcessReadRule`; `seatbelt.md`, "Processes").

### A sandboxed command reads other processes' environment through `KERN_PROCARGS2`

**Title:** The macOS Seatbelt profile lets a sandboxed command read the arguments and environment
of processes outside the sandbox

**Versions:** macOS 26 on Apple silicon, Temurin 25.0.4. Profiles as read on 2026-10-04: Codex's
`codex-rs/sandboxing/src/seatbelt_base_policy.sbpl`, sandbox-runtime's
`src/sandbox/macos-sandbox-utils.ts`, Gemini CLI's `packages/cli/src/utils/sandbox-macos-*.sb`.

**Reproducer:** `ProcArgs.java` is `src/probe/ProcArgs.java` of this repository. It calls
`sysctl` with `{CTL_KERN, KERN_PROCARGS2, pid}` and prints variable names, never values.

```sh
KO_AGENT_PROCARGS_PROBE=1 "$JAVA_HOME/bin/java" ProcArgs.java --hold &      # a process outside
printf '%s\n' '(version 1)' '(allow default)' \
    '(deny sysctl-read (sysctl-name-regex #"procargs"))' > procargs.sb
sandbox-exec -f procargs.sb "$JAVA_HOME/bin/java" --enable-native-access=ALL-UNNAMED \
    ProcArgs.java "outside=$!"
```

**What happens:** the sandboxed process reads the other process's environment, though the
profile denies the sysctl by name:

```text
outside (pid 48275): ENVIRONMENT READ arguments=3 variables=39 names=KO_AGENT_PROCARGS_PROBE,…
```

A sandboxed command can read a token in the environment of any process of the same user whose
binary is not Apple's. The kernel omits the environment only for a code-signing restricted target
(xnu, `sysctl_procargsx`). Arguments are readable for every process.

**Why:** the call succeeds while either of two operations is allowed: `sysctl-read` of its name,
`kern.procargs2.<pid>`, or `process-info-pidinfo`.

- `(deny default)` does not cover `process-info*` (Firefox's `SandboxPolicyContent.h`: "These are
  not included in (deny default)"; WebKit's `com.apple.WebProcess.sb.in`: "process-info* defaults
  to allow").
- Each of the three profiles starts from `(deny default)` and allows `sysctl-read` for a list of
  names that leaves out `kern.procargs2`. None of them denies `process-info*`, so the second route
  stays open.
- Codex's and sandbox-runtime's `(allow process-info* (target same-sandbox))` narrows nothing
  without a deny before it.

**Expected:** the rule of agent-safehouse's `profiles/10-system-runtime.sb`. The rule refuses the
read here, and under the rule a JDK still runs, lists processes and reads a child it started:

```scheme
(deny sysctl-read (sysctl-name-regex #"procargs"))
(deny process-info-pidinfo)
(allow process-info-pidinfo (target same-sandbox))
```

**Not verified:** the reproducer ran under `sandbox-exec` with the profile above, not under any
of the three projects' own sandboxes. Run its last command under each sandbox before submitting.
A web search, without GitHub code search, found no public report of the gap for these projects.

## openjdk/jdk

Found when the `--run-on-host` mill rows ran on Mill 1.3.0, whose daemon reads
each launcher's start time (the com-lihaoyi/mill entry below). This project runs Mill 1.2 and later
without a daemon (`run-on-host-internals.md`, "Mill 1.2 and later: no daemon").

### `ProcessHandle.info()` throws on macOS when `KERN_PROCARGS2` returns `EPERM`

**Submitted:** [JDK-8397824](https://bugs.openjdk.org/browse/JDK-8397824)

**Expected:** treat `EPERM` as `EINVAL` and `EIO` are treated, leaving the arguments empty. The
sandboxed command of the bug's reproducer then prints the parent's start time, as the control does.

- The `ProcessHandle.Info` Javadoc says the information "is limited by the operating system
  privileges of the process making the request", and `info()` declares no exception.
- JDK-8276651 added `EIO` for the same reason, in 20, with backports to 17u and 11u. The fix's
  review, openjdk/jdk#9946, reads: "The spec for `ProcessHandle.info()` does not declare any
  exceptions so there is little risk changing the behavior by quietly returning in the case of
  EINVAL or EIO".

## com-lihaoyi/mill

Found with the openjdk/jdk entry above, which is the cause. This report asks Mill to tolerate the
JDK releases that throw. This project handles the issue as the openjdk/jdk entry says.

### The daemon fails every command when it cannot read the launcher's start time

**Title:** `LauncherOutFilesRecordStore` lets `ProcessHandle.info()`'s exception fail the command
when the daemon may not read the launcher's process information

**Versions:** Mill 1.3.0, Temurin 25.0.4, macOS 26.6.2 on Apple silicon. The code is the same in
2.0.0-M2 and `main` (read on 2026-10-19). #6955 added the code, and it is absent from 1.1.10.

**Reproducer:** start the daemon inside a Seatbelt sandbox that refuses reading other processes'
arguments, then run a launcher outside it. `info.sb` is the profile in
[JDK-8397824](https://bugs.openjdk.org/browse/JDK-8397824).

```sh
sandbox-exec -f info.sb ./mill version     # the daemon inherits the sandbox and stays
./mill __.compile                          # the launcher is outside it
```

**What happens:** every command fails with `Mill launcher failed. See out/mill-launcher/log for
details.`, and the daemon reports:

```text
java.lang.RuntimeException: Operation not permitted
    at java.base/java.lang.ProcessHandleImpl$Info.info0(Native Method)
    …
    at mill.internal.LauncherOutFilesRecordStore$.write(LauncherOutFilesRecordStore.scala:25)
    at mill.internal.LauncherOutFilesImpl.writeLauncherRunFile(LauncherOutFilesImpl.scala:55)
    at mill.daemon.MillMain0$.createLauncherResources$1(MillMain0.scala:323)
```

**Why:**

- `processStartMillis` calls `info()` outside any `try`, and the JDK on macOS throws there
  (JDK-8397824).
- `liveProcess` in `readActiveRecord` calls `info()` the same way for a record with a start time.
  A launcher waiting for `out/mill-out-lock` reaches that call while it builds its wait message
  (`SharedOutLockManager.activeOtherProcessPrefix`).
- The record format already allows no start time: `write` stores `null`, and `liveProcess` checks
  such a record only by pid.

**Expected:** treat an exception from `info()` as an unknown start time in both places, as a
record without one already is.

**Not verified:** the reproducer was not run.

- The failure comes from the `--run-on-host` mill rows, where the daemon and each launcher
  run under separate `sandbox-exec` profiles with the rule (2026-10-19).
- A search of Mill's issues found no report (searched for `LauncherOutFilesRecordStore`, `info0`
  and "Operation not permitted", 2026-10-19).
