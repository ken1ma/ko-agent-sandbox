# Limitations

## Permission prompts that remain

### `claude`

Claude Code still prompts for an `rm` or `rmdir` that it resolves to a
[critical path](https://code.claude.com/docs/en/permission-modes#critical-paths), such as
`rm -rf *` in the workspace root (observed with Claude Code 2.1.276). No permission mode or
allow rule in the managed settings removes the prompt.

1. When Claude Code cannot follow a `cd`, as in `cd $_ && rm -rf *`, it resolves a relative target
   against its working directory. The prompt can then name a workspace path that the command would
   not remove.
1. Read the whole command before approving: the `rm` can sit deep in a long script.
1. The image's [AGENTS-SANDBOX.md](../container/ko-agent-sandbox/AGENTS-SANDBOX.md) tells agents
   how to write an `rm -rf`, so that the prompt comes less often and the prompted command stays
   short.

## `agy`'s terminal sandbox and Auto mode

`agy`'s terminal sandbox fails to start in a session, so in Auto mode commands run without it.
Rely on the egress rules to limit where `agy` sends data.

The items below were measured with `agy` 1.4.5 on 2026-10-23, under podman's default seccomp
profile, which `--nesting=user-namespace` keeps. Items 1 to 3 were measured again with `agy` 1.5.3
on 2026-11-10 under the default `--nesting=none`, which refuses the user namespace that `agy`'s
sandbox creates first.

1. Each command `agy` runs in its sandbox fails, at a step that depends on `--nesting`:
   - `none`: the command fails with `fork/exec /usr/local/bin/agy: operation not permitted`, and
     `agy`'s log has no `sbox:` line.
   - `user-namespace`: the command fails with `connecting to sandbox server: ... connection reset
     by peer`, and `agy`'s log names the failing step: `sbox: mount proc: permission denied`.
   - `same-uid`, which unmasks `/proc`: the log names `sbox: sethostname: operation not permitted`.
1. `agy` offers Auto mode anyway, even under `--nesting=none`, which refuses unprivileged user
   namespaces. Google documents that `agy` withholds Auto where the sandbox is unavailable, and
   names hosts and containers that block unprivileged user namespaces
   (https://antigravity.google/docs/cli/modes).
1. With Tool Permission `request-review`, the model reissues each failed command with
   `"BypassSandbox": true`. `agy`'s safety check then decides whether the command runs without a
   prompt.
   - A `readlink` ran without a prompt.
   - For `curl -sS -X POST --data-binary @README.md https://example.com/` the check reached no
     verdict (`autorun: safety gate produced no verdict, asking the user`) and asked.
1. With the image's `always-proceed`, that upload ran without a sandbox attempt or a prompt, and
   the egress proxy refused its connection. The same page documents that `always-proceed` takes
   precedence over Auto mode.
1. `agy -p --mode auto` stays in the default mode and warns `--mode auto is not available for this
   account`. The interactive `agy` of the same account offers Auto. The log line
   `--mode auto is unavailable (rollout flag off)` appears before print mode logs in and loads its
   experiments.

## Chromium under Playwright

Playwright's Chromium runs in a session only without Chromium's own sandbox, and needs shared
libraries that the image lacks. The default egress rules allow its download.

1. Keep Playwright's default launch, which passes `--no-sandbox`. With `chromiumSandbox: true`,
   Chromium exits with `No usable sandbox!`: its sandbox needs a user namespace, which the default
   `--nesting=none` refuses.
1. Unpack the shared libraries that Chromium loads, and point `LD_LIBRARY_PATH` at them only for the
   Playwright command, such as `npx playwright test`. An exported value would let them shadow
   libraries for every later command, which `ko-sandbox-apt-get` avoids for its own wrappers.

   ```sh
   ko-sandbox-apt-get update
   ko-sandbox-apt-get install libnspr4 libnss3 libatk1.0-0 libatk-bridge2.0-0 libxcomposite1 \
       libxdamage1 libxrandr2 libgbm1 libxkbcommon0 libatspi2.0-0
   libs=$HOME/.local/deb/usr/lib/$(uname -m)-linux-gnu
   LD_LIBRARY_PATH=$libs${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH} npx playwright test
   ```

Measured on 2026-10-26 with Playwright 1.64.1 and Chromium 156: `chromium.launch()` started the
headless shell and the full browser, and each rendered a page.

## Pipes as small as 8 KiB

A program that reads a child's output only after the child exits can hang in a session. The child
blocks once it has written more than the pipe holds, and a session's pipe can hold 8 KiB instead
of the kernel's default 64 KiB.

1. In code, read a child's output while the child runs, or send the output to a file, as
   `KoReviewTest.runIn` does. Either change fixes the hang at any pipe size, while the steps below
   only enlarge the pipe.
1. Check in a session with the command below, which prints 8192 while the limit below is reached
   and 65536 otherwise:

       python3 -c "import os, fcntl; print(fcntl.fcntl(os.pipe()[1], fcntl.F_GETPIPE_SZ))"

1. To remove the soft limit until the podman machine restarts, run
   `podman machine ssh -- sudo sysctl fs.pipe-user-pages-soft=0`.
1. Or stop the containers that publish ports while a session needs full-size pipes.

The cause is outside the launcher:

- Linux counts pipe buffers per user across the whole system. Once a user holds more than
  `fs.pipe-user-pages-soft` pages (16384, 64 MiB), each new pipe that user creates gets two pages
  (`fs/pipe.c`, `alloc_pipe_info`).
- Rootless podman maps the container's users to the podman machine's user, so a session's
  processes count as that user. A session holding 32 KiB of pipes got 8 KiB pipes.
- In one measurement (2026-10-18), rootless podman's networking held the 64 MiB: 32 pipes of 1 MiB
  in `pasta` and 30 in `rootlessport`. `rootlessport` runs for containers that publish ports, and
  the launcher publishes none.

## No FIFO in the workspace

On every platform, a session cannot make a FIFO (a named pipe, `mkfifo`) in the workspace, or set
the times of a FIFO the host put there. Under `--workspace=live,bpf`, a session cannot open a FIFO
the host put there either, in any mode. The refusals answer `EPERM`, with one exception: on the
macOS podman machine, the share refuses `mkfifo` under `live,bpf` with `EACCES`, before the policy
runs.

1. Make the FIFO under `/tmp` or another directory of the container's own filesystem, where
   nothing refuses it. A session leaves `TMPDIR` unset, so a tool puts its temporary files under
   `/tmp` without a setting.
1. A tool that insists on a FIFO beside its inputs fails at `mkfifo`, visibly, rather than hanging
   the podman machine.

The reason is a libkrun defect on the macOS podman machine (`upstream-issues.md`, "Setting a FIFO's
times blocks the macOS virtio-fs server"):

- When a FIFO's times on the share reach the host's virtio-fs server, the server blocks the share
  for every session on the podman machine.
- A test that only made FIFOs there and wrote through one hung the machine too, four times out of
  four. The recorded explanation is a hypothesis: the podman machine's kernel flushes the FIFO's
  times itself.

`TODO.md`, "A FIFO in the workspace hangs the podman machine", records the decision, when it ends,
and the research on that hypothesis.

## No extended attributes or ACLs

Under the default `--nesting=none`, the syscalls that set or remove an extended attribute fail
everywhere in a session, `~` included, with `Operation not supported`. Under the other modes they
fail in the workspace: with the same error in a live session, and with `Read-only file system` under
`--workspace=read-only`. An ACL is stored as an extended attribute, so `setfacl` can set only what
the mode bits express: on a writable file, `setfacl -m g::r` changes the mode, and an entry for a
named user fails. `chattr` fails in the workspace, where the share answers `Inappropriate ioctl for
device`.

1. `cp -a`, `rsync -X` and `tar --xattrs` copy the files and drop the attributes, as on a
   filesystem without them.
1. A tool that needs to set an attribute fails at that call. Report the failure, since the rule is
   the launcher's. The workspace's protections need the rule (`SECURITY.md`, "No containers inside
   the sandbox by default", the profile's attribute rule, explains why).

## sbt in a build made during a session

A host sbt can stop at `starting a new server` after the session ran sbt in a build that did not
exist at launch. On Windows it then prints `Could not create lock for
\\.\pipe\sbt-server-<hash>_lock, error 5` and waits.

1. Press Ctrl-C, run `sbt shutdownall` on the host, and run the command again.
1. The next launch gives that build its own `project/target` in the container, and the hang does
   not recur there.

What the launcher does in a `--workspace=live` session:

1. Before the start prompt, it finds each directory holding `build.sbt` or
   `project/build.properties`, shallow ones first. It does not enter `.git`, `.ko-agent-sandbox`,
   `node_modules`, `target`, `src/sbt-test`, a symlink or a junction, and it does not count a
   build's own `project` directory.
1. It skips a build, and names it in a warning, when the build's `project` or `project/target` is
   a symlink or junction, or when the last file rule naming either of them or an ancestor is
   `read-only`.
1. Once you start the session, it creates each build's missing `project` and `project/target` on
   the host, as sbt does at its first run, so that the directory exists for podman to mount over.
   It skips a build that is no longer at the path found, or whose directories became symlinks.
1. Under the BPF backend, it also skips a build whose `project` or `project/target` the workspace
   policy's guard makes read-only, such as a hook directory or a listed symlink's target. The FUSE
   backend finds those paths only when it mounts, after podman creates the container, so under it
   such a build gets an empty `project/target` created on the host and hidden in the session.
   - The guard's resolved set leaves out a `writable` line below a symlink's target, so a build that
     such a line makes writable there is skipped too (`FileRules.readOnlyByGuard`).
1. It mounts an empty volume over that `project/target` in the container. The host keeps its own
   `project/target`, and the volume is removed with the container.
1. On Windows, it leaves out the volumes that would push the `podman` command line past 32,767
   characters, and says how many.

`target/` stays shared. The image moves sbt 2's compiled output out of the workspace, so host and
session builds write their own. A build that names its own output path under `target/` writes the
same files from both sides: run its host and session builds one at a time
([run-on-host-internals.md](run-on-host-internals.md) explains why two servers cannot share
outputs).

Why: sbt's client and server keep the server's address in `<build>/project/target/active.json`,
and no option moves that file (sbt's `NetworkClient.portfile` and `CommandExchange.portfile`).

- The session's sbt cannot reach a host server, so it deletes the file, starts a server of its own
  and writes that server's address there. The host's sbt cannot reach that server either.
- The host's sbt then starts another server and leaves its earlier one running. On Windows the two
  servers' named pipes collide, so the new server never starts, and the client waits for it.
- In the session, sbt compiles the build definition into its own `project/target`, once per
  session.
