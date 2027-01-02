# TODO — Windows

This file lists the remaining work that concerns only Windows hosts (`design-win.md`), under the
criteria that `TODO.md` states for its own items. The Windows rows of a section that covers every
host stay in `TODO.md`.

## Claude Code's updater under a WSL kernel

- [ ] Remove the block of `ko-sandbox-entrypoint` that exports `DISABLE_AUTOUPDATER` and
  `FORCE_AUTOUPDATE_PLUGINS` under a WSL kernel, and its test in `SandboxEntrypointTest`, once
  Claude Code asks dpkg which package owns its binary there
  (https://github.com/anthropics/claude-code/issues/95575). With the block removed, `claude doctor`
  in a session on podman's WSL provider reports `Running: package-manager` and `Package manager:
  deb`. Run the check on the WSL provider: the Hyper-V provider runs no WSL kernel, so the block
  never applies there.

Until then, the block honours a user's update opt-outs only in the sources that it reads: the
environment and the user's, the workspace's and the workspace's local settings files. An opt-out in
another source leaves `FORCE_AUTOUPDATE_PLUGINS=1` set, which turns plugin updates on despite that
opt-out. Decided 2026-12-13: the block accepts these limits rather than parse Claude Code's
arguments.

- Server-managed settings, which the entrypoint cannot fetch.
- A settings file edited after the launch.
- A `--settings` file or JSON on the launch's `claude` command, which the block does not parse, or
  on a `claude` started later from a shell.

## Hook directories that the host's git names

The launcher asks the host's git where each repository keeps its hooks
(`../src/main/scala/HostGitConfig.scala`). `HostGitConfigTest` has run on no Windows host.

- [ ] On a Windows host, run `HostGitConfigTest` with Git for Windows, and fix what fails. The
  tests that need a symlink or a shell script are skipped there.
- [ ] Set `core.hooksPath` to the absolute path of a directory in the workspace, in the user's own
  `.gitconfig`, and launch. The launch lists the directory as read-only, and the session cannot
  write a file in it.

## Deferred — WSL containers (`wslc.exe`) in podman's place

The user intends to move from podman's WSL provider to WSL containers, generally available since
2026-09-29
(https://blogs.windows.com/windowsdeveloper/2026/09/29/wsl-containers-now-generally-available/).

- [ ] Evaluate the move once `wslc create` takes every option that a boundary depends on. At commit
  99a6660 of microsoft/WSL (2026-12-18), `wslc network create` takes `--internal`, and `wslc create`
  takes `--network`, `--cap-drop` and `--memory`, but none of these
  (https://github.com/microsoft/WSL/blob/99a666031543363a9147557cf961933567b3cf65/src/windows/wslc/commands/ContainerCreateCommand.cpp):
  - `--security-opt`, for the seccomp profile and `no-new-privileges`
    (https://github.com/microsoft/WSL/issues/41503);
  - `--read-only`, for the root filesystem;
  - `--cgroup-parent`, which places a session below the cgroup that the BPF policy is attached to;
  - `--pids-limit`.

  Then measure:
  - whether the launcher can run commands as root in the virtual machine that runs the containers,
    as the backends' installation needs. `wslc session shell` and `wslc session run` are the
    candidates;
  - which kernel that machine runs, and whether the BPF policy loads there. A comment on issue 41503
    reports WSL's own kernel, 6.18.58.1;
  - how a container mounts a Windows folder. The same commit does this over virtiofs or 9p
    (`src/windows/wslcsession/WSLCVirtualMachine.cpp`). On Windows, the policy suite has measured
    only the 9p share of a WSL distribution.
