# TODO — Windows

This file lists the remaining work that only a Windows host has (`design-win.md`), under the
criteria that `TODO.md` states for its own items. The Windows rows of a section that covers every
host stay in `TODO.md`.

## Claude Code's updater under a WSL kernel

- [ ] Remove the block of `ko-sandbox-entrypoint` that exports `DISABLE_AUTOUPDATER` and
  `FORCE_AUTOUPDATE_PLUGINS` under a WSL kernel, and its test in `SandboxEntrypointTest`, once
  Claude Code asks dpkg who owns its binary there
  (https://github.com/anthropics/claude-code/issues/95575). With the block removed, `claude doctor`
  in a session on podman's WSL provider reports `Running: package-manager` and `Package manager:
  deb`. Run the check on the WSL provider: the Hyper-V provider runs no WSL kernel, so the block
  never applies there.

Until then, the block honours a user's update opt-outs only where it reads them: the environment
and the user's, the workspace's and the workspace's local settings files. An opt-out in a source it
does not read leaves `FORCE_AUTOUPDATE_PLUGINS=1` set, which turns plugin updates on against that
opt-out. Decided 2026-12-13: the block accepts these limits rather than parse Claude Code's
arguments.

- Server-managed settings, which the entrypoint cannot fetch.
- A settings file edited after the launch.
- A `--settings` file or JSON on the launch's `claude` command, which the block does not parse, or
  on a `claude` started later from a shell.
