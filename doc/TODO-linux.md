# TODO — Linux

This file lists the remaining work that only a Linux host has, under the criteria that `TODO.md`
states for its own items. The Linux rows of a section that covers every host stay in `TODO.md`.

## Copies to the primary selection

`ClipboardRelayTest` runs the relay with stand-ins for `xclip` and `wl-copy`, so no test sets a real
primary selection, which a middle click pastes.

- [ ] On a Linux host under `--clipboard=bidirectional`, run `/copy` in Claude Code, then
  middle-click in another window. The click pastes the reply.
