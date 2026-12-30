# TODO — Linux

This file lists the remaining work that concerns only Linux hosts, under the criteria that `TODO.md`
states for its own items. The Linux rows of a section that covers every host stay in `TODO.md`.

## Copies to the primary selection

`ClipboardRelayTest` runs the relay with stand-ins for `xclip` and `wl-copy`, so no test sets a real
primary selection, which a middle click pastes.

- [ ] On a Linux host under `--clipboard=bidirectional`, run `/copy` in Claude Code, then
  middle-click in another window. The click pastes the reply.

## Hook directories named through a bind mount

The guard and the launcher find a second path of a workspace directory in `/proc/self/mountinfo`
(`../ko-agent-fs/policy/doc/git-metadata.md`, "Relocated hook directories"). Their unit tests read
the text of mount tables, so no test makes a real mount.

- [ ] On a Linux host, bind-mount a subdirectory `hooks/` of a workspace elsewhere, set
  `core.hooksPath` to the mount's absolute path, and launch. The launch lists `hooks` as read-only,
  and the session cannot write a file in it.

## Code points that a case-folding directory ignores

A user can set the `+F` attribute on an empty directory of an ext4 filesystem that has the casefold
feature. Lookups there drop every code point with Unicode's `Default_Ignorable_Code_Point` property
before they compare names (Linux v6.18, `Documentation/admin-guide/ext4.rst`;
`include/linux/unicode.h`, `UTF8_NFDICF`; `fs/unicode/utf8-core.c`, `utf8_strncasecmp`). The
workspace policy drops only the code points that HFS+ ignores
(`../ko-agent-fs/policy/src/policy.rs`, `IGNORABLE`). So by the source, a session in such a
directory can create `.gi<U+FE0F>t`, which host git opens as `.git`, and can create a file that the
host opens under a name that a file rule lists.

- [ ] On a Linux host, confirm that through a FUSE backend session: in a workspace under such a
  directory, create `.gi<U+FE0F>t` and `.vs<U+FE0F>code`, then look up `.git` and `.vscode` on the
  host.
- [ ] If the host finds them, drop the property's ranges in every copy of the fold: `policy.rs`,
  `../ko-agent-fs/bpf/policy.bpf.c` and `FileRules.fold`.
  - The BPF backend does not run on native Linux, but `bpf_equivalence.rs` requires both backends to
    give the same answer. Measure what the added branches cost its verifier.
