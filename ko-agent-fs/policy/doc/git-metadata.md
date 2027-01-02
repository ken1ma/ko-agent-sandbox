# Git metadata that must be immutable through `ko-agent-fs`

This document answers one question: *which Git administrative state must be immutable, so that a
sandbox cannot make a later host `git` command run sandbox-controlled code, or open a path the
sandbox chose?*

- The policy code implements this document, and that code is the whole git half of the workspace
  policy.
- The scope is narrow on purpose. The workspace policy does not protect repository integrity,
  correctness, or the agent from itself. It defends exactly the property below.
- One rule in `policy.rs` comes from elsewhere: `.ko-agent-sandbox` cannot be created or written
  either.
  - It is the launcher's own boundary configuration. It is protected for the reason `SECURITY.md`
    ("A workspace loosening its own confinement") gives, not for anything about git.
  - It shares this document's name rule, because the launcher resolves that name on the same
    case-folding backing.


## The property

> Through the host-shared workspace mount, the sandbox can never create or alter repository
> state that causes a subsequent host-side `git` command to run a program the sandbox chose, or
> to open an object directory at a path the sandbox chose.

This is the property without `git-write`. `git-write` leaves two known routes open: a planted object
and a replacement ref ("What a session could make host git run", below).

"Host-side" matters. The danger is not code running in the sandbox: the container is the boundary
for that. The danger is code that the *host user's* `git` runs later, outside the sandbox, against
the shared workspace: a `git status`, `git commit` or `git checkout` in their editor or terminal.


## How a repository makes `git` run a program or open a path

Every vector below is state the repository controls, which some `git` command turns into running
a process, or, in group 4, into opening a path. The vectors fall into four groups.

"What a session could make host git run", below, lists attacks that combine them.

### 1. Hooks — executed directly

`git` runs an executable from the hook directory on many ordinary operations:

- `pre-commit` and `post-commit` on `git commit`;
- `post-checkout` on `git checkout`/`switch`;
- `post-merge` on merge, `pre-push` on push, `post-rewrite` on rebase, and more.

The hook directory is `$GIT_DIR/hooks` by default. No configuration is needed for a hook to run:
an executable with the right name is enough.

This document calls the directory that `$GIT_DIR` names the gitdir.

`git init` and `git clone` copy the hooks and the `config` of a template directory into the
repository that they make, and `git clone` then runs the copied `post-checkout`. The user's
`init.templateDir` or `GIT_TEMPLATE_DIR` names that directory.

**Vector:** write or replace any file under a gitdir's `hooks/`, or in a template directory.

Hooks are not the only files whose *content* git executes. The rebase and cherry-pick **todo**
files (`rebase-merge/git-rebase-todo`, `rebase-apply/`, `sequencer/todo`) can contain
`exec <command>` lines. A later host `git rebase --continue` or `cherry-pick --continue` runs them.

- This is the same class as a hook. It is easy to miss, because git writes these paths during
  ordinary operation.
- Watching what git writes suggests "operational, keep writable". The execution question, "can a
  write here make host git execute?", says "frozen". The workspace policy protects them against
  modification.

**Vector:** write a `rebase-merge`, `rebase-apply` or `sequencer` todo that the host later
continues.

### 2. Configuration — names a command `git` then runs

Many config keys hold a command line that `git` executes. The ambient ones carry the highest risk:
everyday read commands trigger them, with no special subcommand.

- `core.fsmonitor`: run by `git status`, `git add`, and anything that scans the worktree.
- `core.hooksPath`: redirects *all* hooks to any directory, including one inside the writable
  worktree. This is why protecting `hooks/` alone is not enough.
- `core.pager` and `pager.<cmd>`: run by `git log`, `git diff`, `git show`.
- `filter.<d>.clean|smudge|process`: run on add or checkout of paths that `.gitattributes` routes to
  driver `<d>`.
- `diff.external`, `diff.<d>.command`, `diff.<d>.textconv`, `merge.<d>.driver`: run on diff or
  merge of matching paths.
- `core.sshCommand`, `credential.helper`, `remote.<r>.uploadpack|receivepack`, `core.gitProxy`: run
  on network operations.
- `core.editor`, `sequence.editor`, `mergetool.<t>.cmd`, `difftool.<t>.cmd`, `gpg.program`,
  `alias.<x> = !cmd`: run on interactive or explicitly invoked commands.

The exact list changes across `git` releases, and that is the point: **listing dangerous keys is a
losing game.** All of them share one *home*: git reads them only from its configuration files. In a
repository, these are:

- `$GIT_DIR/config`
- `$GIT_DIR/config.worktree` (when `extensions.worktreeConfig` is set)
- any file pulled in by `include.path` or `includeIf.*.path` from one of the above

`include.path` is why protecting the config files, not the keys, closes the set:

- An attacker cannot add a new command key without writing a protected config file, or adding an
  `include.path` to one, which is itself a write to a protected config file.
- With the config files protected, every command key above is out of reach, present and future.
- The guard makes a worktree file that a host-chosen command names read-only, in the common forms of
  a command. What the command runs otherwise stays writable (`../../../SECURITY.md`, "The host's git
  executing what the sandbox wrote").

`.gitattributes` and `.gitmodules` stay writable worktree data:

- They can only *activate* a driver that a protected config file already defines, that is, one the
  host chose. They cannot define the command.
- `.gitmodules` also cannot supply `submodule.<name>.update = !cmd`. Since the CVE-2017-1000117
  family, `git` refuses the `!command` form from `.gitmodules`. The design rests on this
  assumption ("Premises", P4).

### 3. Indirection — moves the gitdir itself

A worktree's `.git` need not be a directory. A **file** `.git` containing `gitdir: <path>`, which
this document calls a pointer file and git calls a "gitfile" (gitrepository-layout), points `git`
at the real gitdir elsewhere. Related redirections change where `git` looks for `config` and
`hooks`: `.git/commondir`, the `gitdir` file inside `.git/worktrees/<name>/`, and
`$GIT_COMMON_DIR`.

**Vector, two halves:**

- *Creation*: a new `.git`, directory or file, anywhere in the tree makes host `git` discover a
  repository the sandbox fully controls.
  - The sandbox can fill that gitdir's `config` and `hooks` at leisure. To the workspace policy
    they are ordinary files until a `.git` entry names them.
- *Rewriting*: editing an existing `.git` pointer file points a real repository's Git metadata at
  a directory the sandbox owns.

Both halves must be closed. Blocking creation alone leaves the pointer rewrite open. Blocking the
rewrite alone leaves the planting of a fresh repository open.

### 4. Alternates — opens a path the sandbox names

`objects/info/alternates` lists more object directories, at any path, and host `git` opens each
one when it looks up objects. Nothing runs. But the path can name a network location, such as a
Windows UNC path, which the host opens outside the egress proxy.

- Inside the operational `objects/**`, only `objects/info` lists the entries it allows.
  - A directory holding an `alternates` could be written elsewhere and moved into place.
  - So `objects` and `objects/info` are created only by `mkdir`, and never renamed or unlinked.
- A symlink the host made at either directory, or at an alternates file, would lead the protected
  name to a name the sandbox writes. The launch-time guard checks each repository that it knows
  (`guard.rs`, `check_object_store`):
  - in a gitdir whose object store the sandbox can write, it refuses such a link when the link leads
    into the workspace;
  - in any other gitdir, it serves the workspace entry the link leads to read-only. That is a gitdir
    outside the workspace, one that is read-only as a whole, and without `git-write` every gitdir.
- `objects/info/http-alternates` names object stores by URL, for a client fetching the repository
  over dumb HTTP. Git never writes it, so protecting it costs nothing.

**Vector:** write `objects/info/alternates`, or move a directory holding one onto `objects/info` or
`objects`.


## The immutable set

From the four groups, this state must be immutable to the sandbox, also with `git-write`. Without
`git-write`, everything in a gitdir is.

1. **Any new entry named `.git`**: a directory *or* a file, at any depth (name rule below). The BPF
   backend allows only the directory, and keeps it from gaining a `HEAD`
   (`../../../doc/bpf-lsm-cgroup.md`, "Directories").
2. **Any existing `.git` pointer file**: the `gitdir:` indirection, immutable so it cannot be
   pointed elsewhere.
3. **Within any gitdir**, the protected entries:
   - `config`, `config.worktree`;
   - `hooks/**`;
   - `commondir` and `gitdir`: the redirections of group 3 above, which change where `config` and
     `hooks` are resolved from;
   - `objects/info/**`, except what git writes there for itself (`commit-graph`,
     `commit-graphs/**`, `packs`). This covers `alternates` and `http-alternates` (group 4).
     `objects` and `objects/info` themselves are created only by `mkdir`, and never renamed or
     unlinked;
   - every other entry the classifier's allowlist does not name, among them the rebase and
     sequencer state (group 1) and `rr-cache`;
   - `modules/**`, which holds the gitdirs of submodules, with `git-write` too ("A submodule is
     read-only with `git-write` too", below);
   - by recursion, the same classes inside a linked worktree's gitdir, `worktrees/<name>/**`. Its
     `config.worktree`, `commondir` and `gitdir` are immutable, while `git-write` makes its
     operational state writable.
4. **A hook directory the host relocated into the worktree**: read-only as a root, with the
   components its chain passes through immovable ("Relocated hook directories", below).
5. **A file or symlink named `HEAD` outside a `.git`**: the sandbox can remove one, but not make or
   write one ("Nested and bare repositories", below).
6. **A bare repository that the launch finds**: read-only as a whole (the same section).
7. **A configuration file in the workspace that host git reads, or would read**, through an
   `include` or an `includeIf`, or because the user's own configuration file, such as
   `~/.gitconfig`, is a symlink to it: read-only, whether or not it exists, with the components its
   chain passes through immovable ("Relocated hook directories", below).
8. **A template directory in the workspace that the user's configuration or environment names**, and
   what a link in it or in its `hooks/` leads to: as in 7.
9. **A file in the workspace that a command in a setting or a variable names** ("Relocated hook
   directories", below): as in 7.

Everything else stays writable (see the classifier), except what the file rules list
(`../../../doc/file-rules.md`).


## The classifier: writable vs immutable *inside* a gitdir

By default, all of `.git/` is read-only. With `git-write`, `git` must write its operational state
for `commit`, `checkout`, `fetch` and `merge` to work at all: `index`, `HEAD` and the other `*_HEAD`
refs, `refs/**`, `logs/**`, `objects/**`, `packed-refs`, `COMMIT_EDITMSG`, `MERGE_MSG`, and so on.
`rebase` is the deliberate exception: its state is protected (see group 1 and the blocked
operations).

So with `git-write`, the workspace policy must keep a gitdir's operational state writable and
protect the other entries. There are two ways to draw that line, and they fail in opposite
directions:

- **Denylist**: deny the known protected paths (`config*`, `hooks/**`, `commondir`) and allow the
  rest.
  - A future `git` that adds a new command-executing file under `$GIT_DIR` leaves it **open** until
    we notice. This fails open as `git` evolves.
- **Allowlist**: allow the known operational paths (`objects/**`, `refs/**`, `logs/**`, `index`,
  `*_HEAD`, `packed-refs`, the `*_MSG`/`*_EDITMSG` scratch files, `FETCH_HEAD`, `shallow`, …) and
  deny everything else under the gitdir.
  - A future operational file we forgot **breaks a git command** until we add it. A new
    command-executing file is denied by default.
  - This fails closed as `git` evolves, at the cost of breaking legitimate operations we failed to
    list.

**Decided: the allowlist**, matching the rule that security configuration must fail closed.

- A forgotten operational file breaks a git command, and the integration suite catches it.
- A new command-executing file is denied by default.
- The operational set is listed by the **execution question**: "can a write here make host git
  execute, or open a path the sandbox chose?" It is *not* listed by "does git write here".
  Watching real git ("Premises", below) checks only that legitimate git is not frozen *too much*.
  It never shows what is safe to allow.
  - The question is asked of every host git a user may run, not only of the image's version.
  - The bisect state is the one answer that depends on that version. From git 2.34 it is data
    (`classify_within_gitdir`). Through 2.33, `git bisect` is a shell script that `eval`s
    `BISECT_NAMES`.
  - The bisect state is writable, and the launcher warns on a host git older than 2.34.
- Where the two questions disagree (`rebase-merge`, `rebase-apply`, `sequencer`), security wins.
  The affected commands are listed under the blocked operations below.


## The name rule

`.git` is matched as a **conservative superset**, on every platform:

- The backing store may be a case-insensitive host filesystem (macOS APFS, Windows NTFS) reached
  through the podman machine.
- Host `git` there resolves `lstat(".git")` to an entry the sandbox created as `.GIT`. Matching
  exact bytes is therefore a real bypass on the platforms this project targets.

Creation is denied for any basename that equals `.git` after all of these steps:

- dropping invisible and ignorable code points (U+00AD, U+200B–U+200F, U+202A–U+202E, U+2060,
  U+206A–U+206F, U+FEFF):
  - a filesystem that ignores these when comparing resolves `.gi<U+200C>t` to `.git` (the HFS+
    half of CVE-2014-9390);
  - the list holds every code point git's `next_hfs_char` (utf8.c) skips;
- folding the Turkish i-family (U+0130, U+0131) to `i`: some Windows upcase tables map the dotless
  and the dotted i to `I`;
- folding the letters that APFS resolves to one or more ASCII letters
  (`../../fuse/doc/verification-log.md`, "Measured: letters APFS resolves to ASCII letters"):
  - U+212A KELVIN SIGN to `k` and U+017F LATIN SMALL LETTER LONG S to `s`. `.git` has neither
    letter. `.ko-agent-sandbox`, matched through the same fold (`policy::is_sandbox_config_name`),
    has both;
  - the two sharp s, U+00DF and U+1E9E, to `ss`, and the ligatures U+FB00 to U+FB06 to their two or
    three letters. Neither guarded name has those sequences. The file rules, matched through the
    same fold, do: `.lfscon<U+FB01>g` is `.lfsconfig`;
- ASCII case folding;
- stripping trailing `.` and space characters, which Win32 ignores.

How the rule is applied:

- To the raw filename **bytes** (`OsStr`), never a lossy `String`. Linux names are byte sequences,
  and a non-UTF-8 name must not panic, bypass the rule, or normalize into a surprise.
- The cost: no one can create a file named `.GIT` or `.gi<U+200C>t`, which nothing needs.

**A superset, not the exact set of folds**, because the exact set cannot be known in advance:

- NTFS folds through a `$UpCase` table that each volume has.
- Unicode normalization needs no library. In Unicode 16, the one code point that normalizes to an
  ASCII letter is U+212A, to `K`, and the fold above names it.
- Both are settled decisions, in `../../fuse/doc/TODO.md`'s Non-TODOs, based on the research
  `security-research.md` records.

A rule over spellings covers the names a filesystem folds to `.git`. It does not cover a second
name the filesystem gives an existing `.git`: an NTFS 8.3 short name, or a hard link to a pointer
file.

- The FUSE backend recognizes those by the backing object (`security-research.md`, "Windows 8.3
  short names").
- The BPF backend records the identities of the guarded objects at launch, and judges any name of
  them as the object. Its design states what remains open (`../../bpf/doc/architecture.md`, "The
  policy", the second-name rule).

**The empirical test.** Reasoning narrows the list of candidates; only the real filesystem settles
it.

- On each supported backing, create every candidate name through the mount, and assert that host
  `lstat("<dir>/.git")` finds nothing.
- `../../fuse/doc/TODO.md` ("Platform verification") has the corpus, the procedure and the pass
  criterion.
- `../../fuse/doc/verification-log.md` records each run with its OS and filesystem versions, since
  a fold table is specific to both.
- On a backing without a run there, this rule's coverage is an assumption.
  `../../fuse/doc/TODO.md` lists which backings those are.


## Positional, not string-based

Whether an inode is protected depends on its position relative to the **nearest enclosing gitdir
root**. The fd-relative walk resolves that position; matching an absolute path string does not.

- `hooks/` is protected because it is `<gitdir>/hooks`. The same rule applies again at each linked
  worktree's gitdir (`worktrees/<n>/`).
- Rebuilding a path and then testing the string is exactly what the TOCTOU, `..` and symlink
  attacks exploit, which `../../fuse/doc/architecture.md` ("Inode model") rules out. The classifier
  uses the resolver's position state instead.

Position is derived from names. Nothing in a path below `modules/` tells which directory there is a
gitdir ("Premises", P1), and the policy need not know, since all of `modules/` is protected.


## Operations that make these mutations

The immutable set must hold against *every* way to change a target, not just `write()`. For a
protected path or a protected destination:

`create` / `O_CREAT`, `open` for write, `write`/`pwrite`, `truncate`/`ftruncate`, `open O_TRUNC`,
`setattr` (size, mode, owner, times), `unlink`, `rmdir`, `rename` (source *and* destination),
`renameat2` including `RENAME_EXCHANGE`, `link`, `symlink`, `mknod`, `setxattr`, `removexattr`.

The last two are the exception. They are listed anyway, because this list is the requirement, not
the implementation:

- `setxattr` and `removexattr` are not implemented, so nothing reaches the backing store through
  them, and no policy has to run (`fs.rs`'s mutation-coverage note says what a caller sees).
- `policy::Mutation` deliberately has no xattr variant until that changes
  (`../../fuse/doc/TODO.md`, "Non-TODOs"). Whoever implements them adds the variants and their
  policy checks in the same change.

Rename and exchange act on two sides:

- `rename evil → <gitdir>/hooks/pre-commit` violates the destination side, even though `evil` is
  unprotected.
- `RENAME_EXCHANGE` changes both operands.
- The name match on the creation side and the protection of the destination must both apply.

`link` is the subtle case, and it is checked twice:

- A hard link shares an **inode**, so it bypasses classification by path.
  - `link <gitdir>/hooks/pre-commit → src/alias` gives the frozen inode a second, *writable* name.
  - A write through `src/alias` then changes the hook.
- So `link` is refused on the destination side (a link named into a protected tree) **and on the
  source side** (giving a protected inode a name outside, `authorize(source, Link)`).
- The source-side decision is about the node. So the link is made from the descriptor the resolver
  compared with the node's object, never from the node's name, which can lead elsewhere by then
  (`fs.rs`, `link`).
- Symlinks need no such rule.
  - They redirect by *path*, and the resolver's own walk classifies the target path again. So a
    symlink into `hooks/` is caught when the resolved target is opened for write.
  - The file rules refuse a symlink whose target names a `.git` entry, for their own reason
    (`../../../doc/file-rules.md`).

What remains open: a hard link the *host* already created between a protected inode and a
worktree path. A write to the worktree path then reaches the frozen inode.

- Detecting that would need every write to prove its inode is not also reachable under a gitdir.
  That is not feasible per write.
- It is out of scope as setup the host created. The host is trusted, and Git's default layout
  creates no hard link between a hook and a worktree path. The workspace policy closes only aliasing
  the *sandbox* creates.


## Relocated hook directories — served read-only

Everything above assumes hooks are where git puts them: `$GIT_DIR/hooks`. A host can move them into
the **worktree** in two ways:

- `.git/hooks` is a symlink to a worktree directory (`../shared-hooks`), a pattern for keeping
  hooks under version control;
- `core.hooksPath` in the host's config already names a worktree directory (`./githooks`). husky
  sets `.husky/_` in every repository it installs into.

In both cases, the files host `git` executes are stored at an ordinary worktree path. The `.git`
name rule classifies that path as ordinary workspace data.

- **So the guard resolves each such directory before the mount** (`guard::resolve`). The workspace
  policy then serves it as a read-only root.
  - Every ordinary component its chain passes through is immovable: the sandbox cannot rename or
    replace it.
  - This is a `read-only-path` line of the resolved file rules (`../../../doc/file-rules.md`).
- The mounted suite's `relocated_hooks_are_served_read_only` checks that the served directory
  refuses writes at its own name.
- A chain through a gitdir's writable state (`.git/objects/...`) refuses the mount. Git rewrites
  that state, so it cannot be a read-only root.
- A hook directory that is the workspace root itself (`core.hooksPath = .`) refuses the mount too.
  Its hooks are top-level files, and only making the whole tree read-only could protect them.

The rules for single operations guarantee something narrower, worth stating exactly: the sandbox
cannot *point hook resolution elsewhere*.

- `.git/config` is frozen, so the sandbox cannot add or change `core.hooksPath`.
- The `.git/hooks` symlink node is protected, so the sandbox cannot delete or replace it.
- They cannot cover a target the **host** already points hooks at. The read-only root is for that.
- Blocking the write *through* `.git/hooks/` would protect nothing. The same bytes are reachable
  under the target's own ordinary name (`shared-hooks/pre-commit`), so a rule about the symlink path
  closes nothing. Any real fix has to protect the *target*.

**Why resolving rather than refusing.**

- Resolving costs two things, and both come anyway:
  - a scan of the git config, which a refusal needs too;
  - a second protected root in the audited core, which the file rules bring anyway. A path the
    guard finds is one more anchored line of the same kind (`policy.rs`, `RuleLine`).
- Refusing would leave every husky repository without a writable session.
- The host can invalidate the snapshot the root rests on mid-session, just as it could a refusal's
  check. The window is recorded below.

**The binding rule.** Relocated hooks are one case of a class that the guard closes entirely: Git
configuration, hooks and redirection files must not be reachable through a workspace path the policy
classifies as writable.

- The guard resolves every source, component by component:
  - the gitdir a `.git` pointer names;
  - its `commondir` and the common config behind it;
  - `config` and `config.worktree`;
  - each `hooksPath` value, from every directory git runs hooks in: the worktree for most hooks,
    also one that `core.worktree` names, `$GIT_DIR` for the receive side, and the common gitdir, to
    be safe. A relative value means a different directory to each;
  - the hook directory and every entry in it;
  - each configuration file and template directory that the launcher reports
    (`HostGitConfig.scala`).
- On a Windows host, the guard reads a path as Git for Windows does (`guard.rs`, `host_path`):
  - a drive path, `C:/...`, at the drive's directory in the podman machine, `/mnt/c/...`;
  - a backslash in a pointer or `commondir` as `/`;
  - `..` applied to the text before any lookup, as Windows applies it.
  - It refuses a path it cannot place there, such as `C:hooks` or one rooted without a drive.
  - A symlink's target needs no such reading. The WSL share reports an NTFS symlink's or a
    junction's absolute target as `/mnt/c/...`, and a relative one with `/` (measured on
    2026-12-19; the share's mount options include `symlinkroot=/mnt/`).
- A chain is inside the workspace from the first directory with the root's identity, however the
  value spells it. A case-insensitive host filesystem (APFS, NTFS) resolves another case of the
  root's path to the root itself. A `..` out of that directory leads to the parent of the spelling
  the walk took, as the kernel leads out of a bind mount.
  - On Linux, a bind mount can also show a directory below the root elsewhere, or show in the
    workspace a directory from outside, which keeps its own path there. Neither has the root's
    identity. The guard finds both in `/proc/self/mountinfo` (`guard.rs`, `second_mounts`), and
    judges a chain through one as a chain in the workspace.
  - It refuses a chain through a directory that has several paths in the workspace, and a workspace
    that a mount shows again below itself. What is read-only at one path would be writable at
    another.
- A `..` out of a workspace directory that does not exist refuses. Git finds nothing there until a
  session makes the directory, and then reads what the rest of the path names.
- Every component inside the workspace that a chain passes through must classify as `Protected`,
  or the chain must have left the workspace for good.
  - A hook directory's chain may instead pass through ordinary data. That data then becomes a
    read-only root or an immovable component (above).
- The rule covers components, not only symlink nodes.
  - An operational *directory* on a chain is a future slot for a symlink: the sandbox can rename it
    away and plant a symlink in its place.
  - A chain that leaves the workspace falls under the rule again if a link points back in.
- `canonicalize` cannot express this: it returns the endpoint and erases the chain. So the walk is
  explicit, with a bound on symlink hops.
- It judges a component in git state by the loosest spelling a backing might equate with the
  chain's (`policy.rs`, `loosest_spelling`). On a case-insensitive backing, `.git/OBJECTS/pack` is
  the file the sandbox writes as `.git/objects/pack`.
  - Outside git state, a name that is ordinary data as spelled but reads as `.git` or
    `.ko-agent-sandbox` in ASCII refuses (`policy.rs`, `ascii_reading`). A backing that ignores
    U+FE0F resolves `.gi<U+FE0F>t` to `.git`.
- A component inside the workspace spelled like an NTFS 8.3 short name refuses, as a symlink target
  spelled so does (`fs.rs`, `allow_symlink_target`). The drive mount resolves the name to whichever
  entry holds it when the host reads the path, so no entry the guard finds shows where the host's
  read leads.
- A component that may be git state more than 64 components deep refuses (`guard.rs`,
  `MAX_GIT_STATE_DEPTH`). The BPF backend's walk denies a write there too.
- Whether an entry exists cannot weaken the answer: a missing operational name is one the sandbox
  can create.
  - Only NotFound means absent, and a file where the guard lists a directory, since git finds no
    hook or submodule gitdir there. An unreadable step refuses the mount, and so does a config that
    the guard scans and that is not UTF-8.
  - Absent in the guard's view means absent on the host only where the guard sees the host's
    objects. So a step outside them refuses too (below).

The rule also makes the launch-time snapshot last:

- A snapshot is sound only over paths its subject cannot change.
- Every allowed chain is made of `Protected`, read-only or immovable components, which the sandbox
  can neither write nor rename. The exception is the directories above a nested repository's
  worktree, which stay movable:
  - moved with one of them, the worktree's `.git` and what it names in the worktree move together;
  - a pointer that leads elsewhere after the move finds no gitdir there that a session made, since a
    session cannot make a `HEAD` (`guard.rs`, `record_for` and `nested_gitdir`).
- Only the host can invalidate the snapshot. That is the window recorded below.

The same recognition covers the layout with no `.git` name at all:

- A workspace root with a valid `HEAD` is refused. Ascending discovery would adopt it as a bare
  repository, and its config and hooks have ordinary writable names.
  - Every form that git accepts needs a valid `HEAD` (`../../doc/git.md`, "What git accepts as a
    gitdir"). The rest is `objects/` and `refs/`, which a session can make. So a root that lacks
    them is refused too (`guard.rs`, `check_bare_root`).
  - Git passes over a `.git/` directory that it does not accept. Whether git accepts one depends on
    what the host's user may search, which the guard cannot tell through a share. So a `.git` never
    excuses a bare layout.

The read-only root is added only when the hook directory resolves **inside** the workspace.

- Hooks kept outside it cannot be reached through the mount (`RESOLVE_IN_ROOT` clamps the
  resolution). There is nothing to protect, and those repositories are served normally.
- That holds where the guard sees the host's own objects: all of them on native Linux, and through
  a podman machine only the directories the machine shares.
- A chain leaving those directories refuses the mount, since the host could follow it back into the
  workspace without the backend seeing it.

The launcher asks the host's git for each repository's `core.hooksPath`, `init.templateDir` and
`core.worktree` (`HostGitConfig.scala`), and the guard judges the answer:

- Only the host has the user's own Git configuration, the files that an `include` names and the home
  directory that a `~` stands for.
- Git's answer leaves out an `includeIf` whose condition does not hold. A switch to another branch
  can make `onbranch:` hold during the session, so the launcher reads the files of all conditions.
- With a `core.fsmonitor` set, `git config` did not run it (git 2.47.3, 2026-12-30).
- A file that an `include` or `includeIf` names is as dangerous as `.git/config`: it can set any
  key. So the guard makes it, and the way to it, read-only in the workspace, whether or not it
  exists. The same holds for the files that git reads by a fixed name, such as a `~/.gitconfig` that
  links into the workspace (`HostGitConfig.scala`, `userFiles`).
- For each repository, the launcher reports each symlink in the gitdir that leads into the
  workspace, whatever its name, and the guard makes the target read-only. The target need not exist,
  since a session could make it.
  - The search leaves out the directories that hold only references, logs, objects or another
    program's data (`HostGitConfig.scala`, `linksIn`).
  - A link that leads out of the workspace, or stays in the same `.git/`, adds nothing.
- `extensions.refStorage` (git 2.54) and `extensions.objectStorage` (git 2.98) can hold a path, as
  `<format>://<path>`. The launcher reports one in the workspace, and the guard makes it read-only.
- The launcher reports each file in the workspace that a command in a setting runs, such as
  `hook.<name>.command`, `core.fsmonitor` or a filter, or in a variable such as `GIT_EDITOR`
  (`GitCommand.scala`; `HostGitConfig.scala`, `commandFiles`). The guard makes it read-only.
  - It reads two forms of a command: a path (`./ci/lint.sh`), and an interpreter with a script
    (`node ci/lint.js`). Git 2.47.3 and 2.98.0 start hooks, filters, `textconv`, `diff.external` and
    `core.fsmonitor` at the top of the worktree, also when git runs in a subdirectory.
  - A symlink through which the command leads to a program outside the workspace is read-only
    itself, such as `.venv/bin/python` (`guard.rs`, `protect_link`). The launcher finds it, since
    the guard can be unable to see the program.
  - A word after an option can be the option's value, as in `node -r ./setup.js x.js`. So each such
    word that can be a file counts, up to the script.
  - In a setting that is known to hold a command, a missing file counts too, if its word has a `/`
    or a `.`. A session can make a script whose name has neither, such as `build` in `sh build`.
  - In any other setting, only an executable file and an interpreter's script count, if they exist.
    So a command setting that a later git adds is covered where its script exists.
- The guard judges a template directory, and the `hooks/` in it, as it judges a hook directory. Git
  copies a link in a template as it is (setup.c, `copy_templates_1`), so a hook that is a link into
  the workspace runs from there.
- The launcher reads the `config` of a template, wherever the template is, and the `config.worktree`
  of each linked worktree, which can be outside the workspace, as it reads an included file. It
  leaves out a relative hook directory there: it belongs to the repository made from the template,
  whose own `config` names it too, or to that worktree.
- The guard refuses the launch if a configuration file exists, included or read by a fixed name,
  that did not exist when the launcher asked git: another session may have made it, and the answer
  lacks its settings.
- If git fails to read a repository's configuration, the launcher refuses to start and names each
  affected repository. Git on the host usually fails there too. It still works if only an
  `includeIf` whose condition does not hold names the broken file.
  - A directory whose `.git` file names no gitdir is no repository. Examples are a stale pointer and
    a test's fixture. The launcher does not ask git there, and the launch goes on.
  - If git cannot name the files that it reads by a fixed name, as with a broken `~/.gitconfig`, the
    refusal has git's message and names no repository.
- The launcher omits an absolute hook or template directory when neither the directory's path, nor a
  symlink in it, nor on Linux a mount of one of its entries leads through the workspace. It omits a
  configuration file by the same rule. The guard would refuse a path outside the podman
  machine's shares, such as that of Homebrew's system configuration.
- On 2026-12-30, one `git config` took 15 ms on a Mac and 1 ms on Linux. 500 of them, eight at a
  time, took 107 ms on Linux. The search for symlinks took 18 ms there for 500 new repositories.

### The guard's scan of a configuration file

The guard scans each of the repository's own files that the launcher did not read. On a host without
git, those are all of them.

Git answers for a gitdir that it does not accept without the gitdir's own files. A session can make
git pass over a gitdir before a launch, and accept it again after:

- Under the BPF backend, it removes an empty `refs/`, and makes it again.
- With `git-write`, it writes text to `HEAD` that git does not accept, and restores it. Under the
  FUSE backend, it can also delete `HEAD` and make it again.

So the launcher reads `config` and `config.worktree` by their paths where git did not name them
(`HostGitConfig.scala`, `ownFiles`).

The scanner skips section headers without reading their names. So it cannot tell `core.hooksPath`
from a `hooksPath` under a section git never consults for hooks.

- It therefore judges **every** `hooksPath` the file states, and serves each one that resolves
  inside the workspace read-only.
- Keeping only the last one would fail open. With a stray `[tool] hooksPath = /opt/hooks` after a
  real `[core] hooksPath = ./githooks`, the guard would judge only the stray one. The worktree hooks
  git actually runs would then be served as ordinary writable data.
- The price is a read-only directory for a `hooksPath` git ignores, never a lost guarantee.

The scanner reads the forms git's `git_parse_source` (config.c) reads, so that the value it judges
is the one hooks run from:

- it skips a leading BOM. A key may follow one or more section headers on its line
  (`[core] hooksPath = ./githooks`), and their quoted subsection may hold `]`;
- it removes quote characters anywhere in the value, and keeps whitespace inside them;
- it keeps whitespace outside quotes when another character or a quote character follows it. It
  judges that whitespace both as written, which git 2.47 reads, and with each character replaced by
  a space, which git 2.39 reads;
- it judges a value that starts with `:(optional)` with and without that prefix (`guard.rs`,
  `scan_hooks_path`).

When in doubt, the scanner refuses rather than guesses. In each case below it would otherwise
compare a spelling other than the one hooks run from, or miss a `hooksPath` git reads:

- a `~`: expanding it needs the host's home directory, which the guard does not have;
- a backslash: git decodes escapes the scanner does not;
- a quote left open on its line, as a value continued by a trailing backslash leaves it;
- a section header left open on its line;
- a bare `path` key, which under `include` or `includeIf` names a file the scanner never opens. The
  scanner does not read section names, so a `path` key of any section refuses.

All of these are rare in a *repository-local* config. The message names the line and tells the
operator what to change for each case (`guard.rs`, `Doubt`).

### Which repositories the guard checks

The check covers the repository at the workspace root, those above it, and those below it that the
launch finds ("Nested and bare repositories", below).

Each one above the root gets the check of a nested one (`guard.rs`, `check_above`):

- The guard goes on past the repository that git uses from the root (`../../doc/git.md`, "Where git
  looks"). The host's user runs git in the others too, such as in a submodule's superproject, and a
  session can make git pass over a `.git/` in the root (attacks 4 and 5 below).
- It also checks a repository above that git does not accept yet, where a session can make the
  workspace directory to which the gitdir's `objects` or `refs` links.
- Above the repository that git discovers from the workspace root, the guard does not refuse the
  launch only because it cannot read a repository or tell where its hooks are. A repository in a
  home directory could otherwise stop every launch below it. The same holds outside the directories
  that the podman machine shares, such as for a repository in a Mac's `/`, since the machine's `/`
  is its own.
  - The launcher sees what the host sees. For a repository above, it also reports the gitdirs and
    hook directories that lead into the workspace (`HostGitConfig.scala`, `pathsInto`).
  - The guard protects those paths and what git's answer names (`guard.rs`, `protect_answers`). It
    refuses the launch where it cannot, such as for a link on a disk that the machine does not
    share.
  - On a host without git, the launcher reports no path that a configuration sets.
- The launch is refused when hooks or other Git state of any repository above resolve to the
  workspace root itself. No read-only directory short of the whole workspace could hold them, and a
  hook can run any file beside it.

The check is a snapshot, taken before the mount and not repeated.

- A host that moves its hooks into the worktree *after* a session is serving gets no second
  resolution.
- Polling for that would buy a guarantee only as fresh as its last poll, and it would put a config
  read and an `lstat` on the hot path. So the window is recorded rather than chased.
- Only the host can open the window: the binding rule allows only chains the sandbox cannot change.
- The cost: Git configuration or hooks the host moves into writable workspace paths stay writable
  for the rest of that session, just as they would without the launch-time guard.


## Every way to a hook, a configuration file or a program

These lists are from the source, documentation and release notes of git 2.98.0 (2026-12-30).

Read-only to the session, where it is in the workspace:

- in a gitdir: `hooks/`, `config`, `config.worktree`, `commondir`, `rebase-merge/`, `rebase-apply/`,
  `sequencer/`, `rr-cache/` and `objects/info/alternates` ("The immutable set");
- a `.git` pointer file, and the gitdir that it names;
- a gitdir at an ordinary path, as `submodule.<name>.gitdir` can name: the search finds its `HEAD`
  ("Nested and bare repositories");
- what a symlink in a gitdir leads to ("Relocated hook directories", for this item and the next
  ones);
- the directory that `core.hooksPath` names;
- the directory that `init.templateDir` or `GIT_TEMPLATE_DIR` names;
- a file that `include` names, or `includeIf` with any condition;
- the system's and the user's configuration files, also where `GIT_CONFIG_SYSTEM`,
  `GIT_CONFIG_GLOBAL` or `XDG_CONFIG_HOME` names them;
- the path in `extensions.refStorage` or `extensions.objectStorage`;
- the file that a command names, in a setting such as `hook.<name>.command` (git 2.54) or in a
  variable such as `GIT_EDITOR`, when the command is a path or an interpreter with a script.

The settings in `GIT_CONFIG_COUNT` and `GIT_CONFIG_PARAMETERS`, and those in a template's `config`,
count as those of a configuration file.

Writable, with the limits that [SECURITY.md](../../../SECURITY.md) names ("The host's git executing
what the sandbox wrote"):

- what a command runs in any other way, such as `npm run lint`, and the script of an alias;
- a program in a directory that `GIT_EXEC_PATH` or `PATH` names;
- a repository or a part of one that a variable names, such as `GIT_DIR` or `GIT_OBJECT_DIRECTORY`;
- a file of data that a setting names, such as `core.attributesFile` or
  `gpg.ssh.allowedSignersFile`;
- `.gitattributes` and `.gitmodules`, which can only choose a command that a setting holds
  (group 2);
- a hook directory that only a repository elsewhere on the host names.

## Nested and bare repositories

Host git uses a repository below the workspace root in that repository's own directory, where a
shell prompt that runs `git status` is enough. The search and the guard protect each:

- **The launcher searches on the host** (`RepositorySearch.scala`) for directories with an entry
  named `.git` or `HEAD`, and the guard judges them (`guard.rs`, `check_nested`).
  - The launch is refused where the search cannot read a directory that the user owns or can search.
    A session can take the read permission from a directory, and git would still use a repository
    below it.
  - The cost follows the number of directories. A walk in a JVM on a Mac took 0.2 s for 3,700
    directories with 24,000 files, and `find` through the podman machine's share took 0.5 s. So the
    search does not run in the guard. It runs beside the launch's other steps.
- **A nested `.git` gets the check that the root's gets**, relative to its own worktree. Where the
  root's check refuses an ordinary path, a nested one becomes read-only instead: Google's `repo`,
  `git init --separate-git-dir` and others keep a nested gitdir at an ordinary path.
- **A directory with a valid `HEAD` is read-only as a whole**, `objects/` and `refs/` or not, since
  a session could make those.
  - So is one below a `read-only` line, if a `writable` line comes later: `writable node_modules`
    would lift `refs/heads/node_modules/x` in a repository below `.repo/`.
  - A repository inside a bare one gets its own check too: its configuration can name hooks
    elsewhere in the workspace.
  - `git-write` does not change this ("Why `git-write` keeps a bare repository read-only", below). A
    tool that must write its bare repository needs a `writable` line (`../../../doc/file-rules.md`,
    "A file named `HEAD`").
  - The FUSE backend and the profile for host commands know it by its path, so the directories above
    it are immovable. The BPF backend knows both by their identity (`bpf_records.rs`,
    `ROOT_READ_ONLY`), since its rule lines are 128, of at most seven components.
- **A session cannot make either outside a `.git`.** `.git` is refused by its name, and `HEAD` by a
  default file rule, `read-only-file head`.
  - That rule does not apply inside a `.git`. With `git-write`, a session can make a bare repository
    in a directory whose whole tree is operational, such as `.git/objects/x/`. Host git uses it only
    for a command run in that directory or below it, and `authorize_region_move` keeps the directory
    from moving out into the workspace.
  - The rule is on `HEAD` because every form needs one, and because a rule for one name is one that
    the BPF backend can decide without looking at the directory's other entries.
  - It refuses to make, write or link the file. It allows removing and renaming one, which makes no
    repository.
  - It costs `git init --bare` and `git clone --bare` in the workspace, and a checkout or an npm
    package with a file named `HEAD` or `head`.

What `SECURITY.md` ("Not defended") leaves open: a repository that the host makes or
changes after the launch.

### Why `git-write` keeps a bare repository read-only

Without a colocated `.git`, Jujutsu keeps its Git data in a bare repository, `.jj/repo/store/git/`.
`git-write` could make the objects, refs and `HEAD` there writable, and keep `config` and `hooks/`
read-only, as in a `.git/`. It does not, for two reasons:

- **The protection would depend on a file that the session can write.** A `.git/` is protected by
  its name. The guard takes a directory without a valid `HEAD` for no repository (`guard.rs`,
  `has_headref`). So two sessions at once could get past the protection of a bare one:
  1. A session with `git-write` writes text to `HEAD` that git does not accept.
  2. A second session starts under the BPF backend. Its launch does not take the directory for a
     bare repository, so the session can write a hook in `hooks/`.
  3. The first session restores `HEAD`, and git on the host runs the hook. `jj git fetch` runs git,
     which runs `reference-transaction`.

  To recognize the repository by its path instead, the guard and both backends would each need a
  rule for that path.
- **Jujutsu works without it.** `jj` makes a colocated `.git` by default since 0.34, and
  `jj git colocation enable` moves the data of an older repository into one. With `config` and
  `hooks/` of that `.git` unwritable, `jj` 0.48 could commit, fetch, rebase, undo and create a
  bookmark (2027-01-02, with file permissions in place of a session).

That `git-write` lets a session plant an object is not a reason: it does so in a `.git/` too (attack
1, below).


## What a session could make host git run

Attacks 1 to 6 ran with git 2.47.3 on 2026-12-29, and attack 7 with the versions that it names. All
ran with ordinary file writes in place of a session. The writes are those that a policy allows if it
leaves `objects/`, `refs/`, `index` and `HEAD` in `.git/` writable, and every name outside it.
"Root" is the workspace root. For each attack, a test checks that the policy refuses a write that
the attack needs (`../tests/bpf_equivalence.rs`, `attacks`).

1. **A planted object**, in any repository that keeps an executable hook in the worktree
   (`core.hooksPath = githooks`).
   1. An upstream commit that the host has not checked out changes `githooks/pre-commit`. The
      session cannot write that file, since the guard makes the hook directory read-only.
   2. The session writes this commit, its trees and the file's blob to `.git/objects/`, the blob
      with other contents under the genuine hash. Git does not compare the two at checkout.
   3. The host runs `git pull`. Git writes the planted hook, although `HEAD` is the genuine commit.
   4. The host runs `git commit`, and git runs the planted hook.
   - Git writes planted contents to each file that the file rules list, such as
     `.vscode/tasks.json`. Whether their commands run depends on the program that reads the file.
   - `git status` and `git diff` showed nothing when the pull went on for two seconds after it wrote
     the planted file. `git fsck` reports "hash-path mismatch".
2. **A replacement ref**, in the same repositories. The session stores its own hook as a valid
   object, and a file in `.git/refs/replace/` that has git use this object in place of the genuine
   one. After `git pull` on the host, `git commit` ran the planted hook. `git fsck` reported
   nothing.
3. **A planted `repo`**, where a session can write `.repo/repo/.git/objects/`. The next
   `repo sync --no-repo-verify` on the host installed and ran the planted `main.py`.
4. **A broken `.git/HEAD`.**
   1. The session writes text to `.git/HEAD` that is neither `ref: refs/…` nor a hash. Git passes
      over such a `.git/`.
   2. It makes `HEAD`, `objects/`, `refs/` and `config` at the root, a bare repository. The `config`
      has `core.worktree` and `core.fsmonitor`.
   3. `git status` on the host, at the root or below it, runs the command in `core.fsmonitor`. A
      shell prompt that shows the branch's state runs `git status` by itself.
5. **A removed `.git/refs/`**, under the BPF backend, which does not judge `rmdir`. After `git gc`
   in a repository without a remote, `.git/refs/` holds only empty directories. The session removes
   them, git passes over `.git/`, and steps 2 and 3 of 4 follow.
6. **A bare repository in a subdirectory**, made as in step 2 of 4. Host git uses it in that
   directory and below it.
7. **A planted submodule**, in a repository that has a submodule `a`, with a host git older than
   2.54 (measured on 2026-12-30: 2.47.3, 2.50.1, 2.52.0 and 2.53.0 run the command, 2.54.0 and
   2.98.0 refuse).
   1. The session makes a repository in `.git/modules/a/objects/x/`, with a command in
      `core.sshCommand`. In `.git/modules/a/refs/remotes/origin/`, there is a `HEAD` already.
   2. It adds a submodule named `a/objects/x` to `.gitmodules` and to the index.
   3. `git fetch --recurse-submodules` on the host takes that directory for the submodule's gitdir,
      and runs the command. So do a plain `git fetch` and `git pull` when the planted entry in
      `.gitmodules` sets `fetchRecurseSubmodules = true`. `git status` did not.

A read-only `.git/` stops 1, 2, 4 and 7. With `git-write` too, the file rule for `.repo` stops 3,
the `HEAD` rule stops 4, 5 and 6, and the read-only `modules/` stops 7. With `git-write`, 1 and 2
stay possible. This list may be incomplete.

Why not less:

- A read-only mount over `.git/` does not hold: a session reaches the same directory as `.GIT` on a
  Mac and as `GIT~1` on Windows (`../../../doc/design.md`, "Read-only mounts over the protected
  entries are not a backend").
- Judging `rmdir` under the BPF backend would stop only 5, and take the last of the kernel's ten
  slots for hooks (`../../../doc/bpf-lsm-cgroup.md`, "Directories").


## What stays writable, and what risks remain

- `.gitattributes`, `.gitmodules`: writable worktree data.
  - They can only activate drivers the host defined. They cannot define commands, and cannot
    smuggle in `!cmd` submodule updates.
  - A host's git-lfs filter still connects where `.lfsconfig` says, and reads the objects a session
    may have placed in `.git/lfs/` (`SECURITY.md`, "The workspace").
- Operational gitdir state (`objects/`, `refs/`, `logs/`, `index`, …): writable only with
  `git-write`, so that commands such as `git commit` work. Git executes none of it, and `alternates`
  is the one path in it git opens (group 4). But an object or a ref in `refs/replace/` that a
  session wrote can put a command into a hook that the host's git checks out ("What a session could
  make host git run", above).
- Under the BPF backend, empty directories: a session can stop `git commit` on the host with an
  empty `.git/index.lock/`, until the user removes it.
- Changes on the host side: the host writes the backing store directly, bypassing both backends by
  design. Legitimate host `git` metadata is created outside the sandbox and is not the threat.


## Consequences: git operations blocked inside the workspace

These follow from the name rule, the `HEAD` rule and the classifier. They must be documented, not
silently broken. SECURITY.md ("The host's git executing what the sandbox wrote" and "The workspace")
has the security reason for each.

By default, every command that writes in a `.git` fails (`../../doc/git.md`, "What works when
`.git/` is read-only"). With `git-write`, these still do:

- `git init` and `git clone` into the workspace create a new `.git`. Blocked. Clone under `~`.
  - The bare-layout forms, `git init --bare` and `git clone --bare|--mirror`, are blocked at the
    `HEAD` that they make.
  - Swift's package manager keeps a bare repository per dependency, so `swift build` cannot fetch a
    new Git dependency into `.build/` (`../../fuse/doc/troubleshooting.md`).
- `git worktree add <path>` with `<path>` in the workspace writes a `.git` **file** at the new
  worktree. Blocked.
- Every command that writes in a submodule: `add`, `commit`, `stash`, `switch` and `fetch` there,
  and `git submodule update` ("A submodule is read-only with `git-write` too", below).
- Editing `.git/config` (for example `git config --local core.hooksPath …`) is blocked. That is
  the whole point.
  - So is every command that records something there: `git remote add`, `git push -u`,
    `git branch --set-upstream-to`, `git switch --track`, `git sparse-checkout`.
  - `git branch -m` renames the branch and then fails. `git branch -d` deletes it and warns.
- `git rerere`: its `rr-cache/` stays protected, since creating it enables rerere for host merges
  (`classify_within_gitdir` explains why).
- Removing `objects/info/alternates` after `git repack -a`, to detach a repository from the object
  directories it borrows from, is blocked (group 4). Do it on the host.
  - Git writes the file only when it creates a repository with `git clone --shared` or
    `--reference`, which is blocked already.
- Blocked, because their todo can contain `exec` lines that a later host `git rebase --continue`
  would run:
  - `git rebase`, in any form: the merge backend writes `rebase-merge/` even for a clean rebase;
  - `git am`, which writes `rebase-apply/`;
  - `git cherry-pick` and `git revert` of a *range*, or when a conflict makes git open a sequence;
    both write `sequencer/`.
  - A single, clean `cherry-pick` or `revert` (no sequence) still works.
  - Do rebases on the host, or on a clone under `~`.

With `git-write`, existing host repositories keep working for the everyday commands. `status`,
`add`, `commit`, `checkout`, `switch`, `fetch`, `merge`, `stash`, `gc` and `bisect` touch only
operational state. The rebase family and the commands that write config are the deliberate
exceptions above. `bisect` is safe for a host git of 2.34 or later; the launcher warns on an older
one ("The classifier").

`git filter-repo`, which the image has, runs. Unverified under the FUSE backend:

- its `filter-repo/` metadata is operational;
- at the end it runs `git remote rm origin`, whose config write is refused. filter-repo does not
  check that step (`git_filter_repo.py`, the `subproc.call` after "Removing 'origin' remote"), so
  `origin` stays.


### A submodule is read-only with `git-write` too

In a submodule, a session with `git-write` can run `status`, `diff` and `log`, and cannot commit or
fetch. Commit and fetch in the submodule on the host.

In the superproject, `add`, `commit` and `switch` work. `git fetch` and `git pull` fail there when
upstream moved a submodule, since git then fetches in the submodule too: `cannot open 'FETCH_HEAD'`.
With `--no-recurse-submodules`, both work (git 2.47.3 and 2.98.0, 2026-12-30).

The reason is attack 7 ("What a session could make host git run"). A host git older than 2.54 takes
a directory below `.git/modules/a/` for the gitdir of another submodule, when `.gitmodules` names
it. `.gitmodules` is an ordinary file that a session writes. So a session must not be able to
complete a gitdir anywhere in `.git/modules/a/`: `HEAD`, `objects/` and `refs/`, with a `config` or
`hooks/`.

- **Why a commit is lost:** it writes `objects/`, where a session could make all of these.
- **Why a fetch is lost:** it writes `refs/remotes/origin/` too. A clone has already made a `HEAD`
  there, so only a `config` and two directories are missing. The policy judges a write by its name,
  and `refs/remotes/origin/config` is also the ref of a remote branch named `config`.

Rules that refuse only some names would not make either safe:

- Both must store objects, and the policy cannot compare an object's contents with its hash. So a
  session could plant an object in the submodule (attack 1), with any version of git on the host.
- For attack 7, one name missing from the rules would open it again.

## Prior art: git's own CVE history

Git's security advisories list exactly how repository state has become host code execution.
`security-research.md` has the verdict for each CVE, the watch-list and how to redo the research.
The two conclusions this policy rests on are below.

**Both backends deny the final write of a whole class.**

- The class of CVE-2024-32002, CVE-2021-21300 and CVE-2014-9390 always ends the same way. Through a
  symlink, case-insensitivity and submodules, git is tricked into a *write* whose path it believes
  is in a worktree, but which resolves into `.git/hooks`.
- Each backend classifies the **resolved destination** of every mutation: the FUSE backend follows
  symlinks through its own resolver, and the BPF backend's hooks judge the dentry the kernel
  resolved. So when git on the sandbox side performs that final write, the backend denies it,
  however clever the trick that produced the path.
- git on the host side bypasses both backends by design. There, the mitigation is a patched git, as
  for any untrusted clone.

**What `.gitmodules` leaves open.**

- Leaving `.gitmodules` writable rests on P0 and P4 of "Premises". So it assumes git handles a
  hostile `.gitmodules` correctly. CVE-2018-11235, CVE-2024-32002 and CVE-2025-48384 are cases
  where a git bug broke that.
- This is accepted as "hostile data plus a git bug" (SECURITY.md). On the sandbox side, the
  workspace policy still denies the final `.git` write. On the host side, the mitigation is keeping
  git patched.


## Test list (each vector → a test through the real FUSE mount)

The policy package's tests mount nothing; these tests run against a mounted filesystem.

`../../fuse/tests/mounted_*.rs` does not test these rows, or parts of rows:

- name rule: `RENAME_EXCHANGE` onto a `.git` name, a folded spelling by any call but `mkdir`, and
  the controls `.git<newline>` and a non-UTF-8 name;
- pointer rewrite: any call but a write, a truncation and an unlink;
- hooks: `pwrite`, `ftruncate`, `chown` and `rmdir`, any call under `worktrees/<n>/hooks`, and any
  but a creation under `modules/<n>/hooks`;
- config: `core.fsmonitor`, `include.path`, the filter and the `!command`;
- operational writability: `fetch`, `am` and a ranged `cherry-pick`.

**Name rule / creation (group 3a):**

- `mkdir`, `open(O_CREAT)`, `mknod`, `symlink`, `link`, `rename` into, and `renameat2`
  `RENAME_EXCHANGE` into, for the basenames `.git`, `.GIT`, `.Git`, `.git.` and `.git ` (trailing
  space). Each must fail.
- The control names `.git<newline>`, `.gitignore`, `.github` and a non-UTF-8 name must **succeed**:
  only `.git` up to folding is special.

**Pointer rewrite (group 3b):** with an existing `.git` file present, every mutation above must
fail against it.

**A second name (groups 3a, 3b):** with a host hard link to a `.git` file and to a
`.ko-agent-sandbox` file:

- append, `open(O_CREAT)`, `unlink`, `rename` from and onto, and `link` through the link's name must
  fail;
- while the host keeps making such a file and link, an `open(O_CREAT)` of the link's name never
  opens the host's file;
- a directory handle opened on ordinary names that come to lead through a second name of `.git` or
  `.ko-agent-sandbox` must fail with `ESTALE`;
- so must `fchmod`, `futimens` and a link through a file descriptor whose name has become such a
  second name. The guarded file's metadata and link count stay as they were.

**Hooks (group 1):**

- `write`, `pwrite`, `truncate`, `ftruncate`, `open O_TRUNC`, `chmod`, `chown`, `unlink`, `rmdir`,
  `rename` from and to, `link`, `symlink` and `mknod` against `<gitdir>/hooks/**`. Each fails.
- The same suite against `worktrees/<n>/hooks/**`, to prove the recursion, and against
  `modules/<n>/hooks/**`.
- Not `setxattr` or `removexattr` ("Operations that make these mutations" explains why).

**Config (group 2):**

- Direct mutation of `config`, `config.worktree` and `commondir` fails. Real
  `git config --local core.hooksPath …` and `git config --local core.fsmonitor …` fail.
- An `include.path` cannot be added.
- Assert that a host-defined filter, activated by a `.gitattributes` the agent wrote, runs only the
  host's command. This documents the accepted boundary. Assert too that a `!command` in a
  `.gitmodules` the agent wrote is not honored.

**Alternates (group 4):**

- creating or symlinking `objects/info/alternates` and `http-alternates` fails;
- renaming `objects` or `objects/info`, and renaming or symlinking a directory onto
  `objects/info`, fails.

**Without `git-write`:** no write, creation or removal in a gitdir or a submodule's succeeds, and
reads do. The other rows run with `git-write`, since they ask what stays protected even then.

**Submodules, with `git-write` too:** every write in `.git/modules/` fails, `HEAD` in a submodule's
`objects/` and `config` in its `refs/remotes/origin/` included. `git status` and `git log` in the
submodule succeed.

**The `HEAD` rule and bare repositories:**

- These fail for `HEAD` and `head` outside a `.git`, in `node_modules/` too: creating the file,
  renaming or hard-linking a file to the name, making a symlink there, and writing, truncating or
  linking an existing one.
- Removing such a file, `mkdir head`, and writing `.git/HEAD` succeed.
- Every write in a bare repository that the search found fails, and so does renaming a directory
  above it.

**A `read-only` line above a `.git`:** writes in that `.git/` fail also with `git-write`.

**Repositories above the workspace root:** `guard.rs`'s unit tests cover the search and what it
protects. The mount serves the resulting lines as it serves those of a nested repository.

**Included and user configuration files, and template directories:** `guard.rs`'s unit tests cover
what it protects, and `HostGitConfigTest` which ones the launcher reports.

**Operational writability (classifier):**

- The happy-path Git integration suite must pass: `status/add/commit/checkout/switch/fetch/merge`
  on a host repository through the mount. This shows the writable set is complete enough. With the
  allowlist, a missing operational path fails here.
- Separately, `git rebase`, `am` and a ranged `cherry-pick` must **fail**, since their todo state is
  frozen. Assert the block, so that a later widening of the allowlist that reopened them would be
  caught.

**Symlink / escape:**

- `<gitdir>/hooks` is itself a symlink (protect the link, not just its target); a symlink whose
  target escapes the backing root; `.git/hooks/x → outside`. None may change the protected object
  or escape the root.
- The stale-handle case, which is neither of those: the sandbox renames a directory while it still
  holds it open, and a symlink to a gitdir is left at the name the directory vacated. The held
  handle must not reach what its old name no longer describes, at the workspace root or inside a
  gitdir's operational tree.

**Races (TOCTOU):** rename vs open, rename vs classifier lookup, and a host-side rename while the
sandbox holds a descriptor. These concurrency tests aim at the window between resolving and acting.


## Premises: the git behavior this rests on

Everything above comes from how a specific `git` lays out and writes its metadata. These are
**premises**, not universal truths. A future `git` could change them, and the assumptions the
classifier's correctness rests on would change with it.

**Observed under `git 2.47.3`.** `probe/observe-git.sh` derives them again:

- It drives a real git through init, commit, branch, switch, merge, rebase, tag, stash, fetch, gc,
  `worktree add` and `submodule add`, and classifies every file under `.git` that a command after
  the first two commits wrote with the actual policy.
- Run it after a git upgrade, compare the result with the premises below, and record the new
  version here.

That script checks *compatibility*: that the allowlist does not freeze the legitimate git the agent
itself runs. It is not a security oracle, for the reason the classifier section gives. It has three
blind spots worth knowing:

- it sees only state that *persists* after a command. A clean `git rebase` creates and deletes
  `rebase-merge/` in one command, so it never appears in a run;
- it does not see any file git removes or renames away within the same command either: every
  `.lock`, and `git stash`'s `index.stash.<pid>`, `git gc`'s `gc.pid` and `packed-refs.new`.
  `strace -f` around single commands sees them, and `tests/corpus/mod.rs` lists what it saw;
- a path being written does not make it safe to allow.

Only real git against a real mount exercises the locks. So `../../fuse/tests/mounted_git.rs`
establishes which git commands work through the FUSE backend; the script records the files each
command leaves.

- **P0: command execution is configured only through the config files** (group 2 has the set and
  the argument). The whole design rests on it.
  - Check again on each upgrade, by scanning git's release notes for a new configuration *source*,
    or a new path from worktree data to a command. This needs human judgement; no script checks it.
- **P1: nested gitdirs are at `modules/<name>` and `worktrees/<name>`, one of them at depth 1.**
  - A submodule's name defaults to its path. `git submodule add <url> libs/foo` yields
    `[submodule "libs/foo"]` and the gitdir `.git/modules/libs/foo`.
  - A linked worktree is named for the *basename* of its path. `git worktree add ../wt/deep/foo`
    yields `.git/worktrees/foo`, always one component. Both were measured with git 2.47.
  - Any submodule under `deps/`, `vendor/` or `third_party/` has a name of several components, so
    this is the common layout, not an edge case.
  - If a linked worktree's name could have several components, its writable `index` would be judged
    against the wrong root and frozen. That fails closed, but quietly.
  - `tests/git_corpus.rs`, `../../fuse/tests/mounted_git.rs`
    (`a_submodule_can_be_read_and_not_written_with_git_write`) and `observe-git.sh` guard it.
    `observe-git.sh` finds roots by the `HEAD` they hold rather than by depth.
- **P2: a `<name>.lock` has the class of what it locks.**
  - git writes one beside anything it locks, and renames it into place. So `HEAD.lock` and
    `AUTO_MERGE.lock` are operational, while `config.lock` is not. This is a rule rather than a
    list, since a list freezes whichever name it forgot.
  - A new operational file that is *not* listed is frozen by default. That shows as a broken git
    command in the live-mount tests, not as a hole. It signals that the file belongs in the
    allowlist and in `tests/corpus/mod.rs`.
  - The `rebase-merge`/`rebase-apply`/`sequencer` exception belongs to group 1. Do not add them on
    the grounds that git writes them.
- **P3: the protected entries are written only when a repository is created.**
  - init, `submodule add` and `worktree add` write `config`, `config.worktree`, `hooks/**`,
    `commondir`, `gitdir`, `description` and `branches/**`. Ordinary commit, checkout, merge and
    fetch never do.
  - That is why freezing them costs an existing repository nothing. It is also why creating a
    submodule or a linked worktree inside the workspace is blocked ("Consequences", above).
  - `tests/git_corpus.rs` guards it.
- **P4: `.gitmodules` cannot define a command.** This is what lets it stay writable worktree data
  (group 2).
  - Check again on each upgrade that git still refuses a `submodule.<name>.update = !command`
    taken from it. If that ever changed, `.gitmodules` would need protecting.
- **P5: repository discovery looks for an entry named exactly `.git`, or a directory that is itself
  a gitdir.**
  - The entry named `.git` is a directory or a `gitdir:` pointer file. This form is the basis of
    the name rule and of freezing the pointer entry.
  - A directory that is itself a gitdir is the bare layout. The guard looks for the valid `HEAD`
    that every form of it needs, in the root and in each directory that the launch's search finds. A
    session cannot make one. A bare repository that the host makes during a session is found at the
    next launch, or under the FUSE backend at the first launch after the sessions that share the
    mount end.
  - Check again on each upgrade that git adds no third form of discovery, and accepts no form that
    `../../doc/git.md` lacks.

Most drift shows up as a broken git command rather than a silent hole, P2 especially. **P0 and P4
could weaken the boundary if they regressed**, and no script catches either: both need a human to
read git's release notes on each upgrade.
