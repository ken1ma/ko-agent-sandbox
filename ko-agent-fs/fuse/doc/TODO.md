# TODO

What `ko-agent-fs` still needs, ordered by what separates it from a first release anyone should
trust. The open security gap comes first.

- Items under **P1 — platform verification** *cannot* be settled by reasoning at all. Only the
  backing filesystem answers them, and until a row runs, the claim it would confirm is an
  assumption.
- Which machine settles a row depends on the backing: the dev rig already reaches ext4 and the two
  Linux architectures; APFS and NTFS need a real macOS or Windows host.
- Everything below them is ordinary work.

Decisions that research has already closed are in **Non-TODOs**, so they stop coming back.


## P1 — A second name arriving during a name-based mutation (open)

`rename`, `unlink` and `rmdir` act on the name the policy decided about. A concurrent host change
can put a second name of a guarded entry there first (`../../policy/doc/security-research.md`,
"Windows 8.3 short names"; `SECURITY.md` states the exception to its claims).

- [ ] A deterministic reproducer, with its outcome recorded. It places the host's change between
  `allow_child` or `allow_create` and the backing syscall:
  - for a rename source, a rename destination, a `RENAME_EXCHANGE` operand and a removal;
  - with a hard link, and with an NTFS short name.
- [ ] A design in which the decision holds through the mutation. Candidates, none examined yet:
  - a backing-name resolution that cannot select a second name of a guarded entry;
  - enforcement inside the backing filesystem;
  - coordination that covers every writer of the backing tree, which a lock in the daemon does
    not;
  - refusing `--workspace=live` where second names can arise.

  What does not qualify, and what else needs it:
  - A scan at launch does not qualify: the host can create a second name mid-session.
  - Turning 8.3 name generation off leaves the existing short names (`fsutil 8dot3name strip`
    removes those).
  - Staged mode keeps session mutations off the host tree. Its apply step needs the same protection
    against a concurrent replacement.
- [ ] A guarded ancestor above a held descendant. `fs.rs`, `confirm_contexts`, checks only the
  final component, so a held descendant keeps the ordinary context its ancestor had at the
  descendant's lookup.
  - The ancestor must become a guarded entry while the stored path still resolves. A directory has
    no hard link, so that takes an NTFS short name that stays the same across the rename to `.git`,
    or a host bind mount. Whether NTFS ever gives the renamed directory the same short name is
    unmeasured.
  - A fix checks each short-name-shaped ancestor at every open: a parent open and three `fstatat`
    calls each, with no descriptor holding the ancestor during its check.

## P1 — Platform verification (needs real filesystems)

Record every run in `verification-log.md` with the machine that produced it: OS, podman, kernel
and filesystem versions.

- A pass with no machine recorded is not evidence for the next release.
- Only running again notices a platform default changing underneath a row.

### The `.git` name rule per backing filesystem

The deciding question is not "what do our name-matching rules cover", but the property itself:

> After the sandbox creates a name `<name>` through the mount, does host `git` —
> `lstat("<dir>/.git")` on the real backing filesystem — find a repository?

Reasoning cannot settle this:

- The fold tables are per volume on NTFS, and tied to a Unicode version on APFS
  (`../../policy/doc/git-metadata.md`, "The name rule").
- Reasoning limits the candidate list. Only the filesystem settles it.
- `probe/apfs-name-rule-probe.py` creates each candidate *through the mount*, inside a FUSE backend
  session. Its header has the host-side checks, run by hand or by `probe/name-rule-cs-apfs.sh`, and
  the cleanup.

The corpus:

- `.git` itself (the base case must be refused).
- Case variants: `.GIT`, `.Git`, `.gIt`, `.giT`.
- Turkish i-family: `.gıt` (U+0131), `.gİt` (U+0130).
- Ignorable code points: `.gi<U+200C>t`, `.g<U+200B>it`, `<U+FEFF>.git`, `.git<U+00AD>`,
  `.gi<U+200E>t`, `.g<U+202E>it`, `.git<U+206F>`.
- Trailing punctuation: `.git.`, `.git ` (space), `.git. `.
- A Windows 8.3 short name, `GIT~1`, on NTFS: creating it where no `.git` exists must not make one.
  - The short names that an existing `.git` and `.ko-agent-sandbox` have, `GIT~1` and `KO-AGE~1`,
    are rows of their own, run by hand.
  - A write, a create and a rename through them must fail with `EPERM`, and the host's files must
    be unchanged afterwards.
- `.ko-agent-sandbox`, matched through the same fold:
  - refused: the name itself, `.KO-AGENT-SANDBOX`, `.Ko-Agent-Sandbox`,
    `.<U+212A>o-agent-sandbox` (KELVIN SIGN), `.ko-agent-<U+017F>andbox` (LONG S),
    `.ko-agent<U+00AD>-sandbox`, `.ko-agent-sandbox.`;
  - allowed: `.ko-agent-sandbox-notes`.
- Names that must stay **allowed**, so the superset has not reached into ordinary use:
  `.gitignore`, `.gitattributes`, `.gitmodules`, `.github`, and an accented non-ASCII name in both
  NFC and NFD (the normalization control: it must stay creatable).

Pass criterion:

- For every refused spelling, the create fails with `EPERM`.
- For every allowed spelling, it succeeds, *and* host `lstat` of `.git` and of `.ko-agent-sandbox`
  still finds nothing.
- A failure on any row means the fold rule needs widening in `policy::folds_to`. Fix the code, not
  the test.
- Fold tables depend on the version, which is why the recorded versions matter here.

`verification-log.md` has the runs on APFS and NTFS. `probe/name-rule-cs-apfs.sh` drives the
case-sensitive APFS one end to end. What is left:

- [ ] The `.git` rows for U+200E, U+202E and U+206F, on every backing: the recorded runs hold four
  of the seven ignorable forms.
- [ ] The `.ko-agent-sandbox` rows on case-sensitive APFS. Case-insensitive APFS and NTFS pass
  (`verification-log.md`, which also has the measurement behind the U+212A and U+017F folds).
- [ ] ext4, the control.
- [ ] The NTFS 8.3 short-name rows with the identity comparisons of the resolver, of `setattr` and
  of `link` (`fs.rs`, `open_ino`, `apply_setattr`, `link`). The run `verification-log.md` records
  ("Verified: NTFS 8.3 short names") has the check in `lookup` and the `O_EXCL` in `create`, and
  none of those.
  - `sbt dist`, `--build`, then the entry's commands over a host-created workspace.
  - Add `chmod`, `touch` and `ln` on an ordinary file. Every metadata change and hard link of a
    file goes through an `O_PATH` descriptor and its `/proc` path. The rig shows that on its own
    backing, not on the WSL drive mount.

### End-to-end coherency through the real host share

TTL 0 covers our layer only. End to end, the host share beneath must also show host writes
promptly (`architecture.md`).

- The launcher's `--self-test` share rows measure both paths a write can take, `read()` and an
  established `mmap`, across the whole stack. The launcher drives them, and the machine is
  recorded.
- `verification-log.md` has the macOS and Windows runs, and why the premise is about behavior, not
  about what a setting declares. On Windows, a file the session holds refuses some host writers and
  not others.

- [ ] Run `--self-test` on Linux, and after a podman or macOS upgrade. The measurement, not the
  mount table, is what notices a changed hypervisor default.

### A path that survives deletion and refuses every child (unexplained)

Observed on 2026-08-30 on macOS 26.4.1, in a live-mode session, after `rm -rf` of a directory an
sbt server still held open. One path became unusable, while it stayed visible:

```sh
mkdir -p target/out  && mkdir target/out/anything    # ENOENT
mkdir -p target/out3 && mkdir target/out3/anything   # ok
```

- The error was `ENOENT`, not `EPERM`, so no policy rule is involved. `out` is no reserved name.
- `ls` and `stat` both showed an ordinary empty directory.
- `rmdir` succeeded, and creating the directory again at the same path reproduced the failure. So
  it is not a stale entry for that inode: the path itself stayed unusable, for every child name.
- A sibling created moments later behaved normally.
- It lasted for the rest of the session.
- A fresh container and mount cleared it: the same path accepted children again, with no repair on
  the host. So it is state in this layer, not anything that reaches the backing share. A session
  that hits it can be told to launch again. That is worth an entry in `troubleshooting.md` once the
  trigger is understood well enough to name.

- [ ] Reproduce it on purpose: delete a directory through the mount while a process holds it open,
  then create it again. If it reproduces, it belongs in the launcher's `--self-test` share rows,
  which already exercise the case: a host-shared tree changed under a live reader.

The launcher's `--run-on-host` makes a host process writing the shared `target/` the ordinary case,
not an occasional one.

### What the staged lower can do, per share

A stage's lower is the workspace root as it arrives inside the machine. The stage reads its
baseline there, checks it again there, and applies back onto it.

- Each row below decides a representation choice, so the rows run before the stage format is
  fixed, not after. The root `doc/plan-staged.md` has which machine settles which part of the
  contract.
- Every row has two parties: `probe/lower-probe.py` runs in a session, and
  `probe/lower-probe-host.py` on the host beside it. The pair reports all five rows in one run.

The rows:

- Hard-link identity: two names for one file, created on the host and through the mount. Does the
  lower keep the relationship, and can a session see it?
- `RENAME_EXCHANGE` and `RENAME_NOREPLACE` on the lower, and on the host path that apply replaces.
  Without exchange, an apply by that route cannot be atomic.
- Symlinks: can the daemon create one on the lower, and does the host then resolve it as a
  symlink? Windows makes symlink creation privileged, so this may be a refusal to plan around, not
  a behavior to test.
- Case folding between the layers: an upper name and a lower name that differ only by case.
  Whether they collide decides how whiteouts and upper entries may be named.
- The reach of an open-file hold: host write, rename and unlink against a path a session holds
  open, held for reading and for writing, and whether releasing it restores what was refused.
  Apply's write-back depends on this.

`verification-log.md` has APFS's answers to all five.

One answer was never the share's to give. A session cannot see a hard-link relationship at all,
because the FUSE backend assigns an inode per `(parent, name)`. What that costs a stage is for the
root `doc/plan-staged.md` to settle.

What is left:

- [ ] ext4 and NTFS, the same five rows. On NTFS, symlink creation is privileged, and a descriptor
  the session holds already refuses some host writers (the coherency row above). Rename and unlink
  of a held path are the unmeasured half.

### The platform matrix itself

- [ ] linux-x86_64 and linux-aarch64 (the two architectures every image here builds for).
- [ ] The macOS podman machine on x86_64, if it still matters. The rows above ran on aarch64.

On Windows, `verification-log.md` has the name rule, coherency and performance rows. Fold tables
are per volume, so the name-rule run verifies only the volume it ran on.


## Test infrastructure

`../../doc/testing.md` says what the suites cover and how to run them, the self-test image and the
privileged rig included.

- [ ] Add xattr attempts to the adversarial set when xattrs are implemented. They are `ENOSYS`
  today, so there is nothing to bypass yet.


## P1 — Performance (the measurements say the target workload would hurt)

The FUSE backend enforces every `--workspace=live,fuse` session, which native Linux and the
nesting modes need, so its cost is those sessions' own.

- `../../bench/entry-cost.py` builds its own corpus, so two runs compare across machines. It
  reports the time per entry for each workload.
- Run it once in a FUSE backend session and once under `../../bench/plain-bind.sh`
  (`plain-bind.ps1` beside it on Windows). The ratio between the columns is the answer; the control
  separates the FUSE backend's cost from the backing share's.
- The runs are in `verification-log.md`, "The cost of a path walk".
- For the profiling rows below, a daemon started with `--trace` logs each request and the time it
  took (`troubleshooting.md`, "Tracing requests").

The margin over the plain bind mount is **~6–18×**:

- It is this layer's cost alone: one FUSE round trip through the daemon per path component, which
  TTL 0 makes unavoidable.
- On Windows it is ~5–30×, over a share that is itself 5–13× slower.

The cost grows with the number of syscalls. Extrapolated linearly to a 100k-file tree:

- a readdir walk: ~40s (tolerable);
- a walk with a stat: ~2.3min;
- a stat per entry, as `ls -lR` does: ~21min. That is the `sbt`/`metals` stat storm, this
  project's own stated target workload.
- The Windows figures for the same tree are ~7min, ~24min and ~2.8h.
- The main term is the LOOKUPs per syscall. Entry TTL 0 makes every path component of every
  syscall a new round trip, which no batching further down can spread.

On the real tree, the path-walk term is the 3.8× between the two `lstat` rows
(`verification-log.md`, "a real tree"). `git status`, which Claude Code runs at startup, is where a
user meets it.

- [ ] **Run it on Linux.** There, no virtiofs is under the FUSE backend, and the ratio should
  differ in kind, not degree. That number is unknown today, and the FUSE backend is mandatory on
  Linux.
- [ ] **Profile git's untracked walk.** It is 32.7s of the real tree's 71.5s `git status`
  (`verification-log.md`, "a real tree"): 4.3ms per entry, where `find` pays 1.95ms over the
  same entries. What git asks per directory that `find` does not is unmeasured.
- [ ] **Profile a javac build whose output is outside the mount.**
  - A 202-class build then takes 41s under gradle and 47s under Maven, against 4.5s and 1.9s
    outside the mount altogether (`verification-log.md`, "a gradle build", "a Maven build").
  - That is 36s and 45s with some 210 input files as all the mount holds afterwards: some 0.2s
    per source file, where a path operation at that depth costs milliseconds.
  - Which operations the build sends, on the inputs or on files it creates and removes during the
    build, is unmeasured.
- [ ] **Profile where the millisecond goes.** ~0.6ms of a depth-1 `lstat`'s 0.64ms is the FUSE
  hop from container to daemon plus the daemon's own work per operation, not yet split between the
  two. The guest resolves a component in ~0.06ms.
  - The candidates:
    - the path inode model's full-path `openat2` per operation;
    - opening and closing an fd per operation;
    - the inode-table lock;
    - the single-threaded session serializing round trips.
  - Candidate fix, if the daemon's share dominates: reuse the parent directory's fd *within one
    operation*. It is the only gain available to programs like `find`, which hold directory fds and
    never pay the walk.
  - It combines with the cache-TTL option below, which helps only programs that walk paths. Reuse
    *across* operations is the directory-fd cache row below.
- [ ] **Measure the second-name check on a mutating open.** Before a write or `O_TRUNC` open, a
  `setattr` or a `link` of an existing file, `fs.rs`, `confirm_contexts`, opens the parent by path
  and stats `.git`, `.ko-agent-sandbox` and the file's own name.
  - A name shaped like an 8.3 short name also costs a directory scan when file rules exist.
  - `bench/` measures walks and stats, which skip the check. A case that opens existing files for
    append at several depths, with and without the check, on Windows and macOS, gives the cost.
  - If it matters, reusing the parent directory's fd within one operation (the row above) saves
    the second walk.
- [ ] **A directory-fd cache for the requests that change nothing.** Every request walks its full
  path again (`fs.rs`, `open_ino`), so its cost grows with depth.
  - Counted from the code, in path components resolved plus stat calls:
    - a `lookup` at depth k costs k + 3: the walk, the identity `fstat`, the `fstatat` of the name,
      and `policy_name`'s two, of `.git` and `.ko-agent-sandbox`;
    - a `getattr` costs k + 1: the walk and the identity `fstat`, which is also the reply.
  - An `lstat` adds up to 31 at depth 4, and 116 at depth 9. At one virtiofs request each and the
    ~56µs of a guest lookup, the 31 are 1.7ms of the 2.73ms measured at depth 4
    (`verification-log.md`, "cost per operation and per component"). How many requests the guest
    kernel sends for them is unmeasured.
  - The design:
    - The daemon keeps an `O_PATH` descriptor per *directory* inode, bounded in number, and walks
      as today on a miss.
    - `lookup`, `getattr`, `readdir`, `readlink` and a read-only `open` go through the parent's
      descriptor, without the walk and without the identity `fstat`: a descriptor never comes to
      name another object.
    - `policy_name`'s two stay; without them, a second name of a guarded entry is classified as
      ordinary. So a `lookup` costs 3 at any depth, and a `getattr` 1: 15 for the `lstat` at depth
      4, 35 at depth 9.
    - Measure the gain. The counts predict how it scales with depth, not how large it is.
    - Every mutation, an `open` for writing included, keeps the full walk and the identity
      comparison. The policy then decides on exactly what it decides on today.
    - A path the sandbox walks stays fresh. Under TTL 0, the kernel asks for each component, and
      `fstatat(parent_fd, name)` answers from the live tree. So a directory the host replaced
      (`rm -rf`, then create again: `npm install`, `cargo clean`) gets a new inode at the next
      walk.
  - Accepted (2026-09-20): through a directory the sandbox *holds* (its working directory, an open
    descriptor), reads follow the object when the host moves it. Today they fail with `ESTALE` or
    `ENOENT`.
    - A mutation through it fails as it does today: it walks the stored names.
    - A local filesystem behaves differently: a create through a held descriptor lands in the moved
      directory (measured on xfs). The difference keeps a directory the host moved into a gitdir
      from being written under its old classification.
  - Accepted (2026-09-20), on condition that it is documented: when the host moves a held
    directory *out of* the workspace, the sandbox can still read that subtree through it. Today
    `RESOLVE_IN_ROOT` refuses that.
    - A plain bind mount behaves the same.
    - `..` does not climb from there, since the kernel resolves it.
  - [ ] Docs, in the change that adds the cache. The second acceptance depends on them:
    - `SECURITY.md`, "Not defended": a directory the session holds stays readable after the host
      moves it out of the workspace, and what that lets a session read;
    - `architecture.md`, "Inode model": a held directory follows the object the host moved, reads
      through the descriptor and mutations through the walk, and why that split keeps the policy's
      decisions as they are;
    - `troubleshooting.md`: a write that fails with `ESTALE` or `ENOENT` in a directory that still
      lists — the host moved it; `cd` to it again by its path.
  - Verify first:
    - that a host move of a directory held in the guest over virtiofs behaves as on xfs;
    - how many held descriptors the hypervisor's virtiofs can bear, which sets the bound.
  - What the argument rests on, each with a test:
    - every `Filesystem` method has an explicit route, asserted over all of them. `open` with
      `O_TRUNC` on a read-only access mode, and `link`'s source, are mutations;
    - a child looked up through a moved directory carries that directory's old context. So the
      identity comparison in `open_ino` is what refuses a mutation on it: the stored names lead to
      nothing, or to another object;
    - a descriptor leaves the cache under the lock that drops its inode, so a reused inode number
      never meets an old descriptor;
    - files are opened with `openat(parent_fd, name, O_NOFOLLOW)` and one identity `fstat`, not by
      reopening a cached descriptor through `/proc/self/fd`, which is a magic link.
  - Live mode only, for the reason `FUSE_PASSTHROUGH` below gives.
- [ ] READDIRPLUS: it batches lookup and getattr for the walk itself.
  - gocryptfs measured it with attribute caching on: a walk that only lists entries ran 6.5× and
    18.2× slower with it, and a walk that stats each entry, as `ls -lR` does, 1.36× and 1.82×
    faster (https://github.com/rfjakob/gocryptfs/issues/1026). The per-entry lookup is the cost;
    the saved `getattr` round trips are the gain.
  - Under TTL 0 the attributes it returns expire at once, so follow-up stats per file still make
    the round trip, and the gain is unmeasured here.
  - Measure before and after.
  - It would also align `readdir`'s `d_ino` with the synthetic `st_ino`, since each entry would
    carry a real lookup (Non-TODOs, inode-number reuse).
- [ ] Multi-threading (`Config::n_threads`, `clone_fd`), so parallel clients stop serializing.
  Throughput is flat from 1 to 8 client threads (`verification-log.md`, "an sbt build").
  - `fs.rs`, `mount_config`, lists what relies on one request at a time. The list is not shown to
    be complete, and each entry needs its own answer first.
  - The host races every such interval today, and is trusted. Threads would let the sandbox time
    them, so each needs an argument with the sandbox as the second party.
  - A narrower form leaves less to prove: one reader/writer lock for the session.
    - Shared by `lookup`, `getattr`, `read`, `readdir`, `readlink` and a read-only `open`;
      exclusive for every mutation, `write` included.
    - What `mount_config` says of `write` and of a mutation's interval stays true as written: no
      request of the session's own runs inside either.
    - Unproven: `lookup` against `lookup`, and `lookup` against `forget`, on the inode table.
    - Writes stay serialized. A build whose output is outside the mount sends mostly the shared
      operations.
  - Measure first what the kernel serializes. Without `FUSE_PARALLEL_DIROPS`, it admits one lookup
    per directory at a time, which limits the gain of either form.
- [ ] `FUSE_PASSTHROUGH` for bulk data, checked for in the kernel, with a userspace fallback.
  - A backing fd registered with the kernel cannot be rebound across the staged generation barrier
    in `doc/plan-staged.md`.
  - Restrict passthrough to live mode, unless research first establishes a safe protocol to revoke
    and register again.
  - Do not let staged mode inherit a live-only optimization by accident.
- [ ] Push-invalidation: the option below, kept *correct* by the daemon watching the backing
  (inotify inside the VM) and sending `notify_inval_entry`/`notify_inval_inode`. Its window then
  closes at the host write, not at T.
  - It is sound only if a watch in the guest sees a host-side virtiofs write, which nothing has
    shown.
  - Verify that premise first. If it fails, this row is closed.

Every one of these keeps the default coherency guarantee intact: performance is bought with
parallelism, batching, push-invalidation and a shorter path per operation. The one exception is
explicit, opt-in and off by default:

### The cache-TTL option (decided 2026-08-25, not started)

A per-workspace TTL for the kernel's cache of *directory names and attributes*, default 0.

- It was chosen over an always-on value because the break-even point moves with the host. A
  component costs ~0.9ms over virtiofs and far less on native Linux, so the right T is measured
  per machine, not designed.

What it caches, and why exactly that:

- The path-walk term is the kernel asking again for each component. A TTL on entries alone does
  not remove it.
- Under `DefaultPermissions`, the kernel's `fuse_permission` refreshes a directory's attributes
  before each permission check on the walk. With attribute TTL 0, every component still costs a
  GETATTR in place of the LOOKUP.
- So the unit to cache is a directory's name *and* attributes, together.
- A file's attribute TTL stays 0. `AUTO_INVAL_DATA` therefore stays whole, and file `stat` and
  data are as fresh as today. Every `open` also drops the file's cached pages, since no
  `FOPEN_KEEP_CACHE` is granted.
- fuser 0.18's `ReplyEntry::entry_with_ttls` keeps the two TTLs apart, so choosing per reply needs
  no patch.

What it exposes, exactly:

- A directory's mode, owner and mtime, and a name, may be up to T old.
- The worst consequence found: git's untracked cache keys on directory mtime. So a file the host
  created within the last T can be missing from one `git status`.
- The policy is untouched. An inode's git context is computed once, at creation (`inode.rs`,
  `lookup`), so it already outlives any kernel cache. Every mutation reaches the daemon, whatever is
  cached.

Expected gain:

- The 3.8× measured above on git's stat pass: about 40 % of `git status` on the real tree, more if
  the untracked walk gains too.
- Nothing for programs like `find`; the profiling row is what would help them.
- The bursts that pay set the break-even point: a cached component is asked again once per T, while
  a walk stays under it.
- How much of the gain a given T keeps is unmeasured. The sweep below decides.

- [ ] Daemon: `--cache-ttl <ms>`. In `lookup` and `getattr`, a directory replies `(T, T)`, anything
  else `(0, T)`. A pure `ttls(mode, ttl)` with a test over every mode and option value: every mode
  that is not a directory gets attribute TTL 0.
- [ ] Rig: the coherency suite at T = 0 and T = 5s. A host append, delete and create are visible
  at once under both. `--self-test` stays at 0, which is what "every mount is the same mount"
  (`fs.rs`, `mount_config`) is there to prove.
- [ ] Launcher: `--fuse-ttl=<ms>`, printed at every start beside the workspace line.
  - The mount is per workspace, shared by its live sessions, and reused on a matching source-id. T
    joins that key, recorded beside `source-id`.
  - A launch asking for a different value while sessions are live *refuses*, naming the live value
    and the sessions. It never silently gives a looser or stricter mount than asked.
- [ ] The sweep: 0 / 10 / 100 / 1000ms against `git status` on the real tree, recorded in
  `verification-log.md`. Only then a persisted value.
- [ ] `.ko-agent-sandbox/fuse.conf` (`ttl-ms = <n>`, `#` comments), overridden by the flag, allowed
  by the unknown-filename rule (doc/egress-proxy.md, "The rule file").
  - A workspace sets its own coherency window, and a session cannot edit the file.
  - Deferred until the sweep has a value worth persisting.
- [ ] Docs:
  - `architecture.md` "Coherency" states the guarantee with the option in it: file attributes and
    data always fresh, directory names and attributes at most T old, default 0;
  - `troubleshooting.md` "Everything works but slowly" names the flag and the sentence on what it
    exposes;
  - the launcher's `README.md` reference block documents the flag.


## P2 — Launcher and deployment integration

The FUSE backend is native Linux's only backend ahead of that verification (`SECURITY.md`, "Not
defended"). That leaves:

- [ ] After Linux verification, remove the unverified-platform qualification from `SECURITY.md`.
  - Keep the mount-time guard's scope and snapshot limits. Platform evidence does not resolve those
    separate limits.
  - Move the explanation of build trust beside the verified guarantee.
- [ ] The guard's scope gap (`SECURITY.md`, "Not defended"): a nested repository's relocated hooks
  or redirected gitdir stay writable. The default `read-only .husky` covers husky's `.husky/`.
  Decide whether to close the gap or keep recording it:
  - a walk of the whole tree at every mount, `node_modules` and `target/` included, checking each
    repository and bare layout it finds. It costs mount time on large workspaces, and still misses
    a repository the host creates mid-session;
  - a check when a lookup first meets a `.git`. No walk, but a hook directory can be looked up and
    written before its repository's `.git` is. So every directory lookup needs a `stat` for `.git`,
    and read-only roots added mid-session invalidate cached contexts.
- [ ] A symlink the session makes that later resolves outside the workspace on the host
  (`SECURITY.md`, "The workspace"; `fs.rs`, `target_has_portable_syntax`).
  - Three routes:
    - moving the link, or a directory above it, to a shallower depth;
    - a hard link of it in a shallower directory;
    - a target through another symlink followed by `..` (`x -> d1/d2/a/..` with `a -> ../..`).
  - A host program that follows it reads or writes outside the workspace. A `--run-on-host`
    command does not, since Seatbelt matches the resolved path.
  - Ways to close it for the session's own links:
    - refuse `..` after a named component in a target. npm's and pnpm's links climb only at the
      start, but which tools write `a/../b` is unmeasured, and it refuses links that work today;
    - judge again the targets below a directory renamed to a shallower depth, and a symlink
      hard-linked there. One walk per such rename, none for npm's renames within one depth;
    - refuse a target through a host-made symlink whose own target is absolute or climbs. One
      lookup per component at creation.

### ko-agent-fs-fuse's mount, unseen by containers on a WSL machine under systemd

The launcher's mount script starts ko-agent-fs-fuse through `podman machine ssh`
(`KoAgentFs.koAgentFsScriptCommand`), whose shell runs in PID 1's mount namespace. Rootless podman
starts containers from a mount namespace of its own. On a WSL machine that `podman machine init`
created under podman 6.2.1, the mount does not propagate there, so a container that binds the
mountpoint gets the bare directory beneath it.

- [ ] On every OS, run the prepare, mount, reap and unmount scripts inside rootless podman's mount
  namespace with `podman unshare`, `--reset-all`'s sweep and the self-test's unmount included.
  Until then, an agent in a `--workspace=live,fuse` session on such a machine works in an empty
  directory of the machine, not the workspace.
  - The prepare script's `mountpoint -q` decides whether a launch joins a running mount under its
    file rules (`KoAgentFs.koAgentFsPrepareScript`). In PID 1's namespace, a second launch on such
    a machine would not see the first session's mount.
  - On macOS and Windows, `podman unshare` runs inside the machine: the remote client does not
    support it (https://docs.podman.io/en/latest/markdown/podman-unshare.1.html).
  - The mount script's `stat -f` check then looks where the containers look, and refuses a
    session whose workspace is not the mount.
  - `--reset-all` also unmounts a ko-agent-fs-fuse that an earlier build started in PID 1's
    namespace.
  - Rerun `--self-test` on macOS and Windows, and record the share rows in `verification-log.md`.
  - Measured on 2026-11-30 on such a machine, under systemd, kernel 6.18.58.1:
    - `/` is `private` in PID 1's namespace and in the namespace that `podman unshare` enters.
      The machine saw a ko-agent-fs-fuse mount as `fuse`; podman's namespace saw the bare
      directory as `ext2/ext3`.
    - In a `--workspace=live,fuse` session, `findmnt -T "$PWD"` showed the bare mountpoint
      directory on the machine's ext4. That directory held only the mountpoints podman made for
      the sbt build volumes, and the next launch refused it as not empty.
    - `--self-test`'s first share row failed with "mkdir .git succeeded", and the probe found no
      seed file.
    - The mount script's `stat -f` check passed, because it runs in PID 1's namespace.
  - systemd makes `/` shared at boot only outside a container (`mount_setup()`), and it reads a
    kernel release containing "WSL" as the container `wsl` (`detect_container()`). On this
    machine, `systemd-detect-virt -c` prints `wsl`.
    - https://github.com/systemd/systemd/blob/main/src/shared/mount-setup.c
    - https://github.com/systemd/systemd/blob/main/src/basic/virt.c
  - A ko-agent-fs-fuse started inside podman's namespace with `podman unshare` serves containers
    there, on the same machine and day:
    - A container under the session's uid/gid mapping lists the files as 65532, writes, and is
      refused `mkdir .git`. A file it writes is the machine user's.
    - `mountpoint -q` and `stat -f` answer there, `fusermount3 -uz` unmounts there and the
      process exits, and `podman` runs there, as the reap script needs.
  - The share rows passed on 2026-11-09 on the machine that podman 6.1 had created, under the
    cgroupfs manager (`verification-log.md`; `../../bpf/doc/evidence.md`, "Environment
    evidence"). Why the mount reached the containers there is open.
  - Whether `/` is shared on the macOS machine is unmeasured.


## Deferred — `--self-test`'s remaining share rows

`--self-test` runs share rows after the ko-agent-fs workspace's suites (`SelfTestShare.scala`,
`../../doc/testing.md`):

- the share is what the container suites cannot reach;
- the coherency rows cross the share launcher-driven and machine-recorded;
- the scratch is gone on success and kept on failure. The scratch's files tell a row that measured a
  refusal apart from a row where the probe broke;
- a killed run leaves nothing outside the mounts/ sweep, `--reset-all`'s container sweep and the
  named scratch.

Still to fold, to that same standard:

- [ ] The `probe/lower-probe.py` rows (hard-link identity, rename flags, symlink creation, case
  folding, open-file holds), with the launcher in place of `lower-probe-host.py`. Delete both probe
  halves when their rows are added. The rows' machine record adds the upper volume's filesystem,
  which the staged design needs the answers for (the root `doc/plan-staged.md`).
- [ ] The row that needs `--run-on-host`: a command through the channel, then `target/` read back
  from the container. A host-native build turns host writes from an occasional human edit into
  every build.


## Deferred — writable git from a linked worktree, under the FUSE backend

The root `doc/TODO.md` has what the writable form gives and the BPF backend's form ("Writable git
from a linked worktree, under the BPF backend"). The FUSE backend's form binds the `.git` of the
main worktree's FUSE mount at the gitdir's target, so the FUSE backend governs that `.git`.

- The linked session joins the daemon of the main worktree's mount as one of that daemon's
  sessions. The session's marker goes under that mount's directory, so that the reap counts the
  session, and the mount-time guard runs on the main root (`KoAgentFs`).
- `--reset` in the main worktree unmounts that FUSE mount, and every linked session's git then fails
  with `ENOTCONN`. Either record that failure beside the volume's behavior (`SECURITY.md`, "What
  the persistent volume holds"), or refuse the reset while a linked session uses that mount, as
  podman refuses the volume.
- Unverified: a bind of a subpath of the FUSE mount keeps the FUSE backend's positional
  classification. Lookups name the parent inode, so the bind should keep it. The mounted suite
  proves the classification before the bind is offered.
- The mount-path probe already asks about the target. The SELinux label question does not arise:
  the FUSE backend's mountpoint needs no relabel.


## Dependency upgrades

- [ ] Move to fuser 0.19.0; `Cargo.toml` requires 0.18. Its `CHANGELOG.md` lists breaking changes
  that reach this backend:
  - `open`, `create` and `setattr` gain a `kill_suid_gid` argument, for `FUSE_HANDLE_KILLPRIV_V2`.
  - `create`, `mkdir`, `mknod` and `symlink` gain an `Owner` argument, and `rename` an
    `Option<Owner>`.
  - `umount_and_join()` unmounts lazily as root on Linux and returns `EBUSY` while the filesystem
    is in use. The self-test in `src/main.rs` reports its error. `TestMount`'s `Drop` in
    `tests/common/mod.rs` discards it, so a passing mounted suite does not show that teardown
    succeeded.
  - The mounted suites (`../../doc/testing.md`) need a host or rig that can mount FUSE.
- [ ] Move to nix 0.32 together with or after fuser: fuser 0.19.0 still requires nix `^0.31`, so a
  direct nix 0.32 builds both.


## Deferred research

Timed to the work that needs it, so the findings are fresh when they are used.

- [ ] `fuse-backend-rs` (virtiofsd, Cloud Hypervisor) versus `fuser`, before investing in
  passthrough: it is the more battle-tested passthrough implementation.
- [ ] gVisor's gofer and virtiofsd, as prior art for fd-relative, TOCTOU-safe passthrough at scale.
- [ ] The podman machine's virtiofs cache modes, alongside the coherency premise above.
- [ ] Landlock to confine the daemon itself, so a bug in `ko-agent-fs` can reach only the backing
  directory. Defense in depth, not a boundary: the boundary is the policy.
- [ ] An optional no-symlink profile, only if staged review proves insufficient or users need a
  strict live view.
  - A complete profile must define existing links, and moves of directories that contain them.
  - It must then measure npm and pnpm bins, Python virtual environments, Bazel, Git-tracked links
    and native-library layouts. sbt falling back to copies settles only one consumer.


## Non-TODOs — settled, do not reopen without new evidence

- **Extended attributes.** Unimplemented, so the daemon answers `ENOSYS`.
  - The kernel rewrites that to `ENOTSUP` for the caller, and then never sends the operation again.
  - So programs read the mount as a filesystem with no extended attributes, an answer every
    xattr-aware program already knows how to take.
  - The cost is cosmetic: `cp -a` drops them silently (`verification-log.md`, "Extended
    attributes", has the run and why).
  - Implementing xattrs is a compatibility feature to schedule, not a regression to repair. The new
    evidence that reopens this is a program that complains, and the probe is what measures again
    then.

  Constraints before picking it up:
  - `setxattrat` arrived in Linux 6.13, and `f*xattr` on an `O_PATH` fd is `EBADF`. So whether a
    fd-relative call exists at all depends on the *daemon's* kernel.
  - This project's Debian 13 and podman floor (the README names it) do not set that kernel. They
    govern the container userspace, which the FUSE backend does not run in.
  - On a podman machine that kernel is Fedora CoreOS's: 7.1 as measured on 2026-08-14, so the call
    is present.
  - On native Linux it is the user's own, and nothing here bounds it. Debian 13 as a *host* is
    6.12, just under.
  - One path that works on both is `/proc/self/fd/<fd>` with the `l*xattr` calls, which is what
    libfuse's `passthrough_hp` does.
    - That is a magic-link path, in the one file that sets `RESOLVE_NO_MAGICLINKS` on purpose.
    - It is safe, because the fd is the daemon's own and never attacker-supplied. But the call
      site must justify it, so it does not look like an oversight.
  - `policy::Mutation` gains its xattr variants that day, which its doc comment already reserves.
    The adversarial tests follow ("Test infrastructure").
- **A supervisor watching the daemon.** A daemon that dies mid-session makes every access fail with
  `ENOTCONN` at `stat`.
  - There is no partial listing, no cached tree, and no fallback to an empty directory or the raw
    one.
  - It affects the workspace mount alone. Even shells die at spawn, because their working directory
    is inside the dead mount.
  - The failure is already total, loud and fail-closed. An outside program would only turn one
    obvious dead session into another. The user exits, and the reaper cleans up.
- **A Unicode normalization library in the policy core, or a mirrored case-fold table.** Settled by
  `../../policy/doc/security-research.md`, "Real-filesystem case-folding": the conservative superset
  plus the empirical test above, instead.
- **`RESOLVE_NO_XDEV`.** A mount the host placed inside the workspace should stay visible. Crossing
  into it is lateral, and `RESOLVE_IN_ROOT` already blocks escaping above the root.
- **A guard against inode-number reuse for *classification*.** Reusing a number for a recreated
  `(parent, name)` is safe for the policy.
  - The context comes from the names. The resolver serves a node only while it leads to the object
    recorded for it, without following a symlink (`fs.rs`, `open_ino`).
  - The one place identity enters classification is a second name of `.git` or
    `.ko-agent-sandbox`. There, a changed answer takes a new number (`fs.rs`, `policy_name`;
    `inode.rs`, `lookup`).
    - A reused number can make `lookup` record such a name as ordinary, between its separate
      `fstatat` calls. The resolver checks the siblings again before a mutation through such a name
      (`fs.rs`, `confirm_contexts`).
  - The stale-handle tests hold their handle one level below a recreated name. So what they measure
    is the FUSE backend's own `RESOLVE_NO_SYMLINKS` refusal, not a kernel or table artifact
    (`tests/mounted_mutate.rs`).
  - Reuse for *coherency* is a different question, and it is guarded: `lookup` gives a replaced
    object a new number, so it does not inherit the old one's page cache (`architecture.md`, "Inode
    model").
  - What stays advisory is `readdir`'s `d_ino`: the backing number, which differs from the
    synthetic `st_ino` that `getattr` returns. Aligning the two needs the per-entry lookup that
    READDIRPLUS would do (Performance).
  - The entry *type* is not advisory: a `DT_UNKNOWN` entry is stat'd for its real type, not assumed
    regular (`fs.rs`, `opendir`).
- **`FOPEN_DIRECT_IO` for coherency.** It would work, but it disables shared `mmap`, which git needs
  for `.git/index` and packfiles. `AUTO_INVAL_DATA` gets coherency without that cost.
- **An always-on nonzero cache TTL.** Real-time visibility in both directions is the defining
  requirement, so the default is 0 and there is no built-in value. "The cache-TTL option" above is
  the one exception, per workspace and opt-in, and it states what it exposes.
- **Blocking executable-bit changes.** This prevents only accidental direct POSIX execution.
  - Explicit interpreters and Windows bypass the bit, so it adds little beside read-only-by-default
    and staged review.
  - The mutation journal and apply plan report new executable bits and other mode changes.
  - Reopen enforcement only if those reports show a recurring accident worth the compatibility
    cost.
- **Making `ko-agent-fs` a general sandbox filesystem.** The narrow boundary is what makes it
  auditable (`architecture.md`, "What stays out of the audited core").
