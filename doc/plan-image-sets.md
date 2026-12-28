# Plan: image sets, built beside the default images

`--build` tags every image under a fixed name, so a jar built from a branch replaces the images
that the main worktree's jar launches, and that jar then refuses them ("not built from the sources
this launcher bundles"). This plan adds `--image-set=<name>` to `--build`, `--update` and
`--self-test`, which then build and test a second set of tags. A launch selects a set's images
with the existing `--image` and `--proxy-image`.

Two other pieces of state are shared between jars:

- The `--nesting=none` seccomp profile depends on the jar, so each launch derives its own
  ("Seccomp profile").
- The FUSE and BPF backends stay one installation per podman machine or Linux host. A set's build
  requires them to be this jar's build already ("Backends").

## Usage

    java -jar dist/ko-agent-sandbox.jar --build --image-set=foo
    java -jar dist/ko-agent-sandbox.jar --self-test --image-set=foo
    java -jar dist/ko-agent-sandbox.jar \
        --image=ko-agent-sandbox:foo --proxy-image=ko-agent-egress-proxy:foo claude
    java -jar dist/ko-agent-sandbox.jar --remove-image-set=foo

- `--image-set` is an operand of `--build`, `--update` and `--self-test`, beside `--no-bpf`. The
  options file cannot hold it, because no launch reads it.
- An empty value, or the name `latest`, selects the default images.
- A launch with `--image` warns, and does not refuse, when the image's bundle label differs from
  the jar's (`LauncherImages.bundleMismatch`). A set built by the same jar matches, so the launch
  prints nothing.

## Names

A set name matches `[a-z0-9]+([.-][a-z0-9]+)*`, at most 64 characters. `latest` is the default
set, and its names are today's names.

| Image | Default set (`latest`) | Set `V` |
|---|---|---|
| bases: `debian-temurin`, `debian-coursier`, `debian-graalvm` | `:latest-13-25` | `:V-13-25` |
| leaves: `ko-agent-sandbox`, `ko-agent-egress-proxy` | `:latest` | `:V` |
| caches: `ko-agent-sandbox-<stage>`, `ko-agent-egress-proxy-build` | `:cache` | `:V-cache` |
| self-test: `ko-agent-self-test` | `:latest` | `:V` |
| self-test cache: `ko-agent-self-test-build` | `:cache` | `:V-cache` |

- The base tag is `<set>-<Debian major>-<JDK major>`. A base tag's set is the tag without its last
  two `-` segments, so a name containing `-` still parses.
- `ImgTagVersion` becomes a function of the set: `latest-13-25` is `imgTag("latest")`.
- The set needs no tags for `ko-agent-fs`, `ko-agent-fs-build`, `ko-agent-bpf` or
  `ko-agent-bpf-build`, because a set's build compiles no backend.
- A set's build replaces whatever image holds the set's tags, as the default build does for
  `latest`. A custom image that a user tagged `ko-agent-sandbox:V` is therefore replaced.

## Builds

- `ImageBuilds.buildCommands`, `updateCommands`, `sandboxStageTagCommands` and
  `selfTestBuildCommands` take the set and tag with the names above. They pass the base tag as
  `IMG_TAG_VER`, which every `FROM` of a launcher base already takes.
- `container/ko-agent-self-test/Containerfile` takes the sandbox image as `ARG SANDBOX_IMAGE`,
  replacing `FROM ko-agent-sandbox:latest`. `SelfTestShare.probeRunCommand` and `BpfSelfTest` run
  the set's images.
- `remoteImagesForBuildCommands` receives the set's managed tags, so it treats the set's bases as
  local and pulls only the publishers' images.
- The bundle-label checks (`verifyBuiltBundleLabels`) and the uid/gid warm-up run on the set's
  images, unchanged otherwise.
- `--update` for a set refuses when the set's `debian-coursier` is missing or built from other
  sources, as `requireBaseFromBundledSources` refuses for the default set.
- The image-build lock and the cleanup journal stay shared. The lock serializes builds across
  sets, as it does across jars today (`ImageBuilds.withImageBuildLock`).

## Cleanup

A build removes what it superseded and never what another set holds.

- `staleVersionedBaseImageTags` treats a base tag as stale only when its set equals the build's
  set and its tag differs. Today every base tag other than the current one is stale, so the
  default build would remove a set's bases.
- `removeSupersededImages` protects every image id that any launcher tag of any set holds, not
  only the building set's. Two sets that hit the same build cache hold the same id, and a candidate
  from one set's previous build may be the other set's current image.
  - The journal may hold ids from an interrupted build of another set. The same protection covers
    them.
- The stale self-test classification (`staleSelfTestImages`) reads only the building set's self-test
  tags.
- `--remove-image-set=<name>` removes one set, under the image-build lock:
  - It untags the set's leaf, cache, base and self-test tags, then removes each image that no
    launcher tag holds afterwards. An image that a container still uses stays, with the existing
    retention note.
  - It refuses `latest`. README's "Uninstall" removes the default images.
  - It removes nothing else: workspace state, volumes and the backends belong to `--reset`,
    `--reset-all` and README's "Uninstall".
- README's "Uninstall" filters already match every set's tags (`reference=ko-agent-*`,
  `reference=debian-temurin`).

## Seccomp profile

`--build` and `--update` write one profile, `<state root>/seccomp/nesting-none.json`, which every
`--nesting=none` launch reads (`SeccompProfile.profileFile`). A launch refuses the profile unless
it holds the jar's `AddedRules` in order (`SeccompProfile.staleReason`). So when two jars'
`AddedRules` differ, a build of either makes the other's `--nesting=none` launches refuse.

The profile has two inputs: podman's installed default profile, which only podman's installation
decides, and `AddedRules`, which the jar decides. The plan stores the first where every jar shares
it, and applies the second at each launch.

- `--build` and `--update`, for any set, store podman's default profile as read at
  `<state root>/seccomp/podman-default.json`, replacing the file atomically.
  - Every jar reads the same default, so a build of any jar may replace the file. The replacement
    is how a podman upgrade's changes reach the next launches.
  - The build also derives a profile from the default once and discards it, so a default that the
    launcher cannot derive from still fails the build.
  - The build deletes `<state root>/seccomp/nesting-none.json`, which no launch reads any more.
- Each `--nesting=none` launch derives its profile from `podman-default.json` and its own
  `AddedRules`, in the launcher's process (`SeccompProfile.derived`). It writes the result to
  `<state root>/ruleset/<workspace id>/nesting-none.json`, replacing it atomically, and passes that
  path to `podman create`.
  - The workspace's directory is under the state root, which the podman machine shares, as the
    profile's current directory is (SECURITY.md, "The default's seccomp profile").
  - Concurrent launches in one workspace write the same bytes. A build that replaces
    `podman-default.json` during a launch gives the launch either the old or the new whole file.
  - `--reset` removes the workspace's directory together with its containers
    (`LauncherState.perWorkspaceStateRoots`), so the profile lasts as long as a container that
    uses it.
- A launch refuses when `podman-default.json` is missing, and tells the user to run `--build` or
  `--update`.
- A launch's profile always holds the launch's own `AddedRules`, so `staleReason` no longer guards
  the launch. The build's derivation keeps using it.

Nothing accumulates: the shared file depends only on podman, and each derived profile is deleted
with its workspace's state.

## Backends

The FUSE binaries and the BPF backend stay one installation per podman machine or
Linux host, in `~/.local/share/ko-agent-sandbox/` (in the podman machine on macOS and Windows).

- A set's `--build` builds and installs no backend.
- Before it builds anything, it runs the backend checks that a launch runs, and refuses where a
  launch would refuse the installed backends. Those checks include the FUSE binaries' `--version`
  against `KoAgentFs.bundledKoAgentFsSourceId`, and the BPF backend's `source-id` and kernel
  against `KoAgentBpf.requirementFailures`. `--no-bpf` skips the BPF checks.
- The refusal says that this jar's `ko-agent-fs` or BPF sources differ from the installed
  backend's, and that only the default `--build` replaces the backend, for every jar on the host.
- A branch that changes `ko-agent-fs/` therefore cannot build its own image set. A branch that
  changes only images, the launcher or the proxy can.
- `--self-test` for a set runs the BPF corpus and the share rows against the shared backend, which
  the build's check showed to be this jar's.

## Tests

Each item names what it shows.

- The tag table: every image name for `latest` equals today's constant, and every name for another
  set contains the set's name. This keeps the default set's images where today's builds left them.
- Name syntax: the parser accepts and refuses the edge cases (`-` inside, `.`, uppercase, 65
  characters, `latest`). A refused name never reaches a `-t` argument.
- Operands: `--build`, `--update` and `--self-test` accept `--image-set` beside `--no-bpf`, and a
  launch and the options file refuse it.
- Base-tag parsing: `a-b-13-25` belongs to set `a-b`, and a tag of another major version in the
  same set is stale.
- Stale bases: the default build keeps `debian-temurin:V-13-25`, and another set's build keeps
  `debian-temurin:latest-13-25`.
- Protection: a cleanup candidate that another set's tag holds is not removed, including a
  candidate from the journal.
- Build commands: for a set, every `-t` names the set's tag, every `IMG_TAG_VER` is the set's base
  tag, and no backend build or install command appears.
- The backend precondition: a set's build with a mismatched or missing FUSE or BPF source id
  refuses before any `podman build` runs; `--no-bpf` skips only the BPF checks.
- Self-test: the build passes `SANDBOX_IMAGE` with the set's sandbox image, and the run uses the
  set's self-test image.
- Seccomp, build: a build writes `podman-default.json`, fails on a default it cannot derive from,
  and deletes the state root's `nesting-none.json`.
- Seccomp, launch: a launch writes the profile in its workspace's directory, derived with its own
  `AddedRules`, and passes that path to `podman create`. A launch without `podman-default.json`
  refuses. Two jars whose `AddedRules` differ both launch after either one's build.
- Removal: `--remove-image-set` untags only the set's tags, keeps an image that another tag holds,
  and refuses `latest`.

## Documents to update

- README: the `--help` block, the `--build` section and a sentence in "Uninstall" naming
  `--remove-image-set`.
- SECURITY.md, "The default's seccomp profile": which step stores podman's default, which step
  derives the profile, and what a launch refuses.
- `LauncherImages.scala`'s comments on `ImgTagVersion`, the stale-base rule and the cleanup, and
  `SeccompProfile.scala`'s header comment.

## Maybe later: `--image-set` on a launch

This is unlikely to be implemented. A launch could accept `--image-set=V` in place of the two
references. It would select both images and refuse a stale one, as a launch refuses the default
images, since only a launcher build creates a set's tags.

## Deferred: per-set backends

A branch that changes `ko-agent-fs/` needs its own backend. Each of these is unmeasured:

- FUSE: an install directory per set looks sufficient, since each workspace runs its own daemon.
  Two sets on one workspace would share the workspace's mount directory
  (`KoAgentFs.koAgentFsMountDir`), whose name depends only on the workspace id.
- BPF: the controller keeps one preloaded program set per podman machine, and a session takes it by
  renaming its pin directory (`ko-agent-fs/bpf/doc/architecture.md`, "Lifecycle"). Two
  controllers would need separate pin directories.
- BPF: the kernel has ten cgroup LSM hook slots, one per distinct hook across the whole podman
  machine (`ko-agent-fs/bpf/doc/architecture.md`). A set whose programs attach a hook that the other
  backend's programs do not takes a further slot.
