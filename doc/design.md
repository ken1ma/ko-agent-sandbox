# Design decisions

What was decided and must not change silently:

- the words the documents share;
- the standing decisions, recorded so they stop being reopened;
- the properties verification has to separate;
- the prior art they were reviewed against;
- the principles to preserve.

TODO.md lists what remains to do, and SECURITY.md states the security model. `design-win.md`
holds the standing decisions that only Windows hosts motivate.

## Terminology

The documents share these words. Each word is defined in the document its entry names, and listed
here once:

- **workspace** — the host directory tree the launcher exposes to the sandbox: one directory, and
  later the directories `--add-dir` adds (`TODO.md`).
  - The tools around the launcher use the word for the directory a tool opens and acts in: Codex's
    `--sandbox read-only|workspace-write` and "the primary workspace", Antigravity's `--add-dir`
    ("a directory to the workspace"), VS Code's workspace and Workspace Trust.
  - **workspace root** — the directory the launcher starts in. The launcher mounts it at its own
    path, and it holds `.ko-agent-sandbox`. The root's path identifies the workspace: the id, the
    hash, the state directory and the trust entries.
  - **workspace mode** — how the sandbox's writes reach the workspace, selected by
    `--workspace=read-only|live` (`staged` in `plan-staged.md`). Each value names where writes
    land, or that they land nowhere.
    - Like `--egress=` and `--clipboard=`, the option names the thing and takes its mode.
    - The option never takes a path. The workspace root is the current directory, and `--add-dir`
      adds directories, as it does in Claude Code, Codex, Antigravity and Copilot.
    - The option is not `--project=`: Antigravity's `--project` takes the ID or name of a project
      of its own.
- **project** — always another system's concept, never the launcher's directory: sbt's
  `project/`, a Gradle multi-project build, a JetBrains project, Claude Code's project settings,
  the agents' `projects` keys and trust lists.
  - A workspace holds one or more projects or repositories, or none. The launcher selects the
    workspace's boundary rather than inferring it from a build or a repository.
- **host** — the user's computer, where the launcher runs: macOS, Windows or Linux.
  - A URL's host is another thing: the server that a rule or a request names. A sentence that
    also names the user's computer calls that server a destination, or qualifies it: an allowed,
    inspected, tunnel or model host.
  - `plan-ide-integration.md` keeps VS Code's name, Agent Host, for a process of its protocol.
- **podman machine** — the virtual machine in which podman runs the containers on macOS and
  Windows; under podman's WSL provider it is a WSL distribution
  ([README.md](../README.md#prerequisites)). A passage names it so at its first mention, not "the
  machine" or "the VM".
  - **native Linux** — a Linux host, where podman runs the containers without a podman machine.
    "The podman machine or the Linux host" names whichever runs the containers.
  - A statement about what one kernel covers, such as its hook slots, names the kernel: the podman
    machine's, or the host's on native Linux.
- **sandbox** — the container the agent runs in, rootless, as `nonroot`. SECURITY.md describes its
  boundary.
- **proxy** — the egress proxy, one per session in its own container. Every request of the session
  leaves through it (`egress-proxy.md`).
  - Under `--run-on-host`, a run-on-host proxy runs on the host beside it for each program and build
    directory, kept across the launch's commands, or for each command under Maven. The name is never
    shortened to "host proxy", which reads as a proxy for a remote host. A run-on-host proxy has
    rules of its own: `deny defaults`, the program's Maven Central host, and the file
    `.ko-agent-sandbox/run-on-host/<program>/egress/rule` (`run-on-host-internals.md`, "The
    command's egress proxy").
  - **rule, ruleset, profile** (`egress-proxy.md`):
    - A rule is a line of the workspace's `.ko-agent-sandbox/egress/rule`.
    - The ruleset is what a launch enforces: the defaults, the profile and the file resolved
      together. Every start prints it.
    - A profile is one of the three `--egress=` treatments.
    - Under `--run-on-host`, a profile is also a Seatbelt profile, the generated sandbox a host
      command runs under. Each document names which kind of profile it means.
  - **grant word** — what a rule permits at its URL: `tunnel`, `read`, `git-fetch`, `method=`
    (`egress-proxy.md`, "The rule file").
  - **tunnel, inspected** — the two treatments of an allowed host (SECURITY.md, "Reading without
    being able to write"):
    - A tunnel leaves the application traffic opaque after the TLS identity check.
    - On an inspected host, the proxy terminates TLS and decides each request against its grants.
    - Use `tunnel` for the grant and the host treatment in code and output.
    - Keep `opaque` for application traffic the proxy does not decrypt or inspect. A CONNECT tunnel
      can also carry inspected traffic, so the transport description needs that distinction.
- **boundary directory** — `.ko-agent-sandbox`. The launcher reads it on the host before launch,
  and it is unwritable in every workspace mode (SECURITY.md, "Why the rules are per workspace, in
  the workspace, and read-only").
- **FUSE backend** — `ko-agent-fs-fuse`, the FUSE daemon whose mount the workspace is shared
  through. It refuses the Git entries and links a session must not write
  (`../ko-agent-fs/fuse/doc/architecture.md`). The other workspace backend is the BPF backend
  (`bpf-lsm-cgroup.md`).
- **launch** — one invocation of the launcher for one workspace, from its command line to the
  sandbox's end. The run and the session are its two views.
- **run** — the launch as the host sees it: the objects created for it.
  - The two networks and the proxy and sandbox containers are removed when the run ends.
  - The `run-<suffix>` directory holds the run's mount sources: the inspection leaf and its key,
    the CA, the assembled instructions, the JDK trust files and the resolved file rules. Under the
    BPF backend it also holds the placement report, until the launch reads the report. A later
    launch or a reset sweeps it.
  - The run's audit log is written per run and kept until pruned (`egress-proxy.md`, "Audit what
    has been allowed or denied").
- **session** — the same interval seen from inside: the agent's time in the sandbox container, what
  it can reach, and what outlives it. Examples are the agent state kept across sessions, concurrent
  sessions of one workspace, and what this session may do.
- **launcher** — the program run on the host: the jar, or the native image built from it. The
  launcher builds the images, creates a run's objects and keeps its state under the host's state
  directory ([README.md](../README.md#reference)).
- **reaper** — the detached shell the launcher spawns before it execs podman
  (`SandboxLifecycle.scala`).
  - The reaper waits for the sandbox container to stop. The reaper then removes the proxy container
    and the networks the run created.
  - A launch that stays resident, on Windows or after a failed spawn, removes those objects itself.
- **clipboard relay, microphone relay, runner** — host processes that answer requests the sandbox
  makes through a FIFO under `~/.local/state/ko-agent-sandbox`, never through a listener. "Broker"
  is reserved for the credential sense ("No general capability broker", "Credential brokering at the
  egress proxy").
  - The clipboard relay copies between the host clipboard and the sandbox (SECURITY.md,
    "Clipboard").
  - The microphone relay, under `--audio=mic`, forwards the host microphone into the sandbox's audio
    server while a process there records (SECURITY.md, "Mic"; `mic.md`).
  - The runner, one per session, dispatches each host command and owns the processes it starts
    (`run-on-host-internals.md`).
- **shim, supervisor, command** — under `--run-on-host`:
  - The shim is `ko-sandbox-run-on-host` inside the sandbox. The shim sends one command to the
    runner.
  - The supervisor is the launcher process the runner spawns for that command on the host. The
    supervisor runs the program under its Seatbelt profile.
  - A command session is the supervisor's own record of that one invocation. The command session
    sits beside the runner's session for the launch (`run-on-host-internals.md`, "The command's
    lifetime and environment").
  - The leader is the process `RunOnHostSession.registeredSpawn` starts for a command, a proxy, an
    sbt server or a mill daemon's starter. The leader leads its own process group, registers the
    group and publishes the exit of what it ran.
  - The lock holder is the process `RunOnHostSession.lockedSpawn` starts. The lock holder takes the
    build lock and execs the supervisor, which keeps holding the lock.

## Standing design decisions

Each decision says what is fixed and why.

- A named revisit condition records the anticipated reason to reopen a decision.
- Without one, reopening a decision takes a new requirement, or evidence that an assumption or
  security argument the decision rests on no longer holds. Nothing less reopens a decision.

### No richer rule format

The rules stay three fixed profiles over one file, `rule`, in the grammar that `doc/egress-proxy.md`
spells out:

- `allow` and `deny` lines naming URLs;
- a few fixed grant words;
- no pattern except the taking-away subtree;
- no open vocabulary;
- no `--egress` profile for each combination of presets: the three profiles stay, and
  `--egress-preset` selects the presets that `deny-unless-selected` and `deny-unless-allowed`
  admit.
  - Every preset holds a model provider's endpoints, so `deny-unless-selected` admits what the
    selected providers' hosts serve, such as Copilot's forge writes through its MCP endpoint
    (`defaults/preset/github`). A preset of any other service widens that profile, and is a
    decision to record here first.
  - A workspace defines no preset: `egress/` accepts only `rule`, and the proxy image fixes the
    names (`RulesetHelper.Presets`).
    - Under `deny-unless-allowed`, a workspace preset would only name lines that the rule file can
      already hold.
    - Under `deny-unless-selected`, `--egress-preset` would admit hosts that the repository chose.
      The profile ignores the file's `allow` lines to refuse exactly that widening.
    - The cost: each workspace's rule file repeats its host list, and a session that needs a host
      beyond its presets uses `deny-unless-allowed` with `deny defaults`.
    - Revisit with a preset directory that the host user owns beside the options file, never in
      the workspace.

The model is a small part of OpenBSD's policy languages, chosen as precedent, not as a
compatibility target:

- PF evaluates rules in textual order, and the last matching rule decides. So the restrictive
  ordering puts a broad block before its exceptions.
- relayd applies the same model at the application layer, to HTTP requests by method, path and
  host. relayd reached the model by replacing its own earlier design (the commit below):
  - Until 2014, its HTTP filtering was per-header protocol directives, matched by name with no
    order among them.
  - Reyk Floeter replaced them with linear last-matching `pass`/`block` rules "inspired by pf".
- doas uses the same ordering at a smaller scale: `permit`/`deny`, the last match wins, and no match
  denies. doas is the precedent for keeping the vocabulary this small.

That history is why this grammar has textual order and no specificity precedence:

- A later root `deny` beats an earlier `/api/` allow of the same grant, however specific the path.
  A most-specific-wins rule would allow the request.
- Preset rules follow the same ordering, regardless of where earlier grants came from
  (`egress-proxy.md`, "The rule file", defines their expansion).

The lessons kept:

- The file's order is its meaning: broad restrictions precede their narrower exceptions.
- The resolved ruleset may compile the rules into host and path scopes. That compilation must not
  change their simple ordered meaning.
  - PF keeps the same discipline for its skip steps.
  - Here the tests' plain ordered evaluator holds it: the tests check the ruleset against that
    evaluator over a drawn domain.
- doas's `-C` evaluates the file against a hypothetical command, through the code that would enforce
  it. doas's `-C` is the precedent for the request-level explanation that TODO.md defers. The
  enforcing resolver drives that explanation, never a second interpretation of the file.

What is deliberately not borrowed:

- A path on `deny`: a denial by path fails open against the origin's canonicalization.
  - An HTTP origin, not the proxy, is the final authority on how a path reads.
  - PF's block on a network is safe, because the kernel is the one authority on what an address
    means.
- PF's `quick`, relayd's `match`, and IAM's deny-overrides. Each is a second kind of rule behavior:
  a precedence apart from the order, or a denial that no later line can undo.
- relayd's unmatched-filter default: the profile system takes its place.
- First-match evaluation, as in Squid and nginx, which reads the exception before the rule.
- A wildcard on the granting side.

The decision behind the grammar: the syntax alone decides the file's meaning, not the workspace's
choices. `tunnel` is right there for a workspace to make those choices. Restricting the grammar
further would add no security about what a reviewed workspace may open. Syntax alone means:

- one parser, and one resolver, which the launcher's dry run executes;
- exact hosts, so a grant is enumerable and the leaf certificate can name it;
- a refused launch for every ambiguity.

A URL is the form every comparable project's operator already writes. A path on the granting side
is what every one of those projects has been asked for: the multi-tenant host a workspace adds for
one tenant's content, its own bucket, or one owner on a forge.

- sandbox-runtime's open request names `storage.googleapis.com` and `raw.githubusercontent.com`:
  https://github.com/anthropic-experimental/sandbox-runtime/issues/468
- Copilot's coding-agent firewall accepts a URL entry beside a domain:
  https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall
- coder/boundary has path rules: https://github.com/coder/boundary
- OpenBSD pf.conf(5), relayd.conf(5), doas.conf(5) and doas(1); relayd's move to last-matching
  rules, 2014-07-09: https://github.com/openbsd/src/commit/cb8b0e5645

SECURITY.md has the reasoning ("Adding hosts, not patterns"), and `resolveRuleset` enforces it. The
failure classes kept out are well attested:

- a validator and a runtime that read one configuration differently;
- an allow that silently overrides a deny. Here the later line decides, in the order written, and a
  denial names a host or a subtree whole.

Attested in:

- https://github.com/docker/sbx-releases/issues/410
- https://github.com/anthropic-experimental/sandbox-runtime/issues/434
- https://github.com/anthropic-experimental/sandbox-runtime/issues/122
- https://github.com/anthropic-experimental/sandbox-runtime/issues/154
- https://github.com/anthropic-experimental/sandbox-runtime/issues/432
- https://github.com/stripe/smokescreen/issues/236

Do not add a wildcard on the granting side, a second precedence, a richer pattern language, or
a grant word outside the closed set without a concrete need that outweighs the added attack surface.

The file rules (`file-rules.md`) apply the same model to names. `read-only` and `writable` lines
apply in order over the launcher's defaults, and the last line naming an entry or an ancestor
decides. The lines carry no path pattern beyond `*` within a component:

- A name matches at any depth, as `.git` does. A line anchored at the root would miss a nested
  folder, which the programs read when you open or enter it.
- The workspace policy folds the name as it folds `.git`. The FUSE backend decides each entry at
  lookup, from its parent's context and its own name. A richer language would need a path, which no
  inode stores.
- An outermost-wins or most-specific-wins order would be a second precedence. The ordered form
  already makes `node_modules` the exception with its last line.
- The file rules differ from `egress/rule` in two ways (SECURITY.md, "Adding hosts, not patterns"):
  - They carry one bit instead of grant words.
  - `read-only` may name a path, since the workspace policy, not an origin, decides how a name
    reads.

### No approve-on-miss prompt for a refused host

Codex, Gemini CLI's "sandbox expansion" and Copilot's `allowBypass` answer a refused request with
a prompt to widen the rules. This launcher does not:

- A prompt is a prompt-injection target.
- A grant made through a prompt widens the rules mid-session. That grant is harder to review than a
  line committed to the repository and applied at launch.

The rules stay launch-only. A refusal's `403` body names the step (`RefusalAdvice` in the proxy).
The user then adds the `allow` line to `.ko-agent-sandbox/egress/rule` on the host and relaunches.

- https://github.com/openai/codex/issues/22387 — no DNS inside the sandbox surprised users
- https://github.com/google-gemini/gemini-cli/issues/23875 — network off by default read as
  "sandbox unusable"

### Sign-in

A browser callback to 127.0.0.1 reaches the host, while the agent listens inside the container.
The supported device-code and pasted-code sign-ins need no callback listener exposed to the
host. [README.md](../README.md#running-command) gives each agent’s sign-in steps.

### A workspace can replace what the image says about how to work

A session receives two sets of agent instructions besides the workspace's own:

- the image's `AGENTS-SANDBOX.md`, which says what a workspace cannot know about itself;
- the launcher's "What this session may do", which a workspace must not be trusted to declare.

The image's entrypoint writes both into one file under `~/.local/state/ko-agent-sandbox` at each
start, and every installed agent's own instruction file links to that file
(`ko-sandbox-entrypoint`). A session can write the file, as it can repoint an agent's own link,
such as `~/.codex/AGENTS.md`. The instructions enforce nothing: the container refuses what they say
it refuses.

How an agent writes, codes, reviews and uses git is each workspace's choice. That choice goes in
the workspace's own instruction files, which each installed agent reads without the launcher's
help ([agent-settings.md](agent-settings.md#adding-project-instructions)).

The image may tell an agent what to do, such as to offer a review after a change, only in a form
that a workspace can replace:

- `AGENTS-SANDBOX.md` opens by telling the agent to follow the workspace's instructions where they
  and the file disagree on what to do. So a line in the workspace's instructions replaces any
  instruction of the file, and the file itself says which of the two to follow.
  - The image's file loads unconditionally, for `claude` from the managed-policy location, and a
    workspace cannot remove a sentence from it.
  - Where two instruction files contradict each other, Claude Code may follow either
    (https://code.claude.com/docs/en/memory, "Write effective instructions").
  - Measured with `claude` 2.1.331 and `codex` 0.172.0, each run once without a terminal on the
    same request in a project under `~`: with the line "Do not offer a review" in the project's
    `AGENTS.md`, neither agent offers a review after its change, and without the line both do.
  - The sentence covers the whole file as the agent reads it, the launcher's appended section
    included. What the file says the container refuses is enforced and stays refused.
  - The file also says what to report to the user, such as a refused operation or a needed
    credential, and a session can edit the workspace's instruction files (below). So a session
    can withdraw those instructions too, for the sessions after it.
  - Not chosen: the condition on single instructions, such as the offer of a review alone. Each
    instruction would need a judgement of whether it is a default.
- A mechanism that the image adds for how to work, such as a hook that asks a question, takes a
  replacement for its text and does nothing where the replacement is empty. The image has no such
  mechanism, and `TODO.md` plans one ("A managed Stop hook that asks the host user's question").

A session can edit the workspace's instruction files, and a later session reads the edit. The
launcher does not prevent that: instruction files change no enforcement.

### No following symlinks at sandbox setup

The launcher refuses the launch when any of these is a symlink: `.ko-agent-sandbox`, an entry of it
(`egress`, `file` or `run-on-host`), or a file inside an entry (`boundaryDirRefusal`,
`ruleDirectoryRefusal`, `RunOnHostPrereqs.readProgramRules`, tested). The workspace policy refuses
to serve a workspace whose `.git` is a symlink. The workspace policy keeps a `.git/hooks`
symlinked to a directory inside the workspace read-only instead
(`../ko-agent-fs/policy/doc/git-metadata.md`, "Relocated hook directories").

- The launcher reads the rules on the host. So a repository-controlled link would choose which host
  file the launcher reads as this workspace's rules.
- Following the link would make the protected paths depend on where the link points at launch
  time.
- The launcher's refusal is loud, names the path, and comes before the launcher creates anything.
  So setup writes nothing through a pre-seeded link (tested: "a refused symlink form leaves no
  artifact through the link").
- The workspace root itself is `toRealPath()`-canonical before any of this.

Prior art for both failure cases, a sandbox that crashed mid-setup on a symlink, and setup code
whose mount-target creation wrote through a symlink to paths outside its root:

- https://github.com/anthropic-experimental/sandbox-runtime/issues/221
- https://github.com/bazelbuild/bazel/issues/28515

The cost:

- A workspace whose `.git` is a symlink cannot be sandboxed writable as-is.
- A workspace with a symlink at or inside `.ko-agent-sandbox` cannot be launched.
- The user of such a workspace replaces the link with a real directory or file first.

Accept that cost rather than following links.

### No repository-controlled host executable resolution

The launcher resolves `podman`, `getenforce`, `stat` and the clipboard programs through `PATH`
entries that are absolute **and** outside the workspace (`HostCommands.findOnPath`). The reaper
receives the resolved path as an argument. So those invocations consult neither `PATH` nor, on
Windows, CreateProcess's implicit current-directory search.

- The `sh` scripts the launcher prefixes with `HostCommands.withScriptPath` find what they run
  through a fixed `PATH` of system directories (`ScriptPath`).
- `--run-on-host` starts the macOS programs it observes processes with, `ps`, `pgrep` and
  `lsof`, by absolute path (`RunOnHostSession.HostProcesses`). The launcher starts `/bin/kill` and
  `/usr/bin/sandbox-exec` by absolute path too.

Absoluteness is not consent, and a repository must never supply the host's container runtime. So
both halves of that filter are necessary; `findOnPath`'s comment explains why. Prior art:

- https://github.com/docker/sbx-releases/issues/392

### No command-name safe lists

`git`, `npm`, `python`, build programs, MCP servers, and other "normal" programs can execute
repository-controlled behavior. The outer container and network boundary should contain them all,
instead of trying to classify command names as safe.

### No generic "GET is safe, POST is dangerous" rule

Inspection enforces method and path grants; it does not establish that a request is harmless.
SECURITY.md explains the limits ("Exfiltration through allowed network traffic").

### No per-repository `GitRead(repository)` grant

The ruleset names destinations, and its grant words name operations. Nothing names a repository:
public reading is meant to be broad, and the sandbox holds no credential that a finer grant would
attenuate. SECURITY.md has the argument and the one condition that would reopen this decision ("Why
the ruleset is not a capability system").

### No masking of secret-named files in the workspace

Gemini CLI, Codex CLI, clampdown and sandbox-runtime hide or empty `.env`, `.env.*`, `*.pem` and the
like inside the sandbox. Here the boundary is different: the workspace is hostile data, and nothing
credentialed goes in (SECURITY.md, "Credential theft"). A name mask leaves that boundary where it
is:

- A mask hides one class of files by name. A secret under any other name, in `config.yaml`, or in
  git history stays visible.
- A mask applies to every workspace to protect the few that store a credential under such a name:
  - a default `.env` mask breaks tests that read `.env`;
  - the first `-name .env` removes the protection;
  - the user who commits a credential is the one least likely to review a third boundary file in
    `.ko-agent-sandbox`.
- Password-protected containers (`*.p12`, `*.pfx`) are inert without the password, and these
  formats have no standard password file or environment-variable name.

Keep the rule procedural: a credential in the workspace violates the operating model, and keeping
it out is the user's job. A `deny` of the forge in `egress/rule` removes one way to use a forge
token left there, not the risk: every allowed host is a possible recipient of what the sandbox
holds.

### A `--run-on-host` limit, not a stricter form

Every session gets the same file rules, with `writable node_modules` among the defaults. Under
`--run-on-host`, a host command can carry a listed file out of `node_modules` (`file-rules.md`,
"Under `--run-on-host`", states the limit). The limit is a cost of `--run-on-host`, like the
workspace that a host command writes under `--workspace=read-only` (SECURITY.md, "Run on host").

The alternative weighed is a strict form under `--run-on-host`, in which a `writable` line only
cancels an earlier `read-only` line of the same name. The strict form closes the limit, and costs:

- npm would install a package without a file of a listed name that the package carries, with a
  warning. The measured packages carry such development leftovers (`file-rules.md`,
  "Measurements").
- `writable` lines would hold in one kind of session and not the other: a second meaning of
  `writable` for the reader to keep in mind.
- A session with `--run-on-host` and a session without it could not share a FUSE mount, since
  their rules differ.

Revisit when `../src/probe/seatbelt-semantics.sh` E13-E16 find a rule that refuses a move out of
`node_modules` but leaves npm's renames and `rmdir` there. Such a rule would close the limit.

### Read-only mounts over the protected entries are not a backend

The cheapest writable session would bind the workspace directly and mount `.git/config`,
`.git/hooks` and `.ko-agent-sandbox` back over themselves read-only. A read-only bind mount
protects the path it is mounted at, from the moment of the launch. That leaves these gaps:

- A host program that replaces a mounted file takes the protection with it. A rename over the file
  is how `git config` and most editors write. No mount prevents this.
  - Measured on a macOS podman machine: about two seconds later, the session writes the host's new
    file through the writable parent, while the mount stays listed in the session's mount table.
- The mounts are chosen at launch, for the repository at the workspace root.
  - A repository nested deeper, by the host or by the session, has no mounts. A repository the
    session creates mid-session cannot get any.
  - A policy that judges each operation protects every repository's entries at any depth. The
    backend of `bpf-lsm-cgroup.md` does this, and so does the FUSE backend.
- On an NTFS volume with 8.3 names, `.git` is also `GIT~1`, and `.ko-agent-sandbox` is also
  `KO-AGE~1`. A path through the short name does not pass the mount.
  - Measured on Windows Server 2025 with podman 6.1.0: appends to `.git/config` and
    `.ko-agent-sandbox/egress/rule` and a `touch` under `.git/hooks` fail with
    `Read-only file system`. The same three through `GIT~1` and `KO-AGE~1` succeed and reach the
    host's files.
  - Closing the gap takes a second mount per guarded entry, at a name the volume generated, read
    from the host at launch. The first two items apply to that mount too.
- A workspace with no repository needs an empty directory mounted at `.git`. An absent
  `.ko-agent-sandbox` needs one as well. Without them, the session could create either.
  - The container runtime creates those mount targets in the workspace. No launch otherwise makes
    that change to the user's tree (SECURITY.md, "Silent changes to what you own").
  - On Windows, the created `.git` has a short name of its own. Through that short name, the
    session lays out the repository that the mount was there to prevent.
- On an SELinux-enforcing host, the container reads a bind mount only under `:Z`, which relabels
  the workspace tree recursively.

What serves instead:

- `--workspace=read-only` is the read-only session, with no policy to enforce.
- The probes that need a plain bind mount as their writable control run one outside the launcher
  (`../ko-agent-fs/bench/plain-bind.sh`).
- `../ko-agent-fs/fuse/doc/verification-log.md` measures the FUSE backend's cost ("The cost of a
  path walk").
- `bpf-lsm-cgroup.md` is the backend that mounts the workspace directory itself and judges each
  operation in the kernel instead: `--workspace=live,bpf` on the podman machines.
- `bpf` is the default backend (`bpf-lsm-cgroup.md`, "Launches").

### No DLP/entropy/LLM firewall

Such a firewall would be incomplete against encoding, timing, allowed-host selection and
protocol-specific channels. Such a firewall would also add false positives and another complex
policy engine. Destination restriction remains the primary exfiltration control.

### No profile that allows hosts no rule names

Every profile reaches the hosts its ruleset lists and nothing else. A rule file cannot grant a
pattern (SECURITY.md, "Adding hosts, not patterns"). A profile that reads every public host that no
line denies is rejected:

- Inspecting a host that no rule names needs a leaf issued at its first connection. That needs a CA
  key inside the proxy container, the process facing the internet.
  - A compromised proxy could then issue a certificate for an opaque tunnel host and intercept
    model traffic or provider tokens.
  - With the CA key on the host, the proxy holds one leaf naming the inspected set and can issue
    nothing.
- Such a profile, selected on the launch command line, leaves no trace in the repository. A
  reviewer of `.ko-agent-sandbox/egress/rule` sees a narrower policy than the session runs.
- Work whose hosts cannot be listed in advance has a form that the rule file can list: a fetcher
  the user runs, granted `read` by one line, which fetches the URL its query names.
  - The fetcher then holds the policy that the proxy cannot apply to the URL: the private-address
    refusal and any per-domain denial.
  - The audit log records the fetcher's URL, with the target in the query.

### No upstream-proxy discovery, exclusions, chaining or negotiated authentication

`HTTPS_PROXY` is the whole upstream-proxy contract (`egress-proxy.md`, "Through an upstream
proxy"). Each of these stays out of it for a reason of its own:

- OS proxy discovery and PAC files: ambient or executable host state would choose a launch's
  transport, and that choice would appear nowhere the user reads.
- `NO_PROXY` and per-origin direct exceptions: each is a second path around the upstream
  transport, and one that a failure could widen.
- Hostname-form upstream CONNECT: some upstream proxies allow only a hostname authority and refuse
  a numeric one.
  - The launcher reports that incompatibility, and never works around it by sending the name.
  - Given the name, the upstream proxy would resolve the origin itself. That severs the proof that
    the address checked for private ranges is the one reached. The upstream proxy's resolver would
    also join the trusted computing base.
- More than one hop, SOCKS, NTLM, Kerberos and Negotiate: each adds a handshake, an identity broker
  or a chain-attribution question that no present deployment needs. A static `Basic` value is the
  only authentication.
- A credential outside the variable's own userinfo: the launcher never parses the credential, so
  the credential is in no argument, banner, log line or error, and the proxy is its one reader. A
  second source would need a second reader.

### WebSocket only at a path that a line names

Considered: relaying a WebSocket on any inspected host after checking the upgrade request's
headers. Chosen instead: the `upgrade=websocket` grant, at a path that a line names
(`egress-proxy.md`, "The rule file"). Claude Code's `/voice` streams over a WebSocket to
`api.anthropic.com` (`mic.md`, "Claude Code"), so inspecting that host without the grant would end
`/voice`.

- A WebSocket matters only on an inspected host; on a tunnel it passes as bytes.
- After the `101`, the proxy relays decrypted bytes without applying method and path grants. That
  is a third treatment beside inspected and tunnel, and a line confines it to the path that a
  feature needs. The launch's widening report shows a workspace's line.
- The relay starts only after a `101` whose `Sec-WebSocket-Accept` matches the request's key. So
  up to the switch, the connection still carries one request that the proxy reads (`SECURITY.md`,
  "Reading without being able to write").
- A grant at a host's root would let any client move its traffic into streams that the log shows
  as one line each. The defaults grant at a path, never at a root (`agent-measurement.md`,
  "Rules").
- The Codex CLI's built-in provider opens a WebSocket to its model host, and falls back to HTTP
  after the refusal (`ko-agent-egress-proxy/doc/preset/openai-evidence.md` has the
  measurement). Its hosts take no grant while the fallback works: with the grant, the log would
  show one line per connection in place of a line per request.
  - A `403` costs each new Codex process about seven seconds and seven refused upgrades before the
    fallback. So the proxy answers a refused handshake at `chatgpt.com`'s
    `/backend-api/codex/responses` with `426`, on which Codex falls back at once.
  - That `426` breaks RFC 9110's rule that a `426` names, in `Upgrade`, a protocol the server would
    accept: the proxy accepts none, and sends no `Upgrade` field.
  - The host and path select the `426`, not the User-Agent, which differs by Codex's entry point
    and release. `/v1/responses` on `api.openai.com` keeps the `403`, since other OpenAI clients
    use it, so Codex under an API key still spends the retries.
  - The client's `supports_websockets = false` cannot be set for that provider: codex-cli 0.169.0
    keeps a built-in provider's routing and accepts only `model_catalog_url` from an override
    (`codex-rs/model-provider-info/src/lib.rs`, `merge_configured_providers`).
  - The image's Codex configuration defines no custom `[model_providers.<name>]` with
    `supports_websockets = false` either. The image would then select a provider for every user,
    and follow Codex's configuration schema across releases.
- Copilot CLI opens a WebSocket at its plan host's `/responses`, and after the `403` sends the
  turn over HTTP at once (`ko-agent-egress-proxy/doc/preset/github-evidence.md` has the
  measurement). Its hosts take no grant, for Codex's reason above.
- The binaries of the other installed agents hold no `wss://` literal for a model host.
  - `claude` holds one for its Remote Control bridge, `bridge.claudeusercontent.com`, which no
    default rule allows.
  - A URL built at run time escapes that search.

Revisit the Codex or Copilot hosts' missing grant if one of that agent's turns fails on the HTTP
fallback, or the provider drops the HTTP path. Remove the `426` once Codex gains an HTTPS-only
option (openai/codex #27381) or stops retrying before the fallback (#19821), and a measurement shows
that a `403` costs no retries.

### Model hosts inspected by default

Considered: keeping the agents' model and login hosts as tunnels. Chosen instead: the defaults
inspect each agent's model and login hosts once a measurement shows that the agent's client works
over an inspected connection (`agent-measurement.md`).

- Under a tunnel, an upload to a model host under an attacker's key leaves one `CONNECT` line,
  and nothing tells it from a turn (SECURITY.md, "Exfiltration through allowed network traffic").
  Inspected, each request is a line with its path, size, client and credential index.
- The proxy already reads forge tokens in plaintext on the inspected `api.github.com`, and a forge
  token rates above a model token ("Credential brokering at the egress proxy").
- agy's control-plane writes share its model host, such as `writeTrajectoryAcls` beside
  `streamGenerateContent`. Inspected, each write is a line with its path, as Copilot's GitHub MCP
  calls are.

Inspection reads no conversation for intent ("No DLP/entropy/LLM firewall"). Inspection alone
refuses no foreign key: refusing that key needs the session's own key, which a preset credential
or a declared login supplies ("Refusing another credential at a credential-locked host").

The costs, accepted:

- The proxy holds every inspected model request's conversation and provider token in memory, in
  plaintext, whether or not the launch selects a credential. No launch asks for consent, and the
  banner's `<n> inspected, <m> tunnel` counts are its only mention.
- Returning a host to a tunnel takes a workspace's whole ruleset: `deny defaults` and a `tunnel`
  line of its own (`egress-proxy.md`, "The rule file"). `deny-unless-selected` ignores both lines,
  so under that profile an inspected host has no way back. A client release that fails over
  inspection leaves the user no lighter way back.

Not done:

- Refusing paths on a model host, such as a Files API endpoint, beyond a brokered login's few
  writes that answer with a new credential. Such a refusal is a per-release contract with each CLI
  ("Credential brokering at the egress proxy"), and a storage behavior added at an allowed endpoint
  reopens the attack ("Preset credentials", "Left open"). The login catalog accepts that contract
  for its few routes alone ("Brokered agent logins").
- Logging a credential's value, prefix or digest. The credential index tells a reader the one fact
  needed: that the credential changed.
- Removing query values from the logged target. The URL is the message that an allowed `GET`
  carries, and the log records it whole (SECURITY.md, "The audit line grammar"). So a host whose
  client sends its credential in the query stays a tunnel.
- A launch option that returns the model hosts to tunnels. A host's treatment is chosen in the
  ruleset alone, where a reviewer of the rule file reads it. So a launch that brokers a login
  refuses a ruleset that makes one of the login's hosts a tunnel, rather than overriding the line
  ("Brokered agent logins").
- Request headers beyond the `User-Agent` and the credential as log fields. Claude Code's hint
  headers wait in `TODO.md` ("Deferred — Claude Code's hint headers on the audit line"). Neither
  Codex's nor Copilot CLI's documentation names a request header (read 2026-09-28). Revisit per
  agent with a documented header list.
- Any log field from a body, beyond a brokered login's marks, which hold a login's name from the
  catalog, a fixed word or a count, never text from a body, and the report of the volume's logins,
  which holds each login's email address, account ID and names (SECURITY.md, "The audit line
  grammar"; "Brokered agent logins").
- A relay change for a client that fails the measurement, beyond the `upgrade=websocket` grant.
- Any `upgrade=` value but `websocket`. Cleartext HTTP/2 (`h2c`) would turn the one request into a
  stream of requests that the proxy does not read.

### No inspecting every allowed host

The defaults inspect an agent's model hosts once the agent's client passes a measurement over an
inspected connection ("Model hosts inspected by default"). That is no reason to terminate
TLS everywhere and drop `tunnel`. Terminating TLS everywhere would have these costs, the most
serious first:

- It would break the agents whose clients an inspected connection cannot carry.
  - A certificate-pinned client cannot be terminated at all.
  - An HTTP/2-only client needs a relay that the proxy lacks, and a WebSocket client needs a line
    for each path it streams at.
  - The measurement finds these clients one agent at a time. Each provider's evidence file records
    the result (`agent-measurement.md`, "The agents, in order").
- It would take away a workspace's way to keep a host out of the proxy's plaintext view: a
  `tunnel` line of its own, under `deny defaults` for a host the defaults inspect.
  - For a measured model host, the defaults accept that view without a per-launch consent
    ("Model hosts inspected by default").
  - SECURITY.md has the exposure ("Not defended", "What is inside TLS").
- It would gain no substitution at a signed cloud API, where no header holds a value to
  substitute, while costing every request a handshake ("Credential brokering at the egress
  proxy").

Revisit per agent, with that agent's measurement (`agent-measurement.md`, "The agents, in order").

### No HTTP query endpoint on the proxy

Considered: the RFC 9110 request `OPTIONS * HTTP/1.1` with `Max-Forwards: 0` and a custom query
header, which the live proxy would answer with the ruleset in force. Rejected:

- Every consumer already gets that answer from the proxy's own `--print-ruleset` dry run:
  `--egress-effective`, the launch banner and `KO_AGENT_SANDBOX_EGRESS_RULESET`.
- The launcher cannot use a live query anyway. The rules must be validated and the leaf issued
  before the proxy container exists, since the leaf is a mount fixed at `podman create`.
- The endpoint would add a second parsed request format at the enforcement point, against its
  CONNECT-only, one-request rule, for information already delivered.

`Max-Forwards` itself creates no obligation here. `Max-Forwards` binds a proxy that *forwards*
OPTIONS/TRACE, and this proxy never does:

- The proxy layer refuses every request that is not CONNECT.
- Both methods are refused inside inspected tunnels.
- An opaque tunnel is not an HTTP hop at all.

The run-on-host supervisor does send that request, and the request is no query endpoint:

- The proxy parses nothing of the request and refuses it, as it refuses any request that is not
  CONNECT. The supervisor reads the refusal itself.
- After a write to the audit log failed, every refusal is a `403` whose `Proxy-Status` names that
  reason (`SECURITY.md`, "Egress proxy"). The log cannot record the reason, and a program need not
  print it (`run-on-host-internals.md`, "Refusals").
- The supervisor sends no CONNECT, so that a proxy that is still logging records no refused host
  for it.
- The supervisor sends `Max-Forwards: 0` for a recipient that is not this proxy
  (`RunOnHostProxy.unwritableProxyLog`).

### Proxy-Status on the proxy's own responses

The proxy puts RFC 9209's response field on every response it generates itself, and on none that it
relays. The proxy generates the responses to a refusal, a malformed request, a failed origin leg,
the connection limit, a brokered login's checked response that it does not forward, and the `100`
with which it answers `Expect: 100-continue` at a login's token or revoke endpoint. The field reads
`Proxy-Status: ko-agent-egress-proxy; error=<type>; details="<why>"`.

- `error` is the registered proxy error type. The field's presence tells a client that the origin
  did not send this response.
  - The ruleset's refusals are `http_request_denied`.
  - A refusal or failure with a more specific registered type uses that type
    (`destination_ip_prohibited`, `dns_error`, `tls_certificate_error`).
  - The status codes stay the proxy's own where RFC 9209 recommends another. A refused request is a
    `403` whatever its type, and `ko-sandbox-egress-check` exits 1 on that `403`.
  - A checked response that the proxy does not forward is a `502`, with the type
    `http_response_body_size`, `http_response_content_coding` or `http_protocol_error`. A `403`
    reads to a client as a rejected credential, and `ant`'s SDK then says to sign in again, while
    the provider has already acted on the request and the store may hold its tokens.
    `plan-login-brokering.md`, "The rewrite", gives each client's handling. RFC 9209 registers no
    type for a response refused by policy, and its `http_request_denied` says that "the request
    wasn't forwarded to the next hop".
  - The `100` carries the field without an `error`: its presence alone tells the client that the
    provider did not send it. The provider sees the request only once its body has arrived whole.
- `details` is the audit line's `<why>`, which is also the body's first line where there is a body.
  The next step stays in the body alone: it is a sentence for the agent, not a diagnostic.
  - The `500` names the exception's class and leaves its message to the log. The message of an
    exception nobody planned for may hold what the sandbox should not read.
  - The `503` has no `details`: `connection_limit_reached` is the whole reason.
- The reason goes in a header as well as the body, because clients that discard a failed CONNECT's
  body still show its header section (`curl -v`). A program can also read one field, where the body
  is text for people.
  - `ko-sandbox-egress-check` prints the field before the body.
  - Some responses have no body: the `400` to a malformed CONNECT, the `500`, the `503`, and any
    answer to a `HEAD` inside the tunnel (RFC 9110 §9.3.2). For them, the field is all the client
    receives.
- Unlike Via ("No Via header", below), the field reaches the client alone, never an origin.
- The member is the image's name, not a deployment's, against RFC 9209's advice: a session has
  one proxy, and the refusal body already starts with that name.

### No Via header

The inspected forwarding omits Via, a deliberate standards deviation: RFC 9110 §7.6.3 makes Via a
MUST for an intermediary.

- Via exists for loop detection and protocol-capability discovery across proxy chains. This hop is
  a single, terminal one: it forwards to the origin and never to another intermediary, so a loop
  through it cannot form.
- Here, Via would stamp the proxy's presence and software onto every inspected request for every
  origin to read. This design sends that metadata nowhere, and some origins vary caching behavior
  on it.
- The client side is not deceived: it addressed the proxy by CONNECT.
- The upstream proxy that `HTTPS_PROXY` selects changes none of this (`egress-proxy.md`, "Through
  an upstream proxy"):
  - The CONNECT that opens a tunnel through the upstream proxy is this proxy's own request as a
    client, not a forwarded one. That CONNECT carries no Via either.
  - The sandbox's requests pass inside that tunnel unchanged.
  - A loop still cannot form, since nothing routes into the per-run network.

Revisit if this proxy ever forwards a request to another intermediary.

### No per-agent violations channel

sandbox-runtime annotates the agent's context with a `<sandbox_violations>` block. Copilot's
coding-agent firewall reports a blocked request with the address and the command that made it.

- Each channel needs integration per CLI release.
- The `403` body already appears in the tool output every agent reads, at the enforcement point, so
  the body needs no integration.

Revisit if an agent stops showing its tools' output to the model, which is what the body's route
relies on.

### No general capability broker

This architecture deliberately avoids most cases in which a broker is useful, by keeping
valuable credentials outside the sandbox.

A capability layer would create a second security-policy language and another enforcement point,
while it would reduce authority little under this operating model. Prior art proposes exactly this
design: a host-side MCP auth broker or gateway that holds credentials the agent container never
sees. That design solves a real problem for workflows that need credentialed MCP servers, a
requirement this project's operating model deliberately avoids:

- https://github.com/mattolson/agent-sandbox/issues/122

`--egress-cred` is inside this decision, not an exception to it. `--egress-cred` moves a value the
user forwards out of the sandbox and adds no grant word. What the value may do stays with its
issuer's scope and the ruleset (SECURITY.md, "Why the ruleset is not a capability system").

### Credential brokering at the egress proxy

`--egress-cred` keeps a credential the user names out of the sandbox and the host commands
(egress-proxy.md, "Brokered credentials"). Every comparable project that holds a credential
converged on one design. This launcher keeps that design's recurring rules: a placeholder inside,
one host per secret, and a rewrite in a declared header or one named parameter, never in a body or
a response. A brokered login's token and revoke bodies and their responses are the one exception
("Brokered agent logins").

- Claude Code on the web: the real GitHub token in a proxy outside the VM
  (https://code.claude.com/docs/en/cloud-environments);
- Codex CLI: a dummy of the same prefix and length in the child's environment, swapped only for
  the bound GitHub hosts (`codex-rs/network-proxy/src/credential_broker.rs`);
- Docker Sandboxes: a `proxy-managed` sentinel, the value in the OS keychain
  (https://docs.docker.com/ai/sandboxes/);
- anthropic-experimental/sandbox-runtime's credential masking (`injectHosts`, its README),
  GreyhavenHQ/greywall's `greyproxy:credential:v1:…` in headers and query alone,
  89luca89/clampdown's auth-proxy container holding the real key.

A forwarded SSH agent's socket is how docker/sbx-releases #121 reached a private repository under a
public-reads ruleset. Brokering protects a value only while no other channel that authenticates is
mounted (SECURITY.md, "Who holds a brokered value").

The binding:

- `--egress-cred` is an option of its own, not a form of `--env`. So a forgotten `@<host>` is a
  refusal, not the value forwarded into the sandbox.
- Like `--env`, the option comes from the command line or the options file, never from a repository
  file: a repository cannot bind a host ([README.md](../README.md#options-file)).
- The option takes no `<name>=<value>@<host>`, though `--env` takes `<name>=<value>`:
  - `ps` shows a process's arguments to every user of the host. A launcher that stays resident
    keeps them for the whole launch, and a value typed there is in the shell's history file.
  - The value grammar admits `@`, `:`, `?` and `/`, which would end the value and start the host
    and the place.
  - `<name>=<value> <launcher> --egress-cred=<name>@<host>` already sets a value for one launch.
- Each binding names one host, which a proxy of the launch must inspect.
  - A binding the proxy cannot substitute is refused at launch, and again at the proxy's start.
  - Otherwise the binding would show as a 401 inside the sandbox, with nothing in the log to
    explain it.
  - A model host that the defaults inspect takes a binding, such as
    `ANTHROPIC_API_KEY@api.anthropic.com:x-api-key` or `CODEX_API_KEY@api.openai.com`, with a
    fixed header and no lifecycle. Claude Code sends its key in `X-Api-Key`, not in
    `Authorization`, which a binding defaults to.
- The launcher and the proxy compile one grammar object (`CredentialGrammar`), rather than the
  launcher asking the proxy's dry run:
  - The dry run mounts nothing by design.
  - A value handed to the dry run would be one more place holding the secret.

The value travels by pipe and is held in memory alone (SECURITY.md, "Who holds a brokered value"):

- Not a file: a token works from anywhere until it is revoked, and a file under the state root
  reaches backups and outlives a lost reaper. The leaf key is a file, since it serves only someone
  between the sandbox and the proxy.
- Not an environment variable or an argument of a process the launcher starts:
  - Every helper inherits an environment.
  - Other processes of the same user read both (SECURITY.md, "Run on host").
  - On a container, `podman inspect` shows the environment.
  - An agent can persist an environment, as Codex's shell snapshots did (openai/codex #30971,
    #32327). `ProxyContainerTest` checks the persistent volume after a brokered session.
- Not a podman secret, whose default driver keeps it in a file (podman-secret-create(1)).
- Not a `podman exec` writing into the proxy container: the container's root is read-only with no
  tmpfs, and the proxy would take bindings a second way.

Left out:

- Repository scoping, as in Claude Code on the web's "attached repositories" 403. Repository scoping
  needs path knowledge per forge API, a separate increment. SECURITY.md has what the credential
  reaches meanwhile ("Who holds a brokered value").
- Response and body rewriting, and rewriting every occurrence of a token in a query.
  - Broader rewriters recurrently fail by breaking applications that carry tokens of their own
    (docker/sbx-releases #8).
  - A declared header or one named parameter is the durable form.
  - A brokered login rewrites only fields that its catalog declares, and its own real tokens by
    their exact value, so no application's token is touched ("Brokered agent logins").
- Brokering at a tunnel host, where no substitution can happen.
  - The launcher refuses such a binding, such as `AWS_BEARER_TOKEN_BEDROCK` at a workspace's
    `bedrock-runtime.<region>.amazonaws.com`.
  - Terminating a tunnel host's TLS for a selected credential is left out too. A workspace's
    `tunnel` line keeps the host out of the proxy's plaintext view ("No inspecting every allowed
    host"), and a launch option would override that line where no reviewer of the rule file sees
    it.
- AWS SigV4 re-signing, which sandbox-runtime does. Every AWS login (`aws login`, `aws sso login`,
  a static key) ends in an access key that the client signs with and never sends. So no header
  carries a placeholder.
  - With the hosts as tunnels, the binding is refused at launch. With the hosts inspected, the
    origin answers `SignatureDoesNotMatch`.
  - `doc/cloud-credentials.md` describes what a session forwards instead.
- A keychain or secret-manager resolver on the host (Docker's `gh auth token`, 1Password). The
  binding reads the host environment as `--env=<name>` does, and a resolver is a shell pipeline in
  front of it.
  - AWS is the exception, `--env-aws-cred` (`AwsCredential.scala`). The pipeline it replaces is
    retyped at every login, and the launcher checks what the pipeline cannot: that the set expires.
  - A GCP or Azure resolver can follow on the same terms: one CLI command, forwarded by name,
    refused when what it resolves does not expire.
- Storing a credential that the user supplies across runs, and refreshing one during a run.
  - Storage needs locks, published generations and cleanup on removal, and those are where Docker
    Sandboxes fail: a removed credential was still injected after a restart (docker/sbx-releases
    #492), and refresh raced across processes (#402). A per-run value needs none of these.
  - Revisit when a session needs a token that expires before the run ends.
  - A brokered login's tokens are stored, in the persistent volume's store, which ends with its
    volume and holds one entry set per login ("Brokered agent logins").
- Rotation or revocation on exit:
  - The value is in no file for an exit to leave.
  - The issuer's own revocation covers a leak.
  - An automatic revoke needs a provider API call that the launcher does not make.
- Copilot CLI's `copilot login`, until its measurement (`plan-login-brokering.md`, "Delivery
  order", step 6). A personal access token in `COPILOT_GITHUB_TOKEN` takes its place ("The preset
  credential catalog").

### Preset credentials

`--egress-preset-cred=<name>@<preset>` selects a credential by the environment variable that a
client reads and by a preset (egress-proxy.md, "Preset credentials"). The proxy substitutes the
value at every host that the preset's catalog entry names for that variable. On some of those
hosts, the entry's credential-locked hosts, the proxy also refuses a request that carries any other
credential ("Refusing another credential at a credential-locked host").

At the credential-locked hosts, the refusal stops one attack in SECURITY.md, "Exfiltration through
allowed network traffic", for keys in the forms that the catalog declares: an injected instruction
supplies an attacker's API key, and a process uploads workspace files under that key to storage the
attacker retrieves later. The section's other channels, such as data in an allowed URL, header or
body, stay open.

Anthropic closed the same attack in Cowork with a proxy that "only passes requests carrying the
VM's own provisioned session token; an attacker-embedded key is rejected by the proxy"
(https://www.anthropic.com/research/how-we-contain-claude).

A preset credential reuses `--egress-cred`'s placeholder, value grammar, exact-token substitution,
audit field and pipe ("Credential brokering at the egress proxy"). That section's "Left out" list
holds what neither covers: stored credentials, refresh, OAuth flows and brokering at a tunnel host.
`plan-login-brokering.md` takes up the first three.

An `--egress-cred=<name>@<host>` binding lacks three things that the refusal and a forge token need:

- A binding forwards a token that is not its placeholder, so that an application's own credential
  reaches its host (docker/sbx-releases #8). On a model host, that token can be the attacker's
  key.
- A binding names one header, and a provider accepts several. Anthropic accepts an API key as
  `Authorization: Bearer` and as `x-api-key`, so a check of one header misses a key in the other
  (https://platform.claude.com/docs/en/manage-claude/authentication).
- A binding names one host. Copilot 1.0.111 sends one credential to its plan host and to
  `api.github.com` (`ko-agent-egress-proxy/doc/preset/github-evidence.md`). The GitHub measurement
  in `egress-proxy.md`, "Brokered credentials", needed two names, `GH_TOKEN@api.github.com` and
  `GIT_TOKEN@github.com`, for one token.

The forms and hosts are knowledge about each service, so they belong in a catalog that the proxy
image ships, not in an option that each user writes ("The preset credential catalog").

The selection:

- `<preset>` names the catalog entry's preset, so the command line shows where the value may go.
- The placeholder lasts as long as the persistent volume: the volume's store holds one random
  placeholder per `<name>@<preset>` ("The persistent volume's store"). The launcher proposes a
  placeholder, as it makes one for a binding, and the launch's proxy keeps the stored one or stores
  the proposal, under the store's lock, so that launches that start together agree. The proxy
  reports the placeholder in its log before its ready line, and the launcher sets `<name>` to it in
  the sandbox and passes it to the run-on-host proxies before either starts
  (`AgentEgressProxy.keepStoredPlaceholders`, `EgressCredentials.withReported`).
  - The launcher proposes, so one generator makes every placeholder in the value's format, and
    the record line keeps its grammar.
  - Clients keep the value: interactive Claude Code asks to approve each new `ANTHROPIC_API_KEY`,
    with "No (recommended)" preselected (`anthropic-evidence.md`), and Codex's TUI uses the key
    that `codex login --with-api-key` stored. A changed placeholder breaks each kept copy, as
    revisioned handles broke the MCP headers that NemoClaw stores (NVIDIA/NemoClaw #12594).
  - A rotated value keeps the placeholder, and so does a value of another account: each launch's
    proxy holds the value that its own launch supplied, so a copy kept from an earlier session
    gains nothing that the session's own variable lacks. A volume created again under the same
    name gets a new one with its new store.
  - A string written before the volume existed equals the placeholder only by chance. A
    placeholder that a session writes into the workspace is still substituted in later sessions on
    that volume, at the entry's hosts and places.
  - An `--egress-cred` binding keeps a new placeholder per launch (`egress-proxy.md`, "Where the
    value goes").
- The option is separate from `--egress-cred`. The binding grammar admits a dotless host, so
  `<name>@github` would be ambiguous there, and a binding forwards a foreign token that a preset
  credential refuses.
- In the options file the option behaves as `--egress-cred` does, and no repository file supplies
  it.
- The launch refuses an entry with a host that the session's resolved ruleset does not inspect. A
  tunnel at a credential-locked host would pass the foreign key that the entry refuses, and
  "Credential brokering at the egress proxy" says why brokering never terminates a tunnel host. A
  credential never adds a host, and selecting one does not select its preset.
- The launch refuses a `<name>` that `--env` also names: `--env=<name>` would forward the real
  value that the selection keeps out.
- The launch refuses a proxy image whose `--print-ruleset` names another catalog digest than the
  launcher's own (`EgressRules.checkCredentialCatalog`). The launch checks and shows the hosts of
  its own catalog, while the image substitutes at the hosts of the image's.
- Nothing else selects a credential: not the agent command, the selected presets or the variable's
  presence in the environment. Docker Sandboxes let unrelated service state change the selected
  mechanism (docker/sbx-releases #344).
- The launcher sends each proxy that has a recipient one record per selected `<name>@<preset>`,
  with its value and a placeholder: to the session's proxy its proposal, and to a run-on-host
  proxy the placeholder that the session's proxy reported. The proxy expands the entry's targets
  from its own catalog. Expanding in the launcher would send one name and placeholder several
  times, which the record parser refuses (`CredentialGrammar.checkDistinct`), and would copy the
  host table out of the image.
- The record is a line kind of its own, not a binding line: the binding grammar would read
  `<name>@<preset>` as a binding to a dotless host. Names and placeholders stay distinct across
  both kinds.

Left open:

- A session that signs in interactively gets no refusal unless the launch declares the login's
  account ("Brokered agent logins"): a brokered login's placeholder is the volume's, which any
  sign-in on the volume can point at another account. `copilot login` and agy cannot be declared:
  the proxy does not broker them.
  - A ChatGPT Plus or Pro user has no static token to select instead: only Business and
    Enterprise workspaces issue Codex access tokens.
- A request that makes the provider connect to a server the request names carries the session's own
  credential, so the refusal does not stop it (`TODO.md`, "Server tools that connect where a
  request says").
- A path refusal on the model host does not replace the credential refusal ("Model hosts inspected
  by default", "Not done"). A preset credential's placeholder resolves at every path of its hosts,
  and the key's scope at its issuer bounds what it does (SECURITY.md, "Why the ruleset is not a
  capability system"). `plan-login-brokering.md` refuses the known writes that answer with a new
  credential, and says why no list of a client's writes is chosen ("The rewrite").
- A write that answers with a new credential returns it unrewritten under a preset credential, as
  a response that echoes a credential does (SECURITY.md, "Who holds a brokered value").

### The preset credential catalog

The catalog is a closed image resource beside the presets,
`ko-agent-egress-proxy/app/src/main/resources/defaults/credential`, which `CredentialCatalog`
parses. Each entry holds:

- the preset and the variable name;
- its targets: an exact host and one place that `--egress-cred`'s grammar admits, with the
  binding's meaning (`egress-proxy.md`, "Where the value goes"). The default place is the token of
  `Authorization` under `Bearer` or `token`, or the password of `Basic`, so one target covers both
  `gh` and Git. An entry may name one host in several targets, one per place;
- at each host, the writes, by method and path, that the client sends without a credential, which
  a credential-locked host forwards without one ("Refusing another credential at a
  credential-locked host").

Two lists belong to a host, whichever entry names it:

- every authentication form that the service accepts there, since a credential-locked host refuses
  other credentials in any of them;
  - The forms describe the service, not a client: a launch that selects only
    `CLAUDE_CODE_OAUTH_TOKEN@anthropic` still counts a foreign key in `x-api-key`. Forms listed
    per entry would make that count depend on which entry a launch selects.
- the sign-in requests by method and path, as the measurements list them, whose grants lock no
  host, and which a credential-locked host forwards without a credential.
  - The two request lists differ in what they prove. A sign-in request never carries a credential
    header. A write of the entry's list was seen without one and may carry one in another run, as
    Claude Code's `/api/event_logging/v2/batch` does (`anthropic-evidence.md`), so its grant locks
    the host.

A maintainer adds a host to an entry only when the service documents the host as a recipient of
that credential, or a measurement shows the client sending that credential there. Convenience is
not evidence, and no check reads the cited evidence.

The catalog's parser and tests require:

- every host in the entry's preset or in the inspected catalog (`defaults/host`);
- each target's place among its host's forms, so the refusal counts the place that the entry
  substitutes;
- a form or a sign-in request only at a host that an entry names, and an entry's write without a
  credential only at one of the entry's hosts.

A workspace or a third-party kit cannot add an entry. A host-owned format for custom entries needs
its own design for provenance and approval, and waits for a service that the reviewed catalog
cannot take.

The entries. The preset evidence files hold their measurements of 2026-11-21, unless an entry
says otherwise:

- `ANTHROPIC_API_KEY@anthropic` at `api.anthropic.com`, in `x-api-key` and in `Authorization`.
  - Claude Code 2.1.326 sends the key in `x-api-key`, as its documentation says
    (https://code.claude.com/docs/en/authentication).
  - The API documents `Authorization: Bearer` first and `x-api-key` as its "legacy fallback". The
    migration guide for API version 2026-10-21 says that Anthropic's SDK and CLI send the key as
    `Bearer` (https://platform.claude.com/docs/en/api/migration-2026-10-21). Both targets keep the
    entry working if Claude Code follows.
  - The entry lists `POST /api/event_logging/v2/batch` as a write without a credential. Claude Code
    sent it before a launch's first request with the key.
    - Claude Code 2.1.326's event exporter builds the request from `Content-Type`, `User-Agent`,
      `x-service-name`, `Accept` and, when compressed, `Content-Encoding`. It adds its credential
      only once workspace trust is established and while its OAuth token is unexpired, and resends
      a batch without one after a 401.
- `CLAUDE_CODE_OAUTH_TOKEN@anthropic` at `api.anthropic.com`, in `Authorization`, with the same
  write without a credential. The variable holds the one-year token that `claude setup-token`
  prints (https://code.claude.com/docs/en/authentication, "Generate a long-lived token").
  - Claude Code 2.1.326 sends the token in `Authorization`, and accepts a placeholder without the
    token's `sk-ant-oat01-` prefix.
  - Claude Code 2.1.330 refused to start Remote Control under this token, which it calls
    inference-only, on a volume without a sign-in. A `/login` token beside it would be foreign to
    the refusal, so Remote Control does not run under this entry.
- `CODEX_API_KEY@openai` at `api.openai.com` and `chatgpt.com`, where Codex fetches its model list
  with the key. Codex 0.169.0 sends the key in `Authorization` to `api.openai.com`, and the same
  value to `chatgpt.com`.
  - `codex exec` sends `CODEX_API_KEY` as its credential, and the TUI does not: it uses the key
    that `codex login --with-api-key` stored (`codex-rs/login/src/auth/manager.rs`, `load_auth` and
    its callers' `enable_codex_api_key_env`).
  - With the built-in OpenAI provider's default settings, Codex sends `OPENAI_API_KEY` as a
    credential only as its realtime conversation's fallback key
    (`codex-rs/core/src/realtime_conversation.rs`). A custom provider can send it through
    `env_key` or `env_http_headers`. Codex's sign-in screen fills in the key from the variable,
    and its telemetry and `codex doctor` report whether the variable is set.
  - An `OPENAI_API_KEY@openai` entry for another client, such as pi or OpenCode, waits for that
    client's measurement.
- `CODEX_ACCESS_TOKEN@openai` at `chatgpt.com` and `auth.openai.com`, for a ChatGPT workspace
  user without an API key.
  - The entry comes from Codex's source and documentation, without a measurement: `TODO.md` has
    its measurement, which needs a Business or Enterprise workspace.
  - The variable holds a Codex access token, which only ChatGPT Business and Enterprise workspaces
    issue, at https://chatgpt.com/admin/access-tokens. A token lasts the 1 to 90 days that its
    creator chose under the workspace owner's limit, and an older dialog offers no expiry
    (https://learn.chatgpt.com/codex/enterprise/access-tokens).
  - `load_auth` reads the variable whether or not the mode reads `CODEX_API_KEY`, the TUI
    included, ahead of a stored sign-in. The token's auth holds no refresh: Codex sends the token
    as `Bearer` to `auth.openai.com`'s `/api/accounts/v1/user-auth-credential/whoami` at start,
    then as the bearer of its ChatGPT requests (`codex-rs/login/src/auth/manager.rs`, `load_auth`;
    `codex-rs/login/src/auth/personal_access_token.rs`).
  - Codex reads a value without the `at-` prefix as an agent identity JWT, and checks nothing
    else of the value (`codex-rs/login/src/auth/access_token.rs`,
    `classify_codex_access_token`). So the placeholder is `at-` followed by 22 random letters and
    digits, whatever the token's length: the catalog's `placeholder-prefix` line.
  - `auth.openai.com` is credential-locked, since the `openai` preset grants writes there beyond
    the sign-in requests. Codex's whoami `GET` carries the placeholder. The measured sign-in
    requests there carry their codes and tokens in bodies, with no credential header
    (`openai-evidence.md`), so the lock forwards them as the catalog's sign-in requests.
- `COPILOT_GITHUB_TOKEN@github` at the four `githubcopilot.com` hosts and `api.github.com`.
  - The variable holds a fine-grained personal access token with the "Copilot Requests" permission
    (https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli).
  - Copilot CLI checks the token locally and sends nothing when the check fails. It refused
    `github_pat_` followed by a placeholder of another length and other characters
    (github/copilot-cli #2431, closed without a stated fix).
  - Copilot 1.0.113 accepted the format-kept placeholder, which keeps the length and each
    character's class, and sent it to `api.github.com` and its plan host.
- `GH_TOKEN@github` at `api.github.com` and `github.com`, both in the default place, so that `gh`
  and a Git credential helper returning `$GH_TOKEN` share one placeholder. Under the defaults the
  entry has no credential-locked host: the defaults grant neither host a write beyond
  `github.com`'s device-sign-in `POST`s, which the catalog lists as `github.com`'s sign-in
  requests, and a Git fetch of a public repository sends no credential.
- agy has no entry: its sign-in is OAuth with a refresh exchange, and a `GEMINI_API_KEY` session may
  send the key in the query (`ko-agent-egress-proxy/doc/preset/google-evidence.md`).
  kiro-cli has none either: its sign-in token is refreshed at expiry
  (`ko-agent-egress-proxy/doc/preset/aws-evidence.md`). `plan-login-brokering.md` brokers both
  logins (Delivery order, step 6).

### Refusing another credential at a credential-locked host

An entry's credential-locked hosts are its hosts where the proxy's resolved rules grant a write:
a `method=` or an `upgrade=websocket` grant, whichever file gave it. A host whose only write grants
are the sign-in requests that the catalog lists, by method and path, is not credential-locked,
such as `github.com` with its device-sign-in `POST`s. Any other write grant at a sign-in path,
or a write grant at a tree that holds one, such as `/login/`, locks it
(`Catalog.credentialLocked`). The same rule locks the API hosts of a login whose account the launch
declares ("Brokered agent logins").

- The rule decides by what the rules grant, not by what the service stores, and rests on two
  assumptions that the proxy does not check:
  - a `GET` or `HEAD` stores no request data that the credential's owner can retrieve later;
  - a measured sign-in request carries its codes and tokens in its body, not in a credential
    header (`github-evidence.md`, `openai-evidence.md`).
- `git-fetch` grants a `POST` to `git-upload-pack` for fetching alone, and is no write grant here.
- `api.github.com`, where the defaults grant reads alone, gets substitution only, so `gh`'s own
  token and a forge binding still reach it.
- A workspace rule that grants writes at an entry's host locks that host. Otherwise an
  attacker's GitHub token could create a gist of workspace files on an `api.github.com` that the
  workspace opened to `POST`. A session that needs its own token there selects it as an entry's
  credential or binds it with `--egress-cred`; `gh` with a token of its own stops working at that
  host.
- Selected entries that share a credential-locked host share one refusal there, which accepts each
  entry's placeholder and the placeholder of each `--egress-cred` binding to that host. Every
  accepted value is one that the user selected, so a foreign key stays refused.
  - A Copilot user with private organization repositories needs two tokens: the organization's
    for the repositories and a personal one for Copilot (docker/sbx-releases #886). Under a
    workspace that grants writes at `api.github.com`, `GH_TOKEN@github` and
    `COPILOT_GITHUB_TOKEN@github` both work there.
  - A refusal per entry would refuse the other entry's placeholder, and the user would have to
    drop one of the two clients.
- A foreign key reaches storage that its owner reads back at two of the credential-locked hosts:
  - `api.anthropic.com`: uploads under a foreign key are a reported attack (SECURITY.md). An
    uploaded file serves later requests by `file_id`, and code execution can produce a file that the
    account downloads (https://platform.claude.com/docs/en/build-with-claude/files).
  - `api.openai.com`: the Files API returns a file's content
    (https://developers.openai.com/api/reference/resources/files/methods/content).
- At `chatgpt.com` and the `githubcopilot.com` hosts, no such storage is known. Refusing there is
  a precaution. It costs every other credential sent there in that session: a workspace's own key,
  unless the launch binds it with `--egress-cred`, and a client's own sign-in whose account the
  launch does not declare, such as Codex's at `chatgpt.com`.

The rule, which `CredentialLock` applies to the request head as sent, before the substitution:

- The proxy forwards a request to a credential-locked host when the request carries no credential
  in any declared form, or exactly one, which is the placeholder of an entry selected at that host,
  of a binding to that host or of a declared login, in a place where the proxy substitutes it. The
  proxy counts each occurrence of a repeated header or parameter.
  - A selected binding's place counts as a declared form at every path of its host, so a binding in
    a header that the catalog does not declare can write there, and a foreign value in that header
    is refused. The binding's placeholder passes only under its prefix, where it is substituted.
  - Any value in a declared form counts as a credential: an empty one, a token that is not a
    placeholder, and an `Authorization` under a scheme that the rewrite does not substitute.
  - The lock and the rewrite judge only the headers that reach the origin: a header that
    `Connection` names counts as absent, since the proxy removes it.
  - `--egress-cred` rewrites each occurrence that holds the placeholder and forwards the others
    (`CredentialTest`). So a foreign key in a second field would otherwise pass beside the
    placeholder.
  - Anthropic's SDKs send two keys when code adds `X-Api-Key` to a client that holds one ("both
    keys go out"), and the API "expects one credential for each request" (the migration guide
    above). The guide does not say which key the API reads.
  - iron-proxy's `replace.require` shows the weaker check: it rejects a request where nothing was
    substituted, and forwards a foreign key beside the placeholder
    (paradigmxyz/iron-proxy, `internal/transform/secrets/secrets.go`).
- A read without a credential in a declared form is forwarded at any path: a `GET` or `HEAD`
  that opens no WebSocket, or a Git fetch's `POST` to `git-upload-pack` where the scope grants
  `git-fetch`. By the first assumption above, a read stores nothing for the key's owner to
  retrieve.
  - Claude Code sends such requests to `api.anthropic.com`, among them WebFetch's domain check
    `/api/web/domain_info` (`ko-agent-egress-proxy/doc/preset/anthropic-evidence.md`, "Requests
    without a credential").
  - Git's first ref discovery for a private repository sends no credential (`egress-proxy.md`,
    "Brokered credentials"), and a public clone none at all, so both pass at a `github.com` that a
    workspace's write grant locked.
- A write without a credential in a declared form is forwarded only at a method and path that the
  entry or the declared login lists, or at one of the host's sign-in requests.
  - A sign-in request carries no credential header, so it uploads nothing under a foreign key. A
    token that the attacker's approval of a device sign-in yields is foreign at every
    credential-locked host. So `copilot login` still signs in at a `github.com` that a workspace's
    `POST` grant locked.
  - A route qualifies when its audit line has no `cred=` and the client's source or documentation
    shows the request carrying no cookie, query parameter or header that the service accepts as a
    credential: `cred=` counts only the headers that `RequestAudit` knows.
  - A write elsewhere that seems to carry no credential may carry a key in a form that the catalog
    does not declare. Refusing it keeps an incomplete list of forms from reopening the attack at
    the routes that store data.
  - A client release that adds a write without a credential meets a `deny` line until its
    measurement adds the route. `agent-measurement.md` compares each release's writes without
    `cred=` at a credential-locked host with the entry's routes.
- The proxy refuses every other request at every path, with one of four fixed reasons and a `deny`
  audit line. One reason is for the placeholder of a login that the launch does not declare, whose
  refusal names the option that declares it. A refused WebSocket handshake at Codex's Responses path
  keeps its 426 where no line grants the upgrade.
- The catalog declares every form that the service accepts at a host, not only the one that the
  client sends: a request without the client's header is not thereby unauthenticated.
  - `CredentialLockTest` sends a foreign key in each declared form at each entry's host, alone and
    beside the placeholder in both orders, and in a second occurrence of the placeholder's own
    header.
  - A form that the service accepts and the catalog does not declare reopens the attack in a write
    until the catalog declares it: alone at a route that the entry lists as written without a
    credential, and beside the placeholder at any route, since the proxy cannot tell which
    credential the provider reads.
  - `chatgpt.com` and the `githubcopilot.com` hosts document no complete list. Their declared forms
    are what clients and GitHub's firewall send: `Authorization` with `Bearer`, and also `token`
    at Copilot's hosts (github/gh-aw-firewall, `containers/api-proxy/providers/copilot-auth.js`).
  - `github.com` counts its whole `Cookie` header, and `api.openai.com` its whole
    `Sec-WebSocket-Protocol` header. So a locked host refuses an unrelated cookie or subprotocol
    beside a placeholder. A form for one cookie by name waits for a client that needs it.
  - Open: whether a ChatGPT session cookie authenticates a request at `chatgpt.com`. If it does,
    the declared form is that cookie by name, not `Cookie` as a whole: Codex sends Cloudflare's
    cookies and its routing cookie `__oailb` there, and its cookie store keeps no account or session
    cookie (`codex-rs/http-client/src/chatgpt_cloudflare_cookies.rs`).
- A workspace that tests against the service with its own key binds it with `--egress-cred`,
  selects no credential for that entry, or accepts the refusal. Every other host in an entry
  forwards a token that is not a placeholder.

A host command sees the placeholder too, so its run-on-host proxy substitutes the value. That proxy
has no credential-locked host: each program's rules grant `read` alone
(`RunOnHostPrereqs.egressRuleText`).

- The launcher sends a record to a run-on-host proxy only when the entry names a host that the
  program's rules allow, as it sends a binding only to the proxy that inspects its host
  (`RunOnHostSandbox.credentialsFor`). The launcher's jar carries the catalog, as it carries the
  presets.
- That proxy expands the entry to those hosts alone, all of which it inspects
  (`RunOnHostSandbox.credentialHosts`).

### Brokered agent logins

Considered: leaving the agents' own logins in the persistent volume, where any process in the
session reads their refresh tokens and can send them out. Chosen instead: the proxy brokers each
login that its catalog names (`defaults/login`). An agent signs in inside the sandbox as before; the
volume's store keeps the real tokens, and the agent's credentials hold placeholders, which resolve
only through this volume's proxies, at the catalog's hosts (`egress-proxy.md`, "Brokered logins").
`plan-login-brokering.md` holds each rule with its evidence, and the logins that later steps add.

The proxy never builds a token request or writes a credentials file, unlike Docker Sandboxes,
which answers the token endpoint itself. The client keeps its own sign-in, expiry and refresh, and
the proxy rewrites the tokens that pass (`plan-login-brokering.md`, "Prior art", "The rewrite").

Why the reasons for leaving the logins out no longer hold:

- "The proxy would mirror that lifecycle per release": the client keeps its lifecycle. The catalog
  follows each release's token endpoints and token field names, as the presets follow each
  release's hosts (`agent-measurement.md`). A moved endpoint fails closed, within the limits that
  `plan-login-brokering.md`, "The rewrite", states.
- "A host-side OAuth flow needs a public-client registration": the client signs in and refreshes
  under its own client identity.
- "Hiding the model token does not pay", since a stolen model token is "a nuisance to the account
  holder": a token copied out of the volume works from anywhere until its owner revokes it, and
  some logins grant more than model access (SECURITY.md, "The web reached through the model
  provider").
- "Storing a credential on the host across runs": the tokens already outlived the run, in a volume
  that the sandbox reads. The store moves them where the sandbox cannot read them, in the same
  volume, so they need no cleanup of their own. One placeholder per token kind keeps one entry set
  per login, with no generations of placeholders to track; the store's lock serializes refreshes
  ("The persistent volume's store"). Remote Control's tokens are the exception, below.
- "Never in a body or a response": the proxy rewrites only a declared field, in a request to a
  declared token or revoke endpoint and in its response, in an answer that issues a further token of
  the login, and a real token of the volume's login that a checked response repeats elsewhere. Such
  a token is the login's own, by its exact value, never an application's. Every other body and
  response passes as sent.
- "Such a refusal is a per-release contract with each CLI" ("Model hosts inspected by default"):
  the catalog accepts that contract for the few known writes that answer with a new credential. A
  release that moves one of them returns its credential unrewritten until the catalog follows, and
  each release's measurement compares the paths that the client calls with the records.
- "A denial by path fails open" (SECURITY.md, "Adding hosts, not patterns"): at a host that a
  brokered login names, the proxy refuses a write whose path is not in a rule path's canonical
  form, so a route or a checked prefix has one spelling there. So does a read with the login's
  placeholder at a host where the catalog checks reads by path. A spelling that an origin routes
  within that form still passes, and each login's measurement probes for one.
- "Any log field from a body": a field of a request's audit line that the proxy derives from a
  token body holds a login's name from the catalog, a fixed word or a count, never text from a body.
  A refusal's reason has the same bound. The report of the volume's logins is the exception, a line
  of its own: it names each login's email address, its account ID and its organization's and
  workspace's names, which the banner shows, escaped (SECURITY.md, "The audit line grammar").
- "A refusal is a `403` whatever its type": a response that the proxy withholds answered a request
  that the provider has already acted on ("Proxy-Status on the proxy's own responses").

A host's treatment stays the ruleset's alone ("Model hosts inspected by default"). A login host
that a workspace made a tunnel would let a sign-in's real tokens into the volume, and an API host
would pass foreign credentials. So a launch that brokers a login refuses to start on such a
ruleset, and names the tunnel and `--egress-login=<login>=no-broker`.

- Not chosen: a launch that starts with a proxy that refuses the `CONNECT`. `--egress-effective`
  would print a tunnel that the proxy refuses, a second decision beside the ruleset's ("No richer
  rule format").
- Not chosen: `deny https://<host>/ tunnel` lines that brokering adds after the rule file's last
  line. No line of the file could follow them, and the grammar has no "denial that no later line
  can undo" (the same section).

`--egress-login=<login>=no-broker` is the way back for a client release that fails under
brokering, as a workspace's `tunnel` line is for one that fails under inspection. Each launch
decides for itself, and the store keeps no setting. The option comes from the command line or the
options file, never from a repository file, as `--egress-preset-cred` does: a workspace's file
could otherwise bring real tokens into the volume.

- The launcher passes the merged values to the proxy in `EGRESS_LOGIN`, spelled as after the
  option's `=`. The dry run gets the variable too, so one check refuses the tunnel for a launch,
  `--egress-effective` and the serving proxy. Not the pipe that carries the credentials: the dry run
  reads no pipe, and the values hold no secret.
- A placeholder in a launch without brokering fails closed: the provider refuses it as a token it
  never issued. So that launch's proxy reads no store for the login, and the banner says that a
  client signed in under brokering must sign in again. Not chosen: a `403` from the proxy for such a
  placeholder, which would need a store read for each request at the login's hosts, waiting up to a
  refresh's 50 seconds.

Claude Code's Remote Control uses two further kinds of token (`anthropic-evidence.md`, "account IDs
and Remote Control", "Remote Control's renewals", "Remote Control beyond its session tokens' 13
hours"): an environment token, and each session's token, which is a `session_ingress_token` under
`claude remote-control` and a `worker_jwt` under `/remote-control`. The catalog's `issue` lines
name the three answers that bring them. The store keeps each token, and the sandbox gets a
placeholder that resolves where the access placeholder does.

- Not chosen: forwarding every token at Remote Control's paths. That would admit a token that an
  attacker's account obtained, and a session's events are data that the account reads back.
  Capturing each token from the answer that issues it to this volume tells the two apart.
- Each token has a placeholder of its own, not one per login. A worker went on sending its earlier
  token after a new work item brought another, and the provider accepted both.
  - Not chosen: resolving a session's every placeholder to its latest token. The worker also sends
    `x-ccr-ticket-session`, which the client keeps only beside the `Authorization` value that it
    came with. An earlier placeholder would send the earlier token's ticket beside the later token,
    a pair that no measurement covers.
- The store keeps these tokens inside the login whose placeholder asked for them, so a sign-in that
  replaces the login, a revoke and `--reset-login` retire them with it. An answer that arrives after
  its login ended is withheld, and its token stored nowhere. The proxy decides on the answer under
  the store's lock, and runs the exchange outside it: a poll waits at the provider.
- Each change to the store drops every login's tokens that ended a day before. Until then an expired
  token still resolves, so the client gets the provider's own answer to it, as after a computer's
  sleep. At a credential-locked host, a placeholder that resolves to nothing gets the proxy's `403`
  instead.
- The proxy withholds an answer whose token would take the store's file past half of what a proxy
  reads, 1 MiB. Any process in the session can ask for tokens without a limit, and a longer file
  would stop the next proxy from starting.
- An `issue` or a `check` line applies only to a request with the login's placeholder. The worker of
  a self-hosted environment polls the same path with a key of the user's own
  (https://platform.claude.com/docs/en/api/beta/environments/work/poll), and its answers pass as
  sent. A write that an `issue` line names is refused without the placeholder, as a
  credential-creating route is.
- A request that an `issue` line names is refused when it carries the placeholder beside another
  credential. The provider's documentation does not say which of two it reads ("Refusing another
  credential at a credential-locked host"), and a token of the other's account would join the login.
- A process in the sandbox reads every field of an answer, those that the client ignores included.
  So the proxy decodes a work item's `secret`, replaces the session token wherever the `secret`
  repeats it, such as in `auth[].token`, and withholds an answer with any other token field.
- The session token is a JWT whose claims the client reads without checking the signature, so its
  placeholder keeps the claims, as Codex's do (`plan-login-brokering.md`, "One placeholder per token
  kind").
- The `check` lines cover answers where a later release could renew a token: those under
  `/v1/environments/`, and those to a worker's `register` and `heartbeat`. A worker's other answers
  pass unchecked: they can hold the conversation, and the check would refuse a tool call's own
  `token` field. The check matches names, so a token under an unknown name passes.
- The proxy reads such an answer whole up to 1 MiB, not a token response's 64 KiB: a poll's answer
  with a work item was "≈75 KB" under Claude Code 2.1.301 on macOS (anthropics/claude-code #100377).
- The proxy passes the fields that configure a dispatched session unchanged: `claude_code_args`,
  `mcp_config` and `auto_mode_environment`. The client applies only a model, an effort, forbidden
  tools, text appended to the system prompt, descriptive entries for auto mode, and one server of
  Anthropic's own, whose tools run without asking where that server's `permission_policy` says so
  (`anthropic-evidence.md`, "Read in the claude 2.1.330 binary"). None of them opens a host or a
  command to the sandbox, and the appended text instructs the model as the prompts that the remote
  side sends to the session already do.
  - Docker Sandboxes withholds remote MCP configuration and environment variables
    (`plan-login-brokering.md`, "Prior art").
  - A release that applies more of these fields reopens this, so each release's measurement compares
    them with that section (`agent-measurement.md`, "The measurement suite").

Declaring a login's account:

- `--egress-login=<login>=email=<email>` or `=account-id=<id>` names the account that the launch
  trusts. The refusal of other credentials needs a value that the user chose at launch, and a
  login's placeholder is no such value: any process can sign in to its own account, whose token then
  stands behind it. `plan-login-brokering.md`, "Declaring the account", holds each rule.
- The lock's accepted set is the launch's alone: the placeholder of each declared login, beside
  those of its entries and bindings. Which account the login has can change at any sign-in on the
  volume, so the proxy compares the account in a step of its own, with the token's read of the store
  (`LoginBrokering.Request.checkAccount`).
  - That step applies at a login's API host that is not credential-locked too, so the session never
    runs on another account there.
  - It comes after the authorization, so that a WebSocket handshake that no line grants keeps the
    426 that sends Codex to HTTP.
- A refresh and a revoke pass whatever account is declared. Refusing them would protect nothing:
  both reach a token or revoke endpoint alone, a refresh cannot change the login's account, and the
  refusal at the API hosts applies either way.
- A refusal names both accounts in its body and neither in its audit line, which holds no text from
  a body ("Any log field from a body", above).
- Two labels, not one that takes either name: with one, a mistyped address would be taken for an ID.
- The proxy compares the address exactly. No evidence shows that each provider ignores its letter
  case, and a declaration in another case is refused with both spellings.
- The proxy refuses to start on a declaration that it could not enforce, without the store or
  without inspection.
- Not chosen: the banner's option with the store's address filled in. A user who copied it on a
  volume where an attacker's account signed in would declare that account.
- Not required: every user would need each client's exact account before its first start.

What the declaration rests on, per label:

- `email=` rests on the provider's verifying an address and keeping it on one account. The login
  catalog cites the evidence per login, and `plan-login-brokering.md`, "Open questions", has what it
  leaves open: an address that an organization's single sign-on names at Claude, one that an
  administrator changed at OpenAI, and a Google Account's work or external address.
- `account-id=` rests on the provider's giving an ID to one user alone, under the one issuer of the
  entry's tokens: the proxy compares the ID alone. OpenCode's entry does not take it: OpenAI keys a
  user by the client ID too, and OpenCode gets a client ID per sign-in.

The launcher reaches the store only through a proxy container. A proxy logs a report of the
volume's logins, under the store's lock, at its start and after each sign-in or revoke that changes
the report. On macOS and Linux no launcher runs after the handover, which replaces it with podman,
so a launch saves the latest report that this workspace's earlier runs on the volume logged, and
its own proxy's start report; the launcher keeps one saved report per volume, and the banner prints
it as last reported.

- A volume's name outlives the volume, so a report counts only when it is later than the volume's
  creation, which `podman volume inspect` reports on the clock that the volume's proxies run on.
  A linked worktree's logs of an earlier volume of that name then add nothing.
- `--reset` removes the saved report of the volume that it removes, and `--reset-all` every saved
  report, so a retry after a failed step leaves none of a removed volume. A user-named volume that
  `--reset-all` keeps gets its report again from its next proxy's start.
- A save asks podman for the volume's creation under the lock that a reset's removal holds too.
  So a launch that waited at its start prompt through a reset saves nothing of the removed volume.
  The check costs a launch one `podman volume inspect` after the prompt, which times out after 10
  seconds and then costs that launch's report. Other saves and resets wait while the launcher runs
  the inspection and cleans up a stalled command.
  - The answer must name the volume exactly: podman also answers for a unique partial name.

- Not chosen: a report file that the proxy writes on a host mount. A writable mount from the proxy
  into the host is a boundary to keep secure for as long as it exists.
- Not chosen: reading every workspace's runs. A sign-in in another workspace on a shared volume
  reaches this banner once any launch on the volume has saved a later report, and the wider read
  would close only that window, at the cost of scanning each workspace's runs before every banner.

### The persistent volume's store

The proxy keeps per-volume state in the persistent volume itself, in a subdirectory that the
sandbox cannot see. Removing the volume, `--reset` included, removes that state, so nothing
outlives the volume or needs a record of it. `plan-login-brokering.md` keeps its logins there too.
In a gateway model under consideration, a launch's proxy also serves other machines, and its
volume's store holds the placeholders that every client shares; the values stay in that launch's
proxy (`TODO.md`, "Deferred — the egress proxy as a gateway, and as a published image").

- The volume's root holds `ko-agent-sandbox-volume.json`, which names the layout version, the lock
  `ko-agent-sandbox-volume.lock`, and two subdirectories, neither of which a container of the other
  kind sees:
  - `home`, which the sandbox mounts at `~/persistent-volume` with podman's `subpath` mount option,
    so the paths inside the sandbox stay as they are;
  - `store`, which the proxy alone uses.
- A volume without the file has layout `0.0`, with the sandbox's files at its root. The layout
  above is `0.1`. The file lets a later layout change find each volume's version.
  - A launcher refuses a volume whose layout version it does not know, and says to update the
    launcher.
- Each launch creates the persistent volume before its proxy's create, with `podman volume create
  --ignore`, so that concurrent first launches share one volume (`PersistentVolume.settle`).
  - `--ignore` covers only podman's first lookup: a create that loses the race still fails with
    "already exists" (podman 6.1.4, `libpod/runtime_volume_common.go`, `newVolume`). The launch
    goes on with the volume on that error; any other failure ends the launch.
- The launch refuses a podman client before 5.4.0 before its layout container runs, and says to
  upgrade podman. In that release `--mount type=volume` gained `subpath=`
  (https://github.com/containers/podman/blob/v5.4.0/RELEASE_NOTES.md). Before 6.2.0 the launch
  warns (`Podman.MinimumPodman`).
  - The launch refuses a client whose version it cannot read too, and says so: it cannot then tell
    whether the client parses `subpath=`. The upgrade warning skips such a version
    (`Podman.podmanUpgradeWarning`).
  - Otherwise the layout container would move the volume's entries, and podman would then refuse
    the sandbox's mount: 4.9.3 refuses a mount option that it does not know
    (`pkg/specgenutil/volumes.go`, `parseMountOptions`). No launcher could then start a session on
    that volume: one with the layout fails at the mount, and one from before the layout ends at
    its entrypoint (below).
  - The launch checks the client's version alone (`PersistentVolume.podmanRefusal`). On macOS and
    Windows the podman server in the podman machine mounts what the client parses, and
    `podman version` reports the server's version apart from the client's.
    - podman supports only a server of the client's version: "A configuration where the Podman
      host and machine mismatch is unsupported" (podman-machine-init(1)).
    - A 4.4.0 server already applies a named volume's subpath, which `podman kube play` gained in
      that release, by joining the path. A 5.3.0 server resolves it through `safeMountSubPath`
      (`libpod/container_internal_common.go`).
- Each launch settles the layout in a short-lived container of the proxy image, which mounts the
  volume whole and holds an exclusive lock on `ko-agent-sandbox-volume.lock` at the root. The
  serving proxy mounts only `store`, with `subpath`, so it never sees `home` (`TODO.md`, "The
  layout container"; `VolumeLayout.settle`).
  - The lock is a file because the JDK locks a file exclusively only through a descriptor open for
    writing, which a directory cannot have. A file of that name that a session wrote under layout
    `0.0` stays at the root as the lock, out of the sandbox's view.
  - On a `0.0` volume, the container moves every root entry but the lock into the staging directory
    `ko-agent-sandbox-volume-staging`, writes the file, creates `store`, and renames the staging
    directory to `home` last.
    - The file is written under a temporary name and renamed. A stop before the rename leaves the
      temporary file at an unversioned root, and the next move takes it into `home`.
  - A container that finds the staging directory without the file moves the remaining root
    entries; with the file, it creates `store` and renames the staging directory where either is
    missing. Only the move precedes the file, so a stop at any step completes at the next launch.
  - At every launch the container leaves the volume's root unwritable, mode `0555`, as its last
    step (below).
  - Before it moves any entry, the container refuses when a root entry's name is already in the
    staging directory, names both paths and says to rename one. Its own move renames each entry
    out of the root, so only a planted staging directory collides, and nothing is overwritten.
  - Every root entry but the staging directory and the lock counts as the sandbox's, `home` and
    `store` included, so no file that a session wrote becomes the store. A legacy `home` ends at
    `home/home`, where the sandbox sees it as `~/persistent-volume/home`.
  - The launcher starts the serving proxy and creates the sandbox's container only after the
    layout container exits, since podman refuses a `subpath` mount of a missing subdirectory
    ("Measured", below).
  - The layout container trusts a version file or staging directory that it finds. A session
    under layout `0.0` could plant the file with a `store` that the proxy then reads, such as an
    attacker's login. The user accepts that risk, since nothing wrote the file before this layout.
    A planted staging directory without a collision loses its own name, and its entries land in
    `home`, which the session sees anyway.
- Every container that the launcher creates on the volume carries the layout version as a label.
  The launch refuses while a container without that label uses the volume, and names it: such a
  container, from a launcher before the layout, mounts the volume's root and would see the store.
  - A launcher before the layout that starts after the move still mounts the root. Its session
    could read and write the store there, since the proxy and the sandbox run as one uid. That
    launch happens to someone who runs two builds, or returns to an older one, on a volume that a
    newer build settled.
  - The unwritable root ends that session before its command runs. The entrypoint seeds each
    agent directory that the root lacks, with `mktemp -d` in the root under `set -eu`
    (`ko-sandbox-entrypoint`), and a settled root holds no agent directory. The sandbox and the
    proxy of a launcher with the layout mount `home` and `store` alone, so neither writes the
    root.
  - A launcher before the layout can start between the check above and the move, while the root
    still holds the agent directories, and its session then keeps the root mounted. So the launch
    lists the volume's containers again after the layout container, and refuses as above. A
    container that starts after that list meets the unwritable root.
  - An entrypoint from before the layout that starts between the move and the mode change seeds
    agent directories into the emptied root. A later session of that launcher would find them,
    skip seeding and reach its command with the store mounted. So the layout container, once it
    has left the root unwritable, refuses a root that holds an entry besides the layout's own,
    and names each such entry. Where `home` holds an entry of that name, the refusal names that
    path too, and says that `home`'s is the state from before the migration and the root's holds
    only what was written since: the user removes the root's, or moves over what they want from
    it. It checks at every launch, so no proxy starts on the volume, and the store holds no
    login, while such an entry remains.
  - Podman 6.2.1 left the root's mode when the container of a launcher from before the layout
    mounted the volume's root, on macOS, Windows and native Linux ("Measured", below). Where
    such a session still starts, the user accepts that it reads the store.
- Podman removes no volume that a container uses unless `--force` removes the containers first
  (`podman volume rm`). So a running proxy's volume is never removed or created again under it.
- The store keeps its lock on a file that it never replaces, and writes each change to a new file
  that it syncs and renames over the old one, then syncs the directory. So a proxy that dies
  mid-write, or a podman machine that stops, leaves the old state or the new one whole, and every
  proxy locks the same file.
- Every proxy on a volume then locks a file on one kernel: the podman machine's on macOS and
  Windows, the host's on Linux.
- Not chosen: a podman named volume of its own per persistent volume. It needs a reserved name, a
  label that tells it from a volume that a user made at that name, and a record of its volume's
  creation time, to notice a volume that `podman volume rm` removed or that was created again
  under its name.

Measured:

- macOS, podman 6.1.4, 2026-11-21: a second container's `flock -n` exited 1 while the holder
  held the lock and 0 after the holder was killed.
- Windows, podman 6.2.0, 2026-11-22: the same results.
- Native Linux, Fedora 45, podman 6.2.1, 2026-12-13: the same results.
- These measurements took `flock` locks. The store and the layout container take `fcntl`
  record locks (`FileChannel.lock`), which Linux keeps apart from `flock` locks
  (flock(2)). Both act within one kernel, where every proxy on a volume runs, and
  `VolumeLayoutTest` holds the store's lock in one JVM against another: a proposal waits
  until the holder is killed, and concurrent proposals keep one placeholder. A read of the
  volume's logins completes beside another JVM's shared lock, and waits for an exclusive one.
- macOS, 2026-11-23: a `subpath` mount of a missing subdirectory failed the container's start
  with `securejoin.OpenInRoot home: openat2 …/_data/home: no such file or directory`. A
  subdirectory created by uid 65532 under the sandbox's `--userns=keep-id:uid=65532,gid=65532`,
  and one created by a container's root without it, both mounted as owned by 65532 under that
  mapping, and uid 65532 wrote into each.
- Windows, podman 6.2.1 on WSL2, 2026-12-13: the same results.
- Native Linux, 2026-12-13: the same results, with the volume under
  `~/.local/share/containers/storage/volumes`.
  - After a container's root set the volume's root to mode `0555`, a container that mounted
    the root as uid 65532 under that mapping found mode `555` and could not `mktemp -d` there.
    The host showed `555` at the volume's mountpoint.
  - Four concurrent `podman volume create --ignore` of one name all exited 0.
  - A `subpath` mount of a volume that did not exist failed as a missing subdirectory does,
    and left the volume that podman had created for the mount.
  - A launch of a build from before the layout, under `--workspace=live,fuse`, on a volume
    settled by hand ended at its entrypoint with status 1, before its command: `mktemp` could
    not create `.seeding-anthropic.XXXXXX` in the root. The root kept mode `555`, and `store`
    kept its file.
- macOS, podman 6.2.1, 2026-12-13: the same launch under `--workspace=live,bpf` ended the same
  way, with the root at mode `555` and `store`'s file kept.
- Windows, podman 6.2.1 on WSL2, 2026-12-13: the same as on macOS.
- macOS, podman 6.2.1, 2026-12-15: a volume that `podman volume create` made takes, at its
  first mount, the owner of that container's mount point. Under the sandbox's uid mapping,
  a layout container whose image had a root-owned `/volume` could not create the lock at
  the root; one that mounted the volume after a container of the sandbox image could. So
  the proxy image's `/volume` is owned by nonroot (`ko-agent-egress-proxy/Containerfile`).
- The BPF backend's controller records the volume's mountpoint as the volume's root
  (`KoAgentBpf.launchScript`), and the sandbox mounts `home` beneath that root. macOS, podman
  6.2.1, 2026-12-15: a launch under `--workspace=live,bpf` mounted the volume's `_data/home` at
  `~/persistent-volume`, by the session's `/proc/self/mountinfo`, and `sbt testWithPodman`
  passed, including `SessionBoundaryTest`.
  On the settled volume, the launch's `launch.log` recorded 452 ms for the layout step, which
  runs beside the rules and the run's files, and 54 ms that the proxy's create waited for it.
- Windows, podman 6.2.1 on WSL2, 2026-12-18: a launch under `--workspace=live,bpf` mounted the
  volume's `_data/home` at `~/persistent-volume`, and `sbt testWithPodman` passed, 68 tests. On
  the settled volume, the launch's `launch.log` recorded 3,189 ms for the layout step and 215 ms
  that the proxy's create waited for it.

### No gVisor or microVM isolation layer

Rootless podman is the chosen trade-off between portability and security. Revisit only if
exploitation of the host kernel or the container runtime enters the threat model.

The gVisor issue history also shows that a stronger isolation layer adds compatibility problems of
its own with rootless operation, nesting and mounts. For example, rootless uid mapping breaks
same-uid host file access, the problem that this launcher's `--userns=keep-id` solves. That does not
make gVisor a bad design. The history means that the launcher adds the additional boundary only when
the threat model requires it.

Running more images inside the session is not a second revisit condition. A microVM's guest kernel
would let an image that needs a second uid run unchanged. "Services run as processes, not as
multi-uid nested containers" records what the session offers instead, and which workflows it leaves
out.

The same reason excludes a dedicated podman machine with narrower host shares, and a launch-time
warning about broad shares. Both address container escape, which is outside the threat model.
SECURITY.md has what an escape into the podman machine reaches ("Container, runtime and kernel
escape").

- https://gvisor.dev/
- https://github.com/google/gvisor/issues/9918

### Services run as processes, not as multi-uid nested containers

Under `--nesting=same-uid`, a nested container maps one uid, because `no-new-privileges` denies
`newuidmap` its setuid privilege (SECURITY.md, "No containers inside the sandbox by default").
Stock `postgres` and `nginx` switch to a second uid and fail. A session that needs such a service
runs it as a process bound to 127.0.0.1 (AGENTS-SANDBOX.md, "Containers in here: only if this
session opted in").

A second uid would need one of two things:

- the setuid privilege, which `no-new-privileges` withholds from every process in the session;
- a guest kernel with its own uid range, the layer declined above.

The process has two limits that the design accepts:

- The process serves tests that connect to an address they are given.
  - A test that creates its own container through the Docker API, as Testcontainers does, cannot
    use it.
  - An image that needs a second uid stays unsupported under `same-uid`.
- The service runs under the session's uid. PostgreSQL recommends a separate account, so that a
  compromised server cannot modify its executables.
  - The design does not rely on isolation between session processes. The boundary is the
    container, and every process in it is untrusted.
  - A compromised service reaches exactly what a hijacked agent already reaches.

### No test hook that pauses a launch mid-flight

The FUSE mount's reference count has one state worth attacking: a launch between its `podman
create` and its `podman start`. In that state, the marker and a container that is not running exist
together, and a reap must count the marker (`KoAgentFs`, "The FUSE backend's mount
lifecycle").

Arranging that interleaving at an arbitrary instant would need the launcher to be pausable from
outside, through a variable read on the launch path.

- Such a variable would need to be known, documented in `--help`, and fail closed like every other
  variable.
- The result would be boundary code that carries a hook existing only for a test, on the path that
  decides whether the FUSE backend is mounted at all.

`MountLifecycleTest` provides the same evidence without the hook; its header has how. The test does
not cover an interleaving at some other instant, and a pause hook would not enumerate one either.

### No scheduled or self-triggering verification

`--self-test` runs when a person runs it. It does not run on a schedule, report anywhere, or start
itself after detecting an upgrade. The enforcement happens at the launch that would rely on the
answer:

- today, the FUSE backend's own self-test before every launch under it
  (`KoAgentFs.prepareKoAgentFs`), which refuses the launch when it fails;
- for the staged engine, the stamp that `plan-staged.md` specifies: source, podman machine or Linux
  host, kernel and backing filesystem. A missing or mismatched stamp refuses a staged launch.

Both act at the moment the answer matters, rather than at some earlier one. Revisit if an
unattended workflow needs a stale verification detected before its next attempted launch, and a
failed launch is not enforcement enough. A CI failure that a person reads later is still that
enforcement.

### No Stop hook that gates on a ko-review approval

A managed Stop hook could refuse to let Claude end its turn while the working tree differs from
HEAD without a fresh approval or a recorded escalation from a `ko-review` skill
(`ko-review/doc/design.md`). Rejected:

- The only check a local hook can make cannot tell Claude's changes from the user's own uncommitted
  edits, from a one-line change the user asked for, or from a turn that answered a question. The
  hook would block each stop until the reviewer reviews, spending quota the user did not intend to
  spend.
- Under an egress profile that refuses the reviewer's provider, or before the reviewer is signed
  in, the only way past the block is to record an escalation. That makes the gate a formality.
  Letting the hook pass when the reviewer is unreachable reopens the loophole the hook exists to
  close.
- A managed hook applies to every workspace on the image. A per-workspace opt-in marker would add a
  second mechanism for a workflow that starts only at the user's request.
- Claude skipping a requested review is an instruction failure. The fix belongs in the skill text
  or `AGENTS.md`, not in a hook that runs on every stop.

Revisit if, in use, Claude regularly ends a turn with unreviewed changes after being told to
review, and the instruction fix does not hold. The shape would then be a managed hook with a
per-workspace opt-in marker, still a local check that never runs Codex.

### Host resources are granted by launch options, not variables

A grant of a host resource, such as `--clipboard=<mode>`, `--audio=mic` or `--nesting=same-uid`,
comes from a launcher option, never from a variable. The launcher reads its options from its command
line and from its options file (README, "Options file"), and from no `KO_AGENT_SANDBOX_*` variable.
Every launch prints each grant and each option the file supplies.

- A variable that a shell profile exports reaches every child process: IDE terminals, scripts, and
  a launcher run inside a session. That launcher would take the session's
  `KO_AGENT_SANDBOX_NESTING=same-uid` as its own input. An option reaches only the launch that names
  it, on its command line or in its file.
- The file is under the configuration roots, `XDG_CONFIG_HOME` and `%APPDATA%`, rather than under
  the state root, since the user writes it. The launcher refuses a file inside the workspace, as it
  refuses a state root there: a repository must not choose its own launch's grants.
- The launcher refuses each variable that an option replaced, when the variable is in its
  environment, and names the option (`AgentSandboxLauncher.ReplacedVariables`). The launcher does
  not ignore a profile that exports such a variable.
  - The launcher refuses `KO_AGENT_SANDBOX_NESTING`, `_SESSION_START` and `_CLIPBOARD` on the host
    alone. The launcher sets them inside the sandbox, so a launcher run in a session inherits them.
- The launcher sets `KO_AGENT_SANDBOX_*` variables only inside the sandbox, for the agent and the
  image's scripts to read. No variable with the prefix configures the launcher, and `--env` refuses
  the prefix (`CommandLine.RefusedForwardPrefix`).
  - Four of them state facts that the "What this session may do" section gives in words, for a
    script, which cannot read a fact out of that text:
    - `KO_AGENT_SANDBOX_WORKSPACE` holds the `--workspace` settings in force, such as `live,bpf`.
    - `KO_AGENT_SANDBOX_GIT` is `read-only` where the launch mounts the main worktree's gitdir
      read-only, and `unavailable` where the repository's gitdir is outside what the sandbox has.
      `available` states neither limit: git writes what the workspace mode lets it write, and a
      workspace without a repository reads `available` too.
    - `KO_AGENT_SANDBOX_HOST_OS` is `linux`, `macos` or `windows`.
    - `KO_AGENT_SANDBOX_EGRESS_CRED` holds the `--egress-cred` bindings, one per line, without
      their values. A launch with no binding leaves it unset.
- Every option the file can hold has a value that returns it to its default for one launch.
  - A closed choice names its default, and keeps refusing an empty value.
  - A script's unset variable produces an empty value: `--workspace=$MODE` would otherwise launch
    `live`.

### A cold Coursier cache, and the host's as an opt-in overlay

The image installs its Coursier launchers, and the sbt and Scala distributions that three of them
run, under root-owned `/opt/coursier` (`container/debian-coursier/Containerfile`). A session's
Coursier downloads into the anonymous home, and the downloads go with the session.
`--cache-overlay=coursier` lets a session read the host's `v1` cache through podman's `:O`
overlay, whose writes podman discards (SECURITY.md, "Cache overlay").

- The cold default costs each session its first `scalac` and `scalafmt` downloads, about 90 MB,
  and fails a first run that a narrow egress profile blocks. A session's first sbt run also
  downloads the sbt version that its build selects. In return, host artifacts stay unexposed until
  the user opts in, and every download stays disposable.
- No cache in the image: an image-owned cache, or a default cache image, would grow the image and
  add another cache lifecycle. Revisit by prototyping a root-owned cache in the selected
  image, mounted as a subpath with `type=image,rw=true`; the prototype must prove ownership, the
  nested mount and each platform.
- No automatic overlay: private host artifacts stay unexposed without the option.
- No persistent upper layer: a session gets no write access to executable cache state that later
  sessions read.
- No host-cache mutation, synchronization, eviction or repair, and no sharing of `.sbt`, `.ivy2`,
  Maven or Gradle caches.
- No mount of a caller's source at a caller's destination: such a destination could shadow the
  workspace, the managed settings or the agents' state. Each kind fixes its discovery and its
  destination, and enters `CacheOverlay.Kind` only with a boundary analysis of its own.
- The launch checks the cache before the start prompt, and creates nothing there to test podman's
  `:O`. A podman that refuses it fails `podman create` with its own error, and the launch cleans up
  as after any failed create.
- A host change to the cache during a session is accepted, though the kernel leaves the overlay's
  behavior undefined then (SECURITY.md, "Cache overlay"). `plan-staged.md` rejects OverlayFS over a
  mutable lower tree for the workspace, whose contents must stay coherent. A cache's contents are
  disposable, and a miss downloads them again.
- macOS refuses the option. The default podman machine under podman 6, libkrun through krunkit,
  reports a shared file's owner as the process that asks, and the overlay reads its lower layer as
  the container's root, so the session cannot add a file to an existing directory of the cache.
  `upstream-issues.md`, containers/podman, has the evidence and the request; `TODO.md`, "Deferred —
  `--cache-overlay` on macOS", lists what allowing it takes.
  - Two other routes stay out: the Apple Virtualization.framework provider, since podman 6 made
    libkrun the default; and a design without an overlay on macOS, such as a read-only bind that
    Coursier reads as a local repository, since `--run-on-host` already keeps build caches there.
- On Windows, the option reads the cache of Coursier run on Windows,
  `%LOCALAPPDATA%\Coursier\Cache\v1`. A WSL distribution's cache has only a UNC path on Windows,
  which the launcher refuses; `TODO.md`, "Deferred — a WSL distribution's Coursier cache as the
  overlay", weighs supporting it.
- The README's opening list and diagram show no opt-in host grant, `--claude-plugin-dir` included.
  The option's help names what the session can read.

### What may move across the start prompt

The reader's time at the start prompt could hide a launch step's seconds. A step moves across the
prompt only on these conditions, with the moves measured on Windows (2026-11-21):

- A step moves after the prompt only if the reader still sees what it prints. The agent's TUI
  clears a note printed after Enter, and `--session-start=pause` exists to hold a launch's startup
  lines on screen (README).
  - A refusal may come after Enter, since the launch then ends and no TUI starts. So the proxy
    starts beside the prompt, and the launch joins it just before the sandbox's create. Under
    `--session-start=immediate` the start then runs beside the BPF backend's launch script.
  - A launch through an upstream proxy (`HTTPS_PROXY`) prints the proxy's own transport line, so
    that launch alone waits for the proxy's ready line before its launch lines and prompt.
  - The prompt does not wait for the BPF backend's reconcile either. The reconcile saves its notes
    under the launch lock, and each launch prints the saved notes right before its prompt, under
    either backend (`printReconcileNotes`). A reconcile that ends after the prompt appears reaches
    the screen at the next launch; a refused session recurs in each reconcile anyway.
  - The run's files stay before the prompt, since their listing prints "could not list this
    workspace's containers".
  - In two Windows launches, the prompt appears 0.1 to 0.2s after the run's files are ready, and
    1.5 to 2.3s before both the proxy's ready line and the reconcile's end. After Enter, neither
    join waits. In two launches under `--session-start=immediate`, the proxy's start ends 1.1 to
    1.4s after the reconcile's join, while the launch script runs, and the create waits 0s for it.
- A step moves before the prompt only if it creates nothing that the hold must precede. `launch()`
  records at the hold why the hold comes before the container exists.
  - Creating the container while the prompt waits would gain up to the 2.6 to 3.2s after it, and
    reverses that order. A decline would also wait for `podman rm`, and AWS credentials that
    expired at the prompt would refuse after Enter.

### The image's programs: shell while simple, Rust otherwise

A program that the image provides is a POSIX shell script while it runs commands in sequence, with
redirections, `case` parsing, a `flock` around a block, or a loop that restarts a child. A new
program that traps signals, bounds its own waits, needs a non-blocking open, or parses framed or
binary data is Rust, and so is the port of a shell program that grows past that line.

- The Python programs stay Python until one needs a substantial change, which then ports it:
  `ko-sandbox-mic`, `ko-sandbox-egress-check`, `ko-sandbox-markdown-link-check`,
  `ko-sandbox-text-width` and `statusLine.py`. Their start-up shows nowhere, and porting them with
  their suites would rewrite about 1,800 lines.
  - Each runs under `/usr/local/bin/python3 -I`, which keeps out the agent's `PYTHON*` variables,
    site-packages and `PATH`. `ko-sandbox-text-width` also runs outside the image, so it starts as
    `#!/usr/bin/env python3`.
- Shells disagree on signals: `ko-sandbox-run-on-host` records how dash and bash differ on an
  interrupted `open` and the EXIT trap.
- Rust's standard library has the non-blocking open (`custom_flags`) and `flock` (`File::lock`).
  `mkfifo` and signal handlers need the `libc` crate, which costs no start-up time.
- Rust costs a compile step in the image's build and in each test run, as `ko-agent-fs` already
  pays.
- A Rust program's tests are Scala suites that run its binary, and a port moves a Python suite to
  Scala. The launcher's side of each channel is Scala, and a suite that runs both sides holds the
  contract between them, as `ClipboardRelayTest` does.
- The Rust programs are one Cargo workspace, `container/ko-agent-sandbox/programs`. The image's
  build compiles it, and a suite builds the binary that it runs with `cargo`, as
  `ClipboardBitmapTest` does.

In the sandbox container on aarch64 (2026-11-29), opening a FIFO that nobody reads with
`O_NONBLOCK` took, as the median of 10 runs:

| Program | Median |
| --- | --- |
| Rust 1.100, a release build calling `open` through the `libc` crate | 0.4 ms, 1/20 of Python |
| Python 3.15, `python3 -I` | 9 ms |
| Node 26 | 38 ms, about 4 times Python |
| Java 25, a precompiled class calling `open` through FFM | 75 ms, 8 to 9 times Python |

- Node: its standard library has no `fcntl` and no `flock`, and Node reads `NODE_OPTIONS`, which
  can `--require` a script, from the agent's environment.
  - No agent runs the image's Node: `claude` is a Bun-compiled binary, `codex` is Rust, and
    `copilot` embeds its own Node.
- Java and Scala: FFM (`java.lang.foreign`) reaches libc's `open`, `mkfifo`, `flock` and `poll`.
  The launch needs `--enable-native-access`, and the program needs a compile step and a jar in the
  image.

## The properties verification has to separate

Conflating these properties makes verification look larger than it is.

- **The code's own logic** depends on neither of the others. The privileged dev rig settles it once,
  on whichever host a developer has (`../ko-agent-fs/doc/testing.md`).
- **The kernel** is not one kernel. Each podman machine runs its own: Fedora CoreOS on macOS, and a
  Microsoft build on Windows. Native Linux runs the user's own kernel.
  - The FUSE mount already depends on what a kernel offers. The FUSE backend refuses to mount at all
    when `init` cannot negotiate `AUTO_INVAL_DATA` (`../ko-agent-fs/fuse/doc/architecture.md`).
- **The share**, and the backing under it: the host's workspace as it arrives inside the podman
  machine, over virtiofs on macOS and over the WSL share on Windows.
  - On native Linux, the upper varies instead. The upper there is a named volume stored in the
    host's container storage: btrfs, ZFS, XFS or overlay. Everywhere else, the upper is the podman
    machine's own ext4.

Every case asserts a premise behaviorally, at the layer the product uses it. A case never asserts a
version, a mount option or a declared feature.

- The virtiofs premise is already recorded under this rule
  (`../ko-agent-fs/fuse/doc/verification-log.md`).
- The rule keeps the suite indifferent to *why* an environment changed. A podman upgrade, a
  recreated podman machine, a host OS update and a changed storage driver each appear to the suite
  as a changed behavior, and no case has to anticipate which.

## Prior-art references worth retaining

These are comparison points for future decisions, not dependencies. Each decision links inline the
specific issues it rests on; these are the broader sources.

- Docker AI sandboxes — microVM isolation, direct-vs-clone workspace models:
  https://docs.docker.com/ai/sandboxes/ https://docs.docker.com/ai/sandboxes/security/isolation/
- The workspace root mounted at its own path (`SandboxWorkspace.mountPathOf`) — what the two
  container sandboxes that do the same ran into, read in September 2026:
  - Gemini CLI mounts the unresolved path while its tools resolve real paths. So a symlinked
    workspace root (macOS's `/tmp`) fails its own lookups and splits its sessions. This launcher
    mounts the real path only.
  - Docker Sandboxes spells a Windows drive `/c/…` and serves `\\wsl.localhost` workspaces, where
    `chmod` and `symlink` fail. Docker Sandboxes' users asked for a remapped path, because the host
    path discloses the username and the layout. A maintainer answered in May 2026 that the host path
    serves scripts expecting it, and that the default may change.
  - Antigravity confines commands on the host instead, so its paths are the host's by
    construction. Hosted agents and VS Code dev containers use a fixed path.
  - Open: a second bind at the launch spelling, for an IDE that opened a symbolic path; and
    `/mnt/<drive>` against those tools' `/c/`.

  https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/sandbox.md
  https://github.com/google-gemini/gemini-cli/issues/28416
  https://github.com/google-gemini/gemini-cli/issues/27278
  https://github.com/docker/sbx-releases/issues/598
  https://github.com/docker/sbx-releases/issues/137
  https://github.com/docker/desktop-feedback/issues/158
  https://antigravity.google/docs/sandbox
  https://code.visualstudio.com/remote/advancedcontainers/change-default-source-mount
- Anthropic Claude Code — composed filesystem/network confinement, and its settings/credential
  model: https://www.anthropic.com/engineering/claude-code-sandboxing
  https://docs.anthropic.com/en/docs/claude-code/settings
- OpenAI's Codex Windows sandbox:
  - Proxy variables cannot enforce network isolation.
  - Dedicated Windows users let firewall rules cover spawned commands, while host ACL changes carry
    setup and policy-update costs.
  - The account does not establish protection for guarded directories created during execution.
    That protection is the Windows host-command requirement in
    ["Why only macOS"](run-on-host-internals.md#why-only-macos).

  https://openai.com/index/building-codex-windows-sandbox/
- Docker AI sandboxes' upstream-proxy configuration — the comparison point for `HTTPS_PROXY`:
  https://docs.docker.com/ai/sandboxes/configuration/upstream-proxy/
- Stripe Smokescreen — mature egress-proxy prior art. Smokescreen's ACL-bypass advisories are
  permanent regression inputs, in the proxy's `AgentEgressProxyTest`:
  https://github.com/stripe/smokescreen
  https://github.com/stripe/smokescreen/security/advisories/GHSA-qwrf-gfpj-qvj6
  https://github.com/stripe/smokescreen/security/advisories/GHSA-gcj7-j438-hjj2
- Bazel sandboxing/hermeticity — minimizing ambient inputs/outputs, testing effective boundaries:
  https://bazel.build/versions/9.1.0/docs/sandboxing
- Anthropic Sandbox Runtime — network-boundary regressions that motivate black-box runtime tests:
  https://github.com/anthropic-experimental/sandbox-runtime/issues/225
  https://github.com/anthropic-experimental/sandbox-runtime/issues/88
- Agent sandbox/proxy comparisons, including credential brokering:
  https://github.com/mattolson/agent-sandbox https://github.com/89luca89/clampdown
- Refusal reasons handed to the agent — sandbox-runtime's `deniedDomainReasons`, Codex's
  `codex.network_proxy.policy_decision` reasons, Copilot's firewall report. Here the reasons are
  fixed and launcher-owned, since the ruleset allows hosts, not patterns:
  https://github.com/anthropic-experimental/sandbox-runtime
  https://github.com/openai/codex/tree/main/codex-rs/network-proxy
  https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/customize-the-agent-firewall

## Naming

Directory names follow the terse Unix tradition where the choice is free:

- An abbreviation drops the plural marker with the rest of the word (`doc`, like `bin`, `lib`,
  `src`). A full word names the directory's role in the singular (`probe`, like `spec`, `vendor`,
  `container`), never its contents' count.
- An abbreviation is cut as short as it stays unambiguous: `conf`, not `config`.
- Where a program mandates the name, that name is used: Cargo's `tests/` and `examples/`, sbt's
  `src/main/resources`, XDG's `~/.config`.
- Where a grammar spells it, that spelling is used: the proxy's `defaults/` is the `defaults` of
  `deny defaults`.

Program, plugin and variable names say where they work:

- `ko-sandbox-*` and `KO_SANDBOX_*` name what works only inside the image (`ko-sandbox-entrypoint`,
  `ko-sandbox-egress-check`).
- `ko-agent-sandbox` and `KO_AGENT_SANDBOX_*` name the launcher and the project.
- What also runs on a host carries its own name. That name is the workflow's, not a component's, so
  that another component can join. For example, `ko-review`'s skill asks for `codex` or `claude`,
  and the name is not `ko-codex`, so that `agy` can review too.

The accepted costs of `doc` over `docs`:

- SECURITY.md stays at the repository root (GitHub's community-health lookup reads only root,
  `.github/` and `docs/`);
- a future GitHub Pages site publishes through an Actions workflow rather than the branch-folder
  setting;
- a future mdoc build sets `mdocIn` instead of inheriting its default.

## Design principles to preserve

These are short enough to keep near the implementation as comments.

```text
Anything requiring valuable credentials happens outside the sandbox,
unless the agent fundamentally cannot function without those credentials.
```

```text
Repository-controlled execution stays inside the outer sandbox.
Do not create a host-side execution path merely to make an agent workflow easier.
```

```text
Rule syntax has one meaning. Compiling or optimizing a ruleset may change its representation,
never its semantics: the plain ordered reading of the rules is the specification.
```

```text
What a session may do is decided before launch and cannot be widened by the running sandbox: the
rule file is read on the host and frozen, a refused request names the step but grants nothing, and
a changed file applies at the next launch.
```

```text
The workspace's writability is the user's per-launch choice (`--workspace`).
In a writable mode, the workspace is untrusted output: protect implicit host execution
paths, but keep other workspace files writable, because editing them is the purpose
of such a session; a read-only session's purpose is reading, and its results leave
through the conversation.
```

```text
An allowed host is a possible recipient of sandbox data.
Calling a GET request "read" does not make it an information-flow read.
```

```text
Prefer a small, observable boundary over a richer policy language.
Add policy code only when it removes authority the sandbox would otherwise
have to possess.
```

```text
Do not trade security for performance. A slow boundary is still a boundary;
one loosened for speed is not.
```

```text
Security configuration must fail closed.
Unknown, malformed, or ambiguously interpreted configuration must not silently weaken the
effective boundary.
```
