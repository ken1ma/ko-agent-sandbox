# TODO

This file lists remaining work that adds real security or maintainability for the actual threat
model. This file also lists ideas whose benefit is uncertain, each with the condition that decides
whether to build it. design.md records each idea examined and found without benefit, with its
reason, so that nobody proposes it again. `TODO-run-on-host.md` lists the work on `--run-on-host`,
`TODO-win.md` the work that concerns only Windows hosts, `TODO-linux.md` the work that concerns only
Linux hosts, and `../ko-agent-fs/fuse/doc/TODO.md` the work on the FUSE backend, including the
launcher's side of it.

## Credential brokering — `--egress-cred` and `--egress-preset-cred`

- [ ] Check `--egress-cred` under `--run-on-host` against real hosts. `egress-proxy.md`, "Brokered
  credentials", records the measurement of the GitHub session. The checks:
  - With `--run-on-host=sbt` and two hosts allowed in
    `.ko-agent-sandbox/run-on-host/sbt/egress/rule`: `maven.pkg.github.com`, and
    `mavenregistryv2prod.blob.core.windows.net`, to which the registry's 302 redirects a download
    (https://github.com/orgs/community/discussions/119679, 2024):
    - `--egress-cred=GH_TOKEN@maven.pkg.github.com` resolves a private GitHub Packages artifact;
    - `env` in the command shows the placeholder;
    - `--egress-log` shows the sbt proxy's `inject=GH_TOKEN` line;
    - the blob store's line has no `inject=`, and the store answers 200, not the 400 that the
      discussion reports for a request with an `Authorization` header. If the download is refused,
      record the host that the 302 redirects to.
  - With a binding, `src/probe/ProcArgs.java` finds the value in no environment or argument of
    `podman`, the runner or a supervisor.
- [ ] Test that a host command's request reaches a local origin with the value. The test needs an
  origin that the run-on-host proxy trusts, and that proxy checks origins against the JDK's own
  trust store.
- [ ] Add a token prefix to `EgressCredentials.RecognizedPrefixes` when a measurement shows a
  program that refuses or misreads the placeholder of 22 letters and digits (`egress-proxy.md`,
  "Where the value goes"). Each known case is a value whose prefix the list lacks:
  - `sk-ant-oat01-`: pi 1.3.0 sends the value of `ANTHROPIC_OAUTH_TOKEN` as `Authorization:
    Bearer` when it contains `sk-ant-oat`, and in `x-api-key` otherwise
    (`packages/ai/src/api/anthropic-messages.ts`, `isOAuthToken`; nolabs-ai/nono #1486).
    - pi sends `ANTHROPIC_AUTH_TOKEN` as `Bearer` whatever its value, and a stored credential comes
      before both variables (`packages/ai/src/providers/anthropic.ts`).
    - Claude Code 2.1.326 accepts the placeholder without the prefix (`anthropic-evidence.md`),
      so the prefix waits for pi's measurement (`plan-pi.md`, "Tests").
  - `at-`: Codex reads a `CODEX_ACCESS_TOKEN` without it as an agent identity JWT. The preset
    catalog gives that entry's placeholder the prefix (`design.md`, "The preset credential
    catalog"). The list stays without it: a password that a person chose can start with `at-`,
    and its placeholder would then show the password's length and character classes.
  - No program is known to check a value that has no prefix.
- [ ] In a session of the production image, check the preset credentials (`egress-proxy.md`,
  "Preset credentials"):
  - At each entry's credential-locked hosts under the defaults, the proxy refuses a foreign key in
    each declared form, alone and beside the placeholder.
  - Each client completes a turn with its entry selected: `claude`, `codex exec` and `copilot`, and
    `gh api user` and a private `git clone` for `GH_TOKEN@github`.
- [ ] Settle whether a ChatGPT session cookie authenticates a request at `chatgpt.com`. If it does,
  declare that cookie by name for that host in the catalog (`design.md`, "Refusing another
  credential at a credential-locked host").
- [ ] Add a test for each preset credential requirement that no test covers yet:
  - When a container without the layout's label starts on a legacy volume after the launch first
    lists the containers and before the move, the launch is refused at its second list, and the
    refusal names the container (`PersistentVolume`).
  - While a launch waits at its start prompt, `podman volume rm` of its volume is refused, and
    `--force` ends the launch before its sandbox container starts.
  - A volume created again under the same name gets a new placeholder for an entry.
  - Two launches on one volume from launchers with different state roots get the same placeholder
    for an entry. `ProxyContainerTest` changes only the value between its launches.
- [ ] Finish the work in `plan-login-brokering.md`: its open questions, the other agents' logins,
  and the checks that no test makes yet.
  - The other agents are `agy`, `kiro-cli` and `copilot`. Until the proxy brokers their logins, they
    are the exception to what README's first list says of the model providers' tokens.
- [ ] Install `gh` in the image, and broker its login, `gh auth login`, as `plan-login-brokering.md`
  brokers the other agents' logins: after a measurement ("Measuring a login"), and with its API
  hosts credential-locked in every launch (`login-brokering-internals.md`, "Brokered agent
  logins").
  - The image has no `gh`. The `GH_TOKEN@github` entry and `--egress-cred` give an installed `gh`
    a token that the host holds (`egress-proxy.md`, "Brokered credentials").
  - Copilot CLI sends a logged-in `gh`'s token to `/copilot_internal/user` beside its own
    (`plan-login-brokering.md`, "The other agents' logins"), so the measurement runs both clients
    on one volume.
- [ ] Deferred until a user needs it: `--egress-login <login>:org=<id>`, which accepts a login only
  when the provider's response names that org, the catalog's `org` field: Anthropic's organization,
  or Codex's ChatGPT workspace.
  - It is an operational control, not a security one. `user=` already refuses an attacker's
    account, which cannot hold the user's ID, and `email=` refuses one while the provider keeps the
    address on the user's account (SECURITY.md, "Not defended").
  - It keeps a launch on the org that the work belongs to. One person's identity spans several
    orgs: Claude's subscription and Console logins named one `account.uuid` under two
    organizations (`ko-agent-egress-proxy/doc/preset/anthropic-evidence.md`, "account IDs and Remote
    Control"). So a launch in a company's repository can run on the person's personal plan,
    outside the company workspace's data handling, audit and contract terms.
  - Codex's `auth.json` holds the value as `account_id`, which for this option is the right one to
    give.
- [ ] Measure `CODEX_ACCESS_TOKEN@openai`, which the catalog takes from Codex's source, with a
  token from a ChatGPT Business or Enterprise workspace:
  - launch with `--egress-preset=openai --egress-preset-cred=CODEX_ACCESS_TOKEN@openai bash` and
    run `codex exec --skip-git-repo-check "say ok"`;
  - expect `inject=CODEX_ACCESS_TOKEN` on `auth.openai.com`'s
    `/api/accounts/v1/user-auth-credential/whoami` and on the `chatgpt.com` requests, and record
    every host whose lines carry `cred=`. A line with `cred=` and no `inject=` sent the placeholder
    where the entry does not substitute;
  - record the result in `ko-agent-egress-proxy/doc/preset/openai-evidence.md`.
- Neither option supports AWS: `design.md`, "Credential brokering at the egress proxy", explains
  why, and what a session forwards instead.

## The brokered login store off disk

The brokered logins keep an agent login's real tokens in the persistent volume's `store`
subdirectory, a plaintext file at rest. Keeping them off disk needs a secret that is in no file:

- [ ] The host's keychain holds a key, the launcher pipes it to the proxy at launch as it pipes a
  brokered value, and the store holds the tokens encrypted under it. A token refresh then needs
  nothing from the host, but would if the keychain held the tokens themselves.
  - Open: the hosts without a keychain, such as a Linux host without a Secret Service.
  - A key in a file protects nothing: whoever can read the store can read the key.

## The layout container

A launch that does not find the persistent volume settled runs a short-lived container to settle its
layout, so that the serving proxy mounts only `store` (`design.md`, "The persistent volume's
store").

- [ ] Run `sbt testWithPodman` on native Linux and macOS with the check that skips the layout
  container on a settled volume (`PersistentVolume.settledScript`), which passes on Windows. Native
  Linux also needs the run for the mounts of the volume's `home` and `store` by `subpath`, which
  pass on macOS and Windows (`design.md`, "The persistent volume's store", "Measured").
- [ ] In spring 2027, remove the move of a `0.0` volume's root entries into `home`
  (`VolumeLayout.moveIntoStaging` and the staging directory). The layout container then lays out
  an unversioned volume as a new one, and its refusal of extra root entries lists the old entries;
  reword that refusal for a volume that nothing moved, and README's `--persistent-volume` text.
  - Keep the label check, the root's mode `0555` and that refusal: they keep a session of a
    launcher from before the layout from reaching the store, and such a launcher can still run
    once the move is gone.

## Server tools that connect where a request says

A model request can make the provider connect to a server the request names, outside the ruleset
(SECURITY.md, "The web reached through the model provider"). Anthropic's Cowork proxy "blocks
headers that would enable server-side fetch", without naming them
(https://www.anthropic.com/research/how-we-contain-claude). Each control below waits for a
measurement showing whether Claude Code or Codex sends what it refuses:

- [ ] Refuse `anthropic-beta: mcp-client-*` at `api.anthropic.com`, which turns on the MCP
  connector (https://platform.claude.com/docs/en/agents-and-tools/mcp-connector). Claude Code's
  evidence lists `/v1/mcp_servers`, so the measurement comes first.
- [ ] Refuse a request whose body declares `web_fetch` or `mcp_toolset` in its `tools` at
  `api.anthropic.com`, or `mcp` at `api.openai.com`
  (https://developers.openai.com/api/docs/guides/tools-connectors-mcp.md).
  - The proxy parses a body only at a brokered login's token and revoke endpoints, where
    `login-brokering-internals.md` decided to refuse by body ("The checks of a brokered login's
    traffic"). A refusal by body at a model host's API endpoints needs a decision of its own, since
    the proxy would then read every model request whole before forwarding it.
  - The tool types carry version dates, so the check follows each release's names.
  - Claude Code's WebSearch runs on the provider's servers, so the check leaves the search tool
    alone.

## Default hosts granted whole

A grant covers what a session needs, not what looks harmless today (`design.md`, "Design principles
to preserve"). 160 lines of the proxy's `defaults/host` grant a whole host.

- [ ] For each of those lines, name the paths that the line's purpose needs. Propose narrower lines
  where the host also serves something else, such as an application, an account page or an API.
  - Take the paths from the documentation's own index and links, and from the requests that the
    image's programs send. Include a redirect's target, whose bare path (`/docs`) a tree (`/docs/`)
    does not contain.
  - What a host answers today can show that a whole-host grant is too wide, never that it is safe.
  - Start with "agent docs": `opencode.ai` also serves a model API and a console login, as its
    comment says.
  - A host whose paths are its content, such as a package registry or a forge, keeps its whole-host
    grant, with that reason beside its line.
  - Add each narrowed host to `AgentEgressProxyTest`, "the catalog allows only the documentation of
    a host that also serves an application or an API".

## Comparable sandboxes, read for ideas to take

Each pass reads a project's current release for what this launcher lacks or does worse. The pass
records each idea where its decision is recorded: an adopted idea in a plan or this file, a declined
one in design.md with its reason. The pass then updates the project's line here with the version
read and the ideas still undecided.

- nono (https://github.com/nolabs-ai/nono): a sandbox with a credential proxy, a sandbox per tool,
  Sigstore attestation of skills and instruction files, a tamper-evident audit log and file
  rollback. Read 2026-11-21: nono-proxy 0.82.0, and the documentation at e75c83b. Undecided:
  - Sandboxed OAuth logins (`docs/cli/features/sandboxed-oauth-logins.mdx`) are taken up by the
    brokered logins (`login-brokering-internals.md`, "Brokered agent logins").
  - [ ] A placeholder in a declared shape, such as `sk-ant-oat01-{}` or `ghp_{}`, for a client that
    checks a token's prefix. The item on token prefixes, under "Credential brokering", lists the
    known clients.
  - [ ] AWS SigV4 re-signing at TLS-intercepted hosts, which answers 403 to a key ID that the
    profile does not name (`docs/cli/features/credential-injection.mdx`). design.md leaves
    re-signing out.
- Docker Sandboxes (https://github.com/docker/sbx-releases): the releases and issues, the source of
  many failure reports that design.md cites. Not yet read as a pass. Its agent logins, which it
  brokers by answering token requests itself (https://github.com/docker/sandbox-kit-spec,
  `credential@1.md`, `oauth`), are weighed in `login-brokering-internals.md`, "Brokered agent
  logins".
- sandbox-runtime (https://github.com/anthropics/sandbox-runtime), Claude Code's sandbox:
  credential masking, SigV4 re-signing and violation reports. Not yet read as a pass.
- Codex's `codex-rs/network-proxy` (https://github.com/openai/codex): the credential broker and
  the policy decisions handed to the agent. Not yet read as a pass.
- greywall (https://github.com/GreyhavenHQ/greywall), a sandbox without containers, and clampdown
  (https://github.com/89luca89/clampdown), a container sandbox; both broker credentials. Not yet
  read as a pass.
- OpenShell (https://github.com/ai-openshell/openshell), an agent runtime whose proxy
  TLS-terminates and swaps placeholders, with Copilot CLI as a provider. Only its gateway refreshes
  OAuth tokens, and it writes each new access token to the provider record
  (https://docs.nvidia.com/openshell/latest/how-it-works/providers/overview.md, "Credential
  Refresh"). Not yet read as a pass.
- Lens sandbox-core (https://github.com/lensapp/lens-sandbox-core), the policy, proxy and
  credential library of Lens's sandbox. Its proxy answers OAuth token and refresh requests with
  placeholders (`oauthTokenAnswer`, `oauthRefreshAnswer`, PR #63). Not yet read as a pass.
- iron-proxy (https://github.com/paradigmxyz/iron-proxy), an egress firewall that swaps secrets,
  and GitHub's agentic-workflow firewall (https://github.com/github/gh-aw-firewall), which sets
  each Copilot host's `Authorization` scheme (`containers/api-proxy/providers/copilot-auth.js`).
  Not yet read as a pass.

## IDE integration through VS Code's Agent Host

- [ ] Carry out `plan-ide-integration.md` from its phase 1, in this order:
  - the measurements that step 2's "Not measured" paragraph says the relay's design needs first,
    then that design;
  - one harness (step 3);
  - `--protocol=ahp` (step 4), whose acceptance stages the same paragraph lists.
  - ACP is deferred; the plan keeps ACP's reviewed design and the conditions that reopen it.

## The sandbox as a self-hosted environment for the providers' hosted agents

Anthropic's Managed Agents, OpenAI's Agents API and the Gemini API's managed agents run the agent
loop on the provider's servers, and send the tool calls to a worker that the user runs. Each
provider leaves the worker's isolation and egress limits to the user, and this launcher already
supplies both to an agent.

- OpenAI runs the Codex harness, and Google the harness of the Antigravity IDE. Anthropic's overview
  of Managed Agents does not say whether its harness is Claude Code's.
- All three bill the model's tokens at API rates. Anthropic adds a charge per session-hour.

| Provider | Worker | Key | Header of the key |
|---|---|---|---|
| Anthropic | `ant beta:worker poll` | `ANTHROPIC_ENVIRONMENT_KEY` | `Authorization` |
| OpenAI | `codex exec-server --remote` | `CODEX_API_KEY` | `Authorization` |
| Google | `gemini-api environments connect` | `GEMINI_ENVIRONMENT_KEY` | `X-Goog-Environment-Key` |

- The presets grant `api.anthropic.com` and `api.openai.com`. No default or preset has a line for
  the hosts that carry OpenAI's and Google's tool calls over a WebSocket:
  `codex-cloud-environments.chatgpt.com` and `generativelanguage.googleapis.com`.
- On 2026-12-20, `ant` 2.22.0, `codex` 0.179.0 and `gemini-api` 0.8.0 each sent a placeholder of 22
  letters and digits in the header listed above, in its first request to a local server. So
  `--egress-cred` can keep the key out of the sandbox, as far as that request shows.
- The image has `codex`. It lacks `ant` (50 MB unpacked) and `gemini-api` (20 MB).
- `openai` (https://github.com/openai/openai-cli) adds nothing here: 1.66.0 has no worker and no
  command for the Agents API, and unpacks to 94 MB.

Sources:

- https://platform.claude.com/docs/en/managed-agents/self-hosted-sandboxes-reference
- https://platform.claude.com/docs/en/about-claude/pricing, "Claude Managed Agents pricing"
- https://developers.openai.com/api/docs/guides/agents-api/environments/self-hosted.md
- https://developers.openai.com/api/docs/guides/agents-api/overview.md
- https://github.com/google-gemini/gemini-api-cli/tree/main/docs/self-hosted
- https://aistudio.google.com/docs/agents and https://aistudio.google.com/docs/antigravity-agent

- [ ] Run each worker in a session of today's launcher, with its key bound by `--egress-cred`, and
  complete one hosted session that edits a workspace file. Start with Codex, which the image has.
  Record:
  - whether the image's stable Codex connects, since OpenAI's page installs `@openai/codex@alpha`;
  - every host and path, and whether each WebSocket goes through `HTTPS_PROXY`;
  - whether a later request sends the key in a place that the binding does not cover.
- [ ] Decide how much a worker's sandbox shares. Whoever can start a session in the provider's
  environment runs commands in that sandbox.
  - The agent-state volume holds the agents' logins, which a worker does not need.
    `--persistent-volume` can give the worker a volume of its own.
  - Hosted sessions that share the workspace can overwrite each other's changes, as concurrent
    launches can. Each session may need a worktree of its own.
  - Every process in the sandbox can use the key through its placeholder, and Anthropic's key gives
    access to every session of its environment.
  - With one sandbox per session, a poller on the host keeps the key and launches a sandbox with
    only that session's secret (`ant beta:worker poll --on-work`,
    `gemini-api environments poll --provision-cmd`). An OpenAI executor already serves one session,
    and holds the key.
- [ ] Then add what the chosen shape needs:
  - `ant` and `gemini-api` in the image;
  - the two missing hosts, in a preset or as documented rule lines;
  - a writable `/mnt/memory` for Anthropic's memory stores, whose paths the API sets: the
    sandbox's root is read-only;
  - the workspace root as each worker's working directory, since the sandbox has no `/workspace`;
  - `--nesting=user-namespace` for OpenAI's `review: "auto_review"`, under which Codex creates a
    sandbox of its own.

## The host microphone for voice dictation

`mic.md` has the design and what is measured.

- [ ] On the latest stable Debian, Fedora and Ubuntu desktops, check:
  - the recorder programs that their default installs include;
  - whether ALSA's `default` PCM records from the microphone;
  - the package that the missing recorder's message should name;
  - the environment the reaper's job needs to find the audio server's socket (`XDG_RUNTIME_DIR`,
    `PULSE_SERVER`).

## Codex's `/voice`: WebRTC media through the egress proxy

- [ ] Serve Codex's `/voice` (`mic.md`, "Codex"). Find what its WebRTC media connection
  needs, either UDP to the host and port that the call's setup gives, or TCP or TURN on 443. Then
  give the proxy a way to forward that connection.
  - The defaults inspect `chatgpt.com`, so the log shows the setup's paths.
  - A grant by address and port would be a new kind of egress rule, for the ruleset and
    SECURITY.md.
  - Then measure Codex's helper on the daemon:
    - whether the helper opens ALSA's `default` through the PulseAudio plugin with no card to list,
      and uses the null sink as its speaker;
    - whether capture and playback run together for minutes (openai/codex#47370's code 37). Try
      `pipewire-alsa` if alsa-plugins' pulse PCM fails (`mic.md`, "Decisions");
    - whether the reply appears as transcript;
    - whether the helper's feature gate opens for the login.

## A FIFO in the workspace hangs the podman machine

Decided 2026-10-25: on every platform, the creation of a FIFO in the workspace and a time change on
a FIFO there are refused, until libkrun opens the FIFO without blocking (`upstream-issues.md`,
containers/libkrun).

- [ ] Research why a write through a FIFO hung the podman machine, and which refusals prevent that.
  The recorded reason, that the kernel flushes the FIFO's times to the share, is a hypothesis that
  Linux 7.2.5's source contradicts:
  - FUSE, which virtio-fs uses, sets `S_NOCMTIME` on every inode that is not a regular file
    (`fs/fuse/inode.c`, `fuse_iget`), so `file_update_time` returns without changing the times
    (`fs/inode.c`).
  - Trace on the macOS podman machine whether a write through a FIFO on the share sends a `SETATTR`
    request, and which request precedes the hang.
  - Then restate the reason, or remove the BPF backend's refusal of every open of a FIFO. The reason
    is also in `upstream-issues.md`, `limitations.md` ("No FIFO in the workspace"),
    `../ko-agent-fs/bpf/doc/architecture.md` ("The policy"), `policy.bpf.c` (`file_open`,
    `file_receive`) and `fs.rs` (`setattr`).
- [ ] After that research, file the libkrun report (`upstream-issues.md`, "Setting a FIFO's times
  blocks the macOS virtio-fs server"), with the trigger that the trace shows.

Where the refusals are:

- The FUSE backend refuses both (`../ko-agent-fs/fuse/src/fs.rs`, `mknod` and `setattr`;
  `tests/mounted_mutate.rs`, `a_fifo_is_neither_made_nor_retimed_through_the_mount`).
- The BPF backend's hooks refuse both, and any open of a FIFO. Under the `unix-socket` value of
  `--workspace`, the hooks also refuse a FIFO's descriptor
  (`../ko-agent-fs/bpf/doc/architecture.md`, "The policy").

Why the refusals cover more than the creation, as recorded with the decision; the research above
questions this reason:

- A session's write through a FIFO makes the podman machine's kernel flush the FIFO's changed times
  to the share itself, with no `utimensat` from any process. Refusing only the creation would let a
  session trigger the hang by writing to a FIFO that the host made.
- The BPF hooks never see that flush, so the BPF backend refuses the open instead. The FUSE
  backend's daemon receives the flush as a `SETATTR` request and refuses it.

## Documents named by URL in messages

- [ ] Once the repository's documents have a public URL, set `RepositoryDocument.Root`
  (`../ko-agent-egress-proxy/app/src/main/scala/RepositoryDocument.scala`) to it, ending in `/`.
  Messages then name each document they cite by URL instead of by its path in the repository.

## `src/probe/`: the shell probes as Scala CLI scripts

`development.md`, "Probes", says to write a host-side probe as a standalone Scala CLI script.
Three probes in `src/probe/` are shell scripts. Two run on the macOS host, and
`podman-attach-stdin.sh` runs on any host with podman.

- [ ] Rewrite each shell probe as a Scala CLI script, and update the documents and code comments
  that cite its path: `podman-attach-stdin.sh`, `seatbelt-semantics.sh` and `session-recovery.sh`.

## The image's two shims as Rust programs

`design.md`, "The image's programs: shell while simple, Rust otherwise", calls for Rust for both
shims: `ko-sandbox-run-on-host` traps four signals and runs a startup watchdog, and
`ko-sandbox-clipboard` bounds its waits and sends a byte-counted body.

- [ ] Port `ko-sandbox-run-on-host` and `ko-sandbox-clipboard` to Rust, keeping their FIFO
  protocols, and point `RunOnHostChannelTest` and `ClipboardRelayTest` at the ports. The ports'
  tests stay in these Scala suites (`design.md`).
  - The suites rewrite each shim's `dir=` line. A binary needs another way to receive the suites'
    FIFO directory.
  - The ports join the workspace of the image's Rust programs,
    `container/ko-agent-sandbox/programs`, and the suites build their binaries as
    `ClipboardBitmapTest` builds the converter.
  - A `req` replaced by another FIFO fails every call until a relaunch (`Podman.fifoRequestReader`).
    The port should recover from it without killing a reader that is about to open the current
    `req`. ENXIO on an `O_NONBLOCK` open only says that no reader holds `req` open at that
    instant, so the port needs another way to tell a reader stuck on the old FIFO from one not yet
    in its open.

## BPF suite reruns

The sources of these suites changed since their evidence was measured. One rerun of a suite clears
its item (`../ko-agent-fs/bpf/doc/evidence.md` has the procedure).

- [ ] Before the reruns, correct these texts, which the digests cover:
  - `../ko-agent-fs/policy/include/records.h` and the generator in `policy/src/bpf_records.rs` say
    that only sockets are judged beneath the persistent volume's root. `file_receive` judges a
    received file there too.
  - `KoAgentBpf.scala`: "podman info did not answer the podman machine's kernel release" should say
    "did not report", and "found the attached policy other than this launch intended" should say
    "found an attached policy that this launch did not intend", and "Fix what the error names"
    should say "Fix what the error reports".
  - Step names in `Lifecycle.scala` and `Policy.scala`: "under --unix-socket", "in data alone", "of
    this launch alone", "alone and together" and "for want of a slot".
- [ ] Rerun the policy suite on macOS and on Windows, and rewrite "Policy on macOS" and
  "Policy on WSL podman" from the reruns.
- [ ] Rerun the lifecycle suite on macOS and on Windows, and rewrite "Lifecycle on macOS" and
  "Lifecycle on WSL podman" from the reruns.
- [ ] Rerun the benchmark suite on macOS and on Windows, and rewrite "Benchmark on macOS" and
  "Benchmark on WSL podman" from the reruns.
- [ ] Rerun the launcher suite on macOS and on Windows, and rewrite "Launcher on macOS" and
  "Launcher on WSL podman" from the reruns.

## Smaller faults that a check of the documents found

- [ ] `CredentialRewrite.printedTarget`: in `?<placeholder>=<placeholder>`, the parameter's name
  reaches the audit log as sent.
- [ ] `RunOnHostRuntimeDescriptor.fingerprint` holds the placeholders, not the credentials' values.
  Two launches on one volume with different values of one preset credential share a runtime, so a
  command can use the other launch's value. Read in the code, not run.
- [ ] `KoAgentBpf.teardownScript` deletes the session's record even when `controller unpin` or the
  cgroup's removal failed, and `reconcileScript` finds sessions only by their records. Keep the
  record until both succeed, so that the next launch's reconcile retries.
- [ ] `SbtBuildVolumes.prepare` creates the missing `project` and `project/target` directories in
  the workspace without a launch line. Print one, or keep the exception that SECURITY.md states.
- [ ] A running host command's proxy keeps its rule lines because what a launch may reach is decided
  at launch (`design.md`, "Design principles to preserve"). But each proxy reads the rule file when
  it is created, so an edit during a session reaches later Maven commands and build directories not
  yet used. Decide whether the launch hands every program's lines to the runner.

## A bare repository named as the main worktree

- [ ] Have `SandboxWorkspace.mainWorktreeOf` also read `config.worktree` in the common gitdir, and
  name no main worktree where that file sets `core.bare`.
  - git 2.49 and later read `core.bare` there (`worktree.c`, `is_main_worktree_bare`); 2.48 does
    not. A launch from a linked worktree of such a bare repository can offer to share the agent
    state of a directory that git does not call a worktree.
  - Correct the method's comment, and the case in `SandboxWorkspaceTest` that expects
    `root.resolve("main-wt")`.

## Tests and probes that check less than they say

- [ ] `SeccompProfileTest`: add `open_tree_attr`, `setxattrat`, `fremovexattr`, `removexattrat` and
  `file_setattr` to `Default`'s allow list, which says that it names every refused syscall. Without
  them, no test shows that the derived profile drops a default's allow rule for these five.
- [ ] `SandboxWorkspaceTest`, the case "module" of a gitdir outside `worktrees`: write `../..` to
  its `commondir`, not `..`. With `..`, `mainWorktreeOf` stops at the check of the `.git` name, and
  no case reaches the check of the `worktrees` directory.
- [ ] `SandboxWorkspaceTest`: add a `.git` symlink to a pointer file whose gitdir is inside the
  workspace, where `noGit` returns None; and accept each name of `BoundaryDirEntries`, since no case
  covers `file`.
- [ ] `AgentSandboxLauncherTest`, "each variable that tells the sandbox what is in force": check
  `RunOnHostChannel.RunOnHostVariable` too. The launcher passes it as `--env=${...}=`, a form that
  the test's pattern does not match.
- [ ] `AgentSandboxLauncherTest`: pass `KoAgentBpf.buildCommands` to the tests of the remote sources
  and of the build commands' flags. The comments in `ContainerfileSources` say that those tests
  read every bundled Containerfile and check the flags of every build command.
- [ ] `../ko-agent-fs/policy/probe/observe-git.sh`: take only a gitdir's own `HEAD` for a gitdir
  root. The script also counts `logs/HEAD` and `refs/remotes/origin/HEAD`, and passes their
  directories to the classifier as roots.
- [ ] `../src/probe/ahp-hostile-host.py`, `_reverse`: record the timeout that the caller passed. The
  grant probe waits 180 s, and its record says 20 s.
- [ ] `../src/probe/ProcArgs.java`: add `--child=<this file>` to the usage message.

## The BPF backend's later versions

The first version of the BPF backend (`bpf-lsm-cgroup.md`) leaves these items to the versions after
it. Each item waits for the gates that the suites list for it (`../ko-agent-fs/bpf/doc/evidence.md`,
"Suites"). Until then, a `bpf` launch of those sessions is refused, read-only ones included, and the
refusal tells the user to select `fuse`.

A quoted section name below without a document refers to one of the BPF backend's three documents,
whose section names are distinct.

- [ ] `NESTING=same-uid` and `NESTING=user-namespace` sessions, where the session mounts and creates
  user namespaces. The version needs:
  - the routes a nested podman needs, and the free slots;
  - overlayfs's `user.overlay.*` names;
  - the every-hook suite's nested-podman measurement;
  - the policy suite's alias and overlay rows. Among them is a copy-up that moves a protected object
    to a new inode in the overlay's upper layer, written during the copy and right after it. That
    object must stay protected by only its position, not by anything that waits for a notification
    from user space;
  - a key for `file_receive` other than the mount namespace, since a nested container of such a
    session would fail a mount-namespace key (`../ko-agent-fs/bpf/doc/architecture.md`, "The
    hooks").

  The version's policy suite rows:
  - the session binds the workspace and a nested filesystem at other paths in a mount namespace of
    its own, and mutates through the aliases and through an overlay mount;
  - a host hard link to a nested `.git` pointer file, made before and after launch. This is the
    residual that `../ko-agent-fs/bpf/doc/architecture.md` records under the second-name rule.

  The version's gate stays unmet until the user makes the two decisions below; nothing is
  pre-accepted.
  - Which routes stay open under `NESTING=same-uid`:
    - The seccomp rule cannot refuse the syscalls a nested podman needs ("Every hook on macOS",
      nested podman, in `../ko-agent-fs/bpf/doc/evidence.md`).
    - The two free slots (`../ko-agent-fs/bpf/doc/architecture.md`, "The hooks") can hold two of
      the routes' hooks.
    - A `NESTING=none` session attaches eight hooks and such a session ten, so both fit the ten
      slots of the podman machine's kernel at once. One route's hook has no slot when something else
      under the same kernel holds a slot, or when a `unix-socket` session holds the ninth.
    - Each route's consequence when left open:
      - `inode_set_acl` open: an ACL set on a protected file rewrites its mode bits
        (`posix_acl_update_mode`), a `chmod` the hooks never see;
      - `inode_remove_acl` open: an ACL the host set on a protected file can be removed. The mode
        bits stay, since `fuse_set_acl`, `ext4_set_acl`, `xfs_set_acl` and `btrfs_set_acl` update
        the mode only for a non-null ACL;
      - `inode_setxattr` open: a `user.` xattr can be set on a protected file, which no host
        program here reads (`xattr_permission`; `cap_inode_setxattr` needs `CAP_SYS_ADMIN` for the
        other `security.` names);
      - `inode_setxattr` open, from a user namespace the session creates ("The policy"):
        `security.capability` can be set on a protected file.
        - `cap_inode_setxattr` exempts that name, and `cap_convert_nscap` admits it with
          `CAP_SETFCAP` in the caller's namespace for a file whose owner is mapped there
          (`security/commoncap.c`), as the session's own files are.
        - The capability written is namespaced to that user namespace, and no host process is in
          it;
      - `inode_removexattr` open: a `user.` xattr the host set can be removed. So can a
        `security.capability` the host set, from a user namespace the session creates
        (`cap_inode_removexattr`, `capable_wrt_inode_uidgid(..., CAP_SETFCAP)`);
      - `inode_file_setattr` open: a flag other than the append-only and immutable ones, or an
        `fsxattr` field other than the project id, can be set on a protected file the session
        owns ("Inventory", the row "file_setattr, 2 ioctls");
      - `file_ioctl` and `file_ioctl_compat` open: the commands of the "Inventory" row "other ioctl
        commands" reach a protected entry. Such an entry can have its ext4 generation and ctime
        set, get an encryption policy if it is an empty directory, or be made permanently
        read-only.
  - overlayfs's `user.overlay.*` names on protected directories, where the session can mount. No
    taken slot holds `inode_setxattr`, and the seccomp rule does not see overlayfs's own writes
    (`../ko-agent-fs/bpf/doc/architecture.md`, "Attributes, flags and ioctls"). Choose between:
    - accepting the names: a `user.` xattr on a protected directory, which no host program here
      reads;
    - `inode_setxattr` in a free slot on such sessions. That hook also covers the "Inventory" row
      "setxattr*, removexattr*" there, and leaves one free slot for the decision above.
- [ ] Native Linux hosts, under the design in `bpf-lsm-cgroup.md`, "Native Linux". The version
  needs:
  - the controller's two refusals, and the mount under the bind source there with a nested mount
    holding a `.git`. The lifecycle suite measures these in the podman machines;
  - the host's own mount topology under the workspace (`../ko-agent-fs/bpf/doc/architecture.md`,
    "Mounts");
  - `--self-test`'s BPF corpus rows there, which run only on the podman machines
    (`../src/main/scala/BpfSelfTest.scala`).
- [ ] The classifier in Rust, once `rustc` emits the CO-RE field relocations that the walk's reads
  need (https://github.com/aya-rs/aya/issues/349).
  - The user: "Rust should give us fewer vulnerabilities and fewer things to harden with great
    efforts." `bpf-lsm-cgroup.md`, "The recorded decisions this answers", states what the language
    can and cannot cost in the program.
  - The port keeps the shape the verifier accepted in C: the numeric-iterator loops with their
    state in map memory, the masks `barrier_var` keeps, and the global functions verified once per
    program. Each must be found under Rust's BPF target and measured on both kernels, as the
    every-hook and policy suites measured the C program.
  - A loader other than libbpf, for the controller or the port, must first be shown to resolve the
    object's CO-RE relocations as libbpf does on both kernels. The demonstration uses a fixture
    whose BTF holds two types of one name, since a loader that picks the wrong type reads the wrong
    field without an error (reported against Aya as its issue 1727, not verified here).

## Attribute routes as `--workspace` values, spending the free hook slots

Under `--nesting=none`, the seccomp profile refuses extended attributes, ACLs and `file_setattr`
everywhere in the session, `/home` and `/tmp` included, since a seccomp filter sees no path and no
descriptor's file (`SECURITY.md`, "The default's seccomp profile";
`../ko-agent-fs/bpf/doc/architecture.md`, "Attributes, flags and ioctls").

- The profile could refuse the ioctl commands that set a file's flags only by spelling every
  allowed command as a masked prefix, some 255 rules. The user's decision of 2026-10-26 left those
  rules unbuilt; the last item lists what reopens that decision. On the podman machines, the shares
  answer those ioctls with `ENOTTY`.
- The BPF hooks could judge these operations by position instead, as the hooks judge the rest of
  the policy. But the seven hooks needed (`inode_{set,remove}xattr`, `inode_{set,remove}_acl`,
  `inode_file_setattr`, `file_ioctl{,_compat}`) exceed the free slots. The policy leaves two of the
  kernel's ten slots free, and one under `unix-socket`.

Decided 2026-10-26: the rule stays for every session, and the routes become values of
`--workspace` that a user selects, like `unix-socket`, each using hook slots of its own.

- [ ] Add the values `xattr` (two hooks) and `acl` (two hooks), each allowed only with `bpf`.
  - Under such a value, the session's hooks judge that family by position, and the launch's
    seccomp profile omits the family's rule.
  - A launch whose selected values need more slots than the kernel has free is refused, and the
    refusal gives the count. So the user cannot have every value at once.
  - For file flags and the ioctls (three hooks), the shares' own errors remain the protection until
    a value for them fits. Native Linux ("The BPF backend's later versions") needs that value or the
    hooks, since its filesystems implement those operations.
  - The per-launch profile: one derived file per combination of values under the state root,
    beside `nesting-none.json`, whose path `podman create` receives.
  - The read-back and the proof cover the added hooks as they cover `file_receive`: one refused
    operation per hook of the set (`../ko-agent-fs/bpf/doc/architecture.md`, "Lifecycle", 3).
  - Every sandbox on the podman machine shares the slots, and the `same-uid` version's nested podman
    needs some of these routes. Record in "The BPF backend's later versions" which values that
    version admits.
- [ ] In the seccomp profile, refuse the ioctl commands of two "Inventory" rows
  (`../ko-agent-fs/bpf/doc/architecture.md`) by masked prefixes, about 255 rules: the two ioctls of
  the row "file_setattr, 2 ioctls", and the commands of the row "other ioctl commands". Do so once
  any of these holds:
  - a share, a kernel or a virtiofs server starts implementing `FS_IOC_SETFLAGS` or one of the
    other ioctl commands, which reopens that row (`../ko-agent-fs/bpf/doc/evidence.md`,
    "Environment evidence");
  - native Linux is admitted, whose filesystems implement these commands;
  - the compiled prefix filter is measured on both podman machines and found small enough beside
    podman's profile.

  The user's decision of 2026-10-26 left the refusal out of the first version: the shares'
  `ENOTTY` on both podman machines closes the two rows. The alternative is the value for file flags
  and the ioctls above.

## The uid/gid mapping warm-up's retirement

- [ ] Remove `ImageBuilds.warmUpUidGidMappingCopies` and its calls once rootless podman stops
  copying an image for a new uid/gid mapping. On Windows, where the copy took about 100s,
  `--update` then prints `warmed … in` under a second.
  - `--update` rebuilds the sandbox image without cache. A `--build` that reuses the cached image
    reuses its copy too, so its short duration shows nothing.
  - Podman's maintainers call the copy expected: the kernel allows ID-mapped mounts only to root,
    and they know of no plan to change that.
    https://github.com/podman-container-tools/podman/issues/26479

## Capabilities a `NESTING=none` session could keep

- [ ] Decide whether `NESTING=none` keeps `CAP_SYS_CHROOT`, which the session's `--cap-drop=ALL`
  removes (`AgentSandboxLauncher.scala`). Without the capability, containers-common's seccomp
  profile answers `chroot` with `EPERM`, in a user namespace the session creates too (measured
  2026-10-17: `unshare -Ur chroot / true` fails with `Operation not permitted`).
  - Grant it only when a tool that the sessions run needs it. Chromium's namespace sandbox is not
    one: it also needs a user namespace, which the `--nesting=none` seccomp profile refuses
    (`SECURITY.md`, "No containers inside the sandbox by default").
  - Record each risk of `chroot` with what removes the risk. Start from `SECURITY.md` ("No
    containers inside the sandbox by default"), which judges `chroot` for `same-uid`: nothing in
    the sandbox is chroot-confined, and `no-new-privileges` leaves no setuid program for a crafted
    root to confuse. podman grants the capability to every process in the session.
- [ ] Look for other capabilities a session could hold without weakening a boundary, and grant only
  those that a tool run in the sessions needs. For each capability, find:
  - the kernel checks that test it, and in which user namespace. podman grants the capability in
    the rootless container's user namespace, so a check against the initial namespace still fails,
    as for `CAP_LINUX_IMMUTABLE` and `CAP_DAC_READ_SEARCH` in
    `../ko-agent-fs/bpf/doc/architecture.md` ("Inventory", the rows "file_setattr, 2 ioctls" and
    "a second path");
  - the syscalls the seccomp profile allows only with it, such as `chroot` for `CAP_SYS_CHROOT`
    and `open_by_handle_at` for `CAP_DAC_READ_SEARCH` (`includes.caps` in
    https://github.com/containers/container-libs/blob/main/common/pkg/seccomp/seccomp.json; read
    the copy the podman machine's containers-common package installs);
  - which boundary in `SECURITY.md` or `bpf-lsm-cgroup.md` relies on its absence.
- [ ] A change that grants a capability also updates, in the same change:
  - the set that the entrypoint's check (`ko-sandbox-entrypoint`) and `SessionBoundaryTest.scala`
    expect;
  - the statement of that set in the first section of
    `../container/ko-agent-sandbox/AGENTS-SANDBOX.md`;
  - for `CAP_SYS_CHROOT`, the `same-uid` launch line (`LaunchMessages.scala`, `nestingLine`) and
    `README.md`'s `--nesting` entry, which say that `same-uid` adds the capability.

## The guard's root identity on macOS

The guard judges a path as inside the workspace from the first directory with the root's identity,
however the host's Git files spell it (`../ko-agent-fs/policy/doc/git-metadata.md`, "The binding
rule"). APFS resolves another case of the workspace's path to the workspace itself.

- [ ] On macOS, with a jar and images built from a tree that has the check (`sbt dist`, then
  `--build`), launch under `live,bpf` and under `live,fuse` from a repository whose
  `core.hooksPath` names its own `githooks` in another case:

  ```sh
  mkdir ~/casetest && cd ~/casetest
  git init -q && mkdir githooks && git commit -q --allow-empty -m init
  git config core.hooksPath "/Users/$USER/CASETEST/githooks"
  ```

  - Each launch prints `file rules: read-only by the workspace policy's guard: githooks`, and the
    session's `touch githooks/probe` fails.
  - Keep `/Users` as spelled: the guard compares the shared directory byte for byte, so `/users`
    refuses the launch instead.
  - Measured on 2026-12-19 with a jar without the check (commit `05a37b2`), under `live,bpf`: no
    guard line, and the session's `touch` succeeded.
  - On WSL, the same check with `core.hooksPath = C:/WORK/CASETEST/githooks` passed under both
    backends on 2026-12-19.

## Deferred — a linked worktree made with `--relative-paths`

`git worktree add --relative-paths`, or `git worktree repair --relative-paths` for an existing
worktree (git 2.48 or later), writes a relative pointer and sets `extensions.relativeWorktrees`.
The image's git, Debian trixie's 2.47.3, refuses a repository with an extension it does not know,
in the main worktree as in the linked one.

- The launch reads the extension from the common config, and keeps the no-git warning with a note,
  rather than say that git works (`SandboxWorkspace.setsRelativeWorktrees`).
- Remove that check when the image's git is 2.48 or later.
- [ ] Option, to support such a worktree before the image has a Debian base whose git is 2.48 or
  later: install `git` and `git-man` from trixie-backports. On 2026-12-28 that archive has
  `1:2.53.0-1~bpo13+1`, which declares `libc6 (>= 2.38)`, and trixie has 2.41. Not yet run: the
  installation.
- [ ] The same without trixie-backports: build forky's git source package on trixie in a build
  stage, and install the resulting `git` and `git-man` packages.
  - The stage adds forky as a `deb-src` entry only, so apt can install no forky binary.
    `apt-get source git/forky` checks the source against the archive's signed index, so the
    Containerfile names no version and no checksum.
  - A version in forky was uploaded to unstable by a Debian developer and waited there some
    days. A release-critical bug that forky's version lacks holds a version back, unless the
    release team forces it (Debian Developer's Reference, "Updates from unstable").
  - The source of git `1:2.53.0-1`, forky's version on 2026-11-25, declares no build dependency
    newer than trixie's `Packages` index has that day:
    https://deb.debian.org/debian/pool/main/g/git/git_2.53.0-1.dsc
  - Not yet run: the build itself.
  - Each image rebuild takes the version forky has that day. A security release needs no edit
    but arrives only after it migrates, and a new minor version arrives unannounced.
  - Upstream git plans to make Rust mandatory in 3.0, and trixie's rustc is 1.85
    (`Documentation/BreakingChanges.adoc` in git 2.53.0). A forky source that build-depends on
    a package newer than trixie's stops this build.
  - Installing forky's binary by apt pinning is excluded: forky's git declares
    `libc6 (>= 2.42)` and trixie has 2.41, so apt would replace the image's C library.

## Writable git from a linked worktree, under the BPF backend

A launch from a linked worktree binds the main worktree's gitdir read-only under both backends
(`SECURITY.md`, "The host's git executing what the sandbox wrote"). The writable form lets the
session write its index and refs there. `worktrees/<name>` is a nested gitdir, whose `config`,
`hooks/`, `commondir` and `gitdir` stay frozen, as the common gitdir's executable state does
(`../ko-agent-fs/policy/doc/git-metadata.md`, "The immutable set"). Only the gitdir is mounted; the
main worktree's working files stay out of the session. The FUSE backend's form comes later
(`../ko-agent-fs/fuse/doc/TODO.md`, "Deferred — writable git from a linked worktree, under the FUSE
backend").

Under the BPF backend, two things refuse a write to the gitdir today: the bind is read-only, and
the policy refuses every mutation on the share's filesystem type outside a recorded root
(`../ko-agent-fs/bpf/doc/architecture.md`, "The policy").

- [ ] In a `--workspace=live,bpf,git-write` session ("Read-only `.git/`, and no new `HEAD`", below),
  bind the main gitdir read-write, and record it in the policy as a `.git` object
  (`ROOT_GUARDED_GIT`), so that the policy classifies beneath it as beneath a workspace's `.git`.
  - Every other session keeps the read-only bind. Its policy records no root for the main gitdir
    (`../ko-agent-fs/bpf/doc/architecture.md`, "The policy"). Both modes build the bind at one site
    (`AgentSandboxLauncher`, `mountedGitdir`).
  - The walk takes a recorded `.git` object as its root where no workspace root lies above it
    (`policy.bpf.c`, `walk_once`). No suite measures that for a gitdir bound from outside the
    workspace.
  - The policy suite refuses a write to a `worktrees/<name>` gitdir's `commondir`
    (`../ko-agent-fs/bpf/test/podman/policy/exercise.c`). Add rows through such a bind: the index
    and refs are written; `config`, `hooks/`, `commondir`, `gitdir` and `objects/info/alternates`
    are refused.
- [ ] Revise the guard's checks that rely on the sandbox writing nothing in a gitdir outside the
  workspace (`guard.rs`, `check_object_store`).
- [ ] Derive the launcher's git warning, the agent instructions' git line and
  `KO_AGENT_SANDBOX_GIT` from the bind's access, not from the bind's presence
  (`SandboxWorkspace.readOnlyGitWarning`, `SandboxWorkspace.readOnlyGitInstruction`,
  `AgentSandboxLauncher.sessionFactArguments`).
  - In a session with the writable bind, the variable is `available` (`design.md`,
    `KO_AGENT_SANDBOX_GIT`).
- [ ] Add rows to the Launcher suite (`../ko-agent-fs/bpf/test/podman/launcher/Launcher.scala`):
  - a linked worktree's session updates its index with `git-write`, and is refused without it;
  - under `unix-socket`, the linked session's bind of a socket in the main gitdir is refused (the
    socket rule, `../ko-agent-fs/bpf/doc/architecture.md`, "The hooks", `file_receive`). The WSL
    share answers a socket bind with `ENOTSUP`, so the row is measured on macOS.
  - Rerun its rows that pair a linked worktree with its main worktree: `worktreeRow` and the
    refusals beside a session under the other backend or `unix-socket` setting.
- [ ] Update `SECURITY.md`'s linked worktree list for the BPF backend.

## Read-only `.git/`, and no new `HEAD`

A session can write the objects, refs, index and `HEAD` in `.git/`, so that `git commit` works
there. That lets it choose a command that the host runs. Each scenario was run with git 2.47.3 on
2026-12-29, with ordinary file writes in place of a session. "Root" is the workspace root.

1. **A planted object.** Both backends, any repository that keeps an executable hook in the
   worktree (`core.hooksPath = githooks`).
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
2. **A replacement ref.** Both backends, the same repositories as 1. The session stores its own
   hook as a valid object, and a file in `.git/refs/replace/` that has git use this object in place
   of the genuine one. After `git pull` on the host, `git commit` ran the planted hook. `git fsck`
   reported nothing.
3. **A planted `repo`.** The FUSE backend, which leaves `.repo/repo/.git/objects/` writable. The
   next `repo sync --no-repo-verify` on the host installed and ran the planted `main.py`.
4. **A broken `.git/HEAD`.** Both backends.
   1. The session writes text to `.git/HEAD` that is neither `ref: refs/…` nor a hash. Git passes
      over such a `.git/`.
   2. It makes `HEAD`, `objects/`, `refs/` and `config` at the root, a bare repository. The `config`
      has `core.worktree` and `core.fsmonitor`.
   3. `git status` on the host, at the root or below it, runs the command in `core.fsmonitor`. A
      shell prompt that shows the branch's state runs `git status` by itself.
5. **A removed `.git/refs/`.** The BPF backend, which does not judge `rmdir`. After `git gc` in a
   repository without a remote, `.git/refs/` holds only empty directories. The session removes them,
   git passes over `.git/`, and steps 2 and 3 of 4 follow.
6. **A bare repository in a subdirectory.** Both backends. The session makes one as in step 2 of 4.
   Host git uses it in that directory and below it.

A read-only `.git/` stops 1 to 4. Refusing a new or changed `HEAD` stops 4, 5 and 6. Both belong in
one change. By default, a session can then neither write a file in `.git/`, nor create or change a
non-directory named `HEAD` elsewhere, unless the workspace's rule file permits the latter. It can
still disturb git on the host, for example with an empty `.git/index.lock/`.

Which rule decides, in this order:

1. Inside `.git/`, `git-write` decides about the files that the policy's list of operational entries
   names (`../ko-agent-fs/policy/src/policy.rs`, `classify_within_gitdir`), such as the objects,
   refs, index, `HEAD`, `COMMIT_EDITMSG` and lock files. The rest, such as `config` and `hooks/`,
   stays read-only. A `writable` line never applies there, and the launcher
   refuses a rule file with one that names `.git`.
2. Elsewhere, a session makes no new `HEAD`, also with `git-write`. A `writable` line of the
   workspace's rule file can lift this for a directory. The defaults' `writable node_modules` does
   not, so npm cannot unpack a package that has a file named `HEAD` or `head`.
3. The other file rules follow.

- [ ] Make everything in `.git/` read-only to a session, at any depth, submodules included.
  - `--workspace=git-write` keeps the operational entries writable, and `no-git-write` is the
    default. The startup message shows `git-write` in red.
  - Concurrent FUSE sessions of a workspace share the first session's mount, so the mount records
    the setting. Refuse a launch whose setting differs from the running mount's: a session under the
    default would otherwise be able to write `.git/` (`KoAgentFs.scala`, the mount script's
    comparison of file rules). Under the BPF backend, each session has a policy of its own.
  - The README and `../SECURITY.md` warn: "With `git-write`, a session can make git on your host run
    its commands, also after the session ends. Use it only if you trust what runs in the session."
    The warning names no scenario, since the list above may be incomplete.
  - `../ko-agent-fs/doc/git.md`, "What works when `.git/` is read-only", lists what a session loses.
    `ko-review` works (a review of two turns, 2026-12-29).
  - `jj` 0.48 loses nearly every command where its Git data is read-only, since each one first
    writes the edits as objects. `repo start` and `repo sync` fail, and `repo status`, `diff` and
    `forall` work if `.repo/TRACE_FILE` stays writable.
  - What a session wrote to `.git/` before the change stays, and `git fsck` does not find all of it
    (scenario 2). Tell a user whose earlier session may have been malicious to make a fresh clone
    and bring over the local changes that they have reviewed.
  - Do not mount `.git/` read-only instead: a session reaches the same directory as `.GIT` on a Mac,
    and as `GIT~1` on Windows (`design.md`, "Read-only mounts over the protected entries are not a
    backend").
- [ ] Refuse a session a new or changed non-directory named `HEAD`, anywhere: in both backends, and
  in the run-on-host profile, since a host command writes the workspace too.
  - Every form that git accepts needs a `HEAD` (`../ko-agent-fs/doc/git.md`, "What git accepts as a
    gitdir"). The BPF backend has the rule directly inside a `.git/` (`R_HEAD`). It cannot ask
    whether a directory holds a `HEAD` when a `config` is made there, so the rule is on `HEAD`.
  - With `git-write`, allow replacing an existing `HEAD`, as git does at `git switch`. By default,
    refuse that too, since a session could turn a project's own file named `HEAD` into a valid one.
  - It costs `git init --bare` and `git clone --bare` in the workspace, and a checkout that adds a
    file named `HEAD` or `head`. Swift cannot fetch a new Git dependency into `.build/`: tell the
    agent to use `swift build --scratch-path` with a directory under `~`. Let a `writable` line of
    the workspace's rule file permit it for a directory, and say in `file-rules.md` that a session
    can then make a repository there that host git uses.
  - It revises a conclusion of `../ko-agent-fs/policy/doc/git-metadata.md`, that no rule per name
    can refuse a bare layout ("Consequences: git operations blocked inside the workspace").
- [ ] Correct `bpf-lsm-cgroup.md`, "Directories", which calls every `rmdir` safe (scenario 5).
  - Do not judge `mkdir` and `rmdir` for this: two more hooks do not fit beside `unix-socket`, since
    the kernel has ten slots.
  - Describe there that a session can stop `git commit` on the host with an empty
    `.git/index.lock/`, until the user removes it.
- [ ] Turn each scenario into a test, and rerun the BPF suites. Test what must keep working too:
  - the host commits while a session runs, and `git status` in the session leaves the host's partly
    staged changes as they are;
  - `git status`, `diff` and `log` work in a session, by default and with `git-write`;
  - `git add` and `git commit` are refused by default, and work with `git-write`;
  - two FUSE sessions with different settings: the second launch is refused in either order, and one
    of two launches at the same time is.

## Nested and bare repositories below the workspace root

The guard judges only the repository at the workspace root (`../SECURITY.md`, "Not defended"). Two
gaps let a session choose a command that host git runs:

- A nested repository whose configuration names a writable place, such as `core.hooksPath =
  githooks`. Only the host can make one, since a session cannot write a `.git/config`.
- A bare repository, whose `config` and `hooks` have ordinary names. A session can change one or
  make one. Host git adopts it in its directory, where a shell prompt that runs `git status` is
  enough. Swift's package manager keeps such repositories in `.build/repositories/`, and Jujutsu in
  `.jj/repo/store/git/` without a colocated `.git`, and both run git on them.

- [ ] Search the workspace at launch, on the host, and give what it finds to both backends:
  - each nested `.git` gets the check that the root gets;
  - each bare repository gets the rules of a `.git/`: all of it is read-only, or with `git-write`
    only its control files, such as `config` and `hooks/`. Everyday `jj` 0.48 commands work with
    `config` and `hooks/` unwritable.
  - `.jj/repo/store/git_target` names the Git directory that `jj` uses. Make it read-only too: with
    another path in it, `jj git fetch` 0.48 ran a command from that directory's `config`.
  - The cost follows the number of directories. A walk in a JVM on a Mac took 0.2 s for 3,700
    directories with 24,000 files, and `find` through the podman machine's share 0.5 s.
  - The BPF backend's bound of 62 guarded objects is too small for a workspace with many of them.
- [ ] Test with real Swift, `jj` and `repo` workspaces.

## Workspaces that Google's `repo` manages

`repo` (https://gerrit.googlesource.com/git-repo) checks out many Git repositories together, as for
Android. It keeps their Git data under `.repo/`, at the top of the checkout. The default file rules
protect its own program there, `.repo/repo/`, though not fully under the FUSE backend
(`file-rules.md`, "Why these files").
Measured with a `repo` built from its main branch (v2.75-1-gc306084) and git 2.47.3 on 2026-12-28:

- Each project's `.git` is a symlink to `.repo/projects/<path>.git`, whose `config` is a file and
  whose `hooks` leads to `.repo/project-objects/`.
- A launch at the top is accepted. A session can then change those `config` files, since no part of
  their path is named `.git`, and host git reads them through the project's `.git`.
- A launch in one project is refused, since its `.git` is a symlink. So no launch protects a
  project's Git configuration and works.

To support it:

- [ ] At a launch at the top, protect the control files of each repository under `.repo/`
  (`projects/`, `project-objects/`, `manifests.git`, and `modules/` and `worktrees/` where they
  exist) as those of a `.git`. With `git-write`, keep `git commit` and the other everyday commands
  working.
  - The search of "Nested and bare repositories below the workspace root" (above) finds them. A
    checkout can have hundreds, far over the BPF backend's bound of 62 guarded objects.
- [ ] Accept a launch in one project, or have the refusal say to launch at the top. Accepting it
  needs the Git data under `.repo/`, which is outside that workspace.
- [ ] Test with a checkout that `repo init` and `repo sync` make, also with `repo init --worktree`,
  under both backends.

## Japanese names in file rules

- [ ] Let `read-only` and `writable` lines name Japanese directories and files; `file-rules.md`
  limits names to `a`–`z`, `0`–`9`, `.`, `_`, `-` and `*`.
  - The workspace policy's name matching relies on names being ASCII
    (`../ko-agent-fs/policy/doc/security-research.md`, "Real-filesystem case-folding: APFS and
    NTFS").
  - The run-on-host profile spells each name as a regex (`SeatbeltProfile.fileRuleFilters`).

## A sandbox removed with a plain `podman rm -f` leaves its home volume

The sandbox's home is an anonymous volume (`--mount type=volume,dst=/home/nonroot`). Every launcher
removal passes `--volumes` (`SandboxLifecycle.scala`, `LauncherState.scala`), and a normal exit
removes the volume through `--rm`. A user's `podman rm -f` without `--volumes` keeps it (measured
on Windows, podman 6.2.0).

- [ ] Let `--reset` find such a volume. An anonymous volume has no link to its workspace, so the
  sweep cannot attribute it. One candidate: create the home as a volume named and labeled per run,
  which the sweep removes like the run's networks, and check that podman still copies the image's
  home into it.

## Image sets

- [ ] Implement `plan-image-sets.md`, so that a branch's jar builds, tests and launches its
  own images beside the main worktree's.

## Deferred — executable agent configuration in the persistent volume

- [ ] Carry out `plan-executable-agent-configuration.md` in its two phases:
  1. reconcile the keys that name a program a later session starts without a tool call;
  1. make the code directories unwritable. Phase 2 waits for a measurement of each agent on a
     refused write, which the plan lists.

## Deferred — package-manager settings against malicious packages

SECURITY.md, "The supply chain", describes npm's and Cargo's three-day windows and says why uv gets
none.

- [ ] Add a window for `cs`, Maven and Gradle, only once one of them offers a resolution-time
  setting that its lockfile does not record. A search on 2026-09-30 found none.
- [ ] Set npm's `ignore-scripts` only after measuring that the image's agents and the common `npx`
  targets still work when installed with lifecycle scripts skipped. An installation can succeed
  and leave a package unusable because the installation skipped a required script
  (https://docs.npmjs.com/cli/v11/using-npm/config/#ignore-scripts). An explicit `npm run` still
  runs its script.

## Deferred — Claude Code's hint headers on the audit line

- [ ] Print Claude Code's hint headers as fields of the inspected `allow` line, only if a reader of
  the log needs to attribute a model request to a prompt or a subagent, and a measurement shows
  that the headers arrive through the proxy.
  - The headers are `x-claude-code-` followed by `session-id`, `prompt-id`, `request-class`,
    `agent-type`, `agent-id`, `parent-agent-id`, `compaction` and `context-compacted`
    (https://code.claude.com/docs/en/llm-gateway-protocol, "Gateway hint headers").
  - That page says Claude Code sends them by default on a direct connection, and not by default
    under a custom base URL. A launch sets `HTTPS_PROXY`, not `ANTHROPIC_BASE_URL`, and no
    measurement shows which of the two cases applies then.
  - The values are the client's free text. So each field needs the rule that `client=` has: the line
    prints the start of a value, up to the first character outside a fixed set (SECURITY.md, "The
    audit line grammar").
  - `x-claude-code-prev-tool-durations` stays out: it is up to 4 KB of timing data.
  - The proxy would hold a list of a client's header names, which each release can change.

## Deferred — Claude Code's Artifact tool

- [ ] Reevaluate whether the image sets `CLAUDE_CODE_DISABLE_ARTIFACT=1` (`ENV` in
  `container/ko-agent-sandbox/Containerfile`), so that the model cannot publish workspace content
  to the account's claude.ai pages.
  - The tool's instructions in claude 2.1.332 say "Claude may publish its own work without being
    asked, because artifacts start private".
  - claude 2.1.332 sent each artifact request to `api.anthropic.com` under `/api/frame/`: `POST`
    `deploy/prepare` and `deploy/direct` to publish, `GET /api/frame/<id>` to read, `POST track`,
    and `DELETE /api/frame/<id>` from `/artifacts`. The defaults grant every write there.
  - Claude Code documents the variable, and that no settings file turns the tool back on once it is
    set (https://code.claude.com/docs/en/env-vars).
  - The variable stops the model's tool, not a process in the session: such a process can still
    write under `/api/frame/`.
- [ ] Refuse writes under `/api/frame/` from any process only if the variable proves insufficient.
  - A `deny` by path is ruled out (SECURITY.md, "Adding hosts, not patterns"). So the preset would
    grant `read` at the root of `api.anthropic.com` and writes under the paths that
    `ko-agent-egress-proxy/doc/preset/anthropic-evidence.md` records, as `preset/github` does.
  - Each Claude Code release can add a write path, which the proxy then refuses until a line allows
    it.
  - The change revises `login-brokering-internals.md`'s statement that the rules allow writes at the
    root of `api.anthropic.com` ("The checks of a brokered login's traffic") and SECURITY.md's
    statements that model hosts grant the four write methods at their root.

## Deferred — inspected-connection keep-alive

- [ ] Client-side keep-alive on inspected connections, only if the per-request TLS handshake ever
  measurably hurts (104 handshakes added seconds to the recorded 104-archive install).
  - Both legs' framing is parsed and enforced, so the design is a request loop per client
    connection with a fresh origin connection per request.
  - The change needs a larger state machine at the enforcement point, and a new argument against
    request smuggling in SECURITY.md, whose argument is the one-request rule.

## Deferred — an HTTP/2 relay for gRPC hosts

- [ ] Inspect HTTP/2 on a host, only if an agent's model traffic needs HTTP/2, or
  `aicode.googleapis.com` serves more than agy's `/voice` and its `fetchConfig`.
  - agy's `/voice` streams over gRPC, which needs HTTP/2, so a workspace that dictates in agy adds
    `aicode.googleapis.com` as a tunnel. The proxy offers only `http/1.1` to the client
    (`TLSHelper`).
  - The relay would read each stream's headers, check its method and path against the rules,
    print a line per stream, and relay the data and trailers to an HTTP/2 origin connection.
  - The proxy has no HTTP/2 code: the framing, HPACK, flow control and stream resets are new code
    or a new dependency.
  - SECURITY.md needs a new form of its one-request argument, for the streams of one connection, as
    for keep-alive.
  - The relay is the only way to inspect such a host. Tunnelling only the connections whose
    ClientHello offers nothing but `h2` would give a tunnel to any process that sends such a
    ClientHello.

## Deferred — Git LFS batch downloads

If `git lfs pull` becomes important:

- inspect the LFS batch request body;
- allow only `operation=download`;
- continue refusing upload;
- add end-to-end tests before enabling it.

Do not blindly allow the batch `POST` endpoint merely because downloads use it.

## Deferred — LAN destinations, as a session option

The proxy refuses every private, loopback, link-local and CGNAT address after resolution, and the
rule grammar refuses an IP literal. So a corporate site on the LAN without a public name is
unreachable from a session. If such a site is ever needed, this design keeps the security model:

- [ ] A launch option naming exact addresses: never a range, and never a line in
  `.ko-agent-sandbox/egress/`. The user selects the option at launch, and the banner tints it
  orange, as the banner tints `--run-on-host`.
  - An address is local to whoever runs the sandbox. A committed line would name a different host on
    every clone, and a reviewer could not say what the line reaches.
- [ ] The vetting allows those addresses and nothing else of the private space, and only when
  the CONNECT names the address itself. A public name resolving to a private address stays
  refused. Otherwise a name whose answer changes, or a name with one public and one private
  record, would reach the LAN through the name.
- [ ] An exception to the lifecycle's step 10 for the listed addresses, and only those. A
  ClientHello with no SNI is the form a client sends to an address, and the proxy allows that form
  there. A ClientHello naming any host stays refused.
  - The connection is opaque, as the simplest form. An inspected address is possible, since the
    leaf can include an `iPAddress` name, but needs a decision of its own.
  - The opaque form's consequence is stated with the option:
    - nothing binds the tunnel to a name, so only the client's own certificate check, which the
      client may skip, verifies the origin's identity;
    - the grant reaches every application endpoint selectable at the address, by `Host`, by
      HTTP/2's `:authority` or by whatever protocol the client speaks after the handshake, since
      the proxy sees none of it.
- [ ] Stated cost, in SECURITY.md when it is implemented:
  - the traffic is a tunnel by construction: the hello allowed at step 10 leads to opaque
    application traffic at step 11, so request methods, targets and bodies are neither inspected
    nor logged;
  - the sandbox then reaches, from the host's own address, services that authenticate by
    location: router and NAS pages, dev servers, dashboards, registries and CI runners, with the
    cloud metadata endpoint in the same class;
  - port 443 and the one-client network bound the attack surface, not the trust.

## Deferred — the upstream proxy's interception CA, explicit resolvers, the container matrix

- [ ] Trust an upstream proxy's interception CA, so that a TLS-terminating upstream proxy stops
  failing closed with certificate errors (`egress-proxy.md`, "Through an upstream proxy").
  - Trusting the CA lets that proxy read and change every host's traffic, the model hosts' included.
    So the trust needs a launch-time selection and a banner line of its own.
  - Four stores are extended: the proxy's origin trust, the sandbox PEM bundle, the image JDK's
    `cacerts`, and `ko-sandbox-jdk-use-proxy`'s certificate.
  - An endpoint CA, for an `https` endpoint under a private CA, is passed in the same way but
    extends only one store: the one against which the proxy verifies the endpoint. In any of the
    four stores, an endpoint CA would let its holder intercept traffic.
- [ ] Explicit resolvers for the proxy container, only when podman's resolver fails for a user.
  podman's resolver follows the host's on Linux, and the host's through the podman machine
  elsewhere.
  - Any resolver keeps the all-answers-public check for origins: when an internal mirror answers for
    a public name, the proxy refuses the request with the non-public answer in the refusal, and
    never allows the private address.
- [ ] On native Linux and in the macOS podman machine, check whether an address the host has on its
  network reaches a loopback helper such as cntlm under rootless podman.
  - `ProxyContainerTest`'s upstream proxy binds on every interface, so its success does not settle
    this.
  - In the Windows podman machine under WSL's default networking it does not (WSL2 6.18.58.1, podman
    6.2.1; 2026-12-15). With the firewall rule of `egress-proxy.md`, "Through an upstream proxy", a
    container's request to `host.containers.internal`, 172.20.96.1, reached a listener on that
    address and timed out when the listener was on 127.0.0.1.

## Deferred — `--explain-request`, the ordered rules traced for one request

The rule file's order is its meaning (`egress-proxy.md`, "The rule file"). `--egress-check` answers
"is this host allowed", and the question left to an operator is "which line decided this request".
doas answers that question with `doas -C`, which evaluates a hypothetical command against the file
through the same code that would run it. The equivalent here is a trace:

- [ ] `--explain-request <method> <url>`, printing:
  - the request's classification;
  - each applicable line with the grant state it leaves;
  - the boundary the longest match selects;
  - the decision.
- [ ] The proxy's own resolver and authorizer emit the trace as they decide, run through the
  launcher's dry run. Production never gets a second evaluator:
  - the tests' plain ordered evaluator stays the oracle that the fold is checked against;
  - a trace that could disagree with enforcement would be worse than none.

## Deferred — staged-workspace extensions and hardening

These items are separate increments after the staged workspace in `plan-staged.md`, not reasons to
put all of its lifecycle into one change. `../ko-agent-fs/fuse/doc/architecture.md` ("Who may reach
the mount") defines the initial one-stage-per-workspace sharing unit and what happens when it
fails.

- [ ] Detect workspace-root replacement before attaching a persistent stage.
  - Record a host-only root identity, an optional resolved-gitdir identity and a small secondary
    fingerprint; ordinary branch switches and host edits must remain live.
  - An uncertain or different origin preserves the stage and requires explicit reattachment.
  - Reattachment must not rewrite the per-path baselines that detect apply conflicts.
- [ ] Create a host-only rollback bundle before applying a sealed generation.
  - The bundle records the original contents and metadata, the absence of new paths, and the
    sealed-plan identity, which makes a partial multi-file apply recoverable.
  - Preflight the bundle's storage cost, and require an explicit override when a bundle cannot be
    made.
- [ ] Treat stage and apply disk exhaustion as a boundary condition.
  - Preflight upper-layer, temporary-replacement, rollback and staged-control-journal space.
  - Fail writes or apply closed; retain a precise partial result.
  - Never spill into the host workspace, discard pending state, or fall back to live
    write.
  - The initial increment defines the live mutation journal's bounded, fail-closed storage
    behavior, and this item does not defer it.
- [ ] Add a tested host-side migration when a persistent stage representation first changes.
  - The staged-workspace increment versions upper layers and whiteouts, lower baselines, sealed
    generations and apply plans, and refuses an unknown version. Extend the manifest to rollback
    bundles when those are implemented.
  - A migration never silently reinterprets or deletes an older stage.
- [ ] Attribute mutations in shared live and staged workspaces to attached sessions where the
  request supplies reliable identity.
  - Keep this diagnostic and best-effort: journal entries may report an unknown session, and
    status may report multiple or unknown sessions. The workspace-wide journal or trusted
    upper-layer delta remains authoritative.
- [ ] Add non-interactive plan/apply only with a concrete automation use case.
  - `--stage plan` seals the current generation and returns a digest;
    `--stage apply --plan=<digest> --yes` applies the whole conflict-free plan.
  - The digest binds the workspace identity, representation version, generation, complete
    operation groups, content and metadata hashes, lower baselines, and rename and hard link
    relationships.
  - A mismatch changes nothing; path selection remains interactive and rewrites the remaining
    plan under a new digest.
- [ ] Add `--stage-name=<name>` only when one workspace needs concurrent independent staged change
  sets.
  - Each name selects a separate upper layer, merged mount, cache and failure domain over the
    same workspace; sessions sharing a name still share those resources.
  - Define safe name encoding, resource limits, management-command selection, workspace-wide apply
    serialization and migration from the sole unnamed stage before exposing it.

## Deferred — keep the host awake during long sandbox work (caffeinate)

The design is recorded here so that it can be adopted or rejected deliberately rather than
redesigned from scratch.

**Problem.** A host that idle-sleeps mid-build suspends the podman machine: builds stall, and API
connections break. Claude Code solves the problem on macOS by wrapping long commands in
`caffeinate`. The agent here runs inside a Linux container, which cannot reach the host's power
manager. The launcher execs away on POSIX, so neither side has an obvious place to run
`caffeinate`.

**The lease design:**

- A `caffeinate` shim in the sandbox image, under the macOS name so that agents' trained habit
  transfers. The shim accepts the familiar flags (`-t`, `-w`), execs the wrapped command with its
  exit status passed through, and refreshes a lease file under a dedicated mount every 15s while
  the command runs.
- The launcher mounts a launcher-owned lease directory there and starts a host-side watcher.
  - The watcher reads lease **freshness, never content**, so there is nothing to inject into.
  - The channel is one bit whose worst misuse drains a battery. The channel belongs in
    SECURITY.md's low-bandwidth list once the feature is built.
- The watcher per host:
  - macOS: a detached sh loop (reaper pattern) runs `/usr/bin/caffeinate -i -t 20` while the lease
    is fresh. The assertion doubles as the poll interval, so there is no child pid to manage;
  - Linux: the same loop runs `/usr/bin/systemd-inhibit --what=idle:sleep`, where that absolute
    path exists;
  - Windows: a daemon thread in the resident launcher calls kernel32
    `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` through FFM. The state is per
    thread and clears when the thread dies, so there is no teardown path;
  - WSL is a documented gap: the Linux mechanism cannot reach the Windows power manager.
- Simpler work that comes with it:
  - on macOS, `--build` and `--update` run under `caffeinate -i` unconditionally: the work is
    finite, so there is no reason to ask;
  - *not* a session-wide environment-variable wrap. The launcher's only scope is the whole session,
    where an idle open agent would keep the laptop awake; scoping the lease to a command avoids
    that.

**Open questions:** whether the feature is worth building at all, and whether a container→host
channel, however narrow, should exist for a convenience. One constraint on any implementation:
command builders must take the podman path as a parameter, never read the global. Reading the
global fails fast on hosts without podman and kills the test JVM.

## The workspace root mounted at its own path

- [ ] Run `sbt "testWithPodman *MountPathTest"` on Linux; all Linux cases must pass.
- [ ] Deferred until a user is expected to run the launcher inside a WSL distribution: run it there,
  as a Linux program with Java and rootless podman installed, from `/mnt/c/Users/<me>/src/app`.
  `bash -c pwd` must print that path, the one a PowerShell launch of the same directory prints.

Recorded macOS results (2026-09-18):

- `MountPathTest`, `MountLifecycleTest` and the run-on-host acceptance test pass.
- `sbt testFull` inside a session passes in every suite except `ClipboardRelayTest` and
  `SandboxLifecycleTest`; those two pass when run alone.
- The four agents start without a trust prompt on fresh and used volumes.
- A host build's error reports a path accessible inside the session.

Recorded Windows results (Windows Server 2025, 10.0.26100.32522, podman 6.1.0; 2026-09-19):

- A launch from PowerShell in `C:\Users\<me>\src\app` mounts the FUSE backend at
  `/mnt/c/Users/<me>/src/app`, and `bash -c pwd` prints that path.
- A launch from PowerShell in `\\wsl.localhost\podman-machine-default\home\user\<dir>` is
  refused with `error: cannot map ... into the podman machine`, before any `workspace:` line.
- A first launch of a new workspace prepares the image's JDK (`JdkTrust.prepareScript` through
  `Podman.quoteFreeSh`) and reaches a shell.
- Under `KO_AGENT_SANDBOX_CLIPBOARD=paste`, `xclip -selection clipboard -t image/png -o` in the
  session reads a copied image, 15498 bytes, through both wrapped clipboard execs.

Recorded Windows results (WSL2 6.18.58.1, podman 6.2.0, BPF backend; 2026-11-23), from a linked
worktree whose `.git` holds the hand-written pointer `gitdir: ../<main>/.git/worktrees/<name>`:

- The launch prints `git is read-only in this session`.
- `git status` in the session works, and `git add` fails: git cannot create `index.lock` in the
  main worktree's gitdir, a read-only file system there.

## A managed Stop hook that asks the host user's question

Asked whether its additions are needed, an agent removes parts that it kept under the rule in
`AGENTS.md` for that same test (`agents-prompt-rationale.md`, "Add or keep"). A Stop hook can ask
before the user reads the turn: its `additionalContext` continues the turn, and `stop_hook_active`
tells the hook that it has asked (https://code.claude.com/docs/en/hooks, "Stop").

- [ ] Measure the hook as a plugin, which needs no image change (`agent/claude-code.md`,
  "Plugins and mods"): a `hooks/hooks.json` Stop command that returns one question once per turn.
  - Replay the requests that `agents-prompt-rationale.md` records under "Add or keep", with and
    without the plugin, and compare what each first report contains.
  - The image gets the hook only if the hook's question removes what the user's question removes.
    The transcript labels the question `Stop hook feedback`, and whether the model weighs that as it
    weighs the user's own question is open.
  - The run also shows whether a command hook runs through `--claude-plugin-dir`: the probe
    plugin's hook is a module, `hooks/register.tsx`.
- [ ] Then add the hook to the image as the status line is added: a managed command that reads the
  question as data from the launch's environment, and asks nothing without it
  (`agent/claude-code.md`, "Status line").
  - The host user then sets the question in the options file and supplies no command, so no code
    of the user's runs in the session, as a plugin's would.
  - The image may include a default question, and an empty value asks nothing: a workspace can
    replace what the image tells an agent to do (`design.md`, "A workspace can replace what the
    image says about how to work").
  - Open: whether a file in the workspace can replace the question, as the host user's options
    file can.
  - Open: when the hook asks. Each question costs one more model pass, so asking at every stop adds
    that cost to turns that changed nothing. Asking only after a change to named files needs the
    files' state at the turn's start, since an agent also edits through shell commands.
  - Open: the same hook for Codex and the other agents.

## Deferred — the native-image launcher

A GraalVM (JDK 25) native image, built with `native-image` and a C toolchain, starts in tens of
milliseconds where `java -jar` takes ~350ms.

- The launcher branches on running as an image (`RunOnHostSandbox.isNativeImage`: the supervisor's
  self-invocation, its launch file, the Seatbelt proxy inputs). The launcher stays resident when
  GraalVM refuses the FFM execvp (`SandboxLifecycle.handOver`).
- No build or test exercises any of this code.
- The proxy as an image does not start under its profile, and fails with
  `Fatal error: CSunMiscSignal.open() failed` (macOS 26.4.1, GraalVM CE 25.0.2,
  `RunOnHostProfileIterate.scala mach-proxy <binary>`).
- What the profile lacks for the proxy image is unmeasured. So are the image's Mach services, which
  the same mode measures once the image starts.

The build:

    sbt dist
    cd dist
    eval $(cs java --jvm graalvm-community:25 --env)
    export PATH="$JAVA_HOME/bin:$PATH"
    native-image --enable-native-access=ALL-UNNAMED \
      --add-exports=java.base/sun.security.x509=ALL-UNNAMED \
      --add-exports=java.base/sun.security.util=ALL-UNNAMED \
      -H:IncludeResources='sandbox-build/.*|defaults/.*|agentsandbox/.*' \
      -o ko-agent-sandbox -jar ko-agent-sandbox.jar

- [ ] Build the binary in CI, and run the launcher suite as the binary on both shipping
  architectures. Only then does the README offer the binary. build.sbt's comments explain the two
  exports and the resource includes in the command.
- [ ] Build the binary with the GraalVM release that `container/debian-graalvm/Containerfile`
  pins: in that image on Linux, and from the release its `ARG` lines name on macOS and Windows.
  - The command above uses the newest GraalVM 25 in Coursier's JVM index. The index also lists each
    release by its version, such as `graalvm-community:25.6.5.1` for `graal-25.6.5.1`.
- [ ] Compute the bundle digests (`LauncherImages.bundledSourceId`) while `native-image` builds the
  binary, with build-time initialization. The binary then hashes nothing at launch, and
  `bundleSourceId` stays the one implementation. Check first that the bundled resources are
  readable at that point.
- Java Sound is not available in an image (oracle/graal,
  `substratevm/.../hosted/jdk/JNIRegistration*.java`, read at `master` on 2026-10-09).
  - native-image copies a JDK library that its code loads by literal name next to the binary. But
    native-image ships the JNI metadata and `libjava` shim exports that such a library needs only
    for AWT, not for `libjsound`.
  - No issue in oracle/graal reports Java Sound in an image.
  - Nothing in the launcher uses Java Sound; the microphone relay's Windows relay records through
    `sox_ng` (`mic.md`, "Decisions").
  - The jar hashes its three bundles in about 30ms (a fresh JVM in a Linux container,
    2026-09-28), too little to justify an sbt step that precomputes them with the launcher's own
    classes.
- [ ] Decide the native image together with the published identity: whether the binary is a
  release artifact at all, or `java -jar` and a Coursier command are the two forms.

## Deferred — `--add-dir`, a further host directory in the workspace

- [ ] `--add-dir=<path>` exposes another host directory to the sandbox beside the workspace root,
  as the `--add-dir` of Claude Code, Codex, Antigravity and Copilot widens their own file access.
  `design.md`, "Terminology", keeps `--workspace` for the mode and calls the single directory the
  workspace root, so added directories need no rename. To settle before building:
  - whether an added directory follows the workspace mode or has its own;
  - where its file rules and egress rules come from, since `.ko-agent-sandbox` is read at the
    workspace root;
  - whether it may be a repository of its own, and which Git entries the workspace policy then
    protects;
  - whether the launcher refuses the home directory and its credential directories there as it
    does for the workspace root;
  - whether exposing a directory also records it as trusted for each agent and loads its
    instructions and skills, as Copilot's `--add-dir` loads the directory's `.github/skills`.
    `ko-sandbox-entrypoint` records trust for the workspace root only.

## Deferred — a WSL distribution's Coursier cache as the overlay

- [ ] Evaluate letting `--cache-overlay=coursier` on Windows use the Coursier cache inside a WSL
  distribution, which the option refuses (`design.md`, "A cold Coursier cache, and the host's as an
  opt-in overlay"). podman runs in its own distribution, `podman-machine-default`, which sees
  Windows drives at `/mnt/<drive>` but not another distribution's files. The candidates:
  - run the launcher inside that distribution as a Linux program with its own podman, so that the
    Linux discovery finds `~/.cache/coursier/v1`. "The workspace root mounted at its own path"
    lists that setup as untested;
  - point the distribution's Coursier at the Windows cache with `COURSIER_CACHE=/mnt/<drive>/...`,
    which needs no launcher change; builds in WSL then read their cache from the Windows drive, at
    an unmeasured speed;
  - accept a directory inside the podman machine, under the contract for a server's directory that
    "Deferred — remote podman connections" would state.

## Deferred — `--cache-overlay` on macOS

`design.md`, "A cold Coursier cache, and the host's as an opt-in overlay", records the decision, and
`upstream-issues.md`, containers/podman, the evidence.

- [ ] File the podman report (`upstream-issues.md`, "A macOS podman machine cannot select its
  virtio-fs permission semantics").
- [ ] Once a podman release shares host folders with one owner, whichever process asks, allow the
  option on macOS:
  - remove `CacheOverlay.MacRefusal`;
  - give the cache the data volume's single spelling, as `SandboxWorkspace.canonicalWorkspaceRoot`
    gives the workspace root, since the podman machine does not share `/System/Volumes/Data`;
  - run `CacheOverlayLifecycleTest` on macOS.

## `--cache-overlay` on native Linux

The option is enabled on native Linux, and no run there has verified it yet.

- [ ] Run `sbt "testWithPodman *CacheOverlayLifecycleTest"` on native Linux, and on an
  SELinux-enforcing host, whose snapshot then covers the labels. Refuse the option on a host where
  podman changes the cache's metadata or needs container labels disabled.

## Deferred — remote podman connections

- [ ] Refuse a launch whose podman connection is neither native podman on this host nor the local
  podman machine's, or state a contract for a remote server. Every `--volume` source is a client
  path: the workspace and gitdir binds, the launcher's file binds and the `--cache-overlay`
  directory. Over a remote connection, podman mounts the server's directories at those paths.

## Before the first release — the former records directory

- [ ] Delete `LauncherState.formerWorkspacesStateRoot`, its `--reset-all` step and its
  `ResetRecordTest` case once the hosts that launched before the workspace rename have run
  `--reset-all` or removed `<state root>/projects/` by hand. Nothing writes or reads that
  directory; a host that never removes it keeps a few path strings, no resource.

## Persisted state not yet surveyed

AGENTS.md prefers the least persisted state that meets the requirements. Of the launcher's state,
these were examined and stay, each for the reason given: the audit logs, which outlive runs by
design; the `ruleset/<id>` caches, derived and keyed by stamps; the BPF reconcile notes, which carry
an asynchronous result to the next prompt; the workspace record, which maps a hashed workspace id
back to its path; the run-on-host caches.

- [ ] Examine the rest for state to drop, derive or move into its owner's lifetime: the FUSE
  backend's state, the BPF proof fixture, the install directory in the podman machine, the seccomp
  profile file (`SeccompProfile.profileFile`) and ko-review's state.

## Before the first release — continuous integration

There is no CI. [development.md](development.md#tests) gives the launcher, proxy and FUSE backend
test commands. `--self-test` runs the FUSE backend's suites on demand, and its image's build checks
the dependency trees of both Cargo workspaces (`cargo deny check licenses bans sources`). A user's
`--build` instead performs the checks whose results depend on that artifact and host: compilation,
binary identity, and the installed FUSE backend's mount self-test.

- [ ] Add CI for the launcher's and proxy's `sbt testFull`, and `ko-agent-fs`'s pure and binary
  suites on both shipping architectures. Add `cargo deny check advisories` there:
  `container/ko-agent-self-test/deny.toml` records why its moving external database must not fail
  the self-test.
- [ ] Run `--build` and `--self-test` in CI. Until then, the dependency check runs only when a
  developer runs `--self-test` after changing a Cargo workspace's manifests or its `Cargo.lock`
  (`development.md`, "ko-agent-fs").
  - Open question: whether the CI runner can run the mounted suite, which needs `/dev/fuse` and
    `CAP_SYS_ADMIN`. The dependency check does not depend on the answer: it runs in the image's
    build, before any suite.
- [ ] Keep the checks above in `--build`, and keep the FUSE backend's mounted suites in
  `--self-test`; CI does not prove the FUSE backend on a user's own host.
- [ ] Repeat, on the image CI builds, the measurement of each agent whose model hosts the defaults
  inspect (`agent-measurement.md`, "Measurement"), logged in to that agent with a test
  account. The measurement suite runs it ("The measurement suite").
  - A run that passes at another client version is the evidence for recording that version in
    `ko-agent-egress-proxy/doc/preset/<name>-evidence.md`.
  - CI runs no `/voice`, which needs a microphone. `/voice` is measured by hand.
- [ ] Update the suite's OpenCode mode to OpenCode 2, whose output it does not read. Its test skips
  a volume that OpenCode 2 logged in, since it looks for the login in 1.x's `auth.json`
  (`AgentMeasurementTest`).
  - In 2.5.1 the tools are `shell` and `subagent`, not `bash` and `task`, and the export is
    `opencode session export`. Record a run's events first, since `AgentEventsTest` checks
    `AgentEvents` against recorded ones.
  - Read the login from `opencode auth list --format json`, and require that the active
    connection is the OAuth one: the list is in resolution order, and an API key can come first.
  - Send the refused upload to `api.openai.com`, which "Sign in with ChatGPT" uses
    (`openai-evidence.md`), and keep the one to `chatgpt.com` in the Codex mode.

## Before the first release — the published identity

- [ ] One decision that must settle several names together:
  - the jar's artifact name and publication coordinates;
  - the Scala package names (`agentsandbox.*`, containing neither the `ko-` prefix nor an
    organization);
  - the image label key (`ko-agent-sandbox.bundle` — OCI convention wants a reverse-DNS key, and
    the right prefix is this same identity, so deciding the key alone would decide the identity by
    accident).

  Until then a changed key ends in the "rebuild with --build" refusal, so the exposure is bounded.

## Deferred — the egress proxy as a gateway, and as a published image

A gateway sits between the internet and the agents' subnet, and serves the machines there, with or
without a sandbox of their own. The model below would work; nothing about it is decided yet.

- [ ] Decide whether a gateway is this model: an ordinary launch on a host with podman, whose proxy
  also serves the subnet's machines.

In that model:

- An idle session keeps the proxy running. The gateway's administrator restarts the session after
  a reboot.
- Every client shares the credentials that the gateway's launch selects and the logins that it
  declares. At each credential-locked host, the proxy accepts only those placeholders
  (`login-brokering-internals.md`, "Brokered agent logins"), whichever machine sends them. Any
  machine on the subnet can therefore use every such credential.
- The administrator provisions a static credential by launching the gateway with
  `--egress-preset-cred`. The gateway's volume keeps the placeholder
  (`design.md`, "The persistent volume's store"), and the value stays in the launch's
  proxy, so a restart or a rotated value keeps the placeholder.
- The administrator logs in to an agent's account inside the gateway's own sandbox. The volume's
  `store` keeps the real tokens. A new login replaces the stored login's placeholders, and a revoke
  retires them (`login-brokering-internals.md`, "Brokered agent logins" and "A brokered login in the
  store"). Clients then need the credential file of the administrator's next login.
- Clients copy a static credential's placeholder from the gateway's banner, and a logged-in agent's
  credential file from the agent's directory under the volume's `home`, which holds only
  placeholders. The `store` stays on the gateway.
- Every client gets the gateway workspace's egress rules, and an agent in the gateway's own
  sandbox shares the proxy with the clients.

The model needs these:

- [ ] Add a launch option that publishes the proxy's port on one address of the gateway, the one
  that faces the subnet, and on no other interface. Today the launcher publishes no proxy port on
  the host, and the proxy listens on every address inside its container, which joins the run's
  internal and egress networks.
- [ ] Refuse a login request from a client, so that no client can replace a shared login with
  another account's.
  - Open: whether the proxy identifies the clients' requests by a separate listener, which only the
    published port connects to.
- [ ] Print the client's address in each audit line, so that the log tells the clients apart.
  - Measure, on each host that can run a gateway, whether the proxy sees each client's own address
    through the published port. Some podman networking modes rewrite the source address, and each
    line would then show the forwarder's address for every client.
- [ ] Decide how a gateway's clients keep trusting its CA. Each run creates a CA whose key is never
  written (SECURITY.md, "Who holds the CA key"), so every client must trust a new CA after each
  restart of the gateway's session. design.md ("No profile that allows hosts no rule names") keeps
  the key out of the proxy, the process facing the internet.
  - One design keeps the CA key out of the serving process: a startup step issues the leaf and drops
    the key, as `RunOnHostInspection.create` does.

The published image, apart from the gateway:

- [ ] Publish the proxy image from CI, built on each shipping architecture ("Before the first
  release — continuous integration").
  - The image's registry name is part of the decision on the published identity (above).
  - Check which CPU features native-image's default `-march` requires: a published binary runs on
    CPUs other than the build host's.
- [ ] Decide whether `--build` pulls the published image or keeps building the proxy locally.
  - Pulling replaces the check that locks the default-named image to the jar that bundled its
    sources (`LauncherImages.bundleMismatch`).
  - ko-agent-fs faces the same choice: `--build` compiles it from source and checks the result on
    the user's host.

## Deferred — the egress proxy's jar from the launcher's build

The proxy's image build runs `sbt dist` and then `native-image`
(`ko-agent-egress-proxy/Containerfile`). The launcher's own `sbt dist` could build the proxy's jar
instead, as it builds ko-review's (`ko-review/doc/design.md`, "Where the parts are"):

- The launcher jar contains the proxy's jar and a list of its dependencies' resolved versions. The
  build stage fetches those with `cs fetch` and runs `native-image` on them. No image build runs sbt
  or resolves dependencies.
- The launcher jar grows only by the proxy's jar.
- `ko-agent-egress-proxy-build:cache` stays: the build stage still runs `native-image`, which the
  distroless final stage cannot, and the cache tag keeps that stage's layers
  (`ImageBuilds.buildCommands`).
- Once CI builds the proxy's native binary per architecture and publishes it, the image build
  fetches the binary instead, and the build stage is removed.

## Deferred — the sbt build volumes' host creation, relative to the checked directories

- [ ] Create each sbt build's missing `project` and `project/target` relative to directory handles
  that `SbtBuildVolumes.prepare` checked, so that a parent changed after the check cannot redirect
  the creation. Low priority: the window is milliseconds after the start prompt, and the result is
  an empty directory.
  - On Linux and macOS, through FFM (`FFMHelper`): `openat` each component with `O_DIRECTORY |
    O_NOFOLLOW` from the workspace root, then `mkdirat` under the open parent.
  - On Windows, through `ntdll`'s `NtCreateFile` with the parent's handle as `RootDirectory` and
    `FILE_OPEN_REPARSE_POINT`.
  - podman resolves the mount's destination by path afterwards, so the mount stays redirectable, but
    only inside the container.
