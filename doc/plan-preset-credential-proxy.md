# Plan: preset credentials at the egress proxy

## Outcome

A launch selects a credential by the environment variable that a client reads and by a preset, a
named set of default rules in the proxy image (`egress-proxy.md`, "Choosing an egress profile").
The proxy substitutes the value at every host that the preset's catalog entry names for that
variable. On some of those hosts, the entry's credential-locked hosts, the proxy also refuses a
request that carries any other credential.

At the credential-locked hosts, the refusal stops one attack in SECURITY.md, "Exfiltration through
allowed network traffic", for keys in the forms that the catalog declares: an injected instruction
supplies an attacker's API key, and a process uploads workspace files under that key to storage the
attacker retrieves later. The section's other channels, such as data in an allowed URL, header or
body, stay open.

Anthropic closed the same attack in Cowork with a proxy that "only passes requests carrying the
VM's own provisioned session token; an attacker-embedded key is rejected by the proxy"
(https://www.anthropic.com/research/how-we-contain-claude).

`--egress-cred` stays the specification of what this plan reuses (`egress-proxy.md`, "Brokered
credentials"): the placeholder, the value grammar, exact-token substitution, the audit field and
how the value reaches the proxy. `design.md`, "Credential brokering at the egress proxy", records
what neither covers: stored credentials, refresh, OAuth flows and brokering at a tunnel host.
`plan-login-brokering.md` takes up the first three.

## Why a binding is not enough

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
image ships, not in an option that each user writes.

## Selection

```text
--egress-preset-cred=<name>@<preset>
```

- `<name>` is the variable that the client reads, such as `ANTHROPIC_API_KEY` or `GH_TOKEN`.
  `<preset>` names the catalog entry's preset, so the command line shows where the value may go.
- The value comes from the launcher's environment, as an `--egress-cred` value does, and the
  sandbox and the `--run-on-host` commands see `<name>` set to the placeholder.
- The placeholder lasts as long as the persistent volume: the volume's store holds one random
  placeholder per `<name>@<preset>` ("The volume's store"). The launcher proposes a placeholder, as
  it makes one for a binding, and the launch's proxy keeps the stored one or stores the proposal,
  under the store's lock, so that launches that start together agree. The proxy reports the
  placeholder in its log before its ready line, and the launcher sets `<name>` to it in the sandbox
  and passes it to the run-on-host proxies before either starts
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
  - Claude Code records a declined key and does not ask again, so a decline holds for the volume;
    `/config`'s "Use custom API key" toggle undoes it (anthropics/claude-code #74858).
  - An `--egress-cred` binding keeps a new placeholder per launch (`egress-proxy.md`, "Where the
    value goes").
- The option is separate from `--egress-cred`. The binding grammar admits a dotless host, so
  `<name>@github` would be ambiguous there, and a binding forwards a foreign token that a preset
  credential refuses.
- The option repeats, and comes from the command line or the options file, never from a repository
  file. In the options file the option behaves as `--egress-cred` does.
- The launch refuses each of these, and names what to change:
  - a `<name>@<preset>` that the catalog lacks;
  - an entry with a host that the session's resolved ruleset does not inspect, such as a host that
    a workspace made a tunnel or a profile does not admit. A tunnel at a credential-locked host
    would pass the foreign key that the entry refuses, and `design.md` says why brokering never
    terminates a tunnel host. A credential never adds a host, and selecting one does not select
    its preset;
  - a `<name>` that `--env`, an `--egress-cred` binding or another `--egress-preset-cred` also
    names, after the options file and the command line merge. `--env=<name>` would forward the real
    value that the selection keeps out.
  - a proxy image whose `--print-ruleset` names another catalog digest than the launcher's own
    (`EgressRules.checkCredentialCatalog`). The launch checks and shows the hosts of its own
    catalog, while the image substitutes at the hosts of the image's.
- Nothing else selects a credential: not the agent command, the selected presets or the variable's
  presence in the environment. Docker Sandboxes let unrelated service state change the selected
  mechanism (docker/sbx-releases #344).
- The banner, `--egress-effective` and the agent instructions name each selected `<name>@<preset>`
  with its hosts and places, and name its credential-locked hosts. None shows the value.

## The volume's store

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
    (Delivery order, step 2).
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
    mounted the volume's root, on macOS, Windows and native Linux (Delivery order, step 2). Where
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

## The catalog

The catalog is a closed image resource beside the presets,
`ko-agent-egress-proxy/app/src/main/resources/defaults/credential`, which `CredentialCatalog`
parses. Each entry holds:

- the preset and the variable name;
- its targets: an exact host and one place that `--egress-cred`'s grammar admits, with the
  binding's meaning (`egress-proxy.md`, "Where the value goes"). The default place is the token of
  `Authorization` under `Bearer` or `token`, or the password of `Basic`, so one target covers both
  `gh` and Git. An entry may name one host in several targets, one per place;
- at each host, the writes, by method and path, that the client sends without a credential, which
  a credential-locked host forwards without one ("Refusing another credential").

Two lists belong to a host, whichever entry names it:

- every authentication form that the service accepts there, since a credential-locked host refuses
  other credentials in any of them ("Refusing another credential");
  - The forms describe the service, not a client: a launch that selects only
    `CLAUDE_CODE_OAUTH_TOKEN@anthropic` still counts a foreign key in `x-api-key`. Forms listed
    per entry would make that count depend on which entry a launch selects.
- the sign-in requests by method and path, as the measurements list them, whose grants lock no
  host, and which a credential-locked host forwards without a credential.
  - The two request lists differ in what they prove. A sign-in request never carries a credential
    header. A write of the entry's list was seen without one and may carry one in another run, as
    Claude Code's `/api/event_logging/v2/batch` does (`anthropic-evidence.md`), so its grant locks
    the host.

The catalog's parser and tests require:

- every host in the entry's preset or in the inspected catalog (`defaults/host`);
- a host in an entry only when the service documents the host as a recipient of that credential,
  or a measurement shows the client sending that credential there. Convenience is not evidence;
- each target's place among its host's forms, so the refusal counts the place that the entry
  substitutes;
- a form or a sign-in request only at a host that an entry names, and an entry's write without a
  credential only at one of the entry's hosts.

The first entries. The preset evidence files hold their measurements of 2026-11-21, unless an
entry says otherwise:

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
  - The entry is delivered from Codex's source and documentation, without a measurement:
    `TODO.md` has its measurement, which needs a Business or Enterprise workspace.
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

A workspace or a third-party kit cannot add an entry. A host-owned format for custom entries needs
its own design for provenance and approval, and waits for a service that the reviewed catalog
cannot take.

## Refusing another credential

An entry's credential-locked hosts are its hosts where the proxy's resolved rules grant a write:
a `method=` or an `upgrade=websocket` grant, whichever file gave it. A host whose only write grants
are the sign-in requests that the catalog lists, by method and path, is not credential-locked,
such as `github.com` with its device-sign-in `POST`s. Any other write grant at a sign-in path,
or a write grant at a tree that holds one, such as `/login/`, locks it
(`Catalog.credentialLocked`).

- The rule decides by what the rules grant, not by what the service stores, and rests on two
  assumptions that the proxy does not check:
  - a `GET` or `HEAD` stores no request data that the credential's owner can retrieve later;
  - a measured sign-in request carries its codes and tokens in its body, not in a credential
    header (`github-evidence.md`, `openai-evidence.md`).
- `git-fetch` grants a `POST` to `git-upload-pack` for fetching alone, and is no write grant here.
- Under the defaults, the first entries' credential-locked hosts are `api.anthropic.com`,
  `api.openai.com`, `chatgpt.com`, `auth.openai.com` and the four `githubcopilot.com` hosts.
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
  unless the launch binds it with `--egress-cred`, and another client's own sign-in, such as
  OpenCode's at `chatgpt.com`.

The rule:

- The proxy forwards a request to a credential-locked host when the request carries no credential
  in any declared form, or exactly one, which is the placeholder of an entry selected at that host
  or of a binding to that host, in a place that the entry or binding substitutes. The proxy counts
  each occurrence of a repeated header or parameter, and checks before it substitutes.
  - A selected binding's place counts as a declared form at every path of its host, so a binding in
    a header that the catalog does not declare can write there, and a foreign value in that header
    is refused. The binding's placeholder passes only under its prefix, where it is substituted.
  - Any value in a declared form counts as a credential: an empty one, a token that is not a
    placeholder, and an `Authorization` under a scheme that the rewrite does not substitute.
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
  that opens no WebSocket, or a `git-fetch` request. By the first assumption above, a read stores
  nothing for the key's owner to retrieve.
  - Claude Code sends such requests to `api.anthropic.com`, among them WebFetch's domain check
    `/api/web/domain_info` (`ko-agent-egress-proxy/doc/preset/anthropic-evidence.md`, "Requests
    without a credential").
  - Git's first ref discovery for a private repository sends no credential (`egress-proxy.md`,
    "Brokered credentials"), and a public clone none at all, so both pass at a `github.com` that a
    workspace's write grant locked.
- A write without a credential in a declared form is forwarded only at a method and path that the
  entry lists, or at one of the host's sign-in requests.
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
    measurement adds the route. Delivery step 4 adds that comparison to each release's
    measurement (`agent-measurement.md`).
- The proxy refuses every other request at every path, with a fixed reason and a `deny` audit line.
- The catalog declares every form that the service accepts at a host, not only the one that the
  client sends: a request without the client's header is not thereby unauthenticated.
  - The tests send a foreign key in each declared form, alone and beside the placeholder, and in a
    second occurrence of the placeholder's own header, in both orders.
  - A form that the service accepts and the catalog does not declare reopens the attack in a write
    until the catalog declares it: alone at a route that the entry lists as written without a
    credential, and beside the placeholder at any route, since the proxy cannot tell which
    credential the provider reads.
  - `chatgpt.com` and the `githubcopilot.com` hosts document no complete list. Their declared forms
    are what clients and GitHub's firewall send: `Authorization` with `Bearer`, and also `token`
    at Copilot's hosts (github/gh-aw-firewall, `containers/api-proxy/providers/copilot-auth.js`).
  - Open: whether a ChatGPT session cookie authenticates a request at `chatgpt.com`. If it does,
    the declared form is that cookie by name, not `Cookie` as a whole: Codex sends Cloudflare's
    cookies and its routing cookie `__oailb` there, and its cookie store keeps no account or session
    cookie (`codex-rs/http-client/src/chatgpt_cloudflare_cookies.rs`).
- A workspace that tests against the service with its own key binds it with `--egress-cred`,
  selects no credential for that entry, or accepts the refusal. Every other host in an entry
  forwards a token that is not a placeholder.

## Run-on-host proxies

A host command sees the placeholder too (`egress-proxy.md`, "Brokered credentials"), so its
proxy substitutes the value. That proxy has no credential-locked host: each program's rules grant
`read` alone (`RunOnHostPrereqs.egressRuleText`).

- The launcher sends a record to a run-on-host proxy only when the entry names a host that the
  program's rules allow, as it sends a binding only to the proxy that inspects its host
  (`RunOnHostSandbox.credentialsFor`). The launcher's jar carries the catalog, as it carries the
  presets.
- That proxy expands the entry to those hosts alone, all of which it inspects
  (`RunOnHostSandbox.credentialHosts`).

## What stays open after delivery

- A session that signs in interactively gets no refusal: `claude` under `/login`, Codex under a
  ChatGPT login, `copilot login` and agy. The proxy knows no placeholder of the session's own
  (`design.md`, "Credential brokering at the egress proxy", "Brokering the agents' own logins").
  - A ChatGPT Plus or Pro user has no static token to select instead: only Business and
    Enterprise workspaces issue Codex access tokens.
  - `plan-login-brokering.md` brokers such logins, and gives the refusal the session's own token
    in a launch that declares the login's account.
- A request that makes the provider connect to a server the request names carries the session's own
  credential, so the refusal does not stop it (`TODO.md`, "Server tools that connect where a
  request says").
- A path refusal on the model host does not replace the credential refusal (`design.md`, "Model
  hosts inspected by default", "Not done"). A preset credential's placeholder resolves at every
  path of its hosts, and the key's scope at its issuer bounds what it does (SECURITY.md, "Why the
  ruleset is not a capability system"). `plan-login-brokering.md` refuses the known writes that
  answer with a new credential, and says why no list of a client's writes is chosen ("The
  rewrite").
- A write that answers with a new credential returns it unrewritten under a preset credential, as
  a response that echoes a credential does (SECURITY.md, "Who holds a brokered value").

## Delivery order

1. Measure each first entry with its hosts inspected at the root (`agent-measurement.md`,
   "Measurement"), and record the result in the preset's evidence file: the header and format that
   carry the credential, every host that receives it, every write sent without one, and whether
   the client accepts the placeholder's format. The first entries were measured on 2026-11-21;
   `CODEX_ACCESS_TOKEN@openai` waits for a workspace that issues the token, after step 2
   (`TODO.md`).
2. Add the volume's layout and store, the catalog, `--egress-preset-cred`, the placeholder per
   volume and substitution at each entry's hosts, without the refusal. Reuse `CredentialGrammar`
   and `EgressCredentials`.
   - The catalog holds each entry's targets and placeholder prefix. Its authentication forms,
     sign-in requests and writes without a credential come with step 3, whose refusal alone reads
     them.
   - Delivered: the catalog, `--egress-preset-cred` with its launch checks, the record line,
     substitution in the session's proxy and the run-on-host proxies, the volume's layout and
     store, and the placeholder per volume (`VolumeLayout`, `PersistentVolume`). Left: the
     measurements below that record no result.
   - Measure the store's lock across two proxy containers on one volume, on macOS, Windows and
     Linux, including a proxy killed while it holds the lock; and whether podman's `subpath` mount
     needs its subdirectory to exist, and which owner each subdirectory needs. Measure what the
     layout container adds to a launch on a settled volume.
     - Measure a launch under the BPF backend with the sandbox's `subpath` mount: its controller
       records the volume's mountpoint as the volume's root (`KoAgentBpf.launchScript`), and the
       sandbox then mounts `home` beneath that root.
     - Measure a session of a build from before the layout on a settled volume: whether the
       root keeps mode `0555` under that session's mount, and whether the session ends at its
       entrypoint.
     - macOS, podman 6.1.4, 2026-11-21: a second container's `flock -n` exited 1 while the holder
       held the lock and 0 after the holder was killed.
     - Windows, podman 6.2.0, 2026-11-22: the same results.
     - Native Linux, Fedora 45, podman 6.2.1, 2026-12-13: the same results.
     - These measurements took `flock` locks. The store and the layout container take `fcntl`
       record locks (`FileChannel.lock`), which Linux keeps apart from `flock` locks
       (flock(2)). Both act within one kernel, where every proxy on a volume runs, and
       `VolumeLayoutTest` holds the store's lock in one JVM against another: a proposal waits
       until the holder is killed, and concurrent proposals keep one placeholder.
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
     - macOS, podman 6.2.1, 2026-12-15: a launch under `--workspace=live,bpf` mounted the volume's
       `_data/home` at `~/persistent-volume`, by the session's `/proc/self/mountinfo`, and its
       `SessionBoundaryTest` passed. On the settled volume, the launch's `launch.log` recorded
       452 ms for the layout step, which runs beside the rules and the run's files, and 54 ms
       that the proxy's create waited for it.
   - The launcher sends each proxy that has a recipient one record per selected `<name>@<preset>`,
     with its value and a placeholder: to the session's proxy its proposal, and to a run-on-host
     proxy the placeholder that the session's proxy reported. The proxy expands the entry's targets
     from its own catalog ("Run-on-host proxies"). Expanding in the launcher would send one name
     and placeholder several times, which the record parser refuses
     (`CredentialGrammar.checkDistinct`), and would copy the host table out of the image.
   - The record is a line kind of its own, not a binding line: the binding grammar would read
     `<name>@<preset>` as a binding to a dotless host. Names and placeholders stay distinct across
     both kinds.
3. Add the refusal.
   - Delivered: the catalog's forms, sign-in requests and writes without a credential; the
     refusal at each credential-locked host of the session's proxy (`CredentialLock`), before the
     substitution; the dry run's `credential-locked hosts:` line, from which the banner and
     `--egress-effective` name each entry's credential-locked hosts. `CredentialLockTest` covers
     the Verification's "Refusal" items on request heads, and `AgentEgressProxyTest` one lock on the
     inspected path.
   - Left: a session in the production image with a foreign key, in each form, at each first
     entry's credential-locked hosts, and each client's turn with its entry selected
     (Verification).
4. Update SECURITY.md ("Exfiltration through allowed network traffic", "Who holds a brokered
   value"), the README, the launcher help, the agent instructions and the `--egress-effective`
   reference. Delete each plan fact once the code or those documents record it.
   - The README says that `/config`'s "Use custom API key" toggle undoes a declined
     `ANTHROPIC_API_KEY`.
   - Add to `agent-measurement.md`'s manual items a turn under each entry, which fails when a
     release moves the entry's header or rejects its placeholder.
   - Add to `agent-measurement.md`'s checks every write without `cred=` at a credential-locked host,
     compared with the routes that the entry lists. A new route is a lead for the source reading
     that "Refusing another credential" requires, not evidence that the request carries no
     credential.

## Verification

- Catalog: every entry's hosts are in its preset or the inspected catalog, and its places pass the
  binding grammar.
- Selection: the launch refuses an absent or unknown `<name>@<preset>`, a `<name>` given twice, an
  uninspected host, and a collision with `--env` or `--egress-cred`, including one between the
  options file and the command line. Selecting a credential leaves the selected presets unchanged.
  No workspace file selects a credential.
- The record pipe: one entry with two hosts reaches the proxy as one record and substitutes at
  both hosts. A record and a binding with the same name are refused. A run-on-host proxy receives
  the entry's hosts that its program allows, and no other.
- Substitution: `CredentialTest` runs for each entry's places. Each `<name>`'s placeholder differs
  from every binding's and every other `<name>`'s.
- Placeholder per volume: two launches on one volume, one with a rotated value and one from a
  launcher with another state root, get the same placeholder for an entry. A volume created again
  under the same name gets a new one. A launch that selects no entry at a host forwards another
  entry's placeholder there unchanged. A launch that selects only
  `CLAUDE_CODE_OAUTH_TOKEN@anthropic` refuses `ANTHROPIC_API_KEY@anthropic`'s placeholder in a
  declared form, as a foreign credential.
- Refusal: at several paths, the proxy refuses a foreign key in each declared form, alone and
  beside the placeholder, and the placeholder in two declared forms at once.
  - It forwards a read without a declared credential at any path, and a write without one only at
    a listed route. A placeholder in an undeclared header that no selected binding names counts as
    no declared credential and passes unchanged.
  - With a workspace grant of `POST` at `github.com`, a private clone's first ref discovery and a
    public clone still pass.
  - With `GH_TOKEN@github` and `COPILOT_GITHUB_TOKEN@github` selected and a workspace grant of
    `POST` at `api.github.com`, each placeholder passes there and gets its own value; a foreign
    token, and the two placeholders in one request, are refused. With `GH_TOKEN@github` and an
    `--egress-cred=FORGE@api.github.com` binding, the binding's placeholder passes there too. A
    binding in an undeclared header writes there, and a foreign value in that header is refused.
  - An entry's host that is not credential-locked forwards a foreign token.
  - A workspace rule that grants `POST` at `api.github.com` makes it refuse a foreign token, and so
    does an `upgrade=websocket` grant there; the banner names it as credential-locked.
  - Under the defaults, `github.com` is not credential-locked, and `auth.openai.com` is. A `DELETE`
    or an `upgrade=websocket` grant at `github.com`'s device-sign-in path locks `github.com`.
- Layout:
  - A volume without `ko-agent-sandbox-volume.json` keeps every root entry, `home` and `store`
    included, under `home` after its first launch, with an empty `store` and the file naming
    `0.1`. A legacy `home` ends at `home/home`.
  - The sandbox sees `~/persistent-volume` as before and nothing of `store`, and the serving proxy
    sees nothing of `home`.
  - A move stopped after each step, the rename to `home` included, completes at the next launch
    with every legacy entry at its path under `home`.
  - A legacy staging directory and root that both hold `settings.json`, with different contents,
    refuse the launch before any move, name both files and leave both as they were.
  - A session of a launcher from before the layout, started on a settled volume, ends at its
    entrypoint before its command runs, and leaves the store as it was.
  - A container without the layout's label that starts on a legacy volume after the launch's
    first list and before the move refuses that launch at its second list, and is named.
  - Agent directories that such a container's entrypoint seeds into the root between the move and
    the mode change refuse that launch and every later one, each naming them, until they are
    moved or removed. The store holds no login meanwhile.
  - A container without the layout's label on the volume refuses the launch and is named; so does
    a layout version that the launcher does not know.
  - A podman client before 5.4.0, or one whose version the launcher cannot read, refuses the
    launch before the layout container runs, and a legacy volume keeps its root entries. A client
    from 5.4.0 and before 6.2.0 warns and launches.
- While a launch waits at its start prompt, `podman volume rm` of its volume is refused, and
  `--force` ends the launch before its sandbox container starts.
- `ProxyContainerTest` finds no selected value in the sandbox's environment or persistent volume
  after a session.
- In the production image, each entry's client completes a request with its credential selected:
  a turn for each agent, and `gh api user` and a private `git clone` for `GH_TOKEN@github`.
