# Login brokering internals

This document describes how the egress proxy brokers the agents' own logins, and why.
[login-brokering.md](login-brokering.md) tells a user what changes. Its decisions are standing
decisions: `design.md`, "Standing design decisions", says when one is reconsidered. The code gives
the reason for each rule that it enforces. The sections here give the reasons that concern several
rules, and what is not chosen. The table lists the document or code that specifies or enforces each
part:

| concern | specified or enforced in |
| --- | --- |
| what a user does differently | [login-brokering.md](login-brokering.md) |
| what brokering leaves open | `SECURITY.md`, "Who holds a brokered value" |
| option syntax | [README.md](../README.md#reference), `--egress-login`, `--reset-login` |
| each login's endpoints, fields, routes and accounts | `defaults/login`, `LoginCatalog.scala` |
| the evidence for each catalog line | `ko-agent-egress-proxy/doc/preset/*-evidence.md` |
| what is still open, and the checks to make | [plan-login-brokering.md](plan-login-brokering.md) |
| a token or revoke request, and a checked response | `LoginExchange.scala`, `TokenBody.scala` |
| the exchange, the refusals at a login's hosts, a refresh's lock | `LoginBrokering.scala` |
| the store's file and its lock | `LoginStore.scala`, `VolumeLayout.scala` |
| a launch's settings and allowed accounts | `LoginSelection.scala` |
| the login held under `--accept-any-login` | `LoginHold.scala`, `LoginConfirmation.scala` |
| the report of the volume's logins, and the banner | `LoginReport.scala`, `LoginReports.scala` |

## Brokered agent logins

Considered: leaving the agents' own logins in the persistent volume, where any process in the
session reads their refresh tokens and can send them out. Chosen instead: the proxy brokers each
login that its catalog lists (`defaults/login`). An agent logs in inside the sandbox as before; the
volume's store keeps the real tokens, and the agent's credentials hold placeholders, which resolve
only through this volume's proxies, at the catalog's hosts (`login-brokering.md`).

The proxy never builds a token request or writes a credentials file, unlike Docker Sandboxes, which
answers the token endpoint itself and gives the sandbox fixed sentinels in a credentials file that
the host renders (docker/sandbox-kit-spec, `credential@1.md`, `oauth`). The client keeps its own
login, expiry and refresh, and the proxy rewrites the tokens that it forwards, as nono does
(`docs/cli/features/sandboxed-oauth-logins.mdx`).

- Not chosen: Codex's app-server mode `chatgptAuthTokens`, in which the app-server's client holds
  the refresh token and Codex asks it for fresh tokens (`codex-rs/app-server/src/external_auth.rs`).
  The sandbox would hold a real access token until it expires, and the launcher would refresh under
  Codex's client identity. The mode is experimental and works only for app-server clients, not the
  TUI or `codex exec` (https://learn.chatgpt.com/docs/app-server.md, "Log in with externally managed
  ChatGPT tokens").

Why the reasons for leaving the logins out no longer hold:

- "The proxy would mirror that lifecycle per release": the client keeps its lifecycle. The catalog
  follows each release's token endpoints and token field names, as the presets follow each release's
  hosts (`agent-measurement.md`). A moved endpoint fails closed, within the limits that "The checks
  of a brokered login's traffic" describes.
- "A host-side OAuth flow needs a public-client registration": the client logs in and refreshes
  under its own client identity.
- "Hiding the model token does not pay", since a stolen model token is "a nuisance to the account
  holder": a token copied out of the volume works from anywhere until its owner revokes it, and
  some logins grant more than model access (SECURITY.md, "The web reached through the model
  provider").
- "Storing a credential on the host across runs": the tokens were already kept after the run, in a
  volume that the sandbox reads. The store moves them where the sandbox cannot read them, in the
  same volume, so they need no cleanup of their own. One placeholder per token kind keeps one entry
  set per login, with no generations of placeholders to track; the store's lock serializes refreshes
  ("A brokered login's placeholders", "A brokered login in the store"). Remote Control's tokens are
  the exception, below.
- "Never in a body or a response": the proxy rewrites only a declared field, in a request to a
  declared token or revoke endpoint and in its response, in an answer that issues a further token of
  the login, and a real token of the volume's login that a checked response repeats elsewhere. Such
  a token is the login's own, by its exact value, never an application's. Every other body and
  response passes as sent.
- "Such a refusal is a per-release contract with each CLI" (`design.md`, "Model hosts inspected by
  default"): the catalog accepts that contract for the few known writes that answer with a new
  credential. A release that moves one of them returns its credential unrewritten until the catalog
  follows, and each release's measurement compares the paths that the client calls with the
  records.
- "A denial by path fails open" (SECURITY.md, "Adding hosts, not patterns"): at a host that the
  catalog lists for a brokered login, the proxy refuses a write whose path is not in a rule path's
  canonical form, so a route or a checked prefix has one spelling there. It also refuses such a path
  in a read with the login's placeholder, at a host where the catalog checks reads by path. A
  spelling that an origin routes within that form still passes, and each login's measurement probes
  for one.
- "Any log field from a body": a field of a request's audit line that the proxy derives from a token
  body contains a login's name from the catalog, a fixed word or a count, never text from a body.
  The same applies to a refusal's reason. The report of the volume's logins is the exception, a line
  of its own: it contains each login's email address, its user ID and the names of its org and its
  project, which the banner shows, escaped (SECURITY.md, "The audit line grammar").
- "A refusal is a `403` whatever its type": a response that the proxy withholds answered a request
  that the provider has already acted on (`design.md`, "Proxy-Status on the proxy's own responses").

Only the ruleset decides a host's treatment (`design.md`, "Model hosts inspected by default"). A
login host that a workspace made a tunnel would let a login's real tokens into the volume, and an
API host would let foreign credentials through. So a launch that brokers a login refuses to start on
such a ruleset, and shows the tunnel's host and `--egress-login <login>:no-broker`.

- A workspace that tunnels a login's host then needs `no-broker` for that login at every launch,
  also for a client that the user does not run there. Tunnels at those hosts are for a client
  release that fails under inspection, so the refusal is rare.

- Not chosen: a launch that starts with a proxy that refuses the `CONNECT`. `--egress-effective`
  would print a tunnel that the proxy refuses, a second decision beside the ruleset's (`design.md`,
  "No richer rule format").
- Not chosen: `deny https://<host>/ tunnel` lines that brokering adds after the rule file's last
  line. No line of the file could follow them, and the grammar has no "denial that no later line
  can undo" (the same section).

`--egress-login <login>:no-broker` lets a user run a client release that fails under brokering, as a
workspace's `tunnel` line does for one that fails under inspection. The option applies only to its
own launch, and the store keeps no setting. The option comes from the command line or the options
file, never from a repository file, as `--egress-preset-cred` does: a workspace's file could
otherwise let real tokens into the volume.

- The launcher passes the option's merged values to the proxy in `EGRESS_LOGIN`, separated by
  spaces. The dry run gets the variable too, so one check refuses the tunnel for a launch,
  `--egress-effective` and the serving proxy. The launcher does not send them through the pipe that
  carries the credentials: the dry run reads no pipe, and the values contain no secret.
- A placeholder in a launch without brokering fails closed: the provider refuses it as a token it
  never issued. So that launch's proxy reads no store for the login, and the banner says that a
  client logged in under brokering must log in again. Not chosen: a `403` from the proxy for such a
  placeholder, which would need a store read for each request at the login's hosts, waiting up to a
  refresh's 50 seconds.
- Under `no-broker` the proxy does not credential-lock the login's API host for that login: the
  client sends real tokens there, which the lock would refuse. The host stays locked if a selected
  entry or another brokered login uses it.
- No launch both allows a login's account and turns its brokering off: the launcher refuses the two
  settings together. Without brokering, the session's own token is a real one, which the proxy
  cannot tell from a foreign one.

A client that holds real tokens, from before brokering or from a `no-broker` launch, gets a brokered
login when it next logs in. The proxy refuses its refresh, and the refusal says to log in
(`LoginExchange`).

- Not chosen: capturing the login at such a refresh. Every measured refresh response identifies the
  account, but the capture would be a second way to start a login, only for clients that change to
  brokering, and the login that the refused refresh asks for already covers them.
- Not chosen: importing the tokens at launch. The launcher would read and write each client's
  credentials file, which brokering leaves to the client.

Claude Code's Remote Control uses two further kinds of token (`anthropic-evidence.md`, "account IDs
and Remote Control", "Remote Control's renewals", "Remote Control beyond its session tokens' 13
hours"): an environment token, and each session's token, which is a `session_ingress_token` under
`claude remote-control` and a `worker_jwt` under `/remote-control`. The catalog's `issue` lines list
the three requests whose answers contain them. The store keeps each token, and the sandbox gets a
placeholder that resolves where the access placeholder does.

- Not chosen: forwarding every token at Remote Control's paths. The proxy would then forward a token
  that an attacker's account obtained, and that account could read the session's events. The proxy
  tells the two apart by capturing each token from the answer that issues it to this volume.
- Each token has a placeholder of its own, not one per login. A worker went on sending its earlier
  token after a new work item contained another, and the provider accepted both.
  - Not chosen: resolving every placeholder of a session to its latest token. The worker also sends
    `x-ccr-ticket-session`, which the client keeps only beside the `Authorization` value that it
    came with. An earlier placeholder would send the earlier token's ticket beside the later token,
    a pair that no measurement covers.
- The store keeps these tokens inside the login whose placeholder asked for them, so a new login
  that replaces the stored one, a revoke and `--reset-login` retire them with it. The proxy
  withholds an answer that arrives after its login ended, and stores its token nowhere. The proxy
  decides on the answer under the store's lock, and runs the exchange outside it, since a poll can
  wait long for the provider's answer.
- Each change to the store drops every token of this kind that expired a day or more before. Until
  then an expired token still resolves, so the client gets the provider's own answer to it, for
  example after the computer slept. At a credential-locked host, the proxy answers a placeholder
  that resolves to nothing with its own `403` instead.
- The proxy withholds an answer whose token would make the store's file larger than half of the 1
  MiB that a proxy reads. Any process in the session can ask for tokens without a limit, and a
  longer file would stop the next proxy from starting.
- An `issue` or a `check` line applies only to a request with the login's placeholder. The worker of
  a self-hosted environment polls the same path with a key of the user's own
  (https://platform.claude.com/docs/en/api/beta/environments/work/poll), which the launch binds, and
  the proxy forwards its answers unchanged. The proxy refuses a write that an `issue` line lists if
  it lacks the placeholder, as it refuses a credential-creating route.
- The proxy refuses a request that an `issue` line lists if it carries both the placeholder and
  another credential. The provider's documentation does not say which of two it reads (`design.md`,
  "Refusing another credential at a credential-locked host"), and the proxy could then store another
  account's token in the login.
- A process in the sandbox reads every field of an answer, those that the client ignores included.
  So the proxy decodes a work item's `secret`, replaces the session token wherever the `secret`
  repeats it, such as in `auth[].token`, and withholds an answer with any other token field.
- The session token is a JWT whose claims the client reads without checking the signature, so its
  placeholder keeps the claims, as Codex's do ("A brokered login's placeholders").
- The `check` lines are for answers in which a later release could renew a token: those under
  `/v1/environments/`, and those to a worker's `register` and `heartbeat`. A worker's other answers
  pass unchecked: they can contain the conversation, and the check would refuse a tool call's own
  `token` field. The check matches names, so a token under an unknown name passes.
- The proxy reads such an answer whole up to 1 MiB, not a token response's 64 KiB: a poll's answer
  with a work item was "≈75 KB" under Claude Code 2.1.301 on macOS (anthropics/claude-code #100377).
- The proxy passes the fields that configure a dispatched session unchanged: `claude_code_args`,
  `mcp_config` and `auto_mode_environment`. The client applies only a model, an effort, forbidden
  tools, text appended to the system prompt, descriptive entries for auto mode, and one server of
  Anthropic's own, whose tools run without asking where that server's `permission_policy` says so
  (`anthropic-evidence.md`, "Read in the claude 2.1.330 binary"). None of them gives the sandbox
  access to a further host or command. The appended text instructs the model, but so do the prompts
  that the remote side sends to the session.
  - Docker Sandboxes withholds remote MCP configuration and environment variables
    (https://docs.docker.com/ai/sandboxes/agents/claude-code/).
  - This must be examined again for a release that applies more of these fields, so each release's
    measurement compares them with that section (`agent-measurement.md`, "The measurement suite").

The login's account:

- Logging in replaces the volume's login for the client, whatever account, login kind or scopes the
  store's login has. So a volume holds one login per client, and to change the account the user only
  logs in.
  - The proxy replaces the login under the store's exclusive lock, in one write, so if two launches
    log in at once, the store has the whole login of the later write. Where the earlier login's
    client saves its credentials last, they hold retired placeholders, and the user logs in again.
- The store keeps the provider's user ID beside the email address: OpenID Connect lets a provider
  assign an address to another subject (Core, section 5.7).
- `--reset-login=<login>` drops a login on the host, for a logout that sent no revoke request,
  such as `opencode auth logout` of OpenCode 2.5.1 (`openai-evidence.md`).
  - It is one of the `--reset` family. `--reset` logs a workspace's agents out by removing its own
    volume, and leaves a user-named volume and a main worktree's, where `--reset-login` still drops
    one login.
  - It reads `--persistent-volume` from the options file, as `--reset` does, so that it acts on the
    volume that a launch would use.
  - `--reset-login=all` drops every login, also those that the image's catalog no longer lists. It
    is for a login that is not the user's, when the user does not know which agent it belongs to.
    The catalog refuses a login named `all`.
  - `--egress-login` accepts no `all`: `no-broker` is for a client release whose login flow
    brokering does not yet support, and the user need only give that login.

Allowing a login's account:

- `--egress-login <login>:email=<email>` or `:user=<id>` allows one account, and the user can give
  several. The proxy can refuse other credentials only by values that the user chose at launch. A
  login's placeholder is no such value: any process can log in to its own account, and the
  placeholder then represents that account's token. `login-brokering.md`, "Allowing your account",
  gives each rule.
- The user chose that the options file can allow several accounts per login, since the file applies
  to every workspace and a workspace can use another account than the next one. A volume still
  holds one login per client.
  - A login to any allowed account passes in every launch that reads the file. A workspace whose
    content must not reach one of them needs the option on its command line.
  - `--accept-any-login` adds an `email=` line beside other `email=` lines, but never beside a
    `user=` line: the user can have chosen `user=` because the address can pass to another person.
- The user chose `:` between the login and its setting, over an `=`: the setting is not the login's
  value, and `<login>=email=<email>` would hold two `=` with different meanings.
- The option comes from the command line or the options file, never from a repository file: a
  workspace's file could allow an attacker's account.
- The user chose `user=`, after the field that it compares, over `account-id=`. Codex calls the
  ChatGPT workspace an "account", and its `auth.json` holds the workspace's ID as `account_id`
  (`openai-evidence.md`, "Read in the codex source on 2026-12-20"), so users would enter that value
  after `account-id=`. `login-brokering.md`, "Allowing your account", still warns about it.
- A launch that allows no account refuses the login. Any process can log in to its own account,
  so a launch that accepted every account would let one send the workspace's files there.
  - The proxy refuses the code exchange without sending it to the provider. It also refuses the
    placeholder of a login that another launch stored.
- Every launch credential-locks the API hosts of the logins that it brokers, whether or not it
  selects a preset credential: otherwise the proxy would forward an attacker's own API key there.
  - Not chosen: locking every host that a preset credential would lock. Copilot CLI sends the token
    of its own login to the plan host that `/copilot_internal/user` returns (`github-evidence.md`,
    "the token against a synthetic server"), and those hosts would refuse it until Copilot's login
    is brokered.
- Only the launch's options decide which placeholders the lock accepts: those of its allowed logins,
  its entries and its bindings. Any launch on the volume can log in to another account, so the proxy
  compares the account in a separate step, from the same read of the store as the token
  (`LoginBrokering.Request.checkLogin`).
  - That step also applies at a login's API host that is not credential-locked, so the session never
    uses another account there.
  - It comes after the authorization, so that a WebSocket handshake that no line grants keeps the
    426 that sends Codex to HTTP.
- A refresh and a revoke pass whatever account is allowed. Refusing them would protect nothing:
  both go only to a token or revoke endpoint, a refresh cannot change the login's account, and the
  refusal at the API hosts applies either way.
- A refusal shows the login's account and the allowed ones in its body and none in its audit line,
  which contains no text from a body ("Any log field from a body", above).
- The user chose "allow" for the option's effect, over "declare", which does not say what the launch
  does with the account. Not "lock": "account locked" usually means that nobody can log in, and
  "credential-locked" already describes a host.
- Two labels, not one for either value: with one, the proxy would read a mistyped address as an ID.
- The proxy compares the address exactly. No evidence shows that each provider ignores its letter
  case, and the refusal of an address in another case shows both spellings.
- The proxy refuses to start on an allowed account that it could not enforce, without the store or
  without inspection.
- Not chosen: the banner's option with the store's address filled in. A user who copied it on a
  volume where an attacker's account logged in would allow that account.
  - `login-brokering.md`, "Allowing your account", gives `email=` first for the same reason: a user
    who looks the ID up on such a volume allows the attacker's account. The ID serves a user whose
    address can pass to another person, and a login whose answers contain no verified address.
- A user need not know each client's exact account before the first start: `--accept-any-login`
  reads it from the login's answer (below).

Logging in without an allowed account, under `--accept-any-login`. Below, the held login is the one
that the proxy has accepted and the user has not confirmed yet:

- The launcher shows the account on the host and asks the user. Without an allowed account, neither
  the launcher nor the proxy can tell the user's account from another person's. A question inside
  the session could be answered by any process there.
  - The user chose a question without a default, `[y/n]`, which the launcher repeats after Enter
    without an answer: with a default, a stray Enter would allow another person's account, or
    discard the user's login.
- The launch mounts no workspace, and refuses each option that would give the session anything else
  from the host (`CommandLine.AcceptAnyLoginReads`): the login may be another person's until the
  user confirms it.
- The proxy keeps the login in memory, and leaves the earlier one in the store until the user
  answers `y`. If the proxy ends first, such as after an interruption, no unconfirmed login remains.
- The proxy refuses every write that uses the held login. The volume contains workspace content,
  such as Claude Code's transcripts under `~/.claude/projects`, and code from the volume runs in the
  session.
  - Every measured login completes without such a write. Claude Code's logins send at most one write
    with the token, and complete when it is refused (`anthropic-evidence.md`, "a login's requests
    against a synthetic server"). `ant auth login` exchanges its code at `api.anthropic.com` without
    a placeholder. `codex login --device-auth` and OpenCode's "Sign in with ChatGPT" send their
    login's writes only to `auth.openai.com` (`openai-evidence.md`).
  - The proxy refuses the held login's refresh too. Each measured access token lasts an hour or
    more, and the refresh works once the login is stored.
- The launch accepts one such login. The proxy refuses a second one, also after the client revoked
  the first: otherwise a process could wait for the user's login to complete, revoke it and log in
  to its own account, and the user would expect their own login at the question. If a process logs
  in before the user, the proxy refuses the user's login, and the user sees that it failed.
  - The user relaunches after a completed login that the client revoked, as Claude Code does with a
    login whose organization type it does not accept (the same section).
- The launcher stays resident, as on Windows. The reaper would remove the proxy, and the held login
  with it, once the sandbox stops (`design.md`, "reaper").
- The proxy writes the held login's account to its log, and reads the answer on its standard input,
  which an attached `podman start` keeps open. The proxy discards the login when that input ends
  without an answer, which also happens when the launcher is killed. The answer contains the address
  that the user saw, and the proxy stores the held login only if it has that address.
  - Not chosen: a file in the store for the held login, which would outlive a killed launcher.
- The launcher writes the options file after the proxy stored the login. If it leaves the file as it
  is, it prints a line, which the user adds unless the file already allows the account, as by
  `user=`.

What each label depends on:

- `email=` depends on the provider's verification of an address: no one gets an address verified
  without controlling its mailbox or an identity provider that its domain authorizes. A provider
  that later gives the address to another account, as OpenAI does 30 days after a deletion, is a
  limit of `email=` that SECURITY.md records ("Not defended"), not a failure of this rule.
  - The login catalog cites the evidence per login, and `plan-login-brokering.md`, "Open
    questions", lists what it leaves open: an address that an organization's single sign-on gives to
    Claude, one that an administrator changed at OpenAI, and a Google Account's third-party
    address.
- `user=` depends on the provider giving an ID to only one user, under the one issuer of the entry's
  tokens: the proxy compares only the ID. OpenCode's entry does not accept it: OpenAI keys a user by
  the client ID too, and OpenCode gets a client ID per login.

Where each login's answers contain the account, per field of the catalog's `account` lines:

- `claude`: the token answer's body.
- `codex` and `opencode`: the claims of the token answer's `id_token`, and `scope` from the body.
- `agy`: the claims of the code exchange's `id_token`, if Google answers one
  (`plan-login-brokering.md`, "Open questions").
- `kiro-cli`: the answer to `GetUsageLimits` (`aws-evidence.md`).
- `copilot`: the answer to the proxy's own `GET /user` (`plan-login-brokering.md`, "The other
  agents' logins").

| field | `claude` | `codex` | `agy` | `kiro-cli` | `copilot` | `opencode` |
| --- | --- | --- | --- | --- | --- | --- |
| `user` | `account.uuid` | `sub` | `sub` | `userInfo.userId` | `id` | `sub` |
| `username` | — | — | — | — | `login` | — |
| `email` | `account.email_address` | `email` | `email` | `userInfo.email` (1) | — | `email` |
| `email-verified` | — | `email_verified` | `email_verified` (2) | — | — | `email_verified` |
| `org` | `organization.uuid` | `https://api.openai.com/auth.chatgpt_account_id` | — | — | — | — |
| `project` | `workspace.id` | — | — | — | — | — |
| `org-name` | `organization.name` | — | — | — | — | — |
| `project-name` | `workspace.name` | — | — | — | — | — |
| `scope` | `scope` | `scope` | open (3) | — | `scope` | `scope` |

- A dot joins nested names, a claim's object and its member included. `—` means that the entry
  reads none, or for a login that the proxy does not broker yet, that the plan reads none.
- The columns of `claude`, `codex` and `opencode` copy the catalog's `account` lines. The others
  are the evidence files' measurements, and become catalog lines when the login is brokered.
  `username` is a field that Copilot's entry adds.
- (1) Only when the request sends `isEmailRequired: true`, as `kiro-cli whoami` does
  (`aws-evidence.md`).
- (2) With `hd` beside it: `email=` accepts only a Gmail or Workspace address
  (`plan-login-brokering.md`, "The other agents' logins").
- (3) Which scopes each answer lists is open (`plan-login-brokering.md`, "Open questions").

The launcher reaches the store only through a proxy container. A proxy logs a report of the
volume's logins, under the store's lock, at its start and after each login or revoke that changes
the report. On macOS and Linux no launcher runs after the handover, which replaces it with podman,
so a launch saves the latest report that this workspace's earlier runs on the volume logged, and
its own proxy's start report; the launcher keeps one saved report per volume, and the banner prints
it as last reported.

- A new volume can have a removed volume's name, so a report counts only when it is later than the
  volume's creation, which `podman volume inspect` reports on the clock that the volume's proxies
  run on. A linked worktree's logs of an earlier volume of that name then add nothing.
- `--reset` removes the saved report of the volume that it removes, and `--reset-all` every saved
  report, so a retry after a failed step leaves none of a removed volume. A user-named volume that
  `--reset-all` keeps gets its report again from its next proxy's start.
- A save asks podman for the volume's creation under the lock that a reset's removal holds too. So a
  launch that waited at its start prompt through a reset saves nothing of the removed volume. For
  the check, a launch runs one `podman volume inspect` after the prompt. If that times out after 10
  seconds, the launch saves no report. Other saves and resets wait while the launcher runs the
  inspection and cleans up a stalled command.
  - The answer must contain the volume's exact name: podman also answers for a unique partial name.

- Not chosen: a report file that the proxy writes on a host mount. A writable mount from the proxy
  into the host is a boundary to keep secure for as long as it exists.
- Not chosen: reading every workspace's runs. A login in another workspace on a shared volume
  reaches this banner once any launch on the volume has saved a later report, and the wider read
  would only make it appear earlier, while each banner would have to scan every workspace's runs.

## The checks of a brokered login's traffic

The proxy reads a login's token and revoke requests whole, and the responses to the writes under the
login's checked prefixes, and decides on the bytes that it forwards (`LoginExchange`, `TokenBody`).

Client IDs:

- Where the catalog lists client IDs for a login, the proxy brokers only the token requests that
  carry one. A refresh token is bound to the client that it was issued to (RFC 6749, section 6), so
  another client's grant must not share the login's placeholders. The ID selects the catalog's rule
  and proves nothing, since a client identifier is no secret (RFC 6749, section 2.2): the
  `--egress-login` option says which account the launch allows.
- Not chosen: refusing every token request that is not the login's client's. It would prevent the
  two cases below, but refuse a workload identity's `jwt-bearer` grant, which contains no client ID
  (anthropic-sdk-go `config/federation.go`), and every other client's login at an endpoint that many
  clients share, such as Google's.
- Not chosen: refusing an `Authorization` header or a query at a token endpoint. The proxy reads the
  header, so no client has to be refused for sending one, and no measured endpoint reads the query.
- In two cases, real tokens reach the volume without a refusal. The proxy treats a client release
  whose client ID the catalog does not list as another client, and its measurement shows the audit
  line's `other-client` (`agent-measurement.md`, "The measurement suite"). A provider that starts to
  read the client ID in another place is found only by repeating the probe in each login's
  measurement.
- OpenCode's two "(legacy)" ChatGPT logins send Codex's client ID, so the proxy brokers them as
  Codex's login. They work on Codex's placeholders: OpenCode reads the account from the tokens'
  claims and checks no signature in them (`packages/core/src/plugin/provider/openai.ts`,
  `extractAccountID`).
  - Not chosen: telling them apart by OpenCode's `opencode/` `User-Agent` (`openai.ts`, `headers`).
    "Sign in with ChatGPT" has a login of its own, a user who needs both clients can give each a
    volume, and a release that dropped the header would share Codex's login again.
  - Not chosen: refusing them. Users report that "Sign in with ChatGPT" fails on the Free plan
    (anomalyco/opencode #70594) and in a Business workspace that blocks the app (#60915).

Bodies:

- A read's response passes as it arrives, under a checked prefix too, unless the read carries the
  login's placeholder and an `issue` or a `check` line lists its path. `platform.claude.com` also
  serves Anthropic's documentation, whose pages can be longer than the limit for a token response:
  with `Accept-Encoding: identity` on 2026-11-24, `/docs/en/build-with-claude/files` was 1,064,757
  bytes.
- The proxy refuses every repeated field name, though some OAuth extensions allow a repeat, such as
  `resource` in a token request (RFC 8707, section 2.2). A repeat could let the proxy read one value
  and the provider or the client another. As a result, a client that repeats a name does not work,
  even one whose request the proxy would otherwise forward as another client's.
- Where the login's answer listed scopes, the proxy stores nothing of a refresh response without a
  scope field, though RFC 6749 lets a provider leave an unchanged scope out (section 5.1); it stores
  a response that lists fewer scopes. Each measured refresh response lists its scopes. If a provider
  starts to leave the field out, each refresh ends the login until the catalog is updated, and the
  user can launch with `no-broker` meanwhile.
- When the proxy stores nothing of a refresh response, the login ends if the provider no longer
  accepts the old refresh token: the next refresh fails, and the user logs in again.
- The check of fields named like a token, which nono's proxy makes too
  (`docs/cli/features/sandboxed-oauth-logins.mdx`, "token_endpoints"), fails closed for an error
  response, a new token field and a token endpoint that a release moves within a checked prefix. It
  fails open in these cases:
  - a token under a name that does not end in `token`;
  - a token response that a release moves out of a checked prefix at a host where the rules allow
    writes at the root, such as out of `/v1/oauth/` at `api.anthropic.com`. A refresh moved there
    still fails, since the refresh placeholder resolves only at a token endpoint, but a login's
    exchange moved there lets real tokens into the volume until the catalog lists the path.
- A provider can add a token field without a client release, which no release's measurement shows.
  Until the catalog declares the field, the proxy stores each refresh's tokens but the client gets a
  failure, and the proxy refuses each login. The user can launch with `no-broker` meanwhile.
- Codex and OpenCode treat the proxy's `502` for a withheld response as they treat a `403`: as a
  temporary failure, and neither drops its login. How Claude Code handles it has not been read: in
  its binary, only `invalid_grant` in a body marks a refresh token as no longer valid
  (`openai-evidence.md`, `anthropic-evidence.md`, "a failed token request").

The writes that answer with a new credential:

- `create_api_key` is refused whatever credential it carries: Claude Code's authorize request asks
  for the `org:create_api_key` scope beside the claude.ai scopes, so a subscription token may carry
  it.
- Codex's workspace switch is refused: its answer contains the real access token of another
  workspace. Another workspace is another account, so the user logs in to it.
- Codex's `POST /cloud/environment/<id>/connect` answers with `harness_key_authorization`, and the
  catalog does not refuse it: the user's own variables set its host and its bearer token, with no
  default, and it never carries the login (`openai-evidence.md`).
- At `api.openai.com`, the catalog leaves the other writes that OpenAI documents as answering with a
  key or a secret: the `/v1/organization/` ones accept only an admin API key, a ChatKit session's
  cancellation repeats the secret of the session that it ends, and a webhook's `signing_secret` lets
  its receiver check the sender (`openai-evidence.md`).
- Not chosen: a list of the writes at which a placeholder resolves, with every other write refused,
  for a login or for a preset credential. Such a list fails each time a release adds or moves an
  endpoint, and in every mode that no measurement covered: the image installs each client's latest
  release unmeasured (`agent-measurement.md`, "Rules"). It would also refuse a workspace's own
  programs, which may use a selected key at other paths.
- Not chosen: the canonical form of a path for every write under every scope, beyond a brokered
  login's hosts. A workspace's storage host may need a `;` or an empty segment in a write's path,
  which nothing measures.

## A brokered login's placeholders

Each login has one placeholder per token kind, and a refresh replaces the real tokens that they
represent, as OpenShell's "opaque, identity-stable handle" does (ai-openshell/openshell #2780):

- The client's credentials keep the placeholders that they have. Codex compares the whole
  `auth.json` before it refreshes, so unchanged placeholders with a new `last_refresh` read as a
  change (`codex-rs/login/src/auth/manager.rs`, `auths_equal_for_refresh`).
- A client that refreshes with a stale file still sends the one refresh placeholder, which resolves
  to the current real refresh token. If a refresh response is lost after the proxy stored the new
  tokens, the login still works.
- A refresh keeps the login's access and refresh placeholders in every launch on the volume, so no
  proxy loses the mapping of a placeholder still in use, as nono's proxies did (nolabs-ai/nono
  #2087). A login retires the earlier placeholders on purpose. Under OpenShell, a long-running
  process failed after a refresh, because its placeholder stood for the expired token
  (ai-openshell/openshell #2777).
- The store needs no expiry or cap for a login's own tokens: it holds one entry set per login.

The placeholder's form:

- The placeholder is random per volume, not a constant like Docker Sandboxes'
  `sk-ant-oat01-proxy-managed`, for the reason that `egress-proxy.md` ("Where the value goes")
  gives for a launch's random placeholder: a string written before the volume existed equals it
  only by chance.
- It keeps the client's prefix, such as `sk-ant-oat01-`: pi chooses its header by that prefix
  (nolabs-ai/nono #1486).
- Codex's access placeholder keeps the real token's header and claims, since Codex reads them: `exp`
  for its refresh before expiry, the account-user ID and the workspace check
  (`codex-rs/login/src/auth/manager.rs`, `proactive_refresh_reason`). With an opaque placeholder,
  Codex would get a 401 at each expiry and the workspace check would fail.
- An ID token's placeholder is built the same way, so its claims follow each refresh and the real
  signature never reaches the sandbox. Codex reads claims such as the plan type from it, without
  checking the signature (`codex-rs/login/src/token_data.rs`, `decode_jwt_payload`). `codex exec`
  0.169.0 and the TUI 0.171.0 completed turns with a replaced signature (`openai-evidence.md`).
  - The ID token's placeholder resolves nowhere. Codex sends the raw ID token in only two places:
    the exchange for an API key, which the catalog refuses, and its login's local success page,
    which never passes the proxy (`codex-rs/login/src/success_page.rs`).

Two exchanges are refused rather than brokered, since the catalog captures a token by its path and
field:

- Codex's exchange of the ID token for an API key answers in `access_token`, so the key would
  replace the real access token that the access placeholder represents. Codex completes its login
  without the key (`codex-rs/login/src/server.rs`, `obtain_api_key`).
- `claude setup-token`'s exchange would make its one-year token the volume's login, and
  `setup-token` would print the placeholder in its place.

## A brokered login in the store

The store's lock serializes refreshes across sandboxes, since neither Claude Code nor Codex does:

- Claude Code locks through the directory `$CLAUDE_CONFIG_DIR.lock` before it refreshes (nono's
  `docs/cli/clients/claude.mdx`). The image sets `CLAUDE_CONFIG_DIR` to `~/.claude`, so the lock is
  `~/.claude.lock`, in each container's own home.
- Codex reloads `auth.json` before it refreshes and saves with a compare-and-save, but holds no lock
  across the refresh request (`codex-rs/login/src/auth/manager.rs`, `refresh_token_with_reason`).
- nono's proxy loads its store once and writes its whole map without a lock, so concurrent sessions
  break each other (nolabs-ai/nono #2087, #2299).

The lock cannot make the provider's rotation and the store's write one step. If a proxy ends after
the provider answers and before the proxy stored the new tokens, the store keeps the old refresh
token, and the next refresh sends it.

- Codex's provider accepts an old refresh token "on the order of an hour", according to an OpenAI
  engineer (openai/codex #10332), so the login continues when the next refresh comes within that
  time.
- Claude Code's provider refused a subscription login's old refresh token 17 seconds after the
  refresh (`anthropic-evidence.md`), so that login ends, and the agent logs in again.
- Like OpenShell's gateway, which requires a new login after "an uncertain rotating-token exchange"
  (https://docs.nvidia.com/openshell/latest/how-it-works/providers/overview.md), the proxy retries
  no exchange whose outcome it does not know.

A revoke retires the login once the proxy has resolved its placeholder, whatever the provider
answers: claude 2.1.326 and codex 0.169.0 delete their local credentials when the revoke fails
(`anthropic-evidence.md`, `openai-evidence.md`), so the proxy drops the stored login too.

A change to the store applies to later requests and WebSocket handshakes. A WebSocket that opened
before the change stays open, since the proxy relays an upgraded stream without further decisions.

Not chosen for the store:

- A file under the state root, mounted as the leaf key is. On macOS and Windows its lock would
  cross the podman machine's file sharing, the state root is per workspace rather than per volume,
  and host backups can copy it.
- Only memory, in a store process per volume: every reboot would end every login.
- The host's keychain: each refresh would cross from the proxy container to the launcher on the
  host, and Linux has no keychain that every host offers (`TODO.md`, "The brokered login store off
  disk").
