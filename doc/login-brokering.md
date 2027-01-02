# Brokered logins

This document tells a user what changes when the egress proxy brokers an agent's own login.
[login-brokering-internals.md](login-brokering-internals.md) explains how the brokering works and
why, and SECURITY.md states what it leaves open (`../SECURITY.md`, "Who holds a brokered value").

## The logins

A login is what logging in produces: the tokens and the account that they belong to. These documents
use "login" for the act too, and "log in" for the verb, as the clients' commands do:
`claude auth login`, `codex login`, `opencode auth login`. A sentence that mentions both uses "the
stored login" for what the store keeps.

An agent logs in inside the sandbox as usual, and the proxy keeps the login's real tokens in the
persistent volume's store, which the sandbox cannot read. The agent's credentials file holds
placeholders, which the proxy resolves at the login's API hosts and in the login's refresh request.
The login catalog, `ko-agent-egress-proxy/app/src/main/resources/defaults/login`, lists each login:

- `claude`: Claude Code's subscription login and its Console login, and `ant auth login`, which
  share one login. The placeholder resolves at `api.anthropic.com`.
  - Logging in with one of them logs the others on the volume out, under another profile too: the
    store keeps only the latest login. To stay logged in to two accounts, give each its own
    `--persistent-volume`.
- `codex`: Codex logged in with ChatGPT, and OpenCode's two logins marked "Codex … (legacy)",
  which share one login and log each other out on the volume. The placeholder resolves at
  `chatgpt.com`.
- `opencode`: OpenCode's "Sign in with ChatGPT". The placeholder resolves at `api.openai.com`.
  Logging in to a second account logs the first one out, though OpenCode lists both.
  - Another application that logs in through OpenAI's "Sign in with ChatGPT" for open-source
    clients shares this login: on one volume, it and OpenCode log each other out. To use both,
    give each its own `--persistent-volume`.

## What you do differently

- Log in inside the session. When Claude Code reports `Failed to authenticate`, run `/login`: the
  proxy refuses the refresh of a login from before brokering, and of one that `--reset-login`
  dropped.
  - Claude Code does not show the proxy's refusal. The log records it as a `deny` line for
    `POST /v1/oauth/token`.
  - For Codex, log in again with `codex login --device-auth`, and for OpenCode with
    `opencode auth login openai`. The proxy immediately refuses the real token of a login from
    before brokering.
- For a Console account, choose "Sign in with your Console account". The proxy refuses the request
  that "Create an API key (legacy)" sends, which would write a real API key into the volume.
- Run `claude setup-token` outside the sandbox: the proxy refuses its code exchange.
- Claude Code's Remote Control works: the store keeps its environment and session tokens, and the
  sandbox gets placeholders. After a login, start Remote Control again: the store drops its tokens
  together with the login that they were issued under.
- The proxy refuses Claude Code's trusted-device enrollment and its request for an organization
  memory token, whose answers contain credentials that the proxy does not capture. Where the account
  requires trusted devices, Remote Control works only under `no-broker`, which leaves real tokens in
  the volume. An organization's owner, or the user of a Pro, Max or Ultra plan, turns that
  requirement on (https://code.claude.com/docs/en/remote-control, "Trusted Devices").
- Codex's remote control fails at its enrollment, and its switch to another ChatGPT workspace is
  refused, for the same reason. To use another workspace, log in again and choose it.
  - Codex's remote control fails under `no-broker` too: the `openai` preset grants no WebSocket at
    `chatgpt.com`, where Codex connects after the enrollment.
- The proxy accepts a login only for an account that the launch allows (below, "Allowing your
  account"). To log in before you have allowed an account, launch once with `--accept-any-login`
  (below, "Logging in under `--accept-any-login`").
- The proxy refuses every key at the logins' API hosts except those that you select. For a key of
  your own, use `--egress-preset-cred` or `--egress-cred` (`egress-proxy.md`, "Preset credentials").
- `--egress-login <login>:no-broker` turns brokering off for one login in one launch, such as when a
  client release fails under brokering.
  - Without brokering, the proxy forwards the client's login and refresh with real tokens, which
    every session on the volume can read, and refuses none of the login's routes.
  - The proxy then refuses other credentials at the login's API host only if a preset credential or
    another brokered login uses that host.
  - The placeholders of a login under brokering then authenticate no request, so the agent logs in
    again. After you turn brokering back on, log in once more.
  - The option comes from the command line or the options file, never from a repository file. A
    command-line value replaces the file's for its login, and `--egress-login=` drops the file's.
- `--reset-login=<login>` drops the login from the store of the volume that a launch here would
  mount, `--persistent-volume`'s or the directory's own. `--reset-login=all` drops every login
  there. Both keep the volume's other state, including the real tokens that a client holds from
  before brokering or from a launch without it. Use them where the agent's logout sent no revoke
  request: the store keeps the login until the client logs in again. At a running session's next
  request, the proxy finds no login in the store.
  - From a linked worktree whose launches share the main worktree's volume, run the action in the
    main worktree: in the linked one, it acts on that worktree's own volume.

## Logging in under `--accept-any-login`

- Launch the client's login command from a terminal with `--accept-any-login`, such as
  `--accept-any-login claude auth login`, and log in ([README.md](../README.md#login) lists the
  commands). The session mounts no workspace, and starts in the home directory.
- The launch refuses when its rules allow no `POST` at the token endpoint of a login without an
  allowed account: a new login requires a token exchange, so rules that allow only its API hosts are
  not enough. Select the provider's preset, and drop a workspace `deny` line for the endpoint's
  host.
- The proxy accepts one login to any account, and keeps it in memory. Until you confirm the
  login, the proxy refuses every write that uses it, so a prompt to the model fails.
  - A login for which the launch allows an account is outside this limit: the proxy accepts it only
    for an allowed account and stores it at once, as in any launch.
- Once the session ends, the launcher shows the login's email address, and its user ID and
  organization where the provider returned them, and asks whether to keep the login.
  - On `y`, the proxy writes the login to the volume's store, and the launcher adds the login's
    `--egress-login` line to the options file.
    - Check that the address is yours: a process in the session can log in too.
    - Where the options file has a `user=` or a `no-broker` line for the login, or the launch
      skipped the file, the launcher leaves the file as it is and prints the line. Write it unless
      the file already allows the account, as by `user=`.
  - On `n`, or when you interrupt the launcher, the proxy discards the login, and the store keeps
    the earlier one. The client must log in again.
  - If the provider returned no verified email address, the proxy discards the login: the launcher
    allows an account only by its address. Where the login accepts `user=`, the launcher shows the
    user ID. If it is yours, allow it with `--egress-login <login>:user=<id>` and log in again.
  - If the launcher says that the login may not be stored, the store has either login. Log in again.
- For another login, launch with `--accept-any-login` again. The proxy refuses a second one in the
  same launch, also after the client logged the first one out. You can repeat a login that failed,
  such as with a mistyped code.
- An account that the options file allows needs no `--accept-any-login`: log in to it in any launch.
- To allow a further account of a login that has one, write its line yourself, or launch with
  `--egress-login= --accept-any-login`. The empty value drops every `--egress-login` line of the
  options file for that launch, the other logins' included.
- Such a launch reads only the options that `--help` lists under `--accept-any-login`. It ignores
  the options file's other options, such as `--run-on-host`, and refuses them on the command line.
- A running session on the same volume under the BPF backend refuses the launch: end it first.

## Allowing your account

`--egress-login` uses one of these labels. The login catalog's `account-label` lines list the labels
of each login:

| label | compares | logins |
| --- | --- | --- |
| `email=` | the address that the provider verified | `claude`, `codex`, `opencode` |
| `user=` | your user ID at the provider | `claude`, `codex` |
| `username=` (to be implemented) | your GitHub username, which can change | `copilot` |

- Put `--egress-login <login>:email=<email>` in the [options file](../README.md#options-file), one
  line per account, with the address that you log in with, or let `--accept-any-login` write it. The
  line then applies in every workspace and on every volume. The option never comes from a
  repository file.
  - With several lines for one login, the proxy accepts a login to any of the accounts. Each volume
    keeps only its latest login. Workspaces that share a volume, by `--persistent-volume` or as
    linked worktrees, therefore share it: after a login in one, the others can use the new
    account where their launch allows it, and the earlier login's placeholders stop working.
  - To limit one launch to one of the accounts, such as to keep a work project off a personal
    account, give its command line `--egress-login <login>:email=<email>`, which replaces the file's
    lines for that login.
  - To keep two accounts logged in for one workspace, give each its own `--persistent-volume`.
- Without an allowed account, the proxy refuses the login, and the placeholder of a login that the
  volume's store holds.
- In a launch that allows accounts, the proxy refuses:
  - a login to any other account, and under `email=` one whose address the provider did not
    verify. The client gets a `502` that shows that account and the allowed ones, and the store
    keeps the login it had;
  - the volume's login while its account is not an allowed one, such as after another launch on
    the volume, which allows other accounts, logged in to one of them. The client gets a
    `403` that shows the volume's account and the allowed ones, until you log in to an allowed one;
  - every other credential at the login's API hosts that are credential-locked (`egress-proxy.md`,
    "Preset credentials"), from the session's first request: a key that a process has from
    elsewhere, a real token that a client kept from before brokering, and the placeholder of a
    stored login that a later one replaced. Log in again, or bind a key of your own with
    `--egress-cred`.
- The email address is compared exactly, letter case included. After a typing mistake, correct the
  option and launch again: the refusal's body shows the allowed addresses and the login's. The
  log's `deny` line shows none.
- `--egress-login <login>:user=<id>` allows the account by your user ID at the provider
  instead. Use it where your email address could be reassigned to another person, or where an
  organization's identity provider confirms it (`login-brokering-internals.md`, "Brokered agent
  logins"). Remove the account's `email=` line then, since either line allows a login.
  - Copy the ID from the question that the launcher asks after an `--accept-any-login` session, or
    from the banner's line for a refused login. Check the email address beside it: on a volume where
    an attacker's account logged in, the banner shows that account.
  - Do not use the `account_id` of Codex's `~/.codex/auth.json`: it is the ChatGPT workspace's ID,
    and the proxy would refuse your login.
  - In a shell, quote the ID if it contains a character that the shell interprets, such as `|`.
- Each allowed email address or ID is in the proxy container's environment, which `podman inspect`
  shows, and a refusal shows it to the session.

## What the launch checks and shows

- The launch refuses a ruleset that makes a host of a brokered login a tunnel. The message shows the
  tunnel's host and `--egress-login <login>:no-broker`; the proxy refuses to start on the same
  ruleset. `--egress-effective` prints the same refusal.
- The launch refuses a proxy image whose login catalog differs from the launcher's: rebuild it with
  `--build`, or drop `--proxy-image`.
- The banner has a `logins:` block with one line per login for which the launch allows an account,
  or which the volume's store has, as a proxy last reported it. It has no line for any other login.
  - Where the session's rules allow none of the login's requests, the line of an allowed account
    says that the login is unused, and a stored login has no line. A login's requests are any
    request at its API hosts and a `POST` at its token or revoke endpoints. Rules that allow only
    the documentation of `platform.claude.com` allow no request of the Claude login.
  - The line shows the allowed accounts in the order that you gave them. It adds `(logged in)` to
    each one that matches the store's login, or `(logged in as <email>)` to a `user=` account whose
    email address the store has. An `email=` and a `user=` line can match the same login.
  - An account without the mark was not logged in at the last report, or the launcher has no report
    of the volume. The line of an unused login has no marks.
  - The heading or the line shows the options file where the accounts come from it.
  - A refused login's line starts with "refused", and shows the store's account with its user ID,
    where the login accepts `user=`, and its organization and project.
  - A client's active account can differ from the store's, such as after a login in a launch without
    brokering.
- For the login of the agent that the launch starts, the banner adds a warning where the agent's
  requests will fail, and says what to do. The agent reads the placeholders in its own credentials
  file, and starts as if logged in. A launch that selects a credential at the login's API host
  prints no warning, since the agent works with that credential.
- For each login with an allowed account, `--egress-effective` prints a `credential-locked:` line
  per credential-locked host, or one `no credential-locked host` line, with the login's allowed
  accounts. If the rules let a client use brokered logins that have no allowed account, one more
  line lists them. The agent instructions list the credential-locked hosts.
- The banner lists each login that the launch does not broker, as it lists the other options that
  weaken a boundary.

## What the proxy does with a login's requests

The catalog's comments cite each rule's evidence, and `login-brokering-internals.md`, "The checks of
a brokered login's traffic", gives the reasons.

- It reads the whole token or revoke request, at most 64 KiB, and decides on it before sending
  anything to the provider: it refuses a grant that the catalog does not declare, a body it cannot
  read, a repeated field name, and a refresh that sends back a token other than the volume's
  placeholder.
- It reads the whole response to a write under the login's checked prefixes, at most 64 KiB, and
  stores a login's or a refresh's tokens before it forwards the response with placeholders.
- In place of a checked response that it does not forward, it returns a `502` whose body says why,
  and writes a `deny` line to the log (`egress-proxy.md`, "Audit what has been allowed or denied").
- It refuses a request to one of the login's credential-creating routes whatever credential the
  request carries. At `api.openai.com`, it refuses such a request only with the `opencode` login's
  placeholder, so an API key that the launch binds still gets a realtime or ChatKit key there.
- It stores each token that the provider issues to Claude Code's Remote Control, and gives the
  client a separate placeholder for each. It refuses the write that asks for such a token without
  the login's placeholder, and each request that asks for one with both the placeholder and another
  credential.
- It refuses a write at one of the login's hosts whose path is not in a rule path's canonical form
  (`egress-proxy.md`, "The rule file"), and at `api.anthropic.com` a read with the `claude` login's
  placeholder too.
- It marks the audit line: `login=<name>:<decision>` on a write to a token or revoke endpoint,
  `inject=login:<name>` where a placeholder of the login resolved, and a `token-echo` line where a
  response repeated a real token outside its field (SECURITY.md, "The audit line grammar").
