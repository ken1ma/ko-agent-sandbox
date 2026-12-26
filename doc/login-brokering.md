# Brokered logins

This document tells a user what changes when the egress proxy brokers an agent's own login.
[login-brokering-internals.md](login-brokering-internals.md) says how the brokering works and why,
and SECURITY.md what it leaves open (`../SECURITY.md`, "Who holds a brokered value").

## The logins

A login is what logging in leaves: the tokens and the account they name. These documents say
"login" for the act too, and "log in" for the verb, as the clients' commands do:
`claude auth login`, `codex login`, `opencode auth login`. A sentence that names both calls what
the store keeps "the stored login".

An agent logs in inside the sandbox as usual, and the proxy keeps the login's real tokens in the
persistent volume's store, which the sandbox cannot read. The agent's credentials file holds
placeholders, which the proxy resolves at the login's API hosts and in the login's refresh request.
The login catalog, `ko-agent-egress-proxy/app/src/main/resources/defaults/login`, names each login:

- `claude`: Claude Code's subscription login and its Console login, and `ant auth login`, which
  share one login. The placeholder resolves at `api.anthropic.com`.
  - A login with one of them logs the others on the volume out, under another profile too: the
    store keeps the latest login alone. To stay logged in to two accounts, give each its own
    `--persistent-volume`.
- `codex`: Codex logged in with ChatGPT, and OpenCode's two logins marked "Codex … (legacy)",
  which share one login and log each other out on the volume. The placeholder resolves at
  `chatgpt.com`.
- `opencode`: OpenCode's "Sign in with ChatGPT". The placeholder resolves at `api.openai.com`. A
  second account logs the first one out, though OpenCode lists both.
  - Another application that logs in through OpenAI's "Sign in with ChatGPT" for open-source
    clients shares this login: on one volume, it and OpenCode log each other out. To use both,
    give each its own `--persistent-volume`.

## What you do differently

- Log in inside the session. When Claude Code reports `Failed to authenticate`, run `/login`: the
  proxy refuses the refresh of a login from before brokering, and of one that `--reset-login`
  dropped.
  - Claude Code does not show the proxy's refusal. The log has it, as a `deny` line for
    `POST /v1/oauth/token`.
  - Codex works on until its access token expires, within ten days of its last refresh. OpenCode
    fails at the refused refresh, within an hour of its last one. Log in again with
    `codex login --device-auth` or `opencode auth login openai`.
  - Where the login's API host is credential-locked, as when the launch declares the account, the
    proxy refuses the real token of a login from before brokering at once.
- For a Console account, choose "Sign in with your Console account". The proxy refuses the request
  of "Create an API key (legacy)", which would bring a real API key into the volume.
- Run `claude setup-token` outside the sandbox: the proxy refuses its exchange.
- Claude Code's Remote Control runs: the store keeps its environment and session tokens, and the
  sandbox gets placeholders. After a login, start Remote Control again: its tokens end with the
  login that they were issued under.
- The proxy refuses Claude Code's trusted-device enrollment and its request for an organization
  memory token, whose answers hold credentials that the proxy does not capture. Where the account
  requires trusted devices, Remote Control runs only under `no-broker`, which leaves real tokens in
  the volume. An organization's owner turns that requirement on, or the user of a Pro, Max or Ultra
  plan (https://code.claude.com/docs/en/remote-control, "Trusted Devices").
- Codex's remote control fails at its enrollment, and its switch to another ChatGPT workspace is
  refused, for the same reason. To use another workspace, log in again and choose it.
  - `no-broker` does not bring the remote control back: the `openai` preset grants no WebSocket at
    `chatgpt.com`, where Codex connects after the enrollment.
- Declare your account with `--egress-login=<login>=email=<email>` (below, "Declaring your
  account").
- `--egress-login=<login>=no-broker` turns brokering off for one login in one launch, such as when a
  client release fails under brokering.
  - Without brokering, the client's login and refresh pass with real tokens, which every session on
    the volume can read, and the proxy refuses none of the login's routes.
  - The placeholders of a login under brokering then authenticate nothing, so the agent logs in
    again. Turning brokering back on takes another login.
  - The option comes from the command line or the options file, never from a repository file. A
    command-line value replaces the file's for its login, and `--egress-login=` drops the file's.
- `--reset-login=<login>` drops the login from the store of the volume that a launch here would
  mount, `--persistent-volume`'s or the directory's own. `--reset-login=all` drops every login
  there. Both keep the volume's other state, and with it the real tokens that a client holds from
  before brokering or from a launch without it. Use them where the agent's logout sent no revoke
  request: the store keeps the login until the client logs in again. A running session's next
  request finds no login.
  - From a linked worktree whose launches share the main worktree's volume, run the action in the
    main worktree: in the linked one, it acts on that worktree's own volume.

## Declaring your account

A declaration names one of these labels, which the login catalog lists per login (its `declare`
lines):

| label | compares | logins |
| --- | --- | --- |
| `email=` | the address that the provider verified | `claude`, `codex`, `opencode` |
| `user=` | your user ID at the provider | `claude`, `codex` |
| `username=` (to be implemented) | your GitHub username, which can change | `copilot` |

- Put `--egress-login=<login>=email=<email>` in the [options file](../README.md#options-file), one
  line per login, with the address that you log in with. It then holds in every workspace and on
  every volume. The option never comes from a repository file.
  - For another account in one launch, give that launch's command line its own
    `--egress-login=<login>=email=<email>`, which replaces the file's. Add `--persistent-volume` to
    keep the two accounts logged in, each on its own volume.
- In a launch with the declaration, the proxy refuses:
  - a login to any other account, and under `email=` one whose address the provider did not
    verify. The client gets a `502` that names both accounts, and the store keeps the login it had;
  - the volume's login while it is another account's, such as after another launch on the volume
    logged in to that account. The client gets a `403` that names both accounts, until you log in to
    the declared one;
  - every other credential at the login's API hosts that are credential-locked (`egress-proxy.md`,
    "Preset credentials"), from the session's first request: a key that a process brings, a real
    token that a client holds from before brokering, and the placeholder of a stored login that a
    later one replaced. Log in again, or bind a key of your own with `--egress-cred`.
- The email address is compared exactly, letter case included. A mistyped one costs one relaunch:
  the refusal's body names the declared address and the login's. The log's `deny` line names
  neither.
- `--egress-login=<login>=user=<id>` declares the account by your user ID at the provider
  instead. Use it where your email address could pass to another person, or where an organization's
  identity provider vouches for it (`login-brokering-internals.md`, "Brokered agent logins").
  - Take the ID from the banner's line of the login, after you log in yourself. Check the email
    address beside it: on a volume where an attacker's account logged in, the line names that
    account.
  - Do not take the `account_id` of Codex's `~/.codex/auth.json`: it is the ChatGPT workspace's ID,
    and the proxy would refuse your login.
  - In a shell, quote the ID where it holds a character that the shell reads, such as `|`.
- The declared email address or ID is in the proxy container's environment, which `podman inspect`
  shows, and a refusal shows it to the session.

## What the launch checks and shows

- The launch refuses a ruleset that makes a host of a brokered login a tunnel, and names the tunnel
  and `--egress-login=<login>=no-broker`; the proxy refuses to start on the same ruleset.
  `--egress-effective` prints the same refusal.
- The launch refuses a proxy image whose login catalog differs from the launcher's: rebuild it with
  `--build`, or drop `--proxy-image`.
- The banner prints one `declared login:` line per declaration, with the login's credential-locked
  hosts. `--egress-effective` prints the same line. The agent instructions name those hosts.
- The banner names each login in the volume's store with its email address, its user ID where
  the login takes `user=`, and its names, as a proxy last reported them. For a declared login,
  it says whether the account is the declared one. For another, it says where no other credential is
  refused, and names the option that declares it. A client's active account can differ from the
  store's, such as after a login in a launch without brokering.
- The banner names each login that the launch does not broker, as it names the other options that
  weaken a boundary.

## What the proxy does with a login's requests

The catalog's comments cite each rule's evidence, and `login-brokering-internals.md`, "The checks of
a brokered login's traffic", gives the reasons.


- It reads a token or revoke request whole, at most 64 KiB, and decides on it before the provider
  hears: it refuses a grant that the catalog does not declare, a body it cannot read, a repeated
  field name, and a refresh that sends back a token other than the volume's placeholder.
- It reads the response to a write under the login's checked prefixes whole, at most 64 KiB, and
  stores a login's or a refresh's tokens before it forwards the response with placeholders.
- It answers a checked response that it does not forward with a `502`, whose body says why, and the
  log with a `deny` line (`egress-proxy.md`, "Audit what has been allowed or denied").
- It refuses the login's credential-creating routes whatever credential they carry. At
  `api.openai.com`, it refuses them with the `opencode` login's placeholder alone, so a user's own
  API key still gets a realtime or ChatKit key there.
- It keeps each token that Claude Code's Remote Control is issued, behind a placeholder of its own.
  It refuses the write that asks for one without the login's placeholder, and each request that
  asks for one with the placeholder beside another credential.
- It refuses a write at one of the login's hosts whose path is not in a rule path's canonical form
  (`egress-proxy.md`, "The rule file"), and at `api.anthropic.com` a read with the `claude` login's
  placeholder too.
- It marks the audit line: `login=<name>:<decision>` on a write to a token or revoke endpoint,
  `inject=login:<name>` where a placeholder of the login resolved, and a `token-echo` line where a
  response repeated a real token outside its field (SECURITY.md, "The audit line grammar").
