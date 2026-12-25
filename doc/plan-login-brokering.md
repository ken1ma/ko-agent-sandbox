# Plan: brokering the agents' own logins

The proxy brokers the logins of Claude Code, Codex and OpenCode. `login-brokering.md` says what a
user does, `login-brokering-internals.md` says how and why, and the login catalog, `defaults/login`,
cites each rule's evidence. This plan holds what is still open: the questions below, which launch
accepts a login, the other agents' logins, and the checks that no test makes yet.

## Open questions

- What Claude Code's Remote Control leaves open (`login-brokering-internals.md`, "Brokered agent
  logins"):
  - What the server answers to a session token past its `exp`. A 14-hour run renewed each token
    before its end, and does not show it (`anthropic-evidence.md`, "Remote Control beyond its
    session tokens' 13 hours").
    - When no work item brings a new token, `claude remote-control` asks again after 30 minutes
      ("when Remote Control renews its tokens"), or at the next environment heartbeat, every 3
      minutes, if the server answers that heartbeat 401 or 403. Its worker went on with an earlier
      token after a new work item, so it may hold an expired one (`anthropic-evidence.md`, "Remote
      Control's errors against a synthetic server").
    - Under `/remote-control`, a 401 to the worker's event stream makes Claude Code bridge again,
      and the catalog captures that answer's token; after a 403 it keeps the same token (the same
      section).
    - A new token in the server's answer to an expired token would reach the sandbox at an
      unchecked path, and at a checked path under a name that the check does not match
      (`login-brokering-internals.md`, "Brokered agent logins").
    - A run of `claude remote-control` past 13 hours, under the recording proxy, shows the answer
      when the workspace's rule file refuses `POST /v1/environments/<env>/bridge/reconnect` and
      nothing else. The recording proxy logs each answer's status and the shapes of its fields
      ("Measuring a login").
      - A `deny` line takes a whole host (`egress-proxy.md`, "The rule file"). So the file denies
        `POST` at `api.anthropic.com`, then allows it under `/v1/environments/<env>/work/` and
        every other prefix that the measurement report lists (`anthropic-evidence.md`, "The lines
        that MeasurementReport accepts").
      - `<env>` comes from an earlier launch's log: a second `claude remote-control` sent the
        first one's environment ID (`anthropic-evidence.md`, "account IDs and Remote Control"),
        and the 14-hour run's registrations named one. A launch that registers another ID is
        refused at its first write under that ID, and the next launch takes the new ID.
      - The answer is the recorded status of each request that carried that session token after
        its `exp`, told apart by the token's salted hash. A heartbeat after the `exp` can carry a
        newer token: after a new work item, the environment's heartbeats sent the new session
        token while the worker went on with the earlier one (`anthropic-evidence.md`, "Remote
        Control's errors against a synthetic server").
      - The environment's heartbeats and the worker's requests are separate observations, and each
        needs its own request with the expired token. Refused reconnects at every heartbeat, one
        each 3 minutes, agree with a 401 or 403 to the environment's heartbeat alone.
      - A new token in an answer under a name that the proxy does not take for a token passes the
        proxy unseen. The recording proxy shows one in an answer that it records whole, such as
        the environment heartbeat's, and not in the worker's, whose fields it filters by name.
      - `/remote-control` renews at `/v1/code/sessions/<id>/bridge`, under a new ID per session,
        so no rule file can refuse its renewal alone.
  - Whether `x-ccr-ticket-session`, which the server issues and the sandbox reads, authorizes
    anything without the session token.
- What the trusted-device enrollment, `POST /api/auth/trusted_devices`, answers. The run needs an
  account that requires trusted devices, which the user of a Pro, Max or Ultra plan can turn on.
  Until it is measured, the catalog refuses the enrollment.
- Whether `/v1/code/local/memory/local/enroll`, which the claude 2.1.353 binary names, answers with
  a credential (`anthropic-evidence.md`, "Read in the claude 2.1.337 binary"). The catalog does not
  refuse it. No source read so far shows its answer; a recording proxy at the enrollment would.
- What a user ID tells apart (`login-brokering-internals.md`, "Brokered agent logins").
  - Codex's source keeps `chatgpt_user_id` across workspace changes, but the catalog's `user`
    reads `sub`, which differs from it (`openai-evidence.md`, "the user's identifiers"). `sub`
    stays: OpenID Connect makes `iss` and `sub` "the only guaranteed unique identifier for a given
    End-User" (Core 1.0, section 5.7), and OpenAI's guide says to "Use its validated `sub` as the
    account identity" (`openai-evidence.md`, "Sign in with ChatGPT for open-source clients"). If
    `sub` differs between workspaces, `user=` refuses the other one, which fails closed.
  - Whether a Claude Enterprise member that SCIM recreates after an email change gets a new
    `account.uuid` (`anthropic-evidence.md`, "a member's email change"). With a new one, `user=`
    refuses the user's own sign-in after the change.
  - Whether one person's ID is the same in two workspaces, of ChatGPT or of one Anthropic
    organization, which needs an account with two. The measured sign-ins used one Console
    workspace, and did not compare ChatGPT's.
    With one ID, `user=` accepts both workspaces, as `email=` does; with two, it refuses the
    sign-in to the other workspace, and the refusal names both IDs.
  - In Codex's tokens, `chatgpt_account_id` names the "Organization/workspace", and
    `chatgpt_user_id` the "ChatGPT user" (`codex-rs/login/src/token_data.rs`). OpenAI's guide
    for open-source clients says "Email and `sub` are not workspace identifiers; retain the issued
    client ID with the verified identity"
    (https://developers.openai.com/siwc/token-sharing-open-source/sign-in.md). So neither label
    declares a workspace.
  - One email address can hold a Claude account and a Console account, and "These two accounts will
    operate independently"
    (https://support.claude.com/en/articles/8987223-can-i-have-a-claude-account-and-a-console-account).
    One person's `account.uuid` was nevertheless the same in both sign-ins and in `ant`'s, and so
    was the address, while the organizations differed (`anthropic-evidence.md`, "account IDs and
    Remote Control"). So neither the address nor this ID tells the two accounts apart.
- Whether Google answers agy's code exchange with an ID token (`google-evidence.md`, "the
  sign-in's tokens against a synthetic server"). With one, the entry reads the account from the ID
  token; without, from `/oauth2/v2/userinfo`. A sign-in through a recording proxy shows it, and
  also which scopes and which user each answer names, a refresh's included, which decides whether
  the proxy stores agy's refreshes ("The other agents' logins"). The recording proxy records no
  Google host yet.
- What accepts the ID token of OpenCode's "Sign in with ChatGPT", which the sandbox sees real
  (`openai-evidence.md`; the catalog's `pass` line).
  - A sign-in accepts it as `id_token_hint`: "The hint may be expired; it identifies the account,
    not a valid authenticated session" (OpenAI's guide above). That use signs nobody in.
  - It authorizes no inference: "A valid ID token alone does not authorize ChatGPT plan usage",
    which needs the `chatgpt.tokens.use.direct` scope (`openai-evidence.md`, "Sign in with ChatGPT
    for open-source clients").
  - Open: whether `auth.openai.com` exchanges it for another credential, as Codex's ID token is
    exchanged for an API key. The discovery document lists only `authorization_code` and
    `refresh_token` among its grant types, and Codex's exchange uses neither, so the list does not
    settle it. A token exchange with an invalid token answered 500, which does not either
    (`openai-evidence.md`).
- Which other hosts Claude Code sends its OAuth token to.
  - `mcp-proxy.anthropic.com` receives it for claude.ai's connectors (`anthropic-evidence.md`,
    "Read in the claude 2.1.330 binary"). The defaults refuse that host, so a workspace that
    allows it loses those connectors under brokering until the entry names the host. egzo
    substitutes its placeholder there: without it, Anthropic refused the placeholder at the
    connectors with `CLAUDEAI_BEARER_REJECTED` (egzo-ai/egzo #86).
  - A connector's download sends `x-download-token`, which reaches the sandbox real in a tool
    call's answer, beside the OAuth token (the same section). Whether it authorizes a download
    alone, and how long it lasts, is open: Claude's documentation of connector downloads does not
    name it (https://claude.com/docs/connectors/building/files, "Return a file from a tool").
  - Claude Code's HTTP client attaches the token only at `api.anthropic.com`,
    `mcp-proxy.anthropic.com`, the unused `claude-ai` name and a cloud session's address (the same
    section). Which requests built outside that client carry the token beyond
    `api.anthropic.com` is open; no measured mode sent a request to `claude.ai`
    (`anthropic-evidence.md`), nor did the runs against a synthetic server ("Remote Control's
    errors against a synthetic server").
- Whether anyone can get an address verified at a provider without controlling its mailbox or an
  identity provider that the address's domain authorizes, on which `email=` rests
  (`login-brokering-internals.md`, "Brokered agent logins"). A provider that gives an address to
  another account, as OpenAI does 30 days after a deletion, is a documented limit of `email=`, not
  a failure of this rule. The help centers settle part:
  - Claude: "It's not possible to change the email address associated with your Claude account at
    this time"
    (https://support.claude.com/en/articles/8452276-how-do-i-change-the-email-address-associated-with-my-account).
    A sign-in with an address sends "an email with the subject line 'Secure link to log in to
    Claude.ai' and a login link", and the other ways are Google and Apple
    (https://support.claude.com/en/articles/13189465-log-in-to-your-claude-account). The Console
    sends such a link too
    (https://support.claude.com/en/articles/13371040-logging-in-to-your-console-account).
    - An organization can set up single sign-on for both, for accounts in a domain that it verified:
      "Domain verification proves that you own your company's domain"
      (https://support.claude.com/en/articles/13132885-set-up-single-sign-on-sso). Open: whether
      Claude refuses an address outside the verified domains that the identity provider names. The
      page does not say. If it does not refuse one, an attacker's organization could sign in under
      the declared address, and `user=` is what refuses that sign-in.
  - OpenAI: a user who changes the address must reach the current and the new inbox, the new
    address "must not already belong to another OpenAI account", and the previous one "stays
    reserved for your account"
    (https://help.openai.com/en/articles/4936827-how-to-change-your-email-address). The same page
    has a Business, Enterprise or Edu workspace's administrator change a member's address in Admin
    Console. Open: whether that change reserves the previous address too. The page says that the
    previous one stays reserved "When you change your email yourself". A deleted account's address
    takes a new account after 30 days (`openai-evidence.md`, "accounts and addresses"). Codex and
    OpenCode record an address only where `email_verified` is true.
  - Google: a Gmail address goes to no other account, after a change of address or the account's
    deletion too (`google-evidence.md`, "the account's identifiers"). An address "set up through
    your work, school, or other group" changes only through its administrator, and Google promises
    nothing about its next owner. Such an address stays on one account only while its administrator
    or its mailbox's owner gives it to nobody else. For an address outside Gmail and Workspace,
    Google warns that `email_verified` can stay true after the mailbox passed to another owner
    (https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). So agy's
    `email=` takes a Gmail address and a Workspace address, but not a third-party address ("The
    other agents' logins").

## Which launch accepts a login

A launch that declares no account accepts a login to any account, and a process in its session can
then send the workspace's files to an attacker's account (SECURITY.md, "Not defended"). A host is
credential-locked only where the launch selects a preset entry or declares a login, and a binding
alone locks nothing (`CredentialLock.locks`), so an attacker's key passes elsewhere. This section
uses "login" for the act as well, and "log in" as the verb; "Using one word for a login" below
renames the rest.

Each brokered login is in one of four states in a launch:

- Declared by `email=` or `user=`, the client can log in only to the declared account, in any
  launch, and the launch starts whatever the store holds: a login to the declared account in the
  session is the user's own. To change accounts, the user changes the declaration, in the options
  file or on the command line, and logs in.
- Undeclared under `--login-any`, the client can log in to any account. The launch mounts no
  workspace, and the launcher stays resident to ask `Y/n`, as a launch on Windows does: on macOS
  and Linux it otherwise execs podman, and the reaper removes the proxy, with the held login, once
  the sandbox stops (`design.md`, "reaper").
  - The proxy holds the first login and stores nothing yet; it refuses another login in that
    launch, so nothing replaces what the user completed. Until the user confirms it, the proxy
    refuses its placeholders in every write at the login's API hosts: code that the volume holds
    runs in the session, and the volume holds workspace content, such as Claude Code's transcripts
    under `~/.claude/projects`.
  - After the session, the launcher prints the declaration that the held login would get and
    asks `Y/n`. The store leaves out an address that the provider marks unverified
    (`defaults/login`, `email`).
    - A login with a verified address gets `email=<address>`. Copilot's, which the plan gives no
      `email=`, would get `user=<id>` whatever address `GET /user` names, with its username printed
      beside the ID ("The other agents' logins").
    - The launcher checks the declaration with the parser that reads it (`LoginSelection`,
      `parseValue`) before it asks. Any other held login, such as Codex's with an unverified
      address or one whose address the parser refuses, is discarded, and the launcher says why:
      an ID alone shows the user nothing to recognize.
    - On `y` the proxy stores the login, and the launcher appends the declaration to the options
      file. It takes the file's lock (`FileHelper.withFileLock`), reads the file again, writes the
      value quoted with the file's escapes, so that it parses back unchanged (`OptionsFile`,
      `quoted`), and replaces the file in one move (`FileHelper`, `ATOMIC_MOVE`).
    - Where the file, read again, names a setting for that login, which `--egress-login=` on the
      command line dropped, the launcher prints the line for the user to replace by hand: the file
      refuses a login named twice. It prints the line under `--no-options-file`, and when the
      write fails after the store took the login.
    - On `n` the proxy discards the held login, as it does after an interruption before the
      answer, and the store keeps the earlier login. The client then holds placeholders that
      authenticate nothing, so it logs in again.
  - Open: whether a client's login needs a write at its API host before it completes, which
    `--login-any` would then refuse. The measurements in the evidence files show each client's
    requests after its login.
- Under `no-broker`, the login works as it does today.
- Without any of these options, the proxy refuses logging in and the login's placeholders, a
  stored login's included, and the refusal names `--login-any`. An existing user's stored login
  thus works again after one login under `--login-any` and its `y`.

In every launch, the proxy credential-locks each brokered login's API hosts, whatever the launch
selects: the `host` lines of `defaults/login`, `api.anthropic.com`, `chatgpt.com` and
`api.openai.com`.

- The brokered logins add their API hosts to the hosts that `CredentialLock.locks` locks for the
  selected preset entries and the declared logins. `no-broker` removes only that login's
  addition, since its client sends real tokens there: a host that a selected entry or another
  login locks stays locked, as `ANTHROPIC_API_KEY@anthropic` keeps `api.anthropic.com` locked
  beside `claude=no-broker`.
- No other option lifts the lock: a user's own key goes in through `--egress-cred` or
  `--egress-preset-cred`.
- The locked set grows with each login that the proxy brokers ("The other agents' logins").
- Not chosen: locking every credential-locked host of the presets now. Copilot CLI sends the token
  of its own login to the plan host that `/copilot_internal/user` names (`github-evidence.md`,
  "the token against a synthetic server"). The `github` preset grants writes at the four plan
  hosts, which makes them credential-locked hosts of the `COPILOT_GITHUB_TOKEN` entry
  (`defaults/preset/github`, `defaults/credential`), so they would refuse that token until
  Copilot's login is brokered.

The commit that does this rewrites README's "Put your account in the options file": a user logs in
once under `--login-any`, answers `y`, and launches as usual afterwards. It also rewrites
`login-brokering.md`, `login-brokering-internals.md` and SECURITY.md, "Not defended".

### Using one word for a login

"Login" names the act as well as what the store keeps, and "log in" is the verb. The clients'
commands use `login`: `claude auth login`, `ant auth login`, `codex login`, `opencode auth login`,
`copilot login`, `agy login` and `kiro-cli login`. The rename replaces "sign-in" and "sign in" in
the documents, about 530 occurrences in 24 Markdown files, in the code's `SignIn` and `signIn`
names, and in the credential catalog's `sign-in` lines, as a commit of its own. A sentence that
names the act and the stored login together names the second "the stored login".

## Measuring a login

A login is brokered after a measurement of its sign-in, refresh and sign-out, each sign-out with
its revoke request succeeding and failing, with its hosts inspected
(`plan-credential-measurement.md` has the runs). The measurement records:

- the endpoints, the headers at the API hosts, and the account that each sign-in names;
- where each token endpoint reads the client ID: the body, a `Basic` header or the query;
- which other spellings of each catalog path each host that takes writes at its root routes;
- whether the client accepts each placeholder.

How to run it:

- The log shows no body. A recording proxy, built for the measurement, records the names and types
  of the fields and token claims in each request and response, and each request's `client_id`, but
  no token or identifier's value. It hashes each body field's and credential header's value with a
  salt per session, and prints few values, such as scopes and lifetimes.
- The `allow` lines of every proxy hold the request paths with their environment, session and
  organization IDs, so treat such a log as private.
- Before a run on a real account, check by reading that the run can answer each question that it
  is for: that the client sends the request in question, and that the log or the recording proxy
  records the answer. The audit log records no response status (SECURITY.md, "The audit line
  grammar"), and a client that renews early sends no expired token.
- Record the result in the preset's evidence file.

What the result decides:

- A login whose email address no response holds, or whose provider's evidence does not show that
  only the mailbox's controller or an identity provider that its domain authorizes can get the
  address verified, cannot be declared by `email=`.
- A login whose sign-ins are not shown to name one user ID cannot be declared by `user=`.

## The other agents' logins

Broker the other agents' logins, each after a measurement ("Measuring a login"), in this order. A
forge token rates above a model token (`design.md`, "Credential brokering at the egress proxy"):
- Copilot CLI's `copilot login`, whose OAuth token has the `repo` scope and is kept in
  plaintext under `~/.copilot` (SECURITY.md, "The web reached through the model provider").
  - The commit that brokers it rewrites `design.md`, "Credential brokering at the egress proxy",
    where "Left out" lists this login.
  - The device sign-in polls `github.com` `/login/oauth/access_token`. The token goes to
    `api.github.com` and to the plan host that `/copilot_internal/user` names in
    `endpoints.api` (`github-evidence.md`, "the token against a synthetic server"). Which host
    GitHub names to a business or an enterprise account is unmeasured.
  - The `github` preset grants `GET` `api.github.com` `/copilot_internal/v2/token` as a read,
    and its response carries a Copilot token. A read's response passes as it arrives, so the
    entry refuses or brokers that exchange before this login is brokered. No run of copilot
    1.0.129 sent it, also against a synthetic server (the same section).
  - copilot 1.0.129's sign-in was answered a `gho_` token with no lifetime and no refresh
    token, and Copilot accepted a placeholder of its format (`github-evidence.md`, "the
    sign-in's bodies"). `GET /user` names the account by `login` and `id` ("tokens and
    accounts").
  - The sign-in's answer names no account. `/copilot_internal/user` names it in the answer to a
    request with the login's placeholder, and another account in the answer for another
    credential, such as a signed-in `gh`'s ("the token against a synthetic server").
  - Copilot keeps only `access_token` from an answer that also holds a refresh token, and sends
    no refresh ("the token against a synthetic server"). The proxy refuses a sign-in answer
    whose `refresh_token` the entry does not declare (`defaults/login`, `prefix`).
  - The entry needs two changes to the proxy:
    - The catalog requires a refresh token of every login with a token endpoint, and a sign-in
      stores nothing without one (`LoginCatalog.scala`, `LoginExchange.scala`, `signedIn`).
      Copilot's answer holds an access token alone.
    - A device poll's error answer, such as `authorization_pending` or `slow_down`, is a `200`
      (`github-evidence.md`, "the sign-in's bodies", "identity checks and device-flow errors"),
      and the proxy takes
      every `2xx` sign-in answer for a token answer. An answer with `error` and no credential
      field must pass and leave the login as it is. One with `error` beside a credential field is
      refused, as an error status with a token field is (`LoginExchange.response`).
  - A declared launch checks the account before it stores a sign-in, from the token answer
    (`LoginExchange.scala`), and Copilot's names none. So the proxy itself sends `GET /user` with
    the new token before it stores the login, as GitHub advises: "Every time you receive an access
    token, you should use the token to revalidate the user's identity" (`github-evidence.md`,
    "identity checks and device-flow errors").
    - The login is stored only after `/user` answers. A failed or timed-out `GET /user`, or one
      that names another account than the launch declares, stores nothing, and the earlier login
      stays.
    - Not chosen: Copilot's next `/copilot_internal/user`, which would leave an unchecked login
      stored until then.
    - The proxy sends no other request of its own under a login's token. `GET /user` is a read,
      and the only check of the account before the login is stored.
    - Open: whether the ruleset governs this request of the proxy's own, which no rule of the
      `github` preset grants (`defaults/preset/github`) and a workspace's rule can deny, and which
      audit line records it.
  - The entry declares by `user=` and a new `username=`, which the catalog lacks: Copilot names the
    account by its numeric `id` and by `login`, the user's handle (`github-evidence.md`, "tokens and
    accounts").
    - The catalog gains a `username` account field and a `username=` label, as `user` and `user=`
      are defined (`defaults/login`, the `account` and `declare` lines).
    - An `account` line reads a token answer alone, at its body or at a JWT's claims, and Copilot's
      token answer names no account. The catalog needs a locator for the answer to the proxy's own
      `GET /user`, which names `login` and `id`.
    - `username=` needs a warning where `--egress-login` is documented: after a username change,
      "your old username becomes available for anyone else to claim", while the `id` "will never
      change for the user" (the same section). So `user=` is the declaration to recommend.
  - A signed-in `gh`'s token goes to `/copilot_internal/user` beside Copilot's own. Answered
    `403` there, Copilot went on with its own token ("the token against a synthetic server").
    A declared launch refuses `gh`'s token there only where a workspace rule grants a write at
    `api.github.com`, which locks the host (`design.md`, "Refusing another credential at a
    credential-locked host").
  - A TUI turn sends `POST /cmc_internal/api/agents/sessions` to `api.github.com`, which no
    default rule grants. Answered `403`, the turn completed (the same section).
  - A second account's sign-in keeps the first account's token in `config.json`, but replaces
    the volume's login, which retires the first account's placeholder
    (`login-brokering-internals.md`, "Brokered agent logins").
  - `/logout` fails in the sandbox before any request, and leaves the token even in plaintext
    (`github-evidence.md`), so `--reset-login` is this login's sign-out.
- agy's Google sign-in, which exchanges its code and refreshes at `oauth2.googleapis.com`
  `/token` and keeps the token in `~/.gemini/antigravity-cli/antigravity-oauth-token-unified`
  (`google-evidence.md`).
  - Other Google clients in a session, such as gcloud, exchange their tokens at the same
    endpoint, so the entry's client IDs tell agy's requests apart. agy's sign-out sent no
    request.
  - agy 1.6.1 signs in under two client IDs, by default with the one scope `flexible-api`
    (`google-evidence.md`, "the sign-in's clients and scopes"). Each refresh asks for the
    earlier refresh's scopes but `openid`, and agy sent no token again once a later one dropped
    a scope of it ("the sign-in's tokens against a synthetic server"). So one access
    placeholder that resolves to the newest token serves the measured sign-in, though agy sent
    the second refresh's token after the third refresh's arrived, if Google accepts the newer
    token for the earlier one's requests.
  - The proxy stores a refresh only when its answer names the user that the sign-in named
    (`LoginExchange.response`). The refreshes after the first ask for no `openid`, and Google may
    answer a refresh without an ID token (`google-evidence.md`, "the account's identifiers"). If
    the sign-in names the user by its ID token and a refresh's answer names none, the proxy stores
    no refresh. Open: what each refresh's answer names.
  - The refreshes ask for `cloud-platform`, `aicode` and other scopes beside the one scope of
    the authorization URL, `flexible-api`, and the proxy stores a refresh only with scopes
    within the sign-in's (the same method). Open: whether the code exchange's answer names them
    (Open questions).
  - The entry takes `user=` if the code exchange answers an ID token: Google never
    reuses or changes a `sub` (`google-evidence.md`, "the account's identifiers").
  - It takes `email=` for the addresses that Google "hosts and is authoritative for": a Gmail
    address, and a Workspace address, whose ID token has `email_verified` true and `hd` set
    (`google-evidence.md`, "the addresses that Google is authoritative for"). The store records no
    other address, so the catalog needs an `hd` condition beside `email-verified`.
    - For a third-party address, "ownership of the third party email account may have since
      changed" while `email_verified` stays true, so an account can hold it verified without its
      mailbox, which the rule for `email=` ("Measuring a login") excludes.
    - A Workspace address's administrator can give it to another account. That is a documented
      limit of `email=`, as it is at OpenAI.
- kiro-cli's sign-ins (`aws-evidence.md`). A GitHub or Google sign-in refreshes at
  `/refreshToken` and signs out at `/logout`; Builder ID and Identity Center refresh at AWS's
  `/token`, and an external identity provider at its own token endpoint; these send no
  sign-out request.
  - A refresh forced 50 minutes early was answered 401, and kiro-cli deleted the token.
  - The device sign-in of each of the five kinds is measured against a synthetic server
    (`aws-evidence.md`, "the sign-ins against a synthetic server"); the browser sign-in is not.
    Open: what Kiro and AWS answer, among them whether `GetUsageLimits` with
    `isEmailRequired` `false`, as each sign-in sends it, names the user.

## Verification

No test covers these checks yet.

- Two launches sharing one volume both keep working through a sign-in and a refresh in either, in
  both orders. After one proxy is killed between a test provider's refresh answer and the store's
  write, the next refresh sends the old refresh token once: the login continues where the test
  provider accepts it, and ends with a refused refresh where it does not.
- Two launches that sign in at once to different accounts leave one login whole in the store, the
  later write's. Where the other sign-in's client saves its credentials last, its requests fail,
  and the next sign-in works.
- A keyless Console sign-in on a volume that holds Claude Code's subscription login replaces it.
- A revoke while a refresh holds the lock leaves no login afterwards. A refresh exchange that its
  time bound ends is not retried.
- After `--reset-login` while a proxy on the volume runs, that proxy's next request finds the
  login's placeholders authenticating nothing, and the action leaves no container behind.
- With `--persistent-volume=<name>` in the options file, `--reset-login` drops the login of that
  volume, and `--no-options-file` makes it act on the directory's own volume.
- Two concurrent first launches on one name share a volume and its store. A launch whose proxy
  starts while another proxy's refresh holds the store's lock reports ready once the refresh ends,
  within the refresh's bound.
- `--reset` during a delayed refresh exchange removes the proxy (`podman rm --force`) and the
  volume with its store.
- A proxy killed at each point of a store write leaves the old state or the new one, whole.
- Codex's device poll answers leave the store unchanged.
- `create_api_key` is refused at the volume's placeholder and at any other credential. A keyless
  Console sign-in survives the next launch.
- Remote Control's session bridge, `/v1/code/sessions/<id>/bridge`, is refused without the login's
  placeholder, and with the placeholder beside another credential, in either order.
- An `ant auth login` replaces the volume's Claude Code login, as a Console sign-in does; Claude
  Code then uses that profile, and a refresh by either client changes only that login's store
  entries.
- A write at a brokered login's host whose path holds a backslash or a character outside printable
  ASCII is refused before it is forwarded. So is a path outside the canonical form under a checked
  prefix off the endpoint, and at a refused route: `//api/oauth/claude_cli/create_api_key` at
  `api.anthropic.com`.
- A refused revoke request reaches the client as a `403`. A checked response withheld for its size
  or its content coding logs a `deny` line with the request's `id=`.
- A `/v1/messages` stream at `api.anthropic.com`, a documentation page of 1 MiB at
  `platform.claude.com` and a read under `/v1/oauth/` pass as they arrive. Under the presets alone,
  the ruleset refuses a write outside the checked prefixes at `platform.claude.com` and
  `auth.openai.com`, and `/docs/mcp/register`. Where a workspace's rule grants such a write, a token
  response there passes unchecked.
- After a refresh response that is refused for an undeclared token field, the next request under
  the same placeholders reaches the provider with the new access token.
- On one volume, Codex and OpenCode's "Sign in with ChatGPT" each complete a turn and refresh,
  whichever signs in last. A launch that gives `no-broker` for `opencode` still refuses to start on
  a tunnel to `auth.openai.com`.
- OpenCode's legacy device code sign-in completes a turn and refreshes on Codex's placeholders. On
  one volume it signs Codex out, and a later Codex sign-in signs it out.
- Of two running launches that declare different addresses, each refuses the placeholder while the
  store's login names the other's address.
- A running session's refusal does not change when another launch on the volume selects a preset
  credential.
- A launch that declares a login and binds a credential-locked host with `--egress-cred` starts,
  and the binding's placeholder passes there as the login's does; a foreign token is refused.
- No workspace file declares a login or gives `no-broker`.
- `--egress-effective` prints the `declared login:` line that the banner prints.
- After a sign-in whose proxy died before reporting it, the next launch's banner names the new
  address where that launch's proxy reported before the banner printed, and the old one where it
  had not; the launch after names the new one in both orders.
- After `--reset-login`, a running launch that declares the login still passes the placeholder of
  a preset entry that it selected at the login's API host.
- Under `no-broker`, the login's checked prefixes' responses pass unchecked, its
  credential-creating routes pass, and its placeholders reach the provider as sent. Another
  login's brokering in the same launch is unchanged. The banner says that a client signed in under
  brokering must sign in again.
- After a sign-in in a linked worktree that shares the main worktree's volume, `--reset` in the
  main worktree, and a launch of the linked worktree, the banner names no login of the removed
  volume; nor does a launch after an interrupted `--reset-all`.
- Two running launches on one volume, one with `no-broker` for a login and one without: a sign-in
  in the first writes real tokens, the second's refresh of them is refused and names a sign-in,
  and after that sign-in the first's requests carry placeholders that resolve nothing there.
  Until the second's sign-in, the store keeps the brokered login that predates the first, which
  that sign-in then replaces. Where the `no-broker` sign-in wrote another Anthropic profile, or
  another OpenCode account, its real tokens stay in that record after the brokered sign-in, and
  the banner's note on the active account covers the difference.
- A brokered login, then a `no-broker` launch with a tunnel and a sign-in, completes a request; a
  later brokered launch, on a ruleset without the tunnel, refuses its refresh, and a sign-in
  brokers it again.
- A chunked refresh request arrives at the provider with a `Content-Length`.
- A token response whose rewrite changes its length reaches the client with a matching
  `Content-Length` where the provider framed it by length or ended it by closing the connection.
- A refresh that changes a claim Codex reads, such as the plan type, reaches Codex's stored ID
  token. Codex refreshes before the access token's `exp` without a 401.
- `--reset-all` keeps a user-named volume's login.
- A revoke request that a workspace rule refuses leaves the login until `--reset-login` drops it.
- Once a sign-in is brokered, no real access or refresh token of it reaches the sandbox's
  environment or persistent volume (`ProxyContainerTest`). Neither does a real ID token, but in the
  answer to OpenCode's sign-in, which OpenCode does not store.
- Removing the volume removes its store, and a placeholder copied out of the session authenticates
  nothing elsewhere.
- A `--login-any` launch mounts no workspace. Its undeclared login is stored only after `y`, `n`
  or an interrupted launcher leaves the earlier login in the store, a second login in that launch
  is refused, and until `y` a write with the held login's placeholder at its API host is refused.
  A held login without a verified address, Copilot's aside, is discarded, and so is one whose
  declaration `LoginSelection` refuses.
- Two launchers that answer `y` at once leave one line for the login in the options file, an
  address with `#` or `$` parses back unchanged, and a failed write prints the line.
- The proxy refuses an undeclared login outside `--login-any`, and the placeholder of a login
  that the launch gives no option for. A declared launch on an empty store starts, and its client
  logs in to the declared account.
- A launch that selects nothing refuses an API key at `api.anthropic.com`; under
  `--egress-login=claude=no-broker` it passes.
