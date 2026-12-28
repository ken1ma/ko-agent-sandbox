# Evidence for preset/openai

[The defaults file](../../app/src/main/resources/defaults/preset/openai) inspects
the hosts of Codex, and of OpenCode logged in with ChatGPT, on this evidence.
[`doc/agent-measurement.md`](../../../doc/agent-measurement.md) says how a client is measured,
and how much a report establishes.

## Codex

`codex` 0.169.0, the image's version on 2026-11-11, at `api.openai.com` and `chatgpt.com`. The
"Documented" pages were read on 2026-09-28, and the issues under "Reported" on 2026-11-11, with each
state as of that day.

- The defaults give these hosts no `upgrade=websocket` line while the HTTP fallback below
  works: with the line, Codex's model traffic would move into the WebSocket, and the log would
  show one handshake line per connection in place of a line per request. A workspace that
  prefers the WebSocket writes the line itself.
- Documented: `CODEX_CA_CERTIFICATE`, falling back to `SSL_CERT_FILE`, for login, HTTPS and
  WebSocket alike (https://learn.chatgpt.com/docs/auth, "Custom CA bundles").
- On `main`:
  - the WebSocket client is built from the HTTP client's custom-CA configuration
    (`codex-rs/websocket-client/src/lib.rs`);
  - one failed WebSocket disables WebSockets for the rest of the session
    (`codex-rs/core/src/client.rs`, `disable_websockets`);
  - the source warns that a client built outside that policy bypasses the policy. So each
    transport is measured rather than inferred from a login.
- In 0.169.0, `client.rs` switches the session to HTTP when either WebSocket connect is answered
  `426 Upgrade Required`: the turn's prewarm or its stream. It retries after an authorization
  error that the provider can recover from, and returns any other failure as an error. The proxy
  answers a refused `Upgrade` with `403`, except at `chatgpt.com`'s Codex path (`doc/design.md`,
  "WebSocket only at a path that a line names").
- Reported:
  - 0.147.0 and 0.154.0 on macOS accept the custom CA for HTTP, and reject it for the Responses
    WebSocket with `UnknownIssuer` (openai/codex #46489, open).
  - The WebSocket retries run out before the HTTP fallback (openai/codex #19821, open).
  - 0.155.1 completed both handshakes against a local server (SECURITY.md, "Who holds the CA
    key").
- The measurement below put the hosts under inspection by default. The TUI runs on the image's
  Codex, since the image turns off Codex's app-server daemon
  (`container/ko-agent-sandbox/codex/config.toml`).
- Codex passes with refused upgrades when the first turn completes over inspected HTTP, and no
  later turn in the same process tries an upgrade again.
  - The number of refusals is recorded, not required.
  - When retries end the turn, or a later turn tries an upgrade again, the hosts are inspected
    with `upgrade=websocket` at the path of Codex's WebSocket, which the refused upgrades' `deny`
    lines name. Codex is then measured again with that line, and passes on the WebSocket
    condition under `doc/agent-measurement.md`, "Measurement".
  - That treatment logs more than a tunnel: the handshake's path, client and credential, the
    stream's bytes, and a line for every other request on the host, such as a file upload.
  - `doc/design.md` has why the proxy answers `426` only at `chatgpt.com`'s Codex path, and
    why the defaults set Codex no custom provider.
- `/voice` is not served (`doc/TODO.md`, "Codex's `/voice`"). That item reads the call's setup on
  `chatgpt.com`, which an inspected host logs by path.

## Measured with codex 0.169.0 on 2026-11-13

- Modes: the interactive TUI, with two turns and two compactions; `codex exec` with tool calls,
  `codex exec resume` and a turn that spawns a subagent. Logged in with ChatGPT, and `codex exec`
  also with an API key. `codex logout`, `codex login --device-auth`, and a token refresh that a
  rejected access token forced.
- Under an API key, `codex exec` also fetches `/backend-api/codex/models` from `chatgpt.com`,
  sending the same key.
- The device code login polls `/api/accounts/deviceauth/token` about every five seconds until the
  user approves. `auth.openai.com`'s codes and tokens travel in bodies, so its lines carry no
  `cred=`.
- Every request body declared a `Content-Length`. Every request to `chatgpt.com` and
  `api.openai.com` carried a credential, one index per key or token: the refreshed token shows as a
  new index.
- The error: `relay: client: Broken pipe` on `/backend-api/codex/responses`, as a `codex exec`
  process exited after its turn completed.
- The refusals:
  - the WebSocket upgrade at `/backend-api/codex/responses`, answered 426: each new `codex exec`
    process, `codex exec resume` and each subagent included, tries once and falls back to HTTPS for
    its turns. The TUI was measured while the proxy answered 403, when it tried 14 times before its
    first turn and never again;
  - the WebSocket upgrade at `/v1/responses`, answered 403: each new process tries 7 times over
    about 7 seconds before the same fallback (`doc/design.md`, "WebSocket only at a path that a line
    names");
  - `ab.chatgpt.com`, which the defaults file names as absent;
  - `sdmntpr<region>.oaiusercontent.com`, five CONNECTs at each `codex exec` start under a ChatGPT
    login.
- Other hosts: `raw.githubusercontent.com`, the TUI's `/openai/codex/main/announcement_tip.toml`.
- On 2026-11-14, `codex exec` as ko-review's reviewer sent `/backend-api/codex/alpha/search` three
  times. Codex's standalone web search posts each `web.run` operation there with the conversation's
  tail: the previous user message, up to 1,000 tokens of assistant text after it, and the current
  one (rust-v0.169.0, `codex-rs/codex-api/src/endpoint/search.rs` and
  `codex-rs/ext/web-search/src/history.rs`).

## Measured with codex 0.169.0 on 2026-11-21: `CODEX_API_KEY` bound with `--egress-cred`

An API key bound as `CODEX_API_KEY@api.openai.com`, which binds `Authorization`, with
`--egress-preset=openai` and a new persistent volume; `codex exec --skip-git-repo-check "say ok"`.

- `POST /v1/responses` carried `inject=CODEX_API_KEY`, and the turn completed.
- The four `GET /backend-api/codex/models` requests to `chatgpt.com` carried the placeholder
  unsubstituted, with the same `cred=1` as `/v1/responses`. `chatgpt.com` answered each with 401,
  "Could not parse your authentication token", and Codex logged a failed model refresh.
- Seven refused WebSocket upgrades at `/v1/responses` over about six seconds preceded the HTTPS
  fallback; `ab.chatgpt.com` was refused.
- `git` fetched `github.com/openai/plugins.git` twice, without a credential.

## Measured with codex 0.169.0 on 2026-11-21: a login, a forced refresh and a logout

On a new persistent volume with `--egress-preset=openai`.

- `codex login --device-auth` sent `POST /api/accounts/deviceauth/usercode`, polled
  `/api/accounts/deviceauth/token` about every five seconds until approval, then sent one
  `POST /oauth/token`. None of these lines named a client or carried `cred=`.
- `~/.codex/auth.json` holds `auth_mode`, `last_refresh`, and `tokens` with `id_token`,
  `access_token`, `refresh_token`, `oauth_provenance.issuer`, `oauth_provenance.client_id`,
  `login_owner_id` and `account_id`, all strings.
- The ID token's claims name the account by `sub`, `email` and, under
  `https://api.openai.com/auth`, `user_id`, `chatgpt_account_id` and `chatgpt_user_id`. That
  object also holds `groups`, `organizations` (each with `id`, `title`, `role`, and
  `is_default` on one), `chatgpt_plan_type` and the subscription's dates. The other claims are
  `name`, `email_verified`, `auth_provider`, `amr`, `iss`, `aud`, `auth_time`, `rat`, `sid`, `iat`,
  `exp`, `jti` and `at_hash`.
- With `tokens.access_token` set to `invalid`, `codex exec` sent requests to `chatgpt.com` with
  that value as `cred=1`, and `/backend-api/codex/models` answered 401. Then one
  `POST /oauth/token` from `codex_exec/0.169.0`, and the turn completed under `cred=2`.
  - Five requests after the refresh still carried `cred=1`.
  - Codex also logged two MCP transport errors in that run, `HTTP 451: no_biscuit_no_service`.
- A copy of the login under another `CODEX_HOME`, with the ID token's signature replaced by
  `c2lnbmF0dXJl`, completed a turn without a refresh. So did a copy whose ID token also had the
  empty payload `e30`. The volume's own login worked afterwards.
- With a workspace line `deny https://auth.openai.com/ method=POST`, the proxy refused
  `POST /oauth/revoke`. `codex logout` printed "Successfully logged out", and `~/.codex/auth.json`
  no longer existed.

## Measured with codex 0.171.0 on 2026-11-22: the TUI with a synthetic ID token

On a new volume: `codex login --device-auth`; then a copy of the login under another
`CODEX_HOME`, with the ID token's signature replaced by `c2lnbmF0dXJl`, and the TUI with a turn
and `/status`; then the same with the empty payload `e30` as well.

- Both turns completed, every request with a credential carried the login's `cred=1`, and
  neither run sent `POST /oauth/token`.
- With the claims kept, `/status` showed the account's email address and plan. With the empty
  payload, it showed the account as "Unknown" and no plan, and still showed the ChatGPT
  workspace and the usage limits.
- The TUI's WebSocket upgrades at `/backend-api/codex/responses` were refused, and each turn went
  through the HTTP fallback.

## Measured with codex 0.177.4 on 2026-12-15: the logins' bodies

On a new volume: `codex login --device-auth`, a refresh forced by setting `tokens.access_token` to
`invalid`, and `codex logout`; a device login and a logout again; then the browser login,
whose redirect `curl` delivered inside the session, and a logout. A proxy built for the
measurement sent each request with `Accept-Encoding: identity` and recorded the bodies' field names.
Every answer was `application/json` without a `Content-Encoding`.

- Every request but the device poll carried `client_id` `app_EMoamEEZ73f0CkXaXp7hrann`.
- The code exchanges at `/oauth/token` are form-encoded, with `grant_type`, `client_id`, `code`,
  `redirect_uri` and `code_verifier`. The refresh is JSON, with `client_id`, `grant_type`,
  `refresh_reason` and `refresh_token`.
- The one `codex exec` sent two refreshes within a second, both answered 200. The second request was
  15 bytes longer than the first, and the first response 15 bytes longer than the login's, which
  fits the second request's sending the new refresh token.
- Every token response holds `access_token`, `id_token`, `refresh_token`, `token_type`,
  `expires_in` (864000), `scope` and `earliest_refresh_at`. The access token is a JWT, as the ID
  token is.
  - The ID token holds `email` and `email_verified`, which was true. The access token holds both
    under `https://api.openai.com/profile`.
  - The account is in `chatgpt_account_id`, `chatgpt_user_id` and `user_id` under
    `https://api.openai.com/auth`, in both tokens, and `sub` is in both.
- The device login's scopes are `openid profile email offline_access`, and a refresh returned the
  same. The browser login's add `api.connectors.read` and `api.connectors.invoke`.
- The browser login then sent the token exchange, with `requested_token` `openai-api-key` and the
  ID token as `subject_token`. It was answered 401 with an `error` object, and Codex printed
  "Successfully logged in".
- The device poll answers 403 with an `error` object until approval, then 200 with
  `authorization_code`, `code_verifier` and `code_challenge`. It holds no token field.
- `/oauth/revoke` takes JSON with `token`, `token_type_hint` (`refresh_token`) and `client_id`. Its
  answer holds `message` and `token`. Each answer was 48 bytes shorter than its request, for tokens
  of two lengths, which fits its echoing the revoked token.
- The largest request is 2,126 bytes, the token exchange, and the largest response 4,080 bytes.

## Measured with curl on 2026-12-19: where the token endpoints read the client ID

`POST` to `auth.openai.com` `/oauth/token` and `/api/accounts/oauth/token`, as a form with
`grant_type` `authorization_code`, a code that cannot be valid and Codex's client ID. The answer's
error shows what the endpoint read.

- With the client ID in the body's `client_id`: 401 `token_expired` at `/oauth/token`, and 400
  `invalid_grant` at `/api/accounts/oauth/token`.
- With no client ID, and with `client_id` in the query: 400 `missing_required_parameter`,
  "Missing 'client_id'", and 400 `invalid_request`.
- With the client ID as the user of a `Basic` header and none in the body: the answers of the
  first item, 401 `token_expired` and 400 `invalid_grant`. So both endpoints read a client ID
  from a `Basic` header.
  - `auth.openai.com`'s discovery document names `client_secret_basic`, `client_secret_post`
    and `none` as its token endpoint's `token_endpoint_auth_methods_supported`.
- With a client ID that names no client: 401 and 400 `invalid_client`.
- Without `grant_type`, and with `grant_type` in the query, both answered 400 for a missing
  parameter. So neither reads the grant from the query.

## Measured with curl on 2026-12-19: which spellings of a path `chatgpt.com` routes

`POST` with the body `{}` and no credential, at two paths and at other spellings of each. An
answer equal to the path's own shows that the host routes the spelling to it.

- `/backend-api/accounts/switch-workspace-token` answered 401 "Unauthorized - Access token is
  missing", and `/backend-api/wham/remote/control/server/enroll` 401 "Unauthorized". A path that
  names no route, `/backend-api/accounts/no-such-route`, answered 405.
- With an empty first segment, `//backend-api/…`, each answered as its path does. So the host drops
  that segment before it routes.
- With `/Backend-api/…`, each answered 405 with a web page. With a `;x=1` at the end, the first
  answered 405 and the second 404.
- With a trailing slash, each answered 307 to a host `chat.gateway.unified-<n>.api.openai.com`,
  which no preset allows: the first to `/api/accounts/switch-workspace-token`, the second to
  `/api/codex/remote/control/server/enroll`. `chatgpt.com` itself serves neither path: each
  answered 405 with a web page.
- `/backend-api/wham/remote/control/server/refresh`, through a proxy that brokers the `codex`
  login, was refused by the proxy. With `/Backend-api/…` it answered 405 with a web page, and with
  a trailing slash 307 to `/api/codex/remote/control/server/refresh` at such a host.

A token exchange at `auth.openai.com` `/api/accounts/oauth/token`, with Codex's client ID, the
fields of Codex's exchange for an API key and the `subject_token` `invalid`, answered 500
`server_error`. So it does not show whether that endpoint supports the grant.

### The lines that MeasurementReport accepts for Codex

`MeasurementReport` reads this block (`doc/agent-measurement.md`, "The measurement suite").
Each `<...>` stands for one label of a host name.

```measurement-report
path chatgpt.com /backend-api/codex/responses /backend-api/codex/models
path chatgpt.com /backend-api/codex/analytics-events/events
path chatgpt.com /backend-api/wham/accounts/check /backend-api/wham/usage
path chatgpt.com /backend-api/wham/security-setup /backend-api/wham/statsig/bootstrap
path chatgpt.com /backend-api/wham/rate-limit-reset-credits /backend-api/wham/settings/user
path chatgpt.com /backend-api/ps/plugins/installed /backend-api/ps/plugins/suggested/codex
path chatgpt.com /backend-api/ps/plugins/list /backend-api/ps/mcp /backend-api/ps/apps/batch
path chatgpt.com /backend-api/ps/plugins/tooling-state/turtle
path chatgpt.com /backend-api/codex/alpha/search
path api.openai.com /v1/responses
path auth.openai.com /oauth/revoke /api/accounts/deviceauth/usercode
path auth.openai.com /api/accounts/deviceauth/token /oauth/token
path github.com /openai/plugins.git/info/refs /openai/plugins.git/git-upload-pack
refused chatgpt.com GET /backend-api/codex/responses
refused api.openai.com GET /v1/responses
refused api.openai.com POST /ko-measurement-upload
refused ab.chatgpt.com CONNECT
refused sdmntpr<region>.oaiusercontent.com CONNECT
error chatgpt.com relay: client: Broken pipe
```

## Read in the codex source on 2026-12-18: writes at the login host, and answers with a credential

openai/codex at `96316fb`, after `rust-v0.179.0`, under `codex-rs/`.

- Three writes go to `auth.openai.com` outside `/oauth/` and `/api/accounts/deviceauth/`, where
  the `openai` preset grants writes. Each is behind a feature that `features/src/lib.rs` lists as
  `UnderDevelopment` with `default_enabled: false`, so the preset refuses it once a user turns the
  feature on:
  - `POST /api/accounts/v1/agent/register`, with the access token as its bearer
    (`agent-identity/src/lib.rs`; `use_agent_identity`);
  - `POST /api/accounts/v1/agent/<id>/task/register` (the same file);
  - `POST /agent/register` (`runtime-agent-instance/src/registration.rs`,
    `DEFAULT_REGISTRATION_URL`; `runtime_agent_instances`).
- Two more writes answer with a credential of their own, beside the workspace switch
  (`doc/login-brokering-internals.md`, "The checks of a brokered login's traffic"):
  - `POST /backend-api/wham/remote/control/server/enroll` and `.../server/refresh` at
    `chatgpt.com` answer with `remote_control_token`
    (`app-server-transport/src/transport/remote_control/protocol.rs`,
    `EnrollRemoteServerResponse`; `runtime_auth_tests.rs`);
  - `POST /cloud/environment/<id>/connect` answers with `harness_key_authorization`
    (`exec-server/src/remote.rs`, `connect_environment`). Its host is the user's own setting ("Read
    in the codex source on 2026-12-19: credentials", below).

## Read in the codex source on 2026-12-19: a failed token request

openai/codex at `50c90d2` (`rust-v0.177.4`), under `codex-rs/`.

- A refresh waits 45 seconds for its answer (`login/src/auth/manager.rs`, the request's
  `timeout`). The code exchange of a login has no response timeout: "A response timeout could
  mean the one-time code was consumed" (`login/src/server.rs`).
- Codex treats a refresh's failure as permanent for a 401, for a 400 whose body names
  `invalid_grant`, and for a body's `refresh_token_expired`, `refresh_token_reused` or
  `refresh_token_invalidated` under any status. It treats every other failure as transient: a 403,
  a 5xx, a transport error and a timeout (`manager.rs`, `classify_refresh_token_failure` and its
  caller).
  - No refresh failure deletes the stored tokens: the stores are cleared only on a logout and on
    a login restriction (`logout_all_stores`).
  - A permanent failure is kept in memory for the credentials that it answered, so later
    refreshes of them fail without a request until the stored login changes
    (`permanent_refresh_failure`).
  - After a transient failure, the request goes on with the token that it has, and the next
    request tries the refresh again.
- A code exchange that is not answered 2xx ends the login with the status in its message,
  whatever the status (`login/src/server.rs`, `login/src/device_code_auth.rs`).
- A revoke request waits 10 seconds, and a logout deletes the stored tokens whether or not the
  revoke succeeded (`login/src/auth/revoke.rs`, `REVOKE_HTTP_TIMEOUT`).

## Read in the codex source on 2026-12-19: credentials

openai/codex at `def35dc` (`rust-v0.179.0`), under `codex-rs/`.

- `POST /cloud/environment/<id>/connect` has no default host and never carries the ChatGPT login.
  Its one caller outside the tests takes the base URL, the environment's ID and the bearer from
  `CODEX_EXEC_SERVER_NOISE_REGISTRY_URL` and the variables beside it
  (`exec-server/src/environment.rs`, `noise_environment_config_from_env`).
- The workspace switch, `POST /backend-api/accounts/switch-workspace-token`, answers with the other
  workspace's `access_token` (`login/src/auth/manager/workspace_switching.rs`). Only the app-server
  offers it (`app-server/src/request_processors/account_processor/workspace_switching.rs`).
- Codex decodes the claims of the ID token and the access token without checking a signature
  (`login/src/token_data.rs`, `decode_jwt_payload`).
- Codex's workload identity sends a `jwt-bearer` grant to `auth.openai.com` `/oauth/token` with
  `assertion` and `federation_rule_id`, and no `client_id` (`workload-identity/src/exchange.rs`).

## Read in the codex source on 2026-12-20: "account" names a workspace

openai/codex at `80ff018`, under `codex-rs/`.

- An "account" there is what a ChatGPT user sees as a workspace, and the person is a "user":
  - `chatgpt_account_id` is the "Organization/workspace identifier", and `chatgpt_user_id` the
    "ChatGPT user identifier" (`login/src/token_data.rs`);
  - the check that restricts a login to a workspace compares `chatgpt_account_id`, under the
    comment "workspace is the external identifier for account id" (`login/src/auth/manager.rs`).
- A login saves the `chatgpt_account_id` claim as `account_id` in `auth.json`
  (`login/src/server.rs`). So `--egress-login codex:user=<id>`, which takes the user's `sub`,
  does not take that value.
- Open: why the word is "account". It may mean the customer account that holds the plan, as a
  company's account with a supplier does, of which one person can have several, such as a personal
  one and an employer's.

## Measured with codex 0.179.0 on 2026-12-19: brokered logins

On a new volume in the production image, with the `codex` login brokered: `codex login
--device-auth`, `codex exec`, a refresh forced by setting `tokens.access_token` to `invalid`, the
TUI, and a logout; then the browser login, whose redirect `curl` delivered inside the session,
the same turns and refresh, the TUI with a turn, and `codex logout`.

- Every turn completed. In `~/.codex/auth.json`, both JWTs had a signature of 22 characters and the
  refresh token was 22 characters, as the placeholders are.
- The audit lines ended in `login=codex:sign-in`, `login=codex:refresh` and `login=codex:revoke`.
  The model requests carried `inject=login:codex`, and those under `invalid` did not. No
  `token-echo` line and no `error` line at `chatgpt.com` or `auth.openai.com` appeared.
  - The first forced refresh sent two refreshes a second apart, and both succeeded.
- The browser login's token exchange for an API key was refused, and Codex completed the login.
- Each logout left the store without a login. After it, a request with the retired placeholder
  carried no `inject=`.

## Measured with codex 0.180.0 on 2026-12-26, and read in its source: feature flags

The measurement suite's Codex modes, with the `codex` login brokered and its account allowed. Every
turn completed. The source is openai/codex at `rust-v0.180.0`, under `codex-rs/`.

- The one path that no earlier record lists is `POST /backend-api/wham/statsig/bootstrap` at
  `chatgpt.com`, which carried the login's placeholder.
- The request's body has the installation's ID, Codex's version, the locale, the system's name and
  version, and which of Codex's programs runs (`core/src/statsig.rs`, `StatsigBootstrapContext`).
- Codex reads one field of the answer, `statsigPayload`: the flags' values, already evaluated for
  the user, and that user's description (`backend-client/src/client/statsig.rs`;
  `statsig/src/evaluations.rs`). It reads no credential from it. The key that it gives the Statsig
  library is built into the binary. The answer itself was not read.
- `default_enabled` turns the feature on in a binary that has the key (`features/src/lib.rs`,
  `Feature::StatsigGates`).

## OpenCode

`opencode` 1.19.5, the image's version on 2026-11-14. OpenCode has no preset: a launch names
the presets of the providers that OpenCode connects, and those presets' lines allow its traffic.
The "Documented" page was read on 2026-09-28.

- Documented: `HTTPS_PROXY`, `NO_PROXY`, and a custom CA through `NODE_EXTRA_CA_CERTS`, which
  the launcher sets (https://opencode.ai/docs/network/).
- The measurement below covers the ChatGPT login. The GitHub Copilot login passed, but no turn
  ran: [`github-evidence.md`](github-evidence.md) records why.
- Still to measure: a Copilot turn, which waits for an account whose answer marks a model, and
  the Anthropic and Google API keys, which wait for keys. OpenCode's Google provider posts to
  `generativelanguage.googleapis.com`, which the defaults refuse (`doc/agent/opencode.md`).

## Measured with opencode 1.19.5 on 2026-11-14

Logged in with "ChatGPT Pro/Plus (headless)", on `openai/gpt-6-astra`, under
`deny-unless-allowed`.

- Modes: `opencode run` with a shell call and a subagent that makes its own shell call;
  `opencode run --session` with a shell call; the TUI in this repository, with two turns,
  `/compact` and a message; the login; a turn after a token refresh, forced by moving
  `openai.expires` in `~/.local/share/opencode/auth.json` into the past; the TUI with a turn under
  `deny-unless-selected`.
- Every request went to a path that Codex's `path` lines list, as `opencode/1.19.5`: model calls to
  `/backend-api/codex/responses`, and the login and the refresh to `auth.openai.com`. OpenCode
  tried no WebSocket.
- Every body declared a `Content-Length`. Every request to `chatgpt.com` carried a credential; the
  refreshed token shows as a new index.
- The TUI asks `registry.npmjs.org` for opencode's latest version at each start, and one of its
  connections sends no byte before closing.
- At its first start in the volume, opencode installed `@opencode-ai/plugin`, pinned to its own
  version, into `~/.config/opencode` with its own npm, and the install completed. The defaults'
  read-only line for the registry refused npm's audit, and one connection ended in the handshake.
- Under `deny-unless-selected`, opencode was refused at each start at its model catalog's host and at
  the registry, and the turn completed.
- One `opencode run`, started after the stored expiry moved, sent nothing after its catalog read
  from `models.opencode.ai`, and hung until killed after five minutes. The next run refreshed the
  token and completed.

## Measured with opencode 2.5.1 on 2026-12-15: "Sign in with ChatGPT"

On a new volume, with a paid ChatGPT plan: `opencode auth login openai` with the redirect address
pasted back, `opencode run`, and `opencode auth logout openai`; then the login again, and a turn
and a logout on a copy of the credential whose `expires` was `1`. The proxy recorded the bodies'
field names, as for Codex above.

- The login and both turns completed. The proxy refused nothing at OpenAI's hosts.
- The code exchange and the refresh go to `auth.openai.com` `/api/accounts/oauth/token`, as
  `opencode/latest/2.5.1/cli`, form-encoded.
  - The exchange holds `grant_type`, `client_id`, `code`, `code_verifier`, `redirect_uri` and
    `resource`. The refresh holds `grant_type`, `client_id`, `refresh_token` and `resource`.
  - The two logins' `client_id`s differed, so OpenAI issues one per login of a logged-out
    OpenCode.
- Both responses hold `access_token` and `id_token`, each a JWT, `refresh_token`, `token_type`,
  `expires_in` (3600), `scope` and `earliest_refresh_at`. The refresh returned the login's scopes.
  - The ID token names the account by `sub`, `email` and `email_verified`, which was true, in the
    refresh too. The login's also holds the request's `nonce`.
  - The access token holds `sub`, `client_id` and `scope`, and no email address.
- After the login, OpenCode read `/.well-known/jwks.json` at `auth.openai.com`, for its check of
  the ID token's signature. It did not read it after the refresh.
- OpenCode sent the access token to `api.openai.com`, at `GET /v1/models` and `POST /v1/responses`,
  and nothing to `chatgpt.com`. The refreshed token showed as a new `cred=` index.
- OpenCode reset three connections during `/v1/responses` answers, and two to `models.opencode.ai`
  before the answer's head. The turns completed.
- None of the logouts sent a request: the log has no allowed and no refused one, and OpenCode's
  own log has no warning of a failed revoke. OpenCode 2.5.1 defines a revoke request at
  `/api/accounts/oauth/revoke` (`packages/core/src/plugin/provider/chatgpt.ts`), so the tokens of a
  login that the command line logged out stay valid. ChatGPT's settings disconnect the app, under
  "Security and login", "Login connections", "Sign in with ChatGPT"
  (https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites).
  - anomalyco/opencode at `4b74ebca`, read on 2026-12-19, loads its plugins before
    `opencode auth logout` removes a credential, "for a sign-in method to revoke the credential
    remotely first" (`packages/cli/src/commands/handlers/auth/logout.ts`). 2.6.4 sends the revoke
    request ("Measured with opencode 2.6.4", below).
- OpenCode refreshes a credential within five minutes of `expires`, and never one whose `expires` is
  `0` (`packages/core/src/credential.ts`, `expiring`).
- The larger request was 369 bytes, and the larger response 3,717 bytes.

## Measured with opencode 2.6.4 on 2026-12-19: a brokered "Sign in with ChatGPT"

In the production image, with the `opencode` login brokered: `opencode auth login openai`,
`opencode run`, a refresh forced by setting the credential's `expires` to `1`, `opencode run`, one
request of a script, and `opencode auth logout openai`.

- OpenCode accepted its placeholders: the login and both turns completed, and the stored access
  and refresh tokens had the placeholders' lengths.
- The audit lines ended in `login=opencode:sign-in`, `login=opencode:refresh` and
  `login=opencode:revoke`. `/v1/responses` carried `inject=login:opencode`.
- `opencode auth logout` sent `POST /api/accounts/oauth/revoke`, whose line carries no `cred=`, and
  the store then held no login.
- `POST /v1/realtime/client_secrets` at `api.openai.com` under the placeholder answered 200 with
  `value`, `expires_at` and `session`. So the login's token gets a short-lived real key there.
  - The catalog then refused that route under the placeholder. On the rebuilt image, the proxy
    answered the same request with 403.
- On the rebuilt image, "Codex browser (legacy)" logged in beside "Sign in with ChatGPT", and the
  store then held both logins. Its lines ended in `login=codex:sign-in` and `login=codex:refresh`.
  Both turns completed at `chatgpt.com` under `inject=login:codex`, one after a forced refresh.

## Measured with codex 0.179.0 and opencode 2.6.4 on 2026-12-20: account IDs

One person logged in with `codex login --device-auth`, then with `opencode auth login openai`, both
brokered, on a new volume. A proxy built for the measurement recorded the shape and a hash, salted
per run, of each body field and credential header. Which ChatGPT workspace each login used was not
compared.

- The two ID tokens named the same `email`, with `email_verified`.
- Their `sub` differed: 30 characters in Codex's, and 54 in OpenCode's. So `sub` does not identify
  one person across the two clients.
- Codex's tokens also hold `chatgpt_user_id` and `chatgpt_account_id`. OpenCode's hold neither; they
  hold `per_user_salt` under `https://api.openai.com/auth`.

## Read on 2026-12-21: the issuer and the workspace in Codex's tokens

In a sandbox's `~/.codex/auth.json`, written by codex 0.179.0 after a ChatGPT login under the
client ID `app_EMoamEEZ73f0CkXaXp7hrann` and last refreshed on 2026-12-19:

- The ID token's and the access token's `iss` was `https://auth.openai.com`, as was
  `oauth_provenance.issuer`. The ID token's `aud` held the client ID.
- The `sub` had 30 characters, as Codex's had in "account IDs".
- Under `https://api.openai.com/auth`, `organizations` held two entries, each with `id`, `title`,
  `role` and `is_default`, and each `id` started with `org-`. `chatgpt_account_id`, a UUID, was
  none of them, and `chatgpt_plan_type` was `plus`.
  - Codex asks for the claim with `id_token_add_organizations=true` and reads none of it
    (openai/codex at `37c4a20`, `codex-rs/login/src/server.rs`). Open: what these organizations
    are. OpenAI's API takes an organization ID in `OpenAI-Organization`
    (https://developers.openai.com/api/reference/overview.md), and no document read so far ties
    the claim to it, Codex's authentication page included.
- Codex's documentation names a "ChatGPT workspace" for a ChatGPT login and an "API organization"
  for an API key. Its `forced_chatgpt_workspace_id`, a UUID, restricts a login to one workspace
  (https://learn.chatgpt.com/docs/auth.md, "Enforce a login method or workspace"), and Codex
  compares that setting with `chatgpt_account_id` ("Read in the codex source on 2026-12-20").
- OpenCode's `iss` is not recorded.

## Read in OpenAI's documentation on 2026-12-22: the key of a user

- The discovery document names the issuer `https://auth.openai.com`, the token endpoint
  `/api/accounts/oauth/token`, which OpenCode's login uses, and `"subject_types_supported":
  ["public"]` (https://auth.openai.com/.well-known/openid-configuration).
- OpenAI's guides for "Sign in with ChatGPT" key a user by the issuer, the client ID and `sub`:
  - "Use the verified OpenAI `sub` as the stable external identity. Include the issuer and client
    to prevent collisions across providers and environments"
    (https://developers.openai.com/siwc/website.md);
  - "store the verified issuer, client ID, and `sub`", and "Find the user by issuer, client ID, and
    `sub`" (https://developers.openai.com/siwc/account-security-notification.md);
  - "Keep each registration's basic account info, issued client ID, and credentials separate, even
    when two registrations have the same email address"
    (https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions.md).
- So one person's `sub` can differ between two clients, as Codex's and OpenCode's did in "account
  IDs", whatever the discovery document lists. OpenCode gets a client ID per login.

## Read in OpenAI's documentation on 2026-12-23: Sign in with ChatGPT for open-source clients

From https://developers.openai.com/siwc/token-sharing-open-source/sign-in.md, section 4:

- "A valid ID token alone does not authorize ChatGPT plan usage." A client must "Check the token
  response's granted scopes for `chatgpt.tokens.use.direct` before proceeding to inference."
- "Use its validated `sub` as the account identity." "Email and `sub` are not workspace
  identifiers", and "The client stays bound to its registered workspace."

## Read in OpenAI's documentation on 2026-12-23: accounts and addresses

- "You can create a new account using the same email address after 30 days, provided the prior
  account was fully deleted (not deactivated)", except for "email addresses that were previously
  associated with an Enterprise organization, or were disabled for a violation of our terms or
  policies" (https://help.openai.com/en/articles/6378407-how-do-i-delete-my-account).
- The page does not say whether the new account must verify the address. Codex's and OpenCode's
  entries record an address only where the ID token's `email_verified` is true.

## Read in the codex source and in a sandbox's auth.json on 2026-12-23: the user's identifiers

- In openai/codex `main`, `codex-rs/login/src/token_data.rs`, `managed_session_id` is "Stable
  across refreshes and workspace changes, including logins that predate login_owner_id". It is
  `login_owner_id`, which "Identifies one completed login; token rotation preserves it", and
  otherwise `chatgpt_user_id`.
- In a sandbox's `~/.codex/auth.json`, compared without printing a value: the ID token's `sub`, 30
  characters that start with `auth0|`, differed from `chatgpt_user_id`, 29 characters, and
  `user_id` equalled `chatgpt_user_id`, in the ID token and the access token alike.
- So Codex's evidence about workspace changes covers `chatgpt_user_id`, not the `sub` that the
  catalog's `user` field reads.

## Measured with codex 0.179.0 and opencode 2.6.5 on 2026-12-20: logins to allowed accounts

In the production image on macOS, on one new volume, each login's account allowed by `email=`.

- Codex: `codex login --device-auth`, `codex exec`, a refresh, `codex exec` and `codex logout`. Both
  turns completed. The audit lines ended in `login=codex:sign-in`, `login=codex:refresh` and
  `login=codex:revoke`.
  - The refresh was forced by setting `exp` to `1` in the claims of the stored access token, whose
    signature stayed the placeholder's. Setting the access token to `invalid`, as in the runs above,
    does not work in a launch that allows the account: `chatgpt.com` is credential-locked, so the
    proxy refuses that value itself.
  - The `deny` lines at `chatgpt.com` were one refused WebSocket upgrade at
    `/backend-api/codex/responses` per `codex exec`, which fell back to HTTPS.
- OpenCode: `opencode auth login openai`, `opencode run`, a refresh forced by setting the
  credential's `expires` to `1`, `opencode run` and `opencode auth logout openai`. Both turns
  completed. The audit lines ended in `login=opencode:sign-in`, `login=opencode:refresh` and
  `login=opencode:revoke`, and the log had no `deny` line at `api.openai.com`.
- So neither client sent a write without a credential to its login's API host. No `token-echo` line
  appeared.

## Measured with opencode 2.6.5 on 2026-12-20: Claude's providers

In this repository's session, with Claude Code 2.1.353 logged in to a Claude plan through its
brokered login.

- `opencode auth login claude-agent` connected "Claude Agent" without a question. The credential
  row that it stored holds only `{"type":"external","methodID":"claude-login"}`.
- `opencode models --standalone` then listed 12 `claude-agent/` models, and
  `opencode run --standalone -m claude-agent/haiku` completed a turn. OpenCode's documentation says
  that it runs the `claude` on the `PATH` (https://opencode.ai/docs/claude-agent/).
- With `ANTHROPIC_API_KEY` set to an invalid key, the same `claude-agent/haiku` run failed with
  "Invalid API key", without a question, though Claude Code was logged in to the plan. Without the
  variable, it completed. So "Claude Agent" prefers the key to the plan. OpenCode passes its own
  environment to `claude` (anomalyco/opencode `v2.6.5`,
  `packages/core/src/plugin/provider/claude-agent/claude/query-options.ts`, `base`).
- With `ANTHROPIC_API_KEY` set to any value, `opencode models` listed 17 `anthropic/` models, with
  `--standalone` and with a background service started under the variable, and none without it. No
  turn of the `anthropic` provider is measured.
  - "A saved account takes precedence over an environment connection for the same integration"
    (https://opencode.ai/docs/cli/providers).

## Read in OpenAI's API specification on 2026-12-19: answers with a credential

openai/openai-openapi `openapi.yaml`, version 2.3.0, searched for each write whose answer has a
field for a key, a secret or a token; and openai/openai-node at `300a1e9`.

- These answer with a short-lived key for a client application: `POST`
  `/v1/realtime/client_secrets`, `/v1/realtime/translations/client_secrets`,
  `/v1/realtime/transcription_sessions` and `/v1/chatkit/sessions`, and `/v1/realtime/sessions`,
  which only the SDK names (`src/resources/beta/realtime/sessions.ts`). `POST`
  `/v1/chatkit/sessions/<id>/cancel` repeats the `client_secret` of the session that it ends.
- These answer with an API key or a signing secret, and the specification gives them an admin API
  key as their only credential: `POST` `/v1/organization/admin_api_keys`,
  `/v1/organization/projects/<id>/service_accounts`, `.../service_accounts/<id>/api_keys` and
  `/v1/organization/external_storage`.
- `/v1/webhook_endpoints` answers with a `signing_secret`, with which the receiver of a webhook
  checks that OpenAI sent it.

## Measured with curl on 2026-12-19: which spellings of a path `api.openai.com` routes

`POST` with the body `{}` and no credential, through a proxy that brokers the `opencode` login, at
the five routes that the login's entry refuses and at other spellings of each.

- `/v1/realtime/client_secrets`, `/v1/realtime/translations/client_secrets` and
  `/v1/chatkit/sessions` answered 401, "Missing bearer or basic authentication in header". A path
  that names no route, `/v1/no-such-route`, answered 404.
- `/v1/realtime/transcription_sessions` and `/v1/realtime/sessions` answered 403, "RBAC: access
  denied".
- With an upper-case first segment, `/V1/…`, each of the five answered 404.
- With a trailing slash, `/v1/chatkit/sessions/` answered 307 to
  `chatkitapi.gateway.unified-1.api.openai.com`, which no preset allows, and the other four 403,
  "RBAC: access denied".
- At the first and third path, the proxy itself refused an empty first segment and a `;x=1` at the
  end, so neither reached the host.

### The lines that MeasurementReport accepts for OpenCode

In order: "Sign in with ChatGPT", its turns and their resets, the driver's refused upload, the TUI's
version check, npm's audit and handshake, and the refusals under `deny-unless-selected`.

```measurement-report
path auth.openai.com /api/accounts/oauth/token /api/accounts/oauth/revoke /.well-known/jwks.json
path api.openai.com /v1/models
error api.openai.com relay: client: Connection reset by peer
refused chatgpt.com POST /ko-measurement-upload
error models.opencode.ai client: Connection reset by peer
error registry.npmjs.org tunnel: expected 5 bytes, got 0
refused registry.npmjs.org POST /-/npm/v1/security/advisories/bulk
error registry.npmjs.org tunnel: Remote host terminated the handshake
refused models.opencode.ai CONNECT
refused registry.npmjs.org CONNECT
```

## Read in the opencode source on 2026-12-19: a failed token request

anomalyco/opencode at `d98c6c18` (`v2.5.1`), under `packages/core/src/`.

- A refresh waits 30 seconds (`credential.ts`, `Effect.timeout("30 seconds")`), and a revoke 5
  seconds (`plugin/provider/chatgpt.ts`). The code exchange has no timeout of its own: the login
  attempt ends after 10 minutes (`integration.ts`, `attemptLifetime`).
- "Sign in with ChatGPT" treats a refresh's failure as permanent only when a response that is not
  2xx holds `invalid_grant` in a JSON body. Every other failure is "Request failed: <status>",
  whatever the status (`chatgpt.ts`, `request`). The legacy Codex logins tell no failure from
  another (`plugin/provider/openai.ts`).
- No refresh failure removes the stored credential, which is written only after a
  successful refresh (`credential.ts`).

## Read in the opencode source on 2026-12-19: the login's tokens

anomalyco/opencode at `a448ad5c` (`v2.6.4`), under `packages/core/src/`.

- "Sign in with ChatGPT" checks only the signature of the login's ID token. It sends the access
  token as a bearer and the refresh token in the refresh and the revoke, and reads nothing from
  either (`plugin/provider/chatgpt.ts`).
- The legacy Codex logins read the account from the claims of the ID token, then of the access
  token, and check no signature (`plugin/provider/openai.ts`, `extractAccountID`).
- `opencode auth logout` sends the revoke request of a "Sign in with ChatGPT" credential, and then
  removes the credential whether or not the revoke succeeded (`integration.ts`, `remove`). The
  legacy Codex logins define no revoke.
- A credential within five minutes of `expires` is refreshed before its use, and a failed refresh
  fails that use (`integration.ts`, `resolve`).
- With an OpenAI API key, OpenCode's voice sends `POST /v1/realtime/client_secrets` at
  `api.openai.com`, whose answer holds a short-lived key
  (`packages/ai/src/experimental/realtime.ts`). It starts no voice session on a ChatGPT login
  (`voice.ts`, `missingLiveKeyMessage`).

## References

- openai/codex `codex-rs/http-client/src/custom_ca.rs`, `codex-rs/websocket-client/src/lib.rs`,
  `codex-rs/core/src/client.rs` — custom CA shared by HTTP and WebSocket; the session-wide
  fallback and the `426` that starts it at once
- openai/codex #46489, #19821 — the WebSocket rejecting the custom CA a release's HTTP accepted;
  the retries before the HTTP fallback
