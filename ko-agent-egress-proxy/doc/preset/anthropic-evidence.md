# Evidence for preset/anthropic

[The defaults file](../../app/src/main/resources/defaults/preset/anthropic) inspects
Claude Code's hosts on this evidence.
[`doc/agent-measurement.md`](../../../doc/agent-measurement.md) says how a client is measured,
and how much a report establishes.

## Claude Code

`claude` 2.1.319, the image's version on 2026-11-11, at `api.anthropic.com`. The "Documented" pages
were read on 2026-09-28.

- `/voice` under `--audio=mic` streams the recording over a WebSocket to `api.anthropic.com`, at
  `/api/ws/speech_to_text/voice_stream` (`doc/mic.md`, "Claude Code"). The defaults grant
  `upgrade=websocket` at that path.
- The 2.1.319 binary builds other WebSocket URLs at run time: it holds
  `/v2/session_ingress/mcp/ws/` and several conversions of an `http` URL to `ws`. The
  measurement's session sent no other `Upgrade` to `api.anthropic.com`.
- Documented: `HTTPS_PROXY`; a custom CA through `NODE_EXTRA_CA_CERTS`, which the launcher sets
  (`AgentSandboxLauncher.scala`); `CLAUDE_CODE_CERT_STORE`, which selects the bundled Mozilla set,
  the OS store or both (https://code.claude.com/docs/en/network-config). A streamed response is
  `text/event-stream` (the gateway protocol page, "Response headers").
- The measurement below put `api.anthropic.com` and `platform.claude.com` under inspection by
  default.

## Measured with claude 2.1.319 and 2.1.323 on 2026-11-13

- Modes: an interactive session with tool calls, a subagent, a compaction, WebFetch and `/voice`
  under `--audio=mic`; `claude -p`, as ko-review runs it. 2.1.323 repeated all but the subagent and
  WebFetch, and added `/logout`, a login, and a token refresh forced by moving the token's expiry
  into the past.
- The refusals are of hosts that the defaults file names as absent. The errors: Claude Code reset
  three connections, two before the response head reached it and one mid-upload;
  `relay: client: Broken pipe` as a client exited.
- Requests without a credential: `/api/hello`, `/api/web/domain_info`, `/api/directory/plugins`,
  `/api/directory/server-urls` and `/mcp-registry/v0/servers`; one `/api/event_logging/v2/batch`
  after `/logout`; every request to `platform.claude.com`, whose codes and tokens travel in bodies.
- The WebSocket at `/api/ws/speech_to_text/voice_stream` opens once per recording.
- Every request body declared a `Content-Length`. Within each launch, every request that carried a
  credential showed one index per token: the login's and the refreshed token each as a new index.
- A `/v1/messages` body names the previous response that it continues, and holds only the messages
  after it. The client sends the whole transcript when the server's thread is gone or idle, so a
  request's size is not the conversation's.
- The interactive mode's git child fetches the official plugin marketplace from `github.com`,
  without a credential.

## Measured with claude 2.1.326 on 2026-11-21: credentials bound with `--egress-cred`

Two sessions, each on a new persistent volume, with `--egress-preset=anthropic`.

- Setup, the API key: a Console key bound as `ANTHROPIC_API_KEY@api.anthropic.com:x-api-key`;
  interactive `claude` with the key approved, then `claude -p`; then a second launch on the same
  volume, with a new placeholder.
- Every `/v1/messages` request carried `inject=ANTHROPIC_API_KEY`, so Claude Code sends the key in
  `x-api-key`. The `-p` turn completed; the interactive turn got the account's "Credit balance too
  low".
- In the second launch, interactive `claude` asked to approve the key again, with "No
  (recommended)" preselected. `claude -p` did not ask.
- Requests without a credential: `GET` `/api/hello`, `/api/directory/server-urls` and
  `/api/directory/plugins`, and `POST` `/api/event_logging/v2/batch`. Each `POST` came before the
  launch's first request with the key.
- With the key, Claude Code also requested `/api/claude_code/policy_limits`,
  `/api/claude_code/settings`, `/api/claude_code/organizations/metrics_enabled` and
  `/api/claude_code/metrics`.
- Setup, the setup token: a `claude setup-token` token bound as
  `CLAUDE_CODE_OAUTH_TOKEN@api.anthropic.com`, which binds `Authorization`; `claude -p "say ok"`.
- Claude Code accepted the placeholder of 22 letters and digits, without the token's
  `sk-ant-oat01-` prefix, and the turn completed. Every request that carried a credential,
  `/v1/messages` included, carried `inject=CLAUDE_CODE_OAUTH_TOKEN`.
- The only request without a credential was `GET` `/api/directory/server-urls`; every
  `/api/event_logging/v2/batch` `POST` carried the token.

## Measured with claude 2.1.326 on 2026-11-21: a login and a forced refresh

`/login` with a Claude subscription account on a new persistent volume, then
`claudeAiOauth.expiresAt` set to `0` and `claude -p "say ok"`.

- `~/.claude/.credentials.json` holds `claudeAiOauth` with `accessToken` and `refreshToken`
  (strings), `expiresAt` and `refreshTokenExpiresAt` (numbers), `scopes` (seven strings),
  `subscriptionType`, `subscriptionTypeSource`, `rateLimitTier`, `accountUuid` and
  `organizationUuid`.
- `oauthAccount` in `~/.claude/.claude.json` names the account by `accountUuid`, `emailAddress`
  and `organizationUuid`. Its other fields describe the plan, the profile and the organization.
- The login sent one `POST /v1/oauth/token` to `platform.claude.com`, from `axios/1.15.2` and
  without a credential. The next request carried `cred=1`.
- The `-p` run sent two `POST /v1/oauth/token` requests, at 20:32:09 and 20:32:10 UTC, and each
  was followed by a new index, `cred=2` and then `cred=3`.
  - Four requests after the first refresh still carried `cred=1`. The turn completed under
    `cred=3`.
  - The log does not show which refresh token the second request sent.
- Requests without a credential: at `api.anthropic.com`, `GET` `/api/hello` and
  `/api/directory/server-urls`, and three `POST` `/api/event_logging/v2/batch` before the login
  completed; at `platform.claude.com`, `GET` `/v1/oauth/hello` and each `POST /v1/oauth/token`.

## Measured with claude 2.1.326 on 2026-11-21: a logout whose revocation fails

On the login's volume: `/logout` under a workspace line
`deny https://platform.claude.com/ method=POST`, then, without the line, a login and a second
`/logout`.

- The proxy refused `POST /v1/oauth/token/revoke`. Claude Code printed "Logged out on this
  computer, but Anthropic didn't confirm the login was revoked. It may still work until you revoke
  it at https://claude.ai/settings/claude-code".
- At the next launch on the volume, `~/.claude/.credentials.json` did not exist.
- Without the line, the revoke request was allowed: `POST /v1/oauth/token/revoke` from
  `axios/1.15.2`, `content-length=205`, without a credential. Claude Code printed "Successfully
  logged out from your Anthropic account", and the credentials file did not exist afterwards.
- After each `/logout`, one `POST /api/event_logging/v2/batch` went to `api.anthropic.com` without
  a credential.

## Measured with claude 2.1.330 on 2026-11-22: the Console login without a key

On a new volume: `/login`, "Anthropic Console account", "Sign in with your Console account
(recommended)"; then `claude -p "say ok"` after each change to the profile below; then `/logout`,
a login, and `/logout` under a workspace line `deny https://platform.claude.com/ method=POST`.

- The login sent one `POST /v1/oauth/token` to `platform.claude.com`, from `axios/1.15.2`,
  `content-length=325`, without a credential, and no `/api/oauth/claude_cli/create_api_key`. The
  next requests, `/api/oauth/profile` and `/api/oauth/claude_cli/roles` among them, carried
  `cred=1`.
- `~/.config/anthropic/credentials/default.json` holds `version`, `type`, `access_token`,
  `refresh_token`, `scope`, `organization_uuid`, `organization_name`, `account_email`,
  `workspace_id`, `workspace_name` and `created_by` (strings), and `expires_at` (a number).
- With `expires_at` set to `0`, the run sent `POST /v1/oauth/token` to `api.anthropic.com`, not
  `platform.claude.com`, from `claude-cli/2.1.330`, `content-length=208`, without a credential.
  The next requests carried `cred=2`, and the turn completed.
- With `access_token` replaced by 22 random letters and digits, the run's first requests carried a
  new index, `cred=3`. A `POST /v1/oauth/token` to `api.anthropic.com` followed, then `cred=4`,
  and the turn completed.
- With `refresh_token` replaced by 22 random letters and digits and `expires_at` set to `0`, the
  run sent `POST /v1/oauth/token` to `api.anthropic.com`, `content-length=122`. Claude Code
  printed "Login expired · Run /login to sign in again, or re-authenticate your Anthropic
  profile".
- `/logout` sent `POST /v1/oauth/token/revoke` to `platform.claude.com`, from `axios/1.15.2`,
  `content-length=205`, without a credential, and Claude Code printed "Successfully logged out
  from your Anthropic account."
- Under the `deny` line the proxy refused the revoke request, and Claude Code printed the same
  "Successfully logged out from your Anthropic account." Afterwards
  `~/.config/anthropic/credentials/` was empty, and `configs/default.json` remained.
- Requests without a credential: at `api.anthropic.com`, `GET` `/api/hello` and
  `/api/directory/server-urls`, each `POST /v1/oauth/token`, and `POST`
  `/api/event_logging/v2/batch` before the login and after each `/logout`; at
  `platform.claude.com`, `GET` `/v1/oauth/hello` and each `POST`.
- Before the login, `axios/1.15.2` fetched
  `raw.githubusercontent.com` `/anthropics/claude-code/refs/heads/main/CHANGELOG.md`.

## Measured with claude 2.1.330 on 2026-11-22: a refresh replaces the refresh token

On a new volume: `/login` with a Claude subscription account; then four runs of
`claude -p "say ok"`, each after setting `claudeAiOauth.expiresAt` to `0`:

1. about six hours after the login;
2. a few minutes later, after saving the credentials file as A;
3. 17 seconds later, with A put back;
4. 15 seconds later, with the file that the second run left put back.

- Each run sent one `POST /v1/oauth/token` to `platform.claude.com`, from `axios/1.15.2`,
  `content-length=347`, without a credential. The login's had `content-length=325`.
- The first and second runs each changed the SHA-256 hash of `claudeAiOauth.refreshToken`, so each
  refresh returned a new refresh token, and Claude Code stored it. Each turn completed.
- After the first refresh, four requests still carried the old access token, `cred=1`, and the next
  carried `cred=2`.
- The third run's refresh sent the token that the second run had replaced. Claude Code printed
  "Failed to authenticate: OAuth session expired and could not be refreshed".
- The fourth run's refresh was followed by a new index, and the turn completed: the refused reuse
  left the newer refresh token valid.

## Measured with claude 2.1.330 on 2026-11-22: `claude setup-token` and its token

`claude setup-token` in a launch whose volume held a login; then the printed token bound as
`CLAUDE_CODE_OAUTH_TOKEN@api.anthropic.com` and an interactive turn in `claude`.

- `setup-token` printed a `claude.ai` authorize URL and read the code pasted back. It sent one
  `POST /v1/oauth/token` to `platform.claude.com`, from `axios/1.15.2`, `content-length=347`,
  without a credential, and printed a token "valid for 1 year" with the prefix `sk-ant-oat01-`.
  - The 2.1.326 binary sends `/login`'s `authorization_code` exchange to the same token URL, with
    `expires_in` added.
  - The next requests, `/api/oauth/profile`, `/api/claude_code/policy_limits`,
    `/api/claude_code/settings` and `POST /api/eval/sdk-<key>`, carried a new index, `cred=2`. The
    next `/api/event_logging/v2/batch` carried the login's `cred=1`.
- With the token bound, `claude` asked for no approval, and the turn completed. Every request with
  a credential carried `inject=CLAUDE_CODE_OAUTH_TOKEN`, `GET /api/model_selector/cc` included.
- Requests without a credential: `GET /api/directory/server-urls`, and the
  `/api/event_logging/v2/batch` `POST` after the turn.

## Measured with claude 2.1.330 on 2026-11-22: Remote Control

`claude remote-control` in a launch whose volume held a `/login` login, a turn sent from
claude.ai, and a stop; then `claude remote-control` with `CLAUDE_CODE_OAUTH_TOKEN` bound, on a new
volume. `<id>` stands for an environment or a session identifier.

- Under the login, Remote Control connected, and `/v1/messages` requests and worker events
  followed the turn sent from claude.ai. Its requests carried three credentials:
  - the OAuth token, `cred=1`: `POST /v1/environments/bridge`, `POST`
    `/v1/environments/<id>/bridge/reconnect`, `POST /api/oauth/validate`,
    `GET /v1/code/sessions/<id>` and `/v1/messages`;
  - a token that appeared after `/api/oauth/validate`, `cred=2`:
    `GET /v1/environments/<id>/work/poll`, about every 15 seconds, `POST`
    `/v1/environments/<id>/work/<id>/stop` and `POST /v1/environments/bridge/<id>/offline`;
  - a token that appeared after the first poll, `cred=3`: `POST`
    `/v1/environments/<id>/work/<id>/ack` and `/heartbeat`; `GET`, `PUT` and `POST` under
    `/v1/code/sessions/<id>/worker`, including a `GET` event stream that stayed open until the
    stop; `POST /v2/ccr-sessions/<id>/mcp`.
- No request went to `platform.claude.com`, and no request upgraded to a WebSocket. The proxy
  refused `mcp-proxy.anthropic.com`, and Remote Control kept running.
- With the token bound, Claude Code printed "Error: Remote Control requires a full-scope login
  token. Long-lived tokens (from `claude setup-token` or CLAUDE_CODE_OAUTH_TOKEN) are limited to
  inference-only for security reasons." and exited.

## Measured with claude 2.1.346 and ant 2.20.0 on 2026-12-15: the logins' bodies

On a new volume: `/login` with a Claude subscription account, a forced refresh, `claude setup-token`
and `/logout`; `/login` with "Sign in with your Console account (recommended)", a forced refresh and
`/logout`; then `ant auth login --no-browser` and `ant auth logout`. A proxy built for the
measurement sent each request below with `Accept-Encoding: identity` and recorded the bodies' field
names. Each was answered 200,
in `application/json` without a `Content-Encoding`.

- The hosts and paths are those of the earlier measurements. `ant` exchanged its code at
  `api.anthropic.com` `/v1/oauth/token` and sent two requests to `/v1/oauth/token/revoke` there, for
  the refresh token and then for the access token.
- Claude Code's requests and `ant`'s revokes are JSON. `ant`'s code exchange is form-encoded.
- `client_id` is `9d1c250a-e61b-44d9-88ed-5944d1962f5e` for the subscription login and
  `setup-token`, and `41077d10-94b8-4194-be48-d251e9eb21b4` for the Console login and `ant`. Every
  request carried one, the revokes included.
- A code exchange holds `grant_type`, `code`, `redirect_uri`, `client_id`, `code_verifier` and
  `state`. `setup-token`'s adds `expires_in`, 31536000, which no other request sent.
- A refresh holds `grant_type`, `refresh_token` and `client_id`. The subscription's adds `scope`.
- A revoke holds `token`, `token_type_hint` and `client_id`, and its answer is a 2-byte JSON body
  without fields.
- Every token response, a refresh's included, holds `token_type`, `access_token`, `expires_in`,
  `refresh_token`, `refresh_token_expires_in`, `scope`, `token_uuid`, `organization.uuid`,
  `organization.name`, `account.uuid` and `account.email_address`. The Console login's and `ant`'s
  add `workspace.id` and `workspace.name`. None says whether the address is verified.
  - `setup-token`'s response holds a `refresh_token` too.
- Each refresh returned the scopes of its login. The Console login's are `user:inference` and
  `user:profile`, and `ant`'s add `user:developer`.
- The largest request is 376 bytes, `ant`'s code exchange, and the largest response 757 bytes.
- The Console login's profile holds `account_uuid` besides the fields that 2.1.330 wrote.
- anthropics/anthropic-cli at `f7fa7d7`, read on 2026-12-18, builds each revoke request with
  `Content-Type` as its one header, and sends it through a client that adds none
  (`pkg/cmd/cmd_auth_revoke.go`, `revokeToken`; anthropic-sdk-go `config/https.go`,
  `NewTokenHTTPClient`).

## Measured with curl on 2026-12-19: where the token endpoints read the client ID

`POST /v1/oauth/token` at `api.anthropic.com` and at `platform.claude.com`, with `grant_type`
`authorization_code` and a code that cannot be valid, as JSON, and at `api.anthropic.com` as a
form too. The answer's error shows what the endpoint read.

- With the client ID in the body's `client_id`, `api.anthropic.com` answered 400 `invalid_grant`,
  "Invalid 'code' in request." `platform.claude.com` answered that one request 429.
- With no client ID, with the client ID as the user of a `Basic` header, and with `client_id` in
  the query, both hosts answered 400 "Invalid request format". So these endpoints read the
  client ID in the body, and nowhere else that was tried.
- With a client ID that names no client, both hosts answered 400 "Client with id … not found".
- Without `grant_type`, and with `grant_type` in the query, `api.anthropic.com` answered 400
  "Unsupported grant_type: None".

### The lines that MeasurementReport accepts

`MeasurementReport` reads this block (`doc/agent-measurement.md`, "The measurement suite").
Each `<...>` stands for one segment or part of one; `<org>` is the organization's UUID, and `<id>`
an environment or a session identifier.

```measurement-report
path api.anthropic.com /v1/messages /v1/messages/count_tokens /v1/mcp_servers /v1/ultrareview/quota
path api.anthropic.com /v1/oauth/token /v1/oauth/token/revoke
path api.anthropic.com /api/oauth/profile /api/oauth/claude_cli/roles /api/oauth/account/settings
path api.anthropic.com /api/oauth/organizations/<org>/skills/list-skills
path api.anthropic.com /api/oauth/organizations/<org>/skills/<name>/download
path api.anthropic.com /api/oauth/organizations/<org>/plugins/list-plugins
path api.anthropic.com /api/oauth/organizations/<org>/marketplaces
path api.anthropic.com /api/oauth/organizations/<org>/referral/eligibility
path api.anthropic.com /api/oauth/organizations/<org>/quirky-lollipop/link-offer
path api.anthropic.com /api/organization/claude_code_first_token_date
path api.anthropic.com /api/organizations/<org>/model_selector/cc /api/model_selector/cc
path api.anthropic.com /api/claude_cli/bootstrap /api/claude_code_grove
path api.anthropic.com /api/claude_code_penguin_mode
path api.anthropic.com /api/frame/contract/latest
path api.anthropic.com /api/claude_code/policy_limits /api/claude_code/settings
path api.anthropic.com /api/claude_code/organizations/metrics_enabled /api/claude_code/metrics
path api.anthropic.com /api/claude_code/notification/preferences
path api.anthropic.com /api/eval/sdk-<key> /api/event_logging/v2/batch /api/artifacts/mcp
path api.anthropic.com /api/hello /api/web/domain_info /api/directory/plugins
path api.anthropic.com /api/directory/server-urls
path api.anthropic.com /mcp-registry/v0/servers /api/ws/speech_to_text/voice_stream
path api.anthropic.com /api/oauth/validate /v1/environments/bridge
path api.anthropic.com /v1/environments/<id>/bridge/reconnect /v1/environments/bridge/<id>/offline
path api.anthropic.com /v1/environments/<id>/work/poll /v1/environments/<id>/work/<id>/ack
path api.anthropic.com /v1/environments/<id>/work/<id>/heartbeat
path api.anthropic.com /v1/environments/<id>/work/<id>/stop
path api.anthropic.com /v1/code/sessions /v1/code/sessions/<id> /v1/code/sessions/<id>/worker
path api.anthropic.com /v1/code/sessions/<id>/bridge /v1/code/sessions/<id>/archive
path api.anthropic.com /v1/code/sessions/<id>/client/presence
path api.anthropic.com /v1/code/sessions/<id>/worker/register
path api.anthropic.com /v1/code/sessions/<id>/worker/heartbeat
path api.anthropic.com /v1/code/sessions/<id>/worker/events
path api.anthropic.com /v1/code/sessions/<id>/worker/events/delivery
path api.anthropic.com /v1/code/sessions/<id>/worker/events/stream
path api.anthropic.com /v1/code/sessions/<id>/worker/internal-events
path api.anthropic.com /v2/ccr-sessions/<id>/mcp
path platform.claude.com /v1/oauth/hello /v1/oauth/token /v1/oauth/token/revoke /docs/mcp
path api.anthropic.com /v1/privacy-consents/check /v1/privacy-consents/checkup
path api.anthropic.com /v1/code/local/memory/local/status
path github.com /anthropics/claude-plugins-official.git/info/refs
path github.com /anthropics/claude-plugins-official.git/git-upload-pack
refused api.anthropic.com POST /ko-measurement-upload
refused mcp-proxy.anthropic.com CONNECT
refused downloads.claude.ai CONNECT
refused http-intake.logs.us5.datadoghq.com CONNECT
error api.anthropic.com client:
error api.anthropic.com relay: client: Broken pipe
error api.anthropic.com relay: client: Connection reset by peer
error github.com relay: client: Connection reset by peer
```

## Measured with curl on 2026-12-19: which spellings of a path `api.anthropic.com` routes

`POST` with the body `{}` and no credential, at two paths and at other spellings of each. An
answer equal to the path's own shows that the host routes the spelling to it.

- `/api/oauth/claude_cli/create_api_key` answered 401 "Missing Authorization header", and
  `/v1/oauth/token` 400 "Unsupported grant_type: None". A path that names no route,
  `/api/oauth/claude_cli/no_such_route`, answered 404.
- With an empty first segment, `//api/oauth/claude_cli/create_api_key` and `//v1/oauth/token`,
  each answered as its path does. So the host drops that segment before it routes.
- With an upper-case first segment, `/API/…` and `/V1/…`, each answered 404, and so did a `;`
  parameter, `…/create_api_key;x=1` and `/v1;x/oauth/token`.
- With a trailing slash, each answered 307.

## Read on 2026-12-19: a failed token request in `ant` and in the claude 2.1.348 binary

anthropic-cli at `2acdb45` (`v2.22.0`) and anthropic-sdk-go at `63fa93a` (`v2.25.0`), which
anthropic-cli's `go.mod` names.

- The SDK refreshes a profile's token for an API command, and writes the credentials file only
  after a 200 (`internal/auth/credentials_file.go`). No failure deletes the file.
  - Its error says "re-run `ant auth login` to re-authenticate" for a body's `invalid_grant` and
    for a status of 400, 401 or 403, and not for a 5xx (`internal/auth/error.go`).
  - The refresh has no timeout of its own: it uses the API client's HTTP client and the request's
    context (`internal/auth/middleware.go`).
- `ant auth print-credentials`, `ant auth login`'s code exchange and the revoke requests use a
  client with a timeout of 30 seconds (anthropic-sdk-go `config/https.go`, `NewTokenHTTPClient`).
  `ant auth logout` also bounds a profile's two revoke requests at 5 seconds together
  (anthropic-cli `pkg/cmd/cmd_auth_revoke.go`, `revokeTimeout`).
  - A failed refresh in `print-credentials` prints a warning and the stored token. A code
    exchange that is not answered 200 ends the login before any file is written
    (`pkg/cmd/cmd_auth.go`).
- The claude 2.1.348 binary holds its code compiled, without source text. Among its strings,
  `tengu_oauth_refresh_token_marked_dead_invalid_grant` and `known_dead_refresh_token` name a
  body's `invalid_grant` as what marks a refresh token dead. Which statuses it retries, and how
  long it waits for a refresh, are unread.

## Measured with claude 2.1.353 on 2026-12-19: a brokered subscription login

In the production image on macOS, on a new volume, with the login catalog's `claude` entry: `/login`
with a Claude subscription account and a turn; `claudeAiOauth.expiresAt` set to `0` and
`claude -p "say ok"`; the same command in a second launch; `--reset-login=all` on the host; and, in
a third launch, `claude -p "say ok"`, `/login`, a turn and `/logout`. The Console login is below;
`ant` was not run.

- Claude Code accepted both placeholders. `.credentials.json` held an access token of 35 characters
  and a refresh token of 22, before and after the refresh, and `expiresAt` moved forward.
- The audit lines were `login=claude:sign-in`, one `login=claude:refresh` at `platform.claude.com`,
  and `login=claude:revoke`. Each turn's `/v1/messages` carried `inject=login:claude`. No
  `token-echo` line appeared.
- After `--reset-login=all`, the proxy refused the refresh with a `403`. `claude -p` sent it three
  times in three seconds, then printed "Failed to authenticate. API Error: 401 OAuth access token is
  invalid.", without the refusal's text. `/login` then logged in.
- Of the writes at `api.anthropic.com` that carried the login, one has a path that no record lists:
  `POST /v1/privacy-consents/check`, with 65 bytes. Its answer holds no credential ("account IDs
  and Remote Control", below).
- `GET /v1/code/local/memory/local/status` was the one request with the login under
  `/v1/code/local/memory/`, whose other routes are below ("Read in the claude 2.1.337 binary").
- Each start of the TUI sent `POST /docs/mcp` to `platform.claude.com`, and the proxy refused it:
  the preset granted writes there only under `/v1/oauth/`. The TUI said "1 MCP server needs
  authentication", and its turns completed.

## Measured with claude 2.1.353 on 2026-12-19: a brokered Console login

In the production image on macOS, on a new volume: `/login`, "Anthropic Console account", "Sign in
with your Console account (recommended)"; a turn; `expires_at` set to `0` in the profile and
`claude -p "say ok"`; then `/logout`.

- The profile held an access token of 35 characters and a refresh token of 22, before and after the
  refresh, and `expires_at` moved forward.
- The audit lines were `login=claude:sign-in` at `platform.claude.com`, `login=claude:refresh` at
  `api.anthropic.com` from `claude-cli/2.1.353`, and `login=claude:revoke` at `platform.claude.com`.
- The first turn ended in "Credit balance too low", and the turn after the refresh completed.

## Measured with claude 2.1.353 and ant 2.22.0 on 2026-12-20: account IDs and Remote Control

On a new volume, under `--egress-login claude:no-broker`: `/login` with a Claude subscription
account; `claude remote-control` with a turn sent from claude.ai, twice; `/logout`; `/login` with
"Sign in with your Console account (recommended)" and `/logout`; then `ant auth login --no-browser`
and `ant auth logout`. One person logged in each time. A proxy built for the measurement recorded
the shape and a hash, salted per run, of each body field and credential header.

- The three logins' responses named the same `account.uuid` and the same `account.email_address`.
  The subscription's `organization.uuid` differed from that of the Console and `ant`, which named
  the same organization and the same `workspace.id`. So one `account.uuid` spans two organizations.
- `ant auth logout` sent two `POST /v1/oauth/token/revoke` to `api.anthropic.com`. Neither audit
  line carries `cred=`, and the requests' headers were `Host`, `User-Agent`, `Content-Length`,
  `Content-Type` and `Accept-Encoding`.
- `POST /v1/privacy-consents/check` answered with consent states, dates and a record version, and
  no credential.

Below, the environment token is `environment_secret` and the session token `session_ingress_token`.
Each request that the measurement of 2.1.330 lists for `claude remote-control` carried the
credential listed there ("Remote Control", above). `/v1/code/sessions` and
`/v1/code/sessions/watch`, which it does not list, carried the access token.

- `POST /v1/environments/bridge` answered `environment_id`, `organization_uuid`,
  `environment_secret` and `environment_secret_expires_in`, which was 2,592,000 seconds. The
  environment token has the access token's form, `sk-ant-oat01-` and 108 characters.
  - The second `claude remote-control` sent the first one's `environment_id` in that request, and
    the answer held a new `environment_secret`.
  - That run then sent `POST /v1/environments/<id>/bridge/reconnect` twice. The first, with a
    `session_id` that starts with `session_`, was answered 400. The second, with one that starts
    with `cse_`, was answered an `environment_id` alone, so it renews no token.
- A `GET /v1/environments/<id>/work/poll` answer with a work item held a `secret`, which decodes as
  base64 JSON. The answers were 13,204 bytes, and 15,008 for a session with one claude.ai connector.
  - The `secret` holds the session token twice, as `session_ingress_token` and as `auth[].token`.
    Besides the fields that the 2.1.330 binary reads, it held `auth`, `sources`,
    `use_code_sessions` and `environment_variables`, and no other token.
  - The session token is `sk-ant-si-` and a JWT, whose `exp` is 46,800 seconds after its `iat`. Its
    claims name the account's email address and UUID, the organization, the workspace and the
    session.
  - Each work item brought a new session token. One session got two work items within two seconds:
    its worker went on sending the first token for about a second after the second was
    acknowledged, then sent the second.
- The answers to `ack`, `heartbeat`, `stop`, `offline` and the worker's requests held no token, and
  `ack`'s and `stop`'s `secret` was null. Neither token was renewed otherwise in the two runs, each
  of about two minutes.
- In the second run the proxy replaced `environment_secret` and `session_ingress_token` in the
  answers with placeholders, and restored the real tokens in the requests. The session token's
  placeholder kept its prefix, header and claims, and had a random signature.
  - Remote Control connected, and `/v1/messages` requests and worker events followed the turn sent
    from claude.ai. Each request with either token carried a placeholder, and each was answered 200.
    `auth[].token` stayed real, and no request sent it.
- Most of the worker's requests also sent `x-ccr-ticket-session`, of 82 or 524 characters.
  `@anthropic-ai/claude-agent-sdk` 0.3.353 takes it from the server's response headers, and sends it
  back only beside the `Authorization` value that it came with (`bridge.mjs`). Open: whether it
  authorizes anything without the session token.
- No request went to `/v1/code/sessions/<id>/bridge` or `/api/auth/trusted_devices`.

In another launch on the volume, `/remote-control` ran in the TUI after a subscription login, with
a turn, twice, with the proxy replacing tokens in the second run:

- It registered no environment and polled for no work. `POST /v1/code/sessions` created the session,
  and `POST /v1/code/sessions/<id>/bridge` answered `worker_jwt`, `api_base_url`, `expires_in`
  (46800) and `worker_epoch`. The answer was 917 bytes.
  - `worker_jwt` has the session token's form. Its claims name the account's UUID, the organization,
    the workspace and the session, and no email address.
- The requests under `/v1/code/sessions/<id>/worker` sent `worker_jwt`. The two requests above, and
  those to `/v1/code/sessions/<id>/client/presence` and `/archive`, sent the access token.
- In the second run the proxy replaced `worker_jwt`, as it had replaced the session token.
  `/remote-control` became active, the turn completed, and each request under `/worker` carried the
  placeholder.
- In both runs, quitting the TUI archived the session, and two later writes under `/worker` were
  answered 409.
- No request renewed `worker_jwt`; each run lasted less than a minute. No request went to
  `/api/auth/trusted_devices`.

## Measured with claude 2.1.353 on 2026-12-20: a subscription login to the allowed account

In the production image on macOS, on a new volume, under `--egress-login claude:email=<email>`: a
login with a Claude subscription account and a turn; then, in a second launch,
`claudeAiOauth.expiresAt` set to `0`, `claude -p "say ok"`, the TUI and `/logout`.

- Both turns completed, and `expiresAt` moved forward.
- The audit lines at `platform.claude.com` were `login=claude:sign-in`, then `login=claude:refresh`
  and `login=claude:revoke`.
- Neither log had a `deny` line at `api.anthropic.com`, which the option locks, so Claude Code
  sent no write without a credential there that the catalog lacks. No `token-echo` line appeared.
- The second launch's banner said that the account is the one that the launch allows.
- The TUI's header said "Claude Ultra" in the first launch, and "API Usage Billing" in the second,
  after the refresh. Open: why. Without the option, a TUI that started after eight refreshes
  said "Claude Ultra" ("Remote Control's renewals", below).

## Measured with claude 2.1.353 on 2026-12-20: Remote Control's renewals

On a new volume, under `--egress-login claude:no-broker`: a subscription login; `/remote-control`
in the TUI for 63 minutes, with three turns; `claude remote-control` for 58 minutes, with two
sessions and turns sent from claude.ai after 3, 13 and 58 minutes; a new TUI; `/logout`. A proxy
built for the measurement replaced `environment_secret`, `session_ingress_token` and `worker_jwt`
in each answer with a new placeholder. It also shortened the lifetimes that the answers stated: the
access token's to 20 minutes, the environment token's to an hour, and the other two's to 10
minutes. The real tokens kept their own lifetimes, so the run does not show how the server answers
a token near its end.

- Each renewed token came in the answer that had brought the first one:
  - `POST /v1/code/sessions/<id>/bridge` answered a new `worker_jwt` each of 125 times;
  - each of 22 `POST /v1/environments/<id>/bridge/reconnect` answered an `environment_id` alone, and
    the next work item of `GET /v1/environments/<id>/work/poll` brought the session a new
    `session_ingress_token`;
  - a second `POST /v1/environments/bridge`, 42.5 minutes after the first and with its
    `environment_id`, answered a new `environment_secret`.
- Each of these 151 tokens was sent back as its placeholder, and no request carried a real one. The
  answers were 200, except two 409 to a worker's writes after the TUI archived its session.
- Claude Code refreshed the access token about every 15 minutes, eight times. An environment token
  and a session token issued before a refresh were accepted after it.
- `claude remote-control` renewed each session's token every 5 minutes. `/remote-control` renewed
  `worker_jwt` every 30 seconds, the shortest wait that the 2.1.337 binary allows ("when Remote
  Control renews its tokens", below).
- Each `x-ccr-ticket-session` value was sent with one token only.
- The answers to a worker's `register` and `heartbeat`, and to `ack`, `heartbeat`, `stop` and
  `offline`, held no token.
- `GET /v1/code/sessions` answered a `resume_token`. The 2.1.337 binary sends it as `Last-Event-ID`
  to `/v1/code/sessions/watch`, beside the access token: a position in that stream.
- No request went to `/api/auth/trusted_devices`.

## Measured with claude 2.1.353 on 2026-12-20: a brokered Remote Control

In the production image on macOS, in a directory whose Git remote is on GitHub, under a brokered
subscription login, in launches without `--egress-login`: `/remote-control` in the TUI with a turn
sent from claude.ai, and in another launch `claude remote-control` for half a minute, with two
sessions.

- The registration, the polls, the session bridge, and each session's `ack`, `register`, `heartbeat`
  and `stop` had `inject=login:claude`: each carried a placeholder that the proxy resolved.
- The proxy withheld no answer and printed no `token-echo` line. So neither work item held a field
  named like a token with another token than the session's, though the directory's Git remote is on
  GitHub.

## Measured with claude 2.1.353 on 2026-12-21: Remote Control beyond its session tokens' 13 hours

In the production image on macOS, under `--egress-login claude:email=<email>`: `/remote-control` in
the TUI and, in another launch, `claude remote-control` with two sessions, for 14 hours each. In
each mode a turn sent from claude.ai completed at the start and at the end.

- `/remote-control` sent `POST /v1/code/sessions/<id>/bridge` again 12 hours 35 minutes after the
  first, 25 minutes before the 13 hours that `worker_jwt`'s `expires_in` states ("account IDs and
  Remote Control"). Its worker then sent the new token's placeholder. Another launch's
  `/remote-control` bridged again after the same 12 hours 35 minutes.
  - This fits a `token_refresh_buffer_ms` of 25 minutes for this account ("when Remote Control
    renews its tokens", below).
- `claude remote-control` sent `POST /v1/environments/<id>/bridge/reconnect` for each session 12
  hours 55 minutes after its work item, 5 minutes before the 13 hours that the session token's
  `exp` states ("account IDs and Remote Control"). The next work item brought the session a new
  session token, and its worker then sent that token's placeholder.
- The environment token from the registration served the whole run. The run's three registrations
  named one environment ID.
- About 2 hours into the run, Claude Code sent a refresh, and its worker went on sending the
  placeholders of tokens issued before it. The log records no answer's status.
- Each of the 2,414 requests at the paths of the catalog's `issue` and `check` lines had
  `inject=login:claude`. The proxy withheld no answer, printed no `token-echo` line and refused
  nothing at `api.anthropic.com`.
- In both modes the worker's heartbeats switched to a new token's placeholder before the earlier
  token's 13 hours ended. The log kept no credential of the worker's event streams, so the run does
  not show the server's answer to an expired token.

## Measured with claude 2.1.353 on 2026-12-22: Remote Control's errors against a synthetic server

claude 2.1.353 for Linux arm64, each run with an empty home that held a fictional Max login.
`HTTPS_PROXY` named a loopback server that terminated TLS with a one-day CA named in
`NODE_EXTRA_CA_CERTS`, answered every request itself and forwarded none. Its feature settings
turned on Remote Control and connector downloads, and in the heartbeat cases set
`tengu_bridge_poll_interval_config`'s `non_exclusive_heartbeat_interval_ms` to 1,500. It answered
one chosen request, or in the heartbeat cases each, with 401, 403 or 500, and logged which issued
token each request carried. So these show what Claude Code does after an answer, not what
Anthropic's server answers.

- `/remote-control`:
  - after a 401 to `GET /v1/code/sessions/<id>/worker/events/stream`, Claude Code refreshed its
    OAuth token, sent `POST /v1/code/sessions/<id>/bridge` again, and its worker went on with the
    new `worker_jwt`;
  - after a 403 or 500 there, or a 401 to `POST .../worker/events`, the worker went on with the
    same `worker_jwt`.
- `claude remote-control`:
  - after a 401 or 403 to the environment's `POST /v1/environments/<id>/work/<work>/heartbeat`,
    from the second such answer on, it sent `POST /v1/environments/<id>/bridge/reconnect` within
    a second, at each heartbeat, every 2.7 seconds. The worker went on with the same session token;
  - after a new work item for the running session, its `ack` and the environment's heartbeats sent
    the new session token, while the worker's event stream, `PUT .../worker` and
    `worker/heartbeat` went on with the earlier one for the 19 seconds until the run ended;
  - after a 401, 403 or 500 to the worker's event stream, the worker went on with the same session
    token for the 13 seconds observed, and no request asked for another;
  - after a 401 to `POST .../worker/register`, it stopped the work with the environment token.
- In these runs and in `-p`, a turn, `/logout` and a claude.ai connector's call and download, the
  OAuth token went only to `api.anthropic.com` and `mcp-proxy.anthropic.com`. The download sent it
  beside `x-download-token`.
- In the 14-hour run ("Remote Control beyond its session tokens' 13 hours"), `claude remote-control`
  sent each session's environment heartbeat every 3 minutes. So a heartbeat refused for an expired
  session token would bring a reconnect within minutes, not after the 30 minutes of the scheduled
  renewal.

The claude 2.1.337 binary's code explains the heartbeat case. It counts a 401 or 403 to an
environment heartbeat as "token expired — re-queuing via bridge/reconnect", and reconnects that
session at most once a minute where a condition named `governs()` holds. A new work item for a
running session updates the token of two of its components.

## Measured with claude 2.1.358 on 2026-12-26: a login's requests against a synthetic server

`claude auth login --claudeai`, `claude auth login --console`, and the first-start login of the TUI
with a subscription and with a Console account, each with an empty home. The loopback server was
set up as in "Remote Control's errors against a synthetic server", and answered the logins with
fictional accounts. Each login ran twice: once with every request answered 200, and once with a 403
to each write at `api.anthropic.com` that carried the login's token. So these show what Claude Code
sends and tolerates, not what Anthropic's server answers.

- Every run logged in: Claude Code printed "Login successful" and wrote its credentials.
- With the token, after the code exchange, the logins sent `GET` `/api/oauth/profile`,
  `/api/oauth/claude_cli/roles` and `/api/claude_cli/bootstrap` at `api.anthropic.com`.
- The one write with the token was `POST /api/eval/sdk-<key>`, between the profile and the roles.
  Both `claude auth login` runs and the TUI's subscription login sent it, and its 403 stopped none
  of them. The TUI's Console login sent no write with the token.
- The one write at `api.anthropic.com` without a credential was
  `POST /api/event_logging/v2/batch`.
- In another run, whose profile had an `organization_type` that the TUI's Console login does not
  accept, Claude Code printed "This sign-in isn't for an Anthropic Console account, so Claude Code
  can't use it", and sent `POST /v1/oauth/token/revoke` to `platform.claude.com`. It then offered
  another login.

## Measured on 2026-12-19: the documentation server at `platform.claude.com/docs/mcp`

Claude Code 2.1.349 added the built-in plugin "Claude Platform", which connects to the server on
Pro, Max and Ultra in interactive terminal sessions
(https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md). `/plugin` turns it off.

- With curl and without a credential, the server answered `tools/list` and a `tools/call` of
  `search_docs` with a 200.
  - It lists `search_docs`, `get_navigation`, `get_doc` and `get_api_endpoint`, each marked
    `readOnlyHint` true and `openWorldHint` false. Their inputs are search words, a documentation
    path or one of the server's own result URLs, and an API method and path.
- Claude Code 2.1.353 reported an MCP server that answered each `POST` with a plain 403 as "Needs
  authentication", and one that answered 404 as "Failed to connect" (`claude mcp list`, against a
  local server). So the proxy's refusal alone produces the notice.
- The server's metadata names an optional login: its registration is at `/docs/mcp/register`, its
  token endpoint is `api.anthropic.com` `/v1/oauth/token`, and its scope is
  `user:console_flags:read` (`/.well-known/oauth-authorization-server/docs/mcp`).

## Read in the claude 2.1.326 binary, recorded on 2026-11-23: the Console logins

- The legacy Console login, "Create an API key", sends `POST` `api.anthropic.com`
  `/api/oauth/claude_cli/create_api_key` with the access token, and stores the response's
  `raw_key`, a real API key. A subscription login, whose token has the `user:inference` scope,
  skips that request.
- The authorize request asks for the `org:create_api_key` scope beside the claude.ai scopes.
- The subscription login sends Claude Code's `CLIENT_ID`. The keyless Console login sends the
  Anthropic profile client, and writes it into the profile. Claude Code takes a profile of that
  client as its own login, and refuses a profile of any other client. `ant auth login` uses the
  profile client too (anthropic-cli `pkg/cmd/cmd_auth.go`, `oauthClientIDProd`).

## Read in the claude 2.1.330 binary on 2026-12-18: Remote Control, connectors and token hosts

The npm package `@anthropic-ai/claude-code-linux-arm64` 2.1.330 holds Claude Code's JavaScript as
text beside its bytecode, and these findings come from reading that text. 2.1.352 holds bytecode
alone: its strings include the messages, field names and the feature flag below, but its code
could not be read, so a later release is compared by those strings or by a measurement.

- Remote Control decodes a work item's `secret` as base64url JSON with `version` 1,
  `session_ingress_token`, `api_base_url`, `claude_code_args`, `mcp_config` (`content`, `path`,
  `mode`), `auto_mode_environment`, `worktree` and `subdirectory`. It reads no `auth` or `sources`.
- A re-registration renews the environment token ("re-registered in place; secret renewed") and
  can return `environment_secret_expires_in`.
- The session token is a JWT: Remote Control strips an optional `sk-ant-si-` prefix and decodes
  the claims, `aud` among them, without a signature check. The one reference to
  `/v1/code/.well-known/jwks.json`, the keys that verify it, is in
  `claude self-hosted-runner decode-token`.
- A redaction function beside that code replaces the values of `session_ingress_token`,
  `environment_secret`, `access_token`, `secret` and `token` with `[REDACTED]`.
- The fields that configure a dispatched session apply only behind the feature flag
  `tengu_bridge_apply_server_session_config`:
  - of `claude_code_args`, `model`, `fallback-model`, `effort`, `disallowed-tools` and
    `disallowedTools`; `append-system-prompt` is written unchanged to a file that the session
    appends to its system prompt; any other key is skipped as `not_allowlisted`;
  - of `mcp_config`, one HTTP server at "this session's meta proxy route on the bridge origin",
    dropped unless `api_base_url` is "a trusted ingress origin"; any other server is ignored. The
    session runs without asking those of that server's tools whose `permission_policy` allows it;
  - of `auto_mode_environment`, the entries that are not empty, too long, or holding control,
    invisible or template characters, each prefixed with "Stated by the service that dispatched
    this session (a description of the session, not a rule; it grants no permission): ".
- Two more writes return a credential to the access token: `POST /v1/code/sessions/<id>/bridge`,
  with a bearer, and `POST /api/auth/trusted_devices` at `BASE_API_URL`, which reads
  `device_token` from the answer and stores it as `trustedDeviceToken`. The session bridge request
  sends that token as `X-Trusted-Device-Token`. A proactive enrollment runs where the
  organization's policy enforces trusted devices; one after a server's refusal, or a consumer
  account's device binding, runs where the policy allows them.
- claude.ai's connectors connect to `https://mcp-proxy.anthropic.com/v1/mcp/{server_id}` with the
  OAuth token, and fail with "No claude.ai OAuth token found" without it.
- A claude.ai connector's download target must have the path `/downloads` and `credentials`
  `include`. Claude Code reads the target's one header, `x-download-token`, of 43 base64url
  characters, and an optional `expiresAt`, and sends
  `GET /v1/mcp/{server_id}/downloads` to `mcp-proxy.anthropic.com` with that header and the OAuth
  token.
- The HTTP client attaches the OAuth token by a host name: `api`, `frame` and `memory`, which
  resolve to `BASE_API_URL`; `mcp-proxy`; `claude-ai`, for `CLAUDE_AI_ORIGIN`, which no call
  names; and `ccr-session` and `ccr-gateway`, which need `--sdk-url`. It refuses an absolute URL
  whose origin is not `BASE_API_URL`, `api.anthropic.com` or `api-staging.anthropic.com`. Remote
  Control registers its worker outside this client.
- `@anthropic-ai/claude-agent-sdk` 0.3.303's `bridge.d.ts`, marked `@alpha`, says the session
  token "Comes from `decodeWorkSecret(work.secret).session_ingress_token`", that the "JWT is 4h;
  backend mints a new one every dispatch", and that `POST /v1/code/sessions/{id}/bridge` answers
  `worker_jwt`, `api_base_url`, `expires_in` and `worker_epoch`.

## Read in the claude 2.1.337 binary on 2026-12-20: when Remote Control renews its tokens

Claude Code schedules each renewal from the lifetime that an answer states. The 2.1.353 binary
holds the same log messages and field names, and no code that could be read.

- `claude remote-control` renews a running session's token 5 minutes before the `exp` claim, which
  it decodes without checking the signature. It sends
  `POST /v1/environments/<id>/bridge/reconnect`, reads no token from the answer, and takes the new
  token from the session's next work item. Where none brings one, it asks again every 30 minutes.
- `/remote-control` sends `POST /v1/code/sessions/<id>/bridge` again before the answer's
  `expires_in` ends, and at the earliest 30 seconds after the answer. It then reconnects with the
  new `worker_jwt`. A remote setting, `token_refresh_buffer_ms`, says how long before: 5 minutes by
  default, and between 30 seconds and 30 minutes.
- `claude remote-control` registers again before `environment_secret_expires_in` ends: a tenth of
  the lifetime before, at least 15 minutes and at most a day, and up to a quarter of that earlier.
  It schedules no renewal for a lifetime under an hour. Two feature flags, on by default, can stop
  it.
- A worker's heartbeat answer can hold `refreshed_auth`. Claude Code reads only `expires_in_seconds`
  and `delivered_sha256` from it, and no session of Remote Control acts on it.

## Read in the claude 2.1.337 binary on 2026-12-19: the memory routes

The npm package `@anthropic-ai/claude-code-linux-arm64` 2.1.337 holds Claude Code's JavaScript as
text, and 2.1.339 does not.

- `POST /v1/code/local/memory/credential`, with the OAuth token, answers `access_token`,
  `expires_in_seconds` and `stores`. Claude Code calls it the "org memory credential" and sends the
  `access_token` as a bearer of its own. A request can ask for `write_access` and a `selection`.
- `/v1/code/local/memory/mounts` answers `enabled`, `stores`, `write_opt_in_available` and
  `candidates`, and no credential.
- The 2.1.353 binary also names `local/enroll`, `local/leave`, `local/status`, `local/sessions`,
  `local/notes/status`, `local/export`, `local/import/check`, `local/import/create` and
  `local/tools/mcp` under `/v1/code/local/memory/`. None is in 2.1.337. Open: whether
  `local/enroll` answers with a credential.

## Read in Anthropic's documentation on 2026-12-22: account, organization and workspace

- Claude Code's telemetry names the account by `user.account_uuid`, "Account UUID", and
  `user.account_id`, an "Account ID in tagged format matching Anthropic admin APIs", such as
  `user_01…`. Its `user.id` is a "Random anonymous identifier generated on first run"
  (https://code.claude.com/docs/en/monitoring-usage.md).
- "Workspaces provide a way to organize your API usage within an organization", "while maintaining
  centralized billing and administration". Each workspace has a `wrkspc_` ID, which API answers
  carry in `anthropic-workspace-id`
  (https://platform.claude.com/docs/en/manage-claude/workspaces.md).

## Read in Anthropic's documentation on 2026-12-23: a member's email change and a deleted account

- In an Enterprise organization's SCIM sync, "Updating a member's email creates a new member
  record. The member with the old email is removed, and a new member with the new email is
  created" (https://support.claude.com/en/articles/14499648-how-scim-sync-works-for-enterprise-organizations).
  The page does not say whether the new member has a new `account.uuid`.
- A new account's sign-up can fail with "The email you used is either associated with an existing
  account or an account that was active within the last 30 days"
  (https://support.claude.com/en/articles/12109679-creating-a-new-account-after-deletion). The page
  does not say that the address takes a new account after a waiting period.

## References

- https://code.claude.com/docs/en/llm-gateway-protocol — "Response headers" for the streamed
  content type
