# Evidence for preset/github

[The defaults file](../../app/src/main/resources/defaults/preset/github) inspects
Copilot CLI's hosts on this evidence.
[`doc/agent-measurement.md`](../../../doc/agent-measurement.md) says how a client is measured,
and how much a report establishes.

## Copilot CLI

`copilot` 1.0.111, the image's version on 2026-11-11, at `api.githubcopilot.com` and the three plan
hosts. The "Documented" pages were read on 2026-09-28, and the issues under "Reported" on
2026-11-11, with each state as of that day.

- Documented: `proxyUrl` in the CLI's configuration reference, overridden by `HTTP_PROXY` or
  `HTTPS_PROXY`
  (https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference).
- The changelog lists:
  - the proxy variables from 0.0.336;
  - custom CA certificates loaded at startup from 1.0.40;
  - HTTP/1.1 as the default transport from 1.0.57, with `COPILOT_ENABLE_HTTP2=1` as the opt-in;
  - mTLS to an HTTPS proxy from 1.0.83.

  The changelog does not say how the CA is configured.
- Copilot's network troubleshooting page says that on Linux Copilot reads
  `/etc/ssl/certs/ca-certificates.crt`, the file the launch mounts its bundle over. The page does
  not say whether that covers the CLI
  (https://docs.github.com/en/copilot/how-tos/troubleshoot-copilot/troubleshoot-network-errors).
- Session sync is on by default. With `remote` "on" and `remoteExport` true in the configuration
  reference, Copilot sends the session to the user's GitHub account. The session-data page says
  what a session holds. SECURITY.md covers the export and `--no-remote-export` ("Not defended").
- Reported:
  - A model call is `POST /chat/completions` on the plan's host,
    `api.individual.githubcopilot.com` for one plan (github/copilot-cli #454).
  - The built-in GitHub MCP server is `/mcp/readonly` on the same plan host (github/copilot-cli
    #4408).
  - Under inspection, the two are distinct lines.
- The measurement below put the hosts under inspection by default. The client trusted the launch
  CA, and every request went over HTTP/1.1 with `COPILOT_ENABLE_HTTP2` unset.
  - The model path is `POST /responses` on `api.individual.githubcopilot.com`, and the GitHub MCP
    server is `POST /mcp/readonly` there.
- Still to measure: session sync, which waits for an account whose organization allows it, and
  the business and enterprise hosts, which wait for an account on those plans.

## Measured with copilot 1.0.111 on 2026-11-14

Signed in on an individual plan, under `deny-unless-allowed`.

- Modes: `copilot -p` with a shell call and a subagent that makes its own shell call;
  `copilot --resume -p` with a shell call; `copilot -p` with a read through the built-in GitHub MCP
  server; the interactive TUI in this repository, with three turns and a compaction, then `/login`
  and a message; the TUI with a turn under `deny-unless-selected`.
- Within each sign-in, every request to the plan host and `api.github.com` carried the same
  credential index: the token that `api.github.com` accepts also reaches the model host. The token
  from `/login` shows as a new index. No mode called the token exchange that the defaults allow.
- The TUI reads the repository's issues and pull requests, and its embeddings index, from
  `api.github.com`.
- The device code login polls `/login/oauth/access_token` until the user approves. Its codes and
  tokens travel in bodies, so its lines carry no `cred=`.
- `/logout` fails in the sandbox before any request: the client deletes the token through the
  Secret Service, and the container has no D-Bus session ("Failed to connect to address
  `unix:path=/run/user/<uid>/bus`").
- Under `deny-unless-selected` with only the token exchange granted on `api.github.com`, the refused
  `/copilot_internal/user` left every message refused: "Authentication token found but could not be
  validated". With the defaults' three reads, the turn completed, and `api.github.com` refused the
  TUI's repository reads, its release check and `/graphql`.
- Every request body declared a `Content-Length`.
- A task subagent asked for a model of its own, which the origin answered with
  `400 model_not_supported` for this plan. A general-purpose subagent, which takes the session's
  model, completed.
- The refusals:
  - the WebSocket upgrade at `/responses`, answered 403: the client tries once per turn, a
    subagent's included, and sends the turn's `POST /responses` at once;
  - the catalog's read-only `api.github.com` refuses `POST /graphql`, and the `POST` that indexes
    the repository. The TUI continues after both;
  - `telemetry.individual.githubcopilot.com` (telemetry), `exp.individual.githubcopilot.com`
    (experiments) and `cafe.github.com` (metrics), once or twice at each process start. Copilot
    works without them, and they are absent.
- The errors: at each process start, one `CONNECT` to each host that sent no byte before closing.
- No mode or turn failed. `/chat/completions` was called once, in the TUI session with the
  compaction.
- Unmeasured: the business and enterprise hosts, and session sync, which the account's organization
  policy turns off.

## Measured with copilot 1.0.113 on 2026-11-21: a token bound with `--egress-cred`

A fine-grained personal access token with read access to "Copilot Requests" and no repository
access, bound as `COPILOT_GITHUB_TOKEN@api.github.com`, which binds `Authorization`, with
`--egress-preset=github` and a new persistent volume; `copilot -p "say ok"`.

- Copilot accepted the placeholder that keeps the token's format, `github_pat_` followed by the
  token's length and character classes. `/copilot_internal/user`,
  `/copilot_internal/managed_settings`, `/copilot_internal/team_customizations` and
  `/repos/github/copilot-cli/releases` on `api.github.com` carried `inject=COPILOT_GITHUB_TOKEN`.
- `api.individual.githubcopilot.com` got the placeholder unsubstituted, with the same `cred=1`, on
  `POST /mcp/readonly` and `GET /meta`. Copilot then exited with "Authentication failed".
- `api.githubcopilot.com` got `GET /.well-known/oauth-protected-resource/mcp/readonly` without a
  credential, which ended in `relay: client: Broken pipe`.
- The refusals and the `CONNECT` errors are those of the 2026-11-14 measurement, with one more
  `CONNECT` error at `api.githubcopilot.com`.

## Measured with copilot 1.0.129 on 2026-12-20: the sign-in's bodies

On a new volume, on an individual plan: `/login` in the TUI and a turn; then `/login` again and a
turn, with a proxy built for the measurement replacing `access_token` in the sign-in's answer with a
placeholder. The proxy recorded the shape and a hash, salted per run, of each body field and
credential header.

- `/login` sends two requests to `github.com`, both form-encoded, with the client ID
  `Ov23ctDVkRmgkPke0Mmm` in the body and no `Authorization`. The answers are JSON:
  - `POST /login/device/code` sends `client_id` and `scope`, and is answered `device_code`,
    `user_code`, `verification_uri`, `expires_in` and `interval`;
  - `POST /login/oauth/access_token` sends `client_id`, `device_code` and `grant_type`
    `urn:ietf:params:oauth:grant-type:device_code`. Until the user approves, the answer is a `200`
    with `error` `authorization_pending`. Then it is `access_token`, `token_type` and `scope`.
- `access_token` is `gho_` and 36 characters. The answer names no account, states no lifetime and
  holds no refresh token.
- `GET /copilot_internal/user` at `api.github.com` names the account, as `login` and a numeric `id`.
- Copilot accepted a placeholder of the token's format, `gho_` and 36 random characters: the sign-in
  and the turn completed. After the sign-in, each credential that it sent was the placeholder, in
  `Authorization`, as `Bearer` or `bearer`, at `api.github.com` and
  `api.individual.githubcopilot.com`.
  - The release check at `api.github.com`, sent before that sign-in, carried the earlier token under
    the scheme `token`.
- No request went to `/copilot_internal/v2/token`.
- Copilot stored the token in `~/.copilot/config.json`, under two keys of `authTokens`:
  `https://github.com:<login>` and `https://github.com:<login>:github`.

### The lines that MeasurementReport accepts for Copilot CLI

`MeasurementReport` reads this block (`doc/agent-measurement.md`, "The measurement suite").
Each `<...>` stands for one segment.

```measurement-report
path api.individual.githubcopilot.com /responses /chat/completions /auto /models /meta
path api.individual.githubcopilot.com /mcp/readonly
path api.individual.githubcopilot.com /agents/swe/internal/memory/v0/enabled
path api.individual.githubcopilot.com /agents/swe/custom-agents/<owner>/<repo>
path api.github.com /copilot_internal/user /copilot_internal/managed_settings
path api.github.com /copilot_internal/team_customizations /repos/github/copilot-cli/releases
path api.github.com /repos/<owner>/<repo>/issues /repos/<owner>/<repo>/pulls
path api.github.com /repos/<owner>/<repo>/copilot_internal/embeddings_index
path github.com /login/device/code /login/oauth/access_token
path api.githubcopilot.com /.well-known/oauth-protected-resource/mcp/readonly
refused api.individual.githubcopilot.com GET /responses
refused api.github.com POST /graphql
refused api.github.com POST /repos/<owner>/<repo>/copilot_internal/embeddings_index
refused api.github.com GET /repos/<owner>/<repo>/issues
refused api.github.com GET /repos/<owner>/<repo>/pulls
refused api.github.com GET /repos/<owner>/<repo>/copilot_internal/embeddings_index
refused api.github.com GET /repos/github/copilot-cli/releases
refused telemetry.individual.githubcopilot.com CONNECT
refused exp.individual.githubcopilot.com CONNECT
refused cafe.github.com CONNECT
error api.individual.githubcopilot.com tunnel: expected 5 bytes, got 0
error api.github.com tunnel: expected 5 bytes, got 0
error github.com tunnel: expected 5 bytes, got 0
error api.githubcopilot.com tunnel: expected 5 bytes, got 0
error api.githubcopilot.com relay: client: Broken pipe
```

## OpenCode signed in to GitHub Copilot

Observed with opencode 1.19.5 on 2026-11-14, after its device-code sign-in to GitHub Copilot on the
account above. No OpenCode turn ran on Copilot: OpenCode lists only the models that `/models` marks
for the model picker, and the account's answer marked none.
[`openai-evidence.md`](openai-evidence.md) has OpenCode's documentation and its ChatGPT measurement.

- The sign-in sent the device code requests that the defaults allow. OpenCode stores the GitHub
  token itself, and sends it to the generic host's `/models` at each start.
- A launch that does not name github refuses that request, and OpenCode's turns on another
  provider complete.

### The lines that MeasurementReport accepts for OpenCode

```measurement-report
path api.githubcopilot.com /models
refused api.githubcopilot.com CONNECT
```

## Read in GitHub's documentation on 2026-12-22: tokens and accounts

- An OAuth app's token can expire: "Both the web application flow and the device flow support
  expiring tokens". Then "The access token expires after eight hours", and the answer adds a
  refresh token. A sign-in that requests `offline_access` gets "an expiring access token and a
  refresh token even if your app is not configured to use expiring tokens". From January 5, 2027,
  "newly registered GitHub Apps and OAuth apps on GitHub.com will only support expiring user access
  tokens" (https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps).
  - The answer that copilot 1.0.129 got held no lifetime and no refresh token ("the sign-in's
    bodies").
- Copilot CLI stores its token in the keychain "under the service name copilot-cli", and where no
  keychain is available it "prompts you to store the token in a plaintext configuration file, by
  default at ~/.copilot/config.json". `/logout` "removes the locally stored token but does not
  revoke it on GitHub"
  (https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli).
- "After changing your username, your old username becomes available for anyone else to claim"
  (https://docs.github.com/en/account-and-profile/concepts/username-changes). The REST API takes
  "their durable user ID instead of their login, which can change over time", and
  `GET /user` answers the token's account with `login` and `id`
  (https://docs.github.com/en/rest/users/users). The user's `id` "will never change for the user
  or be used to point to a different user"
  (https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/best-practices-for-creating-an-oauth-app,
  "Use the durable, unique id to store the user").

## Read in GitHub's documentation on 2026-12-23: identity checks and device-flow errors

From https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps:

- "Every time you receive an access token, you should use the token to revalidate the user's
  identity. A user can change which account they are signed into when you send them to authorize
  your app."
- The device flow's error codes include `authorization_pending`, which "occurs when the
  authorization request is pending and the user hasn't entered the user code yet", and
  `slow_down`: "When you receive the `slow_down` error, 5 extra seconds are added to the minimum
  `interval`." The page gives no status code; copilot 1.0.129's `authorization_pending` was a `200`
  ("the sign-in's bodies").

## Measured with copilot 1.0.129 on 2026-12-22: the scopes of the device sign-in

`copilot login --device-code --host https://localhost:<port>`, against a local HTTPS server that
recorded the request and answered `400`.

- `POST /login/device/code` sent `client_id` `Ov23ctDVkRmgkPke0Mmm` and `scope`
  `read:user,read:org,repo,gist,codespace,write:plugin_gateway_connections`. It asked for neither
  `offline_access` nor `user:email`.
- Open: whether the app issues expiring tokens on its own; the 1.0.129 sign-in's answer named no
  lifetime ("the sign-in's bodies").

## Measured with copilot 1.0.129 on 2026-12-22: the token against a synthetic server

Copilot ran on Linux arm64, with an empty home, `autoUpdate` false and no D-Bus session.
`HTTPS_PROXY` named a loopback server that terminated TLS under a one-day CA in
`NODE_EXTRA_CA_CERTS` and forwarded nothing. It answered the device sign-in of two fictional
accounts, `/copilot_internal/user` and one model. The runs were `copilot login --device-code`,
`copilot -p`, and the TUI with `/logout`. They show what Copilot sends and keeps, not what GitHub
answers.

- No run sent `/copilot_internal/v2/token`. Among the files of the package that the binary embeds,
  only its API schema and its SDK's types hold that path.
- A sign-in whose answer held `expires_in` 1, `refresh_token` and `refresh_token_expires_in`
  stored only `access_token`, and the turn two seconds later sent that token.
  - After 401s at `/chat/completions`, and at `/copilot_internal/user` too, Copilot sent no token
    request and kept the token. It printed "Authorization error. Your credentials may be expired or
    invalid. Run /login to sign in again."
  - The package's native module holds `refresh_token` twice, in MCP and `gh` credential messages.
- Copilot sent the token to the host that `/copilot_internal/user` named in `endpoints.api`: under
  `api.business.githubcopilot.com` and under `api.enterprise.githubcopilot.com`, `/meta`, `/models`
  and `/chat/completions` got it, and the turn completed. Without `endpoints`, it sent the token to
  `api.githubcopilot.com` `/models`, and the turn failed.
- `COPILOT_GITHUB_TOKEN`, then `GH_TOKEN`, then `GITHUB_TOKEN` took the stored token's place at
  every host. With a stored login and a `gh` whose `gh auth token` printed another token,
  `/copilot_internal/user` got `gh`'s token, and every other request the stored one.
  - When that request was answered `403`, or named another account, the turn completed with the
    stored token in `-p` and in the TUI. `/user list` listed only the stored account.
  - `~/.cache/copilot/copilot-user-cache.json` kept the other account's answer beside the stored
    account's.
  - With that cache deleted, `/copilot_internal/user` got the stored token first, and the turn
    completed as before.
  - When the answer for `gh`'s token named a business plan, its host and MCP, the turn went to the
    host named for the stored token, and MCP stayed off.
- A TUI turn sent `POST /cmc_internal/api/agents/sessions` to `api.github.com` with the token.
  Answered `403`, the turn completed.
- A second account's sign-in kept the first account's token: `authTokens` held both accounts' keys,
  `loggedInUsers` listed both, and the next turn sent the second account's token.
- `/logout` printed "Failed to remove token: Keychain error: Platform failure", also with
  `storeTokenPlaintext` set. It sent no request, the token stayed in `config.json`, and the next
  turn sent it.
- `copilot login --device-code --host https://<name>.ghe.com` signed in at `<name>.ghe.com`. The
  token went to `api.<name>.ghe.com` and to the host in `endpoints.api`, or without one to
  `api.githubcopilot.com`. The release check went to `api.github.com` without a credential.

## References

- github/copilot-cli `changelog.md`; #454, #4408 — proxy, CA and mTLS entries by version; a
  model path and the built-in MCP server's path on a plan host
