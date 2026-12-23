# Plan: brokering the agents' own logins

## Outcome

An agent signs in inside the sandbox as it does today, but the persistent volume holds placeholders
instead of the tokens that the catalog declares. The proxy rewrites the tokens in each sign-in and
refresh response to the volume's placeholders, and puts the real token back at the declared API
hosts and in the refresh request. The real tokens live in a store on the host side, one per
persistent volume.

- Today any process in the session reads an agent's refresh token from the persistent volume
  (SECURITY.md, "Agents' own provider logins"). The process can send the token out in an allowed
  request (SECURITY.md, "Exfiltration through allowed network traffic"), and the token then works
  from anywhere until its owner revokes it. A brokered login works only through this volume's
  proxies, at the catalog's hosts.
  - That holds once a sign-in has completed. While one runs, the session holds what completes it:
    the authorization code and its verifier, which Codex's device poll returns
    (`codex-rs/login/src/device_code_auth.rs`, `CodeSuccessResp`). A process that sends both out
    before the client exchanges them lets their receiver take the tokens elsewhere.
- In a launch that declares the login's account ("Declaring the account"), the session's own
  credential is the volume's placeholder. So the refusal at a credential-locked host
  (`design.md`, "Refusing another credential at a credential-locked host") covers a signed-in
  session too, not only a static token.
- A process in the session still uses the login through the proxy while the session runs. The
  proxy cannot tell the agent's request from another process's: the launched command is not a
  security principal (SECURITY.md, "What the persistent volume holds"), and the log's `client=` is
  the request's `User-Agent`. The placeholder works at the catalog's hosts alone, and the proxy
  refuses the known requests that would answer with a new credential ("The rewrite").

This plan reverses recorded decisions, and the commit that makes a reversal true rewrites the
decision where it stands (Delivery order, step 5). `design.md`, "Brokered agent logins", records
each reversal that Claude Code's login made true, with the reason why the earlier one no longer
holds. One remains: "Copilot CLI's `copilot login`" under "Left out" in `design.md`, "Credential
brokering at the egress proxy", once that login's measurement lands (Delivery order, step 6).

## Prior art

- nono passes the client's requests and rewrites the token responses, with a random placeholder per
  captured token (`docs/cli/features/sandboxed-oauth-logins.mdx`).
  - Its store is a file that keeps tokens for 90 days, capped at 4096 placeholders.
  - Concurrent sessions break each other: a proxy loads the store once and writes its whole map
    without a lock (nolabs-ai/nono #2087, #2299; the fix, #2088, was open on 2026-11-21).
- Docker Sandboxes answers the token endpoint itself and refreshes on the host. The sandbox sees
  fixed sentinels such as `sk-ant-oat01-proxy-managed`, in a credentials file that the host renders
  (docker/sandbox-kit-spec, `credential@1.md`, `oauth`).
  - Under its setting `claude.remoteControl`, "Remote Control environment and session credentials
    stay on the host", and it does not pass "remotely supplied environment variables or MCP
    configuration into the sandbox" (https://docs.docker.com/ai/sandboxes/agents/claude-code/).
    The page does not say what the sandbox receives in their place.
- Lens sandbox-core answers token and refresh requests with placeholders, and matches no
  `client_id`, since a public client sends one id for every user (lensapp/lens-sandbox-core #63).
- OpenShell's gateway alone refreshes, and requires a new sign-in after "an uncertain
  rotating-token exchange"
  (https://docs.nvidia.com/openshell/latest/how-it-works/providers/overview.md).
  - A long-running process failed after a refresh, because its placeholder named the expired token
    (ai-openshell/openshell #2777). The fix gives each workload "an opaque, identity-stable handle
    whose resolver value advances to the current token" (#2780).
- agent-mitm-proxy keeps Claude Code's real tokens in a vault file of its data directory and gives
  the sandbox random placeholders, opt-in (EddyPronk/agent-mitm-proxy #8, merged 2026-10-27).
  - It substitutes the access token at `api.anthropic.com`, `platform.claude.com` and
    `mcp-proxy.anthropic.com`, withholds `id_token`, and answers a refresh itself, sending one
    upstream only when the real access token nears expiry or draws a 401.
  - It lists Remote Control as not yet tested.
- egzo substitutes its placeholder at `mcp-proxy.anthropic.com` beside `api.anthropic.com`:
  without it, Anthropic refused the placeholder at the connectors with `CLAUDEAI_BEARER_REJECTED`
  (egzo-ai/egzo #86, merged 2026-11-03).
- Codex's app-server takes tokens from its client (`auth_mode` `chatgptAuthTokens`): the client
  holds the refresh token, and Codex asks it for fresh tokens (`ChatgptAuthTokensRefresh`,
  `codex-rs/app-server/src/external_auth.rs`). Not chosen:
  - the sandbox then holds a real access token until it expires;
  - the launcher would refresh under Codex's client identity;
  - the mode is experimental and serves app-server clients alone, not the TUI or `codex exec`
    (https://learn.chatgpt.com/docs/app-server.md, "Log in with externally managed ChatGPT
    tokens").

## The rewrite

nono's way, not Docker's: the proxy never builds a token request or writes a credentials file.
Answering the endpoint would make the proxy build each client's refresh request (client id, scope,
body format), render its credentials file, and call the endpoint under the agent's client identity,
all per release.

A closed catalog entry in the proxy image names, per agent login:

- the token endpoints, each an exact host and path, as the measurements list them: Claude Code's
  `platform.claude.com` `/v1/oauth/token`, and `api.anthropic.com` `/v1/oauth/token`, where its
  Console sign-in refreshes; Codex's `auth.openai.com` `/oauth/token` (`anthropic-evidence.md`,
  `openai-evidence.md`); and OpenCode's `auth.openai.com` `/api/accounts/oauth/token`, where its
  "Sign in with ChatGPT" exchanges and refreshes (OpenCode's
  `packages/core/src/plugin/provider/chatgpt.ts`).
  - Codex's device poll, `/api/accounts/deviceauth/token`, is no token endpoint: it answers with an
    authorization code that `/oauth/token` then exchanges (`codex-rs/login/src/device_code_auth.rs`,
    `CodeSuccessResp`);
- the path prefixes whose writes the check below reads: `/v1/oauth/` on `platform.claude.com` and
  on `api.anthropic.com`, and `/oauth/`, `/api/accounts/deviceauth/` and `/api/accounts/oauth/` on
  `auth.openai.com`.
  - The presets grant the login hosts, `platform.claude.com` and `auth.openai.com`, no write
    outside these prefixes but a `POST` at `platform.claude.com/docs/mcp`, Anthropic's
    documentation server, which answers without a sign-in (`anthropic-evidence.md`). The ruleset
    refuses that server's dynamic client registration at `/docs/mcp/register`, and a token endpoint
    that a release moves elsewhere on a login host, unless a workspace's rule grants a write there.
    A sign-in at a path that such a rule grants brings real tokens into the volume.
  - `api.anthropic.com` keeps its writes at the root, where it serves model traffic;
  - Codex's agent identity and its runtime agent instances, both off by default, write to
    `auth.openai.com` outside these prefixes, so the preset refuses them (`openai-evidence.md`,
    "Read in the codex source"). The first sends the access token to that host, where the
    placeholder does not resolve, so it fails under brokering with or without the grant;
- the revoke endpoints: those that the measured sign-outs called, Claude Code's
  `platform.claude.com` `/v1/oauth/token/revoke` and Codex's `auth.openai.com` `/oauth/revoke`;
  and `api.anthropic.com` `/v1/oauth/token/revoke`, where `ant auth logout` revokes the profile's
  refresh token and then its access token (anthropic-cli `pkg/cmd/cmd_auth_revoke.go`); and
  OpenCode's `auth.openai.com` `/api/accounts/oauth/revoke` (`chatgpt.ts`, `revokeURL`);
- the client's OAuth client IDs, which a public client sends in each token request's body. Where
  an entry names any, the proxy brokers only token requests that carry one: a refresh token is
  bound to the client that it was issued to (RFC 6749, section 6), so another client's grant must
  not share the login's placeholders. The proxy forwards another client's token request as sent,
  and its real tokens are refused as foreign where a launch's refusal applies ("Selection and the
  refusal"). The launch still brokers the login; `no-broker` is what turns brokering off.
  - Claude Code's entry names two: its `CLIENT_ID`, which its subscription sign-in sends, and the
    Anthropic profile client, which its Console sign-in sends and writes into the profile
    (2.1.326's binary). `ant auth login` uses the profile client too (anthropic-cli
    `pkg/cmd/cmd_auth.go`, `oauthClientIDProd`), so the proxy brokers it as the Console sign-in
    (below).
  - OpenCode's entry, `opencode`, names none: OpenAI issues a new `client_id` when a signed-out
    OpenCode signs in with ChatGPT (`openai-evidence.md`). Its token endpoint serves no
    Codex request, so the path selects the entry.
    - OpenAI documents that endpoint for open-source clients in general
      (https://developers.openai.com/siwc/token-sharing-open-source/sign-in.md), so another such
      application shares the login, and on one volume it and OpenCode sign each other out.
  - OpenCode's two other ChatGPT sign-ins, "Codex device code (legacy)" and "Codex browser
    (legacy)", send Codex's client ID to Codex's token endpoint, so the proxy brokers them as
    Codex's login. On one volume, such a sign-in signs Codex out, and a Codex sign-in signs the
    legacy OpenCode login out ("The login's account").
    - The proxy does not tell them apart, though OpenCode's `opencode/` `User-Agent` would let it
      (`packages/core/src/plugin/provider/openai.ts`, `headers`). "Sign in with ChatGPT" has a login
      of its own, and a user who needs both clients can give each a volume (`--persistent-volume`).
      After a release that dropped the header, a legacy sign-in would replace Codex's login again.
    - Refusing them is not chosen: users report that "Sign in with ChatGPT" fails on the Free plan
      (anomalyco/opencode #70594) and in a Business workspace that blocks the app (#60915).
    - OpenCode reads the account from the claims of the ID token, then of the access token, and
      checks no signature in these sign-ins (`openai.ts`, `extractAccountID`), so Codex's
      placeholders serve it. The browser sign-in is measured (`openai-evidence.md`), and the device
      code sign-in is not.
  - The `client_id` selects the catalog rule and proves nothing: a client identifier is no secret
    (RFC 6749, section 2.2). A launch's declaration says which account it trusts ("Declaring the
    account").
  - The proxy reads a request's client ID where a provider reads it: in the body's `client_id`,
    or as the user of a `Basic` header (RFC 6749, section 2.3.1). OpenAI's two token endpoints
    read it in either place, Anthropic's in the body only, and none of them in the query
    (`openai-evidence.md`, `anthropic-evidence.md`, "where the token endpoints read the client
    ID").
    - A proxy that read the body only would forward an exchange with Codex's client ID in the
      header as another client's. A process that holds a sign-in's code and verifier would then
      receive that sign-in's real tokens. It can also send the code and verifier out ("Outcome"),
      but that works only while the code is valid; real tokens in the sandbox can leave at any
      later time.
    - The proxy refuses a request that names two different client IDs, more than one
      `Authorization` header, or a `Basic` header that it cannot decode.
    - It refuses a sign-in's grant that names no client ID. Each measured endpoint refuses that
      itself; one that stopped would answer with the tokens of the entry's client.
    - It forwards any other request without a client ID as another client's. Anthropic's workload
      identity federation is one: a `jwt-bearer` grant with an assertion and no `client_id`
      (anthropic-sdk-go `config/federation.go`).
    - Not chosen: refusing every request that is not the entry's client's. That would close the
      gap below, but it would refuse the workload identity grant, and at an endpoint that many
      clients share, such as Google's (Delivery order, step 6), every other client's sign-in.
    - Not chosen: refusing an `Authorization` header or a query at a token endpoint. Reading the
      header loses no client, and no measured endpoint reads the query.
  - Two cases stay open, and each brings real tokens into the volume without a refusal:
    - a client release with a client ID that the entry does not name. The proxy cannot tell it
      from another client. The audit line marks each token request that it forwards as another
      client's (Delivery order, step 3), so a release's measurement shows it;
    - a provider that starts to read the client ID in another place. Each entry's measurement
      repeats the probe (Delivery order, step 1).
  - A revoke request needs none: Codex revokes an access token without one
    (`codex-rs/login/src/auth/revoke.rs`, `RevokeTokenKind`). The proxy recognizes a revoke by its
    declared endpoint; a current placeholder in its token field decides whether the proxy resolves
    it and retires the login ("The store");
- the grants that the login's client sends to a token endpoint, each as a sign-in or a refresh:
  `authorization_code` and `refresh_token` in each measured entry. The proxy refuses any other
  grant of the entry's client before forwarding it, since it could not tell whether the response
  starts a login or continues one. A release that adds a grant fails until the catalog follows.
  - Codex's token exchange for an API key is such a grant ("One placeholder per token kind").
  - An entry also names the fields with which it refuses a declared grant's request, with the
    refusal's advice, as for `claude setup-token` (the same section);
- the response fields that carry tokens, and the request fields where the client sends a token
  back, to refresh or to revoke it: `refresh_token` in a refresh (RFC 6749, section 6) and `token`
  in a revoke (RFC 7009, section 2.1).
  - The answer of Codex's `/oauth/revoke` holds a `token` field, whose size fits an echo of the
    token that the request revoked (`openai-evidence.md`). The proxy puts back the placeholder that
    the request carried, so the real token stays out of the sandbox;
- the API hosts where the access placeholder resolves, in the places that
  the preset credential catalog declares (`design.md`). A host outside the entry gets the
  placeholder unresolved, so a feature that sends the token there fails until a measurement adds
  the host (Open questions);
- the known writes that answer with a new credential, which the proxy refuses whatever credential
  they carry, except where the entry limits the refusal to the login's own placeholder, as at
  `api.openai.com` (below). Claude Code's legacy Console sign-in, "Create an API key", sends `POST`
  `api.anthropic.com` `/api/oauth/claude_cli/create_api_key` with the access token, and stores the
  response's `raw_key`, a real API key; a subscription sign-in, whose token has the
  `user:inference` scope, skips it (2.1.326's binary).
  - That legacy sign-in then fails with "Unable to create API key". The recommended "Sign in with
    your Console account" creates no key (https://code.claude.com/docs/en/authentication, "Sign in
    without an API key").
  - The route is refused at every credential: Claude Code's authorize request asks for the
    `org:create_api_key` scope beside the claude.ai scopes, so a subscription token may carry it.
  - Codex's workspace switch sends `POST` `/backend-api/accounts/switch-workspace-token` at
    `chatgpt.com` with the access token, and saves the real `access_token` of the other workspace
    that the response carries (`codex-rs/login/src/auth/manager/workspace_switching.rs`,
    `exchange_workspace_token`). `/backend-api` is the path of Codex's production ChatGPT base URL
    (`codex-rs/agent-identity/src/lib.rs`). The entry refuses it: another workspace is another
    account, which a sign-in brings in.
  - Claude Code's trusted-device enrollment, `POST /api/auth/trusted_devices`, answers the access
    token with the `device_token` that Remote Control then sends as `X-Trusted-Device-Token`
    (`anthropic-evidence.md`, "Read in the claude 2.1.330 binary"). The entry refuses it until the
    proxy captures what it returns. An account that requires trusted devices, by its
    organization's setting or its user's own, gets Remote Control only under `no-broker` meanwhile
    (https://code.claude.com/docs/en/remote-control, "Trusted Devices"). The proxy captures Remote
    Control's other tokens (`design.md`, "Brokered agent logins").
  - Claude Code asks for an organization memory token with `POST`
    `/v1/code/local/memory/credential` at `api.anthropic.com`, and the answer's `access_token` is a
    bearer of its own (`anthropic-evidence.md`, "Read in the claude 2.1.337 binary"). The entry
    refuses it, so a brokered session reads no organization memory through it.
  - Two more writes of Codex answer with `remote_control_token`: `POST`
    `/backend-api/wham/remote/control/server/enroll` and `.../server/refresh` at `chatgpt.com`
    (`openai-evidence.md`, "Read in the codex source"). The entry refuses both, so Codex's remote
    control fails at its enrollment.
    - `POST` `/cloud/environment/<id>/connect` answers with `harness_key_authorization`, and the
      entry does not refuse it. The user's own variables name its host and its bearer, with no
      default, and it never carries the login (the same file, "Read in the codex source on
      2026-12-19: credentials").
  - A route that creates a credential and that the catalog does not list returns it unrewritten,
    as a response that echoes a credential does (SECURITY.md). Each release's measurement reports
    a path that no record lists (`agent-measurement.md`, "The measurement suite"); a new write at
    an API host is then read for what its response holds, and joins these routes when it holds a
    credential.
  - Five writes at `api.openai.com` answer with a short-lived key: `POST`
    `/v1/realtime/client_secrets`, which answered the access token of OpenCode's "Sign in with
    ChatGPT" with one, and four that OpenAI documents (`openai-evidence.md`). The user chose to
    refuse them only in a request that carries the login's placeholder. A refusal at every
    credential would also stop a user's own API key there, in OpenCode's voice and in a workspace's
    own realtime or ChatKit application.
    - The entry does not refuse the other writes there that OpenAI documents as answering with a
      key or a secret (`openai-evidence.md`): the `/v1/organization/` ones take only an admin API
      key, a ChatKit session's cancellation repeats the secret of the session that it ends, and a
      webhook's `signing_secret` lets its receiver check the sender.
  - Not chosen: a list of the writes at which a placeholder resolves, with every other write
    refused, for a login or for a preset credential. Such a list fails each time a release adds or
    moves an endpoint, and in every mode that no measurement ran: the image installs each client's
    latest release unmeasured (`agent-measurement.md`, "Rules"). It would also refuse a workspace's
    own programs, which may use a selected key at other paths.

Claude Code's keyless Console sign-in belongs to Claude Code's login, as its subscription sign-in
does: a volume holds one login per client ("The login's account"). Claude Code keeps
the Console sign-in as an Anthropic profile, whose `credentials/<profile>.json` holds
`access_token`, `expires_at` and `refresh_token`
(https://platform.claude.com/docs/en/manage-claude/wif-reference, "Configuration directory"), and
refreshes it itself. The image links `~/.config/anthropic`, the profiles' directory, into the
persistent volume (`Containerfile`). Its sign-in and revoke go to `platform.claude.com`, and its
refresh to `api.anthropic.com` (`anthropic-evidence.md`).

An `ant auth login` in the sandbox is the same login to the proxy, as it is to Claude Code: it
exchanges its code with the profile client at `api.anthropic.com` `/v1/oauth/token` (anthropic-cli
`exchangeCode`), and Claude Code takes a profile of that client as its own sign-in and refuses a
profile of any other (2.1.326's binary). `ant` sends that exchange form-encoded and Claude Code
JSON (`anthropic-evidence.md`), so the proxy reads both formats at every token endpoint.

The proxy:

- reads each response to a write under the catalog's checked prefixes whole, with any status,
  before it stores or forwards any part of it:
  - the body is at most 64 KiB, enforced while the proxy reads a declared length, a chunked body
    or a body that the connection's close ends; a longer one is refused before any byte reaches
    the client. The largest measured response to a checked write was 4,080 bytes
    (`openai-evidence.md`);
  - a read's response passes as it arrives, under a checked prefix too, except where the entry names
    a read that issues a token (`design.md`, "Brokered agent logins"). `platform.claude.com` also
    serves Anthropic's documentation, whose pages no bound for a token response admits. Measured
    on 2026-11-24 with `Accept-Encoding: identity`: `/docs/en/build-with-claude/files` is
    1,064,757 bytes, and `/llms.txt` 108,297;
  - the proxy asks for the body uncompressed (`Accept-Encoding: identity`) and refuses a compressed
    one, so that it reads what the client would;
  - the proxy forwards the body, rewritten or not, with a `Content-Length` of its own length and no
    `Transfer-Encoding`, as it forwards a token request. A `204` goes without either header, which
    HTTP forbids on it (RFC 9110, section 8.6). An interim head, such as `103 Early Hints`,
    reaches the client before the final head, as the relay forwards it today, but without either
    header, which HTTP forbids on every `1xx`. Where the proxy sends the request's body whole, the
    interim heads wait for the decision on the final response: a write to the client under the
    store's lock could outlast a refresh's bound, and a failed one would abandon an exchange whose
    answer the store needs ("The store"). They reach the client before the proxy's own answer
    too, when the proxy does not forward the final response;
- reads each request to a token or revoke endpoint whole before it forwards any part of it, so
  that it decides and substitutes on the bytes that it sends:
  - the body is at most 64 KiB, enforced while the proxy reads a declared length or a chunked body,
    and a longer one is refused before any byte reaches the provider. The largest measured one was
    2,126 bytes, Codex's token exchange (`openai-evidence.md`);
  - the proxy forwards the substituted body with a `Content-Length` of its own length and no
    `Transfer-Encoding`, since a real token and its placeholder can differ in length;
  - the proxy answers `Expect: 100-continue` with its own `100` and forwards the request without
    `Expect`, since the provider sees nothing until the body has arrived. Elsewhere the relay sends
    no interim response of its own (`AgentEgressProxy.scala`, `relayInspected`). The `100` carries
    `Proxy-Status: ko-agent-egress-proxy` without an `error`, which tells the client that the
    provider did not send it (`design.md`, "Proxy-Status on the proxy's own responses");
- refuses a token or revoke request, or a checked response with a body, that it cannot read
  (`TokenBody`): one with no `Content-Type` or several, or with a type that is neither JSON nor a
  form; a JSON body outside RFC 8259's grammar, such as one with text after its object; and a
  form with a field name outside letters, digits and `_.-`, as a JSON object sent under a form's
  type has. A receiver that reads such a body more leniently would read what the proxy did not;
- refuses a token or revoke request, or a checked response, whose body repeats a field name, in a
  JSON object at any depth or in a form body, even with equal values:
  - RFC 6749 forbids a repeated parameter (section 3.2). A repeat could let the proxy read one
    value and the provider or client another, such as a second `grant_type` beside the exchange
    that the proxy refuses, or a second `access_token` beside the one it replaces;
  - OAuth extensions allow some repeats, such as `resource` in a token request (RFC 8707, section
    2.2). Refusing every repeat is this proxy's policy, and fails a client that repeats one,
    another client whose request the proxy would forward as sent included;
  - the proxy compares names after decoding JSON escapes and form percent-encoding, and without
    regard to letter case, in this check, the token-name check below and each field that it reads.
    So `"\u0061ccess_token"` and `Access_Token` repeat `access_token`, and `client%5Fid` repeats
    `client_id`. It finds repeats while it parses, before a map could drop them, and refuses a
    request before forwarding it;
    - Go's JSON decoder, with which `ant` reads a token response, matches a member to a field
      "preferring an exact match but also accepting a case-insensitive match"
      (https://pkg.go.dev/encoding/json#Unmarshal; anthropic-cli `pkg/cmd/cmd_auth.go`);
    - that match folds letters outside ASCII into ASCII ones, such as the long s U+017F into `s`,
      by a table that grows with Unicode and that the JDK does not offer. So the proxy refuses a
      body with a member's name outside ASCII, and compares the rest by ASCII letter case. Each
      measured name is ASCII; a string's value may hold any text;
- stores the declared tokens of a successful (`2xx`) refresh response before the checks that
  decide only whether to forward it. The provider has replaced the refresh token by then, and
  Claude Code's provider refused the old one 17 seconds later ("The store"). So a refresh response
  that the proxy refuses to forward leaves the client's placeholders on the new tokens.
  - A refresh must not let a placeholder do more than its sign-in permits. So the proxy stores a
    refresh response only when it names the user, the organization and the workspace that the
    sign-in named, and scopes within the sign-in's, and refuses to forward any other. A response
    that names fewer scopes is stored as any other.
    - A response that leaves out what the sign-in named is refused as one that names another
      value is, and so is one that names a workspace where the sign-in named none: the proxy
      could not tell whose tokens it holds. Each measured refresh response names what its
      sign-in named (`anthropic-evidence.md`, `openai-evidence.md`).
    - A token whose claims name the account, and whose claims the proxy cannot read, is no
      absent value: the response is refused and stores nothing, a sign-in's included. The proxy
      reads claims as strictly as a body, so a claim's name outside ASCII or a repeated claim
      is such a case.
    - A provider may leave an unchanged scope out of a response (RFC 6749, section 5.1). If a
      measured provider starts to leave it out, each refresh ends the login until the catalog
      follows, and `--egress-login=<login>=no-broker` is the way back.
  - A response over the bound, or one that does not parse, stores nothing either.
  - A response that stores nothing ends a login whose provider no longer accepts the old refresh
    token: the next refresh fails, and the user signs in again.
- refuses to forward a checked response that holds a field named like a token that the entry does
  not declare for that path, a declared field beside it included. A name is like a token's when
  it ends in `token`, in any letter case: `token`, `access_token`, `id_token`, `accessToken`. The
  measured `token_type`, `token_uuid` and `refresh_token_expires_in` are not. nono checks its
  capture hosts' unmatched paths and error responses for such fields
  (`docs/cli/features/sandboxed-oauth-logins.mdx`, "token_endpoints");
  - the check fails closed for an error response, for a new token field and for a token endpoint
    that a release moves within a checked prefix, but not for a token under a name it does not
    recognize;
  - nor for a token response that a release moves out of `/v1/oauth/` on `api.anthropic.com`. A
    refresh moved there still fails, since the proxy resolves the refresh placeholder only at a
    token endpoint. A sign-in's exchange moved there brings real tokens into the volume until a
    measurement lists its path;
  - a provider can add a token field without a client release, which no release's measurement
    sees. Until the catalog declares the field, each refresh stays in the store while the client
    reads it as failed, and each sign-in is refused. Turning brokering off is the way back
    (below);
- refuses a response with an error status that holds any token field, declared or not, and stores
  nothing from it, so a failed exchange never replaces a working credential;
- otherwise, for a successful (`2xx`) response, replaces each declared token in a token endpoint's
  response with the volume's placeholder for that field, after it stores the real token. A
  refresh reaches the provider only with the volume's refresh placeholder, so only a sign-in
  changes whose account the login is ("The login's account");
- replaces, in every checked response that it forwards, each real token of the volume's login that
  a string outside its declared field holds, such as an error's description, with that token's
  placeholder. The client then reads what it sent.
  - The tokens are those that the store held when the request was decided, and those that the
    response itself brought. The match is the token's exact value in a decoded string, so a
    truncated or re-encoded token passes.
  - The audit line counts the replacements, so that a release's measurement sees the echo and the
    catalog can declare its field. A real token in a field's name is refused instead;
- answers the client with a `502` in place of a checked response that it does not forward, with
  the reason and the next step in the body, as a refusal has them. The audit line is a `deny`
  with the request's `id=`.
  - A `403`, the status of a refused request, reads as a rejected credential: `ant`'s SDK then
    says to sign in again, though the store may hold the refreshed tokens. Codex and OpenCode
    take a `403` and a `502` alike, as a failure to retry, and neither drops its login on either
    (`openai-evidence.md`, `anthropic-evidence.md`, "a failed token request").
  - Claude Code's handling is unread: its binary holds no source, and names a body's
    `invalid_grant` alone as what marks a refresh token dead (`anthropic-evidence.md`).
  - The `Proxy-Status` type is `http_response_body_size` for a body over the bound,
    `http_response_content_coding` for a compressed one, and `http_protocol_error` otherwise.
    RFC 9209 registers no type for a response refused by policy, and its `http_request_denied`
    says that "the request wasn't forwarded to the next hop" (section 2.3.17).
- refuses a write at a host that a brokered login names, as an endpoint's, a prefix's, an API
  host or a route's, unless its path is in a rule path's canonical form (`egress-proxy.md`, "The
  rule file"). The catalog selects by path what it refuses and what it checks, and such a
  selection fails open for another spelling that the origin routes to the same place
  (SECURITY.md, "Adding hosts, not patterns").
  - Measured on 2026-12-19, `api.anthropic.com` answered `//v1/oauth/token` and
    `//api/oauth/claude_cli/create_api_key` as it answers each path without the empty segment. It
    answered 404 to an upper-case segment and to a `;` parameter, and 307 to a trailing slash
    (`anthropic-evidence.md`).
  - The presets grant `platform.claude.com` and `auth.openai.com` their writes below the root,
    where the ruleset already requires the form. `api.anthropic.com`, `chatgpt.com` and
    `api.openai.com` take writes at the root, where it does not.
  - Measured on the same day, `chatgpt.com` too answered `//backend-api/…` as it answers the path
    without the empty segment, at two of the entry's routes. It answered neither an upper-case
    first segment nor a `;` parameter as the path, and 307 to a trailing slash, to hosts that no
    preset allows (`openai-evidence.md`).
  - A spelling that an origin routes within the canonical form still passes, such as another
    letter case at an origin that folds it. `api.openai.com` answered an upper-case first segment
    with 404, and a trailing slash with 403 or a 307 to a host that no preset allows, at each of its
    refused routes (`openai-evidence.md`).
  - Not chosen: the form for every write under every scope. A workspace's storage host may need
    a `;` or an empty segment in a write's path, which nothing measures.
- marks its decisions on the audit line (SECURITY.md, "The audit line grammar"), in fields that
  hold a login's name from the catalog, a fixed word or a count, never text from a body:
  - `login=<name>:<decision>`, the last field of the `allow` line of each write to a login's
    token or revoke endpoint. The decision is `sign-in`, `refresh` or `revoke` for a request that
    the proxy brokers, `other-client` for a token request that it forwards as another client's,
    and `other-token` for a revoke of a token that is not the volume's placeholder;
  - `inject=login:<name>` where the access placeholder resolved at an API host. On a request
    that carries one credential, such a line's `cred=<n>` is the placeholder's index, so a line
    with that index and no `inject=` shows a host that received the placeholder unresolved;
  - a line `token-echo <host> <method> <target> id=<n> replaced=<count>` after a response in which
    the proxy replaced real tokens outside their declared fields;
  - `content-length=` stays the length that the client declared, though the forwarded body of a
    refresh or a revoke holds the real token in its placeholder's place.
- puts the real refresh token in place of its placeholder in a token request, and the real access
  token in place of its placeholder at the API hosts.

A launch that brokers a login refuses a ruleset that makes one of the login's hosts a tunnel, and
the proxy refuses to start on it (`design.md`, "Brokered agent logins", with what is not chosen).

- A workspace that tunnels a login's host needs `no-broker` for that login at every launch, also
  for a client that the user does not run there. A user of that client needs the option anyway.
  Tunnels at those hosts serve a client release that fails under inspection, so the refusal is
  rare.

- `--egress-login=<login>=no-broker` turns brokering off for one login in one launch. The proxy
  then treats that login as before this plan: its sign-in and refresh responses pass with their
  real tokens, the proxy checks no response under the login's checked prefixes, and it refuses none
  of the login's credential-creating routes. The login's placeholders resolve nothing in that
  launch, and fail closed (`design.md`, "Brokered agent logins").
  - It is also the way back from a token response that the catalog does not yet read.
  - A tunnel at one of the login's hosts then stands, unless another login that the launch
    brokers names the host. `codex` and `opencode` share `auth.openai.com`, so a tunnel there
    needs both off.
  - The option's other value declares the login's account, and a launch takes one value per
    login, so no launch both declares a login and turns its brokering off. Without brokering, the
    session's own token is a real one, which the proxy cannot tell from a foreign one ("Declaring
    the account").
- Launches that decide differently on one volume share the client's credentials, since each launch
  decides for itself (`design.md`, "Brokered agent logins"):
  - a sign-in in a launch without brokering writes real tokens into the client's credential
    record, and every session on the volume can read them until the client replaces that record.
    A later sign-in replaces Claude Code's `.credentials.json`, the same Anthropic profile's
    `credentials/<profile>.json` and Codex's `auth.json`. Another Anthropic profile is another
    file (https://platform.claude.com/docs/en/cli-sdks-libraries/cli/authentication), and OpenCode
    keeps an earlier account's row when a new sign-in adds an account
    (`packages/core/src/credential.ts`), so those real tokens stay until the user removes them;
  - the store keeps the earlier brokered login until the next brokered sign-in replaces it, so the
    client's active account and the store's login can differ meanwhile;
  - each such sign-in makes the other kind of launch sign in again where both use the same
    credential record. A volume of its own (`--persistent-volume`) keeps a launch without
    brokering apart.
- The option and its carrier, `EGRESS_LOGIN`, are in `design.md`, "Brokered agent logins". A
  declaration uses the same variable, so its address or ID shows in `podman inspect` and in the
  proxy's environment: personal data, though no secret.
- Turning brokering off or on for a login takes a sign-in: without brokering, the placeholders in
  the client's credentials resolve nothing, and with brokering the proxy refuses the client's
  refresh of its real tokens ("The login's account").

Where a host of the catalog's token or revoke endpoints refuses other credentials, the measured
sign-in, refresh and revoke requests that it receives, which carry their codes and tokens in
bodies with no credential header, are among the writes that its entry lists as sent without one,
such as Claude Code's Console refresh and `ant`'s sign-in at `api.anthropic.com` (`design.md`,
"Refusing another credential at a credential-locked host"). An unmeasured one is refused there until
a measurement adds it.

## One placeholder per token kind

Each volume's store holds, per login, one placeholder per token kind (access, refresh and, for
Codex and OpenCode, the ID token) and the current real access and refresh tokens. This is Docker's
fixed sentinel, scoped to the volume, and OpenShell's stable handle. The store keeps no real ID
token: the proxy resolves that placeholder nowhere, and builds it from the claims of the response
that it rewrites and the login's random signature part, which each sign-in draws anew, as it does
every placeholder ("The login's account").

- A refresh replaces the real tokens behind the same placeholders, so the client's credentials file
  keeps the placeholders it has. Codex's JWT placeholders, below, keep their signature part, while
  their claims follow the refresh.
- No proxy meets a placeholder that another launch generated and it cannot resolve, which is
  nono's #2087.
- A client that refreshes with a stale file still sends the one refresh placeholder, which resolves
  to the current real refresh token.
- A refresh response lost after the store holds the new tokens costs nothing: the client keeps the
  placeholders that the store already maps to them. "The store" says what a proxy that dies before
  that write costs.
- The store holds one entry set per login, so it needs no expiry or cap; it ends with its volume.
  Remote Control's tokens need both (`design.md`, "Brokered agent logins").
- The placeholder is random per volume, not a constant like Docker's, for the reason that
  `egress-proxy.md` ("Where the value goes") gives for per-launch randomness: a string written
  before the volume existed equals it only by chance.
- The placeholder keeps the client's format, such as `sk-ant-oat01-`: pi chooses the header by that
  prefix (nolabs-ai/nono #1486).
- Codex compares the whole `auth.json` before it refreshes, so unchanged placeholders with a new
  `last_refresh` read as a change (`codex-rs/login/src/auth/manager.rs`,
  `auths_equal_for_refresh`).
- Codex's access token placeholder is built as its ID token placeholder is, below, since Codex
  reads the access token's claims: `exp` for its refresh before expiry, the account-user id and the
  workspace check (`codex-rs/login/src/auth/manager.rs`, `proactive_refresh_reason`,
  `get_chatgpt_account_user_id`; `manager/workspace_switching.rs`). Codex decodes the claims
  without checking the signature (`codex-rs/login/src/token_data.rs`, `decode_jwt_payload`).
  - Any access placeholder with the login's signature part resolves to the current real access
    token, so a client that kept the placeholder of an earlier refresh is not stranded.
  - An opaque placeholder would cost a 401 at each expiry and break the workspace check.
- Codex's ID token placeholder keeps the current real token's header and claims, and puts the
  login's random placeholder in the signature's place. So the claims follow each refresh, and the
  real signature never reaches the sandbox.
  - Codex parses the token locally, reads claims such as the plan type from a refreshed one, and
    its device sign-in checks the account claim against a workspace restriction before it stores
    the token (`codex-rs/login/src/token_data.rs`, `device_code_auth.rs`).
  - `codex exec` 0.169.0 and the TUI 0.171.0 completed turns with a stored ID token whose
    signature was replaced, and with one whose claims were empty, without a refresh
    (`openai-evidence.md`). With the claims empty, the TUI's `/status` showed the account as
    "Unknown" and no plan.
  - The proxy resolves the ID token placeholder nowhere. Codex sends the raw ID token in two places
    alone: the token exchange below, which the entry refuses, and its sign-in's local success page
    URL, which never passes the proxy (`codex-rs/login/src/success_page.rs`,
    `compose_success_url`).
- The ID token of OpenCode's code exchange reaches OpenCode unchanged, and the entry declares the
  field so for that grant alone. OpenCode verifies the token's signature against OpenAI's published
  keys and refuses the sign-in when the check fails (`chatgpt.ts`, `verifyIDToken`), so no
  placeholder can stand in its place.
  - A refresh's ID token gets a placeholder built as Codex's is: OpenCode checks no signature then,
    and reads nothing from that token (`chatgpt.ts`, `refresh`, `credential`).
  - OpenCode stores the token's email address and not the token (`credential`). A process in the
    session that reads it while the sign-in runs can send it out; what accepts it is open (Open
    questions).
- Codex's browser sign-in also sends the ID token back, as `subject_token` in a token exchange at
  `/oauth/token`, and receives an API key in `access_token`, the field that carries the access
  token in the same path's other responses (`codex-rs/login/src/server.rs`, `obtain_api_key`).
  - The proxy refuses that exchange before forwarding it. Captured by path and field, the key
    would replace the real access token behind the access placeholder.
  - The proxy tells the exchange by its `grant_type`, the token-exchange grant, which Codex's
    entry does not declare ("The rewrite"). The sign-in and the refresh send `grant_type`
    `authorization_code` and `refresh_token` to the same path
    (`codex-rs/login/src/oauth/client.rs`).
  - Codex completes the sign-in without a key when the exchange fails (`obtain_api_key(...).ok()`),
    and the measured device sign-in stores none: `auth.json` held `auth_mode`, `last_refresh` and
    `tokens` alone (`openai-evidence.md`).
- Claude Code's `claude setup-token` sends the sign-in's `authorization_code` exchange to
  `platform.claude.com` `/v1/oauth/token`, and prints the one-year token from the response
  (`anthropic-evidence.md`).
  - The proxy refuses that exchange before forwarding it, and the refusal says to run
    `claude setup-token` outside the sandbox. Captured by path and field, the token would become
    the volume's login, and `setup-token` would print the placeholder in its place.
  - The proxy tells the exchange by its body: `setup-token` adds `expires_in`, which `/login`'s
    exchange does not send (the 2.1.326 binary).

## The login's account

A sign-in inside the sandbox could bring an attacker's account: a process could exchange an
authorization code that the attacker obtained for their own account, and the provider answers with
real tokens. That account then stands behind the volume's placeholder. The store accepts any
sign-in all the same. A launch that declares the login's account refuses the placeholder while
the store's login is another account's, and refuses other credentials ("Declaring the account").
An undeclared launch does neither ("What an undeclared launch leaves open").

- A sign-in replaces the volume's login for its client: the store holds the new tokens behind new
  placeholders, and records the account that the response names. So changing the account, or
  switching between Claude Code's subscription and Console sign-ins, takes a sign-in and nothing
  else.
  - A volume thus holds one login per client. Claude Code's keyless sign-in itself signs out of
    the claude.ai login (https://code.claude.com/docs/en/authentication, "Sign in without an API
    key").
  - OpenCode itself keeps several ChatGPT accounts and switches between them. On a volume, a second
    "Sign in with ChatGPT" retires the first account's placeholders.
- The proxy replaces the login under the store's exclusive lock, in one write. So of two launches
  that sign in at once, the later write is the volume's login, whole.
  - Each client saves its own response afterwards, in either order. Where the earlier sign-in's
    client saves last, the shared credentials file holds retired placeholders, which authenticate
    nothing, and the user signs in again.
- The store records, where the sign-in response names them, the user, the organization, the
  workspace, the granted scopes, the email address and the organization's and workspace's names.
  Claude Code 2.1.330 reads `account.uuid`, `account.email_address`, `organization.uuid`,
  `workspace.id` and `scope` from its token response (the binary's `formatTokens`); Codex's ID
  token names `sub`, `email` and `chatgpt_account_id` (`openai-evidence.md`).
  OpenCode's names `sub` and `email`. Each measured token response held its client's fields, a
  refresh's response included (`anthropic-evidence.md`, `openai-evidence.md`).
  - The store records the address only where the sign-in satisfies the entry's verification
    rule, such as Codex's `email_verified`. A login without a recorded address matches no
    `email=`, whichever launch took its sign-in, so no launch that declares an address runs on
    one that the provider did not verify.
  - A declaration compares the address or the user ("Declaring the account"), a refresh the user,
    the organization, the workspace and the scopes ("The rewrite"), and the banner shows the
    address, the user's ID and the names.
  - The store keeps the provider's stable user identifier beside the address, since OpenID Connect
    lets a provider move an address to another subject (Core, section 5.7).
  - A sign-in whose token has other scopes replaces the login as any sign-in does. The placeholder
    then permits what those scopes permit at the provider, which can be more than before. Two
    Anthropic profiles of one user and organization can differ in workspace and scopes, such as a
    profile with `org:admin`
    (https://platform.claude.com/docs/en/cli-sdks-libraries/cli/authentication, "Admin access").
  - The user grants a sign-in's scopes in the host's browser. The proxy never sees the authorize
    request, so it cannot hold a sign-in to the scopes that the client itself asks for.
- In a launch that brokers the login, the proxy refuses a token request that sends back a token
  other than the volume's placeholder, such as a real refresh token. So a login from before
  brokering brings no real token into the volume: its next refresh fails, and the refusal says to
  sign in again, which brokers the login. A real access token works until it expires.
- On the host, the launcher's management action `--reset-login=<login>` drops the volume's
  login, to sign out when the agent's own sign-out sent no revoke request. It writes under the
  store's exclusive lock, so it needs no session stopped ("The store"). It acts on the volume that
  `--persistent-volume` names, or else on the directory's own volume, a linked worktree's
  included. A linked worktree that shares its main worktree's volume drops that login from the
  main worktree.
  - The action is one of the `--reset` family, and takes its login after `=`, as
    `--egress-check=<host>` takes its host. `--reset` signs a workspace's agents out by removing
    the workspace's own volume, and leaves a user-named volume and a main worktree's (README,
    "Reference"). `--reset-login` drops one login, on such a shared volume too.
  - It reads `--persistent-volume` from the options file, as `--reset` does, so that it drops the
    login of the volume that a launch would use (README, "Options file").
  - `--reset-login=all` drops every login of the store, including logins that the image's catalog no
    longer names, and keeps the volume's other state: the case where `--reset` keeps the volume, or
    where a foreign sign-in is suspected and its agent is unknown. The catalog refuses a login named
    `all`. `--egress-login` takes no `all`: turning brokering off for every login brings each one's
    real tokens into the volume, so a launch names each login.

## Declaring the account

`--egress-login=<login>=email=<email>`, such as
`--egress-login=codex=email=me@example.com`, or `--egress-login=<login>=account-id=<id>` names the
account that the launch trusts for a login, one of the two per login. The setting follows the login
after `=`, as a value follows its key in `--env=<name>=<value>` and
`--cache-overlay=<kind>=<directory>`; `--egress-cred` keeps `:` for a header. The refusal covers a
login only in a launch that declares it ("Selection and the refusal"). The option is not required:
a required declaration would ask every user for each client's exact identity before the client first
starts.

- `<login>` names a catalog login, `claude`, `codex` or `opencode`. `<email>` is the user's address
  at its provider, and `<id>` the user's ID there, the entry's `account <login> user` field:
  Claude's `account.uuid` and Codex's `sub`.
  - Codex itself uses the word for another value: the `account_id` of its `auth.json` names the
    workspace (`openai-evidence.md`, "Read in the codex source on 2026-12-20").
    The user chose to keep `account-id=` over `user-id=`, and `egress-proxy.md` ("Brokered logins")
    warns about Codex's value.
- Each entry names the labels that it takes, on its `declare` lines, and cites the provider's
  evidence that the name stays with one account, and for an address that the provider verifies it.
  For an ID, the evidence also names the one issuer of the entry's tokens: a `sub` is unique only
  within its issuer (OpenID Connect Core, section 5.7), and the proxy compares the `sub` alone.
  The launch refuses a label that the entry lacks. What the evidence leaves open is under "Open
  questions".
  - OpenCode's entry takes no `account-id=`. OpenAI keys a user by the issuer, the client ID and
    `sub`, and OpenCode gets a client ID per sign-in (`openai-evidence.md`, "the key of a user").
  - The ID serves a user whose address can pass to another person, and a login whose response names
    no verified address, as a login of step 6 may. The user must look the ID up, such as in the
    banner, and a user who looks it up on a volume where an attacker's account signed in declares
    that account. So the README recommends the address.
  - Separate labels let the launch refuse an `email=` value without `@`, where one label would
    take a mistyped address for an ID.
- Both compare exactly, letter case included (`design.md`, "Brokered agent logins").
  - Codex's ID token has the claims `email`, `email_verified` and `sub` (`openai-evidence.md`),
    and the store records the address only when `email_verified` is true ("The login's account").
  - Claude Code 2.1.330 reads `account.email_address` from its token response ("The login's
    account"), and each measured response holds it. None says whether the address is verified: that
    rests on how Claude signs an address in (Open questions).
- The option comes from the command line or the options file, never from a repository file, as
  `--egress-preset-cred` does: a workspace's declaration would name the attacker's account.
  - In the options file, one declaration reaches every volume at its next launch, in every
    workspace and after `--reset`. The README recommends it there.
  - It merges as `--egress-cred` does: a command-line `--egress-login` replaces the file's entry
    for its login, and an empty value drops the file's entries. So a workspace with another
    account declares that account on its command line, and a launch that needs one login without
    brokering gives `<login>=no-broker` there.
  - `--egress-effective` reads the option too, with the options that it already reads, and
    prints the refusal of a tunnel at a brokered login's host that a launch would print ("The
    rewrite").
  - A launch that names one login twice, after the options file and the command line merge, is
    refused.
- A declaration writes nothing to the store. The proxy keeps the launch's declarations in memory,
  and in that launch:
  - it refuses other credentials at each declared login's API host that is credential-locked,
    from the session's first request ("Selection and the refusal");
  - it accepts the login's access placeholder only while the store's login names the declared
    account. Another launch on the volume can sign in to another account meanwhile; the refusal
    then names both accounts, so this session never runs on an account that it did not declare;
  - it refuses a sign-in response that names another account, or none, stores nothing from it, and
    names both accounts. So a mistyped declaration costs one relaunch. An attacker cannot sign in
    as the declared address while the provider verifies it and keeps it on one account;
  - a sign-in to the declared account replaces the login, as any sign-in does;
  - a session without a sign-in leaves the store unchanged;
  - a refresh and a revoke pass whatever account the store's login has (`design.md`, "Brokered agent
    logins").
- A launch that declares another account than the store's login names starts. Its refusal names
  both accounts, and a sign-in to the declared account in that launch replaces the login.
- A launch that declares a login brokers it, so it refuses to start on a tunnel to one of that
  login's hosts, through which a foreign credential would pass the refusal ("The rewrite").
- After `--reset-login` drops the login while the launch runs, the login's placeholder resolves
  nothing in that launch. The launch's preset entries and bindings at those hosts keep passing,
  and every other credential stays refused.

## What an undeclared launch leaves open

A launch that declares no account for a login still hides the tokens of each brokered sign-in,
though not the real tokens that a `no-broker` sign-in left in another credential record ("The
rewrite"). It leaves these risks, which SECURITY.md records ("Not defended"):

- A foreign key passes at the login's hosts, as today, unless the launch selects a preset
  credential there ("Selection and the refusal").
- A process can sign in to its own account, which replaces the volume's login. The client then
  works under that account, and what it uploads goes there.
  - The user learns of it from the client's account display, such as `/status`, or from a later
    launch's banner, which names the login's address as last reported ("The store").
  - A launch that declares the user's account refuses that login's placeholder and names both
    accounts.

A declaration closes both for its login, in its launch. For each login on the volume that the
launch does not declare, the banner names the login's address and the `--egress-login` option that
declares it, with a placeholder in the address's place, and says that the launch refuses no other
credential at that login's hosts; at a host that is credential-locked for a preset credential, it
says instead that the proxy refuses the signed-in client's requests there.

## The store

In a gateway model under consideration, a gateway keeps the logins that every client shares in
its own volume's store, and its administrator signs in inside the gateway's sandbox alone
(`TODO.md`, "Deferred — the egress proxy as a gateway, and as a published image").

- The store is the persistent volume's `store` subdirectory (`design.md`, "The persistent
  volume's store"), so every launch whose agents share one credentials file shares the
  store. Two launches in one workspace share its volume, and so do a linked worktree that reuses
  its main worktree's volume and the workspaces that name one `--persistent-volume`.
- The sandbox cannot read the store. Removing the volume, `--reset` or `podman volume rm`
  included, removes its store, so a removed login stops working (docker/sbx-releases #492).
  - A user-named volume, which `--reset` and `--reset-all` leave in place (README,
    "--persistent-volume"), keeps its store, so its login keeps working.
- A proxy holds the store's lock exclusively from reading the real refresh token until it writes
  the new tokens. So refreshes serialize, and each one resolves the refresh placeholder to the
  newest real token.
  - One client can refresh twice in quick succession: one `claude -p` run of 2.1.326 sent two
    token requests a second apart, each followed by a new token (`anthropic-evidence.md`).
- A request that resolves a placeholder takes the lock shared, so it waits only while a refresh
  runs, and then gets the new token.
  - Within one proxy, one in-process lock lets one thread at a time hold or wait for the file
    lock, through a channel that the thread opens for that acquisition and closes with it
    (`VolumeLayout.StoreLock`). A store read is short, so the proxy's other requests wait little;
    across proxies, readers still share the file lock.
    - On JDK 25 in this repository's container, a second lock on the file from one process threw
      `OverlappingFileLockException`, shared or not, and closing another channel to the file
      released the process's lock. The JDK refuses an overlapping lock that another thread of the
      process holds or waits for, on the same channel too
      (https://docs.oracle.com/en/java/javase/25/docs/api/java.base/java/nio/channels/FileChannel.html#lock(long,long,boolean)).
    - A channel kept open for the proxy's life is not chosen. On the same JDK, a thread that was
      interrupted while it waited for the lock got `FileLockInterruptionException` and left the
      channel closed, so every later request would have failed.
  - A write goes to the one sibling `<file>.new`, which is renamed over the file
    (`VolumeLayout.replaceStoreFile`). The next write replaces what a proxy that died mid-write
    left there, so no copy of the tokens stays beside the store's file.
- Every decision that depends on the store reads it under the shared lock: the token behind a
  placeholder and the account that the login names. So a sign-in or a dropped login applies to the
  next request in every proxy, and no proxy decides from a copy it read earlier.
- A proxy whose store exists but cannot be read refuses to start, names the store, and leaves it
  for recovery, since it could resolve no placeholder and enforce no declaration.
  - A change governs later requests and WebSocket handshakes. A WebSocket opened before it runs
    on, since the proxy relays an upgraded stream without further decisions
    (`AgentEgressProxy.scala`).
- A sign-in, a revoke and `--reset-login` take the lock exclusively too, so an in-flight refresh
  cannot bring a retired login back: a refresh that holds the lock finishes before the retire, and
  one that starts after it finds no login.
- The proxy bounds a refresh's exchange at 50 seconds, from the request that it sends under the
  lock to the response read whole, since every request that resolves a placeholder waits for the
  lock meanwhile. It treats a timed-out exchange as one whose outcome it does not know, as for a
  proxy that dies (below).
  - The bound is longer than each client's own wait for a refresh that was read: Codex's 45
    seconds, and the 30 seconds of OpenCode and of `ant auth print-credentials`
    (`openai-evidence.md`, `anthropic-evidence.md`, "a failed token request"). So the proxy does
    not abandon an exchange that its client still waits for, and it stores an answer that arrives
    after the client left. Claude Code's wait is unread.
- The lock cannot make the provider's rotation and the store's write one step. A proxy that dies
  after the provider answers and before the store holds the new tokens leaves the old refresh token
  in the store.
  - The next refresh sends the old token. Codex's refresh returns a new pair, and its provider
    accepts the old refresh token "on the order of an hour", by an OpenAI engineer's account
    (openai/codex #10332), so the login continues when the next refresh comes within that time.
  - Claude Code's provider refused a subscription login's old refresh token 17 seconds after the
    refresh (`anthropic-evidence.md`), so a refresh that late ends that login, and the agent signs
    in again. A sooner reuse, and the Console sign-in's, were not measured.
  - The proxy retries no exchange whose outcome it does not know, as OpenShell does. An exchange
    that never reached the provider leaves the old refresh token valid.
- A revoke request retires the login's tokens and placeholders once the proxy has resolved the
  request's placeholder, whatever the provider answers, so those placeholders authenticate nothing
  afterwards.
  - A revoke request whose token matches no current placeholder is forwarded unchanged and
    changes nothing in the store. It carries either a retired placeholder, such as
    `ant auth logout`'s second request, for the access token, after the first retired the login,
    which RFC 7009 has the provider answer with success (section 2.2), or a real token from
    before brokering, which the provider revokes.
  - A sign-in between `ant`'s two revoke requests gets new placeholders, so the second never
    reaches it. If that sign-in wrote the same profile, `ant` then deletes the file
    (anthropic-cli `authLogout`), and the client signs in again; the new login's store entries
    stay.
  - Both clients delete their local credentials when the revoke request fails, so the store
    follows the request, not the answer: claude 2.1.326 warns that the login may still work, and
    codex 0.169.0 reports a successful logout (`anthropic-evidence.md`, `openai-evidence.md`).
  - A sign-out that sends no request leaves the login in the store until the next sign-in
    replaces it, `--reset-login` drops it, or the volume goes. claude 2.1.326's `/logout`
    called the revoke endpoint; a user reported in March 2026 that `claude logout` revoked
    nothing (anthropics/claude-code #34198).
  - A revoke request that a workspace rule refuses is such a sign-out: the client deletes its
    credentials all the same.
  - OpenCode 2.5.1's `opencode auth logout` is another: it sent no request, and 2.6.4's sends the
    revoke (`openai-evidence.md`).
- Neither client serializes refreshes across sandboxes, so the store's lock does:
  - Claude Code takes a lock directory, `$CLAUDE_CONFIG_DIR.lock`, before it refreshes (nono's
    `docs/cli/clients/claude.mdx`). The image sets `CLAUDE_CONFIG_DIR` to `~/.claude`, a link into
    the persistent volume (`Containerfile`), so the lock is `~/.claude.lock`, in each container's
    own home.
  - Codex reloads `auth.json` before it refreshes and skips the refresh when the file changed. It
    saves under a file lock with a compare-and-save, and reloads after a 401. It holds no lock
    across the refresh request (`codex-rs/login/src/auth/manager.rs`, `refresh_token_with_reason`,
    `persist_tokens`).
- The launcher reaches the store only through a proxy container: `--reset-login`'s, and the
  serving proxy's report of the volume's logins (`design.md`, "Brokered agent logins").
  - The saved report decides nothing: every decision reads the store. A sign-in whose proxy died
    before reporting it appears once a later proxy's report has arrived, which can be after the
    next launch's banner.
- At rest the store is a plaintext file in the persistent volume, where the real tokens are kept
  today; the sandbox only loses its read.
- Not chosen:
  - a file under the state root, mounted as the leaf key is: on macOS and Windows its lock would
    cross the podman machine's file sharing, the state root is per workspace rather than per
    volume, and host backups can copy it;
  - memory alone, in a store process per volume: every reboot would end every login;
  - the host's keychain: each refresh would cross from the proxy container to the launcher on the
    host, and Linux has no keychain that every host offers (`TODO.md`, "The brokered login store
    off disk").
- Run-on-host proxies get no store: the programs that run on the host (`sbt`, `mill`, `gradle`,
  `mvn`) need no agent's login.

## Selection and the refusal

- Brokering is on by default for every login that the catalog names, unless the launch gives
  `--egress-login=<login>=no-broker` ("The rewrite"). A problem found in delivery reopens this.
- The refusal is decided per launch. At each credential-locked host, it accepts one set: the
  placeholders of the launch's preset entries and `--egress-cred` bindings there
  (`design.md`, "Refusing another credential at a credential-locked host"), and the access
  placeholder
  of each login that the launch declares, while the store's login names the declared account. It
  applies once the set holds a preset entry, or once the launch declares a login with an API host
  there; until then the host keeps today's behavior ("What an undeclared launch leaves open").
  - Every value in the set is one that the user selected or declared at launch, so a foreign key
    stays refused. The placeholder of a login that the launch does not declare, which may stand
    for an attacker's account, is refused where the refusal applies; the refusal names
    `--egress-login`.
  - Nothing that another launch does changes the set. Which account the store's login names can
    change at any sign-in on the volume, so the proxy reads it with the token at each resolution
    ("The store").
- A client that holds real tokens, from before brokering or from a `no-broker` launch, gets a
  brokered login at its next sign-in, which its refused refresh asks for ("The login's account").
  Until then the store holds no login for it, or an earlier brokered one. The banner names the
  store's login, and says that the client's active account can differ.
  - Capturing the login at a refresh is not chosen. Every measured refresh response names the
    account (`anthropic-evidence.md`, `openai-evidence.md`), but the capture would be a second way
    to start a login, for a migration that the forced sign-in completes at the first refresh.
  - Importing the tokens at launch is not chosen: the launcher would read and write each client's
    credentials file, which "The rewrite" leaves to the client.

## Open questions

- What Claude Code's Remote Control leaves open (`design.md`, "Brokered agent logins"):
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
      (`design.md`, "Brokered agent logins").
    - A run of `claude remote-control` past 13 hours, under the recording proxy, shows the answer
      when the workspace's rule file refuses `POST /v1/environments/<env>/bridge/reconnect` and
      nothing else. The recording proxy logs each answer's status and the shapes of its fields
      (Delivery order, step 1).
      - A `deny` line takes a whole host (`egress-proxy.md`, "The rule file"). So the file denies
        `POST` at `api.anthropic.com`, then allows it under `/v1/environments/<env>/work/` and
        every other prefix that the measurement report lists (`anthropic-evidence.md`, "The lines
        that MeasurementReport accepts").
      - `<env>` comes from an earlier launch's log: a second `claude remote-control` sent the
        first one's environment ID (`anthropic-evidence.md`, "account IDs and Remote Control"),
        and the 14-hour run's registrations named one. A launch that registers another ID is
        refused at its first write under that ID, and the next launch takes the new ID.
      - The recorded status of each heartbeat after the session token's `exp` is the answer.
        Refused reconnects at every heartbeat, one each 3 minutes, agree with a 401 or 403.
      - A new token in an answer under a name that the proxy does not take for a token passes the
        proxy unseen. The recording proxy shows one in an answer that it records whole, such as
        the environment heartbeat's, and not in the worker's, whose fields it filters by name.
      - `/remote-control` renews at `/v1/code/sessions/<id>/bridge`, under a new ID per session,
        so no rule file can refuse its renewal alone.
  - Whether `x-ccr-ticket-session`, which the server issues and the sandbox reads, authorizes
    anything without the session token.
- Whether `/v1/code/local/memory/local/enroll`, which the claude 2.1.353 binary names, answers with
  a credential (`anthropic-evidence.md`, "Read in the claude 2.1.337 binary"). The catalog does not
  refuse it. No source read so far shows its answer; a recording proxy at the enrollment would.
- What an account ID tells apart ("Declaring the account").
  - Whether one person's ID is the same in two workspaces, of ChatGPT or of one Anthropic
    organization. The measured sign-ins used one Console workspace, and did not compare ChatGPT's.
    With one ID, `account-id=` accepts both workspaces, as `email=` does; with two, it refuses the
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
  the proxy stores agy's refreshes (Delivery order, step 6). The recording proxy records no Google
  host yet.
- What accepts the ID token of OpenCode's "Sign in with ChatGPT", which the sandbox sees real ("One
  placeholder per token kind").
  - A sign-in accepts it as `id_token_hint`: "The hint may be expired; it identifies the account,
    not a valid authenticated session" (OpenAI's guide above). That use signs nobody in.
  - Open: whether `auth.openai.com` exchanges it for another credential, as Codex's ID token is
    exchanged for an API key. The discovery document lists only `authorization_code` and
    `refresh_token` among its grant types, and Codex's exchange uses neither, so the list does not
    settle it. A token exchange with an invalid token answered 500, which does not either
    (`openai-evidence.md`).
- Which other hosts Claude Code sends its OAuth token to.
  - `mcp-proxy.anthropic.com` receives it for claude.ai's connectors (`anthropic-evidence.md`,
    "Read in the claude 2.1.330 binary"). The defaults refuse that host, so a workspace that
    allows it loses those connectors under brokering until the entry names the host.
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
- The rest of the providers' evidence that each verifies an account's address and keeps it on that
  account, on which `email=` rests ("Declaring the account"). The help centers settle part:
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
      the declared address, and `account-id=` is what refuses that sign-in.
  - OpenAI: a user who changes the address must reach the current and the new inbox, the new
    address "must not already belong to another OpenAI account", and the previous one "stays
    reserved for your account"
    (https://help.openai.com/en/articles/4936827-how-to-change-your-email-address). The same page
    has a Business, Enterprise or Edu workspace's administrator change a member's address in Admin
    Console. Open: whether that change reserves the previous address too. The page says that the
    previous one stays reserved "When you change your email yourself".
  - Google: a Gmail address goes to no other account, after a change of address or the account's
    deletion too (`google-evidence.md`, "the account's identifiers"). An address "set up through
    your work, school, or other group" changes only through its administrator, and Google promises
    nothing about its next owner. Such an address stays on one account only while its administrator
    or its mailbox's owner gives it to nobody else. For an address outside Gmail and Workspace,
    Google warns that `email_verified` can stay true after the mailbox passed to another owner
    (https://developers.google.com/identity/gsi/web/guides/verify-google-id-token). So agy's
    `email=` takes a Gmail address alone, and a Workspace address is open (Delivery order, step 6).

## Delivery order

1. Measure each login's sign-in, refresh and sign-out, each sign-out with its revoke request
   succeeding and failing, with its hosts inspected: the endpoints, the headers at the API hosts,
   the account that each sign-in names, where each token endpoint reads the client ID (the
   body, a `Basic` header or the query), which other spellings of each catalog path each host
   that takes writes at its root routes ("The rewrite"), and whether the client accepts each
   placeholder. Claude
   Code's and Codex's logins were measured on 2026-11-21, and Claude Code's keyless Console
   sign-in on 2026-11-22. OpenCode's "Sign in with ChatGPT", and every entry's bodies, were
   measured on 2026-12-15, and where their token endpoints read the client ID on 2026-12-19.
   - The log shows no body, so a proxy built for the measurement recorded the names and types of
     the fields and token claims in each request and response, each request's `client_id`, and no
     token or identifier's value. The evidence files hold the results.
   - A login whose email address no response holds, or whose provider's evidence does not show the
     address verified and kept on one account, cannot be declared by `email=`. One whose sign-ins
     are not shown to name one user ID cannot be declared by `account-id=` ("Declaring the
     account").
   - Record the result in the preset's evidence file.
   - Before a run on a real account, check by reading that the run can answer each question that
     it is for: that the client sends the request in question, and that the log or the recording
     proxy records the answer. The audit log records no response status (SECURITY.md, "The audit
     line grammar"), and a client that renews early sends no expired token.
   - The account IDs of each sign-in kind, and Remote Control's tokens in both of its modes, were
     measured on 2026-12-20. The recording proxy logged each body field's and credential header's
     shape with a hash salted per session, and printed few values, such as scopes and lifetimes. Its
     `allow` lines, as every proxy's, held the request paths with their environment, session and
     organization IDs, so treat such a log as private. These remain (Open questions):
     - one person's ID across two workspaces, which needs an account with two;
     - the trusted-device enrollment's answer, which needs an account that requires trusted devices.
       The user of a Pro, Max or Ultra plan can turn that requirement on. Until it is measured, the
       entry refuses the enrollment.
2. The store and its lock exist, and their measurements are recorded (`design.md`, "The persistent
   volume's store").
3. Add the catalog, the store and the rewrite, without the refusal. Narrow the `anthropic` and
   `openai` presets' write grants at `platform.claude.com` and `auth.openai.com` to the checked
   prefixes. Four commits, each reviewed on its own:
   1. the narrowed grants, with the statements that describe them in `agent-measurement.md`,
      `egress-proxy.md` and SECURITY.md; the catalog's `sign-in` lines for `ant`'s revoke at
      `api.anthropic.com` and OpenCode's token endpoint; the store (`LoginStore`); the login
      catalog's format (`defaults/login`, `LoginCatalog`); and the decisions on token bodies
      (`TokenBody`, `LoginExchange`), with no login in the image's catalog;
   2. the relay's whole-body exchange and brokering, tested with a catalog of the tests' own,
      with the canonical form of a write's path at a login's hosts, the refused routes, the
      refusal to start on a store that the proxy cannot read, and the audit line's marks;
   3. `--egress-login=<login>=no-broker`, `--reset-login` and the banner's logins, with the
      launch's refusal of a tunnel at a brokered login's host, the launch's refusal of a proxy
      image whose login catalog is not the launcher's own, as for the credential catalog
      (`design.md`, "Preset credentials"), Claude Code's entry, which `ant` shares, its sign-ins
      in the production image, and the rewrites in step 5 that Claude Code's entry makes true;
   4. Codex's and OpenCode's entries, with their sign-ins in the production image, and the routes
      that a login's placeholder alone is refused at.

   Claude Code's Remote Control is brokered (`design.md`, "Brokered agent logins"), as the user
   chose. Both of its modes ran past a session token's end under a declaration
   (`anthropic-evidence.md`, "Remote Control beyond its session tokens' 13 hours").
4. The declaration and its refusal exist (`design.md`, "Brokered agent logins"). A declared
   sign-in, turn, refresh and sign-out of each client is measured (`anthropic-evidence.md`, "a
   declared subscription sign-in"; `openai-evidence.md`, "declared sign-ins"), but not Claude Code's
   Console sign-in or `ant`'s under a declaration.
5. Rewrite the documents that record what this plan reverses, and delete each plan fact once they
   record it. Each rewrite lands in the commit that makes it true, so that the documents describe
   the current design. One remains: `design.md`, "Credential brokering at the egress proxy",
   "Copilot CLI's `copilot login`" under "Left out", with step 6.
6. Broker the other agents' logins, each after a measurement as in step 1, in this order. A forge
   token rates above a model token (`design.md`, "Credential brokering at the egress proxy"):
   - Copilot CLI's `copilot login`, whose OAuth token has the `repo` scope and is kept in
     plaintext under `~/.copilot` (SECURITY.md, "The web reached through the model provider").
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
       - The device poll's `authorization_pending` is a `200` (`github-evidence.md`, "the
         sign-in's bodies"), and the proxy takes every `2xx` sign-in answer for a token answer.
         A pending poll must pass and leave the login as it is.
     - A declared launch checks the account before it stores a sign-in, from the token answer
       (`LoginExchange.scala`), and Copilot's names none. So the entry needs the account by
       another request with the new token before the login is stored: the proxy's own
       `GET /user`, or Copilot's next `/copilot_internal/user`, which leaves an unchecked login
       stored until then. Step 6 chooses.
     - A signed-in `gh`'s token goes to `/copilot_internal/user` beside Copilot's own. Answered
       `403` there, Copilot went on with its own token ("the token against a synthetic server").
       A declared launch refuses `gh`'s token there only where a workspace rule grants a write at
       `api.github.com`, which locks the host (`design.md`, "Refusing another credential at a
       credential-locked host").
     - A TUI turn sends `POST /cmc_internal/api/agents/sessions` to `api.github.com`, which no
       default rule grants. Answered `403`, the turn completed (the same section).
     - A second account's sign-in keeps the first account's token in `config.json`, but replaces
       the volume's login, which retires the first account's placeholder (`design.md`, "Brokered
       agent logins").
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
       ("The rewrite"). The refreshes after the first ask for no `openid`, and Google may answer a
       refresh without an ID token (`google-evidence.md`, "the account's identifiers"). If the
       sign-in names the user by its ID token and a refresh's answer names none, the proxy stores
       no refresh. Open: what each refresh's answer names.
     - The refreshes ask for `cloud-platform`, `aicode` and other scopes beside the one scope of
       the authorization URL, `flexible-api`, and the proxy stores a refresh only with scopes
       within the sign-in's ("The rewrite"). Open: whether the code exchange's answer names them
       (Open questions).
     - The entry takes `account-id=` if the code exchange answers an ID token: Google never
       reuses or changes a `sub` (`google-evidence.md`, "the account's identifiers").
     - It takes `email=` only for an address ending in `@gmail.com`, which Google gives to no
       other account. The store's rule for recording an address needs that condition.
       - For an address outside Gmail and Workspace, "ownership of the third party email account
         may have since changed" while `email_verified` stays true
         (https://developers.google.com/identity/gsi/web/guides/verify-google-id-token).
       - A Workspace address, with `email_verified` true and `hd` set, is Google's to vouch for,
         but its administrator can give it to another account, which step 1's rule for `email=`
         excludes. Open: whether to accept it, as an exception that rests on the administrator.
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

- Two launches sharing one volume both keep working through a sign-in and a refresh in either, in
  both orders. After one proxy is killed between a test provider's refresh answer and the store's
  write, the next refresh sends the old refresh token once: the login continues where the test
  provider accepts it, and ends with a refused refresh where it does not.
- A sign-in replaces the volume's login for its client, whatever account, sign-in kind or scopes
  the stored login has, and gives the client new placeholders. Two launches that sign in at once
  to different accounts leave one login whole in the store, the later write's. Where the other
  sign-in's client saves its credentials last, its requests fail, and the next sign-in works.
- After a sign-out, a sign-in to another account replaces the login. A keyless Console sign-in on
  a volume that holds Claude Code's subscription login replaces it.
- A revoke while a refresh holds the lock leaves no login afterwards. A refresh exchange that its
  time bound ends before the whole response has arrived leaves the old token in the store and is
  not retried.
- `--reset-login` while a proxy on the volume runs applies to that proxy's next request: the
  login's placeholders then authenticate nothing. The action changes the store through its
  short-lived container, with or without a session on the volume, and leaves no container behind.
- With `--persistent-volume=<name>` in the options file, `--reset-login` drops the login of that
  volume, and `--no-options-file` makes it act on the directory's own volume.
- A first launch on a fresh volume starts, and two concurrent first launches on one name share a
  volume and its store. A launch whose proxy starts while another proxy's refresh holds the store's
  lock reports ready once the refresh ends, within the refresh's bound.
- `--reset` during a delayed refresh exchange removes the proxy (`podman rm --force`) and the
  volume with its store.
- A proxy killed at each point of a store write leaves the old state or the new one, whole.
- After the agent deletes its credentials without a revoke request, its placeholders keep working
  until `--reset-login` drops the login, and authenticate nothing afterwards.
- In a launch that brokers the login, a refresh request with a real refresh token is refused, and
  the refusal says to sign in again. A volume whose client holds real tokens is brokered at the
  sign-in that its refused refresh asks for.
- Codex's token exchange for an API key and `claude setup-token`'s exchange are refused before
  they are forwarded. Codex's browser sign-in completes without a key, and the `setup-token`
  refusal says to run it outside the sandbox. Codex's authorization-code exchange and its
  refreshes pass and change only their own store entries.
- Codex's device poll answers pass unchanged, and store nothing.
- Codex's workspace switch at `/backend-api/accounts/switch-workspace-token` is refused before it
  is forwarded, and no token of another workspace reaches the volume.
- `create_api_key` is refused before it is forwarded, at the volume's placeholder and at any other
  credential, and no key reaches the volume. A keyless Console sign-in completes, survives the next
  launch, and leaves placeholders in its profile; its refresh at `api.anthropic.com` changes only
  its own store entries.
- `ant auth logout`'s first revoke request retires the login, and its second is forwarded
  unchanged. When another sandbox signs in between the two, that new login's placeholders keep
  resolving. A revoke carrying a real token from before brokering is forwarded unchanged, and
  neither case changes the store.
- The trusted-device enrollment is refused before it is forwarded, and no `device_token` reaches the
  volume.
- A run of each of Remote Control's modes that lasts longer than the session token's 13 hours
  completes a turn before and after the renewal, under a declaration. No real token of Remote
  Control reaches the sandbox.
- Remote Control's registration and session bridge without the login's placeholder are refused
  before they are forwarded, and a poll for work under another key passes as sent. Each of the
  three is refused with the placeholder beside another credential, in either order. A read at
  `api.anthropic.com` with the placeholder and a path outside the canonical form is refused.
- A sign-in, a revoke or `--reset-login` while a registration or a poll waits at the provider leaves
  no token of it in the store, and the answer reaches the client as a `502`, a poll's without work
  included.
- An `ant auth login` replaces the volume's Claude Code login, as a Console sign-in does; Claude
  Code then uses that profile, and a refresh by either client changes only that login's store
  entries.
- A write at a brokered login's host whose path holds an empty segment, a `;`, a backslash or a
  character outside printable ASCII is refused before it is forwarded, at an endpoint, under a
  checked prefix, at a refused route and at any other path of the host: `//v1/oauth/token` and
  `//api/oauth/claude_cli/create_api_key` at `api.anthropic.com`. A read there passes in any
  spelling that the ruleset admits.
- A checked response that the proxy does not forward reaches the client as a `502` whose
  `Proxy-Status` names `http_response_body_size`, `http_response_content_coding` or
  `http_protocol_error`, and the log as a `deny` line with the request's `id=`. A refused token
  or revoke request reaches the client as a `403`.
- The `allow` line of a write to a token or revoke endpoint ends in `login=<name>:` and the
  proxy's decision, and no request's audit line holds text from a body; the `logins reported:`
  line alone holds the address and names (SECURITY.md, "The audit line grammar"). A request whose
  access placeholder resolved carries `inject=login:<name>`, and one at a host outside the entry
  carries the same `cred=<n>` without it.
- A response to a write under `/v1/oauth/` on `api.anthropic.com` with an undeclared token field is
  refused, and a `/v1/messages` stream passes as it arrives. A documentation page of 1 MiB at
  `platform.claude.com` passes as it arrives, and so does a read under `/v1/oauth/`. Under the
  presets alone, the ruleset refuses a write outside the checked prefixes at
  `platform.claude.com` and `auth.openai.com`, except the `POST` at `platform.claude.com`
  `/docs/mcp`; `/docs/mcp/register` is refused. Where a workspace's rule grants such a write, a
  token response there passes unchecked.
- A refresh response with an undeclared token field is refused to the client, and the store holds
  its declared tokens: the next request under the same placeholders reaches the provider with the
  new access token. A refresh response that names another user, organization or workspace, or a
  scope beyond the sign-in's, stores nothing; scopes in another order, or fewer, are no change.
  The proxy also stores nothing when a refresh response leaves out the user, the organization,
  the workspace or the scopes that the sign-in named, or names a workspace where the sign-in
  named none. A sign-in's or a refresh's response whose ID token holds a claim's name outside
  ASCII, or a claim twice, is refused and stores nothing.
- A token request with another `client_id` is forwarded as sent, and its response changes nothing
  in the store. So is a `jwt-bearer` grant that names no client ID.
- A sign-in's exchange with the entry's client ID as the user of a `Basic` header, and none in the
  body, is brokered as one with the ID in the body: its response reaches the client with
  placeholders. A refresh under the header's ID carries the real refresh token.
- A token request with one client ID in the body and another in a `Basic` header, with two
  `Authorization` headers, or with a `Basic` header that is not base64, is refused before it is
  forwarded. So is a sign-in's exchange that names no client ID.
- On one volume, Codex and OpenCode's "Sign in with ChatGPT" are signed in at once. Whichever signs
  in last, each completes a turn and refreshes. A launch that gives `no-broker` for one of
  `codex` and `opencode` still refuses to start on a tunnel to `auth.openai.com`.
- OpenCode's legacy device code sign-in completes a turn and refreshes on Codex's placeholders. On
  one volume it signs Codex out, and a later Codex sign-in signs it out; a "Sign in with ChatGPT"
  login there stays signed in through both.
- OpenCode's "Sign in with ChatGPT" completes with the real ID token and placeholders for its access
  and refresh tokens, and a refresh returns no real token, the ID token included. A revoke request
  at `/api/accounts/oauth/revoke` retires the login, also where `CODEX_ACCESS_TOKEN@openai` locks
  `auth.openai.com`. After an `opencode auth logout` that sends none, `--reset-login=opencode`
  does. A second account replaces the first.
- A `POST` to `/v1/realtime/client_secrets` at `api.openai.com` is refused under the `opencode`
  placeholder and passes under another credential, and so is each other route of the entry.
- A sign-in or a dropped login in one proxy applies to the next request in another running proxy.
- Under `--egress-login=codex=email=EMAIL`, a foreign key at `chatgpt.com` is refused before any
  sign-in, and a session without a sign-in leaves the store unchanged. A sign-in to the declared
  address replaces the login, and its placeholder passes. A sign-in to another address, one whose
  response names no address, or one whose `email_verified` is false, is refused, names both
  identities and stores nothing, and a relaunch with the corrected declaration takes its sign-in. In
  a launch that declares no login, the same sign-ins replace the login. After such a sign-in whose
  `email_verified` is false, the store records no address, and a launch that declares that address
  refuses the login's placeholder.
- `account-id=` behaves as `email=` does, by the user's ID.
  `--egress-login=opencode=account-id=ID` is refused, and so is an `email=` value without `@`. A
  declared address in another letter case than the sign-in's is refused, and the refusal names both
  spellings.
- Under a declaration, the refusal's reason on the audit line names no account, and its body names
  both. A refresh of another account's login passes. Codex's WebSocket handshake under another
  account's placeholder is answered 426.
- The proxy refuses to start on a declaration without the store, and without inspection where the
  ruleset inspects one of the login's hosts, even if it allows only its token host. A launch under
  `deny-all` with a declaration starts.
- A later launch without the option resolves the login's placeholder and refuses no foreign key
  at its hosts. A launch that declares another address than the store's login names starts,
  refuses the placeholder and names both addresses; a sign-in to its declared address then
  replaces the login. Of two running launches that declare different addresses, each refuses the
  placeholder while the store's login names the other's address.
- A running session's refusal does not change when another launch on the volume declares a login
  or selects a preset credential.
- With a preset entry and a declared login at one host, each placeholder passes, and a foreign
  token is refused. In a launch that selects the preset entry and declares no login, the login's
  placeholder is refused there and the refusal names `--egress-login`, and a sign-in in that
  launch replaces the login as in any other.
- A launch that declares a login and binds a credential-locked host with `--egress-cred` starts,
  and the binding's placeholder passes there as the login's does; a foreign token is refused.
- No workspace file declares a login. A declaration by a label that the login's entry does not
  declare is refused, and names the labels that it does.
- A command-line `--egress-login` replaces the options file's entry for its login, whether it
  declares an account or gives `no-broker`, and its empty value drops the file's entries. A launch
  that names one login twice is refused, and so is a value other than `no-broker`, `email=` or
  `account-id=`, with a refusal that lists the forms.
- The banner prints a `declared login:` line per declaration, and says of the store's login whether
  its account is the declared one. `--egress-effective` prints the same `declared login:` line.
- For a login that the launch does not declare, the banner names the login's address and
  `--egress-login`, and says that the launch refuses no other credential at the login's hosts;
  with a preset credential selected at the login's host, it says that the login's placeholder is
  refused there. The launch after a sign-in names the new address. After a sign-in whose proxy
  died before reporting it, the next launch's banner names the new address where that launch's
  proxy reported before the banner printed, and the old one where it had not; the launch after
  names the new one in both orders.
- A launch that brokers a login refuses to start on a ruleset that makes its login host or an API
  host a tunnel, and names the tunnel rule and `no-broker`; the proxy refuses to start on the
  same ruleset. `--egress-effective` prints the same refusal. A launch that gives `no-broker`
  for the login starts and opens the tunnel, unless another login that it brokers names the host.
- After `--reset-login`, a running launch that declares the login refuses the login's
  placeholder and a foreign token at the login's API hosts, and a preset entry's placeholder that
  it selected there still passes.
- Under `no-broker`, the login's sign-in, refresh and Remote Control pass with real tokens, its
  checked prefixes' responses pass unchecked, and its credential-creating routes pass. Another
  login's brokering in the same launch is unchanged. The login's placeholders reach the provider
  as sent, and the banner says that a client signed in under brokering must sign in again.
- Without `EGRESS_LOGIN`, the proxy brokers every login of its catalog. A `logins reported:` line
  whose organization's name holds a line break or a control character stays one line in the log, and
  the banner spells the character out; a letter outside ASCII prints as it is. A launch after a
  sign-in in this workspace's previous session names the new address, and one after a revoke there
  names no login. After a sign-in in a linked worktree that shares the main worktree's volume,
  `--reset` in the main worktree, and a launch of the linked worktree, the banner names no login of
  the removed volume; nor does a launch after an interrupted `--reset-all`.
- Two running launches on one volume, one with `no-broker` for a login and one without: a sign-in
  in the first writes real tokens, the second's refresh of them is refused and names a sign-in,
  and after that sign-in the first's requests carry placeholders that resolve nothing there.
  Until the second's sign-in, the store keeps the brokered login that predates the first, which
  that sign-in then replaces. Where the `no-broker` sign-in wrote another Anthropic profile, or
  another OpenCode account, its real tokens stay in that record after the brokered sign-in, and
  the banner's note on the active account covers the difference.
- No workspace file gives `no-broker`.
- A proxy whose store is missing starts with no login, and one whose store exists but cannot be
  read refuses to start and leaves the store.
- A brokered login, then a `no-broker` launch with a tunnel and a sign-in, completes a request; a
  later brokered launch, on a ruleset without the tunnel, refuses its refresh, and a sign-in
  brokers it again.
- A response to a checked write with a token-like field at an undeclared path, with an error
  status, or beside a declared field at a token endpoint is refused, as is a body over the bound,
  whether its length is declared, chunked or ended by the connection's close. An error response
  that holds only declared token fields is refused and changes nothing in the store.
- A refresh whose real token differs in length from its placeholder reaches the provider with a
  matching `Content-Length`, and a chunked one arrives with a `Content-Length`. A token request
  over the bound is refused before any byte reaches the provider. A request with
  `Expect: 100-continue` gets the proxy's `100` and completes without waiting for the client's
  own timer.
- A token or revoke request that repeats `grant_type`, `client_id` or `expires_in`, in JSON or in a
  form body, or that repeats a name only in its encoding or its letter case, such as `client%5Fid`
  or `Client_Id`, is refused before it is forwarded. A response that repeats `access_token`, or a
  name in a nested object, is refused and stores nothing; so is one with `"access_token"` and
  `"\u0061ccess_token"`, and one with an undeclared token field whose name is spelled with escapes
  or in another letter case, such as `sessionToken`. A body with a member's name outside ASCII,
  such as `acce\u017fs_token` beside `access_token`, is refused.
- A token request of the entry's client with a grant that the entry does not declare, with no
  `Content-Type`, with a type that is neither JSON nor a form, or with a JSON object under a
  form's type, is refused before it is forwarded. A sign-in's response of another type than JSON
  or a form is refused and stores nothing, and an empty one passes.
- A response to a checked write that repeats a real token of the volume's login outside its
  declared field, in an error's description or in a nested array, reaches the client with the
  placeholder in each place, and the audit line counts each replacement, two for a token that one
  string holds twice. A response that holds a real token in a field's name is refused, and a
  sign-in's response that is refused for that reason stores nothing.
- A refusal's reason names no member of a response: one whose member is named after a real token,
  twice or as an undeclared token field, is refused with a reason that holds no part of the token.
- A response with an error status that holds a field which the catalog declares for the path is
  refused, whatever the field's name, such as `access_key`.
- A token request with an empty `client_id` names no client: a sign-in's exchange with one, and no
  `Basic` header, is refused.
- A successful change to the logins leaves no `logins.new` file, even after an interrupted write
  left one, or after a second name of `logins` was found there.
- A token response whose rewrite changes its length reaches the client with a matching
  `Content-Length`, whether the provider framed it by length, chunked it or ended it by closing
  the connection. A `204` to a checked write reaches the client without `Content-Length` or
  `Transfer-Encoding`, even when the provider sent one. A `103` before a final response reaches
  the client without either header, and the final response is reframed.
- One client that sends two refreshes a second apart keeps working, and both responses carry the
  same placeholders.
- A refresh that changes a claim Codex reads, such as the plan type, reaches Codex's stored ID
  token. Codex refreshes before the access token's `exp` without a 401, and an older access
  placeholder still resolves.
- `--reset-all` keeps a user-named volume and its login.
- A revoke request that a workspace rule refuses leaves the login until `--reset-login` drops
  it. Codex's revoke of an access token, which carries no `client_id`, retires the login.
- Codex's sign-out receives its placeholder in the revoke answer's `token` field, and no real token.
- Once a sign-in is brokered, no real access or refresh token of it reaches the sandbox's
  environment or persistent volume (`ProxyContainerTest`). Neither does a real ID token, but in the
  answer to OpenCode's sign-in, which OpenCode does not store.
- Removing the volume removes its store, and a placeholder copied out of the session authenticates
  nothing elsewhere.
- In the production image, Claude Code, the Codex TUI and `codex exec` each sign in, refresh and
  complete a turn with brokering, Codex once by its device sign-in and once by its browser
  sign-in, and OpenCode by "Sign in with ChatGPT".
