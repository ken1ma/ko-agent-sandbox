# Evidence for preset/google

[The defaults file](../../app/src/main/resources/defaults/preset/google) inspects
Antigravity's hosts on this evidence.
[`doc/agent-measurement.md`](../../../doc/agent-measurement.md) says how a client is measured,
and how much a report establishes.

## Antigravity

`agy` 1.5.3, the image's version on 2026-11-11, at `cloudcode-pa.googleapis.com`,
`daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, and the `businessaicode`
and `aiplatform` hosts. The "Documented" pages were read on 2026-09-28, and the issues under
"Reported" on 2026-11-11, with each state as of that day.

- `aicode.googleapis.com` has no line: `/voice` streams there over gRPC, which needs HTTP/2, so a
  workspace adds the host as a tunnel (the defaults file; `doc/TODO.md`, "Deferred — an HTTP/2
  relay for gRPC hosts"). Without the host, agy falls back for its flags, and its turns complete.
- Documented: nothing on a proxy or a CA in the 28 CLI pages under
  https://antigravity.google/docs/cli.
- Reported:
  - 1.0.2 on Windows sent `loadCodeAssist` past `HTTPS_PROXY`
    (google-antigravity/antigravity-cli #181, closed as a duplicate).
  - 1.1.21 on Windows sent `loadCodeAssist` through the proxy, and the model calls,
    `streamGenerateContent`, directly (#875, open).
- The measurement below put `daily-cloudcode-pa.googleapis.com` under inspection by default, with
  `cloudcode-pa.googleapis.com` and `oauth2.googleapis.com`. Every model call went to
  `daily-cloudcode-pa.googleapis.com`, as `POST /v1internal:<method>`.
- The API-key and Business modes' hosts have no line, and a workspace adds them as tunnels (the
  defaults file). Still to measure: the GCP-licensed accounts on `cloudcode-pa`, the Business
  sign-in, which waits for such an account, and where a `GEMINI_API_KEY` session sends the key,
  which waits for a key. A key in the query, `?key=`, keeps `generativelanguage.googleapis.com` out
  of inspection (`doc/agent-measurement.md`, "Rules").

## Measured with agy 1.5.8 on 2026-11-14

Signed in with a consumer account, under `deny-unless-allowed`.

- Modes: `agy -p` with a shell call and a subagent that makes its own shell call;
  `agy --conversation -p` with a shell call; the interactive TUI in this repository, with two turns
  and `/compact`, a sign-out, a sign-in and a message, then `/voice` under `--audio=mic`; a token
  refresh, forced by moving the token file's expiry into the past; the TUI with a turn under
  `deny-unless-selected`.
- The client negotiated HTTP/1.1 and trusted the launch CA. The language server sends the model
  requests as `antigravity/cli/1.5.8`; the sign-in, userinfo and picture requests are
  `Go-http-client/1.1`.
- Within each sign-in, the model host's requests and the userinfo read carried the same credential
  index. The token endpoint's codes and tokens travel in bodies, so its lines carry no `cred=`.
- `streamGenerateContent` bodies are chunked, with `?alt=sse` in the query; every other body
  declared a `Content-Length`. No query held a credential.
- After each turn, `recordTrajectoryAnalytics` uploaded 37 to 208 KB to the model host.
- In this repository, the TUI sent `github.com` a `HEAD` of the repository's own path, without a
  credential, after a turn. Under `deny-unless-selected`, which admits no catalog host, the proxy
  refused that `CONNECT`, and the turn completed.
- The sign-out sent no request. The sign-in exchanged its code at `oauth2.googleapis.com/token`;
  without a D-Bus session, agy keeps the token in
  `~/.gemini/antigravity-cli/antigravity-oauth-token`.
- Other Google clients in a session, such as gcloud, exchange their tokens at
  `oauth2.googleapis.com` too. Only agy's exchange and refresh are measured.
- The refusals: `play.googleapis.com` (telemetry), every few seconds while agy runs;
  `www.gstatic.com` (the plugin marketplace), at the TUI's start; `aicode.googleapis.com` (the
  flags), at each start. agy works without them.
- The errors, each at a process's exit: a connection that agy closed or reset without a request,
  once (agy 1.5.9) before its TLS handshake; and the response to a `recordTrajectoryAnalytics`
  upload that agy abandoned ("context canceled" in agy's log), whose relay to agy failed with
  Broken pipe.
- `/voice` and `fetchConfig` went through a tunnel to `aicode.googleapis.com`, which the
  measurement allowed. No mode or turn failed.
- Unmeasured: the GCP-licensed accounts on `cloudcode-pa`, inspected on this client's evidence; the
  Business sign-in; `GEMINI_API_KEY`, whose key may travel in the query.

### The lines that MeasurementReport accepts

`MeasurementReport` reads this block (`doc/agent-measurement.md`, "The measurement suite").
Each `<...>` stands for one segment.

```measurement-report
path daily-cloudcode-pa.googleapis.com /v1internal:loadCodeAssist /v1internal:fetchAvailableModels
path daily-cloudcode-pa.googleapis.com /v1internal:fetchAdminControls /v1internal:fetchUserInfo
path daily-cloudcode-pa.googleapis.com /v1internal:retrieveUserQuotaSummary
path daily-cloudcode-pa.googleapis.com /v1internal:listExperiments
path daily-cloudcode-pa.googleapis.com /v1internal:streamGenerateContent
path daily-cloudcode-pa.googleapis.com /v1internal:writeTrajectoryAcls
path daily-cloudcode-pa.googleapis.com /v1internal:recordTrajectoryAnalytics
path daily-cloudcode-pa.googleapis.com /v1internal/cascadeNuxes
path oauth2.googleapis.com /token
path www.googleapis.com /oauth2/v2/userinfo
path lh3.googleusercontent.com /a/<picture>
path github.com /<owner>/<repo>
refused play.googleapis.com CONNECT
refused www.gstatic.com CONNECT
refused github.com CONNECT
refused aicode.googleapis.com CONNECT
refused businessaicode.googleapis.com CONNECT
error daily-cloudcode-pa.googleapis.com tunnel: Connection reset
error daily-cloudcode-pa.googleapis.com client closed before sending a request
error daily-cloudcode-pa.googleapis.com relay: client: Broken pipe
error daily-cloudcode-pa.googleapis.com tunnel: expected 5 bytes, got 0
```

## Measured with agy 1.5.30 on 2026-12-13

In a session, a stand-in `CONNECT` proxy read each ClientHello of agy and closed the connection.
Under the image's setting, `AgentMeasurementTest`'s agy modes completed after one token refresh,
and `MeasurementReport` accepted every line. In the TUI, `/logout` and a new sign-in succeeded.

- The binary names its toolchain `go1.28-20261207`. Go 1.28 adds the `tlsechgrease` setting, under
  which crypto/tls sends a GREASE Encrypted ClientHello extension
  (https://github.com/golang/go/blob/master/doc/godebug.md).
- Each ClientHello to `oauth2.googleapis.com` and `play.googleapis.com` carried the extension, with
  the host as its SNI and another `config_id` on each connection.
- With `GODEBUG=tlsechgrease=0`, which the image sets, no ClientHello carried the extension.
- The proxy ignores the extension on an inspected host and refuses it on a `tunnel` host
  (`SECURITY.md`, "Egress proxy"). So without the setting, agy fails at a host that a workspace
  adds as a tunnel, such as `aicode.googleapis.com`.
- During the sign-in the proxy refused one `CONNECT` to `businessaicode.googleapis.com`, and the
  sign-in completed without the host.
- The sign-in posted to `oauth2.googleapis.com/token` five times within four seconds, and the
  requests after it carried four credential indexes, where each sign-in of 1.5.8 carried one.

## Read in Google's documentation on 2026-12-22: the account's identifiers

- Google's token endpoint answers an `id_token` "during the initial Authorization Code exchange and
  can also be returned during a Refresh Token request if the openid scope was granted". It answers a
  `refresh_token` "only" at the code exchange
  (https://developers.google.com/identity/openid-connect/reference, "Token Endpoint").
- An ID token's `sub` is "unique among all Google Accounts and never reused", and "the sub value is
  never changed". Its `email` "may not be unique to this account and could change over time"
  (https://developers.google.com/identity/openid-connect/openid-connect, "An ID token's payload").
  `hd` is "The hosted domain associated with the user's Google Workspace or Cloud organization"
  (the reference above, "UserInfo Endpoint").
- Google gives a Gmail address to no other account:
  - Gmail refuses a username that is "The same as a username that someone used in the past and
    then deleted" (https://support.google.com/mail/answer/56256, "The username I want is taken");
  - after a change of address, "no one else can use it. Even if you delete your Google Account, no
    one can use your old Google Account email" (https://support.google.com/accounts/answer/19870).
- An address "set up through your work, school, or other group" changes only through "your
  administrator" (the last page above). Google promises nothing about such an address's next owner.
- agy keeps its token in the operating system's keyring, on Linux "Secret Service/dbus", and its
  `/logout` "clears active credentials and local cache directories"
  (https://antigravity.google/docs/cli/authenticate/). Without a D-Bus session it writes the file
  that "Measured with agy 1.5.8" names.

## Read in Google's documentation on 2026-12-23: the addresses that Google is authoritative for

From https://developers.google.com/identity/gsi/web/guides/verify-google-id-token:

- "Using the `email`, `email_verified` and `hd` fields, you can determine if Google hosts and is
  authoritative for an email address." Where "`email` has a `@gmail.com` suffix, this is a Gmail
  account", and where "`email_verified` is true and `hd` is set, this is a Google Workspace
  account".
- "When `email` does not contain a `@gmail.com` suffix and `hd` is absent, Google is not
  authoritative". There `email_verified` "can also be true as Google initially verified the user
  when the Google account was created, however ownership of the third party email account may
  have since changed."
- "The domain of the `email` claim is insufficient to ensure that the account is managed by a
  domain or organization."

## Measured with agy 1.6.1 on 2026-12-22: the sign-in's clients and scopes

`agy login --no-browser` with an empty home, which printed the authorization URL and stopped
without a code; then the same with `AGY_UNIFIED_LOGIN=0`.

- By default the URL named the client `884354919052-36trc1jjb3tguiac32ov6cod268c5blh` and the one
  scope `https://www.googleapis.com/auth/flexible-api`, without `openid`.
- With `AGY_UNIFIED_LOGIN=0` it named the client `1071006060591-tmhssin2h21lcre235vtolojh4g403ep`
  and the scopes `cloud-platform`, `userinfo.email`, `userinfo.profile`, `cclog`,
  `experimentsandconfigs`, `aicode` and `openid`.
- The binary holds the string `openid https://www.googleapis.com/auth/userinfo.email`, a scope list
  that a token request can send.
- The requests after agy 1.5.30's sign-in carried four credential indexes ("Measured with agy
  1.5.30"), so agy uses several access tokens of one sign-in at once.
- Open: whether the code exchange answers an `id_token`, which would name the account by `sub` and
  `email`. "The sign-in's tokens against a synthetic server" shows the refreshes and the
  sign-out.

## Measured with agy 1.6.1 on 2026-12-22: the sign-in's tokens against a synthetic server

`agy login --no-browser` with a code on standard input, `agy login --status`, `agy -p` and
`agy logout`, each with an empty home and `AGY_UNIFIED_LOGIN=1`. `HTTPS_PROXY` named a loopback
server that terminated TLS with a one-day CA named in `SSL_CERT_FILE`, answered every request
itself and forwarded none. Each token answer held a new access token, and each case changed what
the answers held. The server logged each request's host, path, body field names, grant type and
scopes, and which issued token it carried. So these show what agy sends and keeps, not what Google
answers.

- The sign-in posted five times to `oauth2.googleapis.com/token`, form-encoded, each with
  `client_id` and `client_secret`:
  - the code exchange, with `code_verifier` and the scopes `openid` and `userinfo.email`;
  - a refresh with `openid`, `userinfo.email` and `userinfo.profile`;
  - a refresh with `cloud-platform`, `userinfo.email`, `userinfo.profile`, `cclog` and
    `experimentsandconfigs`;
  - two refreshes with those and `aicode`.
- The sign-in sent each refresh's token to other requests: the first and the second to
  `/oauth2/v2/userinfo` at `www.googleapis.com`, the second to `businessaicode.googleapis.com`, and
  the third and the fourth to `daily-cloudcode-pa.googleapis.com`.
- agy kept only the last access token, with the refresh token, in
  `~/.gemini/antigravity-cli/antigravity-oauth-token-unified`: fields `auth_method`,
  `id_token_email`, `tier_display_name`, `token` and `unified`, and in `token`, `access_token`,
  `expiry`, `refresh_token` and `token_type`. A turn sent that token alone, to
  `daily-cloudcode-pa`, `www.googleapis.com` and `play.googleapis.com/log`.
- agy reads an ID token's `email`:
  - with an ID token in the code exchange's answer, the sign-in printed and kept its address, and
    left out the refresh with `openid`;
  - with an ID token only in the refreshes' answers, the sign-in printed userinfo's address, and
    `id_token_email` and `agy login --status` held the ID token's;
  - a malformed ID token changed nothing.
- With access tokens shaped as JWTs whose `exp` had passed, the sign-in and the turn completed.
- `agy login --status` sent one refresh, with the `aicode` scopes. `agy logout` sent no request
  and deleted the file.
- Open: whether Google's code exchange answers an `id_token` to these scopes.

## References

- google-antigravity/antigravity-cli #181, #875 — request paths that ignored `HTTPS_PROXY` in
  released versions
