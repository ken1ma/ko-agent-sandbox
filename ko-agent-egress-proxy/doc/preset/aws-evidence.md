# Evidence for preset/aws

[The defaults file](../../app/src/main/resources/defaults/preset/aws) inspects
Kiro CLI's hosts on this evidence.
[`doc/agent-measurement.md`](../../../doc/agent-measurement.md) says how a client is measured,
and how much a report establishes.

## Kiro CLI

`kiro-cli` 3.1.0, the image's version on 2026-11-11, at `runtime.us-east-1.kiro.dev` and
`management.us-east-1.kiro.dev`, each also in `eu-central-1`. The "Documented" pages were read on
2026-09-28, and the issues under "Reported" on 2026-11-11, with each state as of that day.

- Documented: `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from v1.8.0
  (https://kiro.dev/docs/cli/quick-start, "Proxy configuration"). Neither that page nor the
  firewall page has a CA setting.
- The firewall page names the `runtime` and `q` hosts "Kiro service", and the `management` hosts
  "Configuration, access management". The page says that CLI application traffic, chat and
  completions included, follows the proxy settings
  (https://kiro.dev/docs/privacy-and-security/firewalls).
- Reported:
  - 2.8.1 on Windows spawned the `acp` child of interactive `chat` without the parent's proxy and
    certificate variables (kirodotdev/Kiro #9608, closed as completed).
  - 2.10.0 under WSL failed behind a TLS-inspecting proxy in its v3 harness, while v2 worked
    (#9860, closed as completed).
- The measurement below put the hosts under inspection by default, with the sign-in hosts.
  - Every mode ran the V3 engine, in a Node child that kept the proxy and CA variables.
  - Every request to `runtime` and `management` carried `cred=`: a bearer token, not a SigV4
    signature.
  - V3's model calls are `POST /v1/responses` on `runtime`, and its other calls are `POST /`.
  - Under `deny-unless-selected`, which admits the preset alone, a TUI turn completed.
- The V2 engine, kiro-cli's own `acp` child, sends its model calls to
  `q.us-east-1.amazonaws.com`, and its turns completed under inspection. Kiro removes V2 in
  January, so `q` has no line, and a workspace that runs V2 adds it (README, `kiro-cli`).

## Measured with kiro-cli 3.3.0 on 2026-11-14

Signed in with a Google account in us-east-1, under `deny-unless-allowed`.

- Modes: `kiro-cli chat --v3 --no-interactive` with a shell call and a subagent that makes its own
  shell call; `--resume-id` with a shell call; the V3 TUI in this repository, with two turns,
  `/compact` and a message; `kiro-cli logout`, `kiro-cli login --use-device-flow` and a turn; a
  token refresh at the token's expiry; the TUI with a turn under `deny-unless-selected`.
- Each mode ran in a Node child of kiro-cli, which sent the model calls as `KiroCLI/3.3.0` and the
  rest as `aws-sdk-js`. kiro-cli itself sent the sign-in requests as `Kiro-CLI`, and read the
  profile at `management` as `aws-sdk-rust`. Every client negotiated HTTP/1.1 and trusted the
  launch CA.
- Within each sign-in, every request to `runtime` and `management` carried the same credential
  index. The sign-in host's codes and tokens travel in bodies, so its lines carry no `cred=`.
- Every body declared a `Content-Length`; `/v1/responses` bodies held 54 to 63 KB. No query held a
  credential.
- A request to `/` names its operation in a header, as AWS's JSON protocol does, so its line does
  not.
- `management`'s query names the Kiro profile's ARN, which holds an AWS account number.
- The sign-in polled `/oauth/device/poll` every five seconds until the browser approved the code.
  The logout sent `/logout`.
- The refusals: telemetry every few seconds while Kiro runs; `app.kiro.dev` twice at each start;
  the update host at the TUI's start.
- The error: once, at a V3 start, a `CONNECT` to `management` sent no byte before closing, and the
  turn completed.
- Signed out, `kiro-cli whoami` sent `cognito-identity` two requests without a credential. With the
  host refused, kiro-cli tried it three to six times at each start, and the turns completed.
- At the token's expiry, kiro-cli refreshed the token at `/refreshToken`, and the turn completed. A
  refresh forced by moving the stored expiry 50 minutes early was answered 401 there instead, and
  kiro-cli deleted the token.
- A token from a sign-in three minutes after that 401 was rejected from its first use: "The bearer
  token included in the request is invalid", in Kiro's log, under both profiles. The next sign-in's
  token worked and refreshed.
- Unmeasured: eu-central-1; the Builder ID and Identity Center sign-ins at `oidc`; the GitHub
  sign-in.

### The lines that MeasurementReport accepts

`MeasurementReport` reads this block (`doc/agent-measurement.md`, "The measurement suite").

```measurement-report
path runtime.us-east-1.kiro.dev / /v1/responses
path management.us-east-1.kiro.dev /
path prod.us-east-1.auth.desktop.kiro.dev /oauth/device/authorization /oauth/device/poll /logout
path prod.us-east-1.auth.desktop.kiro.dev /refreshToken
refused telemetry.us-east-1.kiro.dev CONNECT
refused client-telemetry.us-east-1.amazonaws.com CONNECT
refused app.kiro.dev CONNECT
refused prod.download.cli.kiro.dev CONNECT
refused cognito-identity.us-east-1.amazonaws.com CONNECT
error management.us-east-1.kiro.dev tunnel: expected 5 bytes, got 0
```

## Read in AWS's and Kiro's documentation on 2026-12-22: the sign-ins' identities

- Kiro's GitHub and Google sign-ins use `prod.us-east-1.auth.desktop.kiro.dev` for "Token
  exchange, refresh, and logout", and `cognito-identity.us-east-1.amazonaws.com` for "Federated
  identity for social sign-in" (https://kiro.dev/docs/privacy-and-security/firewalls.md). No page
  read describes those tokens or the account that they name.
- The Builder ID and Identity Center sign-ins use `oidc.<region>.amazonaws.com` for "OIDC token
  exchange" (the same page).
  - AWS's `CreateToken` answers `accessToken`, `expiresIn`, `refreshToken` and `tokenType`. "The
    idToken is not implemented or supported"
    (https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html).
  - A client from `RegisterClient` holds a secret until `clientSecretExpiresAt`, "the time at which
    the clientId and clientSecret will become invalid"
    (https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_RegisterClient.html).
  - The OIDC API has four actions, `CreateToken`, `CreateTokenWithIAM`, `RegisterClient` and
    `StartDeviceAuthorization`, and none of them names the user
    (https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_Operations.html). The
    access portal's `emailAddress` is "The email address of the AWS account that is assigned to the
    user" (https://docs.aws.amazon.com/singlesignon/latest/PortalAPIReference/API_AccountInfo.html).
- In Identity Center, `userId` is "The unique and immutable user identifier from the Identity
  Store", and the username "can change (for example, with a SCIM update)"
  (https://docs.aws.amazon.com/singlesignon/latest/userguide/sso-cloudtrail-use-cases.html). The
  email address "is an editable field and the value you provide must be unique"
  (https://docs.aws.amazon.com/singlesignon/latest/userguide/edituser.html). An identity store's ID
  is "globally unique"
  (https://docs.aws.amazon.com/singlesignon/latest/IdentityStoreAPIReference/API_DescribeUser.html).
- A Builder ID "is independent from any credentials and data you may have in existing AWS accounts"
  (https://docs.aws.amazon.com/signin/latest/userguide/sign-in-aws_builder_id.html). Its address is
  verified by a code at creation and again after a change
  (https://docs.aws.amazon.com/signin/latest/userguide/create-aws_builder_id.html,
  https://docs.aws.amazon.com/signin/latest/userguide/edit-details-builder-id.html), and its
  session lasts 30 days by default
  (https://docs.aws.amazon.com/signin/latest/userguide/builder_id-apps.html).
- `kiro-cli whoami` prints a "Username/user ID", and `kiro-cli logout` clears "Authentication
  tokens" and is "user-wide" (https://kiro.dev/docs/reference/cli-commands.md). A Kiro profile
  belongs to one AWS account and Region (https://kiro.dev/docs/enterprise/concepts.md).
- Kiro's CloudTrail events name the user by `onBehalfOf.userId` and `onBehalfOf.identityStoreArn`,
  and an Okta or Entra ID user's `principalId` is `<profileArn>/<issuer>.<userId>`
  (https://kiro.dev/docs/enterprise/monitor-and-track/cloudtrail.md). These are an administrator's
  records, not answers that kiro-cli reads.
- With Okta or Entra ID, "Kiro uses OIDC refresh tokens to maintain user sessions"
  (https://kiro.dev/docs/enterprise/identity-provider/okta.md), and in a device sign-in "the URL
  and one-time code come from the identity provider"
  (https://kiro.dev/docs/getting-started/authentication.md).
- Open: the format, lifetime and account of the GitHub and Google sign-ins' tokens. `whoami`
  reads the address from `GetUsageLimits` ("the sign-ins against a synthetic server").

## Read in Kiro's KiroCrew source on 2026-12-22: the sign-in protocols

kirodotdev/KiroCrew at `a170969`, a Kiro product that signs in "by driving Kiro's own
portal/service exactly as the CLI does" (`docs/system-specs/modules/kas-auth.md`, "Social (Google /
GitHub)"). kiro-cli itself is closed source: Amazon Q Developer CLI "is now available as Kiro CLI,
a closed-source product" (https://github.com/aws/amazon-q-developer-cli, README).

- The GitHub and Google sign-ins have no client secret; the client is named by `Kiro-CLI` in the
  `User-Agent` and in `clientId` (the same section). At `prod.us-east-1.auth.desktop.kiro.dev`:
  - `POST /oauth/token` exchanges a code from `app.kiro.dev/signin`, and
    `POST /oauth/device/authorization` and `/oauth/device/poll` run a device sign-in;
  - each answers `{accessToken, refreshToken, expiresIn, profileArn}`, and a device poll can leave
    out `expiresIn`;
  - `POST /refreshToken` sends `{refreshToken}` and answers `{accessToken, refreshToken?,
    expiresIn, profileArn?}`: a refresh can keep the refresh token (the same file, "Refresh").
- `profileArn` names no account: "Two accounts of one kind (Google A, then Google B) can come back
  with the same `profileArn`" (the same file, "Sign-in generation").
- Builder ID and Identity Center register a public client at AWS SSO OIDC with the scopes
  `codewhisperer:completions`, `codewhisperer:analysis` and `codewhisperer:conversations`
  (`src/kiro_crew/auth/login/endpoints.py`, `builder_id.py`). A refresh sends `clientId`,
  `clientSecret`, `grantType` `refresh_token` and `refreshToken` to AWS's `/token`
  (`src/kiro_crew/auth/refresh.py`, `_refresh_sso_oidc`).
- `GetUsageLimits` at the `management` host answers `userInfo.userId` and, when the request sends
  `isEmailRequired: true` "as kiro-cli does", `userInfo.email` (`kas-auth.md`). The user ID "names
  the account, not a credential", and "An Identity Center id reads `d-<directory>.<uuid>`"
  (`src/kiro_crew/dashboard/handlers/kiro_usage_fields.py`, `user_id_field`). The kiro-cli 3.13.0
  binary holds the strings `GetUsageLimits` and `isEmailRequired`.
- Open: whether a `GetUsageLimits` answer to `isEmailRequired` `false` holds `userInfo.userId`;
  whether a GitHub, Google or Builder ID user's ID is ever given to another user; and what
  `/logout` and AWS's `/token` answer.

## Measured with kiro-cli 3.13.0 on 2026-12-22: the sign-ins against a synthetic server

`kiro-cli login --use-device-flow` for each sign-in kind, then `whoami --format json`,
`chat --no-interactive` and `logout`, each with an empty home. Builder ID took `--license free`;
Identity Center `--identity-provider https://<directory>.awsapps.com/start`; an external identity
provider a work address as `--identity-provider`; GitHub and Google their menu entries.
`HTTPS_PROXY` named a loopback server that terminated TLS with a one-day CA named in
`SSL_CERT_FILE` and `KIRO_EXTRA_CA_CERTS`, answered every request itself and forwarded none. Each
token answer held a new access token, and each case changed what the answers held. The server
logged each request's host, path, operation, body field names and grant type, and which issued
token or secret it carried. So these show what kiro-cli sends and keeps, not what Kiro or AWS
answers.

- Builder ID and Identity Center registered a client at `oidc.us-east-1.amazonaws.com`, then sent
  its secret in every request there. All bodies were JSON:
  - `/client/register`: `clientName` `Kiro CLI`, `clientType` `public`, and the scopes
    `codewhisperer:completions`, `codewhisperer:analysis` and `codewhisperer:conversations`;
  - `/device_authorization`: `clientId`, `clientSecret` and `startUrl`;
  - `/token`: `clientId`, `clientSecret`, `deviceCode` and the device grant, and for a refresh
    `clientId`, `clientSecret`, `grantType` `refresh_token` and `refreshToken`.
- GitHub and Google sent `clientId` and `loginProvider` to `/oauth/device/authorization` and
  `clientId` and `deviceCode` to `/oauth/device/poll`, at `prod.us-east-1.auth.desktop.kiro.dev`,
  with no secret.
- An external identity provider's sign-in follows the provider's discovery document:
  - `POST /GetLoginMetadata` at `management.us-east-1.kiro.dev` sent `domainName`, and the answer
    named the issuer;
  - kiro-cli read the issuer's discovery document, sent `client_id` and the scopes `openid` and
    `offline_access` to its device authorization endpoint, and posted the device grant and
    refreshes, form-encoded and without a secret, to the `token_endpoint` that it named.
- A token that the answer gave one second was refreshed within the sign-in.
- Each sign-in sent `GetUsageLimits` to `management` with `isEmailRequired` `false`, `origin` and
  `profileArn`. `whoami` sent it with `isEmailRequired` `true` and printed the answer's
  `userInfo.email`.
- Identity Center sent `ListAvailableProfiles` to `management` in `us-east-1` and
  `eu-central-1`. An external identity provider's sign-in sent it there too, to
  `management.us-gov-east-1.kiro.dev` and `management.us-gov-west-1.kiro.dev`, and to four
  `kiro-management` hosts under `ic.gov` and `sgov.gov`.
- Access tokens went to `management`, to `runtime` for `GenerateAssistantResponse`, and to
  `telemetry.us-east-1.kiro.dev/v1/metrics`. `cognito-identity.us-east-1.amazonaws.com` got none.
  - With `KIRO_DISABLE_TELEMETRY=1`, or after `kiro-cli settings telemetry.enabled false`, the
    GitHub and Builder ID cases sent no request to `telemetry` or `cognito-identity`, and their
    turns completed.
- kiro-cli keeps its tokens in `~/.local/share/kiro-cli/data.sqlite3`, table `auth_kv`, as JSON:
  - `kirocli:odic:device-registration`: `client_id`, `client_secret`, `client_secret_expires_at`,
    `oauth_flow`, `region` and `scopes`;
  - `kirocli:odic:token`, for Builder ID and Identity Center: `access_token`, `expires_at`,
    `oauth_flow`, `refresh_token`, `region`, `scopes`, `start_url` and `telemetry_generation`;
  - `kirocli:social:token`: `access_token`, `expires_at`, `profile_arn`, `provider`,
    `refresh_token` and `telemetry_generation`;
  - `kirocli:external-idp:token`: `access_token`, `client_id`, `expires_at`, `issuer_url`,
    `oauth_flow`, `refresh_token`, `scopes`, `telemetry_generation` and `token_endpoint`.
- `logout` after a GitHub or Google sign-in posted `{refreshToken}` to `/logout` at
  `prod.us-east-1.auth.desktop.kiro.dev`; after the others it sent no request. Each left no
  issued token or secret in the database.
- With access tokens shaped as JWTs, one with an `exp` that had passed and one with another `sub`,
  the sign-in, `whoami` and the turn completed.

## Read in AWS's documentation on 2026-12-23: CreateToken's idToken

- AWS SSO OIDC's `CreateToken` lists an `idToken` in its answer, and says "The `idToken` is not
  implemented or supported"
  (https://docs.aws.amazon.com/singlesignon/latest/OIDCAPIReference/API_CreateToken.html). So a
  Builder ID or Identity Center sign-in names its user only in another answer, such as
  `GetUsageLimits`'s ("Read in Kiro's KiroCrew source on 2026-12-22").

## References

- kirodotdev/Kiro #9608, #9860 — a child process without the proxy variables; a harness that
  failed behind a TLS-inspecting proxy
