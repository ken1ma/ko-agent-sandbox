# Agent measurement

The defaults inspect each agent's model and login hosts once a measurement shows that the agent's
client works over an inspected connection. `design.md` records the decision and its costs ("Model
hosts inspected by default"). This document says how to measure a client release. Each provider's
evidence file holds its agents' measurements ("The agents, in order").

## Rules

1. A model or login host moves from `tunnel` to inspected only after the measurement below has
   passed for one version of the agent's client.
   - The provider's evidence file holds the measurement's record ("Measurement", "The agents, in
     order"). The defaults file names its evidence file in its last line.
   - The image installs every agent at its latest release (`Containerfile`), so a build can
     install a client newer than the measured one, and runs that client unmeasured.
   - A client at another version is measured again before its lines record that version. A client
     that fails returns its lines to `tunnel`.
   - `TODO.md` has the check for a newer client: CI's repeat of the measurement ("Before the first
     release — continuous integration").
2. The defaults grant an inspected model or login host `read` and every `method=` word at the
   root, except at the two login hosts below. Inspection still refuses some requests that a tunnel
   forwards, and a client that meets such a failure stays a tunnel. "Measurement" says how each
   failure shows.
   - At `platform.claude.com` and `auth.openai.com`, the presets grant `read` at the root, and
     the `method=` words only under the paths of the login requests, such as `/v1/oauth/`, and
     `POST` at `platform.claude.com/docs/mcp` (`defaults/preset/anthropic`,
     `defaults/preset/openai`). The proxy refuses a login write that a release moves to another
     path there, until a measurement adds the path to the preset (`login-brokering-internals.md`,
     "The checks of a brokered login's traffic"). Do not restore the root grant.
   - The defaults grant `upgrade=websocket` at a path, never at a root, and only where a
     measurement shows that a feature, or the client's turn, fails without the WebSocket.
     `design.md` has the reason ("WebSocket only at a path that a line names").
3. A host whose client sends its credential in the query stays a tunnel: the audit line prints the
   whole request target (`design.md`, "Model hosts inspected by default").

## The measurement suite

Each new client release needs the measurement again ("Rules"), several times before CI repeats it
(`TODO.md`, "Before the first release — continuous integration"). So a driver runs the parts that
need no person, and a reader compares a run's log with the records. Both assume that the session's
persistent volume already contains the agents' logins, and that the launch allows each brokered
login's account, since the proxy refuses the login otherwise (`login-brokering.md`). CI later adds
the login.

For a release:

1. In a session, from the repository root, run the driver. Each mode prints its UTC start and end,
   and the driver exits 1 when a mode does not complete.

   ```sh
   scala $KO_AGENT_SANDBOX_JAVA_OPTS run --workspace ~/.cache/measure-agents \
       src/test/measurement/MeasureAgents.scala -- [claude] [codex] [agy] [kiro-cli] [copilot] \
       [opencode]
   ```

   - Claude Code: `claude -p` with a Bash call and a subagent that makes its own Bash call.
   - Codex: `codex exec` and `codex exec resume`, each with a shell command, and a turn whose
     subagent answers.
   - agy: `agy -p` with a shell call and a subagent that makes its own, and `agy --conversation -p`
     with a shell call. The subagent's calls are read from its transcript, whose path the stream
     gives.
   - Kiro: `kiro-cli chat --v3 --no-interactive` with a shell call and a subagent that makes its
     own, and `--resume-id` with a shell call.
   - Copilot: `copilot -p` with a shell call and a subagent that makes its own, a resumed turn
     with a shell call, and a read through the built-in GitHub MCP server.
   - OpenCode: `opencode run` on the ChatGPT login with a shell call and a subagent that makes
     its own, and `--session` with a shell call. The subagent's calls are read from its session,
     which `opencode export` prints.
   - For agy, Kiro and Copilot: two `curl` uploads under a made-up key to the model host, one
     complete, and one chunked and cut short.
   - For Claude Code, Codex and OpenCode, whose logins the proxy brokers: one such upload, which the
     proxy must refuse, since the launch credential-locks the model host. OpenCode's goes to
     `chatgpt.com`, which Codex's upload to `api.openai.com` does not test.
   - A mode completes only when each of its calls succeeded, `curl` held the cut upload open until
     the cut, and the proxy refused the upload to a credential-locked host. `AgentEvents.scala`
     reads the calls, and `AgentEventsTest` checks it against recorded events. After a failed mode,
     the driver keeps the turns' event files and prints their directory.
1. In the same session, do the manual items that the driver lists: interactive turns, a
   compaction, `/voice`, a logout and login, and a token refresh.
1. On the host, run the report command that the driver prints:
   `sbt "Test/runMain agentsandbox.launcher.MeasurementReport --since=<the first mode's start>"`.
   It reads the workspace's latest run, or the `proxy.log` it is given, and exits 1 when a line
   matches no record. It writes the report to `log/measurement-report.log`, where the session's
   agent reads it.
   - `--since` leaves out what came before the first mode: Scala CLI's downloads for compiling
     the driver, which belong to no agent.
   - Run the report before any other launch of the workspace: without a `proxy.log`, the reader
     takes the latest run.
1. Then run each case that the driver lists after the report command as a separate launch, and
   read that launch's `proxy.log`: a launch under `--egress=deny-unless-selected` for agy, Kiro,
   Copilot and OpenCode, and one per catalog entry of the agent's preset, with
   `--egress-preset-cred=<entry>` and the turn that the driver lists for it (`egress-proxy.md`,
   "Preset credentials").
   - A preset turn fails when a release moves the entry's header or rejects its placeholder.
   - In a preset launch's log, which the launch prints as its log directory, each request that
     carries the credential has `inject=<name>`. A `deny` line at the entry's hosts is a finding
     unless the agent's record accepts it, as it accepts Codex's and Copilot's refused WebSocket
     upgrades.
1. For an agent with a brokered login (`login-brokering.md`), read what the report
   lists as new, and the proxy log's lines that the report does not judge:
   - each write that the release adds at a login's API host, for a credential in its response. A
     write whose response holds one joins the login's refused routes in `defaults/login`, since the
     proxy returns it unrewritten. The report matches a recorded path without its method, so read
     the log's writes at those hosts for a method that the records do not name;
   - each `token-echo` line, which names a response that repeated a real token outside its field.
     Declare that field for the path in the catalog;
   - each `allow` line with `login=<name>:other-client` at the agent's own login or refresh: the
     proxy forwarded the request as another client's. Read the request's client ID from the
     release's source or binary, and whether the agent stored real tokens. A client ID that the
     release changed joins the login's in `defaults/login`;
   - for Claude Code, whose binary holds no source, the release's strings, compared with
     `anthropic-evidence.md`'s reading of 2.1.330: the fields of Remote Control's answers and its
     work item's `secret`, the session configuration that a dispatch applies, and the hosts where
     the HTTP client attaches the OAuth token.

The reader (`MeasurementReport.scala`):

- It lists each recorded host's methods and paths with their counts, `cred=` indexes and framing,
  and the recorded paths that the run did not call. A record with no `path` line is unmeasured.
- It counts the requests to every other host by method, such as an unmeasured record's hosts.
- A finding is a path on a recorded host that no record naming the host lists, or a `deny` or
  `error` line that no record accepts.
  - A record names the hosts of its `allow` and `path` lines. A host can belong to two records:
    agy reads a repository on `github.com`, where the `github` record has Copilot's login.
  - A `refused` line accepts a refusal without naming its host. OpenCode is refused at
    `registry.npmjs.org`, where the packages that a session installs stay unjudged.
- `curl`'s requests and `ko-sandbox-egress-check`'s `HEAD` are probes. The report lists each probe
  with its framing, credential index and body end, and never judges them. A `deny` line shows no
  client, so a refusal of either is judged like an agent's: the check's `CONNECT` stays a finding,
  and the evidence files accept the driver's refused upload at a path that no agent requests.
- Each evidence file holds the reader's lines in fenced `measurement-report` blocks:
  `path <host> </path>...`, `refused <host> <method> [</path>]` and `error <host> <reason prefix>`.
  - A `<name>` stands for one segment, part of one, or one label of a host.
  - A block line in none of the three forms, or a block without its closing fence, fails the
    reader.

`sbt "testWithPodman *AgentMeasurementTest"` runs the driver and the reader per agent. A test
fails on a turn that did not complete, on a finding, or when the log lacks the whole or the cut
upload, or the refused one. The suite's header says which session and accounts the turns run on,
when a test skips, and where each report goes (`AgentMeasurementTest.scala`).

## Measurement

Each agent gets one launch with the agent's model hosts inspected. Its session exercises tool
calls, a subagent where the agent has one, and a compaction or a long turn.

- A host that the defaults do not name gets this line in the launch's workspace rule file. A host
  that the defaults inspect needs none.

  ```text
  allow https://<host>/ read method=POST,PUT,PATCH,DELETE
  ```

  For an agent whose entry lists an `upgrade=websocket` line, add that line too.

- Every launch writes the proxy's log. `--egress-log` prints it after the session.

Read from the log:

- every host the client called, login and refresh included, and every path on an inspected host.
  - The hosts and paths show that the inspected hosts are the complete set, and that nothing moved
    to a host the defaults do not name.
  - A tunnel's line shows only its host.
- no `deny` line on a model host, except refusals that the agent's record accepts. A `deny`
  line names the rule that the request broke (SECURITY.md, "The audit line grammar").
- no `error` line on a model host. Each of these is a way the client could fail:
  - a connection whose origin sends nothing for 300 seconds ends
    (`InspectedIdleTimeoutMillis`). A non-streaming request whose answer takes longer is the
    case to look for;
  - a server-sent-event stream that the origin's side cuts shows as a `relay:` line without
    `client:`. The stream must survive a whole long turn;
  - a client that does not trust the launch CA, or that offers only HTTP/2, shows as a handshake
    error, and an origin failure as an `origin:` line.
- whether the client sends a `Content-Length` or a chunked body. The framing decides whether a
  request's size is on its `allow` line or on a `chunked-end` line.
- every write without `cred=` at a host that a catalog entry of the agent's preset or its brokered
  login names, compared with the entry's and the login's `write-without-credential` routes
  (`defaults/credential` and `defaults/login`, under
  `ko-agent-egress-proxy/app/src/main/resources/`) and the host's `login` requests. A
  credential-locked host refuses a write that carries no credential elsewhere.
  - A new route is a lead for the source reading that the catalog requires, not evidence that the
    request carries no credential: `cred=` counts only the headers that the audit knows
    (`design.md`, "Refusing another credential at a credential-locked host").
- whether a model request's target holds a credential in its query, and whether the request's
  line has `cred=`.
  - A line without the field, on a request that the provider accepted, means a credential that
    the index does not count: another header, or a signing scheme.
  - The log names neither. The client's documentation or source does, and the index gains a
    header only from that reading.
- a line for each model request sent over HTTP, by its path, beside the completed turn.
  - The sandbox has no route but the proxy, so a transport that ignores `HTTPS_PROXY` fails rather
    than escapes. The log then shows what did connect.
- for a client whose model traffic runs in a granted WebSocket: each stream's handshake line and
  its `websocket-end` line with the byte totals, beside the completed turns. One stream carries
  several requests, and the log has no line for each.

The log misses one failure, which shows as the client's own error. A client that sends a second
request on a connection meets the closed socket, and can lose the end of the first response
(`HTTPHelper.toClientBytes`).

Each result is recorded in the provider's evidence file:

- the client's exact version and the date;
- the mode, interactive or headless, and any child process the mode spawns;
- the hosts and paths the client called, and the refusals accepted. The next measurement compares
  its own with these.

The record holds paths, not log lines as printed: a printed line holds the whole target, query
included.

A pass in one mode is no evidence for another mode where the client has a second transport or a
child of its own (agy's model transport, Kiro's `acp`).

A feature that opens a transport of its own is measured as a mode: the agent's `/voice` under
`--audio=mic` (`mic.md`), and a remote-session feature.

A measurement that fails on a protocol rule leaves the agent a tunnel, and the record names the
failing rule. `design.md` says why the relay does not change ("Model hosts inspected by default").

## The agents, in order

The agents are measured in the README's order. Each provider's evidence file holds what its agents'
documentation and reported issues say, and the agents' measurement records:

- `claude`: [`anthropic-evidence.md`](../ko-agent-egress-proxy/doc/preset/anthropic-evidence.md)
- `codex`: [`openai-evidence.md`](../ko-agent-egress-proxy/doc/preset/openai-evidence.md)
- `agy`: [`google-evidence.md`](../ko-agent-egress-proxy/doc/preset/google-evidence.md)
- `kiro-cli`: [`aws-evidence.md`](../ko-agent-egress-proxy/doc/preset/aws-evidence.md)
- `copilot`: [`github-evidence.md`](../ko-agent-egress-proxy/doc/preset/github-evidence.md)
- `opencode`: [`openai-evidence.md`](../ko-agent-egress-proxy/doc/preset/openai-evidence.md),
  and for its Copilot login
  [`github-evidence.md`](../ko-agent-egress-proxy/doc/preset/github-evidence.md)

A reported issue shows that a transport differed in the named release on the named platform. It does
not show the installed client's behavior.

A login or token host is inspected once the measurement covers the agent's login and a token
refresh.
- The log then shows every request to them by path, so a request that no login makes stands out.
- The proxy then holds the login's codes and tokens in plaintext, refresh tokens included, which
  outlive the access tokens it sees on the model hosts.
- `auth.openai.com`, `platform.claude.com`, `oauth2.googleapis.com` and Kiro's
  `prod.us-east-1.auth.desktop.kiro.dev` are inspected. `claude.ai` and `accounts.google.com` are
  absent, since Claude Code and agy send them no request (`defaults/preset/anthropic` and
  `google`). `cognito-identity.us-east-1.amazonaws.com` is absent too: Kiro's Google login sent
  it nothing, and Kiro's turns complete with the host refused (`defaults/preset/aws`).
- `oidc.us-east-1.amazonaws.com`, for Kiro's Builder ID and Identity Center logins, is inspected
  unmeasured, on the evidence of kiro-cli's AWS SDK at `management.us-east-1.kiro.dev`.

## References

- https://embracethered.com/blog/posts/2025/claude-abusing-network-access-and-anthropic-api-for-data-exfiltration/
- https://www.promptarmor.com/resources/claude-cowork-exfiltrates-files
