# The egress proxy

- Every sandbox session reaches the network through one HTTPS proxy in its own container, on a
  network the session cannot route out of.
- The ruleset specifies the reachable hosts, permitted operations and whether requests are
  inspected.
- The proxy resolves the ruleset from its built-in defaults, the profile selected at launch and
  the workspace's rule file. The proxy prints the ruleset at every start.

This document explains how to write the rule file and read the printout. SECURITY.md explains the
protections and their limits (`../SECURITY.md`, "Egress proxy").

- A *rule* is a line of the workspace's file: the text that people write and review.
- The *ruleset* is what a launch enforces: the defaults, the profile and the file resolved
  together. The proxy prints the ruleset as the ruleset lines and names it by a digest.
- Two files of different rules may resolve to one ruleset.

## Choosing an egress profile

Every launch selects an `--egress=` profile; `deny-unless-allowed` is the default. An allowed
host has one of two treatments:

- a `tunnel`, whose application traffic stays opaque after the TLS identity check;
- inspected: the proxy terminates TLS, decides each request against its resolved scope, and
  refuses a request that no grant allows ("The rule file" below). SECURITY.md has what each grant
  permits, the costs of inspection and what inspection prevents (`../SECURITY.md`, "Reading
  without being able to write").

The proxy logs handshake failures under both treatments. SECURITY.md defines the checks and audit
events.

The proxy's default rules are listed in the proxy image's `defaults/host` and in its presets, the
named sets of default rules under `defaults/preset/`, with the reason beside each line:

- in the presets `anthropic`, `openai`, `google`, `aws` and `github`, one per supported model
  provider, the provider's model, authentication and control-plane endpoints:
  - `api.anthropic.com`, `platform.claude.com`, `chatgpt.com`, `api.openai.com`,
    `auth.openai.com`, agy's two `cloudcode-pa.googleapis.com` hosts, `oauth2.googleapis.com`,
    Kiro's `runtime` and `management` hosts in both regions and its two sign-in hosts, and
    Copilot's four `githubcopilot.com` hosts inspected, with every method, and a WebSocket at Claude
    Code's `/voice` path. At `platform.claude.com` and `auth.openai.com`, the presets allow a write
    only under the paths of the sign-in requests, such as `/v1/oauth/`, and a `POST` at
    `platform.claude.com/docs/mcp`, where Claude Code searches Anthropic's documentation.
    Each file records, beside the lines, the measurement that cleared its hosts;
  - no tunnel: a host that inspection breaks, such as agy's `/voice` host, is a workspace's own
    `tunnel` line, which the file names;
  - GitHub's two inspected login `POST`s, its token read and three account reads, and Google's two
    inspected reads of the signed-in account;
- inspected documentation, package-registry and forge hosts, with `read` on every line and
  `git-fetch` on the three forges.

A launch selects the presets whose rules it admits:

- The command's first word selects one preset: `claude` selects `anthropic`, `codex` selects
  `openai`, `agy` selects `google`, `kiro-cli` selects `aws`, and `copilot` selects `github`.
- Each `--egress-preset=<names>`, in the options file or on the command line, adds the presets
  it names, separated by commas, from those under `defaults/preset/`.
  - The launch refuses the option under `deny-all`, where nothing is admitted.
  - `opencode` has no fixed model provider, and the launch refuses an `opencode` launch without the
    option.
- Only the basename of the directly launched command is classified. Any other command selects no
  preset of its own, and a launch that selects none says so at startup.

The profiles:

1. `deny-unless-allowed` (the default) — the inspected catalog and the selected presets' rules,
   then every line of the workspace's file.
1. `deny-unless-selected` — the selected presets' rules, then the file's URL and preset denials.
   This profile ignores `allow` and `deny defaults` lines. With no preset selected, it allows no
   host.
1. `deny-all` — nothing.

## The rule file

The rule file is `.ko-agent-sandbox/egress/rule` in the workspace root. The file holds one rule
per line, in the order the rules apply. `#` starts a comment at the start of a line or after
whitespace, and blank lines are ignored.

```text
deny defaults
allow https://<host>/<prefix>/ <grant>...                 tree
allow https://<host>/<path>    <grant>...                 one path
allow https://<host>/          tunnel                     alone, at the root
allow preset <name>
deny  https://<host>/          [<grant>...]               never a path
deny  https://**.<domain>/     [<grant>...]
deny  preset <name>

<grant>: read | git-fetch | method=<method>,... | upgrade=websocket | tunnel
         at least one; each once
```

- `<host>` is an exact hostname — IDN mapped, lowercased, one trailing dot removed — never an IP
  literal, a port, userinfo, a query or a fragment.
- `**.` is the deny side's only pattern, and matches the apex and everything under it
  (`**.foo.com` covers `foo.com` and `api.foo.com`, never `barfoo.com`).
- The path is written in canonical form, one spelling for each path (`RulePath.literalPathProblem`):
  - The path begins with `/` and is printable ASCII, with no `\`, `;`, `?`, `#`, empty segment, or
    `.` or `..` segment. Servlet containers drop a `;` parameter before resolving `..`, so Tomcat
    reads `/a/..;/b` as `/b`.
  - `%` only escapes non-ASCII text, in UTF-8, or a space (`%20`). `/docs/%E3%81%82/` is one path,
    and `%41` or `%2e` is refused, since `A` and `.` have a spelling of their own.
  - The proxy compares hex case as written, as it compares letter case: a request in the other
    case is not under the line.
  - An escape must decode as strict UTF-8, so no overlong form spells `.` or `/` (`%C0%AE`). The
    escaped text may not gain `/`, `\`, `.`, `;`, `%`, `?` or `#` under Unicode normalization
    (NFKC), as the fullwidth `／` (`%EF%BC%8F`) and U+037E (`%CD%BE`, `;` under NFC already) do.
- A trailing `/` names the tree under the path, and a path without one names that one path.
  `https://<host>/` is the root: the whole host. `https://<host>` without its slash is refused,
  never read as the root.
- Case is the origin's: the proxy folds nothing.

What a line grants is its words, and nothing is implied:

- `read` — `GET` and `HEAD`, without a body or `Content-Length` or `Transfer-Encoding` headers.
  Even `Content-Length: 0` is refused.
- `git-fetch` — a clone's two requests, the ref discovery
  (`GET .../info/refs?service=git-upload-pack`) and the transfer (`POST .../git-upload-pack`). A
  `git-fetch` line without `read` is clonable and not browsable; a `read` line without `git-fetch`
  is browsable, and a clone fails at its first request. `git-fetch` never grants `git push`.
- `method=POST,PUT,...` — the listed methods, from `POST`, `PUT`, `PATCH`, `DELETE`, at that
  path, without granting general `GET` or `HEAD` access. These methods can also retrieve data,
  such as a GraphQL query sent by `POST`. `POST` at a repository also grants `git push`'s ref
  discovery, which uses `GET`.
- `upgrade=websocket` — a WebSocket at that path: a `GET` with `Upgrade: websocket`, and the stream
  after the origin's `101`, relayed without inspection. A plain `GET` there still needs `read`.
  - The request path is in canonical form under every line, the root's included.
  - The audit log shows the handshake and the stream's bytes each way (`../SECURITY.md`, "The
    audit line grammar"), and the launch's widening report shows a workspace's line.
- `tunnel` — permits traffic without request inspection. A `tunnel` stands alone on its line, and
  its URL ends at `/`.

The selected profile determines the starting rules and which of the file's lines apply. Those lines
apply in file order:

- an `allow` adds its grants under its path;
- a `deny` removes the named grants from every scope on each matching host, or all grants when it
  names none;
- for each grant, the last applicable line decides, regardless of which earlier line supplied it.

`design.md`, "No richer rule format", explains the PF and relayd inspiration.

A denial covers whole hosts, never paths. SECURITY.md explains why path-based denials can fail
open (`../SECURITY.md`, "Adding hosts, not patterns"). To restrict Git fetches to one owner, deny
them on the whole host before allowing that owner's path:

```text
deny https://codeberg.org/ git-fetch
allow https://codeberg.org/my-org/ git-fetch
```

Reversing these lines also denies Git fetches under `my-org`, because the denial comes last.
Ordinary reads remain allowed. To restrict reads too, use `deny https://codeberg.org/` followed
by `allow https://codeberg.org/my-org/ read git-fetch`.

A `git lfs pull` sends two kinds of request that no grant names:

- the batch `POST` at the repository's `info/lfs/`;
- the `GET`s of the objects, on the host that the batch answer names. A failed pull prints that
  host.

For GitHub, the objects come from `github-cloud.githubusercontent.com` (measured 2026-10-24):

```text
allow https://github.com/<owner>/<repo>.git/info/lfs/ method=POST
allow https://github-cloud.githubusercontent.com/ read
```

The proxy decides a request against the resolved scope of the request's longest literal match:

- The scope at a path holds the union of the contributions still in force there, once the lines
  have applied in order. So a root `git-fetch` line and a narrower `method=POST` line make the
  narrower scope hold both grants.
- A request that matches no line, on a host without a root line, is refused.

Which path spellings a request may carry depends on the matched scope, because the proxy compares
literally and cannot know how the origin decodes:

- Where the longest match is a scope other than the root, the request's path must have a rule
  path's canonical form, on every method. Any other spelling is one that the origin might fold onto
  another path. A wrong-case path fails closed on GitHub and GCS alike.
- Under the root, `GET` and `HEAD` may carry any of those spellings, which keeps npm's
  `/@scope%2fname` readable beside a `method=` line.
  - The proxy still refuses percent-encoding and dot segments in a `POST`, `PUT`, `PATCH` or
    `DELETE` path there.
  - The canonical form's other checks apply only under a scope other than the root.

So a line is a boundary as well as a grant: a line whose grants its enclosing scope already holds
still changes which path spellings are refused.

The `defaults` and `preset` lines:

- Under `deny-unless-allowed`, `deny defaults` removes the built-in rules from the starting
  ruleset. It must be the first line.
- `allow preset <name>` expands to the preset's rules at that position.
- `deny preset <name>` expands to a whole-host denial for every host listed in those rules,
  regardless of their paths or grants. The denial removes all earlier grants on those hosts,
  including grants from the catalog or the workspace's rules. A later allow grants only what it
  names.

For example, `deny preset github` also denies repository access on `github.com` and API
access on `api.github.com`. Hosts absent from the `github` preset, such as
`raw.githubusercontent.com`, are unaffected by that denial.

- To restore repository reads and Git fetches, follow the denial with
  `allow https://github.com/ read git-fetch`.
- To restore API reads, add `allow https://api.github.com/ read`.

To permit only one preset under `deny-unless-allowed`:

```text
deny defaults
allow preset anthropic
```

A host has one treatment:

- `deny https://api.example/ tunnel` removes the tunnel, and an `allow` with `read`, `git-fetch`
  or `method=` then makes the host inspected;
- a `tunnel` line for a host that the defaults inspect needs `deny defaults`, with the whole
  ruleset written after it. SECURITY.md says why (`../SECURITY.md`, "Adding hosts, not patterns").

`doc/egress-rule-example/*/rule` holds complete files for common needs, to copy over
`.ko-agent-sandbox/egress/rule` and trim: a bucket, a container, a Pulumi stack on an S3 or a
Pulumi Cloud backend, the lockdown, and npm's audit `POST`.

- An example puts the lines a reader must edit first, under a comment that says so.
- An example groups the other lines under a comment each, with a blank line between groups, and
  aligns its columns.

The launch fails on every ambiguity, and prints the reason and the line:

- an unrecognized configuration entry. `egress/` accepts only `rule`, and `.ko-agent-sandbox/`
  accepts `egress`, `file` and `run-on-host`. Dot-prefixed metadata entries are ignored;
- a token outside the grammar, an unknown profile, preset, grant word or method, a `#` inside a
  token, a host that is an IP literal or is not a hostname;
- a path outside canonical form; a `deny` or a `tunnel` with a path; `https://<host>` without its
  slash; an `allow https://` line naming no grant, or a word twice; `tunnel` beside another word;
- a line above `deny defaults`;
- a resolved host holding `tunnel` beside an inspected grant, from the file's lines or the
  defaults'; a `tunnel` line for a host the defaults inspect without `deny defaults`.

Two lines that disagree about a grant are the ordinary case, not a refusal: the later line
decides. `deny`, `allow`, `deny` removes the exception that the `allow` made. `allow`, `deny`,
`allow` restores the grant that the `deny` removed.

The launch warns about three conditions in the file instead, at every launch and under every
profile, so a misspelling cannot fail silently:

- a `deny` that matches nothing at its position;
- a redundant grant: a line that grants nothing its enclosing scope lacks, such as
  `allow https://github.com/my-org/ git-fetch` under the defaults' root line. Such a line usually
  means that a host-wide `deny` before it was intended. The boundary that the line opens remains;
- a line whose every grant a later line takes back.

A fourth warning names the hosts of a selected preset that the resolved ruleset does not allow.

A line that restates a defaults line at its path draws no warning. That is how a file stays valid
as the image adopts its hosts.

1. Without a rule file, or with one holding only comments and blank lines, the selected profile
   applies without workspace overrides.
   - An empty ruleset is valid, and the launch reports it as empty. `deny-all` resolves empty by
     design, and so does `deny-unless-selected` under `bash`.
1. An edit of the file takes effect on the next launch. A running session keeps its original
   ruleset.
1. The sandbox cannot edit the file, under either workspace mode (`../SECURITY.md`, "Why the rules
   are per workspace, in the workspace, and read-only").
1. Commit the directory to the repository. Review a repository's rules before launching in an
   unfamiliar repository (`../SECURITY.md`, "A repository that ships wide egress rules").

## The printed ruleset

`--egress-effective` and `--egress-check=<host>` ([README.md](../README.md#reference)) answer
without starting a session. Inside a session, `ko-sandbox-egress-check <host>` asks the running
proxy. Every start prints, in order:

1. the line `.ko-agent-sandbox/egress/rule: <count> widening lines`, then those rule lines
   indented, when the file grants beyond the launch's defaults:
   - A line widens when it grants a host the defaults lack, a grant the defaults lack at the
     line's path, or a preset the launch did not select, or when it is `deny defaults`.
   - The rule lines print one per line, except that `allow https://<host>/ <words>` lines that
     share their words join into `allow <words>: <host>, <host>`.
   - A file that only removes grants or narrows them prints neither.
1. the file's other lines, on one line, so each line of the file prints once;
1. the launch banner: the profile and the counts, never a host name.

The proxy prints the ruleset itself at its start, and `--egress-effective` shows the ruleset whole.
Both use the rule grammar, with hosts and paths sorted:

1. the profile line, naming the selected presets under the two profiles that admit any;
1. one `allow` line per resolved scope, with the scope's whole grant set.

```text
egress profile: deny-unless-allowed; egress presets: anthropic
allow https://api.anthropic.com/ read method=POST,PUT,PATCH,DELETE
...
allow https://github.com/ read git-fetch
allow https://github.com/login/device/code read git-fetch method=POST
...
```

- Each `allow` line uses the rule grammar, so a reader learns one grammar. But the printout is a
  serialization of the ruleset, not a rule file: it has no `deny defaults` header, nothing reads
  it as input, and it is not promised to re-parse to itself.
- Three things come from those lines:
  - the proxy's digest, one stable log line per run, comparable across runs;
  - the leaf certificate's names;
  - the value of `KO_AGENT_SANDBOX_EGRESS_RULESET`.

  So two files that resolve to one ruleset print one digest and the same lines. The same file under
  two profiles never does.
- Metadata follows outside the digest: a summary of inspected hosts, tunnel hosts and widening
  lines, then the widening line.
- `--egress-effective` adds each line's sources: an `allow` line's boundary and each of its
  grants, then the hosts the file's lines denied.
- `--egress-effective` then prints a line for each `--egress-cred` binding and each
  `--egress-preset-cred` entry ("Brokered credentials", "Preset credentials").

The agent instructions include the profile and direct agents to consult
`KO_AGENT_SANDBOX_EGRESS_RULESET` when they need a destination's grants or restrictions. Keeping
the full ruleset there avoids including the host list in every prompt.

## Audit what has been allowed or denied

Run with `--egress-log` from the workspace root. The proxy logs every connection and appends the
log to a file in the run's directory on the host. The launch's `log dir` line names that
directory:

    ~/.local/state/ko-agent-sandbox/log/<workspace>/     # Linux / macOS / WSL
    %LOCALAPPDATA%\ko-agent-sandbox\log\<workspace>\     # native Windows
      run-<start>-<run>/           <start> in UTC, as 20261017T022446Z; <run> its containers' suffix
        proxy.log                  the container proxy's audit log
        run-on-host.log            the host command runner's log; only with --run-on-host
        mic.log                    the relay's log; only with --audio=mic
        ko-agent-bpf.log           the BPF backend's launch steps and their times; only under bpf
        launch.log                 how long each part of the launch took, up to the handover
        <proxy log>-<session>.log  a host program proxy's audit log

- With no arguments, `--egress-log` prints each run's proxy audit logs, oldest run first and
  `proxy.log` first within a run.
- A launch keeps the newest 20 run directories. A launch also keeps an older run directory while
  either container of that run exists, running or not, since the run's proxy, runner or relay may
  still append to its files.
- A `--run-on-host` program's proxy has its own file there, named after its session's log
  (`proxy-sbt-<hash>-r123.log`).
  - When the runtime's proxy starts again in the run, the name gets `-2`, `-3` and so on before
    `.log`.
  - That proxy writes the file itself, so the file fills during the run and stays when the proxy's
    session directory is removed (`RunOnHostProxy.keepAuditLog`).
- A host command is refused when its proxy's file cannot be created there. The message names the
  directory to make writable.
- Startup lines come first. SECURITY.md lists them (`../SECURITY.md`, "The audit line grammar").
- Every connection event after the startup lines is one line. A chunked request body and a
  WebSocket stream each add a line with their size when they end. The line of an inspected request
  holds the request's full target, query string included, which makes an exfiltrating `GET`
  visible.

A refusal reads as

    2026-08-26T11:59:38Z deny github.com POST /owner/repo.git/git-receive-pack POST not granted

SECURITY.md lists every field and reason (`../SECURITY.md`, "The audit line grammar").

If a log line cannot be written, the proxy refuses every new connection for the rest of the
session, and `ko-sandbox-egress-check <host>` prints
`audit log cannot be written: <the I/O error>`. Make `proxy.log` in the directory on the launch's
`log dir` line writable again, usually by freeing disk space, and relaunch (`../SECURITY.md`,
"Egress proxy").

## TLS inspection

The proxy terminates TLS for every inspected host and checks each request against its grants.
Only hosts with the `tunnel` treatment stay opaque:

- under `deny-unless-allowed`, the hosts of the workspace file's `tunnel` lines, since no
  preset holds a tunnel;
- under `deny-unless-selected`, none, since that profile reads only the presets;
- under `deny-all`, none.

Each launch creates the CA that its sandbox trusts, and never writes the CA's key
(`../SECURITY.md`, "Who holds the CA key"). The sandbox reads the CA's certificate at
`/etc/ko-agent-sandbox/egress-proxy-ca.crt`.

## Brokered credentials

`--egress-cred=<name>@<host>` gives environment variable `<name>` to the proxy that inspects
`<host>`. The sandbox and `--run-on-host` commands see `<name>` set to a placeholder, and that proxy
puts the value in its place in requests to `<host>`.

    GH_TOKEN=$(gh auth token) <launcher> --egress-cred=GH_TOKEN@api.github.com claude

- `<host>` must be inspected by the session's rules or by a `--run-on-host` program's rule file
  (`.ko-agent-sandbox/run-on-host/<program>/egress/rule`).
  - The launch refuses a binding to a host that no rule allows, and names the `allow` line to add.
  - The launch refuses a binding to a tunnel host, and names the alternatives.
- The value comes from the launcher's environment alone: `<name>=<value>@<host>` is refused.
  design.md says why (`design.md`, "Credential brokering at the egress proxy").
- The launch refuses `--env=<name>` beside a binding of `<name>`: the forward would put the value in
  the sandbox, where the binding puts the placeholder.
- The launch prints each binding with its placeholder. `--egress-effective` prints where each
  binding's value would go under the ruleset, and the agent instructions name the bindings.
- The audit line of a request that carried a value holds `inject=<name>` (`../SECURITY.md`, "The
  audit line grammar").
- Measured against GitHub (2026-10-04, `gh` 2.102.0 installed in the sandbox), one token bound as
  `GH_TOKEN@api.github.com` and as `GIT_TOKEN@github.com`:
  - each name holds a placeholder of its own in the token's `gho_` format;
  - `gh api user` succeeds, and its audit line carries `inject=GH_TOKEN`;
  - a private `git clone` succeeds with a credential helper that returns `$GIT_TOKEN`. The clone's
    `info/refs` and `git-upload-pack` lines carry `inject=GIT_TOKEN`. git's first `info/refs`, sent
    without credentials, carries none;
  - with the helper returning `$GH_TOKEN` instead, GitHub refuses the clone (`Invalid username or
    token`);
  - `GH_TOKEN`'s placeholder sent to `gitlab.com` gets a 401, and its line carries no `inject`;
  - `git push --dry-run` is refused at ref discovery.
- The value travels to the proxy by pipe, through the proxy's attached `podman start`.
  `ProxyContainerTest` passes on macOS (podman 6.1.4, fdf1d04, 2026-11-02), on Windows (f3d413d)
  and on native Linux (Fedora 45, podman 6.2.1, 2026-12-13), where
  `src/probe/podman-attach-stdin.sh` passes its four rows too.
- SECURITY.md says where the value is held and what stays open (`../SECURITY.md`, "Who holds a
  brokered value").

### Where the value goes

The binding names one place, and the value goes there only when the whole token in it equals the
placeholder:

- `<name>@<host>`: `Authorization`, the token of `Bearer` or `token`, or the password half of
  `Basic`. Git sends `Basic` for an `https://` remote with a credential helper, and git and curl
  turn `https://user:token@host/` into `Basic` too. So the proxy rewrites the URL form as well.
- `<name>@<host>:<header>`: the whole value of `<header>`, such as `x-api-key`. Bind the header the
  service authenticates with: a header the service stores as metadata or echoes back hands the value
  to the sandbox.
- `<name>@<host>?<param>`: the percent-decoded value of query parameter `<param>`. The proxy writes
  the value percent-encoded, since the value grammar admits `&`, `=`, `#` and `%`. The value fills
  the parameter alone: the sandbox composes an Azure SAS token around it, as in
  `"sv=…&sp=rl&sig=$AZURE_SAS_SIG"`.
- `<name>@<host>/<prefix>/` with any of the above: only requests whose path is under `/<prefix>/`.

A header or parameter sent more than once is rewritten in each occurrence holding the placeholder,
so whichever occurrence the origin reads means what the client sent there.

Everything else is forwarded as sent:

- a request to another host, whatever placeholder it carries;
- a token that is not the placeholder, so an application's own credential for the host reaches
  the host unchanged (docker/sbx-releases #8);
- a placeholder anywhere else, such as the path, a body, or an unbound header or parameter. Such a
  placeholder authenticates nothing: a credential sent that way fails with the origin's 401, as
  the launch's note says;
- every response: a response that echoes a credential is not rewritten. A brokered login's checked
  responses are the one exception ("Brokered logins").

The proxy rewrites a request before it authorizes and frames the request, so the decision reads
what the origin receives. For example, the proxy decides a bound `service` parameter on a Git host
as the value the parameter becomes.

- `<prefix>` is written in canonical form, as a rule's path is ("The rule file"). So non-ASCII text
  is escaped, and the launch refuses anything else spelled two ways.
- A request under `<prefix>` must have that form too, or the binding does not cover the request: the
  origin could decode another spelling to a path outside the prefix.
- The rules' own paths decide first. A prefix narrows where the value goes, never what may be
  requested.

What a binding admits; the launch checks this, and a proxy checks it again where it reads its
bindings:

- a value of 1 to 16384 bytes of visible ASCII (`0x21`–`0x7E`), which can end no field and alter
  no framing; a refusal names the offset, never the value;
- a binding of at most 16384 bytes, counted with the host normalized and the place named,
  `:Authorization` when the binding names none;
- at most 256 bindings in a launch (`CredentialGrammar.MaxBindings`);
- a header name that is an HTTP token, other than `Host`, `Content-Length`, `Transfer-Encoding`
  and the hop-by-hop headers such as `Connection` and `Upgrade`. The proxy reads or removes these
  headers, so a value there would never reach the origin as that header
  (`CredentialGrammar.RefusedHeaders`);
- a parameter name without `&`, `=`, `#`, `+` or a byte outside visible ASCII: `+` is refused
  because a form parser reads it as a space, so the origin would read `a+b` as `a b`.

The proxy reads a request head of at most 16384 bytes (`AgentEgressProxy.MaxHttpHeaderBytes`). A
request's head holds the value, and the host, the prefix and the header or parameter name of a
binding that applies to the request:

- a JWT with many group or role claims is longer than 4 KiB, so the value's bound is well above
  4 KiB;
- a longer value is refused at the origin by an AWS Application Load Balancer, whose limit for
  one header is 16 K, and by a Node.js server, whose default for a message's headers is 16 KiB:
  - https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html
  - https://nodejs.org/docs/latest-v24.x/api/cli.html#--max-http-header-sizesize

Each launch makes a new, random placeholder. Workspace files can hold the placeholder once the
session runs. The randomness keeps a string written before the launch, such as an application's
own token, from equaling the placeholder and being replaced.

A value that starts with a prefix programs recognize (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
`github_pat_`, `glpat-`) gets a placeholder in the value's format. So a program that checks a
token's syntax before sending the token still sends the placeholder. The placeholder keeps:

- the prefix and the length;
- `-`, `.`, `_` and `~` in place, which separate the parts of GitHub's `ghs_APPID_JWT` installation
  tokens;
- a digit for each digit and a letter of the same case for each letter. Other punctuation becomes
  a letter or a digit: `&`, `=`, `#` and `%` would split or re-parse the query that a `?<param>`
  placeholder is composed into.

Any other value gets a placeholder of 22 random letters and digits, the fewest that hold 128 bits.
No format limits that placeholder's length (`EgressCredentials.placeholderFor`):

- The other values are a value without such a prefix, and a prefixed value whose format leaves
  fewer than 64 random bits: about 14 letters or 20 digits besides the prefix and those
  separators.
- The random placeholder shows the sandbox nothing of the value. A placeholder in the value's
  format would show the value's length, where its separators are and each other character's
  class. That narrows the guesses for a password a person chose.
- A program that checks such a value's syntax before sending it may refuse the placeholder
  (`TODO.md`, "Credential brokering").

### Which credentials fit

- Forge tokens, and the bearer tokens of cloud APIs. Google Cloud and Azure access tokens travel as
  `Authorization: Bearer`, so a binding covers them under three conditions: the API host is
  inspected, the rules hold the `method=POST` grants that cloud APIs need, and the cloud's CLI or
  SDK trusts the launch CA.
- A whole token in one query parameter: an Azure storage SAS token's `sig`, which is an HMAC over
  the SAS's own fields that anyone who holds it can reuse; and a Google API `key`.
- Not a request-bound signature, such as an S3 presigned URL's `X-Amz-Signature` or a Cloud
  Storage V4 signed URL's `X-Goog-Signature`. Consuming such a signature needs nothing here.
  Generating one computes the signature locally, so no request passes the proxy meanwhile.
  - Cloud Storage can sign through the IAM Credentials `signBlob` API instead. That API's request
    carries a bearer token that a binding covers, and the key stays with Google.
  - Azure's `getUserDelegationKey` runs under a bearer token too, but its response is the
    delegation key, which the proxy forwards unchanged. The sandbox then holds a signing
    credential for the account until the expiry the request asked for, at most seven days
    (https://learn.microsoft.com/en-us/rest/api/storageservices/get-user-delegation-key). A
    session that must not hold such a credential obtains the key and signs on the host.
  - An AWS client signs each request itself and never sends its key (`design.md`, "Credential
    brokering at the egress proxy").
- A model provider's API key that no catalog entry takes, at a host that the defaults inspect.
  Select a key that an entry takes as a preset credential, which also refuses a foreign key there
  ("Preset credentials").
- Not an API key at a model host that a workspace made a tunnel, where nothing is substituted.
- Not an agent's own login, which the proxy brokers from its login catalog instead ("Brokered
  logins").

### Preset credentials

`--egress-preset-cred=<name>@<preset>` gives environment variable `<name>` to the proxy, which puts
its value where the proxy image's catalog says that `<preset>`'s services take `<name>`. At the
entry's credential-locked hosts, the proxy also refuses every other credential.

    ANTHROPIC_API_KEY=<key> <launcher> --egress-preset-cred=ANTHROPIC_API_KEY@anthropic claude

The catalog, `ko-agent-egress-proxy/app/src/main/resources/defaults/credential`, holds these
entries; each substitutes in `Authorization` unless it names another place ("Where the value
goes"):

- `ANTHROPIC_API_KEY@anthropic`: an API key, at `api.anthropic.com` in `x-api-key` and in
  `Authorization`.
- `CLAUDE_CODE_OAUTH_TOKEN@anthropic`: the token that `claude setup-token` prints, at
  `api.anthropic.com`.
- `CODEX_API_KEY@openai`: the key that `codex exec` sends, at `api.openai.com` and `chatgpt.com`.
  Codex's TUI sends the key that `codex login --with-api-key` stored instead.
- `CODEX_ACCESS_TOKEN@openai`: a Codex access token of a ChatGPT Business or Enterprise workspace,
  at `chatgpt.com` and `auth.openai.com`. No measurement covers it yet (`TODO.md`).
- `COPILOT_GITHUB_TOKEN@github`: a fine-grained token with the "Copilot Requests" permission, at
  the four `githubcopilot.com` hosts and `api.github.com`.
- `GH_TOKEN@github`: a token for `gh` at `api.github.com`, and for a Git credential helper that
  returns `$GH_TOKEN` at `github.com`.

`design.md`, "The preset credential catalog", gives each entry's evidence.

Selecting a credential:

- The value comes from the launcher's environment, as a binding's does. The sandbox and
  `--run-on-host` commands see `<name>` set to a placeholder.
- The placeholder lasts as long as the persistent volume, so a client that keeps the value, such as
  Codex after `codex login --with-api-key`, keeps working across launches and across a rotated
  value. A volume created again, such as after `--reset`, gets a new placeholder.
- The option repeats, each name once, and comes from the command line or the options file, never
  from a repository file.
- The launch refuses, and names what to change:
  - an entry that the catalog lacks, and lists the catalog's entries;
  - an entry with a host that the session's rules do not inspect, such as a host that a workspace
    made a tunnel. Selecting a credential selects neither its preset nor a host;
  - a `<name>` that `--env`, `--egress-cred` or another `--egress-preset-cred` also names;
  - a proxy image whose catalog differs from the launcher's: rebuild it with `--build`, or drop
    `--proxy-image`.
- The banner prints one `preset credential:` line per entry, with its targets and its
  credential-locked hosts. `--egress-effective` prints the same line, with whether the session's
  proxy would substitute there. The agent instructions name each entry with its targets, and the
  credential-locked hosts. None shows the value.

An entry's host is credential-locked where the session's rules grant a write there: a `method=`
or `upgrade=websocket` grant, from any rule file, beyond the sign-in requests that the catalog
lists. A `git-fetch` grant is no write grant.

- Under the defaults, the credential-locked hosts are `api.anthropic.com`, `api.openai.com`,
  `chatgpt.com`, `auth.openai.com` and the four `githubcopilot.com` hosts.
- A workspace rule that grants a write at `api.github.com` or `github.com` locks that host too.
- A launch that declares a login's account locks the login's API hosts by the same rule, with or
  without an entry selected there ("Brokered logins").
- A run-on-host proxy substitutes at the entry's hosts that its program's rules allow, and locks
  none: those rules grant `read` alone.

At a credential-locked host, the proxy forwards a request that carries exactly one credential,
which is the placeholder of an entry selected at that host, of an `--egress-cred` binding to that
host or of a login whose account the launch declares, in a place where the proxy substitutes it. It
forwards a request without a credential when the request is one of these:

- a `GET` or `HEAD` that opens no WebSocket, or a Git fetch where the rules grant `git-fetch`;
- a sign-in request that the catalog lists, such as Copilot's device sign-in at `github.com`;
- a write that the entry's or the declared login's client sends without a credential, such as
  Claude Code's `POST /api/event_logging/v2/batch`.

The proxy refuses every other request, with a `deny` audit line and a response that says what to
send instead. A credential is any value in a header or parameter that the catalog's `accepts` lines
list for the host, or in a selected binding's place, each occurrence counted: a second key beside
the placeholder is refused.

- To send another key to a credential-locked host, such as a test suite's own, bind it with
  `--egress-cred=<name>@<host>`, adding `:<header>` or `?<param>` where the client sends it there,
  such as `:x-api-key` at `api.anthropic.com` ("Where the value goes"). The host accepts the
  binding's placeholder, one credential per request. Or launch without the entry and without the
  declared login that lock the host.
- `gh` with its own token stops working at an `api.github.com` that a workspace's write grant
  locks: select `GH_TOKEN@github` or bind the token.
- A login whose account the launch does not declare is refused at a credential-locked host, such as
  Codex's at `chatgpt.com` under `CODEX_API_KEY@openai`. Its sign-in completes and replaces the
  volume's login, and the client's requests to that host are then refused. To use both there,
  declare the login's account.
- A client release that sends a new write without a credential meets a refusal until the catalog
  lists the route (`agent-measurement.md`, "Measurement").

`design.md`, "Refusing another credential at a credential-locked host", says why the rule is
drawn there. SECURITY.md says what the refusal defends ("Exfiltration through allowed network
traffic") and who holds the value ("Who holds a brokered value").

## Brokered logins

An agent signs in inside the sandbox as usual, and the proxy keeps the login's real tokens in the
persistent volume's store, which the sandbox cannot read. The agent's credentials file holds
placeholders, which the proxy resolves at the login's API hosts and in the login's refresh request.
The login catalog, `ko-agent-egress-proxy/app/src/main/resources/defaults/login`, names each login:

- `claude`: Claude Code's subscription sign-in and its Console sign-in, and `ant auth login`, which
  share one login. The placeholder resolves at `api.anthropic.com`.
  - A sign-in with one of them signs the others on the volume out, under another profile too: the
    store keeps the latest sign-in alone. To stay signed in to two accounts, give each its own
    `--persistent-volume`.
- `codex`: Codex signed in with ChatGPT, and OpenCode's two sign-ins marked "Codex … (legacy)",
  which share one login and sign each other out on the volume. The placeholder resolves at
  `chatgpt.com`.
- `opencode`: OpenCode's "Sign in with ChatGPT". The placeholder resolves at `api.openai.com`. A
  second account signs the first one out, though OpenCode lists both.
  - Another application that signs in through OpenAI's "Sign in with ChatGPT" for open-source
    clients shares this login: on one volume, it and OpenCode sign each other out. To use both,
    give each its own `--persistent-volume`.

What you do differently:

- Sign in inside the session. When Claude Code reports `Failed to authenticate`, run `/login`: the
  proxy refuses the refresh of a login from before brokering, and of one that `--reset-login`
  dropped.
  - Claude Code does not show the proxy's refusal. The log has it, as a `deny` line for
    `POST /v1/oauth/token`.
  - Codex works on until its access token expires, within ten days of its last refresh. OpenCode
    fails at the refused refresh, within an hour of its last one. Sign in again with
    `codex login --device-auth` or `opencode auth login openai`.
  - Where the login's API host is credential-locked, as when the launch declares the account, the
    proxy refuses the real token of a login from before brokering at once.
- For a Console account, choose "Sign in with your Console account". The proxy refuses the request
  of "Create an API key (legacy)", which would bring a real API key into the volume.
- Run `claude setup-token` outside the sandbox: the proxy refuses its exchange.
- Claude Code's Remote Control runs: the store keeps its environment and session tokens, and the
  sandbox gets placeholders. After a sign-in, start Remote Control again: its tokens end with the
  login that they were issued under.
- The proxy refuses Claude Code's trusted-device enrollment and its request for an organization
  memory token, whose answers hold credentials that the proxy does not capture. Where the account
  requires trusted devices, Remote Control runs only under `no-broker`, which leaves real tokens in
  the volume. An organization's owner turns that requirement on, or the user of a Pro, Max or Ultra
  plan (https://code.claude.com/docs/en/remote-control, "Trusted Devices").
- Codex's remote control fails at its enrollment, and its switch to another ChatGPT workspace is
  refused, for the same reason. To use another workspace, sign in again and choose it.
  - `no-broker` does not bring the remote control back: the `openai` preset grants no WebSocket at
    `chatgpt.com`, where Codex connects after the enrollment.
- Declare your account with `--egress-login=<login>=email=<email>` ("Declaring your account").
- `--egress-login=<login>=no-broker` turns brokering off for one login in one launch, such as when a
  client release fails under brokering.
  - Without brokering, the login's sign-in and refresh pass with real tokens, which every session on
    the volume can read, and the proxy refuses none of the login's routes.
  - The placeholders of a sign-in under brokering then authenticate nothing, so the agent signs in
    again. Turning brokering back on takes another sign-in.
  - The option comes from the command line or the options file, never from a repository file. A
    command-line value replaces the file's for its login, and `--egress-login=` drops the file's.
- `--reset-login=<login>` drops the login from the store of the volume that a launch here would
  mount, `--persistent-volume`'s or the directory's own. `--reset-login=all` drops every login
  there. Both keep the volume's other state, and with it the real tokens that a client holds from
  before brokering or from a launch without it. Use them where the agent's sign-out sent no revoke
  request: the store keeps the login until the next sign-in replaces it. A running session's next
  request finds no login.
  - From a linked worktree whose launches share the main worktree's volume, run the action in the
    main worktree: in the linked one, it acts on that worktree's own volume.

Declaring your account:

- Put `--egress-login=<login>=email=<email>` in the [options file](../README.md#options-file), one
  line per login, with the address that you sign in with. It then holds in every workspace and on
  every volume. The option never comes from a repository file.
  - For another account in one launch, give that launch's command line its own
    `--egress-login=<login>=email=<email>`, which replaces the file's. Add `--persistent-volume` to
    keep the two accounts signed in, each on its own volume.
- In a launch with the declaration, the proxy refuses:
  - a sign-in to any other account, and under `email=` one whose address the provider did not
    verify. The client gets a `502` that names both accounts, and the store keeps the login it had;
  - the volume's login while it is another account's, such as after a sign-in in another launch on
    the volume. The client gets a `403` that names both accounts, until you sign in to the declared
    one;
  - every other credential at the login's API hosts that are credential-locked ("Preset
    credentials"), from the session's first request: a key that a process brings, a real token that
    a client holds from before brokering, and the placeholder of a login that a later sign-in
    replaced. Sign in again, or bind a key of your own with `--egress-cred`.
- The email address is compared exactly, letter case included. A mistyped one costs one relaunch:
  the refusal's body names the declared address and the sign-in's. The log's `deny` line names
  neither.
- `--egress-login=<login>=account-id=<id>` declares the account by your user ID at the provider
  instead. Use it where your email address could pass to another person, or where an organization's
  identity provider vouches for it (`design.md`, "Brokered agent logins").
  - Take the ID from the banner's line of the login, after a sign-in of your own. Check the email
    address beside it: on a volume where an attacker's account signed in, the line names that
    account.
  - Do not take the `account_id` of Codex's `~/.codex/auth.json`: it is the ChatGPT workspace's ID,
    and the proxy would refuse your sign-in.
  - In a shell, quote the ID where it holds a character that the shell reads, such as `|`.
  - `opencode` takes no ID.
- The declared email address or ID is in the proxy container's environment, which `podman inspect`
  shows, and a refusal shows it to the session.

What the launch checks and shows:

- The launch refuses a ruleset that makes a host of a brokered login a tunnel, and names the tunnel
  and `--egress-login=<login>=no-broker`; the proxy refuses to start on the same ruleset.
  `--egress-effective` prints the same refusal.
- The launch refuses a proxy image whose login catalog differs from the launcher's: rebuild it with
  `--build`, or drop `--proxy-image`.
- The banner prints one `declared login:` line per declaration, with the login's credential-locked
  hosts. `--egress-effective` prints the same line. The agent instructions name those hosts.
- The banner names each login in the volume's store with its email address, its account ID and its
  names, as a proxy last reported them. For a declared login, it says whether the account is the
  declared one. For another, it says where no other credential is refused, and names the option that
  declares it. A client's active account can differ from the store's, such as after a sign-in in a
  launch without brokering.
- The banner names each login that the launch does not broker, as it names the other options that
  weaken a boundary.

What the proxy does with a login's requests (`plan-login-brokering.md`, "The rewrite", has each rule
and its evidence):

- It reads a token or revoke request whole, at most 64 KiB, and decides on it before the provider
  hears: it refuses a grant that the catalog does not declare, a body it cannot read, a repeated
  field name, and a refresh that sends back a token other than the volume's placeholder.
- It reads the response to a write under the login's checked prefixes whole, at most 64 KiB, and
  stores a sign-in's or a refresh's tokens before it forwards the response with placeholders.
- It answers a checked response that it does not forward with a `502`, whose body says why, and the
  log with a `deny` line ("Audit what has been allowed or denied").
- It refuses the login's credential-creating routes whatever credential they carry. At
  `api.openai.com`, it refuses them with the `opencode` login's placeholder alone, so a user's own
  API key still gets a realtime or ChatKit key there.
- It keeps each token that Claude Code's Remote Control is issued, behind a placeholder of its own.
  It refuses the write that asks for one without the login's placeholder, and each request that
  asks for one with the placeholder beside another credential.
- It refuses a write at one of the login's hosts whose path is not in a rule path's canonical form
  ("The rule file"), and at `api.anthropic.com` a read with the `claude` login's placeholder too.
- It marks the audit line: `login=<name>:<decision>` on a write to a token or revoke endpoint,
  `inject=login:<name>` where a placeholder of the login resolved, and a `token-echo` line where a
  response repeated a real token outside its field (SECURITY.md, "The audit line grammar").

`design.md`, "Brokered agent logins", says why the proxy brokers the logins, and SECURITY.md what
brokering leaves open ("Who holds a brokered value").

## Through an upstream proxy

`HTTPS_PROXY` in the launcher's environment, `http[s]://[user:password@]host:port`, sends every
origin connection of the session's proxy through that upstream proxy.

- Lowercase `https_proxy` is read when the uppercase is unset or empty; `HTTP_PROXY`, `ALL_PROXY`,
  `NO_PROXY` and OS proxy settings are not read at all.
- The port is explicit because clients disagree on the default: curl assumes 1080, Go, Python and
  Node assume 80.
- A malformed value refuses the launch, naming the part that is wrong and never the value.
- `--build`'s pulls and builds, and `podman machine start`, use the host's variables, as podman
  does on its own.
- Of a session's containers, only the proxy receives the one selected variable. The sandbox
  receives none of the variables.
- An upstream proxy running on the host is `host.containers.internal` in `HTTPS_PROXY`.
  `ProxyContainerTest`'s upstream case, whose proxy listens on every host interface, passes through
  that name:
  - in the macOS podman machine (podman 6.2.1, kernel 7.2.11; 2026-12-15);
  - in the Windows podman machine (WSL2 6.18.58.1, podman 6.2.0; 2026-11-24);
  - on native Linux (Fedora 45, kernel 7.3.8, podman 6.2.1; 2026-12-13).
- On a Windows host under WSL's default networking, that name is the address of the
  `vEthernet (WSL*)` interface:
  - The upstream proxy must listen on that address. A connection to one that listens only on the
    host's `127.0.0.1` times out.
  - The upstream proxy needs an inbound firewall rule for its port on that interface
    (`-InterfaceAlias 'vEthernet (WSL*)'`). The firewall drops connections from the podman machine
    to a host listener that no rule allows, and every origin connection then fails with
    `Connect timed out`.
  - A rule that names the program let no connection through (`development.md`, "On Windows x64").
- A podman machine made with `--user-mode-networking` is not measured. gvproxy, which serves that
  mode, maps `host.containers.internal` to the Windows host's `127.0.0.1`:
  https://github.com/containers/gvisor-tap-vsock/blob/v0.9.0/cmd/gvproxy/config.go

The upstream proxy changes only how the session's proxy reaches an allowed address:

- the ruleset decides every destination, the proxy resolves the name once, and every answer must
  be public;
- the proxy asks the upstream proxy for a tunnel to that numeric address, never to the hostname,
  which the upstream proxy would resolve itself, outside the check;
- a failure on that path is an `error` line and a 502, never a direct retry.
  `ko-sandbox-egress-check <host>` prints the stage.

The launch banner and the proxy's startup lines name the endpoint without its userinfo. The
userinfo stays in the proxy container's environment (`../SECURITY.md`, "Egress proxy").
`--egress-check=<host>` reports whether a tunnel to the host's first address could be opened.

Not supported yet, each failing closed with a certificate error:

- an upstream proxy that terminates TLS with its own certificate, whose re-signed origin
  certificates fail validation in the proxy and in the sandbox's clients alike;
- an `https` endpoint under a private CA.

In the proxy container, a loopback endpoint is the container's own loopback, not the host's. So a
helper such as cntlm that listens on the host's `127.0.0.1` is out of reach. The same variable does
reach the helper from a `--run-on-host` command's proxy, which runs on the host
(`run-on-host-internals.md`, "The command's egress proxy").
