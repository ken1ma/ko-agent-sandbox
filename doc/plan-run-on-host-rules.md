# Plan: the session's egress rules for host commands

A host command's proxy takes its hosts from Maven Central and from a rule file per program,
`.ko-agent-sandbox/run-on-host/<program>/egress/rule`. This plan gives it the session's rules
instead: the `--egress` profile and `.ko-agent-sandbox/egress/rule`. The proxies stay separate
processes on the host (`run-on-host-internals.md`, "The command's egress proxy", says why).

## What it gains and costs

It gains:

- One rule file. A host that a build needs is written once, and a container build and a host build
  get the same grants, except those that "The rules that a host command's proxy gets" leaves out.
- One meaning of `--egress`. Host commands reach Maven Central even under `--egress=deny-all`, and
  would not with the session's rules.
- Less code: the per-program grammar, its files' checks, their messages and their refusals go.

It costs:

- Each program can read what these grants let the session read, and not only its own repositories.
  The same build in the container already runs under the session's rules, and the agent that chooses
  the build's code can pass data between the build and the container through the workspace.
- A build can write where a workspace line grants a write, so it can publish ("Publishing", below).
- Another launch's Gradle build, whose profile allows connections to every port of the host, can use
  these rules through the proxy, and not only one artifact repository.
- Under `deny-all` and `deny-unless-selected`, no rule allows Maven Central, so a build that needs
  an artifact outside the run-on-host cache fails. The launch warns about it.

## The rules that a host command's proxy gets

The proxy image resolves the host commands' rules once, at launch, as it resolves the session's, by
`--print-ruleset`. So a `--proxy-image` with other defaults decides both, and a host command gets no
grant from the launcher's own copy of the defaults. It resolves them:

- with the session's profile, and with no preset selected;
- with the workspace's rule file, without its `allow preset` lines;
- without a `method=`, `upgrade=` or `tunnel` grant at a host of the login or credential catalog
  (`defaults/login`, `defaults/credential`), which a URL line of the workspace could name.

What is left out is grants, not hosts. The `github` preset grants two login requests by `POST` at
`github.com`, and the defaults grant reading and fetching there. Under the default profile, a host
command keeps the defaults' grants and cannot make the preset's login requests. Its proxy refuses a
host when no grant remains.

These grants stay out because a host command's proxy has neither the persistent volume's store nor a
credential lock (`design.md`). With a write grant at a model provider's API, a build could send data
there under another account's key. The session's proxy refuses that at each host that the session
credential-locks (SECURITY.md, "Exfiltration through allowed network traffic").

## Publishing

The default rules grant no write at a package registry, so a build publishes only after the
workspace's rule file allows it. The same line lets the sandbox write there too.

GitHub Packages, by `PUT`:

    allow https://maven.pkg.github.com/<owner>/<repo>/ read method=PUT

- `--egress-cred=GH_TOKEN@maven.pkg.github.com/<owner>/` keeps the token out of the build: Maven
  repositories take it as `Basic`'s password, where the proxy replaces a placeholder.
- With the line and the binding, the agent can publish new versions of that repository's packages,
  if the token has `write:packages` and its owner can write to the repository.

Maven Central, through the Central Portal. sbt 2.1.4's `sonaRelease` uploads one bundle and polls
its status, both by `POST`, and a snapshot goes to a repository by `PUT`:

    allow https://central.sonatype.com/api/v1/publisher/         method=POST
    allow https://central.sonatype.com/repository/maven-snapshots/ read method=PUT

- The proxy cannot keep a release's token out of the build. sbt sends `Bearer` with the Base64 text
  of the user name and the token, and the proxy replaces only a whole `Bearer` token.
- A release is signed, so the build needs the PGP secret key as well. Mill reads it from an
  environment variable. A host command cannot read `~/.gnupg`.
- So a release gives the agent both secrets. Publish to Maven Central outside the sandbox.

## Steps

1. Resolve the rules at launch through the proxy image, and give the runner `deny defaults` followed
   by the resolved `allow` lines, in place of `RunOnHostPrereqs.readProgramRules` and
   `egressRuleText`.
   - The runner reads no rule file, so a host command keeps the rules of its launch, as the
     sandbox does.
   - The fingerprint by which a command attaches to another launch's server or daemon covers the
     proxy's rule lines already (`RunOnHostRuntimeDescriptor.fingerprint`).
1. Start the proxy without a certificate when the rules inspect no host, as under `deny-all`: the
   proxy refuses a certificate then (`AgentEgressProxy.loadInspection`).
1. Add the public roots to what a command trusts when the rules have a `tunnel` host, which
   presents its own certificate. The trust store and the PEM file hold only the proxy's CA
   (`RunOnHostInspection.create`), which is enough while the proxy inspects every host.
1. Refuse a launch with a file under `.ko-agent-sandbox/run-on-host/`, and say to move its lines to
   `.ko-agent-sandbox/egress/rule`.
1. Warn at the launch, under `deny-all` and `deny-unless-selected`, that host commands can download
   nothing and that a build needs every artifact in the run-on-host cache.
1. Point the refusals of a host command's proxy at the session's rule file and profile
   (`RuleSettings.HostCommand`).
1. Revise the documents that describe the per-program file: `run-on-host.md` ("Configuration" and
   "Publishing to a repository is refused"), `run-on-host-internals.md`, `egress-proxy.md`,
   `launch-refusals.md`, `design.md`, SECURITY.md ("Run on host"), and the GitHub Packages entry of
   `TODO-run-on-host.md`.

## Tests

- Under each profile, the host commands' proxy has the session's grants, by path and operation,
  without the ones left out.
  - Under `deny-unless-allowed`, at `github.com`, it reads and fetches, and refuses the preset's
    login requests.
  - Under `deny-unless-allowed`, a workspace line that grants only a write at `api.anthropic.com`
    leaves it no grant there, so it refuses the host. The session's proxy keeps the grant.
- With a `--proxy-image` whose defaults lack a host that the launcher's own defaults allow, a host
  command's proxy refuses that host.
- Under `deny-all` and `deny-unless-selected`, a host command's proxy refuses Maven Central, and the
  launch prints the warning.
- On macOS, a build fetches through an inspected host and through a `tunnel` host.

## Open questions

- Whether one proxy can serve every program and build directory of a launch once all have the same
  rules. Each build directory has its own proxy, and Maven has one per command.
