# A sandbox container for AI agents

Status: Beta

The programs in this sandbox, by default

1. reach no network destinations except:
    1. the model provider of the agent you launch
    1. a customizable selection of sites, read-only
1. get only placeholders for the auth tokens of the model providers
    1. and can use a login only after you allow its account
    1. except with `agy`, `kiro-cli` and `copilot`, for now
1. reach no host files outside the workspace
    1. except the main worktree's `.git` directory, read-only, when the workspace is a linked
       worktree
1. cannot change Git files that can hold arbitrary commands, such as hooks and rebase
   instructions, so `git rebase` fails in the workspace

The containers run rootless, and the programs run as the `nonroot` user.

    ┌─ macOS / Linux / Windows ─────────────────────────────────────────────────┐
    │                                                                           │
    │  ┌─ sandbox launcher ──────────────────────────────────────────────────┐  │
    │  │  manages the containers, volumes, and networks                      │  │
    │  └─────────────────────────────────────────────────────────────────────┘  │
    │                                                                           │
    │  ┌─ workspace ───────────────────┐     ┌─ named volume (per workspace) ┐  │
    │  │  files shared between host    │     │  agents' auth and config,     │  │
    │  │  and sandbox                  │     │  kept across sessions;        │  │
    │  │                               │     │  ~/.claude ~/.codex ~/.gemini │  │
    │  │                               │     │  ... point into it            │  │
    │  └────┬──────────────────────────┘     └───────┬───────────────────────┘  │
    │       │ mounted at the same path               │ at ~/persistent-volume   │
    │       │ (WSL's path on Windows)                │ writable                 │
    │       │ writable by default                    │                          │
    │       │                      ┌─────────────────┘                          │
    │       │                      │                                            │
    │  ┏━ sandbox container ━━━━━━━┷━━━┓     ┌─ egress proxy container ──────┐  │
    │  ┃  runs claude/codex/agy/...    ┃     │  https only, stateless,       │  │
    │  ┃  capabilities dropped,        ┃     │  TLS-inspects by default      │  │
    │  ┃  read-only rootfs,            ┠────>│                               ├──┼─> Internet
    │  ┃  ephemeral $HOME and /tmp     ┃     │                               │  │
    │  ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛     └─────┬─────────────────────────┘  │
    │              only internal network,          │                            │
    │              no gateway, no outbound DNS     │                            │
    │                                              │                            │
    │                                            ┌─┴─ proxy log (audit) ─────┐  │
    │  the containers and networks are created   │  every allow and refusal; │  │
    │  per run, and when the sandbox exits       │  outlives the run         │  │
    │  they are all removed                      └───────────────────────────┘  │
    │                                                                           │
    │                                                                           │
    │  ┌─ macOS only: --run-on-host for resource-intensive commands ─────────┐  │
    │  │  sbt/mill/gradle/mvn run in a Seatbelt sandbox                      │  │
    │  └─────────────────────────────────────────────────────────────────────┘  │
    └───────────────────────────────────────────────────────────────────────────┘

A typical workflow:

1. `git clone`/`pull` on the host first: the launcher forwards no host credentials automatically.
2. Run a program in the sandbox: it should feel mostly like running it on the host.
    1. The program can `git clone` public GitHub repositories into the sandbox's `$HOME`.
3. Review the changes, then `git commit`/`push` on the host.

The sandbox image preinstalls:

1. [Claude Code](https://github.com/anthropics/claude-code)             (Anthropic)
1. [Codex](https://github.com/openai/codex)                             (OpenAI)
1. [Antigravity](https://github.com/google-antigravity/antigravity-cli) (Google)
1. [Kiro CLI](https://kiro.dev/cli/)                                    (AWS)
1. [Copilot CLI](https://github.com/github/copilot-cli)                 (GitHub)
1. [OpenCode](https://github.com/anomalyco/opencode)                    (multiple providers)
1. plus the toolchains: Node.js / Python + uv / Rust / Java / Scala, and the VS Code CLI.

The image configures the agents to run without permission prompts, so that users do not learn to
approve without reading. The sandbox enforces the boundary, and inside it the agents can call each
other.


## Install

### Prerequisites

1. [podman](https://github.com/containers/podman) 6.2.0 or later
    1. Download [the installer](https://github.com/containers/podman/releases)
        1. On macOS and Windows, run `podman machine init` after a new installation;
           on native Linux, podman runs rootless without a machine.
        1. `podman machine start` is optional: the launcher automatically starts a stopped machine.
    1. [Windows prerequisite](https://github.com/podman-container-tools/podman/blob/main/docs/tutorials/podman-for-windows.md):
       WSL 3.0.5 or later, or Hyper-V. Assuming the default WSL provider:
        1. `wsl --version` shows the versions if WSL is installed.
            1. Update WSL with `wsl --update`, then `wsl --shutdown`.
        1. No Linux distribution is needed; `wsl --install --no-distribution` is enough.
        1. AWS EC2: before `podman machine init`, shut down the instance, then
            1. Actions → Instance settings → Change CPU options: Enable Nested virtualization

1. Java 25 LTS

### Build from source

Coursier installation is planned. Until it is available, clone this repository and build the
jar using the [build instructions](#development).


## Usage

### Getting started

Build the container images once, and again after upgrading the jar. `<worktree>` is the directory
where you ran `sbt dist` ([Build the launcher and images](#build-the-launcher-and-images)):

    java -jar "<worktree>/dist/ko-agent-sandbox.jar" --build

Log in to the agent once, for `claude`, `codex` and `opencode` ([Login](#login)):

    java -jar "<worktree>/dist/ko-agent-sandbox.jar" --accept-any-login claude auth login

Start an agent from a trusted directory, such as `~/my-project`, which becomes the workspace:

    java -jar "<worktree>/dist/ko-agent-sandbox.jar" claude

Insert these launcher options before the agent command (`claude` above):

1. Use `--egress-preset=<names>` to reach model providers other than the agent's own, through the
   presets `anthropic`, `openai`, `google`, `aws` or `github`, separated by commas. A preset is a
   named set of default egress rules. `opencode` has no fixed model provider and is refused without
   the option.
   For example, to run `claude` and review with `codex` through `/ko-review`:

       java -jar "<worktree>/dist/ko-agent-sandbox.jar" --egress-preset=openai claude

1. Use `--egress=deny-unless-selected` to limit network access to the selected presets, dropping
   the read-only sites.
1. On macOS, use `--run-on-host=sbt,mill,gradle,mvn`, selecting the programs the agent needs,
   to build without consuming the podman machine's memory, and at host speed.

1. Use `--workspace=read-only` to make the workspace read-only inside the sandbox.

The launcher refuses your home directory as the workspace: that workspace would expose the
credentials in directories such as `.aws` and `.ssh` ([SECURITY.md](SECURITY.md#defended)).

### Running `<command>`

1. The current directory is the workspace root; the sandbox mounts it at the same path.
1. To change a session option such as `--egress=`, quit, then relaunch with the new options and
   the agent's resume arguments:

        java -jar "<worktree>/dist/ko-agent-sandbox.jar" --egress=deny-unless-selected claude --continue

    1. The resume arguments are `claude --continue`, `codex resume --last`, `agy --continue`,
       `kiro-cli chat --resume`, `copilot --continue` or `opencode --continue`.

1. Use Ctrl-C to quit.
1. Put the options you give every launch in the [options file](#options-file).

#### `claude`

1. Log in the first time with `--accept-any-login claude auth login` ([Login](#login)). It prints an
   authorization URL; open it in an external browser and paste the resulting code back.
1. The egress proxy brokers the login: the persistent volume holds placeholders, and the real
   tokens stay in its store ([doc/egress-proxy.md](doc/egress-proxy.md#brokered-logins)).
    1. When Claude Code reports `API Error: 403` with "a login for which the launch allows no
       account", quit and do what the launcher's warning says. Claude Code starts as if logged in,
       so the launcher warns before the start prompt.
    1. When Claude Code reports `Failed to authenticate`, run `/login`.
    1. For a Console account, choose "Sign in with your Console account". "Create an API key
       (legacy)" fails with "Unable to create API key", because the proxy refuses the request that
       creates the key.
    1. Remote Control runs with placeholders too. Where you or your organization turned on "Require
       trusted devices", launch with `--egress-login claude:no-broker` to run it, which keeps real
       tokens in the volume: the proxy refuses the enrollment of a device.
    1. Run `claude setup-token` outside the sandbox: the proxy refuses its token request.
    1. At `api.anthropic.com` the proxy refuses every login and key except your allowed account's
       login and the keys that you select, so that no process in the session can send your files to
       another account ([SECURITY.md](SECURITY.md#not-defended)). For a key of your own, launch with
       `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic`.
1. Ctrl-V pastes a copied image only under `--clipboard=paste` or `--clipboard=bidirectional`.
1. `/voice` needs the `--audio=mic` launcher option.
1. Under `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic`, Claude Code asks once per agent-state
   volume whether to use the key, with "No (recommended)" preselected: choose Yes. A declined key
   stays declined on that volume until `/config`'s "Use custom API key" toggle turns it on
   (anthropics/claude-code #74858). `claude -p` uses the key without asking.
1. The image keeps Claude Code's conversation in the terminal's scrollback, where you can select
   and copy it. For the fullscreen renderer, launch with `--env CLAUDE_CODE_NO_FLICKER=1`: the
   image's managed setting overrides `/tui fullscreen`.
1. Under `--clipboard=bidirectional` on a Linux host, `/copy` sets the clipboard and the primary
   selection, which a middle click pastes. Selecting text in the fullscreen renderer sets both too.
1. `/ko-review`, the skill of the image's `ko-review` plugin, reviews the working tree.
   Choose Codex or a separate Claude Code session as the reviewer. Claude fixes or disputes each
   finding on the same reviewer thread until the reviewer approves every change in the scope or
   asks for a decision only you can make.
   - A Codex reviewer needs `--egress-preset` to include `openai` (the launch example above).
   - Claude adopts or disputes the reviewer's suggestions, which are opinions on the design that
     do not block approval. Claude asks you about the suggestions that only you can decide, and
     lists the adopted ones that changed the design.
   - The review covers the uncommitted changes by default.
   - Codex reviews under this workspace's Codex login.
   - Each turn's files, with a patch that rebuilds the files the reviewer read, stay 30 days in the
     workspace's persistent volume, for `ko-review diff` between turns
     ([ko-review/doc/design.md](ko-review/doc/design.md)).
1. To have a classifier screen Claude's actions, such as sending workspace data out on an injected
   instruction, launch `claude --permission-mode auto`. It adds a check, not a boundary
   ([SECURITY.md](SECURITY.md#not-defended), "Prompt injection").
   - A `claude` started without the flag, such as one in the session's shell or the `/ko-review`
     reviewer, runs under the image's managed `bypassPermissions`.
1. A prompt remains for some `rm` commands
   ([doc/limitations.md](doc/limitations.md#permission-prompts-that-remain)).

#### `codex`

1. Log in the first time with `--accept-any-login codex login --device-auth` ([Login](#login)).
   Before that, on the ChatGPT website, turn on "Settings" → "Security and login" → "Enable device
   code authorization for Codex". In Codex's own login UI, choose "Sign in with Device Code".
1. The egress proxy brokers the login, as it does [Claude Code's](#claude).
    1. Codex's remote control does not work: the proxy refuses its enrollment, and the WebSocket
       that it opens afterwards.
1. The image keeps Codex's conversation in the terminal's scrollback, where you can select and copy
   it. To restore Codex's default, pass `-c tui.fullscreen_transcript=true` for one launch, or set
   `tui.fullscreen_transcript = true` in `~/.codex/config.toml`.
1. The image runs Codex without its background app-server daemon, so the TUI runs the image's
   Codex and `--update` updates it.
1. Ctrl-V pastes no image in any `--clipboard` mode
   ([clipboard plan](doc/plan-clipboard.md)).
1. `/voice` under `--audio=mic` reports "voice transport could not connect"
   ([doc/mic.md](doc/mic.md#codex)).
1. `$ko-review` runs the same review as [`/ko-review`](#claude), with Codex fixing or disputing
   the findings. Codex asks its questions in replies, since it has no question tool outside Plan
   mode. For a Claude reviewer, launch with `--egress-preset=anthropic`.

#### `agy`

1. Log in with `agy login --no-browser`, or in `agy` itself: open the URL in an external browser and
   paste the resulting code back.
1. `/voice` needs `--audio=mic` and the line `allow https://aicode.googleapis.com/ tunnel` in
   `.ko-agent-sandbox/egress/rule`: agy streams the recording over gRPC (HTTP/2), which the proxy
   forwards only through a tunnel.
1. A `GEMINI_API_KEY` session or a Business login with a Gemini Enterprise license needs its
   hosts as `tunnel` lines in `.ko-agent-sandbox/egress/rule`. The proxy image's
   `defaults/preset/google` lists them with Google's pages; no measurement covers those
   modes yet.
1. `agy`'s terminal sandbox fails to start in a session, so in Auto mode its commands run without
   that sandbox ([doc/limitations.md](doc/limitations.md#agys-terminal-sandbox-and-auto-mode)).

#### `kiro-cli`

1. `kiro-cli login --use-device-flow` prints a URL and a one-time code to enter there, and exits
   once logged in; run `kiro-cli` again to chat.
1. Kiro's V2 engine, which `kiro-cli --v2` and a headless run without `--trust-all-tools` start,
   sends its model calls to `q.us-east-1.amazonaws.com`, which the defaults refuse. Pass `--v3`, or
   add `allow https://q.us-east-1.amazonaws.com/ read method=POST,PUT,PATCH,DELETE` to
   `.ko-agent-sandbox/egress/rule`.

#### `copilot`

1. Log in with `copilot login --device-code`, or run `/login` in `copilot` and choose "Sign in with
   a device code"; open https://github.com/login/device

    1. Unlike the other logins, the stored token grants access to your private repositories
       (SECURITY.md, "The web reached through the model provider").
    1. `/logout` fails in the sandbox. To switch accounts, run `/login`, which replaces the
       login.

1. Prompts for paths outside the workspace and for URLs remain unless you run `copilot --yolo`.
1. `copilot`'s fullscreen TUI cannot be turned off, so use `/copy` to copy text out.

    1. `/copy` writes OSC 52, which sets the clipboard on a terminal that honors it
       ([SECURITY.md](SECURITY.md#terminal-clipboard-requests-osc-52)).
    1. On another terminal, `/copy` needs `--clipboard=bidirectional`.
    1. Under `--clipboard=bidirectional` on a Linux host, selecting text with the mouse sets the
       primary selection, which a middle click pastes.

#### `opencode`

1. Launch with `--egress-preset=<names>`, listing the presets of the providers you will connect.
1. Run `/connect`, then `/models` to pick a model from the connected provider.
    1. For a Claude plan, log in with [`claude`](#claude) on the same persistent volume first, then
       choose "Claude Agent": OpenCode runs the image's Claude Code under that login, so
       `--egress-login claude:…` allows the account for OpenCode too.
    1. Anthropic's API needs an API key. The proxy refuses a key typed into `/connect` at
       `api.anthropic.com`: launch with `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic` instead,
       and choose an `anthropic/` model.
       OpenCode prefers a key that `/connect` saved, so remove one with
       `opencode auth logout anthropic`.
    1. To stay on your Claude plan, launch without `ANTHROPIC_API_KEY`: where it is set, "Claude
       Agent" uses that key without asking, and the API bills it.
    1. Google's API needs an API key, and the line
       `allow https://generativelanguage.googleapis.com/ tunnel` in
       `.ko-agent-sandbox/egress/rule`: the defaults have no line for the Gemini API.
    1. For a ChatGPT plan, choose "Sign in with ChatGPT", and paste back the `127.0.0.1` address
       that the browser shows at the end. The egress proxy brokers this login, as it does
       [Claude Code's](#claude): log in the first time with
       `--accept-any-login --egress-preset=openai opencode auth login openai` ([Login](#login)). The
       `opencode` login covers only this method, not OpenCode's other providers. A second account
       logs the first one out.
    1. To use a Claude plan and a ChatGPT plan in one session, launch with
       `--egress-preset=anthropic,openai`, and allow an account for both the `claude` and the
       `opencode` login.
    1. The methods marked "Codex … (legacy)" share Codex's login: on one persistent volume, legacy
       OpenCode and Codex log each other out. To use both, choose "Sign in with ChatGPT", or give
       each its own volume with `--persistent-volume=<name>`.
    1. GitHub Copilot prints a device code, and the token it stores has the `read:user` scope,
       not `repo`. `/models` lists only the models that Copilot marks for its model picker, and
       none when Copilot marks none.
1. The default model, `opencode/big-pickle`, posts to `opencode.ai`, where the proxy allows only
   reads, so its requests are refused.

#### Login

Use the device-code or pasted-code methods above. Login methods that redirect the browser to
127.0.0.1 cannot reach the agent in the sandbox. [doc/design.md](doc/design.md#login)
explains why.

Claude Code, Codex and OpenCode's "Sign in with ChatGPT" log in only to an account that the launch
allows. Allow each account once:

1. From the workspace that you will work in, launch with these launcher arguments. The session does
   not mount the workspace, but it has the agent's state in the persistent volume.

   | login | arguments |
   | --- | --- |
   | Claude Code, with a Claude plan | `--accept-any-login claude auth login` |
   | Claude Code, with a Console account | `--accept-any-login claude auth login --console` |
   | Codex | `--accept-any-login codex login --device-auth` |
   | OpenCode | `--accept-any-login --egress-preset=openai opencode auth login openai` |

    - For OpenCode, choose "Sign in with ChatGPT".
    - Add `--persistent-volume=<name>` if your launches use it.
1. Log in. The command ends once it has logged in.
1. The launcher shows the account that logged in. If it is yours, answer `y`: the launcher adds
   `--egress-login <login>:email=<your email>` to your [options file](#options-file).
1. Launch without `--accept-any-login` from then on. Another workspace has its own volume, so log in
   again there. The options file already allows the account, so you need no `--accept-any-login`.

To change accounts, edit the line in the options file, then log in again
([doc/login-brokering.md](doc/login-brokering.md#allowing-your-account)).

The egress proxy does not broker the other agents' logins, so do not use `--accept-any-login` for
them. Log in once per workspace, in an ordinary launch:

| agent | arguments |
| --- | --- |
| [`agy`](#agy) | `agy login --no-browser` |
| [`kiro-cli`](#kiro-cli) | `kiro-cli login --use-device-flow` |
| [`copilot`](#copilot) | `copilot login --device-code` |

#### Cloud credentials

The launcher forwards nothing from `~/.aws` or another cloud CLI's configuration directory.
`--env-aws-cred[=<profile>]` forwards the temporary credentials an AWS login resolves on the host.
[doc/cloud-credentials.md](doc/cloud-credentials.md) explains that option, how to forward the
credentials another cloud's login produced, and what forwarding costs.

#### Sessions

1. Each launch prints the workspace mode and the resolved egress profile, plus the rule files, each
   option the options file supplied, and any warning.
1. More than one session can run at once from the same workspace. The sessions share the
   workspace mount and the agent-state volume.

    1. When sessions change the same file concurrently, later writes can overwrite earlier changes.
    1. Each `--workspace=live,bpf` session runs under its own policy.
    1. The launcher refuses a new launch while a session that shares the workspace or the
       agent-state volume runs under the other backend or the other `unix-socket` setting.
       A session that an older launcher started counts as a FUSE backend session.
    1. An older launcher does not check this, so do not start an older launcher beside a `bpf` or
       `unix-socket` session.

1. From a Git linked worktree:

    1. The launch asks whether to share the main worktree's agent state.
    1. The session also mounts the main worktree's gitdir, read-only, so that `git` works
       there ([SECURITY.md](SECURITY.md#defended), "The host's git executing what the sandbox
       wrote"). When the worktree's `.git` file points to `C:/...`, as `git worktree add` writes it
       on Windows, the launcher overrides `.git` within the container with a file that points to the
       same gitdir at its `/mnt/<drive>/...` path.
1. A session cannot create a user namespace or mount anything: `unshare -Ur`, bubblewrap and an
   agent's or a browser's own sandbox fail with `Operation not permitted`.
   `--nesting=user-namespace` allows both for the whole session
   ([SECURITY.md](SECURITY.md#no-containers-inside-the-sandbox-by-default)), but a sandbox that
   mounts a fresh `/proc`, as `bwrap --proc` does, still fails.
1. `--nesting=same-uid` lets the session run containers of its own.

    1. Follow [AGENTS-SANDBOX.md](container/ko-agent-sandbox/AGENTS-SANDBOX.md) for the container
       limits: `debian` and `alpine` images work.
    1. Stock `postgres` and `nginx` need multiple uids and fail.


### Egress proxy

Every session accesses the network through the launcher's HTTPS proxy. The `--egress=` profile
and the workspace's `.ko-agent-sandbox/egress/rule` determine which destinations and operations are
allowed. The defaults include the supported model providers' model and login hosts, and selected
documentation sites, package registries, and Git hosting services, all TLS-inspected.

On the host, write one rule per line in `.ko-agent-sandbox/egress/rule`, then relaunch:

    deny https://github.com/                         # the whole forge
    allow https://github.com/my-org/ read git-fetch  # then one owner, readable and clonable
    allow https://api.example/ tunnel                # permits traffic without inspection

A running session keeps the ruleset it started with.

See [doc/egress-proxy.md](doc/egress-proxy.md) for profiles, rule syntax, TLS inspection, audit logs
and diagnostics, and [SECURITY.md](SECURITY.md#egress-proxy) for the limits.

To use an upstream proxy, set `HTTPS_PROXY` in the launcher's environment. The launch banner prints
the selected endpoint. A proxy that terminates TLS with its own certificate is unsupported:
connections through it fail with certificate errors. See
[doc/egress-proxy.md](doc/egress-proxy.md#through-an-upstream-proxy) for the upstream proxy's
requirements.


### Agent settings

[doc/agent-settings.md](doc/agent-settings.md) explains how to add project instructions,
restore permission prompts and set the Claude Code status line.


### Reference

    Run an AI agent inside the sandbox container.

    Usage, from the workspace root, mounted in the sandbox at the same path
    (on Windows, at the path WSL gives it: /mnt/<drive>/...):

      java -jar ko-agent-sandbox.jar [options] [--] [<command> [args...]]

    <command> runs inside the sandbox: claude, codex, agy, kiro-cli, copilot, opencode, bash, ...
    The first non-option starts the command; all remaining arguments pass through unchanged.
    Use -- before a command whose name looks like a launcher option.

    Session options, selected on every launch and never persisted, on the command line or in the
    options file below. A value follows an = or a space. An empty value, as in --memory=, returns an
    option to its default; an option with fixed values, such as --clipboard, refuses an empty one,
    so write its default instead. In a script, write --memory="$SIZE", which works in bash and
    PowerShell when $SIZE is empty: after a space, Windows PowerShell 5.1 drops the empty argument,
    and the next word becomes the value.
      --workspace=read-only|live
                         read-only makes the workspace read-only to the
                         sandbox's processes; live (default) lets the agent
                         edit the shared workspace files and the Git state the
                         workspace policy lists (refs, objects, the index, HEAD
                         and the like); every other Git entry, such as config
                         and hooks, .ko-agent-sandbox and what the file rules
                         protect are read-only at any depth (SECURITY.md)
      --workspace=bpf|fuse
                         the backend enforcing those protections: bpf (default),
                         which mounts the workspace directory itself and has
                         the podman machine's kernel enforce the protections
                         on the container (SECURITY.md, "The BPF backend"),
                         or fuse, a FUSE mount of the workspace, which native
                         Linux and the nesting modes other than none need
      --workspace=unix-socket|no-unix-socket
                         unix-socket allows Unix sockets in the workspace and
                         under the agent-state volume, only with bpf; on
                         Windows only under the volume, since the share
                         itself refuses a socket bind; no-unix-socket (default)
                         allows none.
                         Give one value from each pair, in any order, joined
                         with commas or as separate --workspace options, as in
                         --workspace=read-only,fuse
      --egress=deny-all|deny-unless-selected|deny-unless-allowed
                         which hosts the session can reach; the default,
                         deny-unless-allowed, allows the launcher-owned
                         defaults modified by .ko-agent-sandbox/egress/rule.
                         Each profile: doc/egress-proxy.md
      --egress-preset=<names>
                         the presets, named sets of default egress rules, that the
                         session uses besides the agent's own: anthropic, openai,
                         google, aws or github, separated by commas. Repeatable,
                         each name once. Required for opencode, which has no fixed
                         model provider; refused under --egress=deny-all
      --clipboard=off|paste|bidirectional
                         off (default) keeps the host clipboard out; paste lets
                         the agent read a copied image; bidirectional also lets
                         it set your clipboard, and on a Linux host the primary
                         selection (SECURITY.md). A Linux host needs xclip or
                         wl-clipboard
      --audio=off|<devices>
                         off (default) keeps the host's audio out; mic lets the agents' voice
                         dictation record the host microphone. The microphone stays open on
                         the host for the whole session, and its audio reaches the sandbox
                         while any process there records (SECURITY.md "Mic"). Needs a
                         recorder on the host: rec from sox_ng or sox on macOS (brew install
                         sox_ng); arecord (alsa-utils) or parecord (pulseaudio-utils) on Linux;
                         sox_ng.exe on PATH on Windows. On macOS the terminal needs the
                         microphone permission (System Settings > Privacy & Security >
                         Microphone)
      --nesting=none|user-namespace|same-uid
                         none (default) runs the session under the launcher's seccomp
                         profile, which refuses creating a user namespace and mounting;
                         user-namespace allows both, under podman's default profile;
                         same-uid also allows rootless containers with one uid, host
                         networking and session-only storage, but unmasks /proc, disables
                         SELinux labeling and adds SYS_CHROOT for the whole session
                         (SECURITY.md)
      --session-start=pause|immediate
                         pause (default) keeps a launch's startup lines on screen, because the
                         agent TUIs clear the screen: Enter or y starts, n or EOF at the prompt
                         exits without starting; from a Git linked worktree, it first asks whether
                         to share the main worktree's agent state. immediate starts the agent
                         at once
      --memory=<size>    container memory limit, e.g. 8g. Default: the memory of the podman
                         machine, or of a Linux host, minus 1 GiB, and on Linux no more than was
                         available at launch; at least 1 GiB, or all memory if less than 1 GiB.
                         The sandbox never swaps
      --persistent-volume=<name>
                         a podman volume name; every workspace launched with it shares that
                         volume as its agent state, and --reset leaves it alone. Name a
                         volume that only the launcher uses: its first launch moves what
                         the volume holds into a home directory beside the egress proxy's store
      --image=<reference>
                         sandbox image (default ko-agent-sandbox:latest)
      --proxy-image=<reference>
                         egress proxy image (default ko-agent-egress-proxy:latest)
      --run-on-host=<programs>
                         macOS only: select sbt / mill / gradle / mvn, separated by commas.
                         Adds the ko-sandbox-run-on-host command inside the sandbox, to run
                         those programs on the host under Seatbelt. Host commands can write
                         the workspace even under --workspace=read-only, except what the file
                         rules protect; access is confined to the workspace (excluding .git and
                         .ko-agent-sandbox), per-workspace caches, and a dedicated egress proxy.
                         Before the start prompt, offers to run the workspace's ./mill,
                         ./gradlew or ./mvnw when its launcher, JDK or
                         distribution is not yet provisioned.
                         The session keeps one sbt/mill daemon warm per build directory; from
                         Mill 1.2, mill runs without one.
                         On first use there, a daemon you started is shut down after its
                         current build finishes. Some of your new clients then share the
                         session's confined daemon, and others end it and start their own, by the
                         version and settings of sbt or Mill (doc/run-on-host.md, "Under sbt" and
                         "Under mill"). Gradle's session daemons stay separate from yours.
                         Linux gains nothing: container builds already use host memory and speed.
                         Windows needs a different design to enforce the filesystem restrictions.
                         See SECURITY.md "Run on host" and doc/run-on-host.md
                         "Program prerequisites".
      --env <name>[=<value>]
                         set an environment variable in the sandbox and --run-on-host
                         commands.
                         An explicit <value> needs no export on the host.
                         Without <value>, use the host's value; an unset name fails,
                         and so does PATH.
                         Repeatable; KO_AGENT_SANDBOX_* names are refused.
                         Before forwarding a secret, read SECURITY.md; in the options file,
                         name it without its value
      --env-aws-cred[=<profile>]
                         forward the temporary credentials the AWS CLI on the host
                         resolves for <profile>, else for AWS_PROFILE, as
                         AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN,
                         by name as --env does, with the profile's region as AWS_REGION;
                         prints when they expire. <profile> needs the =: a word after a
                         space is the command.
                         Fails without a profile or aws on PATH, on an expired login,
                         and on a static key. See doc/cloud-credentials.md
      --egress-cred=<name>@<host>[/<prefix>/][:<header>|?<param>]
                         give environment variable <name> to the egress proxy, which
                         puts its value in Authorization, or in header <header> or
                         query parameter <param>, only of requests to <host> under
                         /<prefix>/. The sandbox and --run-on-host commands
                         see <name> set to a placeholder, which the proxy replaces.
                         <host> must be inspected by the session's rules or a
                         --run-on-host program's. Repeatable, each name once.
                         See doc/egress-proxy.md "Brokered credentials" and SECURITY.md
                         "Who holds a brokered value".
      --egress-preset-cred=<name>@<preset>
                         give environment variable <name> to the egress proxy, which
                         puts its value where the proxy image's catalog says that
                         <preset>'s services expect it, on each host the catalog lists.
                         At the hosts that the banner lists as credential-locked, where the
                         session's rules grant writes beyond the catalog's login requests,
                         the proxy refuses any other credential. The sandbox and
                         --run-on-host commands see <name> set to a placeholder, which the
                         persistent volume keeps across launches.
                         The session's rules must inspect every host of the entry.
                         Repeatable, each name once; an unknown entry's refusal lists the
                         catalog's entries. See doc/egress-proxy.md "Preset credentials"
      --egress-login <login>:email=<email>|user=<id>|no-broker
                         how the egress proxy handles an agent's own login in this launch. For
                         each login of the proxy image's catalog, the persistent volume's store
                         keeps the real tokens and the agent keeps placeholders. At the login's
                         API hosts where the session's rules grant writes, the proxy refuses
                         every credential but the login's and the ones that the launch selects.
                         Without this option or --accept-any-login, it refuses the login too.
                         email= and user= each set the one account that the launch
                         allows. <email> is the address that you log in with, letter
                         case included; <id> is the user ID that the banner shows, and
                         opencode does not accept user=.
                         no-broker stops the brokering: a login writes real tokens that every
                         session on the volume can read, and an agent logged in under
                         brokering must log in again. The proxy then refuses other credentials
                         at the login's API hosts only if a preset credential or another
                         brokered login uses them.
                         Refused when the session's rules make one of a brokered login's hosts
                         a tunnel. Repeatable, each login once; the logins are claude, codex
                         and opencode. See doc/login-brokering.md
      --cache-overlay=<kind>[:<directory>]
                         let the session read a host cache through a podman overlay. Its
                         writes there go to a private layer that podman discards with the
                         container, so the host cache never changes. Without the option, each
                         session downloads what it needs again, which a narrow egress profile
                         can block. The kind coursier shares the directory in COURSIER_CACHE, else
                         Coursier's v1 directory: ~/.cache/coursier/v1, or
                         %LOCALAPPDATA%\Coursier\Cache\v1 on Windows (not a WSL distribution's).
                         Give <directory> to share another v1 directory. The session can read
                         every file there and send it wherever egress allows (SECURITY.md
                         "Cache overlay"). Refused on macOS, where the session could not add to
                         the cache (doc/design.md, "A cold Coursier cache, and the host's as an
                         opt-in overlay"); for a missing directory, a home or a directory
                         containing one; and for an overlap with the workspace, the launcher's
                         state or podman's storage. Repeatable, each kind once.

    Claude Code options, selected on every launch like the session options and configuring
    the session's claude rather than the sandbox:
      --claude-plugin-dir=<dir>
                         load a host plugin directory into the session's claude as a managed
                         plugin, the only kind whose hooks and mod the image lets run. Mounted
                         read-only as <dir's name>@host. Repeatable, in the order the mods run;
                         refused when it contains or is inside the workspace or a directory that
                         --run-on-host commands write; an organization's remote policy can keep
                         it from loading. See doc/agent-settings.md "Claude Code plugins and
                         mods"

    Options file, $XDG_CONFIG_HOME/ko-agent-sandbox/options, by default
    ~/.config/ko-agent-sandbox/options (%APPDATA%\ko-agent-sandbox\options on Windows): one
    session or Claude Code option per line, spelled as above; # starts a comment, "..." quotes a
    value, ${NAME} expands a variable of the launcher's environment. Every launch prints each
    option it supplies. A command-line option replaces the file's; --workspace replaces the parts
    it states, --env, --egress-cred and --egress-preset-cred the file's entry of the same name,
    --egress-login the file's entry for the same login, and --egress-preset adds its names to the
    file's. A few actions also read some of the file's options, to match what a launch would do;
    README.md "Options file" lists them
      --accept-any-login before the command: accept one login to any account, in a session without
                         a workspace. Once the session ends, shows the account and asks whether to
                         keep the login and allow the account in the options file. Needs a
                         terminal. Reads only these other options: --egress, --egress-preset,
                         --egress-login, --session-start, --memory, --persistent-volume,
                         --image and --proxy-image. See README.md "Login"
      --no-options-file  before the command: skip the options file for this launch or action

    Management actions, each recognized before the command; everything after an
    action is that action's argument:

      --build [--no-bpf] build the container images, install the BPF backend on
                         macOS and Windows and the FUSE backend, and derive the
                         --nesting=none seccomp profile from podman's default,
                         always pulling remote base images. If the BPF backend
                         cannot be built, the build fails. --no-bpf builds without
                         it, keeping a backend that an earlier --build of this
                         launcher installed. Without that backend, a live session
                         needs --workspace=fuse, and only podman's read-only bind
                         protects a read-only one
      --update           update the agents: rebuild only the sandbox container
                         image, without cache, on the base images --build built, and
                         derive the seccomp profile again

      --stats            show memory and disk use, the live sessions and each workspace.
                         Flags caches worth clearing with --reset-run-on-host

      --reset-run-on-host
                         clear this workspace's host build caches; keep its sessions
                         and other state
      --reset [<id>...]  in addition to --reset-run-on-host, remove this workspace's
                         containers (ending any live session), volume (logging its
                         agents out), networks, TLS inspection CA, cached ruleset
                         resolution, logs and FUSE backend mount;
                         images and any shared volume are left untouched. From a
                         linked worktree, the main worktree's volume is left
                         untouched too.
                         Ids, as --stats prints them, name workspaces whose
                         directories are gone instead of the current one
      --reset-login=<login>|all
                         drop one agent login, or every login, from the store of the volume
                         that a launch here would mount, --persistent-volume's or this
                         directory's own; a running session's next request finds no login.
                         Logs the agent out where its own logout sent no request. For a
                         linked worktree that shares the main worktree's volume, run it in the
                         main worktree. See doc/login-brokering.md
      --reset-all        the same as --reset, for every workspace

      --egress-effective [--] [<command> [args...]]
                         print the ruleset the accompanying --egress=<profile>
                         resolves to for this workspace, with the source of
                         each line; the command and --egress-preset select
                         the presets without launching anything
      --egress-check=<host> [--] [<command> [args...]]
                         print the host's rule decision and DNS result using the proxy's
                         resolver; with HTTPS_PROXY, also check the upstream proxy's tunnel.
                         Starts a temporary proxy container.
                         Inside a session, ko-sandbox-egress-check <host>
                         checks through the running proxy
      --egress-log       print this workspace's retained proxy audit logs, the
                         run-on-host proxies' included; with extra args (-f,
                         --tail 50), run podman logs on the running session proxies instead

      --self-test [--no-bpf]
                         test the file protections on this host; --no-bpf skips
                         the BPF backend's corpus. Removes replaced self-test images
                         (ko-agent-fs/doc/testing.md)

      --help             this text

    Environment variables:
      HTTPS_PROXY / https_proxy  an upstream proxy for the session's egress,
                                 http[s]://[user:password@]host:port; the lowercase name is read
                                 when the uppercase is unset or empty. NO_PROXY is ignored
                                 (doc/egress-proxy.md)

    .ko-agent-sandbox/egress/rule in the workspace root modifies the egress ruleset: allow
    and deny lines naming URLs, applied in order over the launcher-owned defaults
    (doc/egress-proxy.md).

    .ko-agent-sandbox/file/rule modifies which workspace files a session cannot change because a
    host program reads a command or a server's address from them: read-only and writable lines
    naming files or directories at any depth, applied in order over the launcher-owned defaults
    (doc/file-rules.md).


### `--build`

1. Builds the sandbox and egress-proxy images from the jar; no worktree is needed.
1. On macOS and Windows, compiles the BPF backend from bundled source against the podman
   machine's kernel, and installs it inside the podman machine.

    1. Run `--build` again after `podman machine os upgrade` on macOS or `wsl --update` on
       Windows. A `bpf` launch refuses a backend built under another kernel, and a backend from
       another launcher build.

1. Compiles the FUSE backend, `ko-agent-fs-fuse`, and the policy's resolver, `ko-agent-fs`,
   from bundled source. Installs them in `~/.local/share/ko-agent-sandbox/`: inside the podman
   machine on macOS and Windows, and in your home on native Linux.

1. Use `--update` to install new agent releases.

    1. `--update` rebuilds without cache, while `--build` may reuse cached versions.
    1. Agents cannot update themselves inside the sandbox.

1. For FUSE backend failures, see [troubleshooting.md](ko-agent-fs/fuse/doc/troubleshooting.md).
1. `--build`, `--update` and `--self-test` all end by removing the container images they
   superseded, never a pulled image.


### Options file

Put the options you give every launch in the options file, one per line, spelled as on the
command line:

    --egress-preset=anthropic,openai
    --egress-login claude:email=me@example.com
    --memory=8g
    --clipboard=paste
    --env GH_TOKEN          # forwards the host's value, read at each launch

1. The file is `$XDG_CONFIG_HOME/ko-agent-sandbox/options`, by default
   `~/.config/ko-agent-sandbox/options`; on Windows, `%APPDATA%\ko-agent-sandbox\options`. An
   absent file supplies nothing.
1. Every launch prints each option the file supplies, with the file's path:
   `--memory=8g (from ~/.config/ko-agent-sandbox/options)`. For an option that has a line of its
   own, such as `run-on-host:` or `egress:`, that line shows the path instead.
1. An option on the command line replaces the file's for that launch.

    1. `--workspace` replaces the parts it states: `--workspace=read-only` keeps the file's
       `fuse`.
    1. `--env`, `--egress-cred` and `--egress-preset-cred` replace the file's entry of the same
       name, `--egress-login` the file's entry for the same login, and `--cache-overlay` the file's
       entry of the same kind; `--claude-plugin-dir` loads a directory only once when both
       spell it alike, and `--egress-preset` adds its names to the file's.
    1. An empty value returns an option to its default: `--memory=`, `--run-on-host=`. An option
       with fixed values refuses an empty one, so write its default: `--clipboard=off`,
       `--nesting=none`.
    1. The empty value of `--env`, `--egress-cred`, `--egress-preset-cred`, `--egress-login`,
       `--cache-overlay`, `--claude-plugin-dir` or `--egress-preset` drops the file's entries of
       that option; later ones on the command line still add entries.

1. `--no-options-file`, before the command, skips the file for one launch or action.
1. `--accept-any-login` adds an `--egress-login` line to the file when you confirm a login
   ([Login](#login)). Such a launch reads only the options that `--help` lists under
   `--accept-any-login`. It ignores the file's other options, and refuses them on the command line.
1. The following actions also read the file, to match what a launch would do; the other actions
   read none.

    1. `--reset` reads `--persistent-volume` and leaves that shared volume in place.
    1. `--reset-login` reads `--persistent-volume`, and drops the login from that volume's store.
    1. `--egress-effective` reads `--egress`, `--egress-preset`, `--egress-cred`,
       `--egress-preset-cred`, `--egress-login` and `--proxy-image`, and prints the ruleset a launch
       would enforce.
    1. `--egress-check` reads the same options except `--egress-cred`, `--egress-preset-cred` and
       `--egress-login`, because it sends no credential and brokers no login.
1. Forward a secret as `--env <name>`, with the value in the launcher's environment. A value in the
   file, as `--env <name>=<value>` or `--env <name>=${SECRET}`, ends up in podman's arguments
   and in the create command that podman records for the container.

The file's format:

- `#` outside double quotes starts a comment, even inside a word. The parser removes the whitespace
  around the line, the name and the value.
- A value in double quotes keeps its whitespace and `#`, and supports the escapes `\"`, `\\` and
  `\$`. Outside quotes every backslash is literal, so a Windows path needs no quotes.
- `${NAME}` in a value, quoted or not, expands to the launcher's environment variable `NAME`. An
  unset variable fails the launch, and so does a `$` that starts no `${`.
- The launch fails, naming the file and the line, on invalid UTF-8 or syntax, a command, `--`, a
  management action, `--no-options-file` or an unknown option.
- The launch also fails on a file inside the workspace: a repository must not choose what
  its own launch allows.


## Development

1. The launcher is the sbt project at the repository root.
2. The egress proxy is its own sbt project under `ko-agent-egress-proxy/app`.
3. The BPF backend is in `ko-agent-fs/bpf`, beside the Cargo workspace under `ko-agent-fs` that
   holds the workspace policy and the FUSE backend.

Run the commands below from the repository root.

### Build environment

1. Java 25 and [sbt](https://www.scala-sbt.org)

    1. [Install Coursier](https://get-coursier.io/docs/cli-installation), then

        1. macOS / Linux / bash on Windows

               eval $(cs java --jvm temurin:25 --env)

        1. Windows PowerShell

               $env:JAVA_HOME = cs java-home --jvm temurin:25
               $env:PATH = "$env:JAVA_HOME\bin;$env:PATH"

        1. Windows Command Prompt

               for /f "delims=" %i in ('cs java-home --jvm temurin:25') do set "JAVA_HOME=%i"
               set "PATH=%JAVA_HOME%\bin;%PATH%"


### Build the launcher and images

    sbt dist && java -jar dist/ko-agent-sandbox.jar --build

1. If sbt fails, `sbt shutdownall` and try again, especially on Windows.
1. `sbt dist` assembles one self-contained jar: a single file is the whole install.
1. On Windows, PowerShell 7 or later is recommended. Windows PowerShell 5.1 does not support `&&`.

### Tests

[doc/development.md](doc/development.md#tests) gives the test commands and the hosts we run them on.


## Uninstall

1. Remove every workspace's state and logs:

       java -jar "<worktree>/dist/ko-agent-sandbox.jar" --reset-all

    1. Volumes you named with `--persistent-volume` are not removed.

1. Remove the images that `--build` built:

       podman image rm -f $(podman images -q --filter 'reference=ko-agent-*')
       podman image rm -f $(podman images -q --filter 'reference=debian-temurin')
       podman image rm -f $(podman images -q --filter 'reference=debian-coursier')
       podman image rm -f $(podman images -q --filter 'reference=debian-graalvm')

    1. The pulled base images are not removed, since other images may use them: `debian`, `rust`
       and `distroless/base-debian13`.

1. Remove the BPF and FUSE backends:
    1. macOS and Windows:

           podman machine ssh rm -r .local/share/ko-agent-sandbox
           podman machine restart

    1. Linux:

           rm -r ~/.local/share/ko-agent-sandbox

1. Remove the launcher's state, caches and options file on the host:
    1. macOS and Linux:

           rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/ko-agent-sandbox" \
               "${XDG_CACHE_HOME:-$HOME/.cache}/ko-agent-sandbox" \
               "${XDG_CONFIG_HOME:-$HOME/.config}/ko-agent-sandbox"

    1. Windows, in PowerShell:

           Remove-Item -Recurse -Force -ErrorAction Ignore "$env:LOCALAPPDATA\ko-agent-sandbox"
           Remove-Item -Recurse -Force -ErrorAction Ignore "$env:APPDATA\ko-agent-sandbox"
