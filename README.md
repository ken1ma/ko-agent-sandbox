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
1. cannot change anything in a `.git`, so you commit on the host
    1. except with `--workspace=git-write`, which lets `git commit` work. Files that can hold
       arbitrary commands, such as hooks and rebase instructions, stay read-only, so `git rebase`
       fails

The containers run rootless, and the programs run as the `nonroot` user.

    ┌─ macOS / Linux / Windows ─────────────────────────────────────────────────┐
    │                                                                           │
    │  ┌─ sandbox launcher ──────────────────────────────────────────────────┐  │
    │  │  manages the containers, volumes, and networks                      │  │
    │  └─────────────────────────────────────────────────────────────────────┘  │
    │                                                                           │
    │  ┌─ workspace ───────────────────┐     ┌─ named volume (per workspace) ┐  │
    │  │  files shared between host    │  ┌──┤  agents' config, and          │  │
    │  │  and sandbox                  │  │  │  placeholders for the tokens  │  │
    │  │                               │  │  │  below; kept across sessions; │  │
    │  │                               │  │  │  ~/.claude ~/.codex ~/.gemini │  │
    │  │                               │  │  │  ... point into it            │  │
    │  │                               │  │  │                               │  │
    │  │                               │  │  ├─ only the proxy mounts this ──┤  │
    │  │                               │  │  │  real auth tokens             │  │
    │  └────┬──────────────────────────┘  │  └───────────────────────────┬───┘  │
    │       │ mounted at the same path    │ at                           │      │
    │       │ (WSL's path on Windows)     │ ~/persistent-volume          │      │
    │       │ writable by default         │ writable                     │      │
    │       │                      ┌──────┘                              │      │
    │       │                      │                                     │      │
    │  ┏━━━━┷━ sandbox container ━━┷━━━┓     ┌─ egress proxy container ──┴───┐  │
    │  ┃  runs claude/codex/agy/...    ┃     │  https only,                  │  │
    │  ┃  capabilities dropped,        ┃     │  TLS-inspects by default,     │  │
    │  ┃  read-only rootfs,            ┠────>│  replaces placeholders with   ├──┼─> Internet
    │  ┃  ephemeral $HOME and /tmp     ┃     │  the real tokens              │  │
    │  ┃  reaches only the proxy,      ┃     └─────┬─────────────────────────┘  │
    │  ┃  no outbound DNS              ┃           │                            │
    │  ┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛           │                            │
    │                                            ┌─┴─ proxy log (audit) ─────┐  │
    │                                            │  every allow and refusal; │  │
    │                                            │  outlives the run         │  │
    │                                            └───────────────────────────┘  │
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

Go to a trusted directory, such as `~/my-project`, which becomes the workspace. Log in to the agent
once there, for `claude`, `codex` and `opencode` ([Login](#login)):

    java -jar "<worktree>/dist/ko-agent-sandbox.jar" --accept-any-login claude auth login

Start the agent:

    java -jar "<worktree>/dist/ko-agent-sandbox.jar" claude

`opencode` also needs `--egress-preset=<names>` ([Common options](#common-options)).

### Running `<command>`

1. The current directory is the workspace root; the sandbox mounts it at the same path.

    1. The launcher refuses your home directory as the workspace: that workspace would expose the
       credentials in directories such as `.aws` and `.ssh` ([SECURITY.md](SECURITY.md#defended)).

1. To change a session option such as `--egress=`, quit, then relaunch with the new options and
   the agent's resume arguments:

        java -jar "<worktree>/dist/ko-agent-sandbox.jar" --egress=deny-unless-selected claude --continue

    1. The resume arguments are `claude --continue`, `codex resume --last`, `agy --continue`,
       `kiro-cli chat --resume`, `copilot --continue` or `opencode --continue`.

1. Use Ctrl-C to quit.
1. Read your agent's guide for its login, permission prompts and known limits:
   [`claude`](doc/agent/claude-code.md), [`codex`](doc/agent/codex.md), [`agy`](doc/agent/agy.md),
   [`kiro-cli`](doc/agent/kiro-cli.md), [`copilot`](doc/agent/copilot.md) or
   [`opencode`](doc/agent/opencode.md).

#### Login

Claude Code, Codex and OpenCode's "Sign in with ChatGPT" log in only to an account that the launch
allows. Allow each account once:

1. Launch with:

    1. [Claude Code](doc/agent/claude-code.md): `--accept-any-login claude auth login`
        1. With a Console account: `--accept-any-login claude auth login --console`
    1. [Codex](doc/agent/codex.md):
        1. On the ChatGPT website, turn on "Settings" → "Security and login" → "Enable device code
           authorization for Codex".
        1. Then launch with `--accept-any-login codex login --device-auth`.
    1. [OpenCode](doc/agent/opencode.md):
       `--accept-any-login --egress-preset=openai opencode auth login openai`
        1. Choose "Sign in with ChatGPT", then paste back the `127.0.0.1` address that the browser
           cannot open.

1. Log in. The command ends once it has logged in.
1. The launcher shows the account that logged in. Make sure it is yours, and answer `y`, which adds
   the account to your [options file](#options-file).
1. Launch without `--accept-any-login` from then on, also when you log in from another workspace:
   the options file already allows the account.

To use another account in some workspaces, add an `--egress-login` line for it to the options file,
which can allow several accounts for one login, then log in there. Remove the line of an account
that you no longer use
([doc/login-brokering.md](doc/login-brokering.md#allowing-your-account)).

The egress proxy does not broker the other agents' logins, so do not use `--accept-any-login` for
them. Log in once per workspace, in an ordinary launch:

| agent | arguments |
| --- | --- |
| [`agy`](doc/agent/agy.md) | `agy login --no-browser` |
| [`kiro-cli`](doc/agent/kiro-cli.md) | `kiro-cli login --use-device-flow` |
| [`copilot`](doc/agent/copilot.md) | `copilot login --device-code` |

#### Git linked worktrees

1. The launch asks whether to share the main worktree's agent state.
1. The session also mounts the main worktree's gitdir, read-only, so that `git` works there
   ([SECURITY.md](SECURITY.md#defended), "The host's git executing what the sandbox wrote").
   When the worktree's `.git` file points to `C:/...`, as `git worktree add` writes it on Windows,
   the launcher overrides `.git` within the container with a file that points to the same gitdir at
   its `/mnt/<drive>/...` path.

#### Cloud credentials

To use AWS, log in on the host and launch with `--env-aws-cred[=<profile>]`. For the endpoints to
allow, and for other clouds, see [doc/cloud-credentials.md](doc/cloud-credentials.md).


### Common options

Insert these launcher options before the agent command, such as `claude`:

1. Use `--egress-preset=<names>` to reach model providers other than the agent's own: `anthropic`,
   `openai`, `google`, `aws` or `github`, separated by commas. For example, for `claude` with
   `codex` as its `/ko-review` reviewer:

       java -jar "<worktree>/dist/ko-agent-sandbox.jar" --egress-preset=openai claude

1. Use `--egress=deny-unless-selected` to limit network access to the selected presets, dropping
   the read-only sites.
1. On macOS, use `--run-on-host=sbt,mill,gradle,mvn`, selecting the programs the agent needs,
   to build without consuming the podman machine's memory, and at host speed.

1. Use `--workspace=read-only` to make the workspace read-only inside the sandbox.


### Options file

Put the options you give every launch in `$XDG_CONFIG_HOME/ko-agent-sandbox/options`, by default
`~/.config/ko-agent-sandbox/options`, or in `%APPDATA%\ko-agent-sandbox\options` on Windows, one per
line:

    --egress-preset=anthropic,openai
    --egress-login claude:email=me@example.com
    --memory=8g
    --clipboard=paste
    --env GH_TOKEN          # forwards the host's value, read at each launch

An option on the command line replaces the file's for that launch.
[doc/options-file.md](doc/options-file.md) gives the exceptions and the file's format.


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

To use an upstream proxy, set `HTTPS_PROXY` in the launcher's environment
([doc/egress-proxy.md](doc/egress-proxy.md#through-an-upstream-proxy)).


### Project instructions

[doc/project-instructions.md](doc/project-instructions.md) explains how to give every agent a
project's instructions, hold agents to a line width, and find the links that a rename broke.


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
                         edit the shared workspace files; every .git,
                         .ko-agent-sandbox and what the file rules protect are
                         read-only at any depth (SECURITY.md)
      --workspace=git-write|no-git-write
                         git-write lets the session write the Git state that
                         commits need (refs, objects, the index, HEAD and the
                         like), but not config, hooks or the other Git entries,
                         nor anything in a submodule's Git directory.
                         With git-write, a session can make git on your host
                         run its commands, also after the session ends. Use it
                         only if you trust what runs in the session.
                         no-git-write (default) allows no change: the agent
                         reads the repository, and you commit on the host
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
                         user-namespace allows both, under podman's default profile, but
                         mounting a fresh /proc, as bwrap --proc does, still fails;
                         same-uid also allows rootless containers with one uid (stock postgres
                         and nginx fail), host networking and session-only storage, but
                         unmasks /proc, disables SELinux labeling and adds SYS_CHROOT for the
                         whole session (SECURITY.md)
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
                         volume as its agent state, logins included, and --reset leaves it
                         alone. Name a volume that only the launcher uses: its first launch
                         moves what the volume holds into a home directory beside the egress
                         proxy's store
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
                         email= and user= each allow one account; repeat the option to allow
                         several. The volume keeps only the latest login. <email> is the
                         address that you log in with, letter case included; <id> is the user
                         ID that the banner shows, and opencode does not accept user=.
                         no-broker stops the brokering: a login writes real tokens that every
                         session on the volume can read, and an agent logged in under
                         brokering must log in again. The proxy then refuses other credentials
                         at the login's API hosts only if a preset credential or another
                         brokered login uses them.
                         Refused when the session's rules make one of a brokered login's hosts
                         a tunnel. Repeatable, but no-broker excludes the login's other
                         settings; the logins are claude, codex and opencode. See
                         doc/login-brokering.md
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
                         it from loading. See doc/agent/claude-code.md "Plugins
                         and mods"

    Options file, $XDG_CONFIG_HOME/ko-agent-sandbox/options, by default
    ~/.config/ko-agent-sandbox/options (%APPDATA%\ko-agent-sandbox\options on Windows): one
    session or Claude Code option per line, spelled as above; # starts a comment, "..." quotes a
    value, ${NAME} expands a variable of the launcher's environment. Every launch prints each
    option it supplies. A command-line option replaces the file's; --workspace replaces the parts
    it states, --env, --egress-cred and --egress-preset-cred the file's entry of the same name,
    --egress-login the file's entries for the same login, and --egress-preset adds its names to the
    file's. A few actions also read some of the file's options, to match what a launch would do;
    doc/options-file.md lists them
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

1. For FUSE backend failures, and for a refused file named `HEAD` under either backend, see
   [troubleshooting.md](ko-agent-fs/fuse/doc/troubleshooting.md).
1. `--build`, `--update` and `--self-test` all end by removing the container images they
   superseded, never a pulled image.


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

To remove the sandbox from the host, follow [doc/uninstall.md](doc/uninstall.md).
