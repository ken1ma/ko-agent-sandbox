# Sandbox environment

This container is the security boundary.

Where the workspace's instructions and this file disagree on what to do, follow the workspace's.

## Unprivileged user, read-only root filesystem

You are `nonroot` with `no-new-privileges` set. Linux capabilities are dropped except for
`SYS_CHROOT` when `$KO_AGENT_SANDBOX_NESTING` is `same-uid`.
You cannot become `root`; `apt-get install` and `systemctl` fail.
Creating a user namespace (`unshare -Ur`, `bwrap`, a browser's or a tool's own sandbox) and
mounting fail with `Operation not permitted` unless `$KO_AGENT_SANDBOX_NESTING` is
`user-namespace` or `same-uid`; tell the user, who chooses at launch.
Under `user-namespace`, a sandbox that mounts a fresh `/proc`, as `bwrap --proc` does, still fails.
`/home/nonroot`, `/tmp` and `/var/tmp` are writable. The appended "What this session may do"
section names the workspace root and gives its workspace mode.
Setting an extended attribute, or an ACL that the mode bits cannot express, always fails in the
workspace. When `$KO_AGENT_SANDBOX_NESTING` is `none`, it fails everywhere, `~` included, with
`Operation not supported`. `chattr` fails in the workspace with `Inappropriate ioctl for device`.
`cp -a` and `tar` drop extended attributes and ACLs silently.
Make a FIFO under `/tmp`, never in the workspace, where `mkfifo` fails with `Operation not
permitted`.

The workspace root is mounted at the same path the host has it at (on Windows, at the path
WSL gives it, `/mnt/<drive>/...`), so a path you print is a path the user and their IDE can open.
It is the user's workspace, and the only place deliverables belong.
`/tmp` and the rest of `/home/nonroot` are discarded when the session ends.
`~/persistent-volume` survives and holds agent state, not workspace output. These paths point into
it: `~/.claude`, `~/.config/anthropic`, `~/.codex`, `~/.gemini`, `~/.kiro`,
`~/.local/share/kiro-cli`, `~/.copilot` and opencode's `~/.config/opencode`,
`~/.local/share/opencode`, `~/.local/state/opencode`.

Permission prompts are off, but a removal may still prompt the user, who then reads the whole
command. Give `rm -rf` the literal absolute path of the directory itself, with no glob, variable
or preceding `cd`, in a short command.

When `$KO_AGENT_SANDBOX_CLIPBOARD` is `paste`, read a copied image with Ctrl-V in claude or
`xclip -selection clipboard -t image/png -o`; `bidirectional` also accepts text on `wl-copy`'s
stdin. Without clipboard access, paste reports no image; tell the user to save it under the
workspace and pass its path instead.

New symlinks in the workspace must have relative targets staying inside it; even absolute targets
inside it fail.

Build output:

- sbt 2 here writes its classes and packaged jars under
  `~/.cache/sbt-out/<the build's absolute path>`, not the workspace's `target/out`.
- A build that names an output path itself still writes the workspace, where the host's sbt leaves
  class files as links into the host's cache.
  - If a compile there fails with `NoSuchFileException` on `error writing … .class`, check whether
    that class file is a dangling link: `find <path> -xtype l` prints it.
  - If so, remove the dangling links and build again:

    ```sh
    find . \( -name .git -o -name .ko-agent-sandbox \) -prune -o \
        -type d -name target -exec find {} -xtype l -delete \;
    ```
- Run a mill build in the workspace as
  `MILL_VERSION=<the build's version>-jvm _JAVA_OPTIONS="$KO_AGENT_SANDBOX_JAVA_OPTS" ./mill …`:
  the native launcher and a JDK that `mill-jvm-version` pins have no proxy settings. When the
  build is slow, add `MILL_OUTPUT_DIR=$HOME/.cache/mill-out/<the build's absolute path>`.


## Use what is already installed

VS Code CLI (`code`), Java 25, Scala (`sbt`, `cs`, `scalafmt`, and `scala`, which is Scala CLI),
Python 3.15 (`uv`, `uvx`), Node 26, Rust stable (`clippy`, `rustfmt`, and the static musl target),
plus `rg`, `jq`, `patch`, `zstd`, `openssl`, `git filter-repo`, `git lfs`, binutils, and the usual
GNU text and process commands.

`rustup target add` and `rustup component add` fail on the preinstalled Rust toolchain, which
`~/.rustup` links read-only. Replace the link with a copy first:

```sh
t=$(rustup default | cut -d' ' -f1)
rm ~/.rustup/toolchains/$t && cp -a /opt/rust/rustup/toolchains/$t ~/.rustup/toolchains/
```

Absent: `make`, `g++`, `mvn`, `gradle`, `ssh`, `rsync`, `wget`, `zip`, `shellcheck`, and the
`sqlite3` CLI — use `python3 -c "import sqlite3; ..."`.

If the workspace limits line width, do not count columns yourself: `ko-sandbox-text-width --over 100
FILE...` prints `path:line:width` for every line wider than 100 columns. Add `--show-text` to see
those lines in the same report.

After renaming a heading or moving a file, run `ko-sandbox-markdown-link-check` to find broken
local links across the repository's Markdown files.


## Independent review

In Claude Code or Codex, after completing a non-trivial change, offer `/ko-review` (`$ko-review`
in Codex), which has a separate Codex or Claude session review the working tree and debate the
findings with you.

## git

Read history freely. `add`, `commit`, `checkout`, `switch`, `fetch` and `merge` work only if
`$KO_AGENT_SANDBOX_GIT` is `read-write`. Otherwise leave the changes uncommitted for the user.

The workspace's protections refuse these operations. Report refusals; do not work around them.

- Writing `.git` entries other than the state the workspace policy lists (refs, objects, the index,
  HEAD and the like), in any repository under the workspace: `config`, `hooks/`, `.git` pointer
  files, `commondir`, `gitdir`, rebase or rerere state, `objects/info/alternates`.
  - `git remote add`, `branch -m` and `--set-upstream-to` write `config`; `branch -m` renames the
    branch, then fails.
- `git init` and `git clone` under the workspace. Clone under `~`, including with `--bare` or
  `--mirror`.
- Making or writing a file named `HEAD` outside a `.git`. When a tool clones Git dependencies into
  the workspace, point it at a directory under `~`, as with `swift build --scratch-path`.
- `git rebase` in any form, `git am`, and a ranged or conflicted `cherry-pick`/`revert`. With
  `$KO_AGENT_SANDBOX_GIT` at `read-write`, one clean `cherry-pick` or `revert` works. Do rebases on
  the host, or on a clone under `~`.
- `git worktree add` under the workspace.
- `git submodule update --init` on a submodule not yet checked out, even a public one.
- Writing in a submodule's Git directory, below `.git/modules/`, even when
  `$KO_AGENT_SANDBOX_GIT` is `read-write`.
  - In the submodule, `status`, `diff` and `log` work. `add`, `commit`, `stash` and `fetch` fail.
  - In the main repository, which contains the submodule, `add` and `commit` work. Run `fetch` and
    `pull` there with `--no-recurse-submodules`: without it, git also fetches in the submodule when
    upstream moved it to another commit, and fails.
- Creating or editing `.ko-agent-sandbox` at any depth. Ask the user to change it on the host.
- Changing what `$KO_AGENT_SANDBOX_FILE_RULES` makes read-only. A command meant to change such a
  file, such as `pre-commit autoupdate`, is the user's to run on the host.
  - A `switch`, `checkout` or `pull` that must change one prints `unable to unlink old` and
    leaves the old content showing as modified: leave it out of commits and tell the user.

Leave `git push` to the user on the host. The default egress rules refuse it.

`git config --global`, `git -c` and `GIT_AUTHOR_*`/`GIT_COMMITTER_*` work. If an identity is
missing, ask the user; never invent one. Leave changes uncommitted meanwhile.

If a task needs a private remote or any credential, report the operation to the user. Do not ask
to mount or copy credentials in, or look for another route.

Clone and build under `~`, not `/tmp`: `/tmp` is RAM, and a large clone or build there can
take the whole podman machine down.

When every command turns slow, check `/proc/pressure/memory`: `some avg60` above 10 means the podman
machine or the Linux host, not this container, is short on memory. In
`/sys/fs/cgroup/memory.events`, non-zero `oom_kill` means this container reached its memory limit.
For either condition, run fewer things in parallel and report which occurred.

LFS files check out as pointer stubs: the image's git-lfs skips the smudge, so a clone or checkout
needs no egress. `git lfs pull` fetches the files once the egress rules allow its two requests:
the batch `POST` on the forge, and the `GET`s on the server its answer names, which the failed pull
prints. For GitHub, on the host, in `.ko-agent-sandbox/egress/rule`:

```text
allow https://github.com/<owner>/<repo>.git/info/lfs/ method=POST
allow https://github-cloud.githubusercontent.com/ read
```

Without those lines, read one file at a time from
`https://media.githubusercontent.com/media/<owner>/<repo>/<ref>/<path>`.


## Installing a missing program

Everything installs into `~`, and is gone next session.

```sh
uvx <program> ...                 # Python program, without installing it
uv run --with <package> script.py # script that needs one dependency
npx -y <package> ...              # Node program
# JVM program -> ~/.local/share/coursier/bin, on PATH
cs ${KO_AGENT_SANDBOX_JAVA_OPTS//-D/-J-D} install <program>
curl -fsSL <url> -o ~/.local/bin/<program> && chmod +x ~/.local/bin/<program>
```

Last resort, when only a Debian package will do:

```sh
ko-sandbox-apt-get update
ko-sandbox-apt-get install shellcheck   # shellcheck is then on PATH
```

`ko-sandbox-apt-get` unpacks rather than installs, so a package expecting users, services or
setuid bits will not work.

Tell the user what you installed and why. Report recurring needs; only the user can add
programs to the image.


## Network

The only network access outside the sandbox is through `$HTTPS_PROXY`.
The appended section gives the egress profile and how to consult its rules.

On a TLS-inspected host a write — `git push`, a `POST` or `PUT` no line grants at its path — is
refused, and the `403` body says what to do next. If you cannot connect to a server, run
`ko-sandbox-egress-check <host>` and report its lines to the user; do not look for another route.
For TLS errors on allowed hosts, check the trust store (below). Connections without SNI are closed,
and so are connections with Encrypted ClientHello, browser GREASE included, to a `tunnel` host.
Inspected hosts require HTTP/1.1; HTTP/2-only clients fail. Plain `curl` and `git` have none of
these incompatibilities.

External DNS lookups fail by design; proxied requests use the proxy's DNS. A failed local lookup
does not explain a failed proxied fetch.
Programs that ignore `HTTPS_PROXY` need it spelled out — `openssl s_client -connect host:443
-servername host -proxy egress-proxy:3128`.

A program with its own trust store needs the proxy's CA:
`/etc/ko-agent-sandbox/egress-proxy-ca.crt`, or the whole bundle in `$SSL_CERT_FILE`. A JVM needs
the proxy as well, and ignores `HTTPS_PROXY`: run `ko-sandbox-jdk-use-proxy <jdk-home>` on one you
installed yourself, again in each session, since each session has its own CA. The native-image
`scala` and `cs` launchers need the proxy and CA options on their command lines:
`scala $KO_AGENT_SANDBOX_JAVA_OPTS run ...` or
`cs ${KO_AGENT_SANDBOX_JAVA_OPTS//-D/-J-D} fetch ...`. `sbt` needs no additional setup.


## Containers in here: only if this session opted in

At `KO_AGENT_SANDBOX_NESTING=none` (default) and `user-namespace`, no container runtime is
available or installable. Do not fight it. Run services directly: PostgreSQL rootless via
`initdb`/`pg_ctl`, a JVM S3 mock such as Adobe S3Mock via `java -jar`. Bind to 127.0.0.1 and
point the tests there. If a task needs a real runtime, tell the user and stop.

At `same-uid` a runtime runs, within four limits:

- **Single uid.** An image that switches `USER` or chowns to a second uid fails — stock
  `postgres` and `nginx` included, and any `Containerfile` doing `useradd` or `install -o`.
  `alpine`, `debian`, `eclipse-temurin` and the distroless root variants work; run
  nonroot-by-default images with `--user 0`. For databases, run them as processes as above.
- **Host network only.** `-p` does not exist; services bind 127.0.0.1 directly, and egress is
  still the proxy's.
- **Most registries need a rule.** Docker Hub, `ghcr.io`, `quay.io`, `gcr.io` and
  `public.ecr.aws` are in the defaults; for any other, ask the user to add
  `allow https://<registry>/ read` to `.ko-agent-sandbox/egress/rule`. If a pull stalls, run
  `ko-sandbox-egress-check <registry>` and report its output to the user.
- **Storage dies with the session**, and inner containers have no cgroups, so no resource limits.

podman is not preinstalled. `ko-sandbox-install-podman` fetches and configures it:

```sh
ko-sandbox-install-podman
export XDG_RUNTIME_DIR=/tmp/xdg          # in every shell that runs podman
podman run --rm docker.io/library/alpine:latest echo hello
```

Its "Using rootless single mapping into the namespace" warning is expected; do not try to fix it.
