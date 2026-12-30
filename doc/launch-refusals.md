# Launch refusals

This page lists every condition that stops a session launch, so that the refusals stay consistent
and one without a next step or a recorded reason stands out. A change that adds or rewords a
refusal updates its entry. Each entry quotes the messages it covers and says what to do. An entry
for a refusal that enforces a decision also cites the document or code that records the decision;
a failure of the host or of a step has no reason beyond its message.

- A quote holds the message up to where the message's own remedy begins. `<name>` marks a value
  that the launcher fills in, and `…` marks left-out text.
- Each message starts with `error: `, which the quotes leave out.
- A refusal after the run's resources exist tries to remove them: its containers and networks, its
  copies of the mounted files, and the FUSE backend's mount unless another session uses it. The
  run's log directory stays for inspection
  ([egress-proxy.md](egress-proxy.md#audit-what-has-been-allowed-or-denied)).
  - A container or network that a failed removal leaves stays visible to podman, and `--reset`
    removes it. Read the logs first: `--reset` also deletes them, ends the workspace's live
    sessions and can remove its volume ([README.md](../README.md#reference), `--reset`).
- A message that already names its fix is listed with that fix, so that a reader finds it here by
  its text.
- A message that offers the FUSE backend spells the whole `--workspace` option, the socket setting
  included: the option replaces the command line's `--workspace`, and a part it left out would come
  from the options file. For a live session it also states the Git setting, which the quotes leave
  out.
- The FUSE backend's mount refusals and the workspace policy's
  `<program>: refusing to serve "<path>"` refusals (`<program>` is `ko-agent-fs` or
  `ko-agent-fs-fuse`) are in
  [troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start).

## The command line and the options file

- A malformed option: correct the option. Each message names the option and its accepted form,
  `--help` lists the options, and [README.md](../README.md#reference) describes each.
  - `--workspace=<value>; the parts are these, separated by commas, at most one of each kind:`,
    followed by these lines:
    - `  mode            read-only, live (default)`
    - `  backend         bpf (default), fuse`
    - `  socket setting  unix-socket, no-unix-socket (default)`
    - `  Git setting     git-write, no-git-write (default)`
  - `--egress=<value>; the value is one of deny-all, deny-unless-selected or deny-unless-allowed
    (default)`
  - `--clipboard=<value>; the value is one of off (default), paste or bidirectional`
  - `--nesting=<value>; the value is one of none (default), user-namespace or same-uid`
  - `--session-start=<value>; the value is one of pause (default) or immediate`
  - `--audio=<value>; the values are off (default), or mic separated by commas`
  - `--run-on-host=<program>; each program is one of sbt, mill, gradle or mvn`
  - `--cache-overlay=<value>; the value is <kind>[:<directory>], where the kind is coursier`
  - `--egress-preset=<value>; the value is preset names separated by commas`
  - `--env <name>; a variable name is a letter or _, then letters, digits and _`
  - `<option> is given twice`
  - `--audio=<value> names a device twice`
  - `--run-on-host=<value> names a program twice`
  - `--workspace=<value>; an earlier --workspace already states <parts>`
  - `--no-options-file=<value>; --no-options-file takes no value`
  - `--accept-any-login=<value>; --accept-any-login takes no value`
  - `<option> needs a value; spell it <form>`
  - `<option> needs a value, and the text after it starts with --`
  - `unknown option <option>`
- `the launcher does not read <variable>; <option>=<value> replaces it`: unset the variable and pass
  the option it names
  ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- A Unix-socket setting under the FUSE backend, in one source or in the options file and the
  command line merged: select the BPF backend, or drop the Unix-socket setting from `--workspace`
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md), "The hooks", `file_receive`).
  - `--workspace=<value>; unix-socket needs the BPF backend, because the FUSE backend cannot allow
    Unix sockets in the workspace`
  - `the options file's --workspace=<value> and the command line's --workspace=<value> merge to
    <value>; unix-socket needs the BPF backend, because the FUSE backend cannot allow Unix sockets
    in the workspace`
- `--workspace=<value>; git-write needs the live mode, because a read-only session writes nothing in
  the workspace`: select the live mode, or drop `git-write`.
- `--accept-any-login reads no <option> option; drop it`: launch with the options that `--help`
  lists under `--accept-any-login` (`login-brokering-internals.md`, "Brokered agent logins").
- `--accept-any-login asks whether the session's login is yours, and this launch has no terminal to
  ask on`: launch from a terminal.
- `--accept-any-login has no login to accept: …`: give the agent as the command, or its provider
  with `--egress-preset`, and drop a workspace `deny` line for the provider's login hosts; for a
  login with an allowed account, log in without `--accept-any-login`.
- `<file>:<line>: <reason>` for the options file: fix that line as the message says
  ([options-file.md](options-file.md)).
- `the launcher's options file <file> is inside the workspace root <root> …`: point
  `XDG_CONFIG_HOME`, or `APPDATA` on Windows, outside the workspace, or pass `--no-options-file`
  ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- `cannot read the options file <file>: <exception>`: make the file readable by your user, move a
  directory at that path away, or fix what the exception reports; or skip the file with
  `--no-options-file`.
- An unset or relative `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `HOME`, `APPDATA` or `LOCALAPPDATA`:
  set that variable to an absolute directory (`LauncherState.userRootOf`).
  - `<variable> is not set`
  - `<variable> is not a valid path: '<value>'`
  - `<variable> is '<value>', which is not an absolute path …`
- `<variable>: cannot inspect <path>: <exception>` or
  `<variable>: cannot resolve <path> to a real path: <exception>`: fix the path the message names,
  or set the variable it names to another absolute directory
  (`LauncherState.canonicalUnderUserRoot`).

## Credentials and forwarded variables

- `--egress-cred=<binding>; <reason>` for the binding's form, a reserved `KO_AGENT_SANDBOX_*` name,
  a name bound twice, an unset variable or a value the grammar refuses: correct the binding
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `<n> --egress-cred and --egress-preset-cred options; a launch takes at most 256`: bind fewer
  values ([egress-proxy.md](egress-proxy.md#where-the-value-goes)).
- `--egress-cred=<binding>; <host> is an opaque tunnel, where nothing can be substituted`: bind to
  an inspected host, or forward the value with `--env`
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--egress-cred=<binding>; no proxy of this launch allows <host>`: add the allow line that the
  message names to the rule file it names; under `--egress=deny-unless-selected` or `deny-all`,
  which ignore the workspace's allow lines, the message names the other ways
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--egress-cred=<binding>; Windows children always get SystemRoot` or `…; the launcher finds host
  programs through PATH`: export the value under another name; the message gives the reason.
- `--env <name> and --egress-cred=<binding>`: forward or bind the variable, not both
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--env <name>; the launcher sets KO_AGENT_SANDBOX_* itself, and a forward would replace it`:
  forward another name ([README.md](../README.md#reference), `--env`).
- `--env PATH; the host's PATH names host directories`: give the session's value as
  `--env PATH=<value>`; the message gives the reason.
- `--env <name>; the variable is not set on the host, so there is nothing to forward`: set it, or
  give `--env <name>=<value>`.
- A refusal of `--env-aws-cred`: follow the message
  ([cloud-credentials.md](cloud-credentials.md#aws)).
  - `<option> and --env-aws-cred; --env-aws-cred forwards <name> itself`
  - `--env-aws-cred names no profile and AWS_PROFILE is not set on the host`
  - `<option>; aws is not on the host's PATH`
  - `<option>; aws configure export-credentials --profile <profile> failed:`
  - `<option>; aws configure export-credentials --profile <profile> printed no
    AWS_CREDENTIAL_EXPIRATION, so the launcher cannot tell when the credentials end …`
  - `<option>; aws configure export-credentials --profile <profile> printed no <name>`
  - `<option>; the credentials of profile <profile> expired at <time>`

## Host features that an option selects

- A missing or stale seccomp profile for `--nesting=none`: run `--build` or `--update`
  ([SECURITY.md](../SECURITY.md), "The default's seccomp profile").
  - `the seccomp profile for --nesting=none is not built: <file>`
  - `the seccomp profile for --nesting=none, <file>, <reason>`
  - `cannot read the seccomp profile for --nesting=none: <exception>`: make the file readable, or
    delete it and run `--build` or `--update`.
  - `cannot inspect the seccomp profile for --nesting=none: <exception>`: for an
    `AccessDeniedException`, make the directories above it searchable by your user; otherwise fix
    what the exception reports.
  - `the seccomp profile's directory, <directory>, is not a directory`: remove what is in its
    place, then run `--build` or `--update`.
  - `the seccomp profile for --nesting=none, <file>, is not a regular file`: remove what is in its
    place, then run `--build` or `--update`.
- The BPF backend where its first version does not run: launch with
  `--workspace=<mode>,fuse,no-unix-socket` instead, as the message shows
  ([SECURITY.md](../SECURITY.md), "The BPF backend";
  [TODO.md](TODO.md#the-bpf-backends-later-versions)).
  - `--workspace=<value> runs only on the podman machines of macOS and Windows …`
  - `--workspace=<value> needs --nesting=none; under --nesting=<mode> the session can mount and
    create user namespaces, which the BPF backend does not check yet …`
- `--run-on-host is available on macOS only`: run those programs in the container
  ([run-on-host-internals.md](run-on-host-internals.md#why-only-macos)).
- `--audio=mic needs a recorder on this host`: install the package that the message names
  ([mic.md](mic.md#the-launch)).
- `--audio=mic could not start its relay on this host:`: point `TMPDIR` at a writable directory
  whose filesystem allows FIFOs, as the message says ([mic.md](mic.md#the-launch)).
- `--audio=mic cannot run <recorder>: its path holds a control character`: move the recorder to a
  path without one, ahead on `PATH`. The relay splits the recorder's command at a control character
  (`MicRelay.WordSeparator`).
- `--clipboard=<mode> needs powershell.exe on PATH`: put Windows PowerShell's directory back on
  `PATH` ([SECURITY.md](../SECURITY.md#clipboard)).
- `--clipboard=<mode> needs xclip or wl-clipboard installed on this host`: install one of them
  ([SECURITY.md](../SECURITY.md#clipboard)).
- `<option> needs ps on PATH; the reaper ends the relay's processes with it` or
  `` <option> needs a ps answering `ps -A -o pid=,ppid=`, which <ps> did not ``: put the system's
  `ps` on `PATH`; the first message gives the reason.

## The workspace root and the launcher's state

- `cannot resolve the current directory to a real path`: `cd` into an existing directory that your
  user can read.
- `<variable> must name an absolute directory …` or `<variable> is not a valid path …`, followed
  by a line about which directories are safe to mount: set `HOME`, or `USERPROFILE` on Windows, to
  your home directory
  ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `refusing to mount <root>`, followed by the reason: launch from a project directory, as the
  reason says ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- ``the launcher's state root <path> holds a `:`, which podman reads as a --volume field separator
  in the binds of the files there``: point `XDG_STATE_HOME` at a path without one
  (`LauncherState.unbindableStateRootReason`).
- `the launcher's state root <path> overlaps the workspace root <root> …`: point
  `XDG_STATE_HOME`, or `LOCALAPPDATA` on Windows, outside the workspace
  ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- `--persistent-volume=<name> has the launcher's generated volume-name pattern, and --reset-all
  removes every volume matching it`: choose a name outside the pattern that the message shows
  (`LauncherState.sharedVolumeNameRefusal`).
- `cannot mount <path>, <role> …`, where the path holds a colon: move the workspace root, the main
  worktree or the state root, as the message says. Podman reads a colon in a `--volume` value as a
  field separator (`SandboxWorkspace.mountPathOf`).
- `cannot map <path>, <role>, into the podman machine …`: move it to a fixed drive, as the
  message says ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `--workspace=read-only cannot mount <root> on this SELinux-enforcing host …`: launch with
  `--workspace=live,fuse`, or relabel the workspace as the message shows
  ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `refusing to mount <root> at <path>`, because the image holds that path: move the workspace root
  as the message says ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad
  workspace").
- `the sandbox image gave no answer about <path>`: rebuild the image with `--build`, or drop
  `--image`, and report the answer if it stays (`AgentSandboxLauncher.mountPathRefusal`).

## `.ko-agent-sandbox` and its rule files

- `<path> must not be a symlink …`, for `.ko-agent-sandbox` or an entry in it: replace the symlink
  with the directory or file it names
  ([design.md](design.md#no-following-symlinks-at-sandbox-setup)).
- An entry of `.ko-agent-sandbox` that this launcher does not read: fix the layout or the spelling
  as the message says, or update the launcher (`SandboxWorkspace.readBoundaryRuleFiles`).
  - `<path> must be a directory`
  - `<path> is a file …`
  - `<path> is not a directory …`
  - `<path> contains <names>, which this launcher does not read …`
  - `<path> is not a rule file …`
  - `<path> is not a regular file …`
- `<file> is not UTF-8 text`: save the file as UTF-8.
- `cannot read <file>: <exception>`, for a rule file: for an `AccessDeniedException`, make the file
  readable, and its directory searchable, by your user; otherwise fix what the exception reports.
- `<path> was listed, then missing when inspected`, for an entry of a rule directory: launch
  again once nothing changes the directory during the launch.
- `cannot list <directory>: <exception>`, for a boundary configuration directory: make the
  directory readable and searchable by your user.
- `cannot inspect <path>: <exception>`, for an entry of the boundary configuration: for an
  `AccessDeniedException`, make the directories above it searchable by your user; otherwise fix
  what the exception reports.
- `.ko-agent-sandbox/file/rule: <line>: <reason>`: correct the line
  ([file-rules.md](file-rules.md#the-rule-file)).
- `this workspace's egress rules are not valid`, followed by the proxy's refusal: correct the line
  it names ([egress-proxy.md](egress-proxy.md#the-rule-file)).
- `--egress-preset is not valid`, followed by the proxy's refusal: correct the preset it names
  ([egress-proxy.md](egress-proxy.md#choosing-an-egress-profile)).
- `the egress proxy's dry run of the ruleset failed`, followed by podman's error: fix that error,
  as the message says.
- `--egress-preset selects no host under --egress=deny-all`: drop the preset; the message gives
  the reason.
- `<agent> has no fixed model provider`: name the session's presets with `--egress-preset`
  ([egress-proxy.md](egress-proxy.md#choosing-an-egress-profile)).
- `<paths>: not configuration this launcher reads (a typo, or a newer launcher's file)`, under
  `.ko-agent-sandbox/run-on-host/`, or `<file>: <reason>`, for a program's
  `.ko-agent-sandbox/run-on-host/<program>/egress/rule`: fix it as the message says
  ([run-on-host.md](run-on-host.md#configuration)).

## Claude Code plugins and cache overlays

- `--claude-plugin-dir=<dir>; <reason>`: fix the plugin directory as the reason says
  ([claude-code.md](agent/claude-code.md#plugins-and-mods)).
- `--claude-plugin-dir: no plugin can be shown to lie outside the run-on-host caches: <reason>` or
  `--cache-overlay: no cache can be shown to lie outside the run-on-host caches: <reason>`: make the
  cache tree readable, or repair or remove the cache link, as the reason says
  (`AgentSandboxLauncher.hostCommandWrites`).
- `--cache-overlay=<value>; <reason>`: name a cache directory the reason allows, or on macOS use
  `--run-on-host=sbt` ([SECURITY.md](../SECURITY.md#cache-overlay)).
- `` --cache-overlay needs podman's storage roots, and `podman info` failed ``: fix the error under
  it ([SECURITY.md](../SECURITY.md#cache-overlay)).
- `` --cache-overlay needs podman's storage roots, which this launcher cannot read from
  `podman info --format '{{json .Store}}'`: <reason> ``: launch without `--cache-overlay`, and
  report the answer ([SECURITY.md](../SECURITY.md#cache-overlay)).

## Podman, the images and the backends

- `podman is not installed or not on PATH …`, or `<podman> does not run` followed by the probe's
  error: install podman ([README.md](../README.md#prerequisites);
  [design.md](design.md#no-repository-controlled-host-executable-resolution)).
- `` podman is not usable: `podman info` failed ``,
  `` podman is not usable: `podman info` failed after `podman machine start` succeeded `` or
  `podman is not usable, and podman machine start did not make it usable`, followed by podman's
  errors: fix what they report, running rootless podman as your user
  ([README.md](../README.md#prerequisites)).
- `podman <version> cannot mount part of a volume, which the persistent volume's layout needs from
  podman 5.4.0` or ``the launcher cannot read podman's version from `podman --version`, so it
  cannot tell whether podman mounts part of a volume``: upgrade podman, as the message says
  ([design.md](design.md#the-persistent-volumes-store)).
- `podman machine could not be started: the default machine does not exist`: create it with
  `podman machine init`; the launcher runs only in podman's default machine
  ([README.md](../README.md#prerequisites)).
- `podman runs rootful …` or `podman did not say whether it runs rootless: <error> …`: use
  rootless podman as the message says ([SECURITY.md](../SECURITY.md#defended)).
- `the podman machine has no <controller> cgroup controller, so podman cannot apply the session's
  memory and PID limits`: on WSL, recreate the machine or apply the setting, as the message says;
  elsewhere, report it with the output of `podman info`
  ([evidence.md](../ko-agent-fs/bpf/doc/evidence.md#environment-evidence)).
- An image or a binary that is missing or not this launcher's build: run `--build`. For an image
  that `--image` or `--proxy-image` names, the message gives that image's own next step instead,
  such as pulling it or dropping the option. A line under another refusal that says the same of the
  BPF backend or of ko-agent-fs needs `--build` too.
  - `sandbox image not found: <image>`
  - `egress proxy image not found: <image> …`
  - `could not read the CA bundle out of <image>`
  - `container image <image> was not built from the sources this launcher bundles …`
  - `the installed ko-agent-fs-fuse is not this launcher's build`
  - `ko-agent-fs printed no resolved file rules, so the installed one is not this launcher's`
  - `ko-agent-fs printed a file rule line this launcher cannot read: <line> …`
  - `the proxy image's --print-ruleset has no 'egress profile' line …`
  - `the proxy image's --print-ruleset names no preset under the <profile> profile …`
  - `the proxy image's --print-ruleset has no 'ruleset summary:' line with both host counts …`
  - `the proxy image's --print-ruleset has no 'reachable logins: ' line …`
  - `the proxy image's --print-ruleset has no 'logins with a token exchange: ' line …`
  - `the egress proxy reported no transport line before listening, so its image is not this
    launcher's build`
  - `the egress proxy image does not settle the persistent volume's layout, so it is not this
    launcher's build`
  - `the egress proxy reported no placeholder for --egress-preset-cred=<name>@<preset>, so its
    image is not this launcher's build`
- `the launcher jar has no bundled build-context entry '<name>'`: rebuild the launcher with
  `sbt dist`, as the message says.
- `preparing the image's JDK at <path> failed: …`: fix what the error under it reports. Where it
  names the image's files, fix the `--image`, which must ship `ko-sandbox-jdk-use-proxy`, or run
  `--build` for the default image (`JdkTrust.scala`).
- `the image's <file> is empty`: for an `--image`, ship the JDK's trust files in it; for the
  default image, run `--build`.
- `podman cp of the prepared <file> out of <image> succeeded, but left no file at <path>`: launch
  again, and report it if it recurs.
- `could not run the container of <image> that prepares its JDK`, `could not copy the prepared
  <file> out of <image>` or `reading the CA bundle out of <image> failed`, followed by podman's or
  the read's error: fix that error, as the message says.
- `cannot determine the FUSE backend daemon's home directory`: fix the error printed under it;
  when no error is printed, launch again, and report it if it recurs.
- A failed step of the FUSE backend: follow the remedy of a
  `<program>: refusing to serve "<path>"` refusal under it; for any other error, follow
  [troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start),
  which the message points to.
  - `preparing the FUSE backend's mountpoint with ko-agent-fs <where> failed:`
  - `the FUSE backend's mount with ko-agent-fs <where> failed:`
  - `resolving the file rules with ko-agent-fs <where> failed:`
- `this workspace's concurrent sessions (<names>) run without git-write, and sessions under the FUSE
  backend share one mount`, or the same `with git-write`: launch once they end, or with the setting
  that the message names ([file-rules.md](file-rules.md#one-mount-per-workspace)).
- `cannot search <directory> for Git repositories: <exception>`: make the directory readable and
  searchable by your user, as with `chmod u+rx <directory>`. A session can change that mode to hide
  a repository from the launch.
- `git could not read the configuration that names the hook directories of:`, followed by each
  repository and the reason, which is git's or the launcher's: fix it, or launch again where the
  configuration changed meanwhile. The repositories are those in, below and above
  the workspace. The launch protects the hooks that git on the host runs
  ([SECURITY.md](../SECURITY.md), "The host's git executing what the sandbox wrote").
- `git could not name the configuration files that it reads: <git's message>`: fix what git reports,
  such as a broken `~/.gitconfig`.
- `cannot spell the path of the repository <path> below the workspace root`: rename the directory on
  the host. Its name holds bytes that are not UTF-8 text.
- `--workspace=<value> cannot run on this podman machine:`, followed by the failed requirements:
  fix the requirements the lines name, or launch with
  `--workspace=<mode>,fuse,no-unix-socket` ([bpf-lsm-cgroup.md](bpf-lsm-cgroup.md#launches)).
- `the BPF backend's launch failed at its <step> step; nothing is bound writable`: follow the next
  step after the lines it shows, or launch with `--workspace=<mode>,fuse,no-unix-socket` as the
  message shows (`KoAgentBpf.launchFailure`).
  - A `ko-agent-fs: refusing to serve "<path>"` line comes from the workspace policy's guard, which
    the FUSE backend applies too: follow the remedy that ends the message
    ([troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start)).
  - A `refused reason=<reason>` or `verify ok=0 reason=<reason>` line comes from the controller or
    the read-back; the sentence after it names the cause, such as a mount inside the workspace
    ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md#lifecycle), steps 2 and 3).
  - A line about a bound of the policy's records: follow the remedy that ends the line; no remedy
    removes a gitdir (`ko-agent-fs/policy/src/bpf_records.rs`).
    - `the resolved file rules hold <n> lines, and the BPF backend holds at most <max> …`
    - `the file rules reach more than <max> places in the workspace through symlinks, and the BPF
      backend holds at most <max> …`
    - `the file rule line <line> has <n> components and the BPF backend holds at most <max> …`
    - `the file rule line <line> has the component <name> of <n> bytes and the BPF backend holds
      at most <max> …`
    - `the workspace holds <n> guarded objects, and the BPF backend records at most <max> …`
    - `the guarded object <path> has a path of <n> bytes and the BPF backend records at most <max>`
  - `the proof fixture found a mismatch or did not run`: the attached policy judged an operation
    wrongly, or the proof did not run; report the lines
    ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md#lifecycle), step 3).
- A live session that this launch cannot run beside: end that session, or launch with the option
  the message names
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md), "The hooks", `file_receive`).
  - `<session> is a live session of an earlier launcher, which ran the FUSE backend and recorded
    no labels, so this launch cannot tell whether that session shares this workspace's volume or
    tree`
  - `<session> runs under --workspace=<value>, and its recorded path <path> no longer names the
    directory it was launched on, so this launch cannot tell whether that session shares this
    workspace's tree`
  - `<session> runs under --workspace=<value> and shares this workspace's volume or tree; a
    session under --workspace=<value> beside it would apply another policy to the shared files`
- The persistent volume's layout
  ([design.md](design.md#the-persistent-volumes-store)):
  - `<containers> uses the persistent volume <volume> without the label of the volume's layout, as a
    container of an older launcher does. It can mount the volume's root, where the egress proxy's
    store lies`: end that session, or remove the container, as the message says.
  - `the persistent volume <volume> needs a change by hand: <reason>`, where the reason names
    entries of the volume, such as a root entry that a session of a launcher from before the
    layout wrote after the move: make the change in the shell on the volume that the message
    gives.
    - `home is missing`: make the directory `home`, empty or with your copy of the agents' state.
    - `home is not a directory`: rename it, make the directory `home`, and move the renamed entry
      into it.
    - `store is not a directory`: move it into `home`; the next launch creates `store`.
    - `ko-agent-sandbox-volume.json is missing`, on a volume that a launch has settled: make the
      file with the line that the message gives.
    - `ko-agent-sandbox-volume.json is not a regular file`: do what the message says.
      - On a volume that a launch has settled, whose root has mode `0555`, replace the entry with a
        file of the line that the message gives.
      - On a volume from before the layout, rename it; the next launch moves it into `home`.
  - `the persistent volume <volume>: ko-agent-sandbox-volume.json names a layout that this launcher
    does not know`: update the launcher; a newer launcher settled the volume.
  - `could not settle the layout of the persistent volume <volume>`, followed by podman's error and,
    when podman answered 255, a line about the container's 60s bound. If the launch waited that
    long before the refusal, end the sessions that use the volume, then launch again: a session of a
    launcher from before the layout can have made a hard link to the layout's lock, through which a
    session can hold that lock (`PersistentVolume.LayoutTimeoutSeconds`). Otherwise, fix what
    podman's error reports.
- `could not initialize the sandbox container: <podman's error>; the container has not started`: fix
  what podman's error reports, then launch again.
  - `podman init` makes every mount, so a mount that fails under either backend fails here.
  - If the error does not say what to fix, launch with `--workspace=<mode>,fuse,no-unix-socket` as
    the message shows: the BPF backend's policy can also refuse a step of `podman init`.
- `<reason>; the container has not started`, where the reason says that the container's cgroup is
  wrong, unread or unreported: launch with `--workspace=<mode>,fuse,no-unix-socket` meanwhile, as
  the message shows
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md#lifecycle), step 4).
- `the egress proxy stopped before the sandbox started; podman volume rm --force of the
  persistent volume is one cause`: launch again, and report it if it recurs.
- `could not determine the egress proxy's address on <network>`: launch again, and report it if it
  recurs.
- `the egress proxy exited during startup` or `the egress proxy exited after reporting ready`: fix
  what the proxy's lines under it report, then launch again; report the lines if they name no
  cause you can fix, such as when the proxy wrote nothing.
- `the egress proxy did not report ready within 80s` or
  `the egress proxy container did not start within 30s`: launch again, and report it if it
  recurs. The readiness bound includes 50s for another proxy's refresh of a login on the volume,
  which the proxy's read of the logins waits for.
- `the launcher cannot tell whether the egress proxy is ready, because <log> could not be read
  (<exception>)` or `..., because <log> is missing`: keep the log in place and readable by your
  user, then launch again.
- `could not start the egress proxy container`: fix the error under it.
- `podman did not answer about the egress proxy`: launch again once `podman ps` answers within
  seconds.
- `the podman machine finds nothing at <path>, which this launch mounts`: the workspace or its
  gitdir vanished on the host; restore it, then launch again.
- `the podman machine could not inspect <path>, which this launch mounts` or
  `the podman machine could not inspect <path>, which <session> mounts, so this launch cannot tell
  whether that session shares this workspace's tree`, followed by `stat`'s error: fix what the error
  names, then launch again.
- `--audio=mic found no recorder that records on this host:`,
  `--audio=mic's probe did not finish on this host:` or
  `the launcher received no result from --audio=mic's probe on this host:`: follow the steps the
  message lists ([mic.md](mic.md#the-launch)).
- `could not spawn the proxy reaper, which serves <option>` or
  `could not spawn the command runner, which serves --run-on-host`: launch again, or without the
  option the message names.
- `the BPF backend's probe did not run in the podman machine:`: fix the error under it, which comes
  from the machine, or launch with `--workspace=<mode>,fuse,no-unix-socket` as the message
  shows.
- `could not create this run's inspection CA`: report it; the CA is made in memory.
- `could not issue this run's inspection certificate`: fix the error printed with it, such as a
  full disk, or report it.
- `the FUSE backend did not mount the workspace; daemon log:`: read the daemon's log under it, and
  report it if it names no cause you can fix
  ([troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#state-and-log-locations)).
- A message about an answer the launcher did not expect, such as
  `the podman machine gave no identity for <path>` or `the launch script printed no resolved
  file rules`: launch again, and report it with the output if it recurs; it points at a launcher
  defect or at binaries of another build.
- Any other message that starts with `could not …`, or says that podman or the podman machine did
  not answer or did not report something, and is followed by a failed step's own error: fix what
  that error reports and launch again.
  - `<step>; the step printed no error`: launch again, and report the message if it recurs.

## The container's own checks

The image's entrypoint checks the container's confinement before the session's command starts, and
exits 1 on a mismatch (`container/ko-agent-sandbox/ko-sandbox-entrypoint`; SECURITY.md describes
the checks).

- `this session's container runs with Seccomp <n>, NoNewPrivs <n>, CapEff <mask>;`, followed by
  what the sandbox needs: for Seccomp, remove `seccomp_profile = "unconfined"` from
  `containers.conf` where podman runs; for NoNewPrivs or CapEff, report a bug with
  `podman --version`.
- `this session's container can create a user namespace, which --nesting=none refuses`: report a
  bug with `podman --version`; the launcher's seccomp profile is not in force.
