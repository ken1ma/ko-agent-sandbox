# Launch refusals

This page lists every condition that stops a session launch, so that the refusals stay consistent
and one without a next step or a recorded reason stands out. A change that adds or rewords a
refusal updates its entry. Each entry quotes the start of the message, says what to do, and cites
the document or code that records why the launcher refuses.

- Each message starts with `error:`. A refusal after the run's resources exist also removes them.
- A message that already names its fix is listed with that fix, so that this page finds it by its
  text.
- The FUSE backend's mount refusals and the workspace policy's `refusing to serve` refusals are in
  [troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start).

## The command line and the options file

- A malformed option names the option and its accepted form: `the values are …`, `is given
  twice`, `the launch options are spelled …`, `unknown option`. Correct the option; `--help` lists
  the options, and [README.md](../README.md#reference) describes each.
- `the launcher does not read <VAR>; <--option>=<values> replaces it`: unset the variable and pass
  the option it names ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- `--workspace=…; unix-socket needs the BPF backend`, also when the options file and the command
  line merge to it: drop `unix-socket` or select `bpf`
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md), "The hooks", `file_receive`).
- `<file>:<line>: …` for the options file: fix that line as the message says
  ([README.md](../README.md#options-file)).
- `the launcher's options file <f> is inside the workspace root`: point `XDG_CONFIG_HOME`, or
  `APPDATA` on Windows, outside the workspace, or pass `--no-options-file`
  ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- `cannot read the options file <f>`: make the file readable by your user.
- `<VAR> is not set`, `is not a valid path` or `is not an absolute path`, naming
  `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, `HOME`, `APPDATA` or `LOCALAPPDATA`: set that variable to an
  absolute directory (`LauncherState.userRootOf`).

## Credentials and forwarded variables

- `--egress-cred=…; <reason>` for the binding's form, a reserved `KO_AGENT_SANDBOX_*` name, a name
  bound twice, an unset variable or a value the grammar refuses: correct the binding
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `<n> --egress-cred options; a launch takes at most 256`: bind fewer values
  ([egress-proxy.md](egress-proxy.md#where-the-value-goes)).
- `--egress-cred=…; <host> is an opaque tunnel`: bind to an inspected host, or forward the value
  with `--env` ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--egress-cred=…; no proxy of this launch allows <host>`: add the `allow` line that the message
  names to the rule file it names ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--egress-cred=SystemRoot@...`: export the value under another name; Windows gives every child
  `SystemRoot` (the message).
- `--env=<n> and --egress-cred=<n>@...`: forward or bind the variable, not both
  ([egress-proxy.md](egress-proxy.md#brokered-credentials)).
- `--env=<n>; the launcher sets KO_AGENT_SANDBOX_* itself`: forward another name
  ([README.md](../README.md#reference), `--env`).
- `--env=PATH; the host's PATH names host directories`: give the session's value as
  `--env=PATH=<value>` (the message).
- `--env=<n>; the variable is not set on the host`: set it, or give `--env=<n>=<value>`.
- `<option> and --env-aws-cred; the option forwards <n> itself`, and every other
  `--env-aws-cred` refusal: follow the message
  ([cloud-credentials.md](cloud-credentials.md#aws)).

## Host features that an option selects

- `the seccomp profile for --nesting=none is not built` or is from an earlier build: run `--build`
  or `--update` ([SECURITY.md](../SECURITY.md), "The default's seccomp profile").
- `--workspace=…bpf runs on the podman machines of macOS and Windows alone`, or `needs
  --nesting=none`: launch with `fuse` instead, as the message shows
  ([SECURITY.md](../SECURITY.md), "The BPF backend";
  [TODO.md](TODO.md#the-bpf-backends-later-versions)).
- `--run-on-host is available on macOS only`: run those programs in the container
  ([run-on-host-internals.md](run-on-host-internals.md#why-only-macos)).
- `--audio=mic needs a recorder on this host`: install the package that the message names
  ([mic.md](mic.md#the-launch)).
- `--audio=mic cannot run <recorder>: its path holds a control character`: link the recorder from a
  path without one, ahead on `PATH`. The relay splits the recorder's command at a control character
  (`MicRelay.WordSeparator`).
- `--clipboard=<mode> needs powershell.exe on PATH`: put Windows PowerShell's directory back on
  `PATH` ([SECURITY.md](../SECURITY.md#clipboard)).
- `--clipboard=<mode> needs xclip or wl-clipboard installed on this host`: install one of them
  ([SECURITY.md](../SECURITY.md#clipboard)).
- `<option> needs ps on PATH`, or `needs a ps answering ps -A -o pid=,ppid=`: put the system's
  `ps` on `PATH`. The reaper ends the relay's processes with it (the message).

## The workspace root and the launcher's state

- `cannot resolve the current directory to a real path`: `cd` into an existing directory that your
  user can read.
- `<VAR> must name an absolute directory … Cannot determine which directories are safe to mount`:
  set `HOME`, or `USERPROFILE` on Windows, to your home directory
  ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `refusing to mount <root>`, followed by the reason: launch from a project directory, as the
  reason says ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `the launcher's state root <s> holds a :`: point `XDG_STATE_HOME` at a path without one
  (`LauncherState.unbindableStateRootReason`).
- `the launcher's state root <s> overlaps the workspace root`: point `XDG_STATE_HOME`, or
  `LOCALAPPDATA` on Windows, outside the workspace
  ([design.md](design.md#host-resources-are-granted-by-launch-options-not-variables)).
- `--persistent-volume=<n> has the launcher's generated volume-name pattern`: choose a name outside
  the pattern, which `--reset-all` removes (`LauncherState.sharedVolumeNameRefusal`).
- `cannot mount <path>`, about a `:` in the path: launch from a path without one. Podman reads a
  `:` in a `--volume` value as a field separator (`SandboxWorkspace.mountPathOf`).
- `cannot map <path> into the podman machine`: launch from a directory on a fixed drive
  ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `--workspace=read-only cannot mount <root> on this SELinux-enforcing host`: launch `live,fuse`,
  or relabel the workspace as the message shows
  ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad workspace").
- `refusing to mount <root> at <path>`, because the image holds that path: move the workspace root
  as the message says ([SECURITY.md](../SECURITY.md), "Accidentally exposing an over-broad
  workspace").
- `the sandbox image gave no answer about <path>`: rebuild the image with `--build`, and report the
  answer if it stays (`AgentSandboxLauncher.mountPathRefusal`).

## `.ko-agent-sandbox` and its rule files

- `<path> must not be a symlink`, for `.ko-agent-sandbox` or an entry in it: replace the symlink
  with the directory or file it names
  ([design.md](design.md#no-following-symlinks-at-sandbox-setup)).
- `<dir> must be a directory`, `contains <names>, which this launcher does not read`, `is not a
  rule file` or `is not a regular file`: fix the layout or the spelling as the message says, or
  update the launcher (`SandboxWorkspace.readBoundaryRuleFiles`).
- `.ko-agent-sandbox/file/rule: <line>: …`: correct the line
  ([file-rules.md](file-rules.md#the-rule-file)).
- `this workspace's egress rules are not valid`, followed by the proxy's refusal: correct the line
  it names ([egress-proxy.md](egress-proxy.md#the-rule-file)).
- `--egress-preset is not valid`, followed by the proxy's refusal: correct the preset it names
  ([egress-proxy.md](egress-proxy.md#choosing-an-egress-profile)).
- `--egress-preset selects no host under --egress=deny-all`: drop the preset (the message).
- `<agent> has no fixed model provider`: name the session's presets with `--egress-preset`
  ([egress-proxy.md](egress-proxy.md#choosing-an-egress-profile)).
- A refusal of `.ko-agent-sandbox/run-on-host/` or of a program's rule line: fix it as the message
  says ([run-on-host.md](run-on-host.md#configuration)).

## Claude Code plugins and cache overlays

- `--claude-plugin-dir=<dir>; <reason>`: fix the plugin directory as the reason says
  ([agent-settings.md](agent-settings.md#claude-code-plugins-and-mods)).
- `--claude-plugin-dir: no plugin can be shown to lie outside the run-on-host caches`, or the same
  for `--cache-overlay`: make the cache tree readable, or repair or remove the cache link, as the
  reason says (`AgentSandboxLauncher.hostCommandWrites`).
- `--cache-overlay=…; <reason>`: name a cache directory the reason allows, or on macOS use
  `--run-on-host=sbt` ([SECURITY.md](../SECURITY.md#cache-overlay)).
- `--cache-overlay needs podman's storage roots, which podman info did not give`: fix the error
  that `podman info` prints ([SECURITY.md](../SECURITY.md#cache-overlay)).

## Podman, the images and the backends

- `podman is not installed or not on PATH`, `<podman> does not run`, `podman is not usable` or
  `podman machine could not be started`: install podman, run it rootless as your user, or run
  `podman machine init` ([README.md](../README.md#prerequisites);
  [design.md](design.md#no-repository-controlled-host-executable-resolution)).
- `podman runs rootful`: use rootless podman ([SECURITY.md](../SECURITY.md#defended)).
- `the podman machine has no memory or pids cgroup controller`: on WSL, recreate the machine or
  apply the setting, as the message says
  ([evidence.md](../ko-agent-fs/bpf/doc/evidence.md#environment-evidence)).
- `sandbox image not found`, `egress proxy image not found`, `could not read the CA bundle out of
  <image>`, or any message saying that an image, `ko-agent-fs`, the BPF backend or a printed format
  is not this launcher's build: run `--build`.
- `enabling user_allow_other failed`: run the script the launch printed via `podman machine ssh`
  yourself, then launch again. `user_allow_other still not set after enabling`: check the
  machine's `/etc/fuse.conf` for the line
  ([architecture.md](../ko-agent-fs/fuse/doc/architecture.md#user_allow_other-in-the-machines-etcfuseconf)).
- `cannot determine the FUSE backend daemon's home directory`: fix the error printed under it, which
  comes from the machine.
- `preparing the FUSE backend's mountpoint … failed`: read the error under it;
  [troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start) has
  what to do about a mountpoint that is not empty.
- `--workspace=…bpf cannot run on this podman machine`, followed by the failed requirements: fix
  the requirements the lines name, or launch with `fuse`
  ([bpf-lsm-cgroup.md](bpf-lsm-cgroup.md#launches)).
- `the BPF backend's launch failed at its <step> step`: read the lines after it. A `refusing to
  serve` line is the workspace policy's guard
  ([troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#the-launch-refuses-to-start)).
  `the proof fixture found a mismatch` means the attached policy judged an operation wrongly:
  launch with `fuse` as the message shows, and report the lines
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md#lifecycle), step 3).
- `<c> runs under --workspace=…` or `is a live session of an earlier launcher`: end that session,
  or launch with its backend and socket setting
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md), "The hooks", `file_receive`).
- `<reason>; the container has not started`: launch with `fuse` meanwhile, as the message shows
  ([architecture.md](../ko-agent-fs/bpf/doc/architecture.md#lifecycle), step 4).
- `could not determine the egress proxy's address on <network>`: launch again, and report it if it
  recurs.
- `the machine finds nothing at <path>, which this launch mounts`: the workspace or its gitdir
  vanished on the host; restore it, then launch again.
- `--audio=mic found no recorder that records on this host`: follow the steps the message lists
  ([mic.md](mic.md#the-launch)).
- `could not spawn the proxy reaper` or `the command runner`: launch again, or without the option
  the message names.
- `the BPF backend's probe did not run in the podman machine`: fix the error under it, which comes
  from the machine, or launch with `fuse` as the message shows.
- `could not create this run's inspection CA` or `could not issue this run's inspection
  certificate`: fix the error printed with it, such as a full disk, or report it.
- `the FUSE backend did not mount the workspace; daemon log:`: read the daemon's log under it, and
  report it if it names no cause you can fix
  ([troubleshooting.md](../ko-agent-fs/fuse/doc/troubleshooting.md#state-and-log-locations)).
- A message about an answer the launcher did not expect, such as `the machine answered no identity
  for <path>` or `the launch script printed no resolved file rules`: launch again, and report it
  with the output if it recurs; it points at a launcher defect or at binaries of another build.
- Any other `could not …` or `did not answer` naming a podman or machine step, followed by the
  step's own error: fix what that error reports and launch again.
