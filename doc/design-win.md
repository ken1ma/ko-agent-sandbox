# Design decisions on Windows

This document records the standing decisions that only Windows hosts motivate. `design.md`,
"Standing design decisions", says what a standing decision fixes and what reopens one.

## Standing design decisions

### Machine scripts go through `podman machine ssh`, not `wsl.exe`

A cold `podman machine ssh` takes 0.7 to 1.1s under podman's WSL provider, while
`wsl.exe -d <machine> -u <user>` runs a command in 0.15s. The launcher still runs every machine
script through `podman machine ssh` (`KoAgentFs.koAgentFsScriptCommand`). wsl.exe's commands run
outside the podman machine's login session, whose podman store and systemd user manager the scripts
use. Measured on the podman machine `podman-machine-default` (2026-11-21):

- Under wsl.exe, `XDG_RUNTIME_DIR` names WSLg's runtime directory, and
  `DBUS_SESSION_BUS_ADDRESS` is unset.
- `systemctl --user` fails with "Transport endpoint is not connected", even with
  `XDG_RUNTIME_DIR` set to the session's `/run/user/<uid>`.
- A podman started under wsl.exe, with the session's `XDG_RUNTIME_DIR`, judged the live pause
  process of the session's podman not to be one, and removed its `pause.pid`.
- A podman machine under the Hyper-V provider has no WSL distribution.

What the launcher does instead: `KoAgentFs.MachineShell` starts the connections of the BPF
backend's reconcile and of the first script in the podman machine after the start prompt ahead of
their scripts. The BPF backend's launch script then spends 0.11 to 0.23s outside its steps in the
podman machine.

### The launcher's text is ASCII

Every string in the launcher's sources is ASCII, except characters it matches or writes into a
script. `AsciiTextTest` enforces this and lists those characters. A Windows host shows any other
character wrongly wherever the text goes. Some of that text is consent or refusal text, which a
reader must be able to trust verbatim. Measured on Japanese Windows (Windows Server 2025):

- In Windows Terminal, Java writes `System.out` in the console's code page, 932: `—`, which code
  page 932 lacks, prints as `?`.
- Redirected to a file, Java writes in the system's code page (`native.encoding`, MS932), while
  podman's lines in the same file are UTF-8.
- Written as UTF-8, `→—` shows in Windows Terminal as `竊停・`.

ASCII is the same bytes in every one of these encodings. The launcher does not change text that it
passes along, such as a path with a non-ASCII name or podman's own lines.

Revisit if Windows consoles default to code page 65001 (UTF-8), or if the launcher sets the
console's code page itself (`SetConsoleOutputCP`). Every process attached to that console would
then share that code page.


### Every process the launcher starts finds Windows OpenSSH first

The launcher puts `%SystemRoot%\System32\OpenSSH` first on the PATH of every process it starts
(`HostCommands.hostProcess`). `podman machine ssh` runs the first `ssh` on PATH and tells it to
keep host keys in `NUL`, the Windows null device. Git's MSYS `ssh` writes a file named `NUL` into
its working directory instead, which is the directory the launch started in. Measured from Git
Bash on Windows 10.0.26100.32522 with podman 6.2.0 (2026-11-22):

- `which -a ssh` lists Git's `/usr/bin/ssh` before `/c/Windows/System32/OpenSSH/ssh`.
- After `--self-test`, the directory it started in held a file `NUL` with one known-hosts line for
  `[localhost]:53872`, the port `podman machine inspect --format '{{.SSHConfig.Port}}'` prints.
- With OpenSSH first, `--self-test` from Git Bash leaves no `NUL` file, and a launch from
  PowerShell starts (2026-11-23).

Every child gets that PATH, not only podman, since a script the launcher starts can start podman
itself. Where `ssh.exe` is missing from that directory, the launcher puts nothing first. A
value-less `--env PATH` is refused, since podman would fill it from that PATH
(`CommandLine.forwardedEnvironment`).

The host drivers' commands find it first too (`HostDriver.run`, `HostDriver.hostProcess`).
A `podman machine ssh` typed in Git Bash still finds Git's `ssh`, and leaves `NUL` in the current
directory.

Revisit if podman runs its `ssh` by a path of its own choosing.

### A copied PNG is stored with a bitmap, which the sandbox converts

Under `--clipboard=bidirectional`, the Windows relay stores a copied PNG as the registered `PNG`
format and, beside it, as a `CF_DIBV5` bitmap (`ClipboardRelay.copyPng`). Paint and Edge paste
nothing when only the `PNG` format is stored.

- The image's converter, `ko-sandbox-png-to-dibv5`, decodes the PNG inside the sandbox, because
  the relay decodes no sandbox-supplied bytes on the host (SECURITY.md, "Clipboard"). The relay
  sends the PNG back in through a `podman exec` and reads the bitmap from that exec.
- The relay stores a bitmap only with the one header that the relay builds itself
  (`ClipboardRelay.isStorableBitmap`). The header is the one Chromium writes, which
  `ClipboardRelay.bitmapHeader` and `copyPng` cite.
- A bitmap may take 64 MiB (`ClipboardRelay.MaxBitmapBytes`), which holds a 5120×2880 image's
  56.3 MiB. A PNG whose bitmap is larger, or whose conversion fails, is stored without a bitmap.

Measured in sessions on a Windows host, with
`xclip -selection clipboard -t image/png -i <file>` in the sandbox (2026-12-13):

- The copy exited 0 for a 2560×1440, a 3840×2160 and a 5120×2880 PNG. After each, the shim's
  `types` listed `image/png`, and `get image/png` read the PNG back unchanged.
- The copies took 3.1 to 4.2 s, 3.6 to 4.2 s and 3.5 to 5.1 s, over three or four copies each. The
  shim waits 10 s for a copy's answer.
- Paint pasted the 3840×2160 and the 5120×2880 image, and so did Edge.
- On 2026-12-14, a 2560×1440 copy took 2.2 to 3.4 s over six copies and read back unchanged, and
  Paint pasted the image.
- Under a limit of 16 MiB on a bitmap, the relay stored a 3840×2160 PNG only as the `PNG` format,
  in 2.6 to 3.0 s. Neither Paint nor Edge pasted anything from it.
  - Under that limit, copies of a 1920×1080 and a 2560×1440 PNG took 2.6 to 2.9 s and 3.0 to
    3.5 s. Paint pasted the 2560×1440 image, and so did Edge on pasteboard.co and on
    imagepaste.org.
  - In the same session, a text copy with `wl-copy` took 0.9 to 1.8 s, and `types` 1.8 s.
- No run pasted into Word, which the measuring host lacks. Chromium stores the `PNG` format first
  because Word reads `CF_DIBV5` wrongly, and `copyPng` keeps that order.

Measured in the sandbox container on x86_64 (2026-12-13), over five runs each: the converter took
35 to 72 ms for a 1920×1080 PNG and 42 to 119 ms for a 2560×1440 one, for a screenshot of text and
for noise. It took 166 to 275 ms for a 3840×2160 PNG of text, and 333 to 495 ms for a 5120×2880
one.
