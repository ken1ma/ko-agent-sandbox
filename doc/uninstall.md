# Uninstall

`<worktree>` is the directory where you ran `sbt dist`.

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
