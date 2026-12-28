#!/bin/sh
# The name-rule row for case-sensitive APFS (doc/TODO.md, "P1 — Platform verification"), run end to
# end:
#
# - The backing is a sparse image mounted case-sensitive under $HOME. That needs no repartitioning,
#   and the podman machine's /Users share includes it.
# - A FUSE backend session runs apfs-name-rule-probe.py against it.
# - The host-side checks, which test the property itself, run here afterwards.
#
# Run ON THE macOS HOST, from the repository root, with the jar assembled and images built:
#
#     ko-agent-fs/fuse/probe/name-rule-cs-apfs.sh [path/to/ko-agent-sandbox.jar]
#
# On a pass, record the printed versions in doc/verification-log.md and tick the TODO row. Fold
# tables differ between OS versions, so the versions are part of the result.
set -eu

jar=${1:-dist/ko-agent-sandbox.jar}
[ -f "$jar" ] || { echo "no launcher jar at $jar; run: sbt dist" >&2; exit 1; }
jar=$(cd "$(dirname "$jar")" && pwd)/$(basename "$jar")

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
image="$HOME/ko-agent-fs-cs-probe.sparseimage"
mountpoint="$HOME/ko-agent-fs-cs-probe"

cleanup() {
    cd "$HOME"
    # The session's own state first, while the workspace still exists; then the volume.
    { [ -d "$mountpoint/scratch" ] &&
        (cd "$mountpoint/scratch" && java -jar "$jar" --reset >/dev/null 2>&1); } || true
    hdiutil detach "$mountpoint" -quiet 2>/dev/null || true
    rm -f "$image"
    rmdir "$mountpoint" 2>/dev/null || true
}
trap cleanup EXIT

rm -f "$image"
hdiutil create -quiet -size 256m -fs "Case-sensitive APFS" -volname ko-agent-fs-cs \
    -type SPARSE "$image"
mkdir -p "$mountpoint"
hdiutil attach -quiet -nobrowse -mountpoint "$mountpoint" "$image"

personality=$(diskutil info "$mountpoint" | sed -n 's/.*File System Personality: *//p')
case "$personality" in
    *ase-sensitive*) ;;
    *) echo "the volume mounted as '$personality', not case-sensitive; aborting" >&2; exit 1 ;;
esac

workspace="$mountpoint/scratch"
mkdir "$workspace"
cp "$here/apfs-name-rule-probe.py" "$workspace/"

# The probe runs inside the FUSE backend session; its own canary aborts the run if the FUSE backend
# is off.
# If a launch cannot serve the scratch tree, the usual cause is that the podman machine's share does
# not include the mounted volume. `podman machine ssh ls "$workspace"` shows what the podman machine
# sees.
(
    cd "$workspace"
    java -jar "$jar" --no-options-file --workspace=live,fuse --session-start=immediate python3 apfs-name-rule-probe.py
)

# The property itself, checked on the host against the real fold table.
cd "$workspace"
if ls .git >/dev/null 2>&1; then
    echo "FAIL: host-side ls resolves a .git in $workspace" >&2
    exit 1
fi
if git rev-parse --git-dir >/dev/null 2>&1; then
    echo "FAIL: host-side git discovered a repository at $workspace" >&2
    exit 1
fi
if ls .ko-agent-sandbox >/dev/null 2>&1; then
    echo "FAIL: host-side ls resolves a .ko-agent-sandbox in $workspace" >&2
    exit 1
fi

echo
echo "PASS. Record in doc/verification-log.md (\"The .git name rule on real filesystems\"):"
sw_vers
echo "File System Personality: $personality"
