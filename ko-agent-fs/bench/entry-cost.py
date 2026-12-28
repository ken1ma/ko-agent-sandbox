#!/usr/bin/env python3
"""The metadata cost of the FUSE backend, measured by a command rather than reconstructed by
hand (fuse/doc/TODO.md, "Performance"). It builds its own corpus, so two runs are comparable even
on different hosts. It reports microseconds per entry for the workloads behind the tables in
fuse/doc/verification-log.md, "The cost of a path walk".

Run it in a scratch workspace, once per stack, and compare the columns:

- The plain run is the control (plain-bind.sh says what it is).
- The BPF backend's run is the same command under the attach cgroup, which
  ko-agent-fs/bpf/test/podman/benchmark/Benchmark.scala drives.


    cp .../entry-cost.py <scratch-workspace>/ && cd <scratch-workspace>
    java -jar ko-agent-sandbox.jar --workspace=live,fuse python3 entry-cost.py   # the FUSE backend
    .../bench/plain-bind.sh python3 entry-cost.py

The control matters more than the absolute numbers. On the measured macOS stack the hypervisor
answers an uncached lookup from the podman machine quickly, while the FUSE backend adds a FUSE
round trip and full-path resolution. So the ratio measures the FUSE backend's cost, not the backing share's
(fuse/doc/architecture.md).

Everything is written under a temporary directory in the workspace, which is the working
directory, and removed afterwards. That is the point: /tmp is not the filesystem under test.
FILES=n changes the corpus size.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

FILES = int(os.environ.get("FILES", "1800"))


def stack() -> str:
    """Which stack, decided by two properties a bind mount does not have: the FUSE backend refuses
    a `.git` directory at any depth, and the BPF backend, which allows the directory
    (doc/bpf-lsm-cgroup.md, "Directories"), refuses a hook file inside it, judging only its name."""
    check = tempfile.mkdtemp(prefix=".entry-cost-stack-", dir=".")
    try:
        try:
            os.mkdir(os.path.join(check, ".git"))
        except PermissionError:
            return "FUSE backend"
        try:
            os.mkdir(os.path.join(check, ".git", "hooks"))
            with open(os.path.join(check, ".git", "hooks", "pre-commit"), "wb"):
                pass
        except PermissionError:
            return "BPF backend"
    finally:
        shutil.rmtree(check, ignore_errors=True)
    return "plain bind mount"


def build(root: str) -> int:
    """A tree a build program actually produces: a few hundred directories, a handful of small files
    in each. 4 KB of content, so the run measures metadata rather than bandwidth."""
    payload = b"x" * 4096
    for index in range(FILES):
        directory = os.path.join(root, "tree", str(index // 6))
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, "file-%d" % index), "wb") as handle:
            handle.write(payload)
    return sum(len(files) + len(dirs) for _, dirs, files in os.walk(os.path.join(root, "tree"))) + 1


def timed(label: str, entries: int, *command: str) -> None:
    """A failed command aborts the benchmark rather than being timed: its wall time measures nothing,
    and a number that can come from a failure is not evidence."""
    start = time.monotonic()
    done = subprocess.run(command, capture_output=True)
    if done.returncode != 0:
        sys.exit(
            "abort: %s failed: %s"
            % (" ".join(command), done.stderr.decode(errors="replace").strip()),
        )
    print("  %-32s %8dus/entry" % (label, (time.monotonic() - start) * 1e6 / entries))


def main() -> int:
    # podman's marker in every container it runs.
    if not os.path.exists("/run/.containerenv"):
        print("abort: not in a container — run this inside the sandbox, not on the host")
        return 2

    under_test = stack()
    work = tempfile.mkdtemp(prefix=".entry-cost-", dir=os.getcwd())
    try:
        print("building a %d-entry corpus ..." % FILES)
        entries = build(work)
        tree = os.path.join(work, "tree")

        print("\nstack under test: %s   (%d entries)\n" % (under_test, entries))
        timed("find (readdir only)", entries, "find", tree)
        timed("find -printf (readdir+stat)", entries, "find", tree, "-printf", "%s %p\n")
        timed("ls -lR (stat + xattr)", entries, "ls", "-lR", tree)
        timed("cp -r (create + write)", entries, "cp", "-r", tree, os.path.join(work, "copy"))
        timed("rm -rf", entries, "rm", "-rf", os.path.join(work, "copy"))
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print("\nRun this again in the other stack; the ratio between the two columns is the")
    print('cost that the backend under test adds (fuse/doc/TODO.md, "Performance").')
    return 0


if __name__ == "__main__":
    sys.exit(main())
