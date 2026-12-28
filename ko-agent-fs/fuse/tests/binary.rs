//! The `ko-agent-fs-fuse` binary itself: argument handling and the startup refusal.
//!
//! The mounted suites build the filesystem in-process, which skips `main.rs` entirely. These tests
//! drive the real binary instead. Except for the three ignored mount cases, they need **no**
//! `/dev/fuse` and no privileges, because the binary decides each case *before* it mounts. So
//! unlike the mounted suites, they run everywhere, including a hardened sandbox and CI.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The binary under test: the one in `KO_AGENT_FS_BIN_DIR`, else the one Cargo built with this
/// test. `env!("CARGO_BIN_EXE_ko-agent-fs-fuse")` is an absolute path fixed at compile time, so the
/// self-test image, which runs the tests away from where they compiled, names the directory instead
/// (`container/ko-agent-self-test/Containerfile`). An empty value counts as unset, because joining
/// it would leave a bare name, which `Command` looks up on `PATH`.
fn binary() -> PathBuf {
    match std::env::var_os("KO_AGENT_FS_BIN_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => Path::new(&dir).join("ko-agent-fs-fuse"),
        None => PathBuf::from(env!("CARGO_BIN_EXE_ko-agent-fs-fuse")),
    }
}

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "ko-agent-fs-fuse-bin-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn run(source: &Path, mount: &Path) -> Output {
    Command::new(binary())
        .arg("--source")
        .arg(source)
        .arg("--mount")
        .arg(mount)
        .arg("--foreground")
        .output()
        .expect("run ko-agent-fs-fuse")
}

#[test]
fn version_reports_the_source_it_was_built_from() {
    // The launcher digests the source it bundles, passes that digest to the build, and compares it
    // with this output — so an installed binary that is not the one it would build is detected.
    let output = Command::new(binary())
        .arg("--version")
        .output()
        .expect("run ko-agent-fs-fuse");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("ko-agent-fs-fuse "),
        "unexpected version line: {stdout}"
    );
    assert!(
        stdout.contains(" source "),
        "the version carries no source id: {stdout}"
    );
}

#[test]
fn incomplete_arguments_are_refused_with_usage() {
    let output = Command::new(binary())
        .output()
        .expect("run ko-agent-fs-fuse");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("usage:"),
        "expected usage text, got: {stderr}"
    );
}

#[test]
fn a_workspace_whose_config_is_aliased_into_it_is_refused_before_mounting() {
    // The startup guard, end to end through the binary: Git configuration reachable through an
    // ordinary worktree path would be writable by the sandbox and read by the host's git, and no
    // per-operation check protects it there (`ko-agent-fs/policy/doc/git-metadata.md`, "The
    // binding rule").
    let source = scratch("aliased-source");
    let mount = scratch("aliased-mount");
    fs::create_dir_all(source.join(".git")).unwrap();
    fs::write(source.join("cfg"), b"[core]\n").unwrap();
    std::os::unix::fs::symlink("../cfg", source.join(".git/config")).unwrap();

    let output = run(&source, &mount);

    assert!(
        !output.status.success(),
        "the binary served a tree it cannot protect"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("refusing to serve") && stderr.contains("inside the workspace"),
        "the refusal did not explain itself: {stderr}"
    );
    // The remedy matters as much as the refusal: the operator has to know what to change.
    assert!(
        stderr.contains("replace a link inside .git with the file or directory it names"),
        "no remedy offered: {stderr}"
    );

    let _ = fs::remove_dir_all(&source);
    let _ = fs::remove_dir_all(&mount);
}

#[test]
#[ignore = "needs a FUSE-capable environment; run in the privileged dev rig"]
fn the_self_test_passes_where_fuse_is_available() {
    // The launcher's pre-session check, end to end: mounts a scratch tree with the real mount
    // options and proves the policy refuses before any workspace is served.
    let output = Command::new(binary())
        .arg("--self-test")
        .output()
        .expect("run ko-agent-fs-fuse");
    assert!(
        output.status.success(),
        "self-test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("self-test ok"));
}

/// Serve a one-file tree with the binary, read the file through the mount, unmount, and return the
/// daemon's log.
fn log_of_a_served_read(name: &str, trace: bool) -> String {
    let source = scratch(&format!("{name}-source"));
    let mountpoint = scratch(&format!("{name}-mnt"));
    fs::write(source.join("seed"), b"seed\n").unwrap();
    let logs = scratch(&format!("{name}-log"));
    let log = logs.join("daemon.log");

    let mut command = Command::new(binary());
    command
        .arg("--source")
        .arg(&source)
        .arg("--mount")
        .arg(&mountpoint)
        .stderr(fs::File::create(&log).unwrap());
    if trace {
        command.arg("--trace");
    }
    let mut daemon = command.spawn().expect("spawn ko-agent-fs-fuse");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fs::read_to_string(mountpoint.join("seed")).ok().as_deref() != Some("seed\n") {
        assert!(
            std::time::Instant::now() < deadline,
            "the mount never began serving"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // The kernel sends a closed file's release in the background, and an unmount drops one that the
    // daemon has not read. The caller's assertion reports a release that never comes.
    let released = |log: &str| {
        log.lines()
            .any(|line| line.starts_with("TRACE took_us=") && line.contains(" op=release "))
    };
    while trace
        && !released(&fs::read_to_string(&log).unwrap())
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    unmount(&mountpoint);
    assert!(daemon.wait().expect("reap the daemon").success());
    let served = fs::read_to_string(&log).unwrap();

    for directory in [&source, &mountpoint, &logs] {
        let _ = fs::remove_dir_all(directory);
    }
    served
}

#[test]
#[ignore = "needs a FUSE-capable environment; run in the privileged dev rig"]
fn trace_writes_a_pair_of_lines_per_request_and_nothing_without_the_flag() {
    let untraced = log_of_a_served_read("untraced", false);
    assert!(
        !untraced.contains("TRACE"),
        "traced without --trace: {untraced}"
    );

    let traced = log_of_a_served_read("traced", true);
    let lines: Vec<&str> = traced
        .lines()
        .filter(|line| line.starts_with("TRACE "))
        .collect();
    assert!(
        lines.iter().any(|line| line.starts_with("TRACE begin_us=")
            && line.ends_with(" op=lookup parent=1:\".\" name=\"seed\"")),
        "no lookup of the seed file: {traced}"
    );
    assert!(
        lines
            .first()
            .is_some_and(|line| line.starts_with("TRACE begin_us=") && line.ends_with(" op=init")),
        "the first request traced is not the initialization: {traced}"
    );
    for op in ["open", "read", "release"] {
        assert!(
            lines
                .iter()
                .any(|line| line.contains(&format!(" op={op} ino=")) && line.contains(":\"seed\"")),
            "no {op} of the seed file: {traced}"
        );
    }
    // Requests are served one at a time, so each `begin_us` line is followed by its `took_us` line.
    assert!(lines.len().is_multiple_of(2), "an unpaired line: {traced}");
    for pair in lines.chunks(2) {
        let request = |line: &str, key: &str| -> String {
            let rest = line
                .strip_prefix(&format!("TRACE {key}="))
                .unwrap_or_else(|| panic!("expected a {key} line: {line}"));
            let (micros, request) = rest.split_once(' ').expect("a request after the time");
            micros.parse::<u64>().expect("microseconds");
            request.to_string()
        };
        assert_eq!(request(pair[0], "begin_us"), request(pair[1], "took_us"));
    }
}

/// Callers unmount before they reap the daemon: killing it first would leave a dead superblock
/// that `remove_dir_all` then fails on.
fn unmount(mountpoint: &Path) {
    let unmounted = Command::new("fusermount3")
        .args(["-u"])
        .arg(mountpoint)
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !unmounted {
        let path = std::ffi::CString::new(mountpoint.as_os_str().as_encoded_bytes()).unwrap();
        unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
    }
}

#[test]
#[ignore = "needs a FUSE-capable environment; run in the privileged dev rig"]
fn the_binary_mounts_and_serves_end_to_end() {
    // This drives main.rs itself: argument parsing, the guard and the mount, with the policy
    // refusing. The trace test only reads through such a mount, the mounted suites build the
    // filesystem in-process, and the self-test uses a scratch tree the binary makes itself. This
    // test serves a tree the caller provides through a mountpoint the caller can see.
    let source = scratch("mount-smoke-source");
    let mountpoint = scratch("mount-smoke-mnt");
    fs::write(source.join("seed"), b"seed\n").unwrap();

    let mut daemon = Command::new(binary())
        .arg("--source")
        .arg(&source)
        .arg("--mount")
        .arg(&mountpoint)
        .arg("--foreground")
        .spawn()
        .expect("spawn ko-agent-fs-fuse");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while fs::read_to_string(mountpoint.join("seed")).ok().as_deref() != Some("seed\n") {
        assert!(
            std::time::Instant::now() < deadline,
            "the mount never began serving"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // The daemon serves by now, so it has dropped the capabilities it mounted with.
    let status = fs::read_to_string(format!("/proc/{}/status", daemon.id())).unwrap();
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        let line = status.lines().find(|line| line.starts_with(set)).unwrap();
        assert!(line.ends_with("\t0000000000000000"), "{line}");
    }

    fs::write(mountpoint.join("written"), b"x").unwrap();
    assert!(
        source.join("written").exists(),
        "a write did not reach the backing"
    );
    let refusal = fs::create_dir(mountpoint.join(".git")).unwrap_err();
    assert_eq!(refusal.raw_os_error(), Some(libc::EPERM));

    unmount(&mountpoint);
    // fuser's `Session::run` returns once the kernel releases the mount; reap rather than kill,
    // proving the daemon's exit path too.
    let status = daemon.wait().expect("reap the daemon");
    assert!(
        status.success(),
        "the daemon did not exit cleanly after unmount: {status}"
    );

    let _ = fs::remove_dir_all(&source);
    let _ = fs::remove_dir_all(&mountpoint);
}

#[test]
fn a_missing_backing_directory_is_refused() {
    let mount = scratch("absent-mount");
    let output = run(Path::new("/nonexistent/backing/directory"), &mount);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot") || stderr.contains("refusing"),
        "unexpected failure: {stderr}"
    );
    let _ = fs::remove_dir_all(&mount);
}
