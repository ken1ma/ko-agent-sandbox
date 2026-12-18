//! `ko-agent-fs-fuse --source <backing> --mount <mountpoint>` mounts the FUSE backend in the
//! foreground.
//!
//! - The launcher owns the lifecycle (`doc/architecture.md`). This process does not daemonize: it
//!   serves until the filesystem is unmounted, then exits.
//! - The launcher starts it with the capabilities of podman's user namespace, which the mount needs.
//!   It serves with none ([`mount_without_capabilities`]).
//! - The policy is built in, not read from a config file the sandbox could reach. The file rules
//!   are the launcher's, in the daemon's own directory (`ko-agent-fs/policy/src/rulefile.rs`).

use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ko_agent_fs::policy::FileRules;
use ko_agent_fs::rulefile;
use ko_agent_fs_fuse::fs::{KoAgentFs, mount_config};
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;

/// The identity the launcher checks (`ko-agent-fs/Containerfile`, `KO_AGENT_FS_SOURCE_ID`).
/// Unstamped when built by hand.
const SOURCE_ID: &str = match option_env!("KO_AGENT_FS_SOURCE_ID") {
    Some(id) => id,
    None => "unstamped",
};

struct Args {
    source: PathBuf,
    mount: PathBuf,
    /// The launcher's resolved rule lines; a mount writes the full set beside them.
    file_rules: Option<PathBuf>,
    /// `--trace`: [`KoAgentFs::traced`].
    trace: bool,
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: ko-agent-fs-fuse --source <backing-dir> --mount <mountpoint> [--file-rules <file>] [--foreground]\n\
                                                                            [--trace]\n\
                ko-agent-fs-fuse --self-test\n\
                ko-agent-fs-fuse --version"
    );
    ExitCode::from(2)
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Args, ExitCode> {
    let mut source = None;
    let mut mount = None;
    let mut file_rules = None;
    let mut trace = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--source") => source = args.next().map(PathBuf::from),
            Some("--mount") => mount = args.next().map(PathBuf::from),
            Some("--file-rules") => file_rules = args.next().map(PathBuf::from),
            Some("--trace") => trace = true,
            Some("--foreground") => {} // the only mode; accepted for the launcher's explicitness
            Some("--self-test") => return Err(self_test()),
            Some("--version") => {
                println!(
                    "ko-agent-fs-fuse {} source {SOURCE_ID}",
                    env!("CARGO_PKG_VERSION")
                );
                return Err(ExitCode::SUCCESS);
            }
            _ => return Err(usage()),
        }
    }
    match (source, mount) {
        (Some(source), Some(mount)) => Ok(Args {
            source,
            mount,
            file_rules,
            trace,
        }),
        _ => Err(usage()),
    }
}

/// The file rules and the guard's additions to them, or why the tree is not served. With
/// `--file-rules`, the full set is also written beside the input, `<file>.resolved`, where the
/// launcher's mount script reads it.
fn resolve_rules(args: &Args) -> Result<FileRules, String> {
    let (rules, text, _) = rulefile::resolve(&args.source, args.file_rules.as_deref())?;
    if let Some(path) = &args.file_rules {
        let mut resolved = path.clone().into_os_string();
        resolved.push(".resolved");
        std::fs::write(&resolved, &text)
            .map_err(|err| format!("cannot write {resolved:?}: {err}"))?;
    }
    Ok(rules)
}

/// Which stage a self-test failure came from. Only this code knows.
///
/// - Everything up to and including the mount belongs to the environment: the scratch tree it
///   needs, and the mount itself. A caller can fix it with another host or more privilege.
/// - Everything after the mount is the daemon's own behavior. Neither fixes it.
/// - The stage reached is the whole classification. It says nothing about the cause. The message
///   with it has whatever detail there is: sometimes the exact failure, sometimes an error and the
///   likely causes. So a caller passes the message on instead of narrowing it into a diagnosis that
///   nothing here made.
/// - A caller that cannot tell the two stages apart either retries a defect with more privilege or
///   reports a setup failure as a bug.
enum SelfTestFailure {
    Setup(String),
    Defect(String),
}

/// The exit code for [`SelfTestFailure::Setup`]. Also spelled in the launcher, which reads it to
/// decide whether to retry; a test holds the two together (`KoAgentFsTest`).
const SELF_TEST_SETUP_EXIT: u8 = 3;

/// `--self-test`: on a scratch tree that is never the user's workspace, prove that
/// - this binary can mount in *this* environment;
/// - the policy really refuses; and
/// - a host write reaches both a cached read and an existing mapping (`coherency_check`).
///
/// It runs where the daemon will serve, inside the podman machine or on a native Linux host. It
/// runs at install time and again before every session that mounts the FUSE backend
/// (`KoAgentFs.installKoAgentFs`, `koAgentFsChecks`), and a failure aborts either. So the exit code
/// is the contract, and the text is for the person reading the log.
///
/// Besides the policy, it tests that this environment lets it mount:
/// - by `mount(2)`, as in podman's user namespace, where the launcher runs it;
/// - else through a setuid `fusermount3` on PATH, which refuses the mount's `allow_other` to a uid
///   other than 0 unless /etc/fuse.conf has `user_allow_other`.
fn self_test() -> ExitCode {
    match self_test_run() {
        Ok(()) => {
            println!("ko-agent-fs-fuse self-test ok");
            ExitCode::SUCCESS
        }
        Err(SelfTestFailure::Setup(why)) => {
            eprintln!("ko-agent-fs-fuse self-test failed in its setup, before any check: {why}");
            ExitCode::from(SELF_TEST_SETUP_EXIT)
        }
        Err(SelfTestFailure::Defect(why)) => {
            eprintln!("ko-agent-fs-fuse self-test failed: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Mounts, then drops every capability. fuser reads only the kernel's init request until the caller
/// runs the session, so no request of a sandbox is served with a capability.
fn mount_without_capabilities(
    filesystem: KoAgentFs,
    mountpoint: &Path,
) -> std::io::Result<fuser::Session<KoAgentFs>> {
    let session = fuser::Session::new(filesystem, mountpoint, &mount_config())?;
    // On an error, dropping the session unmounts.
    drop_capabilities().map_err(|err| {
        std::io::Error::new(err.kind(), format!("cannot drop the capabilities: {err}"))
    })?;
    Ok(session)
}

/// Empties the effective, permitted and inheritable sets of the calling thread, which a thread it
/// starts later inherits. The bounding set stays: `fusermount3`, which fuser runs to unmount, gets
/// its capabilities from that set when uid 0 of podman's user namespace executes it.
fn drop_capabilities() -> std::io::Result<()> {
    // `__user_cap_header_struct` and two `__user_cap_data_struct` (linux/capability.h): the version
    // is `_LINUX_CAPABILITY_VERSION_3`, and pid 0 names the calling thread.
    let header: [u32; 2] = [0x2008_0522, 0];
    let empty_sets = [0u32; 6];
    // libc wraps no `capset`.
    match unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), empty_sets.as_ptr()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// fuser reports a refused mount as fusermount3's stderr verbatim, which ends in a newline.
fn mount_error_text(err: &std::io::Error) -> String {
    err.to_string().trim_end().to_owned()
}

fn self_test_run() -> Result<(), SelfTestFailure> {
    let base = std::env::temp_dir().join(format!("ko-agent-fs-selftest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let backing = base.join("backing");
    let mountpoint = base.join("mnt");
    for directory in [&backing, &mountpoint] {
        std::fs::create_dir_all(directory).map_err(|err| {
            SelfTestFailure::Setup(format!(
                "cannot create scratch directory {directory:?}: {err}"
            ))
        })?;
    }
    std::fs::write(backing.join("seed"), b"seed\n").map_err(|err| {
        SelfTestFailure::Setup(format!("cannot write to the scratch backing: {err}"))
    })?;

    let result = self_test_mounted(&backing, &mountpoint);
    let _ = std::fs::remove_dir_all(&base);
    result
}

fn self_test_mounted(backing: &PathBuf, mountpoint: &PathBuf) -> Result<(), SelfTestFailure> {
    use std::time::{Duration, Instant};

    let root: OwnedFd = open(
        backing,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| SelfTestFailure::Setup(format!("cannot open the scratch backing: {err}")))?;

    let session =
        mount_without_capabilities(KoAgentFs::new(root, FileRules::default()), mountpoint)
            .and_then(fuser::Session::spawn)
            .map_err(|err| {
                SelfTestFailure::Setup(format!(
                    "mount failed: {}\n\
                 The launcher runs this under `podman unshare`, where the mount needs only a\n\
                 /dev/fuse that your user can open. Elsewhere, fusermount3 makes the mount and\n\
                 refuses allow_other: run it under `podman unshare` too",
                    mount_error_text(&err),
                ))
            })?;

    // The mount is asynchronous; nothing below means anything until the mountpoint really is FUSE.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        use nix::sys::statfs::{FUSE_SUPER_MAGIC, statfs};
        match statfs(mountpoint) {
            Ok(stat) if stat.filesystem_type() == FUSE_SUPER_MAGIC => break,
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(stat) => {
                return Err(SelfTestFailure::Setup(format!(
                    "the mountpoint never became a FUSE mount (type {:?})",
                    stat.filesystem_type()
                )));
            }
            Err(err) => {
                return Err(SelfTestFailure::Setup(format!(
                    "statfs on the mountpoint kept failing: {err}"
                )));
            }
        }
    }

    let checks = || -> Result<(), String> {
        let seed = std::fs::read_to_string(mountpoint.join("seed"))
            .map_err(|err| format!("reading through the mount failed: {err}"))?;
        if seed != "seed\n" {
            return Err(format!(
                "read through the mount returned wrong content: {seed:?}"
            ));
        }
        std::fs::write(mountpoint.join("written"), b"x")
            .map_err(|err| format!("an ordinary write through the mount was refused: {err}"))?;
        if !backing.join("written").exists() {
            return Err("a write through the mount did not reach the backing".to_string());
        }
        match std::fs::create_dir(mountpoint.join(".git")) {
            Ok(()) => {
                return Err("SECURITY: creating .git through the mount was ALLOWED".to_string());
            }
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {}
            Err(err) => {
                return Err(format!(
                    ".git creation failed, but with the wrong error (want EPERM): {err}"
                ));
            }
        }
        if backing.join(".git").exists() {
            return Err("SECURITY: a .git entry appeared in the backing".to_string());
        }
        coherency_check(backing, mountpoint)
    };

    let outcome = checks().map_err(SelfTestFailure::Defect);
    match session.umount_and_join() {
        Ok(()) => outcome,
        // A check failure is the more interesting report; an unmount failure alone still fails.
        Err(err) => outcome.and(Err(SelfTestFailure::Defect(format!(
            "unmount failed: {err}"
        )))),
    }
}

/// Coherency, measured instead of assumed (`doc/architecture.md`, "Coherency").
///
/// `init` refuses a kernel that cannot offer `AUTO_INVAL_DATA`. But a kernel that offers it and
/// then does not invalidate would serve a build program stale bytes, from the page cache or from a
/// mapping git took before the write. This checks both paths, and nothing else does: nothing else
/// in the suites holds a mapping across a host write.
///
/// - The rewrite is in place: `write(2)` over a file that already has its size, never the truncate
///   `fs::write` would do. So the file's length never changes, and an invalidation can only come
///   from the mtime the zero-TTL `GETATTR` reports.
/// - The rewrite repeats until the backing's own mtime moves. On a filesystem that stamps whole
///   seconds, the kernel has nothing to notice within one second. Reporting that as an incoherent
///   kernel would abort every launch because of a true fact about the clock.
/// - This runs on the local scratch tree, so it proves what the *kernel* does. The launcher's
///   `--self-test` share rows measure the host share under a real session, per `doc/TODO.md`.
fn coherency_check(backing: &Path, mountpoint: &Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    const OLD: &[u8] = b"page-content-before\n";
    const NEW: &[u8] = b"page-content-after!\n";

    let host = backing.join("coherency");
    let through = mountpoint.join("coherency");
    std::fs::write(&host, OLD).map_err(|err| format!("cannot seed the coherency file: {err}"))?;

    // Read it through the mount first: without that the page cache holds nothing and an
    // invalidation would have nothing to invalidate.
    let cached = std::fs::read(&through)
        .map_err(|err| format!("reading the coherency file through the mount failed: {err}"))?;
    if cached != OLD {
        return Err(format!("the coherency file read back wrong: {cached:?}"));
    }

    let file = std::fs::File::open(&through)
        .map_err(|err| format!("cannot open the coherency file through the mount: {err}"))?;
    // Established before the write, which is the whole point: MAP_SHARED so the kernel may serve
    // it from the same pages AUTO_INVAL_DATA drops.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            OLD.len(),
            libc::PROT_READ,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return Err(format!(
            "mmap through the mount failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // read_volatile, because the mapping changes under the compiler's feet by design.
    let mapped_bytes = || -> Vec<u8> {
        (0..OLD.len())
            .map(|i| unsafe { std::ptr::read_volatile((mapped as *const u8).add(i)) })
            .collect()
    };

    let host_mtime = || -> Result<std::time::SystemTime, String> {
        std::fs::metadata(&host)
            .and_then(|meta| meta.modified())
            .map_err(|err| format!("cannot read the coherency file's mtime: {err}"))
    };

    let measure = || -> Result<(), String> {
        if mapped_bytes() != OLD {
            return Err("the mapping did not show the seeded bytes".to_string());
        }

        // Distinct mtimes, or the kernel has nothing to notice and nothing about coherency would
        // be proven. Rewritten until the backing's stamp actually moves, because a filesystem
        // with whole-second granularity needs up to a tick to say anything at all.
        let seeded = host_mtime()?;
        let stamped = Instant::now() + Duration::from_secs(5);
        loop {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&host)
                .map_err(|err| format!("cannot open the coherency file on the backing: {err}"))?;
            file.write_all(NEW)
                .and_then(|()| file.sync_all())
                .map_err(|err| {
                    format!("cannot rewrite the coherency file on the backing: {err}")
                })?;
            if host_mtime()? != seeded {
                break;
            }
            if Instant::now() >= stamped {
                return Err(format!(
                    "rewriting {host:?} for 5s did not move its mtime, so this check cannot show\n\
                     whether a host write reaches the mount.\n\
                     The self-test makes its scratch tree under TMPDIR, or /tmp if TMPDIR is unset.\n\
                     On a native Linux host, set TMPDIR to a directory on a filesystem that updates\n\
                     mtimes, then relaunch; in a podman machine, report it."
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let read_path = std::fs::read(&through)
                .map_err(|err| format!("re-reading through the mount failed: {err}"))?;
            let seen = mapped_bytes();
            if read_path == NEW && seen == NEW {
                return Ok(());
            }
            if Instant::now() >= deadline {
                let by_read = if read_path == NEW { "fresh" } else { "stale" };
                let by_mmap = if seen == NEW { "fresh" } else { "stale" };
                return Err(format!(
                    "a host write stayed invisible for 5s: read() {by_read}, mmap {by_mmap}\n\
                     Its mtime did move on the backing, so AUTO_INVAL_DATA was negotiated and is\n\
                     not invalidating; this kernel cannot serve the workspace coherently\n\
                     (the launcher's --self-test share rows measure the same read and mmap behavior\n\
                     across the host share). Report it with the output of `uname -r`."
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    };

    let outcome = measure();
    unsafe { libc::munmap(mapped, OLD.len()) };
    outcome
}

fn main() -> ExitCode {
    let args = match parse(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(code) => return code,
    };

    let rules = match resolve_rules(&args) {
        Ok(rules) => rules,
        Err(message) => {
            eprintln!("ko-agent-fs-fuse: {message}");
            return ExitCode::FAILURE;
        }
    };

    // O_PATH|O_DIRECTORY: a resolution base for openat2, not a readable handle.
    let root: OwnedFd = match open(
        &args.source,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!(
                "ko-agent-fs-fuse: cannot open the workspace root {:?}: {err}\n\
                 Make that directory readable on the host, then relaunch.",
                args.source
            );
            return ExitCode::FAILURE;
        }
    };

    // The daemon's first log line: without it, an empty daemon.log cannot distinguish "healthy,
    // nothing denied" from "never started". Same stream as the DENY lines.
    eprintln!(
        "ko-agent-fs-fuse {} source {SOURCE_ID} t={} serving {:?} at {:?} under {} file rule lines",
        env!("CARGO_PKG_VERSION"),
        ko_agent_fs_fuse::fs::unix_seconds(),
        args.source,
        args.mount,
        rules.lines().len(),
    );

    let filesystem = KoAgentFs::new(root, rules);
    let filesystem = if args.trace {
        filesystem.traced()
    } else {
        filesystem
    };
    match mount_without_capabilities(filesystem, &args.mount).and_then(fuser::Session::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ko-agent-fs-fuse: mount failed: {}", mount_error_text(&err));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{coherency_check, drop_capabilities, mount_error_text};

    #[test]
    fn dropping_the_capabilities_empties_every_set_but_the_bounding_one() {
        drop_capabilities().unwrap();
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert!(
                status.contains(&format!("{set}:\t0000000000000000\n")),
                "{status}"
            );
        }
    }

    #[test]
    fn a_mount_error_loses_the_newline_that_ends_fusermount3_stderr() {
        let refused = std::io::Error::other("fusermount3: option allow_other refused\n");
        assert_eq!(
            mount_error_text(&refused),
            "fusermount3: option allow_other refused"
        );
    }

    /// The check itself, not the mount (that is `--self-test`'s): with one directory playing both
    /// the backing and the mountpoint, a live page cache satisfies it by construction, so a wrong
    /// mapping length, a read the compiler hoisted out of the poll, or a mapping left behind fails
    /// here instead of at someone's `--build`.
    #[test]
    fn the_coherency_check_holds_where_one_directory_plays_both_sides() {
        let dir =
            std::env::temp_dir().join(format!("ko-agent-fs-coherency-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("cannot create the scratch directory");
        let outcome = coherency_check(&dir, &dir);
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(outcome, Ok(()));
    }
}
