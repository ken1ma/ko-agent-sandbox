//! Shared harness for the mounted integration tests.
//!
//! These mount the real FUSE backend over a throwaway backing tree, so they need `/dev/fuse` and
//! `CAP_SYS_ADMIN` and are `#[ignore]`d. Mounted tests: `ko-agent-fs/doc/testing.md`, "Mounted".

#![allow(dead_code)] // each test binary uses a subset of the harness

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use fuser::BackgroundSession;
use ko_agent_fs::policy::{FileRules, GitAccess};
use ko_agent_fs_fuse::fs::{KoAgentFs, mount_config};
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;
use nix::sys::statfs::{FUSE_SUPER_MAGIC, statfs};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A FUSE backend mount over a throwaway backing tree. Dropping it unmounts and removes the tree. A
/// failed unmount keeps the tree and fails the test.
pub struct TestMount {
    base: PathBuf,
    pub backing: PathBuf,
    pub mount: PathBuf,
    session: Option<BackgroundSession>,
}

impl TestMount {
    /// Lay out a backing tree with `setup` — the host's side, written directly, bypassing the
    /// FUSE backend, exactly as the host does — then mount the FUSE backend over it and wait until
    /// it serves. The mount allows `git-write`, since most tests ask which gitdir entries stay
    /// protected even then.
    pub fn new(setup: impl FnOnce(&Path)) -> TestMount {
        Self::with_rules(setup, |_| {
            FileRules::default().with_git_access(GitAccess::Write)
        })
    }

    /// [`Self::new`] serving the file rules `rules_of` gives for the tree `setup` laid out, as the
    /// daemon serves what its guard resolved over the backing.
    pub fn with_rules(
        setup: impl FnOnce(&Path),
        rules_of: impl FnOnce(&Path) -> FileRules,
    ) -> TestMount {
        let unique = format!(
            "ko-agent-fs-it-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let base = std::env::temp_dir().join(unique);
        let backing = base.join("backing");
        let mount = base.join("mnt");
        fs::create_dir_all(&backing).expect("create backing directory");
        fs::create_dir_all(&mount).expect("create mountpoint");

        setup(&backing);
        let rules = rules_of(&backing);

        let root = open(
            &backing,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .expect("open the backing root");

        // The product's own options (`fs::mount_config`), not a convenient subset: a suite that
        // mounted differently would be exercising a filesystem no session ever runs.
        let session = fuser::spawn_mount(KoAgentFs::new(root, rules), &mount, &mount_config())
            .expect("mount the FUSE backend");

        let harness = TestMount {
            base,
            backing,
            mount,
            session: Some(session),
        };
        harness.await_ready();
        harness
    }

    /// Poll until the mountpoint really is a FUSE filesystem, so a test never races the mount.
    fn await_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(stat) = statfs(&self.mount)
                && stat.filesystem_type() == FUSE_SUPER_MAGIC
            {
                return;
            }
            sleep(Duration::from_millis(20));
        }
        panic!("the FUSE mount did not come up at {}", self.mount.display());
    }

    pub fn at(&self, relative: &str) -> PathBuf {
        self.mount.join(relative)
    }

    pub fn backing_at(&self, relative: &str) -> PathBuf {
        self.backing.join(relative)
    }

    /// An `O_PATH` handle on the mount root, for `*at` calls a test needs to make by hand.
    pub fn mount_dirfd(&self) -> std::os::fd::OwnedFd {
        open(
            &self.mount,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .expect("open the mount root")
    }
}

impl Drop for TestMount {
    fn drop(&mut self) {
        match self.session.take().map(BackgroundSession::umount_and_join) {
            None | Some(Ok(())) => {
                let _ = fs::remove_dir_all(&self.base);
            }
            // The tree stays: removing it could walk into a mount that is still attached and served.
            Some(Err(err)) => {
                let report = format!(
                    "unmounting {} failed: {err}; EBUSY means the test still holds a descriptor or a \
                     working directory there. {} is kept",
                    self.mount.display(),
                    self.base.display(),
                );
                // A second panic while the test already panics would abort the binary and hide the
                // first.
                if std::thread::panicking() {
                    eprintln!("{report}");
                } else {
                    panic!("{report}");
                }
            }
        }
    }
}

/// Assert the FUSE backend refused an operation — and refused it as *policy*, with `EPERM`, not
/// merely with some error that might mean the tree was laid out differently than the test assumed.
#[track_caller]
pub fn denied<T>(what: &str, result: io::Result<T>) {
    match result {
        Ok(_) => panic!("SECURITY: {what} was ALLOWED"),
        Err(err) => assert_eq!(
            err.raw_os_error(),
            Some(libc::EPERM),
            "{what} failed with {err}, but not as a policy denial (EPERM)"
        ),
    }
}

#[track_caller]
pub fn denied_nix<T>(what: &str, result: nix::Result<T>) {
    match result {
        Ok(_) => panic!("SECURITY: {what} was ALLOWED"),
        Err(errno) => assert_eq!(
            errno,
            nix::errno::Errno::EPERM,
            "{what} failed with {errno}, but not as a policy denial (EPERM)"
        ),
    }
}

#[track_caller]
pub fn allowed<T>(what: &str, result: io::Result<T>) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("{what} was denied: {err}"),
    }
}
