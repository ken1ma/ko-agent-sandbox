//! The FUSE filesystem, built on the path inode model (`doc/architecture.md`). It passes the
//! backing tree through coherently and checks every mutation with the policy core.
//!
//! - Reads (`lookup`, `getattr`, `read`, `readdir`, `readlink`) pass through.
//! - Creations and mutations (`create`, `mkdir`, `mknod`, `symlink`, `link`, `unlink`, `rmdir`,
//!   `rename`, `setattr`, and `open` for writing) ask `policy` first. A denial returns `EPERM` and
//!   writes a structured `DENY` log line; `deny` caps those lines.
//!
//! How names resolve: `doc/architecture.md`, "Inode model". Which mutations are covered, extended
//! attributes included: the note above `impl Filesystem`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{CString, OsStr, OsString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fuser::{
    BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenFlags, Owner,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyWrite, Request, SessionACL, TimeOrNow, WriteFlags,
};
use nix::dir::Dir;
use nix::errno::Errno as NixErrno;
use nix::fcntl::{AT_FDCWD, AtFlags, FcntlArg, OFlag, OpenHow, ResolveFlag, fcntl, openat2};
use nix::sys::stat::{
    FchmodatFlags, FileStat, Mode, SFlag, fchmod, fchmodat, fstat, fstatat, futimens, mkdirat,
    mknodat,
};
use nix::sys::time::TimeSpec;
use nix::sys::uio::{pread, pwrite};
use nix::unistd::{
    Gid, Uid, UnlinkatFlags, fchown, fchownat, fdatasync, fsync, ftruncate, linkat, symlinkat,
    unlinkat,
};

use crate::inode::{InodeTable, ROOT_INO};
use ko_agent_fs::policy::{
    Decision, FileRules, GUARDED_NAMES, GitContext, Mutation, authorize, authorize_create,
    authorize_region_move, authorize_rule, authorize_rule_create, authorize_symlink_target,
    child_context, enters_gitdir, rule_context_of_path, symlink_target_paths,
};

/// Entry/attribute TTL. Zero, always: the host writes the backing tree concurrently, so the kernel
/// must re-ask on every access or it would serve a stale view (`doc/architecture.md`, coherency).
const TTL: Duration = Duration::ZERO;

/// The mount options, kept in one place because every mount must be the same mount. A self-test
/// that mounted differently would prove nothing about a session, and an integration suite that did
/// would test a filesystem the product never runs.
///
/// - `SessionACL::All` is fuser's name for `allow_other`. Without it no container starts: crun
///   stats the bind as the root of the container's user namespace, which is not the daemon's uid.
/// - `DefaultPermissions` keeps a wider set of users who may reach the mount from doing more there.
///   `doc/architecture.md`, "Who may reach the mount", argues for both options.
/// - `n_threads` stays at fuser's one. Three things depend on serving one request at a time:
///   - `write` matches the backing descriptor's `O_APPEND` to the caller's without a lock;
///   - no request from the session runs between a name-based mutation's policy decision and its
///     syscall (`ko-agent-fs/policy/doc/security-research.md`, "Windows 8.3 short names", has what
///     that interval still allows);
///   - `lookup` stats a name before it takes the inode table's lock, so two lookups record their
///     identities in the order they read them.
///
///   These are the dependencies found so far, not proof that nothing else depends on it
///   (`doc/TODO.md`, "Performance").
pub fn mount_config() -> Config {
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("ko-agent-fs".to_string()),
        MountOption::DefaultPermissions,
    ];
    config.acl = SessionACL::All;
    config
}

/// One entry of the snapshot `opendir` takes. `ino` is the *backing* inode: in `readdir` it is
/// advisory — the kernel addresses an entry by looking its name up — so no lookup is forced here.
struct DirEntry {
    ino: u64,
    kind: FileType,
    name: OsString,
}

/// One open file handle: the backing fd, and whether *that descriptor* carries `O_APPEND` now.
///
/// It records the backing descriptor's state, not the caller's, because the caller's can change
/// without another `open`: `fcntl(F_SETFL)` toggles `O_APPEND` on a live file description, and the
/// kernel sends the current flags with every write (`fuse_write_flags` reads `f_flags`).
/// [`Filesystem::write`] compares the two and makes them match. This matters: when they differ, a
/// positional write on a descriptor that still appends goes to the end of the file, and an
/// appending write on a plain descriptor goes to a stale offset.
struct Handle {
    fd: Arc<OwnedFd>,
    append: bool,
}

/// What the caller of [`KoAgentFs::open_ino`] does with the object, which decides whether a file's
/// classification is confirmed first ([`KoAgentFs::confirm_contexts`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenFor {
    Reading,
    Mutating,
}

/// Match a backing descriptor's `O_APPEND` to what the caller's file description carries now.
/// Read-modify-write rather than a bare set, so the other status flags `F_SETFL` honours are left
/// as they are.
fn set_backing_append(fd: &OwnedFd, append: bool) -> Result<(), NixErrno> {
    let current = OFlag::from_bits_truncate(fcntl(fd, FcntlArg::F_GETFL)?);
    let wanted = if append {
        current | OFlag::O_APPEND
    } else {
        current & !OFlag::O_APPEND
    };
    fcntl(fd, FcntlArg::F_SETFL(wanted))?;
    Ok(())
}

struct Inner {
    table: InodeTable,
    /// Open file handles. The fd is behind an `Arc` so a read, write or sync can clone it out from
    /// under the lock and issue its syscall without serializing on it.
    handles: HashMap<u64, Handle>,
    dirs: HashMap<u64, Arc<Vec<DirEntry>>>,
    next_fh: u64,
}

pub struct KoAgentFs {
    /// `O_PATH` fd of the backing root; every resolution is relative to it.
    root: OwnedFd,
    inner: Mutex<Inner>,
    /// When tracing started, which `begin_us` counts from; `None` writes no `TRACE` line.
    trace_epoch: Option<Instant>,
}

/// One request being traced: dropping it, as the operation returns, writes the `took_us` line.
struct RequestTrace {
    request: String,
    began: Instant,
}

impl Drop for RequestTrace {
    fn drop(&mut self) {
        write_trace_line(&format!(
            "TRACE took_us={} {}\n",
            self.began.elapsed().as_micros(),
            self.request,
        ));
    }
}

/// The whole line in one `write`, where `eprintln!` issues one per formatted piece, to add as few
/// system calls as it can between the requests being timed. A failed write loses the line and
/// nothing else.
fn write_trace_line(line: &str) {
    use std::io::Write;
    let _ = std::io::stderr().write_all(line.as_bytes());
}

impl KoAgentFs {
    /// `rules` are the file rules with the guard's additions (`rulefile.rs`); none for a mount
    /// that protects only the guarded names.
    pub fn new(root: OwnedFd, rules: FileRules) -> Self {
        KoAgentFs {
            root,
            inner: Mutex::new(Inner {
                table: InodeTable::with_rules(rules),
                handles: HashMap::new(),
                dirs: HashMap::new(),
                next_fh: 1,
            }),
            trace_epoch: None,
        }
    }

    /// Write two `TRACE` lines to the log for each request implemented below
    /// (`doc/troubleshooting.md`, "Tracing requests"). Uncapped, unlike the `DENY` lines, so never
    /// for a session's mount.
    pub fn traced(mut self) -> Self {
        self.trace_epoch = Some(Instant::now());
        self
    }

    /// Writes the `begin_us` line now, so a request that never returns is still in the log, and
    /// the `took_us` line when the caller drops the result. `request` is evaluated only when
    /// tracing. `took_us` starts after the first line is written and ends after the reply is sent.
    fn trace(&self, request: impl FnOnce() -> String) -> Option<RequestTrace> {
        let epoch = self.trace_epoch?;
        let request = request();
        write_trace_line(&format!(
            "TRACE begin_us={} {request}\n",
            epoch.elapsed().as_micros(),
        ));
        Some(RequestTrace {
            request,
            began: Instant::now(),
        })
    }

    /// `ino` as a `TRACE` line names it, `7:"src/main.rs"`: with its path from the backing root,
    /// escaped like a `DENY` line's names, or `7:?` for a node the table does not hold.
    fn traced_node(&self, ino: u64) -> String {
        match self.relpath(ino) {
            Some(path) => format!("{ino}:{path:?}"),
            None => format!("{ino}:?"),
        }
    }

    /// The path of `ino` relative to the backing root, as the resolver's `openat2` argument. The
    /// root itself is `"."`.
    fn relpath(&self, ino: u64) -> Option<CString> {
        let components = self.inner.lock().unwrap().table.components(ino)?;
        if components.is_empty() {
            return CString::new(*b".").ok();
        }
        let mut joined = Vec::new();
        for (index, component) in components.iter().enumerate() {
            if index > 0 {
                joined.push(b'/');
            }
            joined.extend_from_slice(component);
        }
        CString::new(joined).ok()
    }

    /// Open `ino` relative to the backing root, with containment the kernel enforces.
    ///
    /// - `RESOLVE_IN_ROOT` clamps `..` to the root, so resolution cannot escape the backing tree.
    /// - `RESOLVE_NO_MAGICLINKS` is set explicitly: `RESOLVE_IN_ROOT` only *implies* it for now,
    ///   and openat2(2) says that may change.
    /// - `RESOLVE_NO_XDEV` is deliberately not set. A mount the host placed inside the workspace
    ///   should stay visible; crossing into it moves sideways, not above the root.
    ///
    /// Read the rest before changing anything here. Two checks keep the object this opens the same
    /// object the policy classified. The path above names an inode by the names it was looked up
    /// under, and the tree can move after that: the kernel keeps addressing a renamed directory by
    /// the inode it already holds, while this path still spells the name the directory moved from.
    ///
    /// The first check is `RESOLVE_NO_SYMLINKS`.
    /// - Refusing a symlink costs nothing legitimate. The kernel resolves the sandbox's own
    ///   symlinks: it reads the link and looks up each resolved component in turn. So every
    ///   component of a current chain is a directory, and a symlink can only appear in a stale one.
    /// - Following a symlink in a stale chain is exactly what would let writable workspace data
    ///   resolve into a gitdir.
    /// - A stale chain fails closed with `ELOOP`. No `DENY` line is written, because no policy
    ///   decision was reached.
    /// - The callers that must see a link still see it. openat2 exempts `O_PATH | O_NOFOLLOW`: that
    ///   is how `getattr` and `setattr` stat a link and `link` links one. `readlink` goes through
    ///   the link's parent fd instead.
    ///
    /// The second check compares identities, because a chain of directories can be stale too.
    /// - An ordinarily named component can be a second name of a guarded entry
    ///   ([`Self::policy_name`]). `lookup` sees that for the chain as it stood at the lookup;
    ///   nothing sees it for a chain that moved since.
    /// - So the opened object must be the one the node recorded at `lookup`; otherwise the answer
    ///   is `ESTALE`.
    /// - On a path the kernel has just walked, `ESTALE` makes it walk again with `LOOKUP_REVAL`.
    ///   The fresh lookup moves the name to the new object's own node. That also keeps two backing
    ///   objects from sharing one node's page cache (`inode.rs`, `lookup`).
    /// - `O_TRUNC` waits for the comparison, so a refused open has truncated nothing.
    ///
    /// A third check confirms the classification itself. `lookup` can record a second name of a
    /// guarded or listed entry as ordinary, and the identity comparison then passes
    /// ([`Self::confirm_contexts`]).
    fn open_ino(&self, ino: u64, oflag: OFlag, open_for: OpenFor) -> Result<OwnedFd, NixErrno> {
        self.open_ino_compared(ino, oflag, open_for)
            .map(|(fd, _)| fd)
    }

    /// [`Self::open_ino`] with the opened object's attributes, taken from the identity
    /// comparison's `fstat` when that still describes the object.
    fn open_ino_with_stat(
        &self,
        ino: u64,
        oflag: OFlag,
        open_for: OpenFor,
    ) -> Result<(OwnedFd, FileStat), NixErrno> {
        let (fd, compared) = self.open_ino_compared(ino, oflag, open_for)?;
        let st = match compared {
            Some(st) => st,
            None => fstat(&fd)?,
        };
        Ok((fd, st))
    }

    /// [`Self::open_ino`] with the comparison's `fstat`: `None` for the root, which is not
    /// compared, and after `O_TRUNC`, whose truncation changes the size and times that `fstat` read.
    fn open_ino_compared(
        &self,
        ino: u64,
        oflag: OFlag,
        open_for: OpenFor,
    ) -> Result<(OwnedFd, Option<FileStat>), NixErrno> {
        let fd = self.open_ino_unchecked(ino, oflag & !OFlag::O_TRUNC)?;
        let mut compared = None;
        // The root is inserted, never looked up, so it records no identity (`inode.rs`, `Inode`).
        if ino != ROOT_INO {
            let st = fstat(&fd)?;
            let recorded = self.inner.lock().unwrap().table.identity(ino);
            if recorded != Some(identity(&st)) {
                return Err(NixErrno::ESTALE);
            }
            self.confirm_contexts(ino, &st, open_for)?;
            compared = Some(st);
        }
        if oflag.contains(OFlag::O_TRUNC) {
            ftruncate(&fd, 0)?;
            compared = None;
        }
        Ok((fd, compared))
    }

    /// `ESTALE` when the contexts recorded for `ino` differ from the ones its opened object `st`
    /// gets from the names beside it now ([`Self::policy_name`]): a node recorded as ordinary
    /// whose object has a guarded or listed name, or a directory recorded under a Git context.
    ///
    /// - The identity comparison above cannot tell: `lookup` stats the entry and its siblings in
    ///   separate calls. The host can remove both names in between, so the entry is recorded as
    ///   ordinary. A new guarded entry can then take the freed inode number back under both names.
    /// - The open descriptor holds the object, so no other entry takes its number during this
    ///   check.
    /// - The name must still lead to `st` after the siblings are read. Otherwise the host changed
    ///   the name in between, and the sibling reads may have missed a guarded name removed with it.
    /// - A file is checked only for a mutation, since the policy lets a guarded file be read. Its
    ///   link count is no shortcut: the host can remove the other name between the open and the
    ///   `fstat`.
    /// - A directory is checked for every open of a name shaped like an 8.3 short name, since a
    ///   lookup gives the directory's children contexts from its own. That includes a directory
    ///   recorded as a gitdir root, whose children get no file rule. A directory has no hard link.
    ///   A bind mount under an ordinary name is left out, which keeps the check off other lookups.
    /// - A rule recorded from a listed sibling that is gone is refused too: a `writable` line can
    ///   make it the laxer one. `lookup` gives the name a new node then (`inode.rs`, `lookup`).
    /// - `ESTALE` makes the kernel walk the path again, and its lookup classifies the object by
    ///   the name beside it.
    fn confirm_contexts(&self, ino: u64, st: &FileStat, open_for: OpenFor) -> Result<(), NixErrno> {
        let is_directory = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let (parent, name, parent_git, recorded) = {
            let inner = self.inner.lock().unwrap();
            let Some(node) = inner.table.get(ino) else {
                return Ok(());
            };
            let parent_git = inner
                .table
                .get(node.parent)
                .map_or(GitContext::NotGit, |parent| parent.git.clone());
            if parent_git != GitContext::NotGit || !is_directory && node.git != GitContext::NotGit {
                return Ok(());
            }
            (
                node.parent,
                node.name.clone(),
                parent_git,
                (node.git.clone(), node.rule.clone()),
            )
        };
        let checked = if is_directory {
            has_short_name_shape(name.as_bytes())
        } else {
            open_for == OpenFor::Mutating
        };
        if !checked {
            return Ok(());
        }
        // Unchecked: the name check below ties the parent's descriptor to `st`, and a compared
        // open would repeat this check for every ancestor.
        let parentfd = self.open_ino_unchecked(parent, OFlag::O_PATH | OFlag::O_DIRECTORY)?;
        let policy_name = self.policy_name(&parent_git, &parentfd, &name, st)?;
        let contexts = self
            .inner
            .lock()
            .unwrap()
            .table
            .child_contexts(parent, &policy_name);
        if contexts != recorded {
            return Err(NixErrno::ESTALE);
        }
        match fstatat(
            &parentfd,
            cstr(&name)?.as_c_str(),
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            Ok(named) if identity(&named) == identity(st) => Ok(()),
            Ok(_) | Err(NixErrno::ENOENT) => Err(NixErrno::ESTALE),
            Err(err) => Err(err),
        }
    }

    fn open_ino_unchecked(&self, ino: u64, oflag: OFlag) -> Result<OwnedFd, NixErrno> {
        let rel = self.relpath(ino).ok_or(NixErrno::ESTALE)?;
        let how = OpenHow::new().flags(oflag | OFlag::O_CLOEXEC).resolve(
            ResolveFlag::RESOLVE_IN_ROOT
                | ResolveFlag::RESOLVE_NO_MAGICLINKS
                | ResolveFlag::RESOLVE_NO_SYMLINKS,
        );
        // openat2 returns EAGAIN when it cannot prove a `..` stayed within the root under a
        // concurrent rename; the kernel expects the caller to retry. Bounded, so a relentless racer
        // cannot spin this loop forever — the attacker only delays their own request.
        let mut attempts = 0;
        loop {
            match openat2(&self.root, rel.as_c_str(), how) {
                Err(NixErrno::EAGAIN) if attempts < 16 => attempts += 1,
                result => return result,
            }
        }
    }

    fn parent_dir(&self, ino: u64) -> Result<OwnedFd, NixErrno> {
        self.open_ino(ino, OFlag::O_PATH | OFlag::O_DIRECTORY, OpenFor::Mutating)
    }

    /// `NotGit` for an unknown inode.
    fn context(&self, ino: u64) -> GitContext {
        self.inner
            .lock()
            .unwrap()
            .table
            .get(ino)
            .map_or(GitContext::NotGit, |node| node.git.clone())
    }

    /// Whether `name` under `parentfd` is a gitdir root in its own right. This is the one position
    /// the policy core is told instead of deriving it ([`GitContext::ModuleNamespace`] explains why).
    ///
    /// - It is asked only where it can matter, and answered by the fact that defines a gitdir: the
    ///   directory holds a `HEAD`.
    /// - The tree can answer it safely. A namespace classifies as protected, so the sandbox cannot
    ///   write a `HEAD` into one to make a fake root.
    /// - It is never asked again inside a gitdir, so a `HEAD` the sandbox *can* write (under
    ///   `objects/`, say) is never a candidate.
    /// - Any error answers `false`. The directory then stays a namespace, which is the stricter
    ///   reading.
    fn is_gitdir_root(&self, parent: u64, parentfd: &OwnedFd, name: &OsStr, st: &FileStat) -> bool {
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return false;
        }
        if child_context(&self.context(parent), name.as_bytes()) != GitContext::ModuleNamespace {
            return false;
        }
        let mut probe = name.to_os_string();
        probe.push("/HEAD");
        let Ok(head) = cstr(&probe) else {
            return false;
        };
        // A regular file specifically: a submodule named `HEAD` would put a *directory* there, and
        // a gitdir old enough to symlink its `HEAD` is one this would rather freeze than guess at.
        match fstatat(parentfd, head.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st.st_mode & libc::S_IFMT == libc::S_IFREG,
            Err(_) => false,
        }
    }

    /// The name the policy uses to classify the entry `name` under `parentfd`: `name` itself, or
    /// the guarded or listed name that resolves to the same backing object `st`.
    ///
    /// - NTFS gives `.git` the 8.3 short name `GIT~1`, `GIT~2` or a hashed `GI1234~1`, and WSL's
    ///   drive mount resolves it. So no rule over spellings can list a guarded entry's other names
    ///   (`ko-agent-fs/policy/doc/security-research.md`, "Windows 8.3 short names").
    /// - A host hard link to a `.git` pointer file is the same case.
    /// - Only an ordinary directory's children are asked. Elsewhere [`child_context`] does not read
    ///   the name for a guarded entry.
    /// - The file rules name patterns, and no stat can try a pattern. So a name shaped like an 8.3
    ///   short name is compared with its siblings instead. It takes the name of the sibling without
    ///   that shape that is the same object.
    /// - An error that leaves a sibling unknown is returned rather than read as no sibling, with
    ///   one exception that [`long_name_sibling`] states.
    fn policy_name<'a>(
        &self,
        parent_context: &GitContext,
        parentfd: &OwnedFd,
        name: &'a OsStr,
        st: &FileStat,
    ) -> Result<Cow<'a, OsStr>, NixErrno> {
        if *parent_context != GitContext::NotGit
            || child_context(parent_context, name.as_bytes()) != GitContext::NotGit
        {
            return Ok(Cow::Borrowed(name));
        }
        for guarded in GUARDED_NAMES {
            let Ok(guarded_cname) = CString::new(guarded) else {
                continue;
            };
            match fstatat(
                parentfd,
                guarded_cname.as_c_str(),
                AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(guarded_st) if identity(&guarded_st) == identity(st) => {
                    return Ok(Cow::Borrowed(OsStr::from_bytes(guarded)));
                }
                Ok(_) | Err(NixErrno::ENOENT) => {}
                Err(err) => return Err(err),
            }
        }
        if has_short_name_shape(name.as_bytes())
            && !self.inner.lock().unwrap().table.rules().lines().is_empty()
            && let Some(long) = long_name_sibling(parentfd, name, st)?
        {
            return Ok(Cow::Owned(long));
        }
        Ok(Cow::Borrowed(name))
    }

    /// [`Self::policy_name`] for an operation that holds only `(parent, name)`. A name with nothing
    /// behind it is its own policy name.
    fn existing_policy_name<'a>(
        &self,
        parent: u64,
        name: &'a OsStr,
    ) -> Result<Cow<'a, OsStr>, Errno> {
        let parent_context = self.context(parent);
        if parent_context != GitContext::NotGit {
            return Ok(Cow::Borrowed(name));
        }
        let (cname, parentfd) = self.child_target(parent, name)?;
        match fstatat(&parentfd, cname.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => self
                .policy_name(&parent_context, &parentfd, name, &st)
                .map_err(to_errno),
            Err(NixErrno::ENOENT) => Ok(Cow::Borrowed(name)),
            Err(err) => Err(to_errno(err)),
        }
    }

    /// `op` is also how the policy tells `mkdir`, the one way an immovable name may be created, by a
    /// file rule or in a gitdir.
    fn allow_create(&self, parent: u64, name: &OsStr, op: &str) -> Result<(), Errno> {
        let is_mkdir = op == "mkdir";
        // An existing entry too: `rename` replaces one.
        let policy_name = self.existing_policy_name(parent, name)?;
        let decision =
            match authorize_create(&self.context(parent), policy_name.as_bytes(), is_mkdir) {
                Decision::Allow => {
                    let inner = self.inner.lock().unwrap();
                    let (_, rule) = inner.table.child_contexts(parent, &policy_name);
                    authorize_rule_create(inner.table.rules(), &rule, is_mkdir)
                }
                deny => deny,
            };
        match decision {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(deny(op, &format!("{name:?}"), reason)),
        }
    }

    fn allow_child(
        &self,
        parent: u64,
        name: &OsStr,
        mutation: Mutation,
        op: &str,
    ) -> Result<(), Errno> {
        let policy_name = self.existing_policy_name(parent, name)?;
        let inner = self.inner.lock().unwrap();
        let (git, rule) = inner.table.child_contexts(parent, &policy_name);
        let decision = match authorize(&git, mutation) {
            Decision::Allow => authorize_rule(inner.table.rules(), &rule, mutation),
            deny => deny,
        };
        match decision {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(deny(op, &format!("{name:?}"), reason)),
        }
    }

    fn allow_ino(&self, ino: u64, mutation: Mutation, op: &str) -> Result<(), Errno> {
        let inner = self.inner.lock().unwrap();
        let decision = match inner.table.get(ino) {
            None => authorize(&GitContext::NotGit, mutation),
            Some(node) => match authorize(&node.git, mutation) {
                Decision::Allow => authorize_rule(inner.table.rules(), &node.rule, mutation),
                deny => deny,
            },
        };
        match decision {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(deny(op, &format!("ino={ino}"), reason)),
        }
    }

    /// A directory or symlink `(parent, name)` taking the place of `(newparent, newname)`: refused
    /// when it leaves a writable region or a gitdir ([`authorize_region_move`]). Other types carry
    /// nothing below them, and their new name is judged as a creation.
    fn allow_region_move(
        &self,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        op: &str,
    ) -> Result<(), Errno> {
        let (cname, parentfd) = self.child_target(parent, name)?;
        let st = match fstatat(&parentfd, cname.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(NixErrno::ENOENT) => return Ok(()),
            Err(err) => return Err(to_errno(err)),
        };
        let kind = st.st_mode & libc::S_IFMT;
        if kind != libc::S_IFDIR && kind != libc::S_IFLNK {
            return Ok(());
        }
        let from_name = self
            .policy_name(&self.context(parent), &parentfd, name, &st)
            .map_err(to_errno)?;
        let to_name = self.existing_policy_name(newparent, newname)?;
        let inner = self.inner.lock().unwrap();
        let (from_git, from) = inner.table.child_contexts(parent, &from_name);
        let (to_git, to) = inner.table.child_contexts(newparent, &to_name);
        match authorize_region_move(inner.table.rules(), (&from_git, &from), (&to_git, &to)) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) => Err(deny(op, &format!("{name:?}"), reason)),
        }
    }

    /// Refuses a symlink `link_name` in `parent` whose portable `target`, at any path it passes
    /// ([`symlink_target_paths`]):
    /// - leads into a writable region from outside it ([`authorize_symlink_target`]);
    /// - leads into a gitdir ([`enters_gitdir`]); or
    /// - spells an NTFS 8.3 short name ([`has_short_name_shape`]).
    ///
    /// Why short names: WSL writes the sandbox's symlink as a Windows symlink. The host resolves
    /// `GIT~1` in its target to whatever NTFS gives that name when the host reads the link, not
    /// when the link is made. An ordinary `pivot/GIT~1` at creation, removed and replaced by
    /// `pivot -> .`, then aims the link at `.git`. No entry can vouch for the spelling, so the
    /// spelling itself is refused.
    ///
    /// Without file rules every target is allowed. A link into a gitdir is refused only because of
    /// a rule: the host would read, under a name a rule makes read-only, what the session wrote in
    /// the gitdir, where no rule applies.
    fn allow_symlink_target(
        &self,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
    ) -> Result<(), Errno> {
        let (from, link) = {
            let inner = self.inner.lock().unwrap();
            if inner.table.rules().lines().is_empty() {
                return Ok(());
            }
            let Some(from) = inner.table.components(parent) else {
                return Err(Errno::ESTALE);
            };
            let (link_git, link) = inner.table.child_contexts(parent, link_name);
            if link_git != GitContext::NotGit {
                return Ok(());
            }
            (from, link)
        };
        for path in symlink_target_paths(&from, target) {
            let parts: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
            if parts.last().is_some_and(|name| has_short_name_shape(name)) {
                return Err(deny(
                    "symlink",
                    &format!("{link_name:?}"),
                    "file-rule-region: refusing a symlink target that spells an NTFS 8.3 short name; \
                     spell the long name",
                ));
            }
            let inner = self.inner.lock().unwrap();
            let Some(context) = rule_context_of_path(inner.table.rules(), &parts) else {
                if enters_gitdir(&parts) {
                    return Err(deny(
                        "symlink",
                        &format!("{link_name:?}"),
                        "file-rule-region: refusing a symlink into a gitdir from the workspace",
                    ));
                }
                continue;
            };
            if let Decision::Deny(reason) =
                authorize_symlink_target(inner.table.rules(), &link, &context)
            {
                return Err(deny("symlink", &format!("{link_name:?}"), reason));
            }
        }
        Ok(())
    }

    fn child_target(&self, parent: u64, name: &OsStr) -> Result<(CString, OwnedFd), Errno> {
        let cname = cstr(name).map_err(to_errno)?;
        let parentfd = self.parent_dir(parent).map_err(to_errno)?;
        Ok((cname, parentfd))
    }

    fn reply_new_entry(
        &self,
        parent: u64,
        name: &OsStr,
        cname: &CString,
        parentfd: &OwnedFd,
        reply: ReplyEntry,
    ) {
        let st = match fstatat(parentfd, cname.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(err) => return reply.error(to_errno(err)),
        };
        // Never a gitdir root: creating one under `modules/` is refused, so nothing this replies
        // for can be one (`is_gitdir_root`).
        let (dev, ino_id) = identity(&st);
        let ino = self
            .inner
            .lock()
            .unwrap()
            .table
            .lookup(parent, name, name, false, dev, ino_id);
        reply.entry(&TTL, &to_file_attr(ino, &st), Generation(0));
    }

    fn remove(&self, parent: u64, name: &OsStr, flags: UnlinkatFlags, reply: ReplyEmpty) {
        let (cname, parentfd) = match self.child_target(parent, name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        match unlinkat(&parentfd, cname.as_c_str(), flags) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    /// The backing fd of an open handle, cloned out from under the lock so the caller can issue its
    /// syscall without holding it. `None` when no handle was supplied or the handle is unknown, so
    /// the caller falls back to resolving by path.
    fn handle_fd(&self, fh: Option<FileHandle>) -> Option<Arc<OwnedFd>> {
        let fh = fh?;
        self.inner
            .lock()
            .unwrap()
            .handles
            .get(&fh.0)
            .map(|handle| handle.fd.clone())
    }

    /// Apply a `setattr` to the object an open handle already refers to, when the kernel sent the
    /// handle.
    ///
    /// - In practice that is `ftruncate`: the one operation whose `iattr` carries `ATTR_FILE`, and
    ///   so reaches the daemon with `FATTR_FH`. It changes the size and nothing else.
    /// - `fchmod`, `fchown` and `futimens` on a descriptor do *not* carry it (they raise no
    ///   `ATTR_FILE`). They arrive without a handle and take the path route below.
    /// - The other fields are still applied here, in case a request ever bundles them with a
    ///   handle.
    /// - Every change lands on that descriptor's own object. That is the correct target after the
    ///   name was unlinked or replaced; [`Self::apply_setattr`] instead re-resolves the stored path
    ///   and refuses a different object, or finds none.
    /// - It needs no `O_NOFOLLOW`, unlike the path form, since nothing is resolved by name here.
    #[allow(clippy::too_many_arguments)] // one per settable attribute; a struct would only rename it
    fn apply_setattr_fd(
        fd: &OwnedFd,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
    ) -> Result<(), NixErrno> {
        if let Some(size) = size {
            ftruncate(fd, size as i64)?;
        }
        if let Some(mode) = mode {
            fchmod(fd, Mode::from_bits_truncate(mode & 0o7777))?;
        }
        if uid.is_some() || gid.is_some() {
            fchown(fd, uid.map(Uid::from_raw), gid.map(Gid::from_raw))?;
        }
        if atime.is_some() || mtime.is_some() {
            futimens(fd, &time_spec(atime), &time_spec(mtime))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)] // one per settable attribute; a struct would only rename it
    fn apply_setattr(
        &self,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
    ) -> Result<(), NixErrno> {
        // Every change lands on a descriptor `open_ino` compared with the node's recorded object,
        // never on the node's name: the name can come to lead to another object while its parent
        // stays the same — a guarded entry under a second name — and a change made by name would
        // reach that object before any comparison. `O_NOFOLLOW` opens a final symlink itself, since
        // a size or mode change arrives for the resolved target and never for the link.
        if let Some(size) = size {
            let fd = self.open_ino(ino, OFlag::O_WRONLY | OFlag::O_NOFOLLOW, OpenFor::Mutating)?;
            ftruncate(&fd, size as i64)?;
        }
        let target = self.open_ino(ino, OFlag::O_PATH | OFlag::O_NOFOLLOW, OpenFor::Mutating)?;
        if let Some(mode) = mode {
            // `fchmod` refuses an `O_PATH` descriptor, and `fchmodat` takes `AT_EMPTY_PATH` only
            // from Linux 6.6 (`fchmodat2`).
            fchmodat(
                AT_FDCWD,
                proc_fd_path(&target).as_c_str(),
                Mode::from_bits_truncate(mode & 0o7777),
                FchmodatFlags::FollowSymlink,
            )?;
        }
        if uid.is_some() || gid.is_some() {
            fchownat(
                &target,
                c"",
                uid.map(Uid::from_raw),
                gid.map(Gid::from_raw),
                AtFlags::AT_EMPTY_PATH,
            )?;
        }
        if atime.is_some() || mtime.is_some() {
            // nix's `utimensat` has no `AT_EMPTY_PATH`, and `futimens` refuses an `O_PATH` descriptor.
            let times = [*time_spec(atime).as_ref(), *time_spec(mtime).as_ref()];
            let result = unsafe {
                libc::utimensat(
                    target.as_raw_fd(),
                    c"".as_ptr(),
                    times.as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            };
            if result != 0 {
                return Err(NixErrno::last());
            }
        }
        Ok(())
    }
}

/// The path of an `O_PATH` descriptor's object, for a call that takes a path and no `AT_EMPTY_PATH`.
/// Resolving it reaches the descriptor's object whatever its names lead to by now.
fn proc_fd_path(fd: &OwnedFd) -> CString {
    CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).expect("digits hold no NUL")
}

/// Whether `name` has the shape of an NTFS 8.3 short name, `VSCODE~1` or `NODE_M~1.JSO`: a base
/// of at most eight characters ending in `~` and digits, and an extension of at most three, both
/// of characters an 8.3 name allows. Only such a name stands for a long one, so an editor's backup
/// `notes.md~` costs no directory scan, and a long name such as `a.b~1.txt` keeps its own spelling.
/// - Letters of either case pass, since the drive mount resolves a short name without case.
/// - A character above ASCII passes: NTFS keeps a character its OEM code page holds, as in
///   `SÉLECT~1.LNK`. A name that is not UTF-8 counts its bytes instead.
/// - A double-byte code page counts such a character twice, so the shape over-accepts there. A
///   lookup then scans the directory for nothing, and a symlink target spelled that way is
///   refused.
fn has_short_name_shape(name: &[u8]) -> bool {
    let (base, extension) = match name.iter().rposition(|&byte| byte == b'.') {
        Some(dot) => (&name[..dot], &name[dot + 1..]),
        None => (name, &name[..0]),
    };
    let digits = base
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let allowed = |byte: &u8| {
        byte.is_ascii_alphanumeric() || !byte.is_ascii() || b"!#$%&'()-@^_`{}~".contains(byte)
    };
    let characters =
        |bytes: &[u8]| std::str::from_utf8(bytes).map_or(bytes.len(), |text| text.chars().count());
    digits > 0
        && base.len() > digits
        && base[base.len() - digits - 1] == b'~'
        && characters(base) <= 8
        && characters(extension) <= 3
        && base.iter().chain(extension).all(allowed)
}

/// The sibling of `name` in `parentfd` that is the backing object `st`, if any: the long name an
/// 8.3 short name stands for ([`KoAgentFs::policy_name`]). A sibling without a short name's shape
/// comes first, and a shaped one only when no other matches, since a long name can have the shape
/// too. An unreadable directory has none to offer, and the name stays its own. Any other error
/// leaves the long name unknown, so it is returned instead of a guess.
fn long_name_sibling(
    parentfd: &OwnedFd,
    name: &OsStr,
    st: &FileStat,
) -> Result<Option<OsString>, NixErrno> {
    let mut dir = match Dir::openat(
        parentfd,
        c".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) {
        Ok(dir) => dir,
        Err(NixErrno::EACCES) => return Ok(None),
        Err(err) => return Err(err),
    };
    let mut shaped = None;
    for entry in dir.iter() {
        let entry = entry?;
        let sibling = entry.file_name();
        let sibling_bytes = sibling.to_bytes();
        if sibling_bytes == name.as_bytes() || sibling_bytes == b"." || sibling_bytes == b".." {
            continue;
        }
        match fstatat(parentfd, sibling, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(sibling_st) if identity(&sibling_st) == identity(st) => {
                let found = OsStr::from_bytes(sibling_bytes).to_os_string();
                if !has_short_name_shape(sibling_bytes) {
                    return Ok(Some(found));
                }
                shaped.get_or_insert(found);
            }
            Ok(_) | Err(NixErrno::ENOENT) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(shaped)
}

/// The `open`/`create` flags the FUSE backend passes on to the backing store, out of the flags the
/// caller asked for. It is an allowlist, so a flag nobody reasoned about never reaches a backing
/// fd:
///
///   - the access mode, so the handle is no wider than what was asked, and a newly created
///     write-only file does not fail the daemon's own read permission;
///   - `O_EXCL`, which is what makes `open(O_CREAT | O_EXCL)` a lock at all. Without it every
///     contender succeeds. `<gitdir>/index.lock` uses exactly that pattern, so two concurrent
///     sessions of a workspace would each believe they held the index;
///   - `O_TRUNC`, the caller's own request to start from an empty file;
///   - `O_APPEND`, without which an append is not one:
///     - The kernel computes an appending write's offset from the size it has cached. It refreshes
///       that size first *only* when writeback caching is on: the kernel's `fuse_cache_write_iter`
///       puts the refresh inside `if (fc->writeback_cache)`.
///     - This filesystem turns writeback off, deliberately and permanently (`doc/architecture.md`,
///       "Coherency"). So after the host grows the file, that offset is stale, and a `pwrite` there
///       overwrites the bytes it should have followed.
///     - Passing the flag on puts the guarantee where POSIX puts it, in the backing filesystem. git
///       appends its reflogs.
///     - [`Filesystem::write`] is the other half: an `O_APPEND` fd must be written with `write`,
///       because on Linux `pwrite` on one appends whatever offset it was given.
///
/// `O_SYNC` and `O_DSYNC` are left out deliberately, though they are the pair most likely to look
/// like an oversight. The kernel already ends a write with `generic_write_sync`, which arrives in
/// this filesystem's own `fsync`. Passing them to the backing fd would add a second flush per
/// write, not a guarantee. That reasoning holds only while `fsync` really syncs, which is
/// [`Filesystem::fsync`]'s own subject. Every other flag, such as `O_DIRECT` or `O_NOATIME`, is
/// behavior nobody reasoned about, and the allowlist keeps it out as the platform adds flags.
fn passthrough_flags(flags: i32) -> OFlag {
    let mut oflag = OFlag::from_bits_truncate(flags & libc::O_ACCMODE);
    for carried in [OFlag::O_EXCL, OFlag::O_TRUNC, OFlag::O_APPEND] {
        if flags & carried.bits() != 0 {
            oflag |= carried;
        }
    }
    oflag
}

/// A requested timestamp as `utimensat` wants it. `None` leaves the field alone (`UTIME_OMIT`), so
/// setting one of the pair does not clobber the other. A time before the epoch is carried as the
/// negative seconds and positive nanoseconds a `timespec` is defined in rather than clamped to the
/// epoch: extracting an archive of pre-1970 files is the ordinary way to meet one, and clamping
/// would silently rewrite the very timestamp the extraction is restoring.
fn time_spec(value: Option<TimeOrNow>) -> TimeSpec {
    match value {
        None => TimeSpec::UTIME_OMIT,
        Some(TimeOrNow::Now) => TimeSpec::UTIME_NOW,
        Some(TimeOrNow::SpecificTime(time)) => match time.duration_since(UNIX_EPOCH) {
            Ok(since) => TimeSpec::new(since.as_secs() as i64, since.subsec_nanos() as i64),
            // `duration_since` reports the magnitude when the time is the earlier one. A
            // `timespec`'s nanoseconds are always positive, so a fractional second borrows one.
            Err(before) => {
                let magnitude = before.duration();
                match (magnitude.as_secs() as i64, magnitude.subsec_nanos() as i64) {
                    (secs, 0) => TimeSpec::new(-secs, 0),
                    (secs, nanos) => TimeSpec::new(-secs - 1, 1_000_000_000 - nanos),
                }
            }
        },
    }
}

/// Full lines up to the cap; then one notice; then a counted summary every thousandth. DENY lines
/// are attacker-triggerable, so an uncapped log is a disk-filling primitive against the podman machine or Linux host —
/// the *count* keeps growing in the summaries, so the audit trail loses detail, never magnitude.
const DENY_LOG_CAP: u64 = 10_000;

static DENIALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Debug, PartialEq, Eq)]
enum DenyLog {
    Full,
    CapNotice,
    Summary,
    Silent,
}

fn deny_log_action(nth: u64) -> DenyLog {
    if nth <= DENY_LOG_CAP {
        DenyLog::Full
    } else if nth == DENY_LOG_CAP + 1 {
        DenyLog::CapNotice
    } else if nth.is_multiple_of(1_000) {
        DenyLog::Summary
    } else {
        DenyLog::Silent
    }
}

/// One structured denial line. Names are rendered with `{:?}` so control characters in an
/// attacker-chosen name are escaped, never injected as fake log lines. Never logs file contents.
/// `t=` is Unix seconds — enough to correlate a denial with a session or an incident, without
/// pulling a time-formatting dependency into the audited build.
fn deny(op: &str, target: &str, reason: &str) -> Errno {
    let nth = DENIALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    match deny_log_action(nth) {
        DenyLog::Full => eprintln!(
            "DENY t={} op={op} target={target} reason={reason}",
            unix_seconds()
        ),
        DenyLog::CapNotice => eprintln!(
            "DENY t={} log cap reached ({DENY_LOG_CAP} lines); further denials are counted, and \
             every thousandth logs the running total",
            unix_seconds()
        ),
        DenyLog::Summary => eprintln!("DENY t={} suppressed; total={nth}", unix_seconds()),
        DenyLog::Silent => {}
    }
    Errno::EPERM
}

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_secs())
        .unwrap_or(0)
}

fn to_errno(err: NixErrno) -> Errno {
    Errno::from_i32(err as i32)
}

/// Whether a symlink `target`, created in a directory `depth` components below the workspace root,
/// has the *syntax* of a portable one: relative, and never climbing above the directory it is
/// created in by more than that directory's own depth. `symlink` has the why.
///
/// It tests syntax conservatively and decides nothing about meaning. It errs in both directions
/// rather than claim a meaning it cannot compute:
///
///   - it accepts a target whose own components are symlinks the host may resolve differently,
///     since it walks the target as text and resolves nothing;
///   - it refuses every absolute target, including one under the workspace root's own path. That
///     is right where the host has the workspace root at another path (Windows, `/mnt/<drive>/...`
///     in here), and needlessly strict where the workspace root is mounted at its host path.
///
/// A FUSE backend serving an unknown host layout can judge syntax. The second direction is the one
/// that matters: a caching program plants the container's own store path, which may not exist in a
/// host layout this side never sees.
///
/// So this is a portability rule, not a containment one. Containment is `RESOLVE_IN_ROOT` on every
/// path the daemon itself resolves, and the daemon does not resolve this one.
///
/// A target spelled with `\` or `:` is one name here and passes. On a Windows drive mount, WSL
/// wrote each measured target (`..\..\x`, `..\.git`, `C:\Windows`) as a WSL symlink, which
/// Windows does not follow, so Windows did not read any of them as a path either
/// (`doc/verification-log.md`, "A symlink target spelled with Windows separators").
///
/// Know this limit before relying on the rule:
/// - `depth` is judged once, where the link is created, but a relative target is read again from
///   whichever directory holds the link.
/// - Moving the link, adding a shallower name for it with `link`, or moving a directory above it
///   points it against a depth this never saw, and it can then resolve outside the workspace.
/// - Neither `rename` nor `link` judges again, and that is not an oversight. Doing it for a
///   directory means walking everything under it on every rename, at a cost this rule is not worth.
/// - This refuses a target written in a non-portable syntax: the accidental program behavior the
///   rule is aimed at. A session that sets out to leave a link that resolves elsewhere still can.
fn target_has_portable_syntax(target: &Path, depth: usize) -> bool {
    let mut at = depth;
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match at.checked_sub(1) {
                Some(up) => at = up,
                None => return false,
            },
            Component::Normal(_) => at += 1,
            // Absolute: refused on the syntax alone, with nothing resolved or interpreted.
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

fn cstr(name: &OsStr) -> Result<CString, NixErrno> {
    CString::new(name.as_bytes()).map_err(|_| NixErrno::EINVAL)
}

fn system_time(secs: i64, nsecs: i64) -> SystemTime {
    let nsecs = nsecs.clamp(0, 999_999_999) as u32;
    if secs >= 0 {
        UNIX_EPOCH
            .checked_add(Duration::new(secs as u64, nsecs))
            .unwrap_or(UNIX_EPOCH)
    } else {
        // `time_spec`'s mirror: negative seconds carry positive nanoseconds, so a nonzero
        // nanosecond field means the magnitude is one second less than the seconds field.
        // `unsigned_abs` because `i64::MIN` has no positive counterpart to negate.
        let magnitude = if nsecs == 0 {
            Duration::new(secs.unsigned_abs(), 0)
        } else {
            Duration::new(secs.unsigned_abs() - 1, 1_000_000_000 - nsecs)
        };
        UNIX_EPOCH.checked_sub(magnitude).unwrap_or(UNIX_EPOCH)
    }
}

fn file_type(mode: u32) -> FileType {
    match mode & libc::S_IFMT {
        libc::S_IFDIR => FileType::Directory,
        libc::S_IFREG => FileType::RegularFile,
        libc::S_IFLNK => FileType::Symlink,
        libc::S_IFIFO => FileType::NamedPipe,
        libc::S_IFSOCK => FileType::Socket,
        libc::S_IFCHR => FileType::CharDevice,
        libc::S_IFBLK => FileType::BlockDevice,
        _ => FileType::RegularFile,
    }
}

/// The backing object's identity, `(st_dev, st_ino)`, as [`InodeTable::lookup`] compares it to
/// tell a live object from a replacement left at the same name. The casts matter on exactly one
/// arch each: `dev_t`/`ino_t` are already `u64` on some targets and narrower on others.
#[allow(clippy::unnecessary_cast)]
fn identity(st: &FileStat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

/// Build the reply attributes from a backing `stat`, but with *our* inode number, not the backing
/// one — the kernel addresses us by the number we assigned.
fn to_file_attr(ino: u64, st: &FileStat) -> FileAttr {
    // st_nlink is u32 on aarch64 but u64 on x86_64, so the cast is only redundant on one arch.
    #[allow(clippy::unnecessary_cast)]
    let nlink = st.st_nlink as u32;
    FileAttr {
        ino: INodeNo(ino),
        size: st.st_size as u64,
        blocks: st.st_blocks as u64,
        atime: system_time(st.st_atime, st.st_atime_nsec),
        mtime: system_time(st.st_mtime, st.st_mtime_nsec),
        ctime: system_time(st.st_ctime, st.st_ctime_nsec),
        crtime: UNIX_EPOCH,
        kind: file_type(st.st_mode),
        perm: (st.st_mode & 0o7777) as u16,
        nlink,
        uid: st.st_uid,
        gid: st.st_gid,
        rdev: st.st_rdev as u32,
        blksize: st.st_blksize as u32,
        flags: 0,
    }
}

fn dir_type(kind: nix::dir::Type) -> FileType {
    use nix::dir::Type;
    match kind {
        Type::Directory => FileType::Directory,
        Type::File => FileType::RegularFile,
        Type::Symlink => FileType::Symlink,
        Type::Fifo => FileType::NamedPipe,
        Type::Socket => FileType::Socket,
        Type::CharacterDevice => FileType::CharDevice,
        Type::BlockDevice => FileType::BlockDevice,
    }
}

/// The [`FileType`] of a directory entry: the scan's `d_type` when the backing supplied one, and a
/// no-follow `stat` through the directory fd when it did not (`DT_UNKNOWN`).
///
/// - `DT_UNKNOWN` says the backing gave no type, not that the entry is a regular file, so the
///   fallback finds the type.
/// - A `stat` error is returned, not turned into a type. `opendir` drops an entry that disappeared
///   in between (`ENOENT`) and fails the listing on any other error. So an existing directory or
///   symlink the daemon cannot `stat` is never listed as a regular file.
fn entry_kind(
    dirfd: impl std::os::fd::AsFd,
    name: &OsStr,
    d_type: Option<nix::dir::Type>,
) -> Result<FileType, NixErrno> {
    match d_type {
        Some(d_type) => Ok(dir_type(d_type)),
        None => {
            let st = fstatat(dirfd, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
            Ok(file_type(st.st_mode))
        }
    }
}

// Mutation coverage. Every FUSE operation that can change the filesystem is
// accounted for one of two ways:
//
//   - implemented below and checked by `policy` before it touches the backing store, or
//   - left unimplemented, so it fails closed with fuser's default ENOSYS — setxattr, removexattr,
//     fallocate, copy_file_range, ioctl, tmpfile. (Not every fuser default fails: its `open`
//     default succeeds. So check the default of each op a fuser upgrade adds. For the xattr family
//     the kernel rewrites that ENOSYS to ENOTSUP, and for tmpfile to EOPNOTSUPP, and stops sending
//     the op, which changes what a caller sees but not what reaches the backing store: nothing.)
//
// The implemented ops and what each checks:
//
//   create, mkdir, mknod, symlink  the `.git` name rule + destination classification (allow_create)
//   link                           source (refuse aliasing a protected inode out) AND destination
//   unlink, rmdir                  the target child's classification
//   rename                         source (RenameFrom) and destination; RENAME_EXCHANGE both ways
//   setattr (chmod/chown/truncate) the target inode's classification
//   open (write intent)            classification; write() then uses the already-authorized handle
//
// Each check covers the file rules too, at the same targets: a read-only name refuses every one, an
// immovable name refuses its rename, its unlink and every creation but `mkdir`; `rename` and `link`
// also refuse moving a directory or symlink out of a writable region, and `symlink` a target into
// one.
//
// So no mutation skips the policy: unimplemented ops fail, and every implemented op is checked on
// *all* of its targets. Reads (lookup/getattr/read/readdir/readlink) are never checked. This shows
// only that mutations reach the policy; whether the *policy* is complete is
// `ko-agent-fs/policy/doc/git-metadata.md`, resting on the git-behavior premises it records under
// "Premises".
impl Filesystem for KoAgentFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> std::io::Result<()> {
        // fuser replies after this returns, so this `took_us` alone ends before the reply.
        let _trace = self.trace(|| "op=init".to_string());
        // Refused rather than degraded: `doc/architecture.md`, "Coherency". Why this rather than
        // `FOPEN_DIRECT_IO`: `doc/TODO.md`, "Non-TODOs".
        //
        // Not `FUSE_HANDLE_KILLPRIV_V2`: it would make the daemon clear suid, sgid and
        // `security.capability`, and `open`, `create` and `setattr` ignore `kill_suid_gid`.
        if config
            .add_capabilities(InitFlags::FUSE_AUTO_INVAL_DATA)
            .is_err()
        {
            eprintln!(
                "ko-agent-fs-fuse: this kernel does not offer FUSE AUTO_INVAL_DATA, so cached and\n\
                 mmap'd pages could lag a host write; refusing to mount rather than serve a stale\n\
                 view. Update the kernel the daemon runs on, the podman machine's or the Linux\n\
                 host's, then relaunch."
            );
            return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
        }
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let _trace = self.trace(|| {
            format!(
                "op=lookup parent={} name={name:?}",
                self.traced_node(parent.0),
            )
        });
        let cname = match cstr(name) {
            Ok(value) => value,
            Err(err) => return reply.error(to_errno(err)),
        };
        let dirfd = match self.open_ino(
            parent.0,
            OFlag::O_PATH | OFlag::O_DIRECTORY,
            OpenFor::Reading,
        ) {
            Ok(fd) => fd,
            Err(err) => return reply.error(to_errno(err)),
        };
        let st = match fstatat(&dirfd, cname.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(err) => return reply.error(to_errno(err)),
        };
        let root = self.is_gitdir_root(parent.0, &dirfd, name, &st);
        let policy_name = match self.policy_name(&self.context(parent.0), &dirfd, name, &st) {
            Ok(policy_name) => policy_name,
            Err(err) => return reply.error(to_errno(err)),
        };
        let (dev, ino_id) = identity(&st);
        let ino = self.inner.lock().unwrap().table.lookup(
            parent.0,
            name,
            &policy_name,
            root,
            dev,
            ino_id,
        );
        reply.entry(&TTL, &to_file_attr(ino, &st), Generation(0));
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        let _trace = self.trace(|| {
            format!(
                "op=forget ino={} nlookup={nlookup}",
                self.traced_node(ino.0),
            )
        });
        self.inner.lock().unwrap().table.forget(ino.0, nlookup);
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let _trace = self.trace(|| {
            format!(
                "op=getattr ino={} handle={}",
                self.traced_node(ino.0),
                fh.is_some(),
            )
        });
        // Some getattrs carry a handle (`FUSE_GETATTR_FH`).
        // - The one that matters is the kernel refreshing attributes before a cached read, since it
        //   decides whether to keep the page cache.
        // - `fstat` on the backing fd answers for the object that descriptor opened. So a read on a
        //   file whose name was unlinked or replaced still refreshes against the right object,
        //   instead of failing to resolve the name again.
        // - A plain `fstat(2)` carries no handle (its getattr reaches the daemon with no file). It
        //   takes the path route below, and on an unlinked name still fails with `ENOENT`. That is
        //   a limit of the path model, which this does not remove.
        // - Without a handle, `O_PATH | O_NOFOLLOW` stats the named object, a symlink itself
        //   included.
        if let Some(fd) = self.handle_fd(fh) {
            return match fstat(fd.as_ref()) {
                Ok(st) => reply.attr(&TTL, &to_file_attr(ino.0, &st)),
                Err(err) => reply.error(to_errno(err)),
            };
        }
        match self.open_ino_with_stat(ino.0, OFlag::O_PATH | OFlag::O_NOFOLLOW, OpenFor::Reading) {
            Ok((_, st)) => reply.attr(&TTL, &to_file_attr(ino.0, &st)),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let _trace = self.trace(|| format!("op=readlink ino={}", self.traced_node(ino.0)));
        let (parent, name) = match self.inner.lock().unwrap().table.parent_and_name(ino.0) {
            Some(pair) => pair,
            None => return reply.error(Errno::EINVAL),
        };
        let cname = match cstr(&name) {
            Ok(value) => value,
            Err(err) => return reply.error(to_errno(err)),
        };
        let dirfd =
            match self.open_ino(parent, OFlag::O_PATH | OFlag::O_DIRECTORY, OpenFor::Reading) {
                Ok(fd) => fd,
                Err(err) => return reply.error(to_errno(err)),
            };
        match nix::fcntl::readlinkat(&dirfd, cname.as_c_str()) {
            Ok(target) => reply.data(target.as_bytes()),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=open ino={} flags={:#o}",
                self.traced_node(ino.0),
                flags.0,
            )
        });
        let accmode = flags.0 & libc::O_ACCMODE;
        let appending = flags.0 & libc::O_APPEND != 0;
        let wants_write =
            accmode == libc::O_WRONLY || accmode == libc::O_RDWR || (flags.0 & libc::O_TRUNC) != 0;

        // The write check: opening a protected target for writing is where mutation is refused, so
        // a subsequent write() on the returned handle never needs re-checking.
        if wants_write && let Err(err) = self.allow_ino(ino.0, Mutation::Write, "open-write") {
            return reply.error(err);
        }

        let open_for = if wants_write {
            OpenFor::Mutating
        } else {
            OpenFor::Reading
        };
        let fd = match self.open_ino(ino.0, passthrough_flags(flags.0), open_for) {
            Ok(fd) => fd,
            Err(err) => return reply.error(to_errno(err)),
        };
        let mut inner = self.inner.lock().unwrap();
        let fh = inner.next_fh;
        inner.next_fh += 1;
        inner.handles.insert(
            fh,
            Handle {
                fd: Arc::new(fd),
                append: appending,
            },
        );
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=read ino={} offset={offset} size={size}",
                self.traced_node(ino.0),
            )
        });
        let handle = self
            .inner
            .lock()
            .unwrap()
            .handles
            .get(&fh.0)
            .map(|h| h.fd.clone());
        let fd = match handle {
            Some(fd) => fd,
            None => return reply.error(Errno::EBADF),
        };
        let mut buf = vec![0u8; size as usize];
        match pread(fd.as_ref(), &mut buf, offset as i64) {
            Ok(read) => reply.data(&buf[..read]),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| format!("op=release ino={}", self.traced_node(ino.0)));
        self.inner.lock().unwrap().handles.remove(&fh.0);
        reply.ok();
    }

    /// Take one snapshot of the directory, into the handle, so a `readdir` scan is stable.
    ///
    /// - Re-reading the directory on every call, and paging by index into a *changing* list,
    ///   silently skips or repeats entries when the tree moves during a scan. A large directory
    ///   also makes it O(n²).
    /// - POSIX leaves it unspecified whether a scan sees entries added after `opendir`, so a
    ///   snapshot is allowed.
    /// - The *next* `opendir` sees the new state, and attributes stay current because their TTL is
    ///   zero.
    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let _trace = self.trace(|| format!("op=opendir ino={}", self.traced_node(ino.0)));
        let fd = match self.open_ino(
            ino.0,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            OpenFor::Reading,
        ) {
            Ok(fd) => fd,
            Err(err) => return reply.error(to_errno(err)),
        };
        let mut dir = match Dir::from_fd(fd) {
            Ok(dir) => dir,
            Err(err) => return reply.error(to_errno(err)),
        };

        // The iterator borrows `dir` mutably, so type resolution for the entries the backing left
        // as `DT_UNKNOWN` waits until the scan is collected and that borrow is released.
        let mut scanned = Vec::new();
        for entry in dir.iter() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => return reply.error(to_errno(err)),
            };
            scanned.push((
                entry.ino(),
                entry.file_type(),
                OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string(),
            ));
        }

        let mut entries = Vec::with_capacity(scanned.len());
        for (ino, d_type, name) in scanned {
            let kind = match entry_kind(&dir, name.as_os_str(), d_type) {
                Ok(kind) => kind,
                // Listed by the scan but gone before the `stat` — a racing unlink. Drop it rather
                // than list a phantom, and do not fail the directory for one vanished child.
                Err(NixErrno::ENOENT) => continue,
                // Any other failure to determine the type (a directory the daemon may list but not
                // search, say) is surfaced, never turned into a guessed `RegularFile`.
                Err(err) => return reply.error(to_errno(err)),
            };
            entries.push(DirEntry { ino, kind, name });
        }

        let mut inner = self.inner.lock().unwrap();
        let fh = inner.next_fh;
        inner.next_fh += 1;
        inner.dirs.insert(fh, Arc::new(entries));
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let _trace =
            self.trace(|| format!("op=readdir ino={} offset={offset}", self.traced_node(ino.0)));
        let entries = self.inner.lock().unwrap().dirs.get(&fh.0).cloned();
        let Some(entries) = entries else {
            return reply.error(Errno::EBADF);
        };

        for (index, entry) in entries.iter().enumerate().skip(offset as usize) {
            // The offset handed back is the cookie for the *next* entry.
            if reply.add(
                INodeNo(entry.ino),
                index as u64 + 1,
                entry.kind,
                &entry.name,
            ) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| format!("op=releasedir ino={}", self.traced_node(ino.0)));
        self.inner.lock().unwrap().dirs.remove(&fh.0);
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=create parent={} name={name:?} flags={flags:#o}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_create(parent.0, name, "create") {
            return reply.error(err);
        }
        let (cname, parentfd) = match self.child_target(parent.0, name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        // The kernel sends `CREATE` after a lookup found nothing. So an entry here now arrived in
        // between, and nothing has classified it.
        // - Reopening it would skip the identity check `lookup` makes (`policy_name`): a host's new
        //   `.git` pointer file under a second name would open for writing. `O_EXCL` on the backing
        //   open refuses any such entry.
        // - A caller that did not ask for `O_EXCL` must still reopen an existing allowed file.
        //   `ESTALE` does that: the kernel walks the path once more (`do_filp_open`,
        //   `LOOKUP_REVAL`), its lookup finds and classifies the entry, and an `OPEN` follows.
        // - `O_NOFOLLOW` stops a symlink planted at the target from sending the create elsewhere.
        let caller_asked_excl = flags & libc::O_EXCL != 0;
        let how = OpenHow::new()
            .flags(
                passthrough_flags(flags)
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
            )
            .mode(Mode::from_bits_truncate(mode & !umask & 0o7777))
            .resolve(
                ResolveFlag::RESOLVE_IN_ROOT
                    | ResolveFlag::RESOLVE_NO_MAGICLINKS
                    | ResolveFlag::RESOLVE_NO_SYMLINKS,
            );
        let fd = match openat2(&parentfd, cname.as_c_str(), how) {
            Ok(fd) => fd,
            Err(NixErrno::EEXIST) if !caller_asked_excl => return reply.error(Errno::ESTALE),
            Err(err) => return reply.error(to_errno(err)),
        };
        let st = match fstat(&fd) {
            Ok(st) => st,
            Err(err) => return reply.error(to_errno(err)),
        };
        let (dev, ino_id) = identity(&st);
        let mut inner = self.inner.lock().unwrap();
        let ino = inner.table.lookup(parent.0, name, name, false, dev, ino_id);
        let fh = inner.next_fh;
        inner.next_fh += 1;
        inner.handles.insert(
            fh,
            Handle {
                fd: Arc::new(fd),
                append: flags & libc::O_APPEND != 0,
            },
        );
        drop(inner);
        reply.created(
            &TTL,
            &to_file_attr(ino, &st),
            Generation(0),
            FileHandle(fh),
            FopenFlags::empty(),
        );
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=mkdir parent={} name={name:?}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_create(parent.0, name, "mkdir") {
            return reply.error(err);
        }
        let (cname, parentfd) = match self.child_target(parent.0, name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        if let Err(err) = mkdirat(
            &parentfd,
            cname.as_c_str(),
            Mode::from_bits_truncate(mode & !umask & 0o7777),
        ) {
            return reply.error(to_errno(err));
        }
        self.reply_new_entry(parent.0, name, &cname, &parentfd, reply);
    }

    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        rdev: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=mknod parent={} name={name:?}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_create(parent.0, name, "mknod") {
            return reply.error(err);
        }
        let (cname, parentfd) = match self.child_target(parent.0, name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        let kind = SFlag::from_bits_truncate(mode & libc::S_IFMT);
        // A FIFO on the macOS podman machine's share hangs the machine once its times reach libkrun, whose
        // passthrough `setattr` opens the FIFO and waits for a writer that never comes, with the
        // share's one worker thread (`doc/upstream-issues.md`, "Setting a FIFO's times blocks the
        // macOS virtio-fs server"). None comes to be through this mount, on every platform, and
        // `setattr` refuses the times of one the host made.
        if kind == SFlag::S_IFIFO {
            return reply.error(deny("mknod", &format!("{name:?}"), "fifo"));
        }
        let perm = Mode::from_bits_truncate(mode & !umask & 0o7777);
        if let Err(err) = mknodat(&parentfd, cname.as_c_str(), kind, perm, rdev as libc::dev_t) {
            return reply.error(to_errno(err));
        }
        self.reply_new_entry(parent.0, name, &cname, &parentfd, reply);
    }

    fn symlink(
        &self,
        _req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=symlink parent={} name={link_name:?}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_create(parent.0, link_name, "symlink") {
            return reply.error(err);
        }
        // This is not a Git policy decision. The kernel resolves the target, and the resolved path
        // is classified by its own names (the file rules do judge a target: `allow_symlink_target`,
        // below). But a symlink target is the only content the session writes that the host's own
        // kernel later follows as a path, with the user's privileges and without anything having
        // to run. `target_has_portable_syntax` has the syntax this accepts and where that syntax is
        // only an approximation; SECURITY.md, "The workspace", has the threat.
        //
        // This affects programs that cache outside the workspace and link into it. sbt 2 is the
        // measured case:
        // - Unrefused, sbt writes a build-cache hit as links into its own store, the class files
        //   included: `~/.cache/sbt/v2/cas` in here, `~/Library/Caches/sbt/v2/cas` on the host.
        //   Neither side has the other's store.
        // - Measured in the direction the refusal still allows: over the host's links, a compile in
        //   a session dies with `NoSuchFileException` writing its own class files. A write through
        //   a link whose target directory is absent cannot create the target
        //   (`doc/verification-log.md`, "sbt over dangling cache links").
        // - What the host's compile does over a session's links is not measured: the refusal
        //   leaves none.
        // - Refused, sbt's `DiskActionCacheStore` matches the `Operation not permitted` this
        //   returns, stops linking for the session, and copies out of the store instead. Builds
        //   keep working; the cost is a copy per cached output instead of a link.
        let depth = match self.inner.lock().unwrap().table.components(parent.0) {
            Some(components) => components.len(),
            None => return reply.error(Errno::ESTALE),
        };
        if !target_has_portable_syntax(target, depth) {
            return reply.error(deny(
                "symlink",
                &format!("{link_name:?}"),
                "nonportable-target-syntax: refusing a target that is absolute or climbs above \
                 the workspace root",
            ));
        }
        if let Err(err) = self.allow_symlink_target(parent.0, link_name, target) {
            return reply.error(err);
        }
        let (cname, parentfd) = match self.child_target(parent.0, link_name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        if let Err(err) = symlinkat(target, &parentfd, cname.as_c_str()) {
            return reply.error(to_errno(err));
        }
        self.reply_new_entry(parent.0, link_name, &cname, &parentfd, reply);
    }

    fn link(
        &self,
        _req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=link ino={} parent={} name={newname:?}",
                self.traced_node(ino.0),
                self.traced_node(newparent.0),
            )
        });
        // Source-side too (`ko-agent-fs/policy/doc/git-metadata.md`, "Operations that make these
        // mutations").
        if let Err(err) = self.allow_ino(ino.0, Mutation::Link, "link-source") {
            return reply.error(err);
        }
        if let Err(err) = self.allow_create(newparent.0, newname, "link") {
            return reply.error(err);
        }
        let (newcname, newparentfd) = match self.child_target(newparent.0, newname) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        // The source by descriptor, for `apply_setattr`'s reason: linking the node's name would
        // alias whatever that name leads to by now. `AT_EMPTY_PATH` needs `CAP_DAC_READ_SEARCH`
        // here, and the descriptor's `/proc` path, followed, does not; it links a symlink itself.
        let (source, source_st) = match self.open_ino_with_stat(
            ino.0,
            OFlag::O_PATH | OFlag::O_NOFOLLOW,
            OpenFor::Mutating,
        ) {
            Ok(pair) => pair,
            Err(err) => return reply.error(to_errno(err)),
        };
        // A hard link of a symlink is a second copy of its relative target, read from wherever the
        // new name is: the region check a rename gets (`allow_region_move`).
        if source_st.st_mode & libc::S_IFMT == libc::S_IFLNK {
            let inner = self.inner.lock().unwrap();
            let from = inner
                .table
                .get(ino.0)
                .map(|node| (node.git.clone(), node.rule.clone()));
            let (to_git, to) = inner.table.child_contexts(newparent.0, newname);
            if let Some((from_git, from)) = from
                && let Decision::Deny(reason) =
                    authorize_region_move(inner.table.rules(), (&from_git, &from), (&to_git, &to))
            {
                return reply.error(deny("link", &format!("{newname:?}"), reason));
            }
        }
        if let Err(err) = linkat(
            AT_FDCWD,
            proc_fd_path(&source).as_c_str(),
            &newparentfd,
            newcname.as_c_str(),
            AtFlags::AT_SYMLINK_FOLLOW,
        ) {
            return reply.error(to_errno(err));
        }
        self.reply_new_entry(newparent.0, newname, &newcname, &newparentfd, reply);
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let _trace = self.trace(|| {
            format!(
                "op=unlink parent={} name={name:?}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_child(parent.0, name, Mutation::Unlink, "unlink") {
            return reply.error(err);
        }
        self.remove(parent.0, name, UnlinkatFlags::NoRemoveDir, reply);
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let _trace = self.trace(|| {
            format!(
                "op=rmdir parent={} name={name:?}",
                self.traced_node(parent.0),
            )
        });
        if let Err(err) = self.allow_child(parent.0, name, Mutation::Rmdir, "rmdir") {
            return reply.error(err);
        }
        self.remove(parent.0, name, UnlinkatFlags::RemoveDir, reply);
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=rename parent={} name={name:?} newparent={} newname={newname:?} flags={:#x}",
                self.traced_node(parent.0),
                self.traced_node(newparent.0),
                flags.bits(),
            )
        });
        let exchange = flags.bits() & libc::RENAME_EXCHANGE != 0;
        if let Err(err) = self.allow_child(parent.0, name, Mutation::RenameFrom, "rename-from") {
            return reply.error(err);
        }
        if let Err(err) = self.allow_create(newparent.0, newname, "rename-to") {
            return reply.error(err);
        }
        if let Err(err) =
            self.allow_region_move(parent.0, name, newparent.0, newname, "rename-from")
        {
            return reply.error(err);
        }
        if exchange {
            if let Err(err) =
                self.allow_child(newparent.0, newname, Mutation::RenameFrom, "rename-from")
            {
                return reply.error(err);
            }
            if let Err(err) = self.allow_create(parent.0, name, "rename-to") {
                return reply.error(err);
            }
            if let Err(err) =
                self.allow_region_move(newparent.0, newname, parent.0, name, "rename-from")
            {
                return reply.error(err);
            }
        }
        let (cname, parentfd) = match self.child_target(parent.0, name) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        let (newcname, newparentfd) = match self.child_target(newparent.0, newname) {
            Ok(pair) => pair,
            Err(err) => return reply.error(err),
        };
        // The raw syscall, not a libc wrapper. nix compiles its `renameat2` only for glibc, and the
        // static-musl release links Rust's *bundled* musl libc.a, which lacks the wrapper — the
        // symbol is absent at link time even though the libc crate declares it. The syscall itself
        // is in every kernel since 3.15, which is the actual dependency. The kernel rejects flags it
        // does not know, so FUSE's flag word passes through unfiltered.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                parentfd.as_raw_fd(),
                cname.as_ptr(),
                newparentfd.as_raw_fd(),
                newcname.as_ptr(),
                flags.bits() as libc::c_uint,
            )
        };
        if result == 0 {
            reply.ok()
        } else {
            reply.error(Errno::from_i32(NixErrno::last_raw()))
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=setattr ino={} handle={}",
                self.traced_node(ino.0),
                fh.is_some(),
            )
        });
        // The check classifies the *inode* (`allow_ino`, name-derived and stable), so it holds
        // whether or not a handle accompanies this call. A write handle was already authorized at
        // `open`; this covers the rest — a `chmod`/`chown`/`touch` on a read handle, and every
        // path-based change.
        if let Err(err) = self.allow_ino(ino.0, Mutation::SetAttr, "setattr") {
            return reply.error(err);
        }
        // A FIFO's times never reach the backing share (`mknod` above explains why): `touch` sends them
        // by `utimensat`, and the kernel sends them itself after a write through the FIFO, when it
        // flushes the inode's changed times to this daemon (`fs/fuse/file.c`, `fuse_write_inode`),
        // the one path by which a host-made FIFO's use would reach libkrun. Refused, nothing reaches
        // the backing tree and the kernel keeps its own times for the FIFO.
        if atime.is_some() || mtime.is_some() {
            let mode = match self.handle_fd(fh) {
                Some(fd) => fstat(fd.as_ref()).map(|st| st.st_mode),
                None => self
                    .open_ino_with_stat(ino.0, OFlag::O_PATH | OFlag::O_NOFOLLOW, OpenFor::Reading)
                    .map(|(_, st)| st.st_mode),
            };
            match mode {
                Ok(mode) if mode & libc::S_IFMT == libc::S_IFIFO => {
                    return reply.error(deny("setattr", &format!("ino={}", ino.0), "fifo-times"));
                }
                Ok(_) => {}
                Err(err) => return reply.error(to_errno(err)),
            }
        }
        // A handle-carrying `setattr` — an `ftruncate` through a descriptor, the one that reaches
        // the daemon with `FATTR_FH` — acts on the object that descriptor opened, then reports its
        // state, both from the backing fd, so an unlinked or replaced name changes neither. Every
        // other setattr (a bare `chmod`/`chown`/`touch`, whether on a path or a descriptor) arrives
        // without a handle and takes the path route.
        if let Some(fd) = self.handle_fd(fh) {
            if let Err(err) =
                Self::apply_setattr_fd(fd.as_ref(), mode, uid, gid, size, atime, mtime)
            {
                return reply.error(to_errno(err));
            }
            return match fstat(fd.as_ref()) {
                Ok(st) => reply.attr(&TTL, &to_file_attr(ino.0, &st)),
                Err(err) => reply.error(to_errno(err)),
            };
        }
        if let Err(err) = self.apply_setattr(ino.0, mode, uid, gid, size, atime, mtime) {
            return reply.error(to_errno(err));
        }
        match self.open_ino_with_stat(ino.0, OFlag::O_PATH | OFlag::O_NOFOLLOW, OpenFor::Reading) {
            Ok((_, st)) => reply.attr(&TTL, &to_file_attr(ino.0, &st)),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=write ino={} offset={offset} size={}",
                self.traced_node(ino.0),
                data.len(),
            )
        });
        let handle = self
            .inner
            .lock()
            .unwrap()
            .handles
            .get(&fh.0)
            .map(|h| (h.fd.clone(), h.append));
        let Some((fd, backing_append)) = handle else {
            return reply.error(Errno::EBADF);
        };
        // The caller's flags as they are *now*, not as they were at open: `fcntl(F_SETFL)` can add
        // or drop `O_APPEND` on a live file description, and the kernel sends the current flags
        // with every write.
        // - The backing descriptor is made to match before the syscall is chosen, because both
        //   depend on it: `pwrite` on an appending fd ignores its offset.
        // - The update and the syscall are not locked together. fuser dispatches one request at a
        //   time (`Session::run`, with `Config::n_threads` left at one in `mount_config`), so no
        //   second write on this handle runs between them. More than one thread would need that
        //   lock.
        let append = flags.0 & libc::O_APPEND != 0;
        if append != backing_append {
            if let Err(err) = set_backing_append(fd.as_ref(), append) {
                return reply.error(to_errno(err));
            }
            if let Some(handle) = self.inner.lock().unwrap().handles.get_mut(&fh.0) {
                handle.append = append;
            }
        }
        // An appending write goes through `write`, not `pwrite`: the end is the backing
        // filesystem's to decide, and the offset the kernel supplies came from a size it does not
        // refresh on this path (`passthrough_flags`). Everything else is positional, which is what
        // that offset means when the description is not appending.
        let outcome = if append {
            nix::unistd::write(fd.as_ref(), data)
        } else {
            pwrite(fd.as_ref(), data, offset as i64)
        };
        match outcome {
            Ok(written) => reply.written(written as u32),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    /// Nothing to do, and that is a property rather than a stub: a `write` is a `pwrite` straight to
    /// the backing fd, so the daemon holds no buffered data a `close(2)` could still lose. Durability
    /// is `fsync`'s question, below.
    fn flush(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _lock: LockOwner,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| format!("op=flush ino={}", self.traced_node(ino.0)));
        reply.ok();
    }

    /// Actually sync. Replying `ok()` without the syscall would be a false guarantee to the caller
    /// that most depends on it: git fsyncs a loose object and a ref before it treats the write as
    /// committed, so a host that lost power here would leave the user's own repository corrupt
    /// while every call had reported success.
    fn fsync(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=fsync ino={} datasync={datasync}",
                self.traced_node(ino.0),
            )
        });
        let handle = self
            .inner
            .lock()
            .unwrap()
            .handles
            .get(&fh.0)
            .map(|h| h.fd.clone());
        let fd = match handle {
            Some(fd) => fd,
            None => return reply.error(Errno::EBADF),
        };
        // `datasync` is the caller's own narrowing — fdatasync skips a metadata flush the data does
        // not depend on — so honour it rather than always paying for the wider one.
        let synced = if datasync {
            fdatasync(fd.as_ref())
        } else {
            fsync(fd.as_ref())
        };
        match synced {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(to_errno(err)),
        }
    }

    /// The directory twin, and needed for the same reason: git syncs the directory holding a ref it
    /// just renamed into place. The `opendir` handle holds a name snapshot rather than an fd, so
    /// this re-resolves the inode — which is what every other operation here does anyway.
    fn fsyncdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        datasync: bool,
        reply: ReplyEmpty,
    ) {
        let _trace = self.trace(|| {
            format!(
                "op=fsyncdir ino={} datasync={datasync}",
                self.traced_node(ino.0),
            )
        });
        let fd = match self.open_ino(
            ino.0,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            OpenFor::Reading,
        ) {
            Ok(fd) => fd,
            Err(err) => return reply.error(to_errno(err)),
        };
        let synced = if datasync { fdatasync(&fd) } else { fsync(&fd) };
        match synced {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(to_errno(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_kind_trusts_d_type_then_stats_unknown_and_surfaces_a_vanished_entry() {
        use std::os::fd::AsFd;

        // A real directory to resolve through, so the `DT_UNKNOWN` fallback exercises an actual
        // `stat` — the rig's backing supplies `d_type`, so a mounted test could not reach it.
        let base =
            std::env::temp_dir().join(format!("ko-agent-fs-entry-kind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("sub")).unwrap();
        std::fs::write(base.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink("file", base.join("link")).unwrap();
        let dir = nix::dir::Dir::open(&base, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())
            .unwrap();

        // A supplied `d_type` is trusted without a stat — the name here does not even exist.
        assert_eq!(
            entry_kind(
                dir.as_fd(),
                OsStr::new("absent"),
                Some(nix::dir::Type::Symlink)
            )
            .unwrap(),
            FileType::Symlink,
        );
        // `DT_UNKNOWN` forces the stat, which reports the real type — never a blanket regular file.
        assert_eq!(
            entry_kind(dir.as_fd(), OsStr::new("sub"), None).unwrap(),
            FileType::Directory,
        );
        assert_eq!(
            entry_kind(dir.as_fd(), OsStr::new("file"), None).unwrap(),
            FileType::RegularFile,
        );
        assert_eq!(
            entry_kind(dir.as_fd(), OsStr::new("link"), None).unwrap(),
            FileType::Symlink,
        );
        // A name gone before the stat surfaces the error rather than a guessed type.
        assert_eq!(
            entry_kind(dir.as_fd(), OsStr::new("gone"), None).unwrap_err(),
            NixErrno::ENOENT,
        );

        drop(dir);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn an_open_returns_the_attributes_of_the_object_as_it_is_after_the_open() {
        let base =
            std::env::temp_dir().join(format!("ko-agent-fs-open-stat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("file"), b"xyz").unwrap();
        let root: OwnedFd = nix::fcntl::open(
            &base,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let root_identity = identity(&fstat(&root).unwrap());
        let (dev, ino_id) = identity(&nix::sys::stat::lstat(&base.join("file")).unwrap());
        let fs = KoAgentFs::new(root, FileRules::default());
        let file = fs.inner.lock().unwrap().table.lookup(
            ROOT_INO,
            OsStr::new("file"),
            OsStr::new("file"),
            false,
            dev,
            ino_id,
        );

        let (_, st) = fs
            .open_ino_with_stat(file, OFlag::O_PATH | OFlag::O_NOFOLLOW, OpenFor::Reading)
            .unwrap();
        assert_eq!((identity(&st), st.st_size), ((dev, ino_id), 3));
        // The root records no identity, so no comparison stats it.
        let (_, st) = fs
            .open_ino_with_stat(
                ROOT_INO,
                OFlag::O_PATH | OFlag::O_DIRECTORY,
                OpenFor::Reading,
            )
            .unwrap();
        assert_eq!(identity(&st), root_identity);
        // The comparison reads the file before `O_TRUNC` empties it.
        let (_, st) = fs
            .open_ino_with_stat(file, OFlag::O_WRONLY | OFlag::O_TRUNC, OpenFor::Mutating)
            .unwrap();
        assert_eq!(st.st_size, 0);

        drop(fs);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn an_open_refuses_a_node_whose_names_no_longer_give_its_recorded_contexts() {
        // The state a lookup leaves when the host removes and recreates an entry between its
        // `fstatat` calls, and the new object takes the old inode number: the second name is
        // recorded as an ordinary node with the guarded object's identity (`policy_name`).
        let base =
            std::env::temp_dir().join(format!("ko-agent-fs-second-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for dir in ["SHORT~1", "notes", "sub"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        let link = |path: &str, second_names: &[&str]| {
            std::fs::write(base.join(path), b"x").unwrap();
            for second in second_names {
                std::fs::hard_link(base.join(path), base.join(second)).unwrap();
            }
        };
        link(".git", &["GIT~1", "copy"]);
        link("secret.txt", &["SECRET~1.TXT"]);
        link("plain", &["PLAIN~1"]);
        link("LONE~1", &[]);
        link("notes/todo.txt", &["notes/TODO~1.TXT"]);
        link("sub/.git", &["sub/gone"]);
        let root: OwnedFd = nix::fcntl::open(
            &base,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let rules = ko_agent_fs::rulefile::parse(
            "read-only secret.txt\nread-only notes\nwritable notes/todo.txt\n",
        )
        .unwrap()
        .rules;
        let fs = KoAgentFs::new(root, rules);
        let recorded_under = |parent: u64, path: &str, policy_name: &str| {
            let (dev, ino_id) = identity(&nix::sys::stat::lstat(&base.join(path)).unwrap());
            let name = Path::new(path).file_name().unwrap();
            fs.inner.lock().unwrap().table.lookup(
                parent,
                name,
                OsStr::new(policy_name),
                false,
                dev,
                ino_id,
            )
        };
        let recorded = |name: &str| recorded_under(ROOT_INO, name, name);

        // `copy` has an ordinary spelling: only a mutation's check finds its guarded sibling.
        for name in ["GIT~1", "copy", "SECRET~1.TXT"] {
            let ino = recorded(name);
            for oflag in [
                OFlag::O_RDWR,
                OFlag::O_WRONLY | OFlag::O_TRUNC,
                OFlag::O_PATH | OFlag::O_NOFOLLOW,
            ] {
                assert_eq!(
                    fs.open_ino(ino, oflag, OpenFor::Mutating).unwrap_err(),
                    NixErrno::ESTALE,
                    "{name} {oflag:?}",
                );
            }
            // The refused `O_TRUNC` truncated nothing.
            assert_eq!(std::fs::read(base.join(name)).unwrap(), b"x", "{name}");
            // The policy lets a guarded file be read.
            assert!(
                fs.open_ino(ino, OFlag::O_RDONLY, OpenFor::Reading).is_ok(),
                "{name}"
            );
        }
        // A second name of an ordinary object, and short-shaped names without a second name.
        for name in ["PLAIN~1", "plain", "LONE~1"] {
            let ino = recorded(name);
            assert!(
                fs.open_ino(ino, OFlag::O_RDWR, OpenFor::Mutating).is_ok(),
                "{name}"
            );
        }
        let directory = OFlag::O_PATH | OFlag::O_DIRECTORY;
        assert!(
            fs.open_ino(recorded("SHORT~1"), directory, OpenFor::Reading)
                .is_ok()
        );
        // A directory recorded with a rule its names no longer give, as a lookup's parent open
        // finds it.
        let stale_directory = recorded_under(ROOT_INO, "SHORT~1", "secret.txt");
        assert_eq!(
            fs.open_ino(stale_directory, directory, OpenFor::Reading)
                .unwrap_err(),
            NixErrno::ESTALE,
        );
        // A directory recorded as a gitdir root, whose children get Git contexts and no file rule,
        // that no guarded name stands beside now.
        let stale_gitdir = recorded_under(ROOT_INO, "SHORT~1", ".git");
        assert_ne!(stale_gitdir, stale_directory);
        assert_eq!(
            fs.open_ino(stale_gitdir, directory, OpenFor::Reading)
                .unwrap_err(),
            NixErrno::ESTALE,
        );

        // A listed sibling that goes away takes its rule along, in either direction: the open is
        // refused, and a new lookup gives the name a node with its own rule.
        let notes = recorded("notes");
        for (parent, path, long, writable_after) in [
            (ROOT_INO, "SECRET~1.TXT", "secret.txt", true),
            (notes, "notes/TODO~1.TXT", "notes/todo.txt", false),
        ] {
            let long_name = Path::new(long).file_name().unwrap().to_str().unwrap();
            let alias = recorded_under(parent, path, long_name);
            std::fs::remove_file(base.join(long)).unwrap();
            assert_eq!(
                fs.open_ino(alias, OFlag::O_RDWR, OpenFor::Mutating)
                    .unwrap_err(),
                NixErrno::ESTALE,
                "{path}",
            );
            let own_name = Path::new(path).file_name().unwrap().to_str().unwrap();
            let fresh = recorded_under(parent, path, own_name);
            assert_ne!(fresh, alias, "{path}");
            assert!(
                fs.open_ino(fresh, OFlag::O_RDWR, OpenFor::Mutating).is_ok(),
                "{path}"
            );
            assert_eq!(
                fs.allow_ino(fresh, Mutation::Write, "open-write").is_ok(),
                writable_after,
                "{path}",
            );
        }

        // The host removes the ordinary name between the open and its `fstat`, which leaves the
        // guarded file a single link.
        let sub = recorded("sub");
        let gone = recorded_under(sub, "sub/gone", "gone");
        let fd = fs.open_ino_unchecked(gone, OFlag::O_RDWR).unwrap();
        std::fs::remove_file(base.join("sub/gone")).unwrap();
        let st = fstat(&fd).unwrap();
        assert_eq!(st.st_nlink, 1);
        assert_eq!(
            fs.confirm_contexts(gone, &st, OpenFor::Mutating)
                .unwrap_err(),
            NixErrno::ESTALE,
        );
        // The host removes the guarded name too: no sibling is left to compare, and only the name
        // check refuses.
        std::fs::remove_file(base.join("sub/.git")).unwrap();
        let st = fstat(&fd).unwrap();
        assert_eq!(
            fs.confirm_contexts(gone, &st, OpenFor::Mutating)
                .unwrap_err(),
            NixErrno::ESTALE,
        );

        drop(fs);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_request_is_described_only_when_tracing() {
        let base = std::env::temp_dir().join(format!("ko-agent-fs-trace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let open_root = || -> OwnedFd {
            nix::fcntl::open(
                &base,
                OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        };

        let untraced = KoAgentFs::new(open_root(), FileRules::default());
        assert!(
            untraced
                .trace(|| panic!("described a request without --trace"))
                .is_none()
        );

        let traced = KoAgentFs::new(open_root(), FileRules::default()).traced();
        let file = traced.inner.lock().unwrap().table.lookup(
            ROOT_INO,
            OsStr::new("new\nline"),
            OsStr::new("new\nline"),
            false,
            0,
            0,
        );
        // A name's newline is escaped, so it cannot start a line of its own in the log.
        assert_eq!(traced.traced_node(file), format!("{file}:\"new\\nline\""));
        assert_eq!(traced.traced_node(ROOT_INO), format!("{ROOT_INO}:\".\""));
        assert_eq!(traced.traced_node(file + 1), format!("{}:?", file + 1));
        let request = traced
            .trace(|| "op=test".to_string())
            .unwrap()
            .request
            .clone();
        assert_eq!(request, "op=test");

        drop((untraced, traced));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn only_a_name_shaped_like_an_8_3_short_name_is_looked_up_by_its_siblings() {
        for short in [
            "VSCODE~1",
            "NODE_M~1",
            "CLAUDE~1.JSO",
            "AB12CD~1",
            "X~12",
            "SÉLECT~1.LNK",
            "ÉÉÉÉÉÉ~1.ÉÉÉ",
        ] {
            assert!(has_short_name_shape(short.as_bytes()), "{short}");
        }
        for other in [
            "notes.md~",
            "foo~",
            "~",
            "a~b",
            "VSCODE~1.JSON",
            "TOOLONGNM~1",
            ".vscode",
            "a.b~1.txt",
            "a+b~1.txt",
            "A B~1.TXT",
        ] {
            assert!(!has_short_name_shape(other.as_bytes()), "{other}");
        }
        // Not UTF-8, so each byte counts: a ten-byte base is too long.
        assert!(!has_short_name_shape(b"\x80\x80\x80\x80\x80\x80\x80\x80~1"));
        assert!(has_short_name_shape(b"\x80\x80\x80\x80\x80\x80~1"));
    }

    #[test]
    fn a_long_name_sibling_is_the_same_object_under_a_name_without_a_short_names_shape() {
        let dir = std::env::temp_dir().join(format!("ko-agent-fs-sibling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".envrc"), b"x").unwrap();
        std::fs::write(dir.join("LONE~1"), b"x").unwrap();
        std::fs::hard_link(dir.join(".envrc"), dir.join("ENVRC~1")).unwrap();
        std::fs::hard_link(dir.join(".envrc"), dir.join("ENVRC~2")).unwrap();
        // A long name may hold a `~`, and a pattern such as `*.json` covers it but not its alias.
        std::fs::write(dir.join("a~b.json"), b"x").unwrap();
        std::fs::hard_link(dir.join("a~b.json"), dir.join("AB~1.JSO")).unwrap();
        // Two periods, which no 8.3 name has: `*.b*.txt` covers the long name but not its alias.
        std::fs::write(dir.join("a.b~1.txt"), b"x").unwrap();
        std::fs::hard_link(dir.join("a.b~1.txt"), dir.join("AB~2.TXT")).unwrap();
        // Seven characters but twelve bytes in code page 932, so NTFS gives it an alias, though
        // it has the shape itself: with no other match, the shaped long name is the one.
        std::fs::write(dir.join("日本語ファ~1.txt"), b"x").unwrap();
        std::fs::hard_link(dir.join("日本語ファ~1.txt"), dir.join("日本語~1.TXT")).unwrap();
        let parentfd: OwnedFd = nix::fcntl::open(
            &dir,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let st = fstatat(&parentfd, c"ENVRC~1", AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(
            long_name_sibling(&parentfd, OsStr::new("ENVRC~1"), &st),
            Ok(Some(OsString::from(".envrc"))),
        );
        let tilde = fstatat(&parentfd, c"AB~1.JSO", AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(
            long_name_sibling(&parentfd, OsStr::new("AB~1.JSO"), &tilde),
            Ok(Some(OsString::from("a~b.json"))),
        );
        let dotted = fstatat(&parentfd, c"AB~2.TXT", AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(
            long_name_sibling(&parentfd, OsStr::new("AB~2.TXT"), &dotted),
            Ok(Some(OsString::from("a.b~1.txt"))),
        );
        let japanese = fstatat(&parentfd, c"日本語~1.TXT", AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(
            long_name_sibling(&parentfd, OsStr::new("日本語~1.TXT"), &japanese),
            Ok(Some(OsString::from("日本語ファ~1.txt"))),
        );
        let lone = fstatat(&parentfd, c"LONE~1", AtFlags::AT_SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(
            long_name_sibling(&parentfd, OsStr::new("LONE~1"), &lone),
            Ok(None),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_symlink_target_has_portable_syntax_when_relative_and_never_climbing_above_the_root() {
        let portable =
            |target: &str, depth: usize| target_has_portable_syntax(Path::new(target), depth);

        // depth 0 is a link in the workspace root.
        assert!(portable("sibling.rs", 0));
        assert!(portable("./sibling.rs", 0));
        assert!(portable("src/main.rs", 0));
        assert!(!portable("..", 0));
        assert!(!portable("../outside", 0));

        // From src/, one `..` is the root itself — still inside — and the second leaves.
        assert!(portable("..", 1));
        assert!(portable("../src/main.rs", 1));
        assert!(!portable("../..", 1));
        assert!(!portable("../../../../etc/passwd", 1));

        // Descending first increases the remaining permitted depth, and the running count is what decides.
        assert!(portable("a/../b", 0));
        assert!(portable("a/b/../../c", 0));
        assert!(!portable("a/../../b", 0));

        // Absolute is absolute at any depth, and what it names is not consulted — `/workspace/...`
        // is refused with the rest, which is the conservative half of the rule.
        assert!(!portable("/etc/passwd", 9));
        assert!(!portable("/workspace/src/main.rs", 9));
    }

    #[test]
    fn the_deny_log_caps_detail_but_never_loses_the_count() {
        assert_eq!(deny_log_action(1), DenyLog::Full);
        assert_eq!(deny_log_action(DENY_LOG_CAP), DenyLog::Full);
        assert_eq!(deny_log_action(DENY_LOG_CAP + 1), DenyLog::CapNotice);
        assert_eq!(deny_log_action(DENY_LOG_CAP + 2), DenyLog::Silent);
        assert_eq!(deny_log_action(11_000), DenyLog::Summary);
        assert_eq!(deny_log_action(11_001), DenyLog::Silent);
        assert_eq!(deny_log_action(1_000_000), DenyLog::Summary);
    }

    #[test]
    fn attr_maps_mode_and_our_inode_number() {
        let mut st: FileStat = unsafe { std::mem::zeroed() };
        st.st_mode = libc::S_IFDIR | 0o755;
        st.st_size = 4096;
        let attr = to_file_attr(42, &st);
        assert_eq!(attr.ino, INodeNo(42));
        assert_eq!(attr.kind, FileType::Directory);
        assert_eq!(attr.perm, 0o755);
    }

    #[test]
    fn file_type_covers_the_mode_bits() {
        assert_eq!(file_type(libc::S_IFREG), FileType::RegularFile);
        assert_eq!(file_type(libc::S_IFLNK), FileType::Symlink);
        assert_eq!(file_type(libc::S_IFSOCK), FileType::Socket);
    }

    #[test]
    fn negative_and_overflowing_times_do_not_panic() {
        let _ = system_time(-1, 0);
        let _ = system_time(i64::MIN, 999_999_999);
        let _ = system_time(i64::MAX, 1_000_000_000);
        let _ = system_time(0, 999_999_999);
    }

    #[test]
    fn a_pre_epoch_time_round_trips_rather_than_clamping() {
        // Extracting an archive of pre-1970 files is the ordinary way to meet one, and the claim
        // this checks is that times round-trip. Clamping would rewrite the timestamp
        // the extraction restores, and a negative time read back without its nanoseconds loses the
        // fractional second.
        for when in [
            UNIX_EPOCH,
            UNIX_EPOCH + Duration::new(1, 500_000_000),
            UNIX_EPOCH - Duration::new(1, 0),
            UNIX_EPOCH - Duration::new(0, 500_000_000),
            UNIX_EPOCH - Duration::new(86_400 * 365 * 10, 250_000_000),
        ] {
            let spec = time_spec(Some(TimeOrNow::SpecificTime(when)));
            assert_eq!(
                system_time(spec.tv_sec(), spec.tv_nsec()),
                when,
                "{when:?} did not survive the round trip"
            );
        }
    }

    #[test]
    fn the_carried_open_flags_are_the_allowlist_and_nothing_else() {
        // Reasons: `passthrough_flags`.
        assert_eq!(passthrough_flags(libc::O_WRONLY), OFlag::O_WRONLY);
        assert_eq!(passthrough_flags(libc::O_RDWR), OFlag::O_RDWR);
        assert!(passthrough_flags(libc::O_WRONLY | libc::O_EXCL).contains(OFlag::O_EXCL));
        assert!(passthrough_flags(libc::O_WRONLY | libc::O_TRUNC).contains(OFlag::O_TRUNC));
        assert!(passthrough_flags(libc::O_WRONLY | libc::O_APPEND).contains(OFlag::O_APPEND));
        assert!(!passthrough_flags(libc::O_WRONLY | libc::O_SYNC).contains(OFlag::O_SYNC));
        assert!(!passthrough_flags(libc::O_WRONLY | libc::O_DSYNC).contains(OFlag::O_DSYNC));
        assert!(!passthrough_flags(libc::O_RDONLY | libc::O_NOATIME).contains(OFlag::O_NOATIME));
        assert!(!passthrough_flags(libc::O_WRONLY | libc::O_DIRECT).contains(OFlag::O_DIRECT));
    }
}
