//! Startup guards: when the workspace policy refuses to serve a tree at all, and what it protects
//! beyond names (the file rules' anchored paths).
//!
//! - The binding rule and the snapshot argument: `doc/git-metadata.md`, "Relocated hook
//!   directories".
//! - The repositories below the root: `doc/git-metadata.md`, "Nested and bare repositories".
//! - The scope gap (each repository is checked once, before the mount): `SECURITY.md`.
//! - What the walk below listed entries protects: `../../doc/file-rules.md`, "What is read-only",
//!   and `SECURITY.md`, "A host program executing a workspace file on an event".

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::policy::{
    FileRules, GitAccess, GitContext, GitPathClass, RuleContext, RuleWord, ascii_reading,
    child_context, child_rule_context, classify, classify_relative_path, has_short_name_shape,
    loosest_spelling, without_win32_tail,
};

/// Symlink hops before resolution refuses as a loop: Linux's own limit (`include/linux/namei.h`,
/// `MAXSYMLINKS`).
const MAX_SYMLINK_HOPS: usize = 40;

/// The depth in components below the workspace root past which the guard refuses a chain's
/// component in git state. The BPF backend's walk denies a write once it has read this many
/// components (`bpf/policy.bpf.c`, `WALK_BOUND`).
const MAX_GIT_STATE_DEPTH: usize = 64;

/// Why the workspace policy refused to serve a backing tree. Rendered for the operator, who has to
/// act on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    pub remedy: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}\n{}", self.reason, self.remedy)
    }
}

/// What the guard adds to the file rules, as workspace-relative paths spelled as the host spells
/// them:
/// - the directories and files where a chain ends that starts at a hook directory, at a hook in one,
///   at an object store entry, at a configuration file that the host's git reads, or at a nested
///   repository's `.git`, read-only as a whole;
/// - each bare repository, read-only as a whole;
/// - the components a chain passes through, immovable;
/// - the end of a chain from a symlink the rules reach, with that symlink's context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Additions {
    pub read_only: BTreeSet<String>,
    pub immovable: BTreeSet<String>,
    pub aliases: Vec<(String, RuleContext)>,
    /// For each path in `read_only` and `aliases`, the file or symlink whose content led the guard to
    /// it, relative to the root or absolute outside it, and what it does ([`Source`]). The launch prints
    /// both.
    pub sources: BTreeMap<String, (String, &'static str)>,
    /// No rule lines: the guarded objects the BPF backend records by identity (`bpf_records.rs`),
    /// the workspace root first, then its `.git` and `.ko-agent-sandbox` entries, each gitdir
    /// under `.git/modules` with its submodule worktree's `.git` pointer file after it, then the bare
    /// repositories with the directories above them. A bare repository is in `read_only` too, for
    /// the FUSE backend and the profile; the BPF backend records it only here, since its rule lines
    /// are few and hold few components.
    pub guarded: Vec<GuardedPath>,
}

impl Additions {
    /// The anchored lines, read-only roots first, for [`crate::rulefile::RuleFile::with_additions`].
    pub fn lines(&self) -> Vec<(RuleWord, String)> {
        self.read_only
            .iter()
            .map(|path| (RuleWord::ReadOnly, path.clone()))
            .chain(
                self.immovable
                    .iter()
                    .map(|path| (RuleWord::Immovable, path.clone())),
            )
            .collect()
    }
}

/// A guarded object by workspace-relative path, empty for the root itself. The BPF backend's
/// controller records its identity, so that any name of the object is judged as the object
/// (`ko-agent-fs/bpf/doc/architecture.md` at the repository root, "The policy", the second-name
/// rule).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedPath {
    pub kind: GuardedKind,
    pub path: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuardedKind {
    /// The workspace root.
    Workspace,
    /// A submodule's gitdir under `.git/modules`, whose whole tree is read-only.
    Gitdir,
    /// A `.git` entry: the root's, a directory or a pointer file, or a submodule worktree's
    /// pointer file.
    GitEntry,
    /// The root's `.ko-agent-sandbox` entry.
    SandboxEntry,
    /// A bare repository, whose whole tree is read-only.
    BareRepository,
    /// A directory above a bare repository, which must stay where it is: the FUSE backend and the
    /// profile for host commands know the repository by its path.
    AboveBareRepository,
}

/// What the host's git reads for one repository, whatever file sets it: an include, the user's own
/// configuration. The guard cannot read those. It scans each file of the repository's own that is not
/// among `read` ([`scan_hooks_path`]). A path of a file is relative to the root where it is in the
/// workspace, and otherwise as the host spells it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostConfig {
    /// The repository's directory, relative to the root: empty for the root, `..` for the one above it.
    pub directory: PathBuf,
    /// The files that this answer was read from. Git leaves out those of a gitdir that it does not
    /// accept, and a session can make git accept one later.
    pub read: Vec<String>,
    /// Each configuration file whose path leads into the workspace, with the file that names it, or
    /// itself for one that git reads by a fixed name. An included file need not exist, and the condition
    /// of its `includeIf` need not hold.
    pub configs: Vec<(String, String)>,
    /// The included or fixed-name configuration files that did not exist when git was asked, whose settings
    /// the answer therefore lacks.
    pub absent: Vec<String>,
    /// Each `core.hooksPath` with the file that sets it, which is relative where it is in the workspace, or
    /// `$` and the name of a variable ([`setter`]).
    /// The launcher leaves out a directory that does not lead into the workspace.
    pub hooks_paths: Vec<(String, String)>,
    /// Each `init.templateDir`, like `hooks_paths`. `git init` and `git clone` copy the directory's hooks and
    /// `config` into the repository that they make.
    pub templates: Vec<(String, String)>,
    /// Each `core.worktree`, from which a relative `core.hooksPath` can start.
    pub worktrees: Vec<String>,
    /// Each file in the workspace that a command in a setting or in a variable runs, after the file that sets
    /// it or `$` and the name of the variable. It need not exist.
    pub commands: Vec<(String, String)>,
    /// Each symlink in the workspace through which such a command leads to a program outside, which the
    /// guard can be unable to see. It is written as in `commands`.
    pub links: Vec<(String, String)>,
    /// Each link in a gitdir, and each store that a setting names, that leads into the workspace as the host
    /// sees it. For a repository above the root, also a gitdir and a hook directory, other than an absolute
    /// `core.hooksPath`. What it leads to need not exist.
    pub leads_in: Vec<String>,
}

/// Refuse the tree, or say what the workspace policy protects beyond names ([`Additions`]).
/// `host_view` names the directories whose objects the guard sees as the host does; the guard refuses
/// a chain that leaves them. `host_drives`, on a Windows host, holds each drive under its lowercase letter
/// ([`Workspace::host_path`]). `repositories` are the directories below the root that the launcher's
/// search found with a `.git` or `HEAD` entry, relative to the root. `configs` are the host git's answers.
pub fn resolve(
    backing_root: &Path,
    rules: &FileRules,
    host_view: &[PathBuf],
    host_drives: Option<&Path>,
    repositories: &[PathBuf],
    configs: &[HostConfig],
) -> Result<Additions, Refusal> {
    let root = backing_root.canonicalize().map_err(|err| Refusal {
        reason: format!("cannot resolve the workspace root {backing_root:?}: {err}"),
        remedy: "The workspace policy will not serve a tree it cannot resolve. Make the reported \
                 path readable on the host, then relaunch."
            .to_string(),
    })?;

    let mut workspace = Workspace::open(
        root,
        host_view.to_vec(),
        host_drives.map(Path::to_path_buf),
        rules.clone(),
        configs,
    )?;
    workspace.refuse_mounted_in_itself()?;
    workspace.protect_answers()?;
    let mut search_ends_in_root = false;
    if let Some(gitdir) = workspace.locate_gitdir()? {
        let root = workspace.root.clone();
        workspace.check_repository(&gitdir, &root, OnOrdinary::Refuse)?;
        search_ends_in_root =
            ends_search(&root) || workspace.accepts(&gitdir, &root)? == Accepted::Yes;
    }
    workspace.check_bare_root()?;
    workspace.check_above(search_ends_in_root)?;
    workspace.check_nested(repositories)?;
    workspace.walk_listed()?;
    workspace.collect_guarded()?;
    Ok(workspace.additions)
}

/// The file or symlink whose content led the guard to a path, and what it does, in the words that follow
/// its name in the launch's line.
#[derive(Clone, Copy)]
struct Source<'a> {
    file: &'a Path,
    does: &'static str,
}

impl Source<'_> {
    /// A symlink, or a file that names a gitdir.
    fn leading(file: &Path) -> Source<'_> {
        Source {
            file,
            does: "leads there",
        }
    }
}

/// Whether git accepts a gitdir: now, or once a session makes a missing `objects` or `refs`, which is in
/// the workspace or links into it. A session can make a directory in a `.git/` too, under the BPF backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Accepted {
    Yes,
    OnceMade,
    No,
}

/// What the guard does with an ordinary workspace component that a chain traverses: refuse the
/// tree, or record the component, which is then protected ([`Additions`]). It refuses for the root
/// repository's gitdir, `commondir` and configuration, and for the object store of a gitdir that the
/// session can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnOrdinary {
    Refuse,
    Record,
}

/// A resolved chain: where it ends, whether that exists, and the ordinary workspace components
/// it traversed, the end included when it is one.
struct Chain {
    /// The end as the workspace spells it, for judging and recording it.
    end: PathBuf,
    /// The end as the walk reached it, for every later lookup from it. It differs from `end` below
    /// a second spelling of the root, whose `..` leads to that spelling's parent.
    walked: PathBuf,
    exists: bool,
    traversed: Vec<PathBuf>,
}

impl Chain {
    /// The chain without the directories above `worktree` and without `worktree` itself, unless the
    /// chain ends there.
    fn without_above(&self, worktree: &Path) -> Chain {
        Chain {
            end: self.end.clone(),
            walked: self.walked.clone(),
            exists: self.exists,
            traversed: self
                .traversed
                .iter()
                .filter(|path| **path == self.end || !worktree.starts_with(path))
                .cloned()
                .collect(),
        }
    }
}

struct Workspace {
    root: PathBuf,
    /// The root's `(st_dev, st_ino)`. A walk that reaches the root under another spelling, such as
    /// another case on a case-insensitive share, judges what lies below it as below `root`
    /// ([`Self::resolve_chain`]).
    root_identity: (u64, u64),
    /// The submodule gitdir roots under the root repository's `.git/modules`, as workspace-relative
    /// byte paths, found by the regular `HEAD` each holds. They become guarded objects
    /// ([`Self::collect_guarded`]).
    gitdir_roots: Vec<Vec<u8>>,
    /// `resolve`'s `host_view`.
    host_view: Vec<PathBuf>,
    /// `resolve`'s `host_drives`.
    host_drives: Option<PathBuf>,
    /// The paths that show a directory of the workspace a second time through a mount, each with the
    /// directory's other paths in the workspace ([`second_mounts`]).
    second_mounts: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    /// `resolve`'s `configs`, by the repository's directory.
    configs: BTreeMap<PathBuf, HostConfig>,
    /// The rule lines, which decide what the walk descends into and what needs no addition.
    rules: FileRules,
    additions: Additions,
    /// [`Self::guard_bare`]'s, which [`Self::collect_guarded`] appends.
    bare_objects: Vec<GuardedPath>,
    /// The first refusal of a chain that ended at the root itself ([`Self::record`]).
    root_refusal: Option<Refusal>,
}

impl Workspace {
    fn open(
        root: PathBuf,
        host_view: Vec<PathBuf>,
        host_drives: Option<PathBuf>,
        rules: FileRules,
        configs: &[HostConfig],
    ) -> Result<Workspace, Refusal> {
        let metadata = fs::metadata(&root).map_err(|err| Refusal {
            reason: format!("cannot read the workspace root {root:?}: {err}"),
            remedy: "The workspace policy will not serve a tree it cannot resolve. Make the \
                     reported path readable on the host, then relaunch."
                .to_string(),
        })?;
        let configs = configs
            .iter()
            .map(|config| {
                (
                    lexical_below(Path::new("/"), &root.join(&config.directory)),
                    config.clone(),
                )
            })
            .collect();
        // Without the list, only a second mount of the root itself is recognized, by its identity.
        let mounts = fs::read("/proc/self/mountinfo").unwrap_or_default();
        let mut workspace = Workspace {
            second_mounts: second_mounts(&root, &mounts),
            configs,
            root_identity: (metadata.dev(), metadata.ino()),
            root,
            gitdir_roots: Vec::new(),
            host_view,
            host_drives,
            rules,
            additions: Additions::default(),
            bare_objects: Vec::new(),
            root_refusal: None,
        };
        let modules = workspace.root.join(".git/modules");
        workspace.collect_gitdir_roots(&modules, b".git/modules", 0)?;
        Ok(workspace)
    }

    /// Finds the submodule gitdirs below `modules/`.
    /// - A submodule's name defaults to its path, so a directory below `modules/` is a gitdir if it holds
    ///   a regular `HEAD`, and otherwise can hold other gitdirs.
    /// - Below a gitdir, only its own `modules/` can hold more: `refs/remotes/origin/HEAD` is a regular
    ///   file too.
    fn collect_gitdir_roots(
        &mut self,
        dir: &Path,
        rel: &[u8],
        depth: usize,
    ) -> Result<(), Refusal> {
        if depth > 32 {
            return Err(Refusal {
                reason: format!("{dir:?} nests directories deeper than 32 levels below .git/modules"),
                remedy: "The workspace policy will not serve a tree whose submodule gitdirs it cannot \
                         finish mapping. Keep this checkout, whose submodule gitdirs may hold the only \
                         copy of their commits; make a checkout whose submodules nest less deeply, \
                         then relaunch from it."
                    .to_string(),
            });
        }
        let entries = match fs::read_dir(dir) {
            // NotADirectory is an absence too: a pointer-file `.git` has no modules tree of its
            // own — the real gitdir's modules tree is under the directory locate_gitdir accepted.
            Err(err)
                if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::NotADirectory =>
            {
                return Ok(());
            }
            Err(err) => {
                return Err(Refusal {
                    reason: format!("cannot enumerate the submodule gitdirs under {dir:?}: {err}"),
                    remedy: "The workspace policy records the submodule gitdirs under \
                             .git/modules and will not guess at them. Make the reported path readable \
                             on the host, then relaunch."
                        .to_string(),
                });
            }
            Ok(entries) => entries,
        };
        for entry in entries {
            let entry = entry.map_err(|err| Refusal {
                reason: format!("cannot enumerate the submodule gitdirs under {dir:?}: {err}"),
                remedy: "The workspace policy records the submodule gitdirs under \
                         .git/modules and will not guess at them. Make the reported path readable on \
                         the host, then relaunch."
                    .to_string(),
            })?;
            let file_type = entry.file_type().map_err(|err| Refusal {
                reason: format!("cannot read {:?}: {err}", entry.path()),
                remedy: "The workspace policy records the submodule gitdirs under \
                         .git/modules and will not guess at them. Make the reported path readable on \
                         the host, then relaunch."
                    .to_string(),
            })?;
            if file_type.is_symlink() {
                return Err(Refusal {
                    reason: format!("{:?} is a symlink", entry.path()),
                    remedy: "The workspace policy will not map submodule gitdirs through a \
                             symlink. Replace the symlink with the directory it names, then relaunch."
                        .to_string(),
                });
            }
            if !file_type.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let child_rel = [rel, b"/", name.as_bytes()].concat();
            let head = entry.path().join("HEAD");
            let is_root = match fs::symlink_metadata(&head) {
                Ok(metadata) => metadata.is_file(),
                Err(err) if err.kind() == ErrorKind::NotFound => false,
                Err(err) => {
                    return Err(Refusal {
                        reason: format!("cannot read {head:?}: {err}"),
                        remedy: "The workspace policy records the submodule gitdirs \
                                 under .git/modules and will not guess at them. Make the reported \
                                 path readable on the host, then relaunch."
                            .to_string(),
                    });
                }
            };
            if is_root {
                let nested_rel = [child_rel.as_slice(), b"/modules"].concat();
                let nested_dir = entry.path().join("modules");
                self.gitdir_roots.push(child_rel);
                self.collect_gitdir_roots(&nested_dir, &nested_rel, depth + 1)?;
            } else {
                self.collect_gitdir_roots(&entry.path(), &child_rel, depth + 1)?;
            }
        }
        Ok(())
    }

    /// The guarded objects ([`Additions::guarded`]).
    /// - A submodule worktree's `.git` pointer file is found through its gitdir's `core.worktree`,
    ///   which `git submodule` writes when it connects the two.
    /// - A gitdir whose config names no regular `.git` inside the workspace records none. That
    ///   pointer file is then guarded only by its name. A second name of it that the host made is
    ///   the remaining gap that `ko-agent-fs/bpf/doc/architecture.md` records.
    fn collect_guarded(&mut self) -> Result<(), Refusal> {
        self.additions.guarded.push(GuardedPath {
            kind: GuardedKind::Workspace,
            path: Vec::new(),
        });
        for (name, kind) in [
            (".git", GuardedKind::GitEntry),
            (".ko-agent-sandbox", GuardedKind::SandboxEntry),
        ] {
            let entry = self.root.join(name);
            match fs::symlink_metadata(&entry) {
                // A symlink is not the object: `locate_gitdir` refused a symlinked `.git`, and
                // the launcher refuses a symlinked `.ko-agent-sandbox` before the guard runs.
                Ok(metadata) if !metadata.file_type().is_symlink() => {
                    self.additions.guarded.push(GuardedPath {
                        kind,
                        path: name.as_bytes().to_vec(),
                    });
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(Refusal {
                        reason: format!("cannot read {entry:?}: {err}"),
                        remedy: "The workspace policy will not serve a tree whose .git or \
                                 .ko-agent-sandbox entry it cannot inspect. Make the reported path \
                                 readable on the host, then relaunch."
                            .to_string(),
                    });
                }
            }
        }
        for gitdir in self.gitdir_roots.clone() {
            let pointer = self.submodule_pointer_file(&gitdir);
            self.additions.guarded.push(GuardedPath {
                kind: GuardedKind::Gitdir,
                path: gitdir,
            });
            if let Some(path) = pointer {
                self.additions.guarded.push(GuardedPath {
                    kind: GuardedKind::GitEntry,
                    path,
                });
            }
        }
        self.additions.guarded.append(&mut self.bare_objects);
        Ok(())
    }

    /// The workspace-relative path of the `.git` pointer file in the worktree that the config of
    /// the gitdir `gitdir_rel` names, when that is a regular file inside the workspace. The
    /// worktree is resolved as git resolves `core.worktree` (`setup.c`, `set_git_work_tree`,
    /// `real_pathdup`), every symlink and `..` followed, and placed by the root's spelling or
    /// identity ([`Self::workspace_spelling`]). A worktree spelled through a symlink or a `..`
    /// leading outside records nothing, and one that names the root in another spelling records its
    /// pointer as below the root. The walk that judges Git paths cannot be used here: it refuses a
    /// value through `.git/objects/..`, whose end is still the worktree.
    fn submodule_pointer_file(&self, gitdir_rel: &[u8]) -> Option<Vec<u8>> {
        let gitdir = self.root.join(OsStr::from_bytes(gitdir_rel));
        let text = read_text(&gitdir.join("config").canonicalize().ok()?).ok()?;
        let named = self
            .host_path(&gitdir, &core_worktree(&text)?, "core.worktree")
            .ok()?;
        let worktree = self.workspace_spelling(&named.canonicalize().ok()?)?;
        let rel = worktree.strip_prefix(&self.root).ok()?;
        if rel.as_os_str().is_empty() {
            return None;
        }
        fs::symlink_metadata(worktree.join(".git"))
            .ok()
            .filter(fs::Metadata::is_file)?;
        Some([rel.as_os_str().as_bytes(), b"/.git"].concat())
    }

    /// The path's workspace-relative bytes when it lies strictly inside the root; `None` for the
    /// root itself and everything outside. The root as a traversed component needs no check: its
    /// own name is in its parent directory, which the mount never serves.
    fn relative_bytes(&self, path: &Path) -> Option<Vec<u8>> {
        let rel = path.strip_prefix(&self.root).ok()?;
        if rel.as_os_str().is_empty() {
            return None;
        }
        Some(rel.as_os_str().as_bytes().to_vec())
    }

    fn refuse_operational(&self, subject: &str, component: &Path) -> Refusal {
        Refusal {
            reason: format!(
                "{subject} resolves through {component:?}, inside the workspace and writable by \
                 the sandbox"
            ),
            remedy: "Your git would use what the sandbox can change there. Move the file or \
                     directory that path leads to outside the workspace and point the link or \
                     setting at its new path, or replace a link inside .git with the file or \
                     directory it names, then relaunch."
                .to_string(),
        }
    }

    /// A chain spelling a workspace component like an NTFS 8.3 short name ([`has_short_name_shape`]).
    /// The drive mount resolves such a name to whichever entry holds it when the host reads the
    /// path, so the entry the guard finds now does not show where the host will be led; the FUSE
    /// backend refuses a symlink target spelled so for the same reason (`fs.rs`,
    /// `allow_symlink_target`).
    fn refuse_short_name(&self, subject: &str, component: &Path) -> Refusal {
        Refusal {
            reason: format!(
                "{subject} resolves through {component:?}, which is spelled like an NTFS 8.3 short \
                 name"
            ),
            remedy: "Spell the path with long names, renaming an entry whose own name has that \
                     shape, then relaunch."
                .to_string(),
        }
    }

    /// A chain into git state deeper than [`MAX_GIT_STATE_DEPTH`].
    fn refuse_deep_git_state(&self, subject: &str, component: &Path) -> Refusal {
        Refusal {
            reason: format!(
                "{subject} resolves through {component:?}, which may be Git state more than \
                 {MAX_GIT_STATE_DEPTH} components below the workspace root"
            ),
            remedy: "Point the link or setting at a shorter path, then relaunch.".to_string(),
        }
    }

    /// A chain leaving the directories the guard sees as the host does. Under
    /// [`OnOrdinary::Refuse`], a target moved into the workspace would be refused as operational,
    /// so the remedy names only the shared directories.
    fn refuse_unverifiable(
        &self,
        subject: &str,
        component: &Path,
        ordinary: OnOrdinary,
    ) -> Refusal {
        let shared = self
            .host_view
            .iter()
            .map(|view| view.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let remedy = match ordinary {
            OnOrdinary::Record => format!(
                "The workspace policy runs in the podman machine and cannot tell whether the host \
                 follows that path back into the workspace. Point the link or setting at a path \
                 inside the workspace or under a directory the machine shares ({shared}), then \
                 relaunch.",
            ),
            OnOrdinary::Refuse => format!(
                "The workspace policy runs in the podman machine and cannot tell whether the host \
                 follows that path back into the workspace. Move the file or directory that path \
                 leads to under a directory the machine shares ({shared}), outside the workspace, \
                 and point the link or setting at its new path, or replace a link inside .git \
                 with the file or directory it names, then relaunch.",
            ),
        };
        Refusal {
            reason: format!(
                "{subject} resolves through {component:?}, outside the workspace and outside the \
                 directories the podman machine shares with the host",
            ),
            remedy,
        }
    }

    /// Whether the guard sees `path`, outside the workspace, as the host does: under a
    /// `host_view` directory, or an ancestor of one that the chain only passes through.
    fn verifiable(&self, path: &Path, passing_through: bool) -> bool {
        self.host_view
            .iter()
            .any(|view| path.starts_with(view) || (passing_through && view.starts_with(path)))
    }

    /// Judges `path`, a component inside the workspace that a chain passes through: protected, or
    /// under [`OnOrdinary::Record`] ordinary data, which it adds to `traversed`. It decides only by
    /// names, under every spelling that a backing might equate with each ([`possible_contexts`]).
    fn judge(
        &self,
        path: &Path,
        ordinary: OnOrdinary,
        subject: &str,
        traversed: &mut Vec<PathBuf>,
    ) -> Result<(), Refusal> {
        let Some(rel) = self.relative_bytes(path) else {
            return Ok(());
        };
        let Some(contexts) = possible_contexts(&rel) else {
            return Err(self.refuse_deep_git_state(subject, path));
        };
        if contexts == [GitContext::NotGit] && ordinary == OnOrdinary::Record {
            traversed.push(path.to_path_buf());
            return Ok(());
        }
        if contexts
            .iter()
            .any(|context| classify(self.rules.git_access(), context) != GitPathClass::Protected)
        {
            return Err(self.refuse_operational(subject, path));
        }
        Ok(())
    }

    /// [`Self::resolve_chain`] for Git configuration and redirection files. Under
    /// [`OnOrdinary::Refuse`] the chain must stay among protected components; under
    /// [`OnOrdinary::Record`] what it reaches becomes protected. The answer is the walked end, for the
    /// lookups that start from it, or `None` when it does not exist.
    fn resolve_checked(
        &mut self,
        path: &Path,
        subject: &str,
        source: Source,
        worktree: &Path,
        ordinary: OnOrdinary,
    ) -> Result<Option<PathBuf>, Refusal> {
        let chain = self.resolve_chain(path, subject, ordinary)?;
        if ordinary == OnOrdinary::Record {
            self.record_for(&chain, subject, source, worktree)?;
        }
        Ok(chain.exists.then_some(chain.walked))
    }

    /// [`Self::record`] for a chain of the repository whose worktree is `worktree`. While the chain
    /// stays in the worktree and in the directories above it, those directories add nothing: moved
    /// with one of them, `.git` and what it names move together, and an end recorded read-only makes
    /// them immovable itself. A chain that leaves the worktree by a relative path would lead elsewhere
    /// after such a move, so its components all become immovable.
    fn record_for(
        &mut self,
        chain: &Chain,
        subject: &str,
        source: Source,
        worktree: &Path,
    ) -> Result<(), Refusal> {
        let stays = chain.end.starts_with(worktree)
            && chain
                .traversed
                .iter()
                .all(|path| worktree.starts_with(path) || path.starts_with(worktree));
        if stays {
            self.record(&chain.without_above(worktree), subject, source)
        } else {
            self.record(chain, subject, source)
        }
    }

    /// `path` as the workspace spells it when an ancestor of it, or `path` itself, is the root by
    /// its spelling or its identity, as [`Self::resolve_chain`] judges what it walks.
    fn workspace_spelling(&self, path: &Path) -> Option<PathBuf> {
        if path.starts_with(&self.root) {
            return Some(path.to_path_buf());
        }
        path.ancestors().find_map(|ancestor| {
            if let Some(own) = self.second_mounts.get(ancestor).and_then(BTreeSet::first) {
                return Some(own.join(path.strip_prefix(ancestor).ok()?));
            }
            let metadata = fs::metadata(ancestor).ok()?;
            if (metadata.dev(), metadata.ino()) != self.root_identity {
                return None;
            }
            Some(self.root.join(path.strip_prefix(ancestor).ok()?))
        })
    }

    /// Resolve an absolute `path` the way the host kernel will, and prove the binding rule while
    /// walking.
    /// - Each named component inside the workspace must classify as `Protected` before it is even
    ///   looked up. Whether it exists cannot weaken the answer, because the sandbox can create a
    ///   missing operational name.
    /// - Under [`OnOrdinary::Record`], an ordinary workspace component is recorded instead, for
    ///   the caller to protect. A component in a gitdir's writable state is still refused.
    /// - A component outside the workspace must be one the guard sees as the host does
    ///   ([`Self::verifiable`]).
    /// - A directory with the root's identity is the root, so what lies below it is judged as below
    ///   `root`. A case-insensitive share resolves `/mnt/c/Work` to `/mnt/c/work`, and a comparison
    ///   of only the spellings would judge the workspace behind it as outside. The walk itself
    ///   keeps the spelling it took: a `..` out of a bind mount's second path leads to that path's
    ///   parent, not the root's.
    ///
    /// `subject` names what is being resolved, for the refusal an operator reads.
    fn resolve_chain(
        &self,
        path: &Path,
        subject: &str,
        ordinary: OnOrdinary,
    ) -> Result<Chain, Refusal> {
        let mut pending: VecDeque<OsString> = components_of(path).into();
        let mut current = PathBuf::from("/");
        // The path by which the walk last reached the root or a directory of the workspace, and that
        // directory's path under `self.root`. `as_root` replaces the first with the second.
        let mut root_spelled_as: Option<(PathBuf, PathBuf)> = None;
        let as_root = |path: &Path, spelled_as: &Option<(PathBuf, PathBuf)>| -> PathBuf {
            let below = spelled_as
                .as_ref()
                .and_then(|(alias, own)| Some((own, path.strip_prefix(alias).ok()?)));
            match below {
                Some((own, below)) if below.as_os_str().is_empty() => own.clone(),
                Some((own, below)) => own.join(below),
                None => path.to_path_buf(),
            }
        };
        let mut traversed: Vec<PathBuf> = Vec::new();
        let mut hops = 0usize;
        let mut missing = false;
        while let Some(part) = pending.pop_front() {
            if part == "/" {
                current = PathBuf::from("/");
            } else if part == "." {
            } else if part == ".." {
                // Git finds nothing beyond a missing directory. Once a session makes that directory, git
                // reads what is there already, which this walk has not judged.
                let left = as_root(&current, &root_spelled_as);
                if missing && self.relative_bytes(&left).is_some() {
                    return Err(refuse_missing_parent(subject, &left));
                }
                current.pop();
            } else {
                let walked = current.join(&part);
                let next = as_root(&walked, &root_spelled_as);
                match self.relative_bytes(&next) {
                    Some(_) => {
                        // Not `fold`ed: a letter that folds to two would lengthen the name past the shape.
                        if has_short_name_shape(without_win32_tail(part.as_bytes())) {
                            return Err(self.refuse_short_name(subject, &next));
                        }
                        self.judge(&next, ordinary, subject, &mut traversed)?;
                    }
                    None => {
                        if !next.starts_with(&self.root)
                            && !self.verifiable(&next, !pending.is_empty())
                        {
                            return Err(self.refuse_unverifiable(subject, &next, ordinary));
                        }
                    }
                }
                if missing {
                    current = walked;
                    continue;
                }
                match fs::symlink_metadata(&walked) {
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        missing = true;
                        current = walked;
                    }
                    Err(err) => {
                        return Err(Refusal {
                            reason: format!(
                                "cannot resolve {next:?} while locating {subject}: {err}"
                            ),
                            remedy: "Repair the reported Git path or symlink on the host, then relaunch."
                                .to_string(),
                        });
                    }
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(Refusal {
                                reason: format!(
                                    "{subject} takes more than {MAX_SYMLINK_HOPS} symlink hops to \
                                     resolve"
                                ),
                                remedy: "Repair the reported Git path or symlink on the host, then relaunch."
                                    .to_string(),
                            });
                        }
                        let target = fs::read_link(&walked).map_err(|err| Refusal {
                            reason: format!("cannot read the symlink {next:?}: {err}"),
                            remedy: "Repair the reported Git path or symlink on the host, then relaunch."
                                .to_string(),
                        })?;
                        for component in components_of(&target).into_iter().rev() {
                            pending.push_front(component);
                        }
                    }
                    Ok(metadata) => {
                        if (metadata.dev(), metadata.ino()) == self.root_identity {
                            root_spelled_as = Some((walked.clone(), self.root.clone()));
                        } else if let Some(shown) = self.second_mounts.get(&walked) {
                            // What is read-only at one path in the workspace is writable at another.
                            let mut shown = shown.iter();
                            let (Some(own), None, false) =
                                (shown.next(), shown.next(), next.starts_with(&self.root))
                            else {
                                return Err(refuse_mounted_twice(subject, &walked));
                            };
                            let mut above: Vec<&Path> = own
                                .ancestors()
                                .take_while(|path| *path != self.root)
                                .collect();
                            above.reverse();
                            for component in above {
                                self.judge(component, ordinary, subject, &mut traversed)?;
                            }
                            root_spelled_as = Some((walked.clone(), own.clone()));
                        }
                        current = walked;
                    }
                }
            }
        }
        let end = as_root(&current, &root_spelled_as);
        // The loop lets a chain pass through an ancestor of a shared directory; one ending there,
        // `/var/..` say, ends where the guard's objects are not the host's.
        if !end.starts_with(&self.root) && !self.verifiable(&end, false) {
            return Err(self.refuse_unverifiable(subject, &end, ordinary));
        }
        Ok(Chain {
            end,
            walked: current,
            exists: !missing,
            traversed,
        })
    }

    /// Protect what a chain recorded: its end read-only when it is ordinary workspace data, every
    /// other ordinary component it traversed immovable. Refuses, naming `subject`, a chain ending at
    /// the workspace root itself, which no read-only root can protect except the whole tree. `source`
    /// is the end's entry in [`Additions::sources`].
    fn record(&mut self, chain: &Chain, subject: &str, source: Source) -> Result<(), Refusal> {
        if chain.end == self.root {
            let refusal = Refusal {
                reason: format!("{subject} resolves to the workspace root itself"),
                remedy: "Its files would be writable by the sandbox and executed on the host. \
                         Point it at another directory, or work on these files in a clone \
                         elsewhere, then relaunch."
                    .to_string(),
            };
            self.root_refusal.get_or_insert(refusal.clone());
            return Err(refusal);
        }
        for component in &chain.traversed {
            let spelled = self.spelled(component, subject)?;
            let end = *component == chain.end;
            let repeats = if end {
                self.covered_whole(&spelled)
            } else {
                self.covered(&spelled) || self.immovable_by_rules(&spelled)
            };
            if repeats {
                continue;
            }
            if end {
                self.add_source(&spelled, source);
                self.additions.read_only.insert(spelled);
            } else {
                self.additions.immovable.insert(spelled);
            }
        }
        Ok(())
    }

    /// Name `source` as what led to the added path `spelled`, unless an earlier source did.
    fn add_source(&mut self, spelled: &str, source: Source) {
        let in_root = self.workspace_spelling(source.file);
        let shown = in_root
            .as_deref()
            .and_then(|path| path.strip_prefix(&self.root).ok())
            .unwrap_or(source.file);
        self.additions
            .sources
            .entry(spelled.to_string())
            .or_insert_with(|| (shown.to_string_lossy().into_owned(), source.does));
    }

    /// Whether a rule line already makes `spelled` immovable, so an immovable addition would repeat
    /// it.
    fn immovable_by_rules(&self, spelled: &str) -> bool {
        let components: Vec<&[u8]> = spelled.split('/').map(str::as_bytes).collect();
        crate::policy::rule_context_of_path(&self.rules, &components)
            .is_some_and(|context| context.immovable())
    }

    /// Whether a rule line or an earlier read-only root already makes `spelled` read-only.
    fn covered(&self, spelled: &str) -> bool {
        self.line_covering(spelled).is_some() || self.below_an_addition(spelled)
    }

    /// Whether all below `spelled` is read-only too, so an addition would repeat it. A `writable` line
    /// after the one that covers `spelled` can lift an entry below it: `writable node_modules` would
    /// lift `refs/heads/node_modules/x` in a bare repository below `read-only .repo`.
    fn covered_whole(&self, spelled: &str) -> bool {
        self.below_an_addition(spelled)
            || self.line_covering(spelled).is_some_and(|line| {
                let mut later = self.rules.lines().iter().skip(line as usize + 1);
                !later.any(|line| line.word == RuleWord::Writable)
            })
    }

    /// The `read-only` line that decides `spelled`.
    fn line_covering(&self, spelled: &str) -> Option<u32> {
        let components: Vec<&[u8]> = spelled.split('/').map(str::as_bytes).collect();
        crate::policy::rule_context_of_path(&self.rules, &components)
            .filter(|context| context.read_only(&self.rules))?
            .deciding()
    }

    fn below_an_addition(&self, spelled: &str) -> bool {
        self.additions.read_only.iter().any(|root| {
            spelled == root
                || spelled
                    .strip_prefix(root.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// A workspace path as the additions hold it: relative and UTF-8, which the launcher's profile for
    /// host commands needs.
    fn spelled(&self, path: &Path, subject: &str) -> Result<String, Refusal> {
        let rel = path
            .strip_prefix(&self.root)
            .ok()
            .and_then(|rel| rel.to_str())
            .filter(|rel| !rel.is_empty());
        rel.map(str::to_string).ok_or_else(|| Refusal {
            reason: format!(
                "{subject} resolves through {path:?}, whose name the workspace policy cannot \
                 record as read-only",
            ),
            remedy: "Give it a name in UTF-8 on the host, then relaunch.".to_string(),
        })
    }

    /// Whether `value` has a leading separator or a Windows drive prefix, so that the host's git does not
    /// read it from a base directory. [`Self::host_path`] refuses some such paths of Windows.
    fn is_rooted(&self, value: &str) -> bool {
        value.starts_with('/')
            || self.host_drives.is_some()
                && (value.starts_with('\\') || value.chars().nth(1) == Some(':'))
    }

    /// The path a `.git` pointer, a `commondir` file or a config value names, as the host's git
    /// reads it: relative to `base`, or absolute.
    ///
    /// With `host_drives`, the host is Windows, where git reads both `/` and `\` as separators, and
    /// a path with a drive prefix (`C:`) as absolute (`is_absolute_path`, `abspath.h`;
    /// `win32_has_dos_drive_prefix`, `compat/win32/path-utils.c`):
    /// - `C:/rest` reads as `<host_drives>/c/rest`, where the podman machine has the drive;
    /// - every backslash reads as `/`;
    /// - `.` and `..` apply to the text before any lookup, never above the drive's root, as Windows
    ///   applies them to a full path (`GetFullPathNameW`). The walk would otherwise look up a
    ///   component that `..` cancels, and stop at one that does not exist;
    /// - any other drive prefix is refused. Windows resolves `C:rest` against that drive's own
    ///   current directory, which the guard does not know. git also takes any ASCII character or
    ///   one non-ASCII character before the `:` as a drive, which `host_drives` holds no directory
    ///   for;
    /// - a path rooted without a drive is refused too. Windows resolves it on the current drive,
    ///   and reads a leading `//` as a network share;
    /// - a `:` past the drive prefix is refused: no Windows name holds one.
    ///
    /// `origin` names the file or setting, for the refusal.
    fn host_path(&self, base: &Path, value: &str, origin: &str) -> Result<PathBuf, Refusal> {
        let Some(drives) = &self.host_drives else {
            return Ok(resolve_against(base, value));
        };
        let path = value.replace('\\', "/");
        let mut chars = path.chars();
        let first = chars.next();
        let drive_prefix = chars.next() == Some(':');
        let rest = chars.as_str();
        match first {
            Some(letter)
                if drive_prefix
                    && letter.is_ascii_alphabetic()
                    && rest.starts_with('/')
                    && !rest.contains(':') =>
            {
                let drive = drives.join(letter.to_ascii_lowercase().to_string());
                Ok(lexical_below(&drive, Path::new(rest)))
            }
            _ if drive_prefix || path.starts_with('/') || path.contains(':') => Err(Refusal {
                reason: format!(
                    "{origin} names {}, a Windows path that the workspace policy cannot place in \
                     the podman machine",
                    quoted_windows_path(value),
                ),
                remedy: "Spell the path from its drive letter (C:/...), or relative to the \
                         directory git resolves it from, then relaunch."
                    .to_string(),
            }),
            _ => Ok(match drive_of(drives, base) {
                Some(drive) => {
                    let below = base.strip_prefix(&drive).unwrap_or(base).join(&path);
                    lexical_below(&drive, &below)
                }
                None => base.join(path),
            }),
        }
    }

    /// The gitdir of the workspace-root repository: `.git` itself when it is a directory, or the
    /// resolved path a `.git` pointer file names. `None` when there is no `.git` entry at all.
    fn locate_gitdir(&self) -> Result<Option<PathBuf>, Refusal> {
        let dotgit = self.root.join(".git");
        let metadata = match fs::symlink_metadata(&dotgit) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(Refusal {
                    reason: format!("cannot read {dotgit:?}: {err}"),
                    remedy: "The workspace policy will not serve a repository whose gitdir it \
                             cannot locate. Make the reported path readable on the host, then \
                             relaunch."
                        .to_string(),
                });
            }
            Ok(metadata) => metadata,
        };

        if metadata.is_dir() {
            return Ok(Some(dotgit));
        }

        if metadata.file_type().is_symlink() {
            // Refused outright, as the launcher refuses a symlinked `.ko-agent-sandbox`: a link
            // decides where Git metadata resides, and following it would make the guarded set
            // depend on where it points at this instant.
            return Err(Refusal {
                reason: format!("{dotgit:?} is a symlink"),
                remedy: "Replace it with a real directory or a `gitdir:` pointer file, then \
                         relaunch."
                    .to_string(),
            });
        }

        // A pointer file: `gitdir: <path>`, absolute or relative to the worktree, read as git reads
        // it: the file begins with exactly `gitdir: `, and the path is the rest less its trailing
        // CR and LF (`read_gitfile_gently`, setup.c). Trimming more would judge another directory
        // than git uses, such as `wt` for a worktree named `wt` and a trailing space.
        let text = read_text(&dotgit).map_err(|err| Refusal {
            reason: format!("cannot read the .git pointer file {dotgit:?}: {err}"),
            remedy: "The workspace policy will not serve a repository whose gitdir it cannot \
                     locate. Make the reported path readable on the host, then relaunch."
                .to_string(),
        })?;
        let Some(target) = text
            .strip_prefix("gitdir: ")
            .map(without_line_end)
            .filter(|target| !target.is_empty())
        else {
            return Err(Refusal {
                reason: format!("{dotgit:?} is a file, but git reads no gitdir path from it"),
                remedy: "Make the file begin with `gitdir: <path>`, naming the repository's \
                         gitdir, then relaunch."
                    .to_string(),
            });
        };
        let named = self.host_path(&self.root, target, &format!("{dotgit:?}"))?;
        let subject = format!("the gitdir that {dotgit:?} names");
        let chain = self.resolve_chain(&named, &subject, OnOrdinary::Refuse)?;
        match chain.exists.then_some(chain.walked) {
            None => Err(Refusal {
                reason: format!("{dotgit:?} names a gitdir that does not exist: {named:?}"),
                remedy: "The workspace policy will not serve a repository whose gitdir it cannot \
                         locate. Point the `.git` file's `gitdir:` line at the repository's \
                         gitdir, then relaunch."
                    .to_string(),
            }),
            Some(gitdir) => match fs::symlink_metadata(&gitdir) {
                Ok(metadata) if metadata.is_dir() => Ok(Some(gitdir)),
                Ok(_) => Err(Refusal {
                    reason: format!("{dotgit:?} names {gitdir:?}, which is not a directory"),
                    remedy: "The workspace policy will not serve a repository whose gitdir it \
                             cannot locate. Point the `.git` file's `gitdir:` line at the \
                             repository's gitdir, then relaunch."
                        .to_string(),
                }),
                Err(err) => Err(Refusal {
                    reason: format!("cannot read {gitdir:?}: {err}"),
                    remedy: "The workspace policy will not serve a repository whose gitdir it \
                             cannot locate. Make the reported path readable on the host, then \
                             relaunch."
                        .to_string(),
                }),
            },
        }
    }

    /// The common gitdir, which holds `config` and `hooks` for a linked worktree: the directory
    /// the gitdir's `commondir` file names, or the gitdir itself when there is none.
    fn common_of(
        &mut self,
        gitdir: &Path,
        worktree: &Path,
        ordinary: OnOrdinary,
    ) -> Result<PathBuf, Refusal> {
        let commondir_path = gitdir.join("commondir");
        let subject = format!("the commondir file {commondir_path:?}");
        let Some(resolved) = self.resolve_checked(
            &commondir_path,
            &subject,
            Source::leading(&commondir_path),
            worktree,
            ordinary,
        )?
        else {
            return Ok(gitdir.to_path_buf());
        };
        let text = match read_text(&resolved) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(gitdir.to_path_buf()),
            Err(err) => {
                return Err(Refusal {
                    reason: format!("cannot read {commondir_path:?}: {err}"),
                    remedy: "The workspace policy will not serve a repository whose common gitdir \
                             it cannot locate. Make the reported path readable on the host, then \
                             relaunch."
                        .to_string(),
                });
            }
            Ok(text) => text,
        };
        let named = self.host_path(
            gitdir,
            without_line_end(&text),
            &format!("{commondir_path:?}"),
        )?;
        let subject = format!("the common gitdir that {commondir_path:?} names");
        match self.resolve_checked(
            &named,
            &subject,
            Source::leading(&commondir_path),
            worktree,
            ordinary,
        )? {
            None => Err(Refusal {
                reason: format!(
                    "{commondir_path:?} names a directory that does not exist: {named:?}"
                ),
                remedy: "The workspace policy will not serve a repository whose common gitdir it \
                         cannot locate. Point the commondir file at the repository's common \
                         gitdir, then relaunch."
                    .to_string(),
            }),
            Some(common) => match fs::symlink_metadata(&common) {
                Ok(metadata) if metadata.is_dir() => Ok(common),
                Ok(_) => Err(Refusal {
                    reason: format!(
                        "{commondir_path:?} names {common:?}, which is not a directory"
                    ),
                    remedy: "The workspace policy will not serve a repository whose common gitdir \
                             it cannot locate. Point the commondir file at the repository's common \
                             gitdir, then relaunch."
                        .to_string(),
                }),
                Err(err) => Err(Refusal {
                    reason: format!("cannot read {common:?}: {err}"),
                    remedy: "The workspace policy will not serve a repository whose common gitdir \
                             it cannot locate. Make the reported path readable on the host, then \
                             relaunch."
                        .to_string(),
                }),
            },
        }
    }

    /// What git would run in the repository of `gitdir` whose worktree is `worktree`: hooks from every
    /// effective hooks directory, and what the object store leads to. `ordinary` says what an ordinary
    /// workspace path in the configuration's own chain means: a refusal for the root's repository, and
    /// protection for a nested one, whose gitdir may have an ordinary name.
    fn check_repository(
        &mut self,
        gitdir: &Path,
        worktree: &Path,
        ordinary: OnOrdinary,
    ) -> Result<(), Refusal> {
        let common = self.common_of(gitdir, worktree, ordinary)?;

        // Every effective hooks directory, as named, as the refusal names it, and its source: where
        // git looks by default — the common gitdir's `hooks`, which is `.git/hooks` when `.git` is the
        // gitdir — plus the located gitdir's own `hooks`, and every directory a decidable
        // `hooksPath` names, collected below.
        let mut hooks_dirs: Vec<(PathBuf, String, PathBuf, &'static str)> = Vec::new();
        for dir in [common.join("hooks"), gitdir.join("hooks")] {
            if !hooks_dirs.iter().any(|(named, ..)| *named == dir) {
                let subject = format!("the hook directory {dir:?}");
                hooks_dirs.push((dir.clone(), subject, dir, "leads there"));
            }
        }

        let host_config = self.configs.get(worktree).cloned();
        let read = host_config
            .as_ref()
            .map(|config| self.identities(&config.read))
            .unwrap_or_default();
        // The check goes on after a refusal, and returns the first one at the end. `check_above` can ignore
        // that refusal, and the launch then still protects what the other paths lead to.
        let mut first: Option<Refusal> = None;
        let mut hooks_paths: Vec<(String, PathBuf)> = Vec::new();
        let mut configured_worktrees: Vec<(String, PathBuf)> = Vec::new();
        // The config files git reads for this repository: the shared config is in the common
        // gitdir — for a linked worktree that is NOT the located gitdir, which holds only
        // `config.worktree` — so scanning only `gitdir/config` misses the file that names the
        // hooks git actually runs.
        for config_path in [common.join("config"), gitdir.join("config.worktree")] {
            let subject = format!("the config file {config_path:?}");
            let source = Source::leading(&config_path);
            let resolved =
                match self.resolve_checked(&config_path, &subject, source, worktree, ordinary) {
                    Ok(Some(resolved)) => resolved,
                    Ok(None) => continue,
                    Err(refusal) => {
                        first.get_or_insert(refusal);
                        continue;
                    }
                };
            if identity(&resolved).is_some_and(|found| read.contains(&found)) {
                continue;
            }
            let bytes = match read_file(&resolved) {
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    first.get_or_insert(Refusal {
                        reason: format!("cannot read {config_path:?}: {err}"),
                        remedy: "The workspace policy cannot tell where hooks would run from, so \
                                 it will not serve this repository. Make the reported path \
                                 readable on the host, then relaunch."
                            .to_string(),
                    });
                    continue;
                }
                Ok(bytes) => bytes,
            };
            // Only NotFound means absent; a config whose bytes cannot be decoded is a config
            // whose values cannot be compared with the path hooks run from, so it is refused, as
            // every Undecidable is.
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(err) => {
                    let decoded = &err.as_bytes()[..err.utf8_error().valid_up_to()];
                    let line = decoded.iter().filter(|&&byte| byte == b'\n').count() + 1;
                    first.get_or_insert(Refusal {
                        reason: format!(
                            "{config_path:?} is not valid UTF-8 on line {line}, so its values \
                             cannot be read"
                        ),
                        remedy: "The workspace policy cannot tell where hooks would run from. \
                                 Rewrite that line in UTF-8, then relaunch."
                            .to_string(),
                    });
                    continue;
                }
            };
            match scan_hooks_path(&text) {
                HooksPath::Absent => {}
                HooksPath::Undecidable(doubt) => {
                    first.get_or_insert(doubt.refusal(&config_path));
                }
                // Every value, not the last one: the scanner cannot see sections, so it cannot
                // know which of them git will read as `core.hooksPath` — and judging one of them
                // lets the others through (`scan_hooks_path`).
                HooksPath::Values(values) => {
                    hooks_paths.extend(values.into_iter().map(|value| (value, config_path.clone())))
                }
            }
            configured_worktrees.extend(
                core_worktrees(&text)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|value| (value.to_string(), config_path.clone())),
            );
        }

        // A relative value resolves against the directory git runs hooks from, and that is not one
        // directory: most hooks run from the worktree root, but the hooks of a push (githooks(5):
        // pre-receive, update, post-receive, post-update, push-to-checkout) run from $GIT_DIR. So
        // every base is judged: the worktree, each one that a `core.worktree` names, which git takes
        // relative to the gitdir, the gitdir and the common gitdir. Each one that resolves to ordinary
        // workspace paths is served read-only. The cost of this scanner is protecting a spelling that
        // makes a hook directory under only one base.
        let mut bases: Vec<PathBuf> = vec![worktree.to_path_buf()];
        let hooks_are_set = !hooks_paths.is_empty()
            || host_config
                .as_ref()
                .is_some_and(|config| !config.hooks_paths.is_empty());
        if hooks_are_set {
            for (value, config_path) in &configured_worktrees {
                if value.contains('\\') {
                    first.get_or_insert(Refusal {
                        reason: format!("{config_path:?} sets a core.worktree with a backslash"),
                        remedy:
                            "The workspace policy cannot tell where hooks would run from. Write \
                                 that core.worktree with `/`, then relaunch."
                                .to_string(),
                    });
                    continue;
                }
                let origin = format!("a core.worktree in {config_path:?}");
                for reading in value_readings(value) {
                    match self.host_path(gitdir, &reading, &origin) {
                        Ok(base) => bases.push(base),
                        Err(refusal) => {
                            first.get_or_insert(refusal);
                        }
                    }
                }
            }
        }
        if let Some(config) = host_config {
            for value in config.worktrees.iter().filter(|_| hooks_are_set) {
                match self.host_path(gitdir, value, "a core.worktree") {
                    Ok(base) => bases.push(base),
                    Err(refusal) => {
                        first.get_or_insert(refusal);
                    }
                }
            }
            hooks_paths.extend(
                config
                    .hooks_paths
                    .into_iter()
                    .map(|(file, value)| (value, self.root.join(file))),
            );
        }
        bases.extend([gitdir.to_path_buf(), common.clone()]);
        for (value, config_path) in hooks_paths {
            let set_by = setter(&self.root, &config_path);
            let origin = format!("a hooksPath in {set_by}");
            for base in &bases {
                let named = match self.host_path(base, cleaned_hooks_path(&value), &origin) {
                    Ok(named) => named,
                    Err(refusal) => {
                        first.get_or_insert(refusal);
                        continue;
                    }
                };
                if !hooks_dirs.iter().any(|(dir, ..)| *dir == named) {
                    let subject = format!("{set_by} sets a hooksPath to {value:?}, which");
                    hooks_dirs.push((named, subject, config_path.clone(), "sets core.hooksPath"));
                }
            }
        }

        for (dir, subject, file, does) in hooks_dirs {
            let source = Source { file: &file, does };
            if let Err(refusal) = self.check_hook_entries(&dir, &subject, source, worktree) {
                first.get_or_insert(refusal);
            }
        }
        if let Err(refusal) = self.check_object_store(&common, worktree) {
            first.get_or_insert(refusal);
        }
        first.map_or(Ok(()), Err)
    }

    /// Refuses a root that a mount shows again below itself: what the guard makes read-only at one path
    /// would be writable at the other, for every path in the workspace.
    fn refuse_mounted_in_itself(&self) -> Result<(), Refusal> {
        let again = self
            .second_mounts
            .iter()
            .find(|(_, shown)| shown.contains(&self.root));
        again.map_or(Ok(()), |(at, _)| {
            Err(Refusal {
                reason: format!("a mount shows the workspace again below itself, at {at:?}"),
                remedy:
                    "What the workspace policy protects would be writable there. Unmount it, then \
                         relaunch."
                        .to_string(),
            })
        })
    }

    /// Protects what each answer names, without a look at its repository, which the guard can be unable to
    /// see: the configuration files, the template directories, the hook directories with an absolute path,
    /// and what the launcher saw lead into the workspace. The answer for the root names the user's own
    /// configuration too, which git uses in other repositories, even where the root is not one.
    fn protect_answers(&mut self) -> Result<(), Refusal> {
        for (worktree, config) in self.configs.clone() {
            self.protect_answer(&worktree, &config)?;
        }
        Ok(())
    }

    fn protect_answer(&mut self, worktree: &Path, config: &HostConfig) -> Result<(), Refusal> {
        let root = self.root.clone();
        for named in &config.configs {
            self.protect_config(named, &config.absent, worktree)?;
        }
        for template in &config.templates {
            self.protect_template(template, worktree)?;
        }
        for (file, path) in &config.commands {
            let file = root.join(file);
            let subject = format!(
                "{path:?}, which a command in {} runs,",
                setter(&root, &file)
            );
            let named = self.host_path(&root, path, &subject)?;
            let source = Source {
                file: &file,
                does: "runs it",
            };
            self.check_hook_entries(&named, &subject, source, worktree)?;
        }
        for (file, path) in &config.links {
            self.protect_link(&root.join(file), path, worktree)?;
        }
        for path in &config.leads_in {
            let subject = format!("{path:?}, which git uses in {worktree:?},");
            let named = self.host_path(&root, path, &subject)?;
            self.check_hook_entries(&named, &subject, Source::leading(&named), worktree)?;
        }
        for (file, value) in &config.hooks_paths {
            let path = cleaned_hooks_path(value);
            if self.is_rooted(path) {
                let file = root.join(file);
                let set_by = setter(&root, &file);
                let named = self.host_path(&root, path, &format!("a hooksPath in {set_by}"))?;
                let subject = format!("{set_by} sets a hooksPath to {value:?}, which");
                let source = Source {
                    file: &file,
                    does: "sets core.hooksPath",
                };
                self.check_hook_entries(&named, &subject, source, worktree)?;
            }
        }
        Ok(())
    }

    /// Makes the symlink at `path` read-only, so that a session cannot put its own program there. Its
    /// target is outside the workspace, and is not followed.
    fn protect_link(&mut self, file: &Path, path: &str, worktree: &Path) -> Result<(), Refusal> {
        let subject = format!(
            "{path:?}, which a command in {} runs,",
            setter(&self.root, file)
        );
        let named = self.host_path(&self.root, path, &subject)?;
        let (Some(parent), Some(name)) = (named.parent(), named.file_name()) else {
            return Ok(());
        };
        let mut chain = self.resolve_chain(parent, &subject, OnOrdinary::Record)?;
        chain.end.push(name);
        chain.walked.push(name);
        self.judge(
            &chain.end,
            OnOrdinary::Record,
            &subject,
            &mut chain.traversed,
        )?;
        let source = Source {
            file,
            does: "runs it",
        };
        self.record_for(&chain, &subject, source, worktree)
    }

    /// Protects a template directory, and its `hooks/`, which can be a link. Git copies a link as it is, so
    /// a hook that is one runs its target from the new repository. A relative directory starts where the
    /// user runs git, for which `worktree` stands.
    fn protect_template(
        &mut self,
        (file, value): &(String, String),
        worktree: &Path,
    ) -> Result<(), Refusal> {
        let file = self.root.join(file);
        let set_by = setter(&self.root, &file);
        let origin = format!("an init.templateDir in {set_by}");
        let named = self.host_path(worktree, value, &origin)?;
        let subject = format!("{set_by} sets an init.templateDir to {value:?}, which");
        for dir in [named.clone(), named.join("hooks")] {
            let source = Source {
                file: &file,
                does: "sets init.templateDir",
            };
            self.check_hook_entries(&dir, &subject, source, worktree)?;
        }
        Ok(())
    }

    /// Protects a configuration file that host git reads, or would read, where its path leads into the
    /// workspace: the file becomes read-only, since a session could otherwise name hooks or commands in
    /// it. The guard refuses the launch if it finds a file that the launcher reported as `absent`,
    /// because git's answer lacks that file's settings.
    fn protect_config(
        &mut self,
        (file, source): &(String, String),
        absent: &[String],
        worktree: &Path,
    ) -> Result<(), Refusal> {
        let origin = format!("the configuration of {worktree:?}");
        let path = self.host_path(&self.root, file, &origin)?;
        let named_by = self.host_path(&self.root, source, &origin)?;
        let (subject, does) = if file == source {
            (format!("the config file {path:?}"), "leads there")
        } else {
            (
                format!("the config file {path:?}, which {named_by:?} includes,"),
                "includes it",
            )
        };
        let source = Source {
            file: &named_by,
            does,
        };
        let found = self.resolve_checked(&path, &subject, source, worktree, OnOrdinary::Record)?;
        if found.is_some() && absent.contains(file) {
            return Err(Refusal {
                reason: format!("{subject} appeared while the launch read the configuration"),
                remedy: "Another session may have made it. Check what it sets, then relaunch."
                    .to_string(),
            });
        }
        Ok(())
    }

    /// The identities of the files that `spelled` names as the host does. One that the guard cannot see
    /// has none.
    fn identities(&self, spelled: &[String]) -> Vec<(u64, u64)> {
        spelled
            .iter()
            .filter_map(|file| self.host_path(&self.root, file, "a config file").ok())
            .filter_map(|path| identity(&path))
            .collect()
    }

    /// The repositories above the root, whose hooks can be in the workspace. Each gets the checks of a
    /// nested one. Above the directory where git's search from the root ends, the guard can be unable to
    /// see a repository or to tell where its hooks are. It then refuses only for hooks or other Git state in
    /// the root itself: [`Self::protect_answers`] covers what the launcher saw of that repository.
    /// `doc/git-metadata.md`, "Relocated hook directories", has the reasons.
    fn check_above(&mut self, search_ends_in_root: bool) -> Result<(), Refusal> {
        let root = self.root.clone();
        let mut ended = search_ends_in_root;
        for dir in root.ancestors().skip(1) {
            if !self.verifiable(dir, false) {
                return Ok(());
            }
            match self.check_repository_above(dir) {
                Ok(ends) => ended |= ends,
                Err(refusal) => match self.root_refusal.take() {
                    Some(root) => return Err(root),
                    None if ended => {}
                    None => return Err(refusal),
                },
            }
        }
        Ok(())
    }

    /// Checks the repository in `dir`, above the root, and says whether git's search ends in `dir`.
    fn check_repository_above(&mut self, dir: &Path) -> Result<bool, Refusal> {
        if let Some(gitdir) = self.nested_gitdir(dir)? {
            let accepted = self.accepts(&gitdir, dir)?;
            if accepted != Accepted::No {
                self.check_repository(&gitdir, dir, OnOrdinary::Record)?;
            }
            if accepted == Accepted::Yes {
                return Ok(true);
            }
        }
        if ends_search(dir) {
            return Ok(true);
        }
        let accepted = self.accepts(dir, dir)?;
        if accepted != Accepted::No {
            self.check_repository(dir, dir, OnOrdinary::Record)?;
        }
        Ok(accepted == Accepted::Yes)
    }

    /// Whether git accepts `gitdir` as one (`../doc/git.md`, "What git accepts as a gitdir"). Outside the
    /// workspace, a link at `objects` or `refs` that leads where the guard cannot follow refuses, since a
    /// "no" would pass over a repository that the host uses. Inside the workspace, `check_object_store`
    /// judges the links.
    fn accepts(&mut self, gitdir: &Path, worktree: &Path) -> Result<Accepted, Refusal> {
        if !has_headref(gitdir)? {
            return Ok(Accepted::No);
        }
        let mut answer = Accepted::Yes;
        let common = self.common_of(gitdir, worktree, OnOrdinary::Record)?;
        for name in ["objects", "refs"] {
            let path = common.join(name);
            if self.workspace_spelling(&common).is_some() {
                if !path.exists() {
                    answer = Accepted::OnceMade;
                }
                continue;
            }
            let subject = format!("the repository entry {path:?}");
            let chain = self.resolve_chain(&path, &subject, OnOrdinary::Record)?;
            if !chain.exists && !chain.end.starts_with(&self.root) {
                return Ok(Accepted::No);
            }
            if !chain.exists {
                answer = Accepted::OnceMade;
            }
        }
        Ok(answer)
    }

    /// The repositories below the root. Host git uses each of them in its own directory.
    /// - A directory with a valid `HEAD` is a bare repository, or becomes one once a session makes
    ///   `objects/` and `refs/` beside it. Its `config` and `hooks/` have ordinary names, so all of it
    ///   is served read-only, unless a `writable` line lifts the `HEAD` rule there: a session can then
    ///   make a repository of its own beside it.
    /// - A directory with a `.git` gets the checks of the root's. What the root's check refuses because
    ///   the session could change it becomes read-only instead.
    ///
    /// The bare ones come first, so that a `.git` that leads to one finds it protected.
    fn check_nested(&mut self, repositories: &[PathBuf]) -> Result<(), Refusal> {
        let mut found: Vec<PathBuf> = repositories
            .iter()
            .map(|relative| self.root.join(relative))
            .collect();
        found.sort();
        let mut bare: Vec<PathBuf> = Vec::new();
        let mut with_head: Vec<&PathBuf> = Vec::new();
        for dir in &found {
            if self.lifts_head(dir) || !has_headref(dir)? {
                continue;
            }
            with_head.push(dir);
            // A repository in a bare one, or a bare one's own `logs/HEAD` and `worktrees/<name>/HEAD`:
            // read-only with it, but its configuration can name hooks elsewhere.
            if bare.last().is_some_and(|above| dir.starts_with(above)) {
                continue;
            }
            let subject = format!("the bare repository {dir:?}");
            let chain = self.resolve_chain(dir, &subject, OnOrdinary::Record)?;
            let source = Source {
                file: &dir.join("HEAD"),
                does: "exists",
            };
            self.record_for(&chain, &subject, source, dir)?;
            bare.push(dir.clone());
        }
        self.guard_bare(&bare);
        for dir in with_head {
            self.check_repository(dir, dir, OnOrdinary::Record)?;
        }
        for dir in &found {
            if let Some(gitdir) = self.nested_gitdir(dir)? {
                self.check_repository(&gitdir, dir, OnOrdinary::Record)?;
            }
        }
        Ok(())
    }

    /// The guarded objects of the bare repositories that the guard recorded read-only.
    fn guard_bare(&mut self, bare: &[PathBuf]) {
        let recorded: Vec<&PathBuf> = bare
            .iter()
            .filter(|dir| {
                dir.strip_prefix(&self.root)
                    .ok()
                    .and_then(Path::to_str)
                    .is_some_and(|spelled| self.additions.read_only.contains(spelled))
            })
            .collect();
        let above: BTreeSet<&Path> = recorded
            .iter()
            .flat_map(|dir| {
                let above = dir.ancestors().skip(1);
                above.take_while(|dir| *dir != self.root)
            })
            .collect();
        let objects = recorded
            .iter()
            .map(|dir| (GuardedKind::BareRepository, dir.as_path()))
            .chain(
                above
                    .into_iter()
                    .map(|dir| (GuardedKind::AboveBareRepository, dir)),
            );
        let guarded: Vec<GuardedPath> = objects
            .filter_map(|(kind, dir)| {
                let path = self.relative_bytes(dir)?;
                Some(GuardedPath { kind, path })
            })
            .collect();
        self.bare_objects = guarded;
    }

    /// Whether a `writable` line lets a session make a `HEAD` in `dir`.
    fn lifts_head(&self, dir: &Path) -> bool {
        let head = dir.join("HEAD");
        let Some(rel) = self.relative_bytes(&head) else {
            return false;
        };
        let components: Vec<&[u8]> = rel.split(|&byte| byte == b'/').collect();
        crate::policy::rule_context_of_path(&self.rules, &components).is_some_and(|context| {
            context.region(&self.rules).is_some() && !context.read_only_file()
        })
    }

    /// The gitdir that `dir`'s `.git` leads to, or `None` where host git finds none there. A session
    /// cannot supply a missing one, since every gitdir needs a `HEAD`.
    /// - Git follows a symlink at `.git`, then reads a pointer file, whose relative path starts at `dir`
    ///   (`read_gitfile_gently`, setup.c).
    /// - The directories above `dir` stay movable: a pointer that leads elsewhere after a move finds no
    ///   gitdir there that a session made.
    fn nested_gitdir(&mut self, dir: &Path) -> Result<Option<PathBuf>, Refusal> {
        let dotgit = dir.join(".git");
        let subject = format!("{dotgit:?}");
        let chain = self.resolve_chain(&dotgit, &subject, OnOrdinary::Record)?;
        if !chain.exists {
            return Ok(None);
        }
        self.record(
            &chain.without_above(dir),
            &subject,
            Source::leading(&dotgit),
        )?;
        let unread = |err: std::io::Error| Refusal {
            reason: format!("cannot read {dotgit:?}: {err}"),
            remedy: "The workspace policy will not serve a repository whose gitdir it cannot \
                     locate. Make the reported path readable on the host, then relaunch."
                .to_string(),
        };
        if fs::metadata(&chain.walked).map_err(unread)?.is_dir() {
            return Ok(Some(chain.walked));
        }
        let text = read_text(&chain.walked).map_err(unread)?;
        let Some(target) = text
            .strip_prefix("gitdir: ")
            .map(without_line_end)
            .filter(|target| !target.is_empty())
        else {
            return Ok(None);
        };
        let named = self.host_path(dir, target, &subject)?;
        let subject = format!("the gitdir that {dotgit:?} names");
        let chain = self.resolve_chain(&named, &subject, OnOrdinary::Record)?;
        if !chain.exists || !fs::metadata(&chain.walked).map_err(unread)?.is_dir() {
            return Ok(None);
        }
        self.record(
            &chain.without_above(dir),
            &subject,
            Source::leading(&dotgit),
        )?;
        Ok(Some(chain.walked))
    }

    /// The common gitdir's `objects`, `objects/info` and its two alternates files. The workspace
    /// policy protects `alternates` by its name below `objects/info` and makes the two directories
    /// immovable (`policy::classify_within_object_info`). Through a symlink the host made, the
    /// sandbox would write the file under the name the link leads to, which this checks.
    ///
    /// - In a gitdir where the sandbox writes none of them, it writes only an ordinary workspace entry
    ///   that a link there leads to, which is served read-only as a hook's is. That is a gitdir outside
    ///   the workspace, a submodule's under `modules/`, one that a rule or an addition makes read-only,
    ///   and without `git-write` every gitdir.
    /// - In any other, a link at one of them must lead outside the workspace, with the entries below
    ///   it: `objects` and `objects/info` are operational, so a chain back through the workspace
    ///   cannot be proved. Objects kept on another disk stay served.
    fn check_object_store(&mut self, common: &Path, worktree: &Path) -> Result<(), Refusal> {
        const ENTRIES: [(&str, bool); 4] = [
            ("objects", true),
            ("objects/info", true),
            ("objects/info/alternates", false),
            ("objects/info/http-alternates", false),
        ];
        let written = self.rules.git_access() == GitAccess::Write
            && self
                .workspace_spelling(common)
                .and_then(|spelled| self.relative_bytes(&spelled))
                .is_some_and(|rel| {
                    let objects = [&rel[..], b"/objects"].concat();
                    classify_relative_path(GitAccess::Write, &objects) == GitPathClass::Operational
                        && !self.covered_whole(&String::from_utf8_lossy(&rel))
                });
        if !written {
            for (name, _) in ENTRIES {
                let path = common.join(name);
                let subject = format!("the object store entry {path:?}");
                let chain = self.resolve_chain(&path, &subject, OnOrdinary::Record)?;
                self.record_for(&chain, &subject, Source::leading(&path), worktree)?;
            }
            return Ok(());
        }
        for (name, is_directory) in ENTRIES {
            let path = common.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    let target = fs::read_link(&path).map_err(|err| Refusal {
                        reason: format!("cannot read the symlink {path:?}: {err}"),
                        remedy:
                            "Repair the reported Git path or symlink on the host, then relaunch."
                                .to_string(),
                    })?;
                    let target = link_target(path.parent().unwrap_or(common), &target);
                    for (below, _) in ENTRIES {
                        let Some(suffix) = below
                            .strip_prefix(name)
                            .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
                        else {
                            continue;
                        };
                        let entry = target.join(suffix.trim_start_matches('/'));
                        let subject = format!("the object store entry {:?}", common.join(below));
                        let chain = self.resolve_chain(&entry, &subject, OnOrdinary::Refuse)?;
                        if chain.end.starts_with(&self.root) {
                            return Err(Refusal {
                                reason: format!(
                                    "{subject}, a symlink or below one, leads into the workspace, \
                                     to {:?}",
                                    chain.end
                                ),
                                remedy: "The workspace policy protects objects/info/alternates, \
                                         whose paths your git opens, by its name, and a link into \
                                         the workspace would let the sandbox write it under \
                                         another. Point the link outside the workspace, or replace \
                                         it with the directory or file it names, then relaunch."
                                    .to_string(),
                            });
                        }
                    }
                    if is_directory {
                        return Ok(());
                    }
                }
                Ok(_) => {}
                // A missing directory has no link below it to find.
                Err(err) if err.kind() == ErrorKind::NotFound && is_directory => return Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(Refusal {
                        reason: format!("cannot read {path:?}: {err}"),
                        remedy: "The workspace policy will not serve a repository whose object \
                                 store it cannot inspect. Make the reported path readable on the \
                                 host, then relaunch."
                            .to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// An effective hooks directory and every entry in it, resolved under the binding rule. What
    /// the chains reach in ordinary workspace data is served read-only:
    /// - the directory itself, when the host keeps its hooks there (husky's `.husky/_`, a
    ///   `githooks/`);
    /// - an individual hook that is a symlink back into the workspace: the same relocation one
    ///   level down.
    ///
    /// Each chain's ordinary components are immovable, so the sandbox cannot point it elsewhere
    /// ([`Self::record_for`] has the exception). An entry that is no symlink and has no second path
    /// needs no chain of its own: the directory it is in is protected.
    fn check_hook_entries(
        &mut self,
        dir: &Path,
        subject: &str,
        source: Source,
        worktree: &Path,
    ) -> Result<(), Refusal> {
        let chain = self.resolve_chain(dir, subject, OnOrdinary::Record)?;
        self.record_for(&chain, subject, source, worktree)?;
        if !chain.exists {
            return Ok(());
        }
        let resolved = chain.walked;
        let entries = match fs::read_dir(&resolved) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            // A hooks *file* runs nothing — git opens the directory or finds none — so it is an
            // absence here, not a doubt.
            Err(err) if err.kind() == ErrorKind::NotADirectory => return Ok(()),
            Err(err) => {
                return Err(Refusal {
                    reason: format!("cannot list the hook directory {resolved:?}: {err}"),
                    remedy: "The workspace policy will not serve hooks it cannot inspect. Make \
                             the reported path readable on the host, then relaunch."
                        .to_string(),
                });
            }
            Ok(entries) => entries,
        };
        let mut first: Option<Refusal> = None;
        for entry in entries {
            let entry = entry.map_err(|err| Refusal {
                reason: format!("cannot list the hook directory {resolved:?}: {err}"),
                remedy: "The workspace policy will not serve hooks it cannot inspect. Make the \
                         reported path readable on the host, then relaunch."
                    .to_string(),
            })?;
            let hook = resolved.join(entry.file_name());
            // A mount can show one file at another path too.
            let elsewhere = self.second_mounts.contains_key(&hook);
            if !elsewhere && entry.file_type().is_ok_and(|kind| !kind.is_symlink()) {
                continue;
            }
            let subject = format!("the hook {hook:?}");
            let source = Source::leading(&hook);
            let checked =
                self.resolve_checked(&hook, &subject, source, worktree, OnOrdinary::Record);
            if let Err(refusal) = checked {
                first.get_or_insert(refusal);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// The redirections at and below the entries the rules make read-only or immovable, from the
    /// workspace root down.
    /// - A symlink there is resolved and its chain made immovable. Its end in ordinary workspace
    ///   data gets the symlink's rule context ([`Self::follow`]): the host program reads the target
    ///   through the link, while the sandbox would write it under its own name.
    /// - A listed entry nested deeper than the root is not walked: the gap SECURITY.md records for
    ///   nested repositories.
    fn walk_listed(&mut self) -> Result<(), Refusal> {
        if self.rules.lines().is_empty() {
            return Ok(());
        }
        let root = self.root.clone();
        let mut visited = HashSet::new();
        self.walk_rule_dir(&RuleContext::root(), true, &root, &mut visited)
    }

    /// One directory of [`Self::walk_listed`]. `physical` is where the entries are; `context` is
    /// the rule context of the logical position.
    /// - Below a read-only entry, every entry is walked except one a later `writable` line lifts and
    ///   a `.git` or `.ko-agent-sandbox` entry, which no rule line decides.
    /// - `visited` holds each directory with the context it was walked under. A directory reached
    ///   again under another name, such as `.kiro -> .claude`, is walked again for the lines that
    ///   apply under that name.
    fn walk_rule_dir(
        &mut self,
        context: &RuleContext,
        is_root: bool,
        physical: &Path,
        visited: &mut HashSet<(PathBuf, RuleContext)>,
    ) -> Result<(), Refusal> {
        if !visited.insert((physical.to_path_buf(), context.clone())) {
            return Ok(());
        }
        for (name, path) in self.list(physical)? {
            if child_context(&GitContext::NotGit, name.as_bytes()) != GitContext::NotGit {
                continue;
            }
            let child = child_rule_context(&self.rules, context, is_root, name.as_bytes());
            let read_only = child.read_only(&self.rules);
            if !read_only && !child.immovable() {
                continue;
            }
            let subject = format!("the listed entry {path:?}");
            let (end, is_dir) = self.follow(&path, &subject, &child)?;
            if let (Some(end), true) = (end, is_dir) {
                self.walk_rule_dir(&child, false, &end, visited)?;
            }
        }
        Ok(())
    }

    /// Where the walk continues from an entry, and whether that is a directory.
    /// - A symlink's chain is resolved and recorded.
    /// - An end in ordinary workspace data gets the entry's context ([`Additions::aliases`]). What
    ///   the session creates there later is what the host reads under the entry's name, and a later
    ///   `writable` line lifts there as it does under the name.
    /// - An end outside the workspace is walked too, since a symlink there can lead back in.
    /// - An end that contains the workspace is refused.
    fn follow(
        &mut self,
        path: &Path,
        subject: &str,
        context: &RuleContext,
    ) -> Result<(Option<PathBuf>, bool), Refusal> {
        let metadata = fs::symlink_metadata(path).map_err(|err| Refusal {
            reason: format!("cannot read {subject}: {err}"),
            remedy: "The workspace policy will not serve an entry it protects without inspecting \
                     it. Make the reported path readable on the host, then relaunch."
                .to_string(),
        })?;
        if !metadata.file_type().is_symlink() {
            return Ok((Some(path.to_path_buf()), metadata.is_dir()));
        }
        let mut chain = self.resolve_chain(path, subject, OnOrdinary::Record)?;
        if chain.end != self.root && self.root.starts_with(&chain.end) {
            return Err(Refusal {
                reason: format!(
                    "{subject} resolves to {:?}, which contains the workspace",
                    chain.end,
                ),
                remedy: "The host would read workspace files under its name, which the workspace \
                         policy cannot protect there. Point it at a directory of its own, then \
                         relaunch."
                    .to_string(),
            });
        }
        if chain.traversed.contains(&chain.end) {
            chain.traversed.retain(|component| component != &chain.end);
            let spelled = self.spelled(&chain.end, subject)?;
            let components: Vec<&[u8]> = spelled.split('/').map(str::as_bytes).collect();
            // The lines may already say the same at the end's own name, as in `.repo/`, where each
            // project's Git directory has links. The BPF backend holds few aliases.
            let own = crate::policy::rule_context_of_path(&self.rules, &components);
            if own.as_ref() != Some(context) {
                if !context.read_only(&self.rules) {
                    // An interior component: moving its end would move what the line names below it.
                    self.additions.immovable.insert(spelled.clone());
                }
                self.add_source(&spelled, Source::leading(path));
                let alias = (spelled, context.clone());
                if !self.additions.aliases.contains(&alias) {
                    self.additions.aliases.push(alias);
                }
            }
        }
        self.record(&chain, subject, Source::leading(path))?;
        let is_dir =
            chain.exists && fs::metadata(&chain.walked).is_ok_and(|metadata| metadata.is_dir());
        Ok((chain.exists.then_some(chain.walked), is_dir))
    }

    /// A directory's entries as (name, path), refused when it cannot be listed; an absent
    /// directory has none. The walks need no depth bound: the visited set ends a symlink cycle,
    /// and the path length limit bounds the depth of real directories.
    fn list(&self, dir: &Path) -> Result<Vec<(OsString, PathBuf)>, Refusal> {
        let entries = match fs::read_dir(dir) {
            Err(err)
                if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::NotADirectory =>
            {
                return Ok(Vec::new());
            }
            Err(err) => {
                return Err(Refusal {
                    reason: format!("cannot list {dir:?}, below a listed entry: {err}"),
                    remedy: "The workspace policy will not serve an entry it protects without \
                             inspecting it. Make the reported path readable on the host, then \
                             relaunch."
                        .to_string(),
                });
            }
            Ok(entries) => entries,
        };
        let mut listed = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| Refusal {
                reason: format!("cannot list {dir:?}, below a listed entry: {err}"),
                remedy: "The workspace policy will not serve an entry it protects without \
                         inspecting it. Make the reported path readable on the host, then \
                         relaunch."
                    .to_string(),
            })?;
            listed.push((entry.file_name(), entry.path()));
        }
        listed.sort();
        Ok(listed)
    }

    /// Refuses a workspace root with a valid `HEAD`: a bare repository, made by `git init --bare` or
    /// `git clone --bare|--mirror`, or one that lacks only what a session can make, `objects/` and
    /// `refs/`.
    /// - Git's upward discovery adopts such a directory. Its config and hooks have ordinary names
    ///   the workspace policy must keep writable.
    /// - `../doc/git.md` has the forms that git accepts and the order in which it looks. A usable
    ///   `.git` in the root, which git tries first, makes no difference here: which one is usable
    ///   depends on what the host's user may search, which this side of a share cannot tell.
    fn check_bare_root(&self) -> Result<(), Refusal> {
        if !has_headref(&self.root)? {
            return Ok(());
        }
        Err(Refusal {
            reason: format!(
                "{:?} is itself laid out as a gitdir (a bare repository), or would be once a \
                 session made objects/ and refs/ there: it has a valid HEAD",
                self.root
            ),
            remedy: "Its config and hooks have workspace-root names the workspace policy must \
                     keep writable, so it cannot be served. Move the bare repository elsewhere, \
                     use a worktree with a .git entry as the workspace, or rename HEAD if these \
                     files are not a repository, then relaunch."
                .to_string(),
        })
    }
}

/// A `core.hooksPath` as git reads it when it builds a hook's path: without a leading `./` and the slashes
/// after it (`cleanup_path`, path.c). On Windows, `./C:/hooks` is therefore `C:/hooks`.
fn cleaned_hooks_path(value: &str) -> &str {
    value
        .strip_prefix("./")
        .map_or(value, |rest| rest.trim_start_matches('/'))
}

/// What sets a value, for a message: `file`, or the variable that the launcher names in its place.
fn setter(root: &Path, file: &Path) -> String {
    let variable = file
        .strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .filter(|name| name.starts_with('$'));
    variable.map_or_else(|| format!("{file:?}"), str::to_string)
}

fn refuse_missing_parent(subject: &str, component: &Path) -> Refusal {
    Refusal {
        reason: format!(
            "{subject} resolves through {component:?} and back out of it, and that directory does not \
             exist"
        ),
        remedy: "Your git would follow that path once the sandbox makes the directory. Make it \
                 yourself, or write the path without it, then relaunch."
            .to_string(),
    }
}

/// The paths that show a directory of the workspace a second time, each with the directory's other paths
/// below `root`, from the text of `/proc/self/mountinfo` (proc_pid_mountinfo(5)).
/// - A mount outside can show a directory below the root. A mount below the root can show a directory from
///   outside, which keeps its own path there, or another one of the workspace.
/// - A second path of the root itself counts only below the root. The walk knows another one by the
///   root's identity.
/// - A mount that another one hides counts as well. The answer then has a path too many, which can only
///   protect or refuse more.
fn second_mounts(root: &Path, mountinfo: &[u8]) -> BTreeMap<PathBuf, BTreeSet<PathBuf>> {
    // The device, the directory of its filesystem that the mount shows, and the mount point.
    let mounts: Vec<(&[u8], PathBuf, PathBuf)> = mountinfo
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let fields: Vec<&[u8]> = line.split(|&byte| byte == b' ').collect();
            match fields[..] {
                [_, _, device, shown, at, ..] => Some((device, unescaped(shown), unescaped(at))),
                _ => None,
            }
        })
        .collect();
    // What the workspace shows: the directory of a filesystem, and its path in the workspace. Each mount
    // above the root counts as the one that shows it.
    let own = mounts.iter().filter_map(|(device, shown, at)| {
        if at.starts_with(root) && at != root {
            return Some((device, shown.clone(), at.clone()));
        }
        let below = root.strip_prefix(at).ok()?;
        Some((device, shown.join(below), root.to_path_buf()))
    });
    let mut second: BTreeMap<PathBuf, BTreeSet<PathBuf>> = BTreeMap::new();
    for (device, directory, spelled) in own {
        for (on, shown, at) in &mounts {
            if on != device {
                continue;
            }
            let (other, inside) = if let Ok(below) = shown.strip_prefix(&directory) {
                (at.clone(), spelled.join(below))
            } else if let Ok(below) = directory.strip_prefix(shown) {
                (at.join(below), spelled.clone())
            } else {
                continue;
            };
            // `join` of an empty path ends in a slash, which `components` drops.
            let (other, inside): (PathBuf, PathBuf) =
                (other.components().collect(), inside.components().collect());
            if other != inside && (inside != root || other.starts_with(root)) {
                second.entry(other).or_default().insert(inside);
            }
        }
    }
    second
}

fn refuse_mounted_twice(subject: &str, component: &Path) -> Refusal {
    Refusal {
        reason: format!(
            "{subject} resolves through {component:?}, which mounts show at several paths of the \
             workspace"
        ),
        remedy: "Unmount all but one of them, or point the link or setting at a directory outside \
                 the workspace, then relaunch."
            .to_string(),
    }
}

/// A path of mountinfo, in which the kernel writes a space, tab, newline or `\` as `\` and three octal
/// digits.
fn unescaped(field: &[u8]) -> PathBuf {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, after)) = rest.split_first() {
        let octal = after.get(..3).and_then(|digits| {
            let digits = std::str::from_utf8(digits).ok()?;
            u8::from_str_radix(digits, 8).ok()
        });
        match octal {
            Some(escaped) if byte == b'\\' => {
                bytes.push(escaped);
                rest = &after[3..];
            }
            _ => {
                bytes.push(byte);
                rest = after;
            }
        }
    }
    PathBuf::from(OsString::from_vec(bytes))
}

fn identity(path: &Path) -> Option<(u64, u64)> {
    let metadata = fs::metadata(path).ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// Whether `dir`'s `.git` is a pointer file, at which git's search ends whether or not git can use the
/// gitdir that the file names.
fn ends_search(dir: &Path) -> bool {
    fs::metadata(dir.join(".git")).is_ok_and(|metadata| !metadata.is_dir())
}

/// Whether git takes `dir`'s `HEAD` for a gitdir's, as `validate_headref` decides (setup.c).
/// - A symlink counts by its target's text, `refs/...`, whatever is there.
/// - Of a file, git reads 255 bytes. They begin with `ref:`, any white space and `refs/`, or with
///   the 40 hex digits of a hash, whatever follows.
fn has_headref(dir: &Path) -> Result<bool, Refusal> {
    let head = dir.join("HEAD");
    if let Ok(target) = fs::read_link(&head) {
        return Ok(target.as_os_str().as_bytes().starts_with(b"refs/"));
    }
    let Some(text) = head_text(&head)? else {
        return Ok(false);
    };
    let symref = text.strip_prefix(b"ref:").is_some_and(|name| {
        let start = name.iter().position(|byte| !b" \t\n\r".contains(byte));
        start.is_some_and(|start| name[start..].starts_with(b"refs/"))
    });
    let detached = text.len() >= 40 && text[..40].iter().all(u8::is_ascii_hexdigit);
    Ok(symref || detached)
}

/// The first 255 bytes of `head`, which was no symlink, or `None` where there is no file of that
/// name.
fn head_text(head: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let undecided = |err: std::io::Error| undecided_layout(head, &err.to_string());
    let file = match open_unfollowed(head) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(undecided(err)),
    };
    if file.metadata().map_err(undecided)?.is_dir() {
        return Ok(None);
    }
    let mut text = Vec::new();
    let file = regular(file).map_err(undecided)?;
    file.take(255).read_to_end(&mut text).map_err(undecided)?;
    Ok(Some(text))
}

/// The contents of a regular file at a path without a symlink at its end, as a resolved chain's is.
fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    regular(open_unfollowed(path)?)?.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_text(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read_file(path)?).map_err(std::io::Error::other)
}

/// Another session can replace an entry meanwhile, so the open neither waits for a FIFO's writer nor
/// follows a symlink, and the opened object is the one that [`regular`] checks.
fn open_unfollowed(path: &Path) -> std::io::Result<fs::File> {
    // Linux's values on x86-64 and arm64; this crate has no dependency that names them.
    const O_NONBLOCK: i32 = 0o4000;
    const O_NOFOLLOW: i32 = if cfg!(target_arch = "aarch64") {
        0o100000
    } else {
        0o400000
    };
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK | O_NOFOLLOW)
        .open(path)
}

fn regular(file: fs::File) -> std::io::Result<fs::File> {
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(std::io::Error::other("it is not a regular file"))
    }
}

fn undecided_layout(path: &Path, why: &str) -> Refusal {
    Refusal {
        reason: format!("cannot read {path:?}: {why}"),
        remedy: "The workspace policy will not serve a tree whose repository layout it cannot \
                 decide. Make the reported path a file readable on the host, or rename it, then \
                 relaunch."
            .to_string(),
    }
}

/// The contexts `rel` may have, one per reading of its names. A step keeps the set of contexts its
/// prefix may have, so the readings cost one context per reading of a component, not one per
/// combination.
/// - Each name is read by its loosest spelling ([`loosest_spelling`]). Outside git state it is
///   also read by its [`ascii_reading`], under which a backing that ignores a code point resolves
///   `.gi<U+FE0F>t` to `.git`; such a name has both contexts, and is refused.
/// - Ordinary workspace data has the one context [`GitContext::NotGit`].
///
/// `None` when `rel` may be git state deeper than [`MAX_GIT_STATE_DEPTH`] components.
fn possible_contexts(rel: &[u8]) -> Option<Vec<GitContext>> {
    let mut contexts = vec![GitContext::root()];
    for (depth, component) in rel
        .split(|&byte| byte == b'/')
        .filter(|component| !component.is_empty() && *component != b".")
        .enumerate()
    {
        let mut next: Vec<GitContext> = Vec::new();
        for context in &contexts {
            let mut spellings = vec![loosest_spelling(context, component)];
            if *context == GitContext::NotGit {
                spellings.push(ascii_reading(component));
            }
            for spelling in spellings {
                let child = child_context(context, &spelling);
                if !next.contains(&child) {
                    next.push(child);
                }
            }
        }
        if depth >= MAX_GIT_STATE_DEPTH && next != [GitContext::NotGit] {
            return None;
        }
        contexts = next;
    }
    Some(contexts)
}

fn components_of(path: &Path) -> Vec<OsString> {
    path.components()
        .map(|component| match component {
            Component::RootDir | Component::Prefix(_) => OsString::from("/"),
            Component::CurDir => OsString::from("."),
            Component::ParentDir => OsString::from(".."),
            Component::Normal(name) => name.to_os_string(),
        })
        .collect()
}

/// Where a symlink in `directory` leads, with the target's leading `..` applied to `directory` as
/// text. The walk above found every component of `directory` to be a real directory. Resolving the
/// joined path from the root instead would refuse at the first component in a gitdir's writable
/// state, `.git/objects`, before reaching the `..` that leaves it. The rest of the target is left
/// for [`Workspace::resolve_chain`] to prove.
fn link_target(directory: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        return target.to_path_buf();
    }
    let mut base = directory.to_path_buf();
    let mut components = target.components();
    loop {
        let rest = components.as_path();
        match components.next() {
            Some(Component::ParentDir) => {
                base.pop();
            }
            Some(Component::CurDir) => {}
            _ => return base.join(rest),
        }
    }
}

/// `value` quoted as `{:?}` quotes it, except that a backslash stays single, as the file that names
/// the path spells it.
fn quoted_windows_path(value: &str) -> String {
    let parts: Vec<String> = value
        .split('\\')
        .map(|part| part.escape_debug().to_string())
        .collect();
    format!("\"{}\"", parts.join("\\"))
}

/// The drive directory below `drives` that holds `path`, such as `/mnt/c` for `/mnt/c/work`.
fn drive_of(drives: &Path, path: &Path) -> Option<PathBuf> {
    let letter = path.strip_prefix(drives).ok()?.components().next()?;
    Some(drives.join(letter))
}

/// `below` under `floor`, its `.` and `..` components applied as text, and a `..` at `floor` kept
/// there, as Windows keeps one at a drive's root.
fn lexical_below(floor: &Path, below: &Path) -> PathBuf {
    let mut path = floor.to_path_buf();
    for component in below.components() {
        match component {
            Component::ParentDir => {
                if path != floor {
                    path.pop();
                }
            }
            Component::Normal(name) => path.push(name),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    path
}

/// `text` less its trailing CR and LF, as git reads a `.git` pointer and a `commondir` file.
fn without_line_end(text: &str) -> &str {
    text.trim_end_matches(['\n', '\r'])
}

fn resolve_against(base: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HooksPath {
    Absent,
    /// Every `hooksPath` the file states, in file order, in each reading [`value_readings`] gives
    /// it. This scanner cannot tell which one git reads, so the caller judges them all.
    Values(Vec<String>),
    /// The file could hide a `hooksPath` somewhere this scanner cannot follow.
    Undecidable(Doubt),
}

/// Why [`scan_hooks_path`] cannot read a config file, with the 1-based line it stopped at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Doubt {
    OpenQuote(usize),
    OpenSectionHeader(usize),
    /// A `path` key: section names are not read, so this covers `include.path` and
    /// `includeIf.<condition>.path`, and also a `path` key of any other section.
    PathKey(usize),
    HooksPathBackslash(usize),
    HooksPathTilde(usize),
}

impl Doubt {
    /// The refusal for the config file `config_path`; each doubt has its own remedy.
    fn refusal(self, config_path: &Path) -> Refusal {
        match self {
            Doubt::OpenQuote(line) => Refusal {
                reason: format!(
                    "{config_path:?} leaves a double quote open on line {line}, so its values \
                     cannot be read"
                ),
                remedy: "The workspace policy cannot tell where hooks would run from. Close the \
                         quote on that line, and join a value that a trailing backslash continues \
                         onto one line, then relaunch."
                    .to_string(),
            },
            Doubt::OpenSectionHeader(line) => Refusal {
                reason: format!(
                    "{config_path:?} leaves a section header open on line {line}, so its keys \
                     cannot be read"
                ),
                remedy: "The workspace policy cannot tell where hooks would run from. Close the \
                         header on that line with `]`, then relaunch."
                    .to_string(),
            },
            Doubt::PathKey(line) => Refusal {
                reason: format!(
                    "{config_path:?} has a `path` key on line {line}; under `include` or \
                     `includeIf`, it names another config file, which the workspace policy does \
                     not read"
                ),
                remedy: "For an `include`, move the included file's settings into this file and \
                         delete the line. Moved here, an `includeIf`'s settings would apply \
                         whatever its condition, so either do that or delete the line while the \
                         sandbox serves this workspace. Delete or rename a `path` key that is not \
                         an include. Make the change, then relaunch."
                    .to_string(),
            },
            Doubt::HooksPathBackslash(line) => Refusal {
                reason: format!(
                    "{config_path:?} sets a hooksPath containing a backslash on line {line}"
                ),
                remedy: "The workspace policy does not decode escapes as git does. Write that \
                         hooksPath without backslashes, then relaunch."
                    .to_string(),
            },
            Doubt::HooksPathTilde(line) => Refusal {
                reason: format!(
                    "{config_path:?} sets a hooksPath starting with `~` on line {line}"
                ),
                remedy: "The workspace policy cannot expand `~` as the host does. Write that \
                         hooksPath as an absolute path, then relaunch."
                    .to_string(),
            },
        }
    }
}

/// A deliberately conservative scanner, not a git-config parser. It answers one question: could
/// this file put hooks inside the workspace? Every doubt becomes [`HooksPath::Undecidable`], which
/// refuses the mount.
///
/// Conservative must mean erring *toward refusing*. Keep that when changing this scanner:
/// - It skips section headers without reading their names. So it reports every `hooksPath` in the
///   file, and the caller protects *every* one that resolves inside the workspace. Keeping only the
///   last would fail open.
/// - Each doubt is a refusal, because any other reading would compare a different string from the
///   one hooks run from.
///
/// The worked example, the git syntax it reads and the reason for each doubt are in
/// `doc/git-metadata.md`, "Relocated hook directories".
fn scan_hooks_path(text: &str) -> HooksPath {
    let mut found: Vec<String> = Vec::new();
    for (index, raw) in text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .enumerate()
    {
        let number = index + 1;
        let Some(line) = strip_comment(raw) else {
            return HooksPath::Undecidable(Doubt::OpenQuote(number));
        };
        let Some(line) = after_section_headers(line) else {
            return HooksPath::Undecidable(Doubt::OpenSectionHeader(number));
        };
        // Git reads a key name up to `=` or whitespace and compares it ignoring case; a line
        // without `=` sets no path.
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();

        if key == "path" {
            // Section names are not read here, so this cannot tell `include.path` from a `path`
            // key of another section; the message says what was seen rather than asserting the
            // section.
            return HooksPath::Undecidable(Doubt::PathKey(number));
        }

        if key != "hookspath" {
            continue;
        }
        if value.contains('\\') {
            return HooksPath::Undecidable(Doubt::HooksPathBackslash(number));
        }
        for reading in value_readings(value) {
            // Git 2.52 and later remove this prefix, and an earlier git takes it as part of the path.
            // The git that will read the file is unknown here, so both paths count.
            let optional = reading.strip_prefix(":(optional)").map(str::to_string);
            for path in std::iter::once(reading).chain(optional) {
                if path.starts_with('~') {
                    return HooksPath::Undecidable(Doubt::HooksPathTilde(number));
                }
                if !path.is_empty() && !found.contains(&path) {
                    found.push(path);
                }
            }
        }
    }
    if found.is_empty() {
        HooksPath::Absent
    } else {
        HooksPath::Values(found)
    }
}

/// The line with any comment removed, or `None` when it leaves a double quote open.
///
/// - `#` and `;` begin a comment only *outside* quotes. Cutting the line at a quoted one would
///   compare a shorter path than the one hooks run from: `hooksPath = "#githooks"` would read as no
///   value at all, and `"./git#hooks"` as `./git`. So quoted forms are kept and judged whole.
/// - A backslash escapes the character after it, so `\"` in a section header's subsection does
///   not close the quote.
fn strip_comment(line: &str) -> Option<&str> {
    let mut quoted = false;
    let mut characters = line.char_indices();
    while let Some((at, ch)) = characters.next() {
        match ch {
            '\\' => {
                characters.next();
            }
            '"' => quoted = !quoted,
            '#' | ';' if !quoted => return Some(&line[..at]),
            _ => {}
        }
    }
    if quoted { None } else { Some(line) }
}

/// The line past every section header it begins with, as git reads `[a][core] hooksPath = x`, or
/// `None` when a header is left open. A `]` inside the quoted subsection does not end the header.
fn after_section_headers(line: &str) -> Option<&str> {
    let mut rest = line.trim_start();
    while rest.starts_with('[') {
        rest = rest[header_end(rest)? + 1..].trim_start();
    }
    Some(rest)
}

/// The index of the `]` closing the header `rest` begins with, or `None` when it is left open. A
/// `]` inside the quoted subsection does not end the header.
fn header_end(rest: &str) -> Option<usize> {
    let mut quoted = false;
    let mut characters = rest.char_indices();
    while let Some((at, ch)) = characters.next() {
        match ch {
            '\\' => {
                characters.next();
            }
            '"' => quoted = !quoted,
            ']' if !quoted => return Some(at),
            _ => {}
        }
    }
    None
}

/// The last `core.worktree` a gitdir's config states, as git reads it, or `None` where the file
/// states none or a line cannot be read.
/// - A doubt here records nothing and refuses nothing, unlike in [`scan_hooks_path`]: the pointer
///   file stays guarded by its name.
/// - Only the key `core.worktree` is read. A header with a subsection, `[core "x"]` or `[core.x]`,
///   opens another section (`config.c`, `get_extended_base_var`).
/// - A value with a backslash reads as none: git unescapes it (`parse_value`), and
///   [`value_readings`] does not.
fn core_worktree(text: &str) -> Option<String> {
    let value = core_worktrees(text)?.pop()?;
    let readings = value_readings(value);
    (readings.len() == 1 && !value.contains('\\')).then(|| readings[0].clone())
}

/// The text after the `=` of each `core.worktree`, or `None` where a line cannot be read, for which
/// [`scan_hooks_path`] refuses the file.
fn core_worktrees(text: &str) -> Option<Vec<&str>> {
    let mut in_core = false;
    let mut values = Vec::new();
    for raw in text.strip_prefix('\u{feff}').unwrap_or(text).lines() {
        let mut rest = strip_comment(raw)?.trim_start();
        while let Some(header) = rest.strip_prefix('[') {
            let end = header_end(header)?;
            in_core = header[..end].trim().eq_ignore_ascii_case("core");
            rest = header[end + 1..].trim_start();
        }
        if let Some((key, value)) = rest.split_once('=')
            && in_core
            && key.trim().eq_ignore_ascii_case("worktree")
        {
            values.push(value);
        }
    }
    Some(values)
}

/// The whitespace git's config parser skips: `isspace` of git's own `ctype.c`, without the
/// newline that ends a line.
fn is_git_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r')
}

/// What git reads from the text after a key's `=`, when that text holds balanced quotes and no
/// backslash:
/// - the quote characters are removed;
/// - whitespace outside quotes is dropped before the value and after its last other character (a
///   quote character counts as such a character, so `./x<TAB>""` keeps its tab);
/// - everything inside quotes is kept.
///
/// Whitespace outside quotes that is kept has two readings: git 2.39 replaces each such character
/// with a space, and git 2.47 keeps it (`parse_value`, config.c). Both are returned when they
/// differ.
fn value_readings(text: &str) -> Vec<String> {
    let mut verbatim = String::new();
    let mut spaced = String::new();
    let mut pending = String::new();
    let mut quoted = false;
    for ch in text.chars() {
        if is_git_space(ch) && !quoted {
            if !verbatim.is_empty() {
                pending.push(ch);
            }
            continue;
        }
        verbatim.push_str(&pending);
        spaced.extend(pending.drain(..).map(|_| ' '));
        if ch == '"' {
            quoted = !quoted;
        } else {
            verbatim.push(ch);
            spaced.push(ch);
        }
    }
    if verbatim == spaced {
        vec![verbatim]
    } else {
        vec![verbatim, spaced]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_remedy_says_what_to_do_then_relaunch() {
        // A remedy that states only why the guard refuses leaves the user to guess the fix. The
        // literals are read from this file, so the test covers a refusal added later too, unless
        // its remedy is built by `format!` or in a variable, as `refuse_unverifiable`'s is.
        let needle = concat!("rem", "edy:");
        let remedies: Vec<String> = include_str!("guard.rs")
            .split(needle)
            .skip(1)
            .filter_map(|rest| rest.trim_start().strip_prefix('"'))
            .map(|literal| {
                let end = literal
                    .char_indices()
                    .find(|&(at, ch)| ch == '"' && !literal[..at].ends_with('\\'))
                    .map_or(literal.len(), |(at, _)| at);
                let mut joined = String::new();
                for (index, line) in literal[..end].split("\\\n").enumerate() {
                    joined.push_str(if index == 0 { line } else { line.trim_start() });
                }
                joined
            })
            .collect();
        assert!(remedies.len() > 30, "found {} remedies", remedies.len());
        for remedy in &remedies {
            assert!(remedy.contains("then relaunch"), "{remedy}");
        }
    }

    #[test]
    fn a_config_without_hooks_path_is_absent() {
        assert_eq!(
            scan_hooks_path("[core]\n\tbare = false\n\trepositoryformatversion = 0\n"),
            HooksPath::Absent
        );
    }

    #[test]
    fn a_key_that_only_starts_with_path_or_hooks_path_is_another_key() {
        assert_eq!(
            scan_hooks_path("[tool]\n\tpathPrefix = x\n\thooksPathBackup = ./x\n"),
            HooksPath::Absent
        );
        assert_eq!(
            values(scan_hooks_path("[core]\n\tHOOKSPATH\t= ./x\n")),
            vec!["./x".to_string()]
        );
    }

    fn values(scanned: HooksPath) -> Vec<String> {
        match scanned {
            HooksPath::Values(values) => values,
            other => panic!("expected values, got {other:?}"),
        }
    }

    #[test]
    fn a_hooks_path_value_is_read_whatever_the_spacing_or_case() {
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = ./githooks\n")),
            vec!["./githooks".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path("[core]\nhookspath=/opt/hooks\n")),
            vec!["/opt/hooks".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path(
                "[core]\n\tHooksPath = \"./quoted hooks\"\n"
            )),
            vec!["./quoted hooks".to_string()]
        );
    }

    #[test]
    fn an_optional_hooks_path_is_read_with_and_without_its_prefix() {
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = :(optional)hooks\n")),
            vec![":(optional)hooks".to_string(), "hooks".to_string()]
        );
        assert_eq!(
            scan_hooks_path("[core]\n\thooksPath = \":(optional)~/hooks\"\n"),
            HooksPath::Undecidable(Doubt::HooksPathTilde(2))
        );
    }

    #[test]
    fn every_hooks_path_is_reported_because_sections_are_invisible() {
        // The fail-open reading this scanner must not have. `tool.hooksPath` is a key git never reads
        // for hooks, so git runs `./githooks` from inside the worktree; a scanner keeping only the
        // last value would answer `/opt/hooks` and leave `./githooks` writable. Both are reported
        // instead, and the caller serves each one that resolves inside read-only.
        assert_eq!(
            values(scan_hooks_path(
                "[core]\n\thooksPath = ./githooks\n[tool]\n\thooksPath = /opt/hooks\n"
            )),
            vec!["./githooks".to_string(), "/opt/hooks".to_string()]
        );
    }

    #[test]
    fn a_quoted_comment_character_stays_in_the_value() {
        // Git reads `#` and `;` inside quotes literally (measured against git 2.47). Truncating
        // there would compare a shorter path than hooks run from — and `"#githooks"` would read as
        // no value at all, which is the fail-open direction.
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = \"./git#hooks\"\n")),
            vec!["./git#hooks".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = \"#githooks\"\n")),
            vec!["#githooks".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = \"./a;b\"\n")),
            vec!["./a;b".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path(
                "[core]\n\thooksPath = ./githooks # the shared ones\n"
            )),
            vec!["./githooks".to_string()]
        );
    }

    #[test]
    fn a_value_this_scanner_cannot_read_faithfully_is_undecidable() {
        // Each of these would otherwise compare a different string than the one git resolves.
        assert!(matches!(
            scan_hooks_path("[core]\n\thooksPath = \"./unterminated\n"),
            HooksPath::Undecidable(_)
        ));
        assert!(matches!(
            scan_hooks_path("[core]\n\thooksPath = ./git\\\\hooks\n"),
            HooksPath::Undecidable(_)
        ));
    }

    #[test]
    fn a_hooks_path_after_a_section_header_on_its_line_is_read() {
        // Each spelling measured against git 2.47, which reads `core.hookspath` from all of them.
        for (config, read) in [
            ("[core]hooksPath=./x\n", "./x"),
            ("[core] hooksPath = ./githooks\n", "./githooks"),
            ("[a][core] hooksPath = ./two\n", "./two"),
            ("[a \"]\"][core] hooksPath = ./bracket\n", "./bracket"),
            ("[a \"\\\"#\"][core] hooksPath = ./escaped\n", "./escaped"),
            ("\u{feff}[core]hooksPath=./bom\n", "./bom"),
        ] {
            assert_eq!(
                values(scan_hooks_path(config)),
                vec![read.to_string()],
                "{config:?}"
            );
        }
        assert!(matches!(
            scan_hooks_path("[core\nhooksPath = ./x\n"),
            HooksPath::Undecidable(_)
        ));
    }

    #[test]
    fn a_hooks_path_value_is_read_without_its_quotes_as_git_reads_it() {
        // Measured against git 2.47: quotes anywhere in the value are removed, and whitespace is
        // kept inside them, at the ends too.
        for (config, read) in [
            ("[core]\n\thooksPath = ./a\"b\"c\n", "./abc"),
            ("[core]\n\thooksPath = \" ./sp \"\n", " ./sp "),
            ("[core]\n\thooksPath = \"\"./x\"\"\n", "./x"),
            ("[core]\n\thooksPath = \"./x\" ; c\n", "./x"),
            ("[core]\n\thooksPath = ./x\u{a0}\n", "./x\u{a0}"),
        ] {
            assert_eq!(
                values(scan_hooks_path(config)),
                vec![read.to_string()],
                "{config:?}"
            );
        }
        // `~` is expanded in what git read, whether or not it was quoted.
        assert!(matches!(
            scan_hooks_path("[core]\n\thooksPath = \"~/hooks\"\n"),
            HooksPath::Undecidable(_)
        ));
    }

    #[test]
    fn whitespace_inside_an_unquoted_value_is_reported_in_both_of_gits_readings() {
        // git 2.47 keeps the tab (measured); `parse_value` of git 2.39 replaces it with a space.
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = ./a\tb\n")),
            vec!["./a\tb".to_string(), "./a b".to_string()]
        );
        assert_eq!(
            values(scan_hooks_path("[core]\n\thooksPath = ./a  b\n")),
            vec!["./a  b".to_string()]
        );
        // A quote character ends the run of whitespace git would trim (measured against git
        // 2.47), so the tab before an empty pair of quotes is part of the directory's name.
        for (config, read) in [
            ("[core]\n\thooksPath = ./g\t\"\"\n", vec!["./g\t", "./g "]),
            (
                "[core]\n\thooksPath = ./g\t\"\" \t\n",
                vec!["./g\t", "./g "],
            ),
            (
                "[core]\n\thooksPath = ./g \t\"x\"\n",
                vec!["./g \tx", "./g  x"],
            ),
            ("[core]\n\thooksPath = ./g \"\" \n", vec!["./g "]),
            ("[core]\n\thooksPath = \"\" ./g\n", vec!["./g"]),
        ] {
            assert_eq!(values(scan_hooks_path(config)), read, "{config:?}");
        }
    }

    #[test]
    fn a_commented_hooks_path_is_not_a_value() {
        assert_eq!(
            scan_hooks_path("[core]\n\t# hooksPath = ./githooks\n"),
            HooksPath::Absent
        );
    }

    #[test]
    fn an_include_makes_the_answer_undecidable() {
        // The setting could be in the included file, which this scanner does not follow — so the
        // mount is refused rather than guessed at.
        assert!(matches!(
            scan_hooks_path("[include]\n\tpath = ../shared.config\n"),
            HooksPath::Undecidable(_)
        ));
        assert!(matches!(
            scan_hooks_path("[includeIf \"gitdir:~/work/\"]\n\tpath = work.config\n"),
            HooksPath::Undecidable(_)
        ));
        assert!(matches!(
            scan_hooks_path("[include] path = other\n"),
            HooksPath::Undecidable(_)
        ));
    }

    #[test]
    fn a_home_relative_hooks_path_is_undecidable() {
        assert!(matches!(
            scan_hooks_path("[core]\n\thooksPath = ~/dotfiles/hooks\n"),
            HooksPath::Undecidable(_)
        ));
    }

    #[test]
    fn each_unreadable_config_names_its_line_and_its_own_remedy() {
        // A remedy written for one doubt, such as setting core.hooksPath, does nothing for an open
        // quote or an include, which the scanner stops at before reading any hooksPath.
        let config = Path::new("/w/.git/config");
        for (text, doubt, in_reason, in_remedy) in [
            (
                "[core]\n\thooksPath = \"./unterminated\n",
                Doubt::OpenQuote(2),
                "double quote open on line 2",
                "Close the quote",
            ),
            (
                "[user]\n[core\nhooksPath = ./x\n",
                Doubt::OpenSectionHeader(2),
                "section header open on line 2",
                "with `]`",
            ),
            (
                "[include]\n\tpath = ../shared.config\n",
                Doubt::PathKey(2),
                "`path` key on line 2",
                "would apply whatever its condition",
            ),
            // A `path` key of any section refuses, since the scanner does not read section names.
            (
                "[tool]\n\tpath = x\n",
                Doubt::PathKey(2),
                "`path` key on line 2",
                "Delete or rename a `path` key that is not an include",
            ),
            (
                "[core]\n\thooksPath = ./git\\\\hooks\n",
                Doubt::HooksPathBackslash(2),
                "backslash on line 2",
                "without backslashes",
            ),
            (
                "[core]\n\thooksPath = ~/dotfiles/hooks\n",
                Doubt::HooksPathTilde(2),
                "starting with `~` on line 2",
                "as an absolute path",
            ),
        ] {
            assert_eq!(
                scan_hooks_path(text),
                HooksPath::Undecidable(doubt),
                "{text:?}"
            );
            let refusal = doubt.refusal(config);
            assert!(
                refusal.reason.starts_with("\"/w/.git/config\""),
                "{refusal}"
            );
            assert!(refusal.reason.contains(in_reason), "{refusal}");
            assert!(refusal.remedy.contains(in_remedy), "{refusal}");
            assert!(refusal.remedy.ends_with("then relaunch."), "{refusal}");
        }
    }

    #[test]
    fn a_config_that_is_not_utf8_is_refused_naming_the_line() {
        let root = scratch("not-utf8");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\tbare = false\n\tx = \xff\n",
        )
        .unwrap();
        let refusal = refused_with(&root, "not valid UTF-8 on line 3");
        assert!(
            refusal.remedy.contains("Rewrite that line in UTF-8"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    // --- The end-to-end guard, over real directories -------------------------

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "ko-agent-fs-guard-{}-{}-{name}",
            std::process::id(),
            std::time::SystemTime::UNIX_EPOCH
                .elapsed()
                .unwrap()
                .subsec_nanos()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    /// The guard with no file rules, in the host's own namespace: only the repository checks.
    fn check_hook_location(root: &Path) -> Result<Additions, Refusal> {
        resolve(
            root,
            &FileRules::default().with_git_access(GitAccess::Write),
            &[PathBuf::from("/")],
            None,
            &[],
            &[],
        )
    }

    /// The guard added no rule line; it records guarded objects for every tree.
    #[track_caller]
    fn assert_no_additions(additions: &Additions) {
        assert!(
            additions.read_only.is_empty()
                && additions.immovable.is_empty()
                && additions.aliases.is_empty(),
            "{additions:?}"
        );
    }

    #[track_caller]
    fn served_read_only(root: &Path) -> Additions {
        check_hook_location(root)
            .unwrap_or_else(|refusal| panic!("{root:?} was refused: {refusal}"))
    }

    #[track_caller]
    fn refused_with(root: &Path, token: &str) -> Refusal {
        let refusal = check_hook_location(root).expect_err(&format!(
            "{root:?} was served; expected a refusal naming {token:?}"
        ));
        assert!(
            refusal.reason.contains(token),
            "the refusal does not name {token:?}: {refusal}"
        );
        refusal
    }

    #[test]
    fn a_tree_without_a_repository_is_served() {
        let root = scratch("norepo");
        fs::write(root.join("file.txt"), b"x").unwrap();
        assert!(check_hook_location(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_ordinary_repository_is_served() {
        let root = scratch("ordinary");
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        fs::write(root.join(".git/hooks/pre-commit"), b"#!/bin/sh\n").unwrap();
        fs::write(root.join(".git/config"), b"[core]\n\tbare = false\n").unwrap();
        assert!(check_hook_location(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_symlink_inside_the_workspace_is_served_read_only() {
        let root = scratch("symlinked-in");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("shared-hooks")).unwrap();
        std::os::unix::fs::symlink("../shared-hooks", root.join(".git/hooks")).unwrap();
        let additions = served_read_only(&root);
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["shared-hooks".to_string()]),
        );
        assert!(additions.immovable.is_empty(), "{additions:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_symlink_out_of_the_workspace_is_served() {
        // Unreachable through the mount, so the sandbox cannot write it: nothing to refuse.
        let root = scratch("symlinked-out");
        let outside = scratch("symlinked-out-target");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".git/hooks")).unwrap();
        assert!(check_hook_location(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_hooks_path_inside_the_workspace_is_served_read_only_with_its_ancestors_immovable() {
        // husky's `.husky/_` is this case: every husky repository sets it.
        let root = scratch("hookspath-in");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("tools/githooks")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\thooksPath = ./tools/githooks\n",
        )
        .unwrap();
        let additions = served_read_only(&root);
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["tools/githooks".to_string()]),
        );
        assert_eq!(additions.immovable, BTreeSet::from(["tools".to_string()]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_resolving_to_the_workspace_root_is_refused() {
        // No read-only root except the whole tree could protect hooks kept at the top.
        let root = scratch("hookspath-root");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), b"[core]\n\thooksPath = .\n").unwrap();
        refused_with(&root, "workspace root");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_through_writable_git_state_is_still_refused() {
        // A gitdir's operational state cannot be made read-only as ordinary data can: git rewrites
        // it.
        let root = scratch("hookspath-objects");
        fs::create_dir_all(root.join(".git/objects/hooks")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\thooksPath = .git/objects/hooks\n",
        )
        .unwrap();
        refused_with(&root, "objects");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_masked_by_a_later_section_is_still_protected() {
        // End to end, the property `every_hooks_path_is_reported_because_sections_are_invisible`
        // checks at the scanner: the directory git would run `./githooks` from is read-only,
        // whatever follows it in the file.
        let root = scratch("hookspath-masked");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\thooksPath = ./githooks\n[tool]\n\thooksPath = /opt/hooks\n",
        )
        .unwrap();
        assert!(served_read_only(&root).read_only.contains("githooks"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_on_its_section_headers_line_is_protected() {
        let root = scratch("hookspath-header-line");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::write(root.join(".git/config"), b"[core] hooksPath = ./githooks\n").unwrap();
        assert!(served_read_only(&root).read_only.contains("githooks"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_ending_in_whitespace_before_empty_quotes_is_judged_with_the_whitespace() {
        // The directory git runs hooks from is `githooks<TAB>`; read without the tab, `githooks` would
        // be protected and the hook directory left writable.
        let root = scratch("hookspath-trailing-tab");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::create_dir_all(root.join("githooks\t")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\thooksPath = ./githooks\t\"\"\n",
        )
        .unwrap();
        assert!(served_read_only(&root).read_only.contains("githooks\t"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hooks_path_outside_the_workspace_is_served() {
        let root = scratch("hookspath-out");
        let outside = scratch("hookspath-out-target");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            format!("[core]\n\thooksPath = {}\n", outside.display()).as_bytes(),
        )
        .unwrap();
        assert!(check_hook_location(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_symlinked_dotgit_is_refused() {
        let root = scratch("symlinked-dotgit");
        let elsewhere = scratch("symlinked-dotgit-target");
        std::os::unix::fs::symlink(&elsewhere, root.join(".git")).unwrap();
        refused_with(&root, "symlink");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    #[test]
    fn a_pointer_file_gitdir_is_followed() {
        // A linked worktree's `.git` names its gitdir; the guard checks that gitdir's hooks.
        let root = scratch("pointer");
        let gitdir = scratch("pointer-gitdir");
        fs::create_dir_all(root.join("shared-hooks")).unwrap();
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", gitdir.display()).as_bytes(),
        )
        .unwrap();
        std::os::unix::fs::symlink(root.join("shared-hooks"), gitdir.join("hooks")).unwrap();
        assert!(served_read_only(&root).read_only.contains("shared-hooks"));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&gitdir);
    }

    #[test]
    fn a_pointer_file_is_read_as_git_reads_it() {
        // git takes the path after exactly `gitdir: `, less only the trailing CR and LF. `gd `
        // and `gd` are two directories, and the pointer names the first.
        let root = scratch("pointer-exact");
        let base = scratch("pointer-exact-gitdirs");
        fs::create_dir_all(root.join("githooks")).unwrap();
        for name in ["gd ", "gd"] {
            fs::create_dir_all(base.join(name)).unwrap();
        }
        fs::write(
            base.join("gd ").join("config.worktree"),
            b"[core]\n\thooksPath = ./githooks\n",
        )
        .unwrap();
        let named = base.join("gd ");
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\r\n", named.display()).as_bytes(),
        )
        .unwrap();
        assert_eq!(
            served_read_only(&root).read_only,
            BTreeSet::from(["githooks".to_string()]),
        );
        // A file git reads as no pointer at all.
        for text in ["gitdir:x\n", " gitdir: x\n", "\ngitdir: x\n", "gitdir: \n"] {
            fs::write(root.join(".git"), text).unwrap();
            refused_with(&root, "reads no gitdir path");
        }
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_pointer_file_naming_an_in_workspace_gitdir_is_refused() {
        // `git init --separate-git-dir admin .` run by the host: the gitdir's config and hooks
        // then have ordinary workspace names, and the host's next `git status` reads them.
        let root = scratch("separate-gitdir");
        fs::create_dir_all(root.join("admin/hooks")).unwrap();
        fs::write(root.join("admin/HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(root.join(".git"), b"gitdir: admin\n").unwrap();
        refused_with(&root, "admin");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_commondir_naming_an_in_workspace_directory_is_refused() {
        let root = scratch("commondir-in");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("common-git")).unwrap();
        fs::write(root.join(".git/commondir"), b"../common-git\n").unwrap();
        refused_with(&root, "common-git");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_common_config_reached_through_commondir_is_scanned() {
        // A linked worktree's shared config is in the common gitdir, not beside the worktree's
        // own `config.worktree`; a scan of only the located gitdir misses the file that names
        // the hooks git actually runs.
        let root = scratch("worktree");
        let gitdir = scratch("worktree-gitdir");
        let main = scratch("worktree-common");
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::write(main.join("config"), b"[core]\n\thooksPath = ./githooks\n").unwrap();
        fs::write(
            gitdir.join("commondir"),
            format!("{}\n", main.display()).as_bytes(),
        )
        .unwrap();
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", gitdir.display()).as_bytes(),
        )
        .unwrap();
        assert!(served_read_only(&root).read_only.contains("githooks"));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&gitdir);
        let _ = fs::remove_dir_all(&main);
    }

    /// A linked worktree on a Windows host's drive C, as the podman machine has it under
    /// `<scratch>/mnt`: the workspace at `C:/work/wt`, the main gitdir at `C:/work/main/.git`.
    /// `pointer` and `common_config` are the host's own text. The answer is the guard's under
    /// `host-drives <scratch>/mnt`, then without that line.
    fn windows_worktree(
        name: &str,
        pointer: &str,
        commondir: &str,
        common_config: &str,
    ) -> (Result<Additions, Refusal>, Result<Additions, Refusal>) {
        let base = scratch(name);
        let drives = base.join("mnt");
        let root = drives.join("c/work/wt");
        let main = drives.join("c/work/main/.git");
        let gitdir = main.join("worktrees/wt");
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::create_dir_all(&gitdir).unwrap();
        fs::create_dir_all(drives.join("d/hooks")).unwrap();
        fs::write(gitdir.join("HEAD"), b"ref: refs/heads/wt\n").unwrap();
        fs::write(gitdir.join("commondir"), commondir).unwrap();
        fs::write(main.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(main.join("config"), common_config).unwrap();
        fs::write(root.join(".git"), pointer).unwrap();
        // The launcher's host view on Windows: the workspace's own drive.
        let host_view = [drives.join("c")];
        let answers = (
            resolve(
                &root,
                &FileRules::default(),
                &host_view,
                Some(&drives),
                &[],
                &[],
            ),
            resolve(&root, &FileRules::default(), &host_view, None, &[], &[]),
        );
        let _ = fs::remove_dir_all(&base);
        answers
    }

    #[test]
    fn a_windows_drive_path_is_read_where_the_podman_machine_has_the_drive() {
        // `git worktree add` on Windows writes the pointer as `C:/...`, and a hooksPath may name
        // a workspace directory the same way. Read as relative, the hooksPath would protect
        // `C:/work/wt/githooks` below the root, while the host runs the hooks in `githooks`.
        let config = "[core]\n\thooksPath = C:/work/wt/githooks\n";
        let (with_drives, without) = windows_worktree(
            "drive",
            "gitdir: C:/work/main/.git/worktrees/wt\n",
            "../..\n",
            config,
        );
        let additions = with_drives.unwrap_or_else(|refusal| panic!("refused: {refusal}"));
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["githooks".to_string()])
        );
        assert!(additions.immovable.is_empty(), "{additions:?}");
        let refusal = without.expect_err("a C:/ pointer read as relative was served");
        assert!(refusal.reason.contains("inside the workspace"), "{refusal}");
        // Backslashes, a lowercase drive and an absolute commondir, as Git for Windows reads them.
        let (with_drives, _) = windows_worktree(
            "drive-backslash",
            "gitdir: c:\\work\\main\\.git\\worktrees\\wt\n",
            "C:\\work\\main\\.git\n",
            config,
        );
        let additions = with_drives.unwrap_or_else(|refusal| panic!("refused: {refusal}"));
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["githooks".to_string()])
        );
        // Git strips the `./` when it builds a hook's path, and Windows then applies the `..`.
        let (with_drives, _) = windows_worktree(
            "drive-dot-slash",
            "gitdir: C:/work/main/.git/worktrees/wt\n",
            "../..\n",
            "[core]\n\thooksPath = ./C:/../work/wt/githooks\n",
        );
        let additions = with_drives.unwrap_or_else(|refusal| panic!("refused: {refusal}"));
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["githooks".to_string()])
        );
    }

    #[test]
    fn a_windows_dot_dot_applies_to_the_text_before_any_lookup() {
        // Windows cancels `absent/..` without looking `absent` up, and keeps `..` at a drive's
        // root. A walk that looked `absent` up would stop there and leave `githooks` writable.
        for (name, pointer, config) in [
            (
                "dotdot-hooks",
                "gitdir: C:/work/main/.git/worktrees/wt\n",
                "[core]\n\thooksPath = C:/absent/../work/wt/githooks\n",
            ),
            (
                "dotdot-root",
                "gitdir: C:/work/main/.git/worktrees/wt\n",
                "[core]\n\thooksPath = C:/../work/wt/githooks\n",
            ),
            (
                "dotdot-pointer",
                "gitdir: absent/../../main/.git/worktrees/wt\n",
                "[core]\n\thooksPath = githooks\n",
            ),
        ] {
            let (with_drives, _) = windows_worktree(name, pointer, "../..\n", config);
            let additions =
                with_drives.unwrap_or_else(|refusal| panic!("{name} was refused: {refusal}"));
            assert_eq!(
                additions.read_only,
                BTreeSet::from(["githooks".to_string()]),
                "{name}",
            );
        }
    }

    /// The guard over `root` with `alias` standing in for a second spelling of the root, such as a
    /// bind mount or another case on a case-insensitive share: the walk takes `alias`'s identity
    /// for the root's.
    fn resolve_with_alias(root: &Path, alias: &Path) -> Result<Additions, Refusal> {
        let root = root.canonicalize().unwrap();
        let mut workspace = Workspace::open(
            root.clone(),
            vec![PathBuf::from("/")],
            None,
            FileRules::default(),
            &[],
        )?;
        let metadata = fs::metadata(alias).unwrap();
        workspace.root_identity = (metadata.dev(), metadata.ino());
        if let Some(gitdir) = workspace.locate_gitdir()? {
            workspace.check_repository(&gitdir, &root, OnOrdinary::Refuse)?;
        }
        workspace.check_bare_root()?;
        workspace.collect_guarded()?;
        Ok(workspace.additions)
    }

    #[test]
    fn a_second_spelling_of_the_root_is_judged_below_the_root_and_left_by_its_own_parent() {
        let base = scratch("alias").canonicalize().unwrap();
        let root = base.join("work/wt");
        let alias = base.join("alias");
        for dir in [
            root.join(".git/modules/sub"),
            root.join("githooks"),
            root.join("sub"),
            alias.join("sub"),
            alias.join("hooks3"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(root.join("payload"), b"#!/bin/sh\n").unwrap();
        // Through the second spelling: hook directories, a hook that links back by `..`, and a
        // submodule's worktree. A `..` out of the second spelling leads to its own parent, `base`,
        // as the kernel leads out of a bind mount, in one walk and in the walks that start where
        // another ended.
        std::os::unix::fs::symlink("../../work/wt/payload", alias.join("hooks3/pre-commit"))
            .unwrap();
        fs::write(
            root.join(".git/config"),
            format!(
                "[core]\n\thooksPath = {alias}/hooks2\n\thooksPath = {alias}/../work/wt/githooks\n\
                 \thooksPath = {alias}/hooks3\n",
                alias = alias.display(),
            ),
        )
        .unwrap();
        fs::write(
            root.join(".git/modules/sub/HEAD"),
            b"ref: refs/heads/main\n",
        )
        .unwrap();
        fs::write(
            root.join(".git/modules/sub/config"),
            format!("[core]\n\tworktree = {}/sub\n", alias.display()),
        )
        .unwrap();
        for pointer in [alias.join("sub/.git"), root.join("sub/.git")] {
            fs::write(pointer, b"gitdir: ../.git/modules/sub\n").unwrap();
        }
        let additions = resolve_with_alias(&root, &alias)
            .unwrap_or_else(|refusal| panic!("refused: {refusal}"));
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["githooks", "hooks2", "hooks3", "payload"].map(str::to_string)),
        );
        assert!(
            additions
                .guarded
                .iter()
                .any(|object| object.kind == GuardedKind::GitEntry && object.path == b"sub/.git"),
            "{additions:?}",
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_windows_path_the_podman_machine_does_not_place_is_refused() {
        let pointer = "gitdir: C:/work/main/.git/worktrees/wt\n";
        // Another drive is outside the host view, as a path outside the shares is.
        let config = "[core]\n\thooksPath = D:/hooks\n";
        let (with_drives, _) = windows_worktree("drive-other", pointer, "../..\n", config);
        let refusal = with_drives.expect_err("a hooksPath on another drive was served");
        assert!(
            refusal.reason.contains("outside the directories"),
            "{refusal}"
        );
        // A drive-relative path, a path rooted without a drive, a network share and a drive
        // that is no letter: Windows resolves each where the guard cannot tell.
        for (name, pointer, config) in [
            (
                "drive-relative",
                "gitdir: C:work/main/.git/worktrees/wt\n",
                "",
            ),
            ("drive-rooted", "gitdir: /work/main/.git/worktrees/wt\n", ""),
            (
                "drive-share",
                "gitdir: //server/share/.git/worktrees/wt\n",
                "",
            ),
            ("drive-digit", pointer, "[core]\n\thooksPath = 1:/hooks\n"),
            (
                "drive-relative-hooks",
                pointer,
                "[core]\n\thooksPath = C:githooks\n",
            ),
            // Git strips the `./` when it builds a hook's path, which leaves `C:githooks`.
            (
                "drive-dot-slash-hooks",
                pointer,
                "[core]\n\thooksPath = ./C:githooks\n",
            ),
        ] {
            let (with_drives, _) = windows_worktree(name, pointer, "../..\n", config);
            let refusal = with_drives.expect_err(&format!("{name} was served"));
            assert!(
                refusal.reason.contains("a Windows path"),
                "{name}: {refusal}"
            );
            assert!(refusal.remedy.contains("drive letter"), "{name}: {refusal}");
        }
        // The refusal shows the path as the file spells it, so that the user finds it there.
        let pointer = "gitdir: C:work\\main\\.git\\worktrees\\wt\n";
        let (with_drives, _) = windows_worktree("drive-spelled", pointer, "../..\n", "");
        let refusal = with_drives.expect_err("a drive-relative pointer was served");
        assert!(
            refusal
                .reason
                .contains(r#"names "C:work\main\.git\worktrees\wt", a Windows path"#),
            "{refusal}"
        );
    }

    #[test]
    fn a_worktree_config_with_an_inside_hooks_path_is_served_read_only() {
        let root = scratch("config-worktree");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("githooks")).unwrap();
        fs::write(
            root.join(".git/config.worktree"),
            b"[core]\n\thooksPath = ./githooks\n",
        )
        .unwrap();
        assert!(served_read_only(&root).read_only.contains("githooks"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_protected_file_aliased_through_a_reaimable_workspace_intermediate_is_refused() {
        // The two-hop chain a final-target check misses: at validation the chain ends outside the
        // workspace, but its intermediate is an ordinary workspace name the sandbox can re-aim.
        let outside = scratch("two-hop-target");
        fs::write(outside.join("real-config"), b"[core]\n").unwrap();

        let root = scratch("two-hop-config");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink("../cfglink", root.join(".git/config")).unwrap();
        std::os::unix::fs::symlink(outside.join("real-config"), root.join("cfglink")).unwrap();
        refused_with(&root, "cfglink");
        let _ = fs::remove_dir_all(&root);

        // For hooks the intermediate is immovable instead, so it cannot be re-aimed; the chain
        // ends outside, where the mount reaches nothing.
        let root = scratch("two-hop-hooks");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink("../hooklink", root.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("hooklink")).unwrap();
        let additions = served_read_only(&root);
        assert_eq!(
            additions.immovable,
            BTreeSet::from(["hooklink".to_string()])
        );
        assert!(additions.read_only.is_empty(), "{additions:?}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_config_aliased_into_operational_git_state_is_refused() {
        // "Under .git" is not an exemption: the operational subtrees are writable, so a config
        // whose bytes are in .git/objects is a config the sandbox chooses.
        let root = scratch("alias-operational");
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::write(root.join(".git/objects/aux"), b"[core]\n").unwrap();
        std::os::unix::fs::symlink("objects/aux", root.join(".git/config")).unwrap();
        refused_with(&root, "objects");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_object_store_link_into_the_workspace_is_refused_and_one_leading_out_is_served() {
        // Each link leads a name the workspace policy protects to an ordinary one the sandbox
        // writes.
        for (link, target) in [
            (".git/objects", "../objects"),
            (".git/objects/info", "../../info"),
            (".git/objects/info/alternates", "../../../alternates"),
            (".git/objects/info/http-alternates", "../../../alternates"),
            (".git/objects", ".."),
        ] {
            let root = scratch("alternates-link");
            let link_path = root.join(link);
            fs::create_dir_all(link_path.parent().unwrap()).unwrap();
            fs::create_dir_all(root.join("objects/info")).unwrap();
            fs::create_dir_all(root.join("info")).unwrap();
            std::os::unix::fs::symlink(target, &link_path).unwrap();
            let refusal =
                check_hook_location(&root).expect_err(&format!("{link} -> {target} was served"));
            assert!(refusal.reason.contains("workspace"), "{refusal}");
            let _ = fs::remove_dir_all(&root);
        }

        // Objects kept outside, and a link out that leads back in below it.
        let root = scratch("objects-outside");
        let store = scratch("objects-outside-store");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(store.join("info")).unwrap();
        std::os::unix::fs::symlink(&store, root.join(".git/objects")).unwrap();
        assert!(check_hook_location(&root).is_ok());
        std::os::unix::fs::symlink(root.join("payload"), store.join("info/alternates")).unwrap();
        let refusal = check_hook_location(&root).expect_err("a link back in was served");
        assert!(refusal.reason.contains("alternates"), "{refusal}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&store);

        // A relative link leading out leaves `.git/objects` by `..`, and is served too. The scratch
        // directories are siblings, so `root/../<store>` is the store.
        for (link, up) in [
            (".git/objects", "../.."),
            (".git/objects/info", "../../.."),
            (".git/objects/info/alternates", "../../../.."),
            (".git/objects/info/http-alternates", "../../../.."),
        ] {
            let root = scratch("objects-relative");
            let store = scratch("objects-relative-store");
            let store_name = store.file_name().unwrap().to_str().unwrap();
            let link_path = root.join(link);
            fs::create_dir_all(link_path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(format!("{up}/{store_name}"), &link_path).unwrap();
            assert!(
                check_hook_location(&root).is_ok(),
                "{link} -> {up}/{store_name} was refused"
            );
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&store);
        }

        let root = scratch("alternates-real");
        fs::create_dir_all(root.join(".git/objects/info")).unwrap();
        fs::write(root.join(".git/objects/info/alternates"), b"/elsewhere\n").unwrap();
        assert!(check_hook_location(&root).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_external_gitdir_whose_object_store_links_back_into_the_workspace_protects_the_target() {
        for (link, target) in [
            ("objects/info/alternates", "payload"),
            ("objects/info", "info"),
        ] {
            let root = scratch("external-objects");
            let gitdir = scratch("external-objects-gitdir");
            fs::write(
                root.join(".git"),
                format!("gitdir: {}\n", gitdir.display()).as_bytes(),
            )
            .unwrap();
            let link_path = gitdir.join(link);
            fs::create_dir_all(link_path.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(root.join(target), &link_path).unwrap();
            assert_eq!(
                served_read_only(&root).read_only,
                BTreeSet::from([target.to_string()]),
                "{link}",
            );
            let _ = fs::remove_dir_all(&root);
            let _ = fs::remove_dir_all(&gitdir);
        }
    }

    #[test]
    fn a_chain_into_a_submodule_s_gitdir_is_served_since_a_session_writes_nothing_there() {
        // The root's own submodule, one of a linked worktree, and one of a nested repository.
        for (name, modules) in [
            ("modules-root", ".git/modules"),
            ("modules-worktree", ".git/worktrees/w/modules"),
            ("modules-nested", "vendor/lib/.git/modules"),
        ] {
            let root = scratch(name);
            let objects = root.join(modules).join("sub/objects");
            fs::create_dir_all(&objects).unwrap();
            fs::write(objects.with_file_name("HEAD"), SYMREF).unwrap();
            fs::create_dir_all(root.join(".git/hooks")).unwrap();
            std::os::unix::fs::symlink(objects.join("hook"), root.join(".git/hooks/pre-commit"))
                .unwrap();
            assert!(check_hook_location(&root).is_ok(), "{modules}");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a_chain_spelling_git_state_in_another_case_is_judged_as_the_sandbox_spells_it() {
        // On a case-insensitive backing, `.git/OBJECTS/pack` is the file the sandbox writes as
        // `.git/objects/pack`.
        let root = scratch("case-objects");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink("OBJECTS/pack", root.join(".git/config")).unwrap();
        refused_with(&root, "OBJECTS");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_chain_through_a_name_spelled_like_an_8_3_short_name_refuses() {
        // An existing entry of that shape is refused too: a hard link stands in for the drive
        // mount's short name, and a long name may have the shape itself.
        for (setup, target) in [
            (&[".git/COMMIT_EDITMSG", ".git/COMMIT~1"][..], "COMMIT~1"),
            (&["pre-commit-hook", "PRE-CO~1"], "../PRE-CO~1"),
            (&["HOOK~12", "HOOK~12"], "../HOOK~12"),
            (&[], "PACKED~1"),
            (&[], "s\u{e9}lect~1.lnk"),
            // Win32 drops the trailing period, which leaves the shape.
            (&[], "PACKED~1.LNK."),
            // The longest base and extension, each with a letter that `fold` turns into two.
            (&[], "STRA\u{df}E~1.\u{df}XY"),
        ] {
            let root = scratch("short-name");
            fs::create_dir_all(root.join(".git")).unwrap();
            if let [long, short] = setup {
                fs::write(root.join(long), b"").unwrap();
                if long != short {
                    fs::hard_link(root.join(long), root.join(short)).unwrap();
                }
            }
            std::os::unix::fs::symlink(target, root.join(".git/config")).unwrap();
            refused_with(&root, "8.3 short name");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn only_the_operational_entries_outside_modules_are_writable_under_a_reading() {
        for (rel, writable) in [
            (".git/objects/pack", true),
            (".git/Logs/HEAD", true),
            (".git/worktrees/w/index", true),
            (".git/modules/a/b/objects/pack", false),
            (".git/MODULES/a/Logs/HEAD", false),
            (".git/worktrees/w/modules/a/refs/heads/main", false),
            (".git/modules/a/hooks/pre-commit", false),
            (".git/modules/a/b/c/config", false),
            (".git/modules/a", false),
            (".git/hooks/pre-commit", false),
            (".git/config", false),
        ] {
            let writable_under_some = possible_contexts(rel.as_bytes())
                .unwrap()
                .iter()
                .any(|context| classify(GitAccess::Write, context) != GitPathClass::Protected);
            assert_eq!(writable_under_some, writable, "{rel}");
        }
    }

    #[test]
    fn a_name_read_as_ascii_as_a_guarded_name_refuses() {
        // A hook chain records ordinary data; this name may be the gitdir on a backing that
        // ignores U+FE0F.
        for name in [".gi\u{fe0f}t", ".ko-agent-sand\u{fe0f}box"] {
            let root = scratch("ascii-reading");
            fs::create_dir_all(root.join(".git/hooks")).unwrap();
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("hook"), b"").unwrap();
            std::os::unix::fs::symlink(
                format!("../../{name}/hook"),
                root.join(".git/hooks/pre-commit"),
            )
            .unwrap();
            refused_with(&root, "writable by the sandbox");
            let _ = fs::remove_dir_all(&root);
        }
        assert_eq!(
            possible_contexts("caf\u{e9}/notes".as_bytes()),
            Some(vec![GitContext::NotGit]),
        );
    }

    #[test]
    fn git_state_deeper_than_the_bpf_walk_refuses_and_ordinary_data_does_not() {
        let deep = |prefix: &str| {
            let mut rel = prefix.to_string();
            while rel.split('/').count() <= MAX_GIT_STATE_DEPTH {
                rel.push_str("/a");
            }
            rel
        };
        assert!(possible_contexts(deep(".git/modules").as_bytes()).is_none());
        assert!(possible_contexts(format!("{}/.git/x", deep("src")).as_bytes()).is_none());
        assert_eq!(
            possible_contexts(deep("src").as_bytes()),
            Some(vec![GitContext::NotGit]),
        );
        let root = scratch("deep-git-state");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink(deep("modules").as_str(), root.join(".git/config")).unwrap();
        refused_with(&root, "components below the workspace root");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_external_hooks_directory_with_a_link_back_into_the_workspace_protects_the_target() {
        // An out-of-workspace hooksPath is legitimate, but an individual hook symlinked back into
        // ordinary workspace data is the same relocation one level down.
        let root = scratch("external-hooks");
        let outside = scratch("external-hooks-dir");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            format!("[core]\n\thooksPath = {}\n", outside.display()).as_bytes(),
        )
        .unwrap();
        std::os::unix::fs::symlink(root.join("payload"), outside.join("pre-commit")).unwrap();
        assert_eq!(
            served_read_only(&root).read_only,
            BTreeSet::from(["payload".to_string()]),
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn unreadable_or_undecodable_protected_files_refuse_rather_than_read_as_absent() {
        // Only NotFound means absent. A config that cannot be decoded holds values that cannot be
        // compared with the path hooks run from, and a config that cannot be read at all is the
        // same doubt.
        let root = scratch("non-utf8-config");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), [0xff, 0xfe, b'[', b'c', b'\n']).unwrap();
        refused_with(&root, "UTF-8");
        let _ = fs::remove_dir_all(&root);

        let root = scratch("config-as-directory");
        fs::create_dir_all(root.join(".git/config")).unwrap();
        refused_with(&root, "cannot read");
        let _ = fs::remove_dir_all(&root);
    }

    const HASH: &str = "0123456789abcdef0123456789ABCDEF01234567";

    /// A root with `head` as its `HEAD`, and `objects` and `refs` directories.
    fn bare_root(name: &str, head: &[u8]) -> PathBuf {
        let root = scratch(name);
        fs::write(root.join("HEAD"), head).unwrap();
        fs::create_dir_all(root.join("objects")).unwrap();
        fs::create_dir_all(root.join("refs")).unwrap();
        root
    }

    /// Host git 2.47.3 adopts each of these roots and runs commands from its config.
    #[test]
    fn a_root_that_git_takes_for_a_gitdir_is_refused_in_every_form() {
        let refused = |root: PathBuf| {
            refused_with(&root, "a bare repository");
            let _ = fs::remove_dir_all(&root);
        };
        for (name, head) in [
            ("symref", "ref: refs/heads/main\n".to_string()),
            ("symref-spaces", "ref:\n\t refs/heads/main".to_string()),
            ("detached", format!("{HASH}\n")),
            ("detached-sha256", format!("{HASH}{}\n", &HASH[..24])),
            ("detached-then-text", format!("{HASH} text\n")),
            ("detached-then-digits", format!("{HASH}0")),
        ] {
            refused(bare_root(&format!("bare-{name}"), head.as_bytes()));
        }
        let mut binary = HASH.as_bytes().to_vec();
        binary.extend([b'\n', 0xff]);
        refused(bare_root("bare-binary", &binary));

        // The branch has no file while it has no commit, and after `git pack-refs`.
        let root = bare_root("bare-symlink-head", b"");
        fs::remove_file(root.join("HEAD")).unwrap();
        std::os::unix::fs::symlink("refs/heads/main", root.join("HEAD")).unwrap();
        refused(root);

        let root = bare_root("bare-files", b"ref: refs/heads/main\n");
        for name in ["objects", "refs"] {
            fs::remove_dir(root.join(name)).unwrap();
            fs::write(root.join(name), b"").unwrap();
            let executable = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            fs::set_permissions(root.join(name), executable).unwrap();
        }
        refused(root);

        let root = scratch("bare-commondir");
        fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(root.join("commondir"), b"common\n").unwrap();
        fs::create_dir_all(root.join("common/objects")).unwrap();
        fs::create_dir_all(root.join("common/refs")).unwrap();
        refused(root);

        // Not yet one, but a session can make directories.
        let root = scratch("bare-without-directories");
        fs::write(root.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        refused(root);
    }

    /// Git passes over a `.git` directory that it cannot use, such as an empty one, and which ones
    /// it can use depends on the host's user.
    #[test]
    fn a_bare_root_is_refused_whatever_its_dotgit_holds() {
        let beside = |name: &str, prepare: &dyn Fn(&Path)| {
            let root = bare_root(name, b"ref: refs/heads/main\n");
            prepare(&root.join(".git"));
            refused_with(&root, "a bare repository");
            let _ = fs::remove_dir_all(&root);
        };
        beside("bare-dotgit-empty", &|dotgit| {
            fs::create_dir(dotgit).unwrap()
        });
        beside("bare-dotgit-usable", &|dotgit| {
            for entry in ["objects", "refs"] {
                fs::create_dir_all(dotgit.join(entry)).unwrap();
            }
            fs::write(dotgit.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        });
    }

    #[test]
    fn a_fifo_named_head_never_blocks() {
        let fifo_head = |root: &Path| {
            let _ = fs::remove_file(root.join("HEAD"));
            let made = std::process::Command::new("mkfifo")
                .arg(root.join("HEAD"))
                .status()
                .unwrap();
            assert!(made.success());
        };
        let root = bare_root("bare-head-fifo", b"");
        fifo_head(&root);
        refused_with(&root, "not a regular file");
        let _ = fs::remove_dir_all(&root);
    }

    /// A symlink that takes HEAD's place after `has_headref` found none there. Git takes the dangling
    /// one for a valid HEAD, so the root must not pass as one without a HEAD.
    #[test]
    fn a_symlink_that_replaces_head_during_the_check_is_refused() {
        let root = scratch("head-replaced");
        fs::write(root.join("text"), b"text\n").unwrap();
        for target in ["refs/heads/main", "text"] {
            std::os::unix::fs::symlink(target, root.join("HEAD")).unwrap();
            let refusal = head_text(&root.join("HEAD")).unwrap_err();
            assert!(refusal.reason.contains("cannot read"), "{refusal}");
            fs::remove_file(root.join("HEAD")).unwrap();
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_root_that_only_resembles_a_gitdir_is_served() {
        let served = |root: PathBuf| {
            assert!(check_hook_location(&root).is_ok(), "{root:?} was refused");
            let _ = fs::remove_dir_all(&root);
        };
        for (name, head) in [
            ("text", b"an ordinary file named HEAD\n".as_slice()),
            ("symref-outside-refs", b"ref: nonsense\n"),
            ("short-hash", &HASH.as_bytes()[..39]),
            (
                "space-before-hash",
                b" 0123456789abcdef0123456789abcdef01234567\n",
            ),
            ("not-utf8", b"\xff\xfe"),
            ("empty", b""),
        ] {
            served(bare_root(&format!("bare-head-{name}"), head));
        }
        let root = bare_root("bare-head-link-elsewhere", b"");
        fs::rename(root.join("HEAD"), root.join("other")).unwrap();
        fs::write(root.join("other"), b"ref: refs/heads/main\n").unwrap();
        std::os::unix::fs::symlink("other", root.join("HEAD")).unwrap();
        served(root);
        let root = bare_root("bare-head-directory", b"");
        fs::remove_file(root.join("HEAD")).unwrap();
        fs::create_dir(root.join("HEAD")).unwrap();
        served(root);
    }

    #[test]
    fn a_relative_hooks_path_is_judged_from_every_directory_git_runs_hooks_in() {
        // Most hooks run from the worktree root, but the hooks of a push run from $GIT_DIR:
        // `../hooksx` read from the worktree leaves this workspace, while the same value read from
        // `.git` is `hooksx` at the root — the directory `pre-receive` executes from on a
        // host-side push into this repository, and so read-only.
        let root = scratch("hookspath-gitdir-base");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("hooksx")).unwrap();
        fs::write(
            root.join(".git/config"),
            b"[core]\n\thooksPath = ../hooksx\n",
        )
        .unwrap();
        assert!(served_read_only(&root).read_only.contains("hooksx"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_symlink_loop_on_a_protected_path_is_refused_rather_than_spun_on() {
        let root = scratch("symlink-loop");
        fs::create_dir_all(root.join(".git")).unwrap();
        std::os::unix::fs::symlink("config", root.join(".git/config")).unwrap();
        refused_with(&root, "symlink hops");
        let _ = fs::remove_dir_all(&root);
    }

    // --- Nested and bare repositories ----------------------------------------

    const SYMREF: &[u8] = b"ref: refs/heads/main\n";

    /// A gitdir at `path`, as `git init` lays it out, with `config`.
    fn make_gitdir(path: &Path, config: &str) {
        for name in ["objects", "refs", "hooks"] {
            fs::create_dir_all(path.join(name)).unwrap();
        }
        fs::write(path.join("HEAD"), SYMREF).unwrap();
        fs::write(path.join("config"), config).unwrap();
    }

    /// The guard's answer for the directories `repositories`, under the default rules' order.
    fn check_nested(
        root: &Path,
        access: GitAccess,
        repositories: &[&str],
    ) -> Result<Additions, Refusal> {
        let line = |word, name: &str| crate::policy::RuleLine {
            word,
            components: name.split('/').map(|name| name.into()).collect(),
            anchored: false,
        };
        let rules = FileRules::new(vec![
            line(RuleWord::ReadOnly, ".repo"),
            line(RuleWord::Writable, "node_modules"),
            line(RuleWord::ReadOnlyFile, "head"),
            line(RuleWord::Writable, "lifted"),
        ]);
        let repositories: Vec<PathBuf> = repositories.iter().map(PathBuf::from).collect();
        resolve(
            root,
            &rules.with_git_access(access),
            &[PathBuf::from("/")],
            None,
            &repositories,
            &[],
        )
    }

    /// What the guard makes read-only and immovable in either access, which must agree.
    #[track_caller]
    fn nested_additions(root: &Path, repositories: &[&str]) -> (Vec<String>, Vec<String>) {
        let [read_only, write] = [GitAccess::ReadOnly, GitAccess::Write].map(|access| {
            let additions = check_nested(root, access, repositories)
                .unwrap_or_else(|refusal| panic!("{access:?}: refused: {refusal}"));
            (
                additions.read_only.into_iter().collect::<Vec<_>>(),
                additions.immovable.into_iter().collect::<Vec<_>>(),
            )
        });
        assert_eq!(read_only, write);
        read_only
    }

    fn paths(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_nested_repository_s_hooks_in_its_worktree_are_read_only() {
        let root = scratch("nested-hooks");
        make_gitdir(
            &root.join("apps/web/.git"),
            "[core]\n\thooksPath = githooks\n",
        );
        make_gitdir(&root.join("plain/.git"), "[core]\n\tbare = false\n");
        assert_eq!(
            nested_additions(&root, &["apps/web", "plain"]),
            (paths(&["apps/web/githooks"]), vec![]),
        );

        // Moving `apps/web` would aim a relative path that leaves it elsewhere. A push's hooks run
        // from the gitdir, where the same value names `apps/web/shared`.
        make_gitdir(
            &root.join("apps/web/.git"),
            "[core]\n\thooksPath = ../shared\n",
        );
        assert_eq!(
            nested_additions(&root, &["apps/web"]),
            (
                paths(&["apps/shared", "apps/web/shared"]),
                paths(&["apps", "apps/web"]),
            ),
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_configured_worktree_s_hooks_are_read_only() {
        let root = scratch("nested-worktree-key");
        fs::create_dir_all(root.join("elsewhere/wt")).unwrap();
        let config =
            |worktree: &str| format!("[core]\n\tworktree = {worktree}\n\thooksPath = githooks\n");
        make_gitdir(&root.join("repo/.git"), &config("../../elsewhere/wt"));
        assert_eq!(
            nested_additions(&root, &["repo"]),
            (
                paths(&["elsewhere/wt/githooks", "repo/githooks"]),
                paths(&["elsewhere", "elsewhere/wt", "repo"]),
            ),
        );
        make_gitdir(&root.join("repo/.git"), &config("..\\\\elsewhere"));
        let refusal = check_nested(&root, GitAccess::Write, &["repo"]).unwrap_err();
        assert!(refusal.reason.contains("backslash"), "{refusal}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_nested_repository_s_unreadable_configuration_is_refused() {
        let root = scratch("nested-include");
        make_gitdir(&root.join("apps/web/.git"), "[include]\n\tpath = x\n");
        let refusal = check_nested(&root, GitAccess::ReadOnly, &["apps/web"]).unwrap_err();
        assert!(refusal.reason.contains("apps/web/.git/config"), "{refusal}");
        let _ = fs::remove_dir_all(&root);
    }

    /// `check_nested` for the workspace root `below` in the directory `above`.
    #[track_caller]
    fn additions_below(above: &Path, below: &str) -> (Vec<String>, Vec<String>) {
        fs::create_dir_all(above.join(below)).unwrap();
        nested_additions(&above.join(below), &[])
    }

    #[test]
    fn the_hooks_of_a_repository_above_the_root_are_read_only() {
        let above = scratch("above");
        make_gitdir(
            &above.join(".git"),
            "[core]\n\thooksPath = apps/web/tools/hooks\n",
        );
        let hooks = (paths(&["tools/hooks"]), paths(&["tools"]));
        assert_eq!(additions_below(&above, "apps/web"), hooks);

        // Git passes over a directory `.git` that it does not accept, in the root and above it.
        fs::create_dir_all(above.join("apps/web/.git")).unwrap();
        make_gitdir(&above.join("apps/.git"), "[core]\n\thooksPath = web/x\n");
        fs::remove_dir(above.join("apps/.git/refs")).unwrap();
        assert_eq!(additions_below(&above, "apps/web"), hooks);

        // The user runs git in each repository above.
        fs::create_dir_all(above.join("apps/.git/refs")).unwrap();
        assert_eq!(
            additions_below(&above, "apps/web"),
            (paths(&["tools/hooks", "x"]), paths(&["tools"])),
        );

        // The guard does not refuse for a repository that it cannot judge, above the one that git uses.
        make_gitdir(&above.join(".git"), "[include]\n\tpath = x\n");
        assert_eq!(additions_below(&above, "apps/web"), (paths(&["x"]), vec![]));
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_root_with_its_own_repository_gets_the_hooks_of_the_one_above_protected_too() {
        // A session can make git pass over the root's `.git/`, by removing its empty `refs/`.
        let above = scratch("above-own");
        make_gitdir(&above.join(".git"), "[core]\n\thooksPath = web/hooks\n");
        make_gitdir(&above.join("web/.git"), "");
        assert_eq!(additions_below(&above, "web"), (paths(&["hooks"]), vec![]));

        // The guard refuses for a repository above that it cannot judge only while git uses that one.
        fs::write(above.join(".git/config"), "[include]\n\tpath = x\n").unwrap();
        assert_eq!(additions_below(&above, "web"), (vec![], vec![]));
        fs::remove_dir(above.join("web/.git/refs")).unwrap();
        check_nested(&above.join("web"), GitAccess::ReadOnly, &[]).unwrap_err();
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn what_host_git_read_replaces_the_scan_of_a_repository() {
        let above = scratch("host-config").canonicalize().unwrap();
        let include = "[include]\n\tpath = x\n";
        for repository in [".git", "ws/.git", "ws/lib/.git"] {
            make_gitdir(&above.join(repository), include);
        }
        let outside = above.join(".git/config").display().to_string();
        let answer = |configs: &[HostConfig]| host_answer(&above.join("ws"), &["lib"], configs);
        let configs = [
            host_config("", &[".git/config"], &[(".git/x", "own")]),
            host_config("..", &[&outside], &[("/home/u/.gitconfig", "ws/parent")]),
            host_config(
                "lib",
                &["lib/.git/config"],
                &[("/home/u/.gitconfig", ".githooks")],
            ),
        ];
        let source = |file: &str| (file.to_string(), "sets core.hooksPath");
        assert_eq!(
            answer(&configs).unwrap().sources,
            BTreeMap::from([
                ("lib/.githooks".to_string(), source("/home/u/.gitconfig")),
                ("own".to_string(), source(".git/x")),
                ("parent".to_string(), source("/home/u/.gitconfig")),
            ]),
        );
        // Without an answer, the scan refuses the include.
        answer(&configs[1..]).unwrap_err();
        answer(&configs[..2]).unwrap_err();
        // So it does where git answered without the repository's own file, which it leaves out of a gitdir
        // that it did not accept then: a session can make `refs/` again before the guard looks.
        let mut unread = configs.clone();
        unread[0].read.clear();
        answer(&unread).unwrap_err();
        let _ = fs::remove_dir_all(&above);
    }

    fn host_config(directory: &str, read: &[&str], hooks: &[(&str, &str)]) -> HostConfig {
        let pair = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
        HostConfig {
            directory: PathBuf::from(directory),
            read: read.iter().map(|file| file.to_string()).collect(),
            hooks_paths: hooks.iter().map(pair).collect(),
            ..HostConfig::default()
        }
    }

    fn host_answer(
        root: &Path,
        repositories: &[&str],
        configs: &[HostConfig],
    ) -> Result<Additions, Refusal> {
        let repositories: Vec<PathBuf> = repositories.iter().map(PathBuf::from).collect();
        let view = [PathBuf::from("/")];
        resolve(
            root,
            &FileRules::default(),
            &view,
            None,
            &repositories,
            configs,
        )
    }

    #[test]
    fn a_configuration_file_in_the_workspace_is_read_only_whether_or_not_it_exists() {
        let top = scratch("host-includes").canonicalize().unwrap();
        let root = top.join("ws");
        make_gitdir(&root.join(".git"), "[include]\n\tpath = ../shared/config\n");
        fs::create_dir_all(root.join("dotfiles")).unwrap();
        fs::write(root.join("dotfiles/gitconfig"), b"").unwrap();
        let user = top.join("gitconfig");
        std::os::unix::fs::symlink("ws/dotfiles/gitconfig", &user).unwrap();
        let user = user.display().to_string();
        let mut config = host_config("", &[".git/config", &user], &[]);
        config.configs = vec![
            (
                ".git/../shared/config".to_string(),
                ".git/config".to_string(),
            ),
            (user.clone(), user.clone()),
        ];
        let additions = host_answer(&root, &[], &[config]).unwrap();
        assert_eq!(
            additions.sources,
            BTreeMap::from([
                ("dotfiles/gitconfig".to_string(), (user, "leads there")),
                (
                    "shared/config".to_string(),
                    (".git/config".to_string(), "includes it"),
                ),
            ]),
        );
        assert_eq!(
            additions.immovable,
            BTreeSet::from(["dotfiles".to_string(), "shared".to_string()]),
        );
        let _ = fs::remove_dir_all(&top);
    }

    #[test]
    fn a_users_configuration_is_protected_where_the_root_is_no_repository() {
        let root = scratch("user-config").canonicalize().unwrap();
        let mut config = host_config("", &[], &[]);
        config.configs = vec![("gitconfig".to_string(), "gitconfig".to_string())];
        let additions = host_answer(&root, &[], &[config]).unwrap();
        assert_eq!(
            additions.read_only,
            BTreeSet::from(["gitconfig".to_string()])
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_users_absolute_hook_directory_is_protected_where_the_root_is_no_repository() {
        let root = scratch("user-hooks").canonicalize().unwrap();
        let answer = |hooks: &Path| {
            let hooks = hooks.display().to_string();
            let set = [("/home/u/.gitconfig", hooks.as_str()), ("/x", "relative")];
            host_answer(&root, &[], &[host_config("", &[], &set)])
        };
        assert_eq!(
            answer(&root.join("git/hooks")).unwrap().sources,
            BTreeMap::from([(
                "git/hooks".to_string(),
                ("/home/u/.gitconfig".to_string(), "sets core.hooksPath"),
            )]),
        );
        let refusal = answer(&root).unwrap_err();
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_repository_above_that_the_guard_cannot_see_is_protected_from_what_the_launcher_saw() {
        let top = scratch("above-unseen").canonicalize().unwrap();
        let share = top.join("share");
        let root = share.join("ws");
        make_gitdir(&root.join(".git"), "");
        fs::create_dir_all(top.join("disk")).unwrap();
        let link = |to: PathBuf, at: PathBuf| std::os::unix::fs::symlink(to, at).unwrap();
        link(root.join("scripts"), top.join("disk/hooks"));
        let named = |path: PathBuf| path.display().to_string();
        let answer = |directory: &str, change: &dyn Fn(&mut HostConfig)| {
            let mut above = host_config(directory, &[], &[]);
            change(&mut above);
            let configs = [host_config("", &[".git/config"], &[]), above];
            let view = [share.clone()];
            resolve(&root, &FileRules::default(), &view, None, &[], &configs)
        };
        // The first repository's gitdir is outside what the podman machine shares, and so is the whole
        // second one.
        fs::write(
            share.join(".git"),
            format!("gitdir: {}\n", named(top.join("disk"))),
        )
        .unwrap();
        for directory in ["..", "../.."] {
            let nothing = answer(directory, &|_| ()).unwrap();
            assert_eq!(nothing.read_only, set(&[]), "{directory}");
            let protected = answer(directory, &|above| {
                above.hooks_paths = vec![("/x".to_string(), named(root.join("hooks")))];
                above.templates = vec![("/x".to_string(), named(root.join("tpl")))];
                above.configs = vec![("inc".to_string(), "/x".to_string())];
                above.leads_in = vec![named(root.join("own"))];
            })
            .unwrap();
            for path in ["hooks", "tpl", "inc", "own"] {
                assert!(protected.read_only.contains(path), "{directory} {path}");
            }
            // The guard cannot follow this one, so it cannot tell what to protect.
            let refusal = answer(directory, &|above| {
                above.leads_in = vec![named(top.join("disk/hooks"))];
            })
            .unwrap_err();
            assert!(refusal.reason.contains("disk/hooks"), "{refusal}");
        }
        let _ = fs::remove_dir_all(&top);
    }

    #[test]
    fn a_file_that_a_command_runs_is_read_only_whether_or_not_it_exists() {
        let root = scratch("commands").canonicalize().unwrap();
        make_gitdir(&root.join(".git"), "");
        fs::create_dir_all(root.join("ci")).unwrap();
        fs::write(root.join("ci/real.sh"), b"").unwrap();
        std::os::unix::fs::symlink("real.sh", root.join("ci/lint.sh")).unwrap();
        let mut config = host_config("", &[".git/config"], &[]);
        config.commands = vec![
            (".git/config".to_string(), "./ci/lint.sh".to_string()),
            ("$GIT_EDITOR".to_string(), "edit.sh".to_string()),
        ];
        let additions = host_answer(&root, &[], &[config]).unwrap();
        assert_eq!(additions.read_only, set(&["ci/real.sh", "edit.sh"]));
        assert!(additions.immovable.contains("ci/lint.sh"), "{additions:?}");
        assert_eq!(
            additions.sources["ci/real.sh"],
            (".git/config".to_string(), "runs it")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_link_to_a_program_that_the_guard_cannot_see_is_read_only_itself() {
        let root = scratch("program-link").canonicalize().unwrap();
        make_gitdir(&root.join(".git"), "");
        fs::create_dir_all(root.join(".venv/bin")).unwrap();
        std::os::unix::fs::symlink("/elsewhere/python", root.join(".venv/bin/python")).unwrap();
        let mut config = host_config("", &[".git/config"], &[]);
        config.links = vec![(".git/config".to_string(), ".venv/bin/python".to_string())];
        let view = [root.clone()];
        let additions = resolve(&root, &FileRules::default(), &view, None, &[], &[config]).unwrap();
        assert_eq!(additions.read_only, set(&[".venv/bin/python"]));
        assert_eq!(additions.immovable, set(&[".venv", ".venv/bin"]));
        assert_eq!(additions.sources[".venv/bin/python"].1, "runs it");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_template_directory_and_its_hooks_are_read_only() {
        let top = scratch("template").canonicalize().unwrap();
        let root = top.join("ws");
        make_gitdir(&root.join("lib/.git"), "");
        fs::create_dir_all(root.join("tpl/hooks")).unwrap();
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::create_dir_all(top.join("outer")).unwrap();
        let link = |to: &str, at: PathBuf| std::os::unix::fs::symlink(top.join(to), at).unwrap();
        link("ws/scripts/checkout", root.join("tpl/hooks/post-checkout"));
        link("ws/linked", top.join("outer/hooks"));
        link("ws/gitconfig", top.join("outer/config"));
        let answer = |directory: &str, template: &str| {
            let mut config = host_config(directory, &[], &[]);
            config.templates = vec![("/home/u/.gitconfig".to_string(), template.to_string())];
            host_answer(&root, &["lib"], &[config])
        };
        let additions = answer("", &root.join("tpl").display().to_string()).unwrap();
        assert!(
            additions
                .read_only
                .is_superset(&set(&["tpl", "scripts/checkout"])),
            "{additions:?}"
        );
        assert_eq!(additions.sources["tpl"].1, "sets init.templateDir");
        let additions = answer("", &top.join("outer").display().to_string()).unwrap();
        assert!(
            additions
                .read_only
                .is_superset(&set(&["linked", "gitconfig"])),
            "{additions:?}"
        );
        // A relative one starts in the repository that git runs in, and one that does not exist counts.
        let additions = answer("lib", "tpl").unwrap();
        assert!(additions.read_only.contains("lib/tpl"), "{additions:?}");
        let refusal = answer("", &root.display().to_string()).unwrap_err();
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );
        // A variable is named as such, and not as a file in the root.
        let mut config = host_config("", &[], &[("$GIT_CONFIG_*", &root.display().to_string())]);
        let refusal = host_answer(&root, &[], &[config.clone()]).unwrap_err();
        assert!(
            refusal.reason.starts_with("$GIT_CONFIG_* sets"),
            "{refusal}"
        );
        config.templates = vec![("$GIT_TEMPLATE_DIR".to_string(), ".".to_string())];
        config.hooks_paths.clear();
        let refusal = host_answer(&root, &[], &[config]).unwrap_err();
        assert!(
            refusal.reason.starts_with("$GIT_TEMPLATE_DIR sets"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&top);
    }

    #[test]
    fn a_worktree_that_the_guard_cannot_place_refuses_only_where_a_hook_path_can_start_there() {
        let mount = scratch("unplaced-worktree").canonicalize().unwrap();
        let root = mount.join("c/ws");
        make_gitdir(&root.join(".git"), "");
        let answer = |hooks: &[(&str, &str)]| {
            let mut config = host_config("", &[".git/config"], hooks);
            config.worktrees = vec!["//server/share/x".to_string()];
            let view = [mount.join("c")];
            resolve(
                &root,
                &FileRules::default(),
                &view,
                Some(&mount),
                &[],
                &[config],
            )
        };
        assert_eq!(answer(&[]).unwrap().read_only, BTreeSet::new());
        let refusal = answer(&[(".git/config", "hooks")]).unwrap_err();
        assert!(refusal.reason.contains("core.worktree"), "{refusal}");
        let _ = fs::remove_dir_all(&mount);
    }

    #[test]
    fn a_users_windows_hook_directory_is_protected_or_refused_where_the_root_is_no_repository() {
        let mount = scratch("user-hooks-windows").canonicalize().unwrap();
        let root = mount.join("c/ws");
        fs::create_dir_all(&root).unwrap();
        let answer = |hooks: &str| {
            let config = host_config("", &[], &[("C:/Users/u/.gitconfig", hooks)]);
            let rules = FileRules::default();
            let view = [mount.join("c")];
            resolve(&root, &rules, &view, Some(&mount), &[], &[config])
        };
        for hooks in [
            "C:/ws/hooks",
            "c:\\ws\\hooks",
            "./C:/ws/hooks",
            ".//C:/ws/hooks",
        ] {
            assert_eq!(
                answer(hooks).unwrap().read_only,
                BTreeSet::from(["hooks".to_string()]),
                "{hooks}"
            );
        }
        // Windows resolves a leading separator on the current drive, and `C:hooks` against the current
        // directory of drive C. The guard knows neither.
        for hooks in [
            "\\ws\\hooks",
            "/ws/hooks",
            "C:hooks",
            "./\\ws\\hooks",
            "./C:hooks",
        ] {
            let refusal = answer(hooks).unwrap_err();
            assert!(refusal.reason.contains("a Windows path"), "{refusal}");
        }
        assert_no_additions(&answer("hooks").unwrap());
        let _ = fs::remove_dir_all(&mount);
    }

    #[test]
    fn a_scanned_worktree_is_a_base_of_the_host_answers_relative_hook_path() {
        let top = scratch("scanned-worktree").canonicalize().unwrap();
        make_gitdir(&top.join("ws/.git"), "[core]\n\tworktree = ../elsewhere\n");
        // Git read only the user's file.
        let config = host_config("", &[], &[("/home/u/.gitconfig", "hooks")]);
        assert_eq!(
            host_answer(&top.join("ws"), &[], &[config])
                .unwrap()
                .read_only,
            BTreeSet::from(["elsewhere/hooks".to_string(), "hooks".to_string()]),
        );
        let _ = fs::remove_dir_all(&top);
    }

    #[test]
    fn a_path_out_of_a_missing_directory_of_the_workspace_is_refused() {
        let root = scratch("missing-parent").canonicalize().unwrap();
        make_gitdir(&root.join(".git"), "");
        let mut config = host_config("", &[".git/config"], &[]);
        config.configs = vec![(
            ".git/../pending/../shared".to_string(),
            ".git/config".to_string(),
        )];
        let answer = |config: &HostConfig| host_answer(&root, &[], std::slice::from_ref(config));
        let refusal = answer(&config).unwrap_err();
        assert!(refusal.reason.contains("pending"), "{refusal}");
        assert!(refusal.remedy.ends_with(", then relaunch."), "{refusal}");
        fs::create_dir_all(root.join("pending")).unwrap();
        assert!(answer(&config).unwrap().read_only.contains("shared"));
        // A session can make a directory in a `.git/` too.
        config.configs = vec![(
            ".git/pending/../../shared".to_string(),
            ".git/config".to_string(),
        )];
        let refusal = answer(&config).unwrap_err();
        assert!(refusal.reason.contains(".git/pending"), "{refusal}");
        // A file that git did not find when it was asked, and that is there now.
        config.configs = vec![("late".to_string(), ".git/config".to_string())];
        config.absent = vec!["late".to_string()];
        assert!(answer(&config).unwrap().read_only.contains("late"));
        fs::write(root.join("late"), b"").unwrap();
        let refusal = answer(&config).unwrap_err();
        assert!(refusal.reason.contains("late"), "{refusal}");
        assert!(refusal.remedy.ends_with(", then relaunch."), "{refusal}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_undecidable_include_above_the_root_refuses_whichever_repository_git_uses() {
        let above = scratch("above-include-chain").canonicalize().unwrap();
        make_gitdir(&above.join(".git"), "");
        make_gitdir(&above.join("web/.git"), "");
        let mut config = host_config("..", &[], &[]);
        config.configs = vec![(
            "pending/../shared".to_string(),
            above.join(".git/config").display().to_string(),
        )];
        let answer = || host_answer(&above.join("web"), &[], std::slice::from_ref(&config));
        answer().unwrap_err();
        fs::remove_dir_all(above.join("web/.git")).unwrap();
        answer().unwrap_err();
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_repository_above_that_a_session_can_complete_is_checked() {
        let above = scratch("above-once-made");
        make_gitdir(&above.join(".git"), "[core]\n\thooksPath = web/hooks\n");
        fs::create_dir_all(above.join("web")).unwrap();
        fs::remove_dir(above.join(".git/refs")).unwrap();
        for target in ["../web/refs", "../web/.git/x"] {
            std::os::unix::fs::symlink(target, above.join(".git/refs")).unwrap();
            assert_eq!(additions_below(&above, "web"), (paths(&["hooks"]), vec![]));
            fs::remove_file(above.join(".git/refs")).unwrap();
        }
        // A gitdir in the workspace that lacks its `refs/`.
        fs::remove_dir_all(above.join(".git")).unwrap();
        make_gitdir(
            &above.join("web/store"),
            "[core]\n\thooksPath = web/hooks\n",
        );
        fs::remove_dir(above.join("web/store/refs")).unwrap();
        std::os::unix::fs::symlink("web/store", above.join(".git")).unwrap();
        assert_eq!(
            additions_below(&above, "web"),
            (paths(&["hooks", "store"]), vec![]),
        );
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_second_mount_of_a_workspace_directory_is_read_as_that_directory() {
        let root = Path::new("/home/u/my ws");
        let mounts = |lines: &[&str]| {
            second_mounts(root, lines.join("\n").as_bytes())
                .into_iter()
                .map(|(at, own)| {
                    let own: Vec<_> = own.iter().map(|path| path.display().to_string()).collect();
                    format!("{} {}", at.display(), own.join(" "))
                })
                .collect::<Vec<_>>()
        };
        let host = "20 1 8:1 / / rw - ext4 /dev/a rw";
        let home = "21 20 8:2 /@home /home rw - btrfs /dev/b rw";
        assert_eq!(
            mounts(&[
                host,
                home,
                "30 20 8:2 /@home/u/my\\040ws/a/b /srv/x\\040y rw - btrfs /dev/b rw",
                // The root itself, another directory and another device.
                "31 20 8:2 /@home/u/my\\040ws /srv/root rw - btrfs /dev/b rw",
                "32 20 8:2 /@home/u/my\\040wsx /srv/other rw - btrfs /dev/b rw",
                "33 20 8:1 /@home/u/my\\040ws/a /srv/device rw - ext4 /dev/a rw",
            ]),
            ["/srv/x y /home/u/my ws/a/b"],
        );
        // Directories from outside, mounted in the workspace: one of the host's root filesystem, one of
        // which another mount shows a part, and one that is there twice.
        assert_eq!(
            mounts(&[
                host,
                home,
                "30 21 8:1 /opt/tools /home/u/my\\040ws/t rw - ext4 /dev/a rw",
                "31 21 8:3 /data /home/u/my\\040ws/d rw - ext4 /dev/c rw",
                "32 20 8:3 /data/hooks /srv/hooks rw - ext4 /dev/c rw",
                "33 21 8:4 / /home/u/my\\040ws/x rw - ext4 /dev/d rw",
                "34 21 8:4 / /home/u/my\\040ws/y rw - ext4 /dev/d rw",
                "35 20 8:4 / /srv/e rw - ext4 /dev/d rw",
            ]),
            [
                "/home/u/my ws/x /home/u/my ws/y",
                "/home/u/my ws/y /home/u/my ws/x",
                "/opt/tools /home/u/my ws/t",
                "/srv/e /home/u/my ws/x /home/u/my ws/y",
                "/srv/hooks /home/u/my ws/d/hooks",
            ],
        );
        assert!(mounts(&[]).is_empty());
        // A mount at the root's parent that another one above it hides does not hide the visible one.
        assert_eq!(
            mounts(&[
                host,
                "31 20 8:5 / /home/u rw - ext4 /dev/e rw",
                "32 20 8:2 /@home /home rw - btrfs /dev/b rw",
                "33 20 8:2 /@home/u/my\\040ws/a /srv/a rw - btrfs /dev/b rw",
            ]),
            ["/srv/a /home/u/my ws/a"],
        );

        // The workspace, or a directory that holds it, mounted below the workspace.
        for (shown, at) in [("u/my\\040ws", "again"), ("u", "up/my ws")] {
            let point = at.split('/').next().unwrap();
            let line =
                format!("36 21 8:2 /@home/{shown} /home/u/my\\040ws/{point} rw - btrfs /dev/b rw");
            let again = format!("/home/u/my ws/{at} /home/u/my ws");
            assert!(mounts(&[host, home, &line]).contains(&again), "{again}");
        }
        // A chain through such a mount: a directory stands in for the mount point.
        let top = scratch("second-mount").canonicalize().unwrap();
        fs::create_dir_all(top.join("ws/tools/hooks")).unwrap();
        fs::create_dir_all(top.join("shown/hooks")).unwrap();
        let mut workspace = Workspace::open(
            top.join("ws"),
            vec![PathBuf::from("/")],
            None,
            FileRules::default(),
            &[],
        )
        .unwrap();
        let shown = (top.join("shown"), BTreeSet::from([top.join("ws/tools")]));
        workspace.second_mounts = BTreeMap::from([shown]);
        let source = Source::leading(Path::new("/x"));
        workspace
            .check_hook_entries(&top.join("shown/hooks"), "x", source, &top.join("ws"))
            .unwrap();
        assert_eq!(
            workspace.additions.read_only,
            BTreeSet::from(["tools/hooks".to_string()]),
        );
        assert_eq!(
            workspace.additions.immovable,
            BTreeSet::from(["tools".to_string()]),
        );
        // One hook of a directory outside, mounted from the workspace, and one of the workspace's that has
        // another path there.
        workspace.additions = Additions::default();
        fs::create_dir_all(top.join("out")).unwrap();
        fs::write(top.join("out/pre-commit"), b"").unwrap();
        fs::write(top.join("out/commit-msg"), b"").unwrap();
        let hook = (
            top.join("out/pre-commit"),
            BTreeSet::from([top.join("ws/scripts/check")]),
        );
        workspace.second_mounts = BTreeMap::from([hook]);
        workspace
            .check_hook_entries(&top.join("out"), "x", source, &top.join("ws"))
            .unwrap();
        assert_eq!(
            workspace.additions.read_only,
            BTreeSet::from(["scripts/check".to_string()]),
        );
        fs::write(top.join("ws/tools/hooks/pre-push"), b"").unwrap();
        let hook = (
            top.join("ws/tools/hooks/pre-push"),
            BTreeSet::from([top.join("ws/other")]),
        );
        workspace.second_mounts = BTreeMap::from([hook]);
        workspace
            .check_hook_entries(&top.join("ws/tools/hooks"), "x", source, &top.join("ws"))
            .unwrap_err();
        // A directory at two paths of the workspace.
        let twice = (top.join("ws/tools"), BTreeSet::from([top.join("ws/other")]));
        workspace.second_mounts = BTreeMap::from([twice]);
        let refusal = workspace
            .check_hook_entries(&top.join("ws/tools/hooks"), "x", source, &top.join("ws"))
            .unwrap_err();
        assert!(refusal.reason.contains("several paths"), "{refusal}");
        workspace.refuse_mounted_in_itself().unwrap();
        let again = (top.join("ws/again"), BTreeSet::from([top.join("ws")]));
        workspace.second_mounts = BTreeMap::from([again]);
        let refusal = workspace.refuse_mounted_in_itself().unwrap_err();
        assert!(refusal.reason.contains("ws/again"), "{refusal}");
        assert!(refusal.remedy.ends_with("then relaunch."), "{refusal}");
        let _ = fs::remove_dir_all(&top);
    }

    #[test]
    fn an_undecidable_hook_path_above_the_root_hides_no_other() {
        let above = scratch("above-undecidable");
        make_gitdir(&above.join(".git"), "");
        fs::create_dir_all(above.join("web")).unwrap();
        make_gitdir(&above.join("web/.git"), "");
        // The default hook directory is a loop, and so is a hook in the configured one.
        fs::remove_dir(above.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("hooks", above.join(".git/hooks")).unwrap();
        let config = |hooks: &str| format!("[core]\n\thooksPath = {hooks}\n");
        fs::write(above.join(".git/config"), config("web/x")).unwrap();
        assert_eq!(additions_below(&above, "web"), (paths(&["x"]), vec![]));
        fs::write(above.join(".git/config"), config("web")).unwrap();
        let refusal = check_nested(&above.join("web"), GitAccess::ReadOnly, &[]).unwrap_err();
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );

        fs::remove_file(above.join(".git/hooks")).unwrap();
        fs::create_dir_all(above.join("out")).unwrap();
        for (hook, target) in [("a", "a"), ("b", "../web/b"), ("c", "c")] {
            std::os::unix::fs::symlink(target, above.join("out").join(hook)).unwrap();
        }
        fs::write(above.join(".git/config"), config("out")).unwrap();
        assert_eq!(additions_below(&above, "web"), (paths(&["b"]), vec![]));
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_link_in_a_repository_above_the_root_protects_what_it_leads_to() {
        let above = scratch("above-links");
        make_gitdir(&above.join(".git"), "");
        fs::create_dir_all(above.join("web")).unwrap();
        fs::remove_dir(above.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("../web/shared-hooks", above.join(".git/hooks")).unwrap();
        assert_eq!(
            additions_below(&above, "web"),
            (paths(&["shared-hooks"]), vec![]),
        );
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_submodule_or_linked_worktree_gets_the_hooks_of_the_repository_above_protected() {
        let above = scratch("above-submodule");
        let superproject = "[core]\n\thooksPath = tools/hooks\n";
        make_gitdir(&above.join(".git"), superproject);
        make_gitdir(
            &above.join(".git/modules/tools"),
            "[core]\n\tworktree = ../../../tools\n",
        );
        fs::create_dir_all(above.join("tools")).unwrap();
        fs::write(above.join("tools/.git"), b"gitdir: ../.git/modules/tools\n").unwrap();
        assert_eq!(
            additions_below(&above, "tools"),
            (paths(&["hooks"]), vec![])
        );

        // A configuration that the guard cannot read refuses nothing here, and hooks in the root itself do.
        fs::write(above.join(".git/config"), "[include]\n\tpath = x\n").unwrap();
        assert_eq!(additions_below(&above, "tools"), (vec![], vec![]));
        fs::write(above.join(".git/config"), "[core]\n\thooksPath = tools\n").unwrap();
        let refusal = check_nested(&above.join("tools"), GitAccess::ReadOnly, &[]).unwrap_err();
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_pointer_file_above_the_root_leads_to_its_gitdir_or_ends_the_search() {
        let above = scratch("above-pointer");
        make_gitdir(&above.join(".git"), "[core]\n\thooksPath = web/hooks\n");
        let linked = above.join(".git/worktrees/tree");
        fs::create_dir_all(&linked).unwrap();
        fs::write(linked.join("HEAD"), SYMREF).unwrap();
        fs::write(linked.join("commondir"), b"../..\n").unwrap();
        fs::create_dir_all(above.join("tree")).unwrap();
        fs::write(
            above.join("tree/.git"),
            format!("gitdir: {}\n", linked.display()),
        )
        .unwrap();
        assert_eq!(
            additions_below(&above, "tree/web"),
            (paths(&["hooks"]), vec![]),
        );

        // Git fails at a pointer to no gitdir, so the repository above it refuses nothing.
        fs::write(above.join(".git/config"), "[include]\n\tpath = x\n").unwrap();
        fs::write(above.join("tree/.git"), b"gitdir: nowhere\n").unwrap();
        assert_eq!(additions_below(&above, "tree/web"), (vec![], vec![]));
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_root_in_a_bare_repository_s_hooks_directory_is_refused() {
        let above = scratch("above-bare");
        make_gitdir(&above, "[core]\n\tbare = true\n");
        assert_eq!(additions_below(&above, "docs"), (vec![], vec![]));
        let refusal = check_nested(&above.join("hooks"), GitAccess::ReadOnly, &[]).unwrap_err();
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_repository_above_the_root_is_refused_for_what_the_root_s_own_is() {
        let above = scratch("above-include");
        make_gitdir(&above.join(".git"), "[include]\n\tpath = x\n");
        fs::create_dir_all(above.join("web")).unwrap();
        let refusal = check_nested(&above.join("web"), GitAccess::ReadOnly, &[]).unwrap_err();
        assert!(refusal.reason.contains(".git/config"), "{refusal}");
        let _ = fs::remove_dir_all(&above);
    }

    #[test]
    fn a_repository_above_the_root_whose_objects_the_guard_cannot_see_is_not_passed_over() {
        let share = scratch("above-objects");
        make_gitdir(&share.join(".git"), "[core]\n\thooksPath = web/hooks\n");
        fs::create_dir_all(share.join("web")).unwrap();
        fs::remove_dir(share.join(".git/objects")).unwrap();
        std::os::unix::fs::symlink("/elsewhere/objects", share.join(".git/objects")).unwrap();
        let view = [share.canonicalize().unwrap()];
        let refusal = resolve(
            &share.join("web"),
            &FileRules::default(),
            &view,
            None,
            &[],
            &[],
        )
        .unwrap_err();
        assert!(refusal.reason.contains("/elsewhere"), "{refusal}");
        let _ = fs::remove_dir_all(&share);
    }

    #[test]
    fn the_search_above_the_root_ends_where_the_machine_s_directories_are_its_own() {
        let machine = scratch("above-share");
        make_gitdir(&machine.join(".git"), "[include]\n\tpath = x\n");
        let share = machine.join("share");
        fs::create_dir_all(share.join("web")).unwrap();
        let answer = |view: &Path| {
            let view = [view.canonicalize().unwrap()];
            resolve(
                &share.join("web"),
                &FileRules::default(),
                &view,
                None,
                &[],
                &[],
            )
        };
        assert_no_additions(&answer(&share).unwrap());
        answer(&machine).unwrap_err();
        let _ = fs::remove_dir_all(&machine);
    }

    #[test]
    fn a_submodule_and_a_linked_worktree_get_their_own_hooks_protected() {
        let root = scratch("nested-pointers");
        make_gitdir(&root.join(".git"), "[core]\n\thooksPath = githooks\n");
        make_gitdir(
            &root.join(".git/modules/lib"),
            "[core]\n\tworktree = ../../../lib\n",
        );
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::write(root.join("lib/.git"), b"gitdir: ../.git/modules/lib\n").unwrap();
        let linked = root.join(".git/worktrees/tree");
        fs::create_dir_all(&linked).unwrap();
        fs::write(linked.join("HEAD"), SYMREF).unwrap();
        fs::write(linked.join("commondir"), b"../..\n").unwrap();
        fs::create_dir_all(root.join("tree")).unwrap();
        fs::write(
            root.join("tree/.git"),
            format!("gitdir: {}\n", linked.display()),
        )
        .unwrap();
        assert_eq!(
            nested_additions(&root, &["lib", "tree"]),
            (paths(&["githooks", "tree/githooks"]), vec![]),
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bare_repository_is_read_only_as_a_whole() {
        let root = scratch("nested-bare");
        make_gitdir(
            &root.join(".build/repositories/lib"),
            "[core]\n\tbare = true\n",
        );
        // The search finds these too, by the `HEAD` in each.
        for inner in ["logs", "refs/remotes/origin"] {
            let inner = root.join(".build/repositories/lib").join(inner);
            fs::create_dir_all(&inner).unwrap();
            fs::write(inner.join("HEAD"), SYMREF).unwrap();
        }
        // A session could make the directories that this one lacks.
        fs::create_dir_all(root.join("fixture")).unwrap();
        fs::write(root.join("fixture/HEAD"), SYMREF).unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/HEAD"), b"an ordinary file\n").unwrap();
        make_gitdir(&root.join("node_modules/pkg"), "");
        let found = [
            ".build/repositories/lib",
            ".build/repositories/lib/logs",
            ".build/repositories/lib/refs/remotes/origin",
            "docs",
            "fixture",
            "gone",
            "node_modules/pkg",
        ];
        assert_eq!(
            nested_additions(&root, &found),
            (
                paths(&[".build/repositories/lib", "fixture", "node_modules/pkg"]),
                vec![],
            ),
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bare_repository_in_a_bare_one_gets_its_own_hooks_protected() {
        let root = scratch("bare-in-bare");
        make_gitdir(&root.join("outer"), "");
        let hooks = root.join("tools/githooks");
        make_gitdir(
            &root.join("outer/inner"),
            &format!("[core]\n\thooksPath = {}\n", hooks.display()),
        );
        assert_eq!(
            nested_additions(&root, &["outer", "outer/inner"]),
            (paths(&["outer", "tools/githooks"]), paths(&["tools"])),
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_fifo_that_git_would_read_never_blocks() {
        let root = scratch("nested-fifo");
        for (gitdir, name) in [
            ("pointer", ".git"),
            ("common/.git", "commondir"),
            ("config/.git", "config"),
        ] {
            fs::create_dir_all(root.join(gitdir)).unwrap();
            let path = root.join(gitdir).join(name);
            let made = std::process::Command::new("mkfifo").arg(path).status();
            assert!(made.unwrap().success());
            let repository = gitdir.trim_end_matches("/.git");
            let refusal = check_nested(&root, GitAccess::ReadOnly, &[repository]).unwrap_err();
            assert!(refusal.reason.contains("not a regular file"), "{refusal}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn each_read_only_path_names_the_file_that_led_the_guard_to_it() {
        let root = scratch("sources");
        let link = |target: &str, path: &str| {
            std::os::unix::fs::symlink(target, root.join(path)).unwrap();
        };
        make_gitdir(&root.join(".git"), "[core]\n\thooksPath = githooks\n");
        fs::create_dir_all(root.join("githooks")).unwrap();
        link("../hook-data", "githooks/pre-commit");
        make_gitdir(&root.join("bare"), "");
        make_gitdir(&root.join("linked/.git"), "");
        fs::remove_dir(root.join("linked/.git/hooks")).unwrap();
        link("../../linked-hooks", "linked/.git/hooks");
        make_gitdir(&root.join("store"), "");
        fs::remove_file(root.join("store/HEAD")).unwrap();
        fs::create_dir_all(root.join("pointed")).unwrap();
        fs::write(root.join("pointed/.git"), b"gitdir: ../store\n").unwrap();
        // The configuration of a repository outside the workspace keeps its absolute path.
        let outside = scratch("sources-outside");
        let hooks = root.join("outer-hooks");
        make_gitdir(
            &outside,
            &format!("[core]\n\thooksPath = {}\n", hooks.display()),
        );
        fs::create_dir_all(root.join("outer")).unwrap();
        fs::write(
            root.join("outer/.git"),
            format!("gitdir: {}\n", outside.display()),
        )
        .unwrap();

        let additions = check_nested(
            &root,
            GitAccess::ReadOnly,
            &["bare", "linked", "outer", "pointed"],
        )
        .unwrap();

        let outside_config = outside.canonicalize().unwrap().join("config");
        let expected = [
            ("bare", "bare/HEAD", "exists"),
            ("githooks", ".git/config", "sets core.hooksPath"),
            ("hook-data", "githooks/pre-commit", "leads there"),
            ("linked-hooks", "linked/.git/hooks", "leads there"),
            (
                "outer-hooks",
                outside_config.to_str().unwrap(),
                "sets core.hooksPath",
            ),
            ("store", "pointed/.git", "leads there"),
        ];
        assert_eq!(
            additions.sources,
            expected
                .map(|(path, file, does)| (path.to_string(), (file.to_string(), does)))
                .into(),
        );
        assert!(additions.read_only.iter().eq(additions.sources.keys()));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_bare_repository_and_the_directories_above_it_are_guarded_objects() {
        let root = scratch("bare-objects");
        let found = ["build/deps/one", "build/deps/two"];
        for name in found {
            make_gitdir(&root.join(name), "");
        }
        let guarded = check_nested(&root, GitAccess::ReadOnly, &found)
            .unwrap()
            .guarded;
        let objects: Vec<(GuardedKind, String)> = guarded
            .into_iter()
            .map(|object| (object.kind, String::from_utf8(object.path).unwrap()))
            .collect();
        assert_eq!(
            objects,
            [
                (GuardedKind::Workspace, ""),
                (GuardedKind::BareRepository, "build/deps/one"),
                (GuardedKind::BareRepository, "build/deps/two"),
                (GuardedKind::AboveBareRepository, "build"),
                (GuardedKind::AboveBareRepository, "build/deps"),
            ]
            .map(|(kind, path)| (kind, path.to_string()))
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_bare_repository_where_a_writable_line_lifts_the_head_rule_is_left_alone() {
        let root = scratch("nested-lifted");
        make_gitdir(&root.join("lifted/repo"), "[include]\n\tpath = x\n");
        assert_eq!(nested_additions(&root, &["lifted/repo"]), (vec![], vec![]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_gitdir_with_an_ordinary_name_is_read_only() {
        // `git init --separate-git-dir`, and a pointer that no repository answers.
        let root = scratch("nested-separate");
        make_gitdir(&root.join("data/web"), "");
        fs::create_dir_all(root.join("apps/web")).unwrap();
        fs::write(root.join("apps/web/.git"), b"gitdir: ../../data/web\n").unwrap();
        for (name, pointer) in [("missing", "gitdir: ../nowhere\n"), ("text", "nothing\n")] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join(".git"), pointer).unwrap();
        }
        assert_eq!(
            nested_additions(&root, &["apps/web", "data/web", "missing", "text"]),
            (paths(&["data/web"]), paths(&["data"])),
        );
        let _ = fs::remove_dir_all(&root);
    }

    /// The BPF backend refuses more than 16 aliases (`bpf_records.rs`).
    #[test]
    fn a_link_whose_end_has_the_same_rules_adds_no_alias() {
        let root = scratch("repo-links");
        for project in 0..20 {
            let objects = format!(".repo/project-objects/{project}.git/objects");
            fs::create_dir_all(root.join(&objects)).unwrap();
            let gitdir = root.join(format!(".repo/projects/{project}.git"));
            fs::create_dir_all(&gitdir).unwrap();
            let target = format!("../../project-objects/{project}.git/objects");
            std::os::unix::fs::symlink(target, gitdir.join("objects")).unwrap();
        }
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("../elsewhere", root.join(".repo/outside")).unwrap();
        let rules = listed(&[".repo"]);
        let additions = protected(&root, &rules);
        let aliases: Vec<&str> = additions
            .aliases
            .iter()
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(aliases, ["elsewhere"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_checkout_that_repo_manages_is_served_with_its_git_data_protected() {
        // `repo sync` 2.75: a project's `.git` is a symlink, and its `hooks` and `objects` lead to
        // another directory below `.repo/`.
        let root = scratch("nested-repo");
        make_gitdir(&root.join(".repo/project-objects/web.git"), "");
        let project = root.join(".repo/projects/apps/web.git");
        fs::create_dir_all(project.join("refs")).unwrap();
        fs::write(project.join("HEAD"), SYMREF).unwrap();
        fs::write(project.join("config"), b"").unwrap();
        for name in ["hooks", "objects"] {
            let target = format!("../../../project-objects/web.git/{name}");
            std::os::unix::fs::symlink(target, project.join(name)).unwrap();
        }
        fs::create_dir_all(root.join("apps/web")).unwrap();
        std::os::unix::fs::symlink(
            "../../.repo/projects/apps/web.git",
            root.join("apps/web/.git"),
        )
        .unwrap();
        let found = [
            ".repo/project-objects/web.git",
            ".repo/projects/apps/web.git",
            "apps/web",
        ];
        // Although `.repo/` is read-only: the later `writable node_modules` would lift a branch of that
        // name.
        assert_eq!(
            nested_additions(&root, &found),
            (
                paths(&[
                    ".repo/project-objects/web.git",
                    ".repo/projects/apps/web.git",
                ]),
                vec![],
            ),
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn without_git_write_a_chain_through_git_state_is_served() {
        let root = scratch("read-only-git");
        make_gitdir(&root.join(".git"), "[core]\n\thooksPath = .git/lfs/hooks\n");
        fs::create_dir_all(root.join("store")).unwrap();
        fs::remove_dir(root.join(".git/objects")).unwrap();
        std::os::unix::fs::symlink("../store", root.join(".git/objects")).unwrap();
        let additions = check_nested(&root, GitAccess::ReadOnly, &[]).unwrap();
        assert_eq!(additions.read_only, BTreeSet::from(["store".to_string()]));
        assert!(check_nested(&root, GitAccess::Write, &[]).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    // --- The walk below listed entries, and the shares ----------------------

    fn listed(names: &[&str]) -> FileRules {
        FileRules::new(
            names
                .iter()
                .map(|name| crate::policy::RuleLine {
                    word: RuleWord::ReadOnly,
                    components: name.split('/').map(|c| c.as_bytes().to_vec()).collect(),
                    anchored: false,
                })
                .collect(),
        )
    }

    fn protected(root: &Path, rules: &FileRules) -> Additions {
        resolve(root, rules, &[PathBuf::from("/")], None, &[], &[])
            .unwrap_or_else(|refusal| panic!("{root:?} was refused: {refusal}"))
    }

    fn set(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|path| path.to_string()).collect()
    }

    /// Every path the additions make read-only as a whole: the read-only roots and the ends of the
    /// read-only aliases.
    fn read_only_paths(additions: &Additions, rules: &FileRules) -> BTreeSet<String> {
        let aliased = additions
            .aliases
            .iter()
            .filter(|(_, context)| context.read_only(rules))
            .map(|(path, _)| path.clone());
        additions.read_only.iter().cloned().chain(aliased).collect()
    }

    #[test]
    fn a_symlink_below_a_listed_entry_makes_its_target_read_only() {
        let root = scratch("listed-link");
        fs::create_dir_all(root.join(".vscode/sub")).unwrap();
        fs::write(root.join("tasks-data.json"), b"{}").unwrap();
        fs::write(root.join("deeper.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("../tasks-data.json", root.join(".vscode/tasks.json")).unwrap();
        std::os::unix::fs::symlink("../../deeper.json", root.join(".vscode/sub/x.json")).unwrap();
        let rules = listed(&[".vscode"]);
        let additions = protected(&root, &rules);
        assert_eq!(
            read_only_paths(&additions, &rules),
            set(&["deeper.json", "tasks-data.json"]),
        );
        assert!(additions.immovable.is_empty(), "{additions:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_symlink_a_later_writable_line_lifts_below_a_listed_entry_is_left_alone() {
        let root = scratch("listed-lifted-link");
        fs::create_dir_all(root.join(".vscode")).unwrap();
        fs::write(root.join("settings.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("../settings.json", root.join(".vscode/settings.json")).unwrap();
        let mut lines = listed(&[".vscode"]).lines().to_vec();
        lines.push(crate::policy::RuleLine {
            word: RuleWord::Writable,
            components: vec![b".vscode".to_vec(), b"settings.json".to_vec()],
            anchored: false,
        });
        let additions = protected(&root, &FileRules::new(lines));
        assert_no_additions(&additions);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_chained_symlink_makes_every_component_it_traverses_immovable() {
        let root = scratch("listed-chain");
        fs::create_dir_all(root.join(".vscode")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        fs::write(root.join("data/tasks.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("data", root.join("alias")).unwrap();
        std::os::unix::fs::symlink("../alias/tasks.json", root.join(".vscode/tasks.json")).unwrap();
        let rules = listed(&[".vscode"]);
        let additions = protected(&root, &rules);
        assert_eq!(
            read_only_paths(&additions, &rules),
            set(&["data/tasks.json"]),
        );
        assert_eq!(additions.immovable, set(&["alias", "data"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_chain_leaving_and_re_entering_the_workspace_protects_what_it_re_enters() {
        let root = scratch("listed-reenter");
        let outside = scratch("listed-reenter-outside");
        fs::create_dir_all(root.join(".vscode")).unwrap();
        fs::write(root.join("payload.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(root.join("payload.json"), outside.join("back.json")).unwrap();
        std::os::unix::fs::symlink(outside.join("back.json"), root.join(".vscode/tasks.json"))
            .unwrap();
        let rules = listed(&[".vscode"]);
        let additions = protected(&root, &rules);
        assert_eq!(read_only_paths(&additions, &rules), set(&["payload.json"]));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_listed_directory_outside_the_workspace_is_walked_for_links_back_in() {
        let root = scratch("listed-outside-dir");
        let outside = scratch("listed-outside-dir-shared");
        fs::write(root.join("payload.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(root.join("payload.json"), outside.join("tasks.json")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".vscode")).unwrap();
        let rules = listed(&[".vscode"]);
        let additions = protected(&root, &rules);
        assert_eq!(read_only_paths(&additions, &rules), set(&["payload.json"]));
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_listed_directory_outside_the_workspace_linking_out_of_the_shares_is_refused() {
        // Through a podman machine the host may follow that link back into the workspace unseen.
        let root = scratch("listed-outside-unshared");
        let outside = scratch("listed-outside-unshared-dir");
        std::os::unix::fs::symlink(
            "/nonexistent-elsewhere/tasks.json",
            outside.join("tasks.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".vscode")).unwrap();
        let shares = [outside.parent().unwrap().to_path_buf()];
        let refusal = resolve(&root, &listed(&[".vscode"]), &shares, None, &[], &[])
            .expect_err("a link out of the shares was served");
        assert!(
            refusal.reason.contains("outside the directories"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_dangling_symlink_makes_the_name_it_waits_for_read_only() {
        // The sandbox would otherwise create the target the host program then reads.
        let root = scratch("listed-dangling");
        fs::create_dir_all(root.join(".vscode")).unwrap();
        std::os::unix::fs::symlink("../later/tasks.json", root.join(".vscode/tasks.json")).unwrap();
        let rules = listed(&[".vscode"]);
        let additions = protected(&root, &rules);
        assert_eq!(
            read_only_paths(&additions, &rules),
            set(&["later/tasks.json"]),
        );
        assert_eq!(additions.immovable, set(&["later"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_symlinked_interior_component_is_followed_and_its_target_made_immovable() {
        let root = scratch("listed-interior");
        fs::create_dir_all(root.join("shared/claude")).unwrap();
        fs::write(root.join("shared/claude/settings.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("shared/claude", root.join(".claude")).unwrap();
        let rules = listed(&[".claude/settings.json"]);
        let additions = protected(&root, &rules);
        // The alias's context protects `settings.json` there, not a path of its own.
        assert!(
            read_only_paths(&additions, &rules).is_empty(),
            "{additions:?}",
        );
        assert_eq!(additions.immovable, set(&["shared", "shared/claude"]));
        let components: [&[u8]; 1] = [b".claude"];
        let claude = crate::policy::rule_context_of_path(&rules, &components).unwrap();
        assert_eq!(
            additions.aliases,
            vec![("shared/claude".to_string(), claude)],
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_symlinked_interior_component_s_target_gets_its_context_before_it_exists() {
        // The session would otherwise make `shared/claude/settings.json` after the mount.
        let root = scratch("listed-interior-absent");
        std::os::unix::fs::symlink("shared/claude", root.join(".claude")).unwrap();
        let rules = listed(&[".claude/settings.json"]);
        let additions = protected(&root, &rules);
        assert_eq!(additions.immovable, set(&["shared", "shared/claude"]));
        assert_eq!(additions.aliases.len(), 1, "{additions:?}");
        assert_eq!(additions.aliases[0].0, "shared/claude");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_directory_reached_under_two_names_is_walked_under_each() {
        // Two layouts, each linking one listed directory to the other: whichever name the walk
        // lists first, one of them reaches the directory first under the name that lists nothing
        // inside it, and the other name's symlink must still be found.
        for (real, alias, inside, target) in [
            (
                ".claude",
                ".kiro",
                "settings/mcp.json",
                "../../payload.json",
            ),
            (".kiro", ".claude", "settings.json", "../payload.json"),
        ] {
            let root = scratch("listed-two-names");
            let entry = root.join(real).join(inside);
            fs::create_dir_all(entry.parent().unwrap()).unwrap();
            fs::write(root.join("payload.json"), b"{}").unwrap();
            std::os::unix::fs::symlink(target, &entry).unwrap();
            std::os::unix::fs::symlink(real, root.join(alias)).unwrap();
            let rules = listed(&[".claude/settings.json", ".kiro/settings/mcp.json"]);
            let additions = protected(&root, &rules);
            assert!(
                read_only_paths(&additions, &rules).contains("payload.json"),
                "{real} as {alias}: {additions:?}",
            );
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a_listed_symlink_to_a_directory_holding_the_workspace_is_refused() {
        let root = scratch("listed-ancestor");
        std::os::unix::fs::symlink("..", root.join(".vscode")).unwrap();
        let refusal = resolve(
            &root,
            &listed(&[".vscode"]),
            &[PathBuf::from("/")],
            None,
            &[],
            &[],
        )
        .expect_err("a listed entry holding the workspace was served");
        assert!(
            refusal.reason.contains("contains the workspace"),
            "{refusal}"
        );
        fs::remove_file(root.join(".vscode")).unwrap();
        std::os::unix::fs::symlink(".", root.join(".vscode")).unwrap();
        let refusal = resolve(
            &root,
            &listed(&[".vscode"]),
            &[PathBuf::from("/")],
            None,
            &[],
            &[],
        )
        .expect_err("a listed entry leading to the workspace root was served");
        assert!(
            refusal.reason.contains("the workspace root itself"),
            "{refusal}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_later_writable_line_lifts_inside_a_symlinked_directory_as_under_its_name() {
        let root = scratch("listed-interior-lifted");
        fs::create_dir_all(root.join("shared/claude/skills/cache")).unwrap();
        std::os::unix::fs::symlink("shared/claude", root.join(".claude")).unwrap();
        let file =
            crate::rulefile::parse("read-only .claude/skills\nwritable .claude/skills/cache\n")
                .unwrap();
        let additions = protected(&root, &file.rules);
        let (rules, text) = file.with_additions(&additions.lines(), &additions.aliases);
        let at = |path: &str| {
            let components: Vec<&[u8]> = path.split('/').map(str::as_bytes).collect();
            crate::policy::rule_context_of_path(&rules, &components).unwrap()
        };
        assert!(at("shared/claude/skills/new.md").read_only(&rules));
        assert!(!at("shared/claude/skills/cache/entry").read_only(&rules));
        assert!(
            text.contains("read-only-under shared/claude skills\n"),
            "{text}",
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nothing_outside_the_listed_entries_is_walked() {
        let root = scratch("listed-unlisted");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("x.json"), b"{}").unwrap();
        std::os::unix::fs::symlink("../x.json", root.join("src/link.json")).unwrap();
        let additions = protected(&root, &listed(&[".vscode"]));
        assert_no_additions(&additions);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_chain_leaving_the_shares_refuses_and_one_staying_in_them_is_followed() {
        // Through a podman machine the guard sees the host's objects only in the shared
        // directories; outside them the host may follow a path back into the workspace unseen.
        let root = scratch("shares");
        let outside = scratch("shares-outside");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(
            root.join(".git/config"),
            format!("[core]\n\thooksPath = {}\n", outside.display()).as_bytes(),
        )
        .unwrap();
        // The workspace itself is in a shared directory, as it is on every launch.
        let elsewhere = [PathBuf::from("/nonexistent-share"), root.clone()];
        let refusal = resolve(&root, &FileRules::default(), &elsewhere, None, &[], &[])
            .expect_err("a hooksPath outside the shares was served");
        assert!(refusal.reason.contains("sets a hooksPath"), "{refusal}");
        assert!(
            refusal.reason.contains("outside the directories"),
            "{refusal}",
        );
        // A hook directory may move into the workspace, where it is served read-only.
        assert!(
            refusal.remedy.contains(
                "inside the workspace or under a directory the machine shares (/nonexistent-share, "
            ),
            "{refusal}",
        );
        let shared = [outside.parent().unwrap().to_path_buf()];
        assert!(resolve(&root, &FileRules::default(), &shared, None, &[], &[]).is_ok());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_gitdir_outside_the_shares_is_refused_with_a_remedy_that_keeps_it_out_of_the_workspace() {
        // Moved into the workspace, the gitdir would be writable by the sandbox and refused again.
        let root = scratch("shares-gitdir");
        let outside = scratch("shares-gitdir-outside");
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", outside.display()).as_bytes(),
        )
        .unwrap();
        let elsewhere = [root.clone(), PathBuf::from("/nonexistent-share")];
        let refusal = resolve(&root, &FileRules::default(), &elsewhere, None, &[], &[])
            .expect_err("a gitdir outside the shares was served");
        assert!(refusal.reason.starts_with("the gitdir that"), "{refusal}");
        assert!(
            refusal.reason.contains("outside the directories"),
            "{refusal}",
        );
        assert!(
            refusal
                .remedy
                .contains(", /nonexistent-share), outside the workspace"),
            "{refusal}",
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn the_guarded_objects_are_the_root_its_entries_the_module_gitdirs_and_their_pointer_files() {
        let root = scratch("guarded");
        let outside = scratch("guarded-outside");
        fs::write(outside.join(".git"), b"gitdir: nowhere\n").unwrap();
        let outside_name = outside.file_name().unwrap().to_str().unwrap().to_string();
        for (module, worktree) in [
            ("sub", "../../../sub".to_string()),
            ("gone", "../../../gone".to_string()),
            ("out", "../../../../elsewhere".to_string()),
            // A `..` after a real component, and a symlink, each leading to the outside tree.
            ("interior", format!("../../../sub/../../{outside_name}")),
            ("linked", "../../../link".to_string()),
            // A symlink within the workspace: recorded under the real name.
            ("aliased", "../../../alias".to_string()),
            // Through a gitdir's writable state, which the walk of Git paths refuses.
            ("through", "../../objects/../../through".to_string()),
        ] {
            let gitdir = root.join(".git/modules").join(module);
            fs::create_dir_all(&gitdir).unwrap();
            fs::write(gitdir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
            fs::write(
                gitdir.join("config"),
                format!("[core]\n\trepositoryformatversion = 0\n\tworktree = {worktree}\n"),
            )
            .unwrap();
        }
        // `sub` is connected; `gone`'s worktree was removed; `out`'s lies outside the workspace.
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/.git"), b"gitdir: ../.git/modules/sub\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/.git"), b"gitdir: ../.git/modules/aliased\n").unwrap();
        std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
        fs::create_dir_all(root.join(".git/objects")).unwrap();
        fs::create_dir_all(root.join("through")).unwrap();
        fs::write(
            root.join("through/.git"),
            b"gitdir: ../.git/modules/through\n",
        )
        .unwrap();
        fs::create_dir_all(root.join(".ko-agent-sandbox")).unwrap();
        let mut guarded: Vec<(GuardedKind, String)> = served_read_only(&root)
            .guarded
            .iter()
            .map(|object| (object.kind, String::from_utf8(object.path.clone()).unwrap()))
            .collect();
        assert_eq!(guarded[0], (GuardedKind::Workspace, String::new()));
        guarded.sort();
        assert_eq!(
            guarded,
            vec![
                (GuardedKind::Workspace, String::new()),
                (GuardedKind::Gitdir, ".git/modules/aliased".to_string()),
                (GuardedKind::Gitdir, ".git/modules/gone".to_string()),
                (GuardedKind::Gitdir, ".git/modules/interior".to_string()),
                (GuardedKind::Gitdir, ".git/modules/linked".to_string()),
                (GuardedKind::Gitdir, ".git/modules/out".to_string()),
                (GuardedKind::Gitdir, ".git/modules/sub".to_string()),
                (GuardedKind::Gitdir, ".git/modules/through".to_string()),
                (GuardedKind::GitEntry, ".git".to_string()),
                (GuardedKind::GitEntry, "real/.git".to_string()),
                (GuardedKind::GitEntry, "sub/.git".to_string()),
                (GuardedKind::GitEntry, "through/.git".to_string()),
                (GuardedKind::SandboxEntry, ".ko-agent-sandbox".to_string()),
            ],
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn a_pointer_file_root_is_a_guarded_git_entry_and_a_symlinked_sandbox_directory_is_none() {
        let root = scratch("guarded-pointer");
        let gitdir = scratch("guarded-pointer-gitdir");
        fs::create_dir_all(gitdir.join("hooks")).unwrap();
        fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", gitdir.display()).as_bytes(),
        )
        .unwrap();
        fs::create_dir_all(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink("elsewhere", root.join(".ko-agent-sandbox")).unwrap();
        let guarded = served_read_only(&root).guarded;
        assert_eq!(
            guarded,
            vec![
                GuardedPath {
                    kind: GuardedKind::Workspace,
                    path: Vec::new(),
                },
                GuardedPath {
                    kind: GuardedKind::GitEntry,
                    path: b".git".to_vec(),
                },
            ],
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&gitdir);
    }

    #[test]
    fn core_worktree_is_read_from_only_the_core_section_and_a_doubt_reads_as_none() {
        let some = |value: &str| Some(value.to_string());
        assert_eq!(
            core_worktree("[core]\n\tworktree = ../../../sub\n"),
            some("../../../sub")
        );
        assert_eq!(core_worktree("[Core]\nWorkTree=../y ; c\n"), some("../y"));
        assert_eq!(
            core_worktree("[core]\n\tworktree = \"../a b\"\n"),
            some("../a b")
        );
        // A subsection opens another section, and a later one does not close `[core]`'s value.
        assert_eq!(core_worktree("[core \"x\"]\n\tworktree = ../z\n"), None);
        assert_eq!(core_worktree("[core.x]\n\tworktree = ../z\n"), None);
        assert_eq!(
            core_worktree("[core]\n\tworktree = ../w\n[core \"x\"]\n\tworktree = ../z\n"),
            some("../w")
        );
        assert_eq!(core_worktree("[core]\n\tworktree = ..\\\\x\n"), None);
        assert_eq!(
            core_worktree("[core]\n\tworktree = ../1\n\tworktree = ../2\n"),
            some("../2")
        );
        assert_eq!(
            core_worktree("[submodule \"x\"]\n\tworktree = ../x\n[core]\n\tbare = false\n"),
            None
        );
        assert_eq!(core_worktree("[core]\n\tworktree = \"open\n"), None);
        assert_eq!(core_worktree("[core]\n\tworktree = a\tb\n"), None);
    }
}
