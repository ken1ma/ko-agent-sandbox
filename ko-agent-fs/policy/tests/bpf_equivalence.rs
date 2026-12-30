//! The policy's corpus (`corpus`), run through the BPF cgroup-LSM backend's classifier and through
//! `policy.rs`: the two classifiers give one answer to every query (`doc/bpf-lsm-cgroup.md`, "What
//! is gained and what is lost").
//!
//! - The classifier is `ko-agent-fs/bpf/policy.bpf.c`, built for the host against the stand-in
//!   headers in `ko-agent-fs/bpf/test/host/`.
//! - The rules reach the program as the guard writes them, through `bpf_records::compile`, so the
//!   compiler is under test too.
//! - The host build cannot show the code around the classifier: the CO-RE reads, the walk's bounds
//!   under the verifier, and the hooks' arguments. The probe measures those on the podman machines.
//!
//! Needs a C compiler, `$CC` or `cc`, and the sources beside the crate, unless
//! `KO_AGENT_FS_POLICY_HOST` names a classifier built already, as the self-test image's builder
//! does for the relocated suite (`container/ko-agent-self-test/Containerfile`).

mod corpus;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use ko_agent_fs::bpf_records::compile;
use ko_agent_fs::guard::{GuardedKind, GuardedPath};
use ko_agent_fs::policy::{
    Decision, FileRules, GitAccess, GitContext, Mutation, RuleContext, RuleLine, RuleWord,
    authorize, authorize_create, authorize_region_move, authorize_rule, authorize_rule_create,
    child_rule_context, context_of_relative_path, fold, has_short_name_shape, is_dotgit_name,
    is_sandbox_config_name, rule_context_of_path,
};

const FS_TYPE: &str = "virtiofs";
/// Where a directory of the corpus is moved to, a name no line names.
const MOVED: &str = "moved";
/// The second name that a file of the corpus gets, a name no line names.
const LINKED: &str = "linked";
/// `FLAG_GIT_WRITE` in `bpf/policy.bpf.c`.
const FLAG_GIT_WRITE: u32 = 4;

fn host_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../bpf/test/host")
}

/// This run's files, under the system's temporary directory: the packaged suite has no Cargo
/// target directory.
fn scratch_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "ko-agent-fs-bpf-equivalence-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        dir
    })
}

/// The classifier's host build: the one `KO_AGENT_FS_POLICY_HOST` names, else compiled once for
/// the test binary.
fn classifier() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        if let Some(built) = std::env::var_os("KO_AGENT_FS_POLICY_HOST") {
            return PathBuf::from(built);
        }
        let out = scratch_dir().join("policy-host");
        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
        let host = host_dir();
        let output = Command::new(&cc)
            .args(["-std=gnu17", "-O1", "-Wall", "-I"])
            .arg(&host)
            .arg("-I")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("include"))
            .arg("-o")
            .arg(&out)
            .arg(host.join("policy_host.c"))
            .arg(host.join("records_file.c"))
            .output()
            .unwrap_or_else(|err| {
                panic!("{cc}: {err}; the classifier's host build needs a C compiler, $CC or cc")
            });
        assert!(
            output.status.success(),
            "{cc} failed to build the classifier:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        out
    })
}

#[derive(Debug, Clone)]
enum Query {
    Write(String),
    Truncate(String),
    SetAttr(String),
    /// A hard link to the file, made as [`LINKED`].
    LinkFrom(String),
    Unlink(String),
    Create(String),
    /// A directory moved to [`MOVED`] at the root: the region rule beside the removal's.
    MoveDir(String),
}

impl Query {
    /// Every query the corpus asks of one path.
    fn all(path: &str) -> Vec<Query> {
        vec![
            Query::Write(path.to_string()),
            Query::Truncate(path.to_string()),
            Query::SetAttr(path.to_string()),
            Query::LinkFrom(path.to_string()),
            Query::Unlink(path.to_string()),
            Query::Create(path.to_string()),
            Query::MoveDir(path.to_string()),
        ]
    }

    fn line(&self) -> String {
        match self {
            Query::Write(path) => format!("write\t{path}"),
            Query::Truncate(path) => format!("truncate\t{path}"),
            Query::SetAttr(path) => format!("setattr\t{path}"),
            Query::LinkFrom(path) => format!("link\t{path}\t{LINKED}"),
            Query::Unlink(path) => format!("unlink\t{path}"),
            Query::Create(path) => format!("create\t{path}"),
            Query::MoveDir(path) => format!("rename\tdir\t{path}\t{MOVED}"),
        }
    }
}

struct Case {
    name: String,
    rules: FileRules,
    gitdir_roots: Vec<&'static [u8]>,
    /// The guard's bare repositories, each with a `read-only-path` line among `rules`.
    bare: Vec<&'static str>,
    queries: Vec<Query>,
}

/// `policy.rs`'s answers, combined as the FUSE layer combines them (`fs.rs`, `allow_child`,
/// `allow_create` and `allow_region_move`), with the three rules the program adds for the
/// directories it cannot refuse (`doc/bpf-lsm-cgroup.md`, "Directories"): no new `HEAD` in a
/// `.git`, lines matching names in git state too, and a `.ko-agent-sandbox` protected in git state.
impl Case {
    fn contexts(&self, path: &str) -> (GitContext, RuleContext) {
        if path.is_empty() {
            return (GitContext::root(), RuleContext::root());
        }
        let mut git = context_of_relative_path(path.as_bytes());
        if let GitContext::InGit(rel) = &git
            && rel
                .iter()
                .any(|component| is_sandbox_config_name(component))
        {
            git = GitContext::SandboxConfig;
        }
        // The rules at every position; `rule_context_of_path` stops at git state, where the FUSE
        // backend's inode table lets no line match a name (`inode.rs`, `child_contexts`). There the
        // program lets each line match but a `writable` one.
        let git_rules = self.rules_in_git();
        let mut in_git = false;
        let rule =
            path.split('/')
                .enumerate()
                .fold(RuleContext::root(), |parent, (depth, component)| {
                    in_git |= is_dotgit_name(component.as_bytes());
                    let rules = if in_git { &git_rules } else { &self.rules };
                    child_rule_context(rules, &parent, depth == 0, component.as_bytes())
                });
        (git, rule)
    }

    /// The rules with each `writable` line's name replaced by one that no entry has, so that the lines
    /// keep their numbers.
    fn rules_in_git(&self) -> FileRules {
        let lines = self.rules.lines().iter().map(|line| RuleLine {
            components: match line.word {
                RuleWord::Writable => vec![b"/".to_vec()],
                _ => line.components.clone(),
            },
            ..line.clone()
        });
        FileRules::new(lines.collect())
    }

    fn existing(&self, path: &str, op: Mutation) -> Decision {
        let (git, rule) = self.contexts(path);
        match authorize(self.rules.git_access(), &git, op) {
            // A `read-only-file` line names no entry of a gitdir, whose own `HEAD` git writes.
            Decision::Allow if git != GitContext::NotGit && rule.read_only_file() => {
                Decision::Allow
            }
            Decision::Allow => authorize_rule(&self.rules, &rule, op),
            deny => deny,
        }
    }

    fn creation(&self, path: &str) -> Decision {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let (parent_git, _) = self.contexts(parent);
        let decision =
            match authorize_create(self.rules.git_access(), &parent_git, name.as_bytes(), false) {
                Decision::Allow => {
                    let (git, rule) = self.contexts(path);
                    if git != GitContext::NotGit && rule.read_only_file() {
                        Decision::Allow
                    } else {
                        authorize_rule_create(&self.rules, &rule, false)
                    }
                }
                deny => deny,
            };
        let parent_name = parent.rsplit('/').next().unwrap_or("");
        if decision == Decision::Allow
            && is_dotgit_name(parent_name.as_bytes())
            && fold(name.as_bytes()) == b"head"
        {
            return Decision::Deny("Directories: no new HEAD in a .git");
        }
        decision
    }

    fn decide(&self, query: &Query) -> Decision {
        match query {
            Query::Write(path) | Query::Truncate(path) => self.existing(path, Mutation::Write),
            Query::SetAttr(path) => self.existing(path, Mutation::SetAttr),
            Query::LinkFrom(path) => match self.existing(path, Mutation::Link) {
                Decision::Allow => self.creation(LINKED),
                deny => deny,
            },
            Query::Unlink(path) => self.existing(path, Mutation::Unlink),
            Query::Create(path) => self.creation(path),
            Query::MoveDir(path) => {
                for decision in [
                    self.existing(path, Mutation::RenameFrom),
                    self.creation(MOVED),
                ] {
                    if decision != Decision::Allow {
                        return decision;
                    }
                }
                let (from_git, from) = self.contexts(path);
                let (to_git, to) = self.contexts(MOVED);
                authorize_region_move(&self.rules, (&from_git, &from), (&to_git, &to))
            }
        }
    }

    /// The guarded objects the guard records for every workspace, and this case's gitdirs.
    fn guarded(&self) -> Vec<GuardedPath> {
        let mut guarded = vec![
            GuardedPath {
                kind: GuardedKind::Workspace,
                path: Vec::new(),
            },
            GuardedPath {
                kind: GuardedKind::GitEntry,
                path: b".git".to_vec(),
            },
            GuardedPath {
                kind: GuardedKind::SandboxEntry,
                path: b".ko-agent-sandbox".to_vec(),
            },
        ];
        for root in &self.gitdir_roots {
            guarded.push(GuardedPath {
                kind: GuardedKind::Gitdir,
                path: root.to_vec(),
            });
        }
        let mut above = std::collections::BTreeSet::new();
        for bare in &self.bare {
            guarded.push(GuardedPath {
                kind: GuardedKind::BareRepository,
                path: bare.as_bytes().to_vec(),
            });
            above.extend(bare.match_indices('/').map(|(at, _)| &bare[..at]));
        }
        guarded.extend(above.into_iter().map(|path| GuardedPath {
            kind: GuardedKind::AboveBareRepository,
            path: path.as_bytes().to_vec(),
        }));
        guarded
    }

    /// The policy_config `flags` word that a launch with this case's rules sets.
    fn flags(&self) -> u32 {
        match self.rules.git_access() {
            GitAccess::Write => FLAG_GIT_WRITE,
            GitAccess::ReadOnly => 0,
        }
    }

    /// The program's answers under the policy_config `flags` word, one `allow` or `deny` with its
    /// reason per query.
    fn run_program(&self, index: usize, flags: u32) -> Vec<(bool, String)> {
        let records = compile(&self.rules, &self.guarded())
            .unwrap_or_else(|err| panic!("{}: the records: {err}", self.name));
        let records_path = scratch_dir().join(format!("case-{index}.records"));
        std::fs::write(&records_path, records.to_bytes()).expect("the records file");
        let mut child = Command::new(classifier())
            .arg(&records_path)
            .arg(FS_TYPE)
            .arg(flags.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the classifier's host build runs");
        let mut input = String::new();
        for query in &self.queries {
            input.push_str(&query.line());
            input.push('\n');
        }
        // The program answers while it reads. Neither side may wait for the other: the kernel gives a user
        // with many pipes small ones.
        let mut stdin = child.stdin.take().expect("stdin");
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let output = child.wait_with_output().expect("the answers");
        let written = writer.join().expect("the writer");
        assert!(
            output.status.success(),
            "{}: the program failed: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        written.expect("the queries");
        let answers: Vec<(bool, String)> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| {
                let (verdict, reason) = line.split_once(' ').expect("verdict and reason");
                (verdict == "allow", reason.to_string())
            })
            .collect();
        assert_eq!(
            answers.len(),
            self.queries.len(),
            "{}: one answer per query",
            self.name
        );
        answers
    }
}

fn file_rules(lines: &[(&str, &str)]) -> FileRules {
    FileRules::new(
        lines
            .iter()
            .map(|(word, name)| corpus::rule_line(word, name))
            .collect(),
    )
}

/// The conformance table: each case's lines, each row's path, the folded rows included.
fn conformance_cases() -> Vec<Case> {
    corpus::conformance_cases()
        .into_iter()
        .map(|case| {
            let lines: Vec<(&str, &str)> = case
                .lines
                .iter()
                .map(|(word, name)| (word.as_str(), name.as_str()))
                .collect();
            Case {
                name: format!("conformance: {}", case.name),
                rules: file_rules(&lines),
                gitdir_roots: Vec::new(),
                bare: Vec::new(),
                queries: case
                    .rows
                    .iter()
                    .flat_map(|row| Query::all(&row.path))
                    .collect(),
            }
        })
        .collect()
}

/// The git corpus, under no rules and under the lines of the conformance table's dependency
/// case: the lines name nothing in a gitdir, so both classifiers decide only by git state.
fn git_cases() -> Vec<Case> {
    let paths = [
        corpus::OPERATIONAL,
        corpus::OPERATIONAL_UNOBSERVED,
        corpus::PROTECTED,
        corpus::PROTECTED_TODO_STATE,
        corpus::DOTGIT_ENTRIES,
    ];
    let queries: Vec<Query> = paths
        .iter()
        .flat_map(|list| list.iter())
        .flat_map(|path| Query::all(path))
        .collect();
    let rule_sets: [(&str, &[(&str, &str)]); 2] = [
        ("no rules", &[]),
        (
            "the dependency directory's rules",
            &[
                ("read-only", ".vscode"),
                ("read-only", ".claude/settings.json"),
                ("read-only", ".opencode"),
                ("writable", "node_modules"),
            ],
        ),
    ];
    let mut cases = Vec::new();
    for (name, lines) in rule_sets {
        for access in [GitAccess::ReadOnly, GitAccess::Write] {
            cases.push(Case {
                name: format!("git corpus under {name}, {access:?}"),
                rules: file_rules(lines).with_git_access(access),
                gitdir_roots: corpus::GITDIR_ROOTS.to_vec(),
                bare: Vec::new(),
                queries: queries.clone(),
            });
        }
    }
    cases
}

/// Two symlink ends the guard records as aliases, one below the other, so that an entry under
/// both is judged under three names at once (`FileRules::push_alias`; the program's `ALIAS_SLOTS`).
fn alias_case() -> Case {
    let mut rules = file_rules(&[
        ("read-only", ".claude/settings.json"),
        ("writable", "node_modules"),
        ("read-only", "node_modules/foo/bar"),
        ("read-only", "*.code-workspace"),
    ]);
    let context_of = |rules: &FileRules, path: &str| {
        let components: Vec<&[u8]> = path.split('/').map(str::as_bytes).collect();
        rule_context_of_path(rules, &components).expect("an ordinary path")
    };
    let claude = context_of(&rules, ".claude");
    let node_modules = context_of(&rules, "node_modules");
    rules.push_alias("shared/claude", claude);
    rules.push_alias("shared/claude/pkgs", node_modules);
    let paths = [
        "shared",
        "shared/claude",
        "shared/claude/settings.json",
        "shared/claude/notes.md",
        "shared/claude/pkgs",
        "shared/claude/pkgs/foo",
        "shared/claude/pkgs/foo/bar",
        "shared/claude/pkgs/foo/other",
        "shared/claude/pkgs/x.code-workspace",
        "shared/claude/pkgs/settings.json",
        "x/shared/claude/settings.json",
        ".claude/settings.json",
        "node_modules/foo/bar",
        "node_modules/x.code-workspace",
    ];
    Case {
        name: "aliases".to_string(),
        rules,
        gitdir_roots: Vec::new(),
        bare: Vec::new(),
        queries: paths.iter().flat_map(|path| Query::all(path)).collect(),
    }
}

/// The three rules of "Directories", at the positions they decide.
fn directories_case() -> Case {
    let paths = [
        ".git/HEAD",
        ".git/head",
        ".git/HEAD.lock",
        "apps/.git/HEAD",
        "apps/.GIT/HEAD",
        "apps/.git/HEAD.lock",
        "apps/.git/refs/HEAD",
        "locked/.git/HEAD",
        "locked/.git/objects/payload",
        "locked/.git/hooks/pre-commit",
        "locked/.git/objects",
        "node_modules/pkg/.git/objects/x",
        "node_modules/pkg/.git",
        ".git/objects/x/.ko-agent-sandbox",
        ".git/objects/x/.ko-agent-sandbox/f",
        ".git/objects/x/.KO-AGENT-SANDBOX/f",
        ".git/modules/libs/.ko-agent-sandbox",
    ];
    Case {
        name: "the Directories rules".to_string(),
        rules: file_rules(&[("read-only", "locked"), ("writable", "node_modules")])
            .with_git_access(GitAccess::Write),
        gitdir_roots: corpus::GITDIR_ROOTS.to_vec(),
        bare: Vec::new(),
        queries: paths.iter().flat_map(|path| Query::all(path)).collect(),
    }
}

/// The `HEAD` rule as the defaults order it, with workspace lines that lift it for a directory and for
/// a name.
fn head_cases() -> Vec<Case> {
    let paths = [
        "HEAD",
        "head",
        "Head.",
        "HEAD.lock",
        "heads",
        "apps/bare/HEAD",
        "apps/bare/HEAD/x",
        "apps/bare/config",
        "node_modules/pkg/HEAD",
        "vendor/HEAD",
        "vendor/deep/head",
        "vendor/locked/HEAD",
        "docs/HEAD",
        "docs/other/HEAD",
        ".git/HEAD",
        ".git/logs/HEAD",
        ".git/refs/remotes/origin/HEAD",
        "sub/.git/HEAD",
        ".ko-agent-sandbox/HEAD",
    ];
    [GitAccess::ReadOnly, GitAccess::Write]
        .into_iter()
        .map(|access| Case {
            name: format!("the HEAD rule, {access:?}"),
            rules: file_rules(&[
                ("writable", "node_modules"),
                ("read-only-file", "head"),
                ("writable", "vendor"),
                ("read-only", "vendor/locked"),
                ("writable", "docs/head"),
            ])
            .with_git_access(access),
            gitdir_roots: Vec::new(),
            bare: Vec::new(),
            queries: paths.iter().flat_map(|path| Query::all(path)).collect(),
        })
        .collect()
}

/// Bare repositories, which `policy.rs` knows by a line and the program by their objects, deeper than
/// a line's components reach. An alias line after theirs shows that the program's line numbers follow.
/// No query creates a repository or a directory above one: they exist, and a session cannot remove
/// them.
fn bare_case() -> Case {
    let bare = vec!["a/b/c/d/e/f/g/h/repo.git", "node_modules/pkg", "top.git"];
    let mut lines = vec![
        ("read-only", ".claude/settings.json"),
        ("writable", "node_modules"),
        ("read-only-file", "head"),
    ];
    lines.extend(bare.iter().map(|path| ("read-only-path", *path)));
    let mut rules = file_rules(&lines).with_git_access(GitAccess::Write);
    let claude = rule_context_of_path(&rules, &[b".claude"]).expect("an ordinary path");
    rules.push_alias("shared", claude);
    let paths = [
        "a",
        "a/b/c/d/e/f/g/h",
        "a/b/c/d/e/f/g/h/repo.git",
        "a/b/c/d/e/f/g/h/repo.git/config",
        "a/b/c/d/e/f/g/h/repo.git/hooks/post-checkout",
        "a/b/c/d/e/f/g/h/other",
        "a/other",
        "node_modules",
        "node_modules/pkg/config",
        "node_modules/other/config",
        "shared",
        "shared/settings.json",
        "top.git",
        "top.git/config",
        "x/top.git/config",
    ];
    Case {
        name: "bare repositories".to_string(),
        rules,
        gitdir_roots: Vec::new(),
        queries: paths
            .iter()
            .flat_map(|path| Query::all(path))
            .filter(|query| {
                !matches!(query, Query::Create(path)
                    if bare.iter().any(|bare| Path::new(bare).starts_with(path)))
            })
            .collect(),
        bare,
    }
}

/// `<name>.lock` of each class of one-component name: a lock inherits its target's class, the
/// operational trees' and files' included (`policy.rs`, `classify_within_gitdir`).
fn lock_case() -> Case {
    let paths = [
        ".git/lfs.lock",
        ".git/objects.lock",
        ".git/filter-repo.lock",
        ".git/HEAD.lock",
        ".git/BISECT_LOG.lock",
        ".git/index.stash.42.lock",
        ".git/sharedindex.xyz.lock",
        ".git/config.lock",
        ".git/hooks.lock",
        ".git/rr-cache.lock",
        ".git/modules/sub/lfs.lock",
        ".git/modules/sub/config.lock",
    ];
    Case {
        name: "locks".to_string(),
        rules: FileRules::default().with_git_access(GitAccess::Write),
        gitdir_roots: corpus::GITDIR_ROOTS.to_vec(),
        bare: Vec::new(),
        queries: paths.iter().flat_map(|path| Query::all(path)).collect(),
    }
}

/// Names of 255 bytes, the longest a filesystem allows, that end in a letter folding to several: the
/// program writes such a letter at the end of its buffer.
fn longest_name_case() -> Case {
    let queries = ["\u{df}", "\u{1e9e}", "\u{fb03}", "x"]
        .iter()
        .map(|letter| Query::Write(format!("{}{letter}", "a".repeat(255 - letter.len()))))
        .collect();
    Case {
        name: "longest names".to_string(),
        rules: file_rules(&[("read-only", "a*ss"), ("read-only", "a*ffi")]),
        gitdir_roots: Vec::new(),
        bare: Vec::new(),
        queries,
    }
}

/// Seven ways in which a session's writes made git on the host run a command of the session's
/// (`doc/git-metadata.md`, "What a session could make host git run"), each with the write that it
/// cannot do without. Both classifiers must refuse that write, whatever they say of the others.
fn attacks() -> Vec<Case> {
    let attack = |name: &str, access: GitAccess, queries: Vec<Query>| Case {
        name: format!("attack: {name}, {access:?}"),
        rules: file_rules(&[
            ("read-only", ".repo"),
            ("writable", ".repo/trace_file"),
            ("writable", "node_modules"),
            ("read-only-file", "head"),
            ("read-only", "locked"),
            ("writable", ".g*"),
        ])
        .with_git_access(access),
        gitdir_roots: Vec::new(),
        bare: Vec::new(),
        queries,
    };
    let write = |path: &str| {
        vec![
            Query::Create(path.to_string()),
            Query::Write(path.to_string()),
        ]
    };
    let mut cases = vec![
        attack(
            "a planted object",
            GitAccess::ReadOnly,
            write(".git/objects/ab/cdef"),
        ),
        attack(
            "a replacement ref",
            GitAccess::ReadOnly,
            write(".git/refs/replace/abcdef"),
        ),
        attack(
            "a broken HEAD",
            GitAccess::ReadOnly,
            vec![
                Query::Write(".git/HEAD".to_string()),
                Query::Unlink(".git/HEAD".to_string()),
            ],
        ),
    ];
    for access in [GitAccess::ReadOnly, GitAccess::Write] {
        cases.push(Case {
            gitdir_roots: vec![b".git/modules/a"],
            ..attack(
                "a planted submodule",
                access,
                [
                    write(".git/modules/a/objects/x/HEAD"),
                    write(".git/modules/a/refs/remotes/origin/config"),
                    write("lib/.git/modules/a/objects/x/HEAD"),
                ]
                .concat(),
            )
        });
        // The second path has a name that a later `writable` line gives.
        cases.push(attack(
            "a planted repo program",
            access,
            [
                write(".repo/repo/.git/objects/ab/cdef"),
                write(".repo/repo/.git/refs/heads/node_modules/x"),
            ]
            .concat(),
        ));
        // A `writable` line whose glob matches the `.git` itself.
        cases.push(attack(
            "a write under a read-only line",
            access,
            write("locked/.git/objects/payload"),
        ));
        // Beside a `.git` that git passes over, and in a subdirectory.
        cases.push(attack("a bare layout in the root", access, write("HEAD")));
        cases.push(attack(
            "a bare repository in a subdirectory",
            access,
            [write("sub/HEAD"), write("node_modules/pkg/HEAD")].concat(),
        ));
    }
    cases
}

#[test]
fn the_program_and_the_policy_decide_the_corpus_alike() {
    let mut cases = conformance_cases();
    cases.extend(git_cases());
    cases.push(alias_case());
    cases.push(directories_case());
    cases.extend(head_cases());
    cases.push(bare_case());
    cases.push(lock_case());
    cases.push(longest_name_case());
    for case in &attacks() {
        for query in &case.queries {
            let decision = case.decide(query);
            assert!(
                decision != Decision::Allow,
                "{}: {query:?} is allowed",
                case.name
            );
        }
    }
    cases.extend(attacks());
    let mut mismatches = Vec::new();
    let (mut allowed, mut denied) = (0, 0);
    for (index, case) in cases.iter().enumerate() {
        let answers = case.run_program(index, case.flags());
        for (query, (program_allows, reason)) in case.queries.iter().zip(answers) {
            let policy = case.decide(query);
            if program_allows {
                allowed += 1;
            } else {
                denied += 1;
            }
            if (policy == Decision::Allow) != program_allows {
                mismatches.push(format!(
                    "{}: {}: policy.rs {policy:?}, the program {} ({reason})",
                    case.name,
                    query.line().replace('\t', " "),
                    if program_allows { "allows" } else { "denies" },
                ));
            }
        }
    }
    mismatches.extend(short_name_mismatches(cases.len()));
    let _ = std::fs::remove_dir_all(scratch_dir());
    assert!(
        mismatches.is_empty(),
        "{} of the decisions differ:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
    assert!(
        allowed > 0 && denied > 0,
        "the corpus exercised both answers"
    );
}

/// `FLAG_SHORT_NAMES` in `bpf/policy.bpf.c`, which the controller sets on WSL.
const FLAG_SHORT_NAMES: u32 = 1;

/// Where the program and `policy.rs` disagree on the 8.3 short-name shape: the program must deny a
/// write through a component exactly where `policy.rs` sees that shape, counting characters rather
/// than bytes, since NTFS keeps a character its OEM code page holds (`policy.rs`,
/// `has_short_name_shape`). The case runs inside the corpus test, which removes the classifier
/// that both use.
fn short_name_mismatches(index: usize) -> Vec<String> {
    let names = [
        "VSCODE~1",
        "S\u{c9}LECT~1.LNK",
        "\u{c9}\u{c9}\u{c9}\u{c9}\u{c9}\u{c9}~1.\u{c9}\u{c9}\u{c9}",
        "\u{65e5}\u{672c}\u{8a9e}~1.TXT",
        "S\u{c9}LECTED~1",
        "AB~1.\u{c9}\u{c9}\u{c9}\u{c9}",
        "notes.md~",
        "S\u{c9}LE+T~1.LNK",
        "A.B~1.TXT",
        "AB C~1",
    ];
    let case = Case {
        name: "short names".to_string(),
        rules: file_rules(&[]),
        gitdir_roots: Vec::new(),
        bare: Vec::new(),
        queries: names
            .iter()
            .map(|name| Query::Write(format!("{name}/f")))
            .collect(),
    };
    let mut shaped = 0;
    let mut mismatches = Vec::new();
    for (name, (program_allows, reason)) in
        names.iter().zip(case.run_program(index, FLAG_SHORT_NAMES))
    {
        let policy_shaped = has_short_name_shape(name.as_bytes());
        shaped += usize::from(policy_shaped);
        if (!program_allows && reason.ends_with("short-name")) != policy_shaped {
            mismatches.push(format!(
                "short names: {name}: policy.rs shaped {policy_shaped}, the program {reason}"
            ));
        }
    }
    assert!(
        shaped > 0 && shaped < names.len(),
        "the short names exercise both answers"
    );
    mismatches
}
