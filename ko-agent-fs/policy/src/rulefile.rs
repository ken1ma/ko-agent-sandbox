//! The file rules as they pass between the launcher and the workspace policy: the lines the
//! launcher resolved from its defaults and the workspace's `.ko-agent-sandbox/file/rule`, and the
//! lines the guard adds. The launcher owns the grammar and has already refused every ambiguity.
//! This reads the resolved form and refuses anything else, so a launcher and a workspace policy of
//! different versions fail instead of disagreeing.
//!
//! One line per rule, words separated by single spaces. What the launcher writes:
//!
//! ```text
//! host-view /Users /private /var/folders   directories whose objects the guard sees as the host does
//! host-drives /mnt                          on a Windows host: where the guard finds drive `X:` (`/mnt/x`)
//! git-write                                 the session may write a gitdir's operational entries
//! repository apps/my%20tool                 a directory with a `.git` or `HEAD` entry, for the guard to judge
//! repository apps/my%20tool answered        host git read its configuration; `.` is the root, `../..` two above
//! repository . read .git/config             a file that the answer was read from
//! repository . config ../x .git/config      a configuration file in the workspace, and the file that names it
//! repository . absent ../y                  a configuration file that did not exist when git answered
//! repository . hooks-path .git/config a/b   a `core.hooksPath` in the answer, after the file that sets it
//! repository . template /u/.gitconfig /w/t  an `init.templateDir` in the answer, after what sets it
//! repository . worktree ../b                a `core.worktree` in the answer
//! repository . command .git/config a/b.sh   a file that a command in a setting runs, after what sets it
//! repository . link .git/config .venv/bin/python   a symlink to a program outside that a command runs
//! repository .. leads-in /u/.git/hooks      a path of its Git directory that leads into the workspace
//! read-only .vscode                         a rule line: a name at any depth, `*` within a component
//! writable node_modules
//! read-only-file head                       a name that only a directory can take
//! ```
//!
//! What the FUSE backend's daemon writes back when mounting, and what `--resolve` prints: the rule
//! lines, then the guard's, each naming a workspace-relative path from the root:
//!
//! ```text
//! read-only .vscode
//! writable node_modules
//! read-only-file head
//! read-only-path .husky/_
//! immovable-path tools
//! read-only-under shared/claude settings.json
//! source .husky/_ .git/config sets%20core.hooksPath
//! source shared/claude .claude leads%20there
//! ```
//!
//! In a `repository` line and in the guard's lines, each byte of a word but `A`–`Z`, `a`–`z`, `0`–`9`,
//! `.`, `_`, `-` and `/` is `%` and two hex digits, so that a path holds no separator. The `<rest>` of a
//! `read-only-under` line is a rule name, written as it is.
//!
//! `read-only-under <dir> <rest>` makes `<rest>` below `<dir>` read-only. It is written where a
//! symlink makes `<dir>` an interior component of a line: `.claude -> shared/claude` under
//! `read-only .claude/settings.json`.
//!
//! `source <path> <file> <does>` is no rule. The file led the guard to `<path>`, and the launch prints it
//! with what it does ([`Additions::sources`]).

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use crate::guard::{self, Additions, GuardedPath, HostConfig};
use crate::policy::{FileRules, GitAccess, RuleContext, RuleLine, RuleWord, fold};

/// A parsed file: the rules, and where the guard may follow a chain out of the workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFile {
    pub rules: FileRules,
    /// Absolute directories whose objects the guard sees as the host does. A chain leaving
    /// them is one the guard cannot verify (`guard.rs`, `resolve`).
    pub host_view: Vec<PathBuf>,
    /// On a Windows host, the directory holding each drive under its lowercase letter, where the
    /// guard reads a drive path in the host's Git files (`guard.rs`, `host_path`).
    pub host_drives: Option<PathBuf>,
    /// The directories below the root that the launcher's search found with a `.git` or `HEAD`
    /// entry, relative to the root.
    pub repositories: Vec<PathBuf>,
    /// What host git read for a repository in the root, below or above it.
    pub configs: Vec<HostConfig>,
    /// The rule lines as written, for the resolved output.
    rule_text: Vec<String>,
}

impl RuleFile {
    /// No rules, and this program's own namespace as the host's: `--resolve` or a FUSE backend daemon
    /// run without `--file-rules`, as each crate's `tests/binary.rs` runs them.
    pub fn none() -> RuleFile {
        RuleFile {
            rules: FileRules::default(),
            host_view: vec![PathBuf::from("/")],
            host_drives: None,
            repositories: Vec::new(),
            configs: Vec::new(),
            rule_text: Vec::new(),
        }
    }

    /// The rule lines, then the guard's `additions` and `aliases`; and their text.
    /// - The additions come last, so they decide over every rule line.
    /// - A mount with `--file-rules` writes the text beside its input, and `--resolve` prints it.
    /// - The text is stricter than the returned rules where a `writable` line lifts protection
    ///   under an alias's name, because the Seatbelt profile built from it has no contexts. A
    ///   read-only alias prints as `read-only-path`; any other alias prints as one
    ///   `read-only-under` per `read-only` rest ([`RuleContext::read_only_rests`]).
    pub fn with_additions(
        &self,
        additions: &[(RuleWord, String)],
        aliases: &[(String, RuleContext)],
    ) -> (FileRules, String) {
        let mut lines = self.rules.lines().to_vec();
        let (mut read_only, mut immovable, mut under) = (Vec::new(), Vec::new(), Vec::new());
        for (word, path) in additions {
            lines.push(anchored_line(*word, path));
            let path = encoded(path);
            match word {
                RuleWord::Immovable => immovable.push(format!("immovable-path {path}")),
                RuleWord::ReadOnly => read_only.push(format!("read-only-path {path}")),
                RuleWord::Writable | RuleWord::ReadOnlyFile => {
                    unreachable!("the guard adds only read-only and immovable paths")
                }
            }
        }
        let mut rules = FileRules::new(lines).with_git_access(self.rules.git_access());
        for (path, context) in aliases {
            let written = encoded(path);
            if context.read_only(&self.rules) {
                read_only.push(format!("read-only-path {written}"));
            } else {
                for rest in context.read_only_rests(&self.rules) {
                    under.push(format!("read-only-under {written} {rest}"));
                }
            }
            rules.push_alias(path, context.clone());
        }
        read_only.sort();
        read_only.dedup();
        let text: Vec<String> = [self.rule_text.clone(), read_only, immovable, under].concat();
        let mut rendered = text.join("\n");
        if !rendered.is_empty() {
            rendered.push('\n');
        }
        (rules, rendered)
    }
}

fn anchored_line(word: RuleWord, path: &str) -> RuleLine {
    RuleLine {
        word,
        components: path
            .split('/')
            .map(|component| fold(component.as_bytes()))
            .collect(),
        anchored: true,
    }
}

/// Parse the launcher's file, whose lines the module's comment lists. A blank line is skipped.
pub fn parse(text: &str) -> Result<RuleFile, String> {
    let mut lines = Vec::new();
    let mut rule_text = Vec::new();
    let mut host_view: Option<Vec<PathBuf>> = None;
    let mut host_drives: Option<PathBuf> = None;
    let mut git_access = GitAccess::ReadOnly;
    let mut repositories = Vec::new();
    let mut configs: Vec<HostConfig> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let words: Vec<&str> = line.split(' ').collect();
        let at = || format!("file rules line {}: {line:?}", number + 1);
        match words.as_slice() {
            [""] => {}
            ["host-view", roots @ ..] if !roots.is_empty() => {
                if host_view.is_some() {
                    return Err(format!("{}: a second host-view line", at()));
                }
                if roots.iter().any(|root| !root.starts_with('/')) {
                    return Err(format!("{}: a host-view directory is not absolute", at()));
                }
                host_view = Some(roots.iter().map(PathBuf::from).collect());
            }
            ["host-drives", drives] => {
                if host_drives.is_some() {
                    return Err(format!("{}: a second host-drives line", at()));
                }
                if !drives.starts_with('/') {
                    return Err(format!(
                        "{}: the host-drives directory is not absolute",
                        at()
                    ));
                }
                host_drives = Some(PathBuf::from(drives));
            }
            ["git-write"] => git_access = GitAccess::Write,
            ["repository", path] => match relative_path(path) {
                Some(path) => repositories.push(path),
                None => return Err(format!("{}: not an encoded relative path", at())),
            },
            ["repository", directory, "answered"] => match repository_directory(directory) {
                Some(directory) => configs.push(HostConfig {
                    directory,
                    ..HostConfig::default()
                }),
                None => return Err(format!("{}: not an encoded repository", at())),
            },
            ["repository", directory, setting @ ..] => {
                // The settings follow their repository's `answered` line.
                let config = configs
                    .last_mut()
                    .filter(|config| {
                        Some(&config.directory) == repository_directory(directory).as_ref()
                    })
                    .ok_or_else(|| format!("{}: a setting without its answer", at()))?;
                let text =
                    |word: &str| decoded(word).and_then(|bytes| String::from_utf8(bytes).ok());
                let read = match setting {
                    ["read", file] => text(file).map(|file| config.read.push(file)),
                    ["absent", file] => text(file).map(|file| config.absent.push(file)),
                    ["config", file, source] => text(file)
                        .zip(text(source))
                        .map(|named| config.configs.push(named)),
                    ["hooks-path", file, value] => text(file)
                        .zip(text(value))
                        .map(|setting| config.hooks_paths.push(setting)),
                    ["template", file, value] => text(file)
                        .zip(text(value))
                        .map(|setting| config.templates.push(setting)),
                    ["worktree", value] => text(value).map(|value| config.worktrees.push(value)),
                    ["command", file, path] => text(file)
                        .zip(text(path))
                        .map(|command| config.commands.push(command)),
                    ["link", file, path] => text(file)
                        .zip(text(path))
                        .map(|link| config.links.push(link)),
                    ["leads-in", path] => text(path).map(|path| config.leads_in.push(path)),
                    _ => None,
                };
                read.ok_or_else(|| format!("{}: not a repository's setting", at()))?;
            }
            [word @ ("read-only" | "writable" | "read-only-file"), name] => {
                if !valid_name(name) {
                    return Err(format!("{}: not a resolved rule name", at()));
                }
                lines.push(RuleLine {
                    word: match *word {
                        "read-only" => RuleWord::ReadOnly,
                        "writable" => RuleWord::Writable,
                        _ => RuleWord::ReadOnlyFile,
                    },
                    components: name.split('/').map(|c| c.as_bytes().to_vec()).collect(),
                    anchored: false,
                });
                rule_text.push(line.to_string());
            }
            _ => return Err(format!("{}: not a resolved file rule", at())),
        }
    }
    Ok(RuleFile {
        rules: FileRules::new(lines).with_git_access(git_access),
        host_view: host_view.unwrap_or_else(|| vec![PathBuf::from("/")]),
        host_drives,
        repositories,
        configs,
        rule_text,
    })
}

/// The rules the FUSE backend serves over `source`, or `--resolve` prints: the launcher's file at
/// `file_rules`, if any, with the guard's additions; their text; and the guarded objects. An error
/// names what failed, without the program's name.
pub fn resolve(
    source: &Path,
    file_rules: Option<&Path>,
) -> Result<(FileRules, String, Vec<GuardedPath>), String> {
    let rule_file = match file_rules {
        None => RuleFile::none(),
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|err| format!("cannot read the file rules {path:?}: {err}"))?;
            parse(&text)?
        }
    };
    let additions = guard::resolve(
        source,
        &rule_file.rules,
        &rule_file.host_view,
        rule_file.host_drives.as_deref(),
        &rule_file.repositories,
        &rule_file.configs,
    )
    .map_err(|refusal| format!("refusing to serve {source:?}\n{refusal}"))?;
    let (rules, text) = rule_file.with_additions(&additions.lines(), &additions.aliases);
    let text = text + &source_lines(&additions);
    Ok((rules, text, additions.guarded))
}

fn source_lines(additions: &Additions) -> String {
    additions
        .sources
        .iter()
        .map(|(path, (file, does))| {
            format!(
                "source {} {} {}\n",
                encoded(path),
                encoded(file),
                encoded(does)
            )
        })
        .collect()
}

/// Whether a path's byte stands for itself in a line (the module's comment).
fn is_plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._-/".contains(&byte)
}

fn encoded(path: &str) -> String {
    path.bytes()
        .map(|byte| {
            if is_plain(byte) {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

/// The bytes that [`encoded`] wrote, as the launcher writes them too, or `None` for any other text.
fn decoded(encoded: &str) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut rest = encoded.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte == b'%' {
            let digits = std::str::from_utf8(rest.get(..2)?).ok()?;
            if !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                return None;
            }
            decoded.push(u8::from_str_radix(digits, 16).ok()?);
            rest = &rest[2..];
        } else if is_plain(byte) {
            decoded.push(byte);
        } else {
            return None;
        }
    }
    (!decoded.is_empty() && !decoded.contains(&0)).then_some(decoded)
}

/// The directory of a repository that host git answered for, relative to the root: empty for `.`, only `..`
/// components for one above, or a [`relative_path`].
fn repository_directory(encoded: &str) -> Option<PathBuf> {
    if encoded == "." {
        return Some(PathBuf::new());
    }
    if encoded.split('/').all(|name| name == "..") {
        return Some(PathBuf::from(encoded));
    }
    relative_path(encoded)
}

/// An encoded path made of plain names, or `None`.
fn relative_path(encoded: &str) -> Option<PathBuf> {
    let decoded = decoded(encoded)?;
    let plain = decoded
        .split(|&byte| byte == b'/')
        .all(|name| !name.is_empty() && name != b"." && name != b"..");
    plain.then(|| PathBuf::from(OsString::from_vec(decoded)))
}

/// A rule name as the launcher resolves it: `/`-separated components of `a`–`z`, `0`–`9`, `.`,
/// `_`, `-` and `*`; no empty, `.` or `..` component.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('/').all(|component| {
            !component.is_empty()
                && component != "."
                && component != ".."
                && component.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-' | b'*')
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resolved_form_parses_and_echoes_with_the_guard_additions_last() {
        let file = parse(
            "host-view /Users /private /var/folders\nread-only .vscode\nwritable node_modules\n\
             read-only *.code-workspace\n",
        )
        .unwrap();
        assert_eq!(
            file.host_view,
            vec![
                PathBuf::from("/Users"),
                PathBuf::from("/private"),
                PathBuf::from("/var/folders"),
            ],
        );
        let (rules, text) = file.with_additions(
            &[
                (RuleWord::ReadOnly, ".husky/_".to_string()),
                (RuleWord::Immovable, "Tools".to_string()),
            ],
            &[],
        );
        assert_eq!(
            text,
            "read-only .vscode\nwritable node_modules\nread-only *.code-workspace\n\
             read-only-path .husky/_\nimmovable-path Tools\n",
        );
        let last = &rules.lines()[4];
        assert!(last.anchored);
        assert_eq!(last.word, RuleWord::Immovable);
        // Matched folded, echoed as spelled: the profile names the path the host has.
        assert_eq!(last.components, vec![b"tools".to_vec()]);
    }

    #[test]
    fn an_alias_prints_the_read_only_rests_it_carries_and_decides_below_its_path() {
        let file = parse("read-only .claude/settings.json\nread-only .claude/skills\n").unwrap();
        let components: [&[u8]; 1] = [b".claude"];
        let claude = crate::policy::rule_context_of_path(&file.rules, &components).unwrap();
        let (rules, text) = file.with_additions(
            &[(RuleWord::Immovable, "Shared/claude".to_string())],
            &[("Shared/claude".to_string(), claude)],
        );
        assert_eq!(
            text,
            "read-only .claude/settings.json\nread-only .claude/skills\nimmovable-path Shared/claude\n\
             read-only-under Shared/claude settings.json\nread-only-under Shared/claude skills\n",
        );
        let components: [&[u8]; 4] = [b"shared", b"claude", b"skills", b"new.md"];
        let below = crate::policy::rule_context_of_path(&rules, &components).unwrap();
        assert!(below.read_only(&rules));
    }

    #[test]
    fn anything_but_the_resolved_form_is_refused() {
        for text in [
            "read-only\n",
            "read-only .vscode extra\n",
            "read-only  .vscode\n",
            "read-only .VSCODE\n",
            "read-only /.vscode\n",
            "read-only .vscode/\n",
            "read-only a//b\n",
            "read-only ../x\n",
            "read-only-path .husky/_\n",
            "allow .vscode\n",
            "host-view relative\n",
            "host-view /\nhost-view /\n",
            "host-drives mnt\n",
            "host-drives /mnt /media\n",
            "host-drives /mnt\nhost-drives /mnt\n",
            "read-only .vs code\n",
            "git-write yes\n",
            "read-only-file HEAD\n",
            "repository /apps\n",
            "repository apps/../x\n",
            "repository apps//x\n",
            "repository a%2\n",
            "repository a%zz\n",
            "repository a%00\n",
            "repository caf\u{e9}\n",
        ] {
            assert!(parse(text).is_err(), "{text:?} was accepted");
        }
    }

    #[test]
    fn a_path_of_the_guard_s_is_written_without_a_separator() {
        let path = "My \u{65e5}/100%\tlib".to_string();
        let (rules, text) = parse("read-only .vscode\n")
            .unwrap()
            .with_additions(&[(RuleWord::ReadOnly, path.clone())], &[]);
        let written = "My%20%E6%97%A5/100%25%09lib";
        assert_eq!(
            text,
            format!("read-only .vscode\nread-only-path {written}\n")
        );
        assert_eq!(relative_path(written), Some(PathBuf::from(path)));
        assert_eq!(rules.lines()[1].components[1], b"100%\tlib");
    }

    #[test]
    fn a_repository_s_settings_follow_its_answer() {
        let file = parse(
            "repository apps/web\nrepository . answered\nrepository . read .git/config\n\
             repository . config .git/../x .git/config\nrepository . absent y\n\
             repository . hooks-path .git/config a%20b\n\
             repository . template /g /w/t\nrepository . leads-in /w/h\n\
             repository . command %24EDITOR a/b.sh\nrepository . link /g v/python\n\
             repository ../.. answered\nrepository ../.. hooks-path /home/u/.gitconfig .githooks\n\
             repository ../.. worktree ../w\nrepository apps/web answered\n",
        )
        .unwrap();
        let config = |directory: &str, hooks: &[(&str, &str)], worktrees: &[&str]| HostConfig {
            directory: PathBuf::from(directory),
            hooks_paths: hooks
                .iter()
                .map(|(file, value)| (file.to_string(), value.to_string()))
                .collect(),
            worktrees: worktrees.iter().map(|value| value.to_string()).collect(),
            ..HostConfig::default()
        };
        let mut root = config("", &[(".git/config", "a b")], &[]);
        root.read = vec![".git/config".to_string()];
        root.absent = vec!["y".to_string()];
        root.leads_in = vec!["/w/h".to_string()];
        root.links = vec![("/g".to_string(), "v/python".to_string())];
        root.commands = vec![("$EDITOR".to_string(), "a/b.sh".to_string())];
        root.templates = vec![("/g".to_string(), "/w/t".to_string())];
        root.configs = vec![(".git/../x".to_string(), ".git/config".to_string())];
        assert_eq!(
            file.configs,
            vec![
                root,
                config("../..", &[("/home/u/.gitconfig", ".githooks")], &["../w"]),
                config("apps/web", &[], &[]),
            ],
        );
        assert_eq!(file.repositories, vec![PathBuf::from("apps/web")]);
        for refused in [
            "repository . hooks-path .git/config x\n",
            "repository a answered\nrepository b worktree x\n",
            "repository a answered\nrepository a hooks-path x\n",
            "repository a answered\nrepository a other x\n",
            "repository ../a answered\n",
            "repository a/.. answered\n",
        ] {
            assert!(parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_git_access_and_the_repositories_are_read_and_not_echoed() {
        let file = parse(
            "git-write\nrepository apps/my%20tool\nrepository caf%C3%A9\nread-only-file head\n",
        )
        .unwrap();
        assert_eq!(file.rules.git_access(), GitAccess::Write);
        assert_eq!(
            file.repositories,
            vec![PathBuf::from("apps/my tool"), PathBuf::from("caf\u{e9}")]
        );
        let (rules, text) = file.with_additions(&[], &[]);
        assert_eq!(text, "read-only-file head\n");
        assert_eq!(rules.git_access(), GitAccess::Write);
        let default = parse("read-only-file head\n").unwrap().rules;
        assert_eq!(default.git_access(), GitAccess::ReadOnly);
    }

    #[test]
    fn without_a_host_view_line_the_guard_sees_the_host_namespace() {
        let file = parse("read-only .idea\n").unwrap();
        assert_eq!(file.host_view, vec![PathBuf::from("/")]);
        assert_eq!(file.host_drives, None);
    }

    #[test]
    fn the_host_drives_line_names_the_drives_directory_and_is_not_echoed() {
        let file = parse("host-view /mnt/c\nhost-drives /mnt\nread-only .idea\n").unwrap();
        assert_eq!(file.host_drives, Some(PathBuf::from("/mnt")));
        assert_eq!(file.with_additions(&[], &[]).1, "read-only .idea\n");
    }
}
