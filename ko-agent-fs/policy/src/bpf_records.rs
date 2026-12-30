//! The policy's map records for the BPF cgroup-LSM backend (`ko-agent-fs/bpf/doc/architecture.md`
//! at the repository root, "The policy").
//!
//! - It compiles the resolved file rules, the alias contexts and the guarded objects into
//!   fixed-size records. The privileged controller loads them into the programs' maps without
//!   parsing text.
//! - `include/records.h` is the C form of the same layout, which the programs and the controller
//!   include. [`c_header`] generates it, `--bpf-records-header` prints it, and a test compares the
//!   committed file with it.
//!
//! One file, in native byte order since the guard and the controller run on one kernel:
//!
//! ```text
//! records_header               "KOFSBPF1", the layout stamp and the three counts
//! rule_line[rule_count]        the resolved lines in order, each naming the alias context it activates
//! alias_context[alias_count]   the context of the symlink whose end an anchored immovable-path line names
//! guarded_path[root_count]     the guarded objects by workspace-relative path, which the controller
//!                              turns into identities with its own statx
//! ```
//!
//! The layout stamp hashes the sizes, offsets and codes, so a controller built from another header
//! refuses the file before it reads a record.

use crate::guard::{GuardedKind, GuardedPath};
use crate::policy::{FileRules, RuleContext, RuleLine, RuleWord, fold};
use std::collections::HashMap;

/// Rule lines the policy holds; the rules map's size.
pub const RULE_LINES: usize = 128;
/// Components of one line; bit `k` of a partial byte says the line's first `k` matched.
pub const RULE_COMPS: usize = 7;
/// Bytes of one component with its terminating zero.
pub const COMP_BYTES: usize = 64;
/// Alias contexts the policy holds; the aliases map's size.
pub const ALIASES: usize = 16;
/// Roots the policy holds; the roots map's size.
pub const ROOTS: usize = 4096;
/// Guarded paths the guard writes: two of the root entries stay for the controller's own roots,
/// the proof fixture's and the persistent volume's.
pub const GUARDED_PATHS: usize = ROOTS - 2;
/// Bytes of a guarded path with its terminating zero.
pub const PATH_BYTES: usize = 4096;

pub const HEADER_BYTES: usize = 8 + 4 * 4;
pub const RULE_LINE_BYTES: usize = 4 + RULE_COMPS * COMP_BYTES;
pub const ALIAS_CONTEXT_BYTES: usize = RULE_LINES + 4 + 4;
pub const GUARDED_PATH_BYTES: usize = 4 + 4 + PATH_BYTES;

const MAGIC: &[u8; 8] = b"KOFSBPF1";

pub const WORD_READ_ONLY: u8 = 1;
pub const WORD_WRITABLE: u8 = 2;
pub const WORD_IMMOVABLE: u8 = 3;
pub const WORD_READ_ONLY_FILE: u8 = 4;

pub const ROOT_WORKSPACE: u32 = 1;
pub const ROOT_GITDIR: u32 = 2;
/// Written only by the controller: the persistent volume's root.
pub const ROOT_VOLUME: u32 = 3;
pub const ROOT_GUARDED_GIT: u32 = 4;
pub const ROOT_GUARDED_SANDBOX: u32 = 5;
pub const ROOT_READ_ONLY: u32 = 6;
pub const ROOT_IMMOVABLE: u32 = 7;

/// What a rule line's record holds; the components as [`FileRules`] holds them, folded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLineRecord {
    pub word: u8,
    pub anchored: bool,
    /// The alias context this line's end activates, 1-based; 0 for none.
    pub alias: u8,
    pub components: Vec<Vec<u8>>,
}

/// A [`RuleContext`] as the program keeps one: `partial[line]` bit `k` set where the line's first
/// `k` components matched, `deciding` the line or `-1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasContextRecord {
    pub partial: [u8; RULE_LINES],
    pub deciding: i32,
    pub immovable_path: bool,
}

/// A guarded object by its root kind code and workspace-relative path, empty for the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedPathRecord {
    pub kind: u32,
    pub path: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Records {
    pub rules: Vec<RuleLineRecord>,
    pub aliases: Vec<AliasContextRecord>,
    pub guarded: Vec<GuardedPathRecord>,
}

/// The stamp in a file and in a header: FNV-1a over the layout's description.
pub fn layout() -> u32 {
    let description = format!(
        "header {HEADER_BYTES} magic@0:8 layout@8 rule_count@12 alias_count@16 root_count@20; \
         rule_line {RULE_LINE_BYTES} word@0 anchored@1 ncomp@2 alias@3 comp@4:{RULE_COMPS}x{COMP_BYTES}; \
         alias_context {ALIAS_CONTEXT_BYTES} partial@0:{RULE_LINES} deciding@{RULE_LINES} \
         immovable_path@{}; guarded_path {GUARDED_PATH_BYTES} kind@0 len@4 path@8:{PATH_BYTES}; \
         bounds {RULE_LINES} {ALIASES} {ROOTS} {GUARDED_PATHS}; \
         words {WORD_READ_ONLY} {WORD_WRITABLE} {WORD_IMMOVABLE} {WORD_READ_ONLY_FILE}; \
         kinds {ROOT_WORKSPACE} {ROOT_GITDIR} {ROOT_VOLUME} {ROOT_GUARDED_GIT} {ROOT_GUARDED_SANDBOX} \
         {ROOT_READ_ONLY} {ROOT_IMMOVABLE}",
        RULE_LINES + 4,
    );
    let mut hash: u32 = 0x811c_9dc5;
    for byte in description.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// The records of the resolved `rules`, aliases included, and of the guard's `guarded` objects, or
/// why they exceed a bound the policy holds. A bare repository is recorded only as an object, so its
/// line is left out.
pub fn compile(rules: &FileRules, guarded: &[GuardedPath]) -> Result<Records, String> {
    // How many repositories have each folded path. Each takes one line away, so a hook directory whose
    // path differs only in case, on a case-sensitive filesystem, keeps one: the folded lines are equal.
    let mut bare: HashMap<Vec<Vec<u8>>, usize> = HashMap::new();
    for object in guarded {
        if object.kind == GuardedKind::BareRepository {
            let components = object.path.split(|&byte| byte == b'/').map(fold).collect();
            *bare.entry(components).or_default() += 1;
        }
    }
    let mut is_bare = |line: &RuleLine| {
        line.anchored
            && line.word == RuleWord::ReadOnly
            && bare.get_mut(&line.components).is_some_and(|count| {
                let found = *count > 0;
                *count = count.saturating_sub(1);
                found
            })
    };
    let kept: Vec<usize> = (0..rules.lines().len())
        .filter(|&index| !is_bare(&rules.lines()[index]))
        .collect();
    let lines: Vec<&RuleLine> = kept.iter().map(|&index| &rules.lines()[index]).collect();
    let aliased: Vec<(usize, &RuleContext)> = rules
        .aliases()
        .iter()
        .filter_map(|(line, context)| {
            let index = kept.binary_search(&(*line as usize)).ok()?;
            Some((index, context))
        })
        .collect();
    if lines.len() > RULE_LINES {
        // The guard's lines are the anchored ones, after the launcher's.
        let added = lines.iter().filter(|line| line.anchored).count();
        // The rule file may hold too few lines to make room for the guard's, which no edit of it
        // removes; the FUSE backend keeps its rules in memory, without this bound.
        let fuse = if added == 0 {
            ""
        } else {
            " If the rule file holds too few lines to make room, start the session under the FUSE \
             backend, which has no such bound."
        };
        return Err(format!(
            "the resolved file rules hold {} lines, and the BPF backend holds at most {RULE_LINES}. \
             {} lines come from the launcher's defaults and .ko-agent-sandbox/file/rule, and the \
             workspace policy added {added} for what Git settings and symlinks name. On the host, remove \
             lines from .ko-agent-sandbox/file/rule, or, where many repositories keep their hooks \
             under one name, end that file with `read-only <name>`, then relaunch.{fuse}",
            lines.len(),
            lines.len() - added,
        ));
    }
    let mut alias_of_line = vec![0u8; lines.len()];
    let mut aliases = Vec::new();
    for &(line, context) in &aliased {
        if aliases.len() >= ALIASES {
            let ends: Vec<String> = aliased
                .iter()
                .map(|&(line, _)| spelled(lines[line]))
                .collect();
            return Err(format!(
                "the file rules reach more than {ALIASES} places in the workspace through symlinks, and the BPF \
                 backend holds at most {ALIASES}. They lead to {}. Replace some of these symlinks \
                 with the files or directories they name, on the host, then relaunch.",
                ends.join(", "),
            ));
        }
        aliases.push(alias_record(context, lines.len())?);
        alias_of_line[line] = aliases.len() as u8;
    }
    let mut records = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        if line.components.is_empty() || line.components.len() > RULE_COMPS {
            return Err(format!(
                "the file rule line {:?} has {} components and the BPF backend holds at most \
                 {RULE_COMPS}. {}",
                spelled(line),
                line.components.len(),
                shorten(
                    line,
                    "rewrite it with fewer components",
                    "nearer the workspace root",
                ),
            ));
        }
        for component in &line.components {
            if component.is_empty() || component.len() >= COMP_BYTES || component.contains(&0) {
                return Err(format!(
                    "the file rule line {:?} has the component {:?} of {} bytes and the BPF backend \
                     holds at most {}. {}",
                    spelled(line),
                    String::from_utf8_lossy(component),
                    component.len(),
                    COMP_BYTES - 1,
                    shorten(line, "rewrite it with shorter names", "with shorter names",),
                ));
            }
        }
        records.push(RuleLineRecord {
            word: match line.word {
                RuleWord::ReadOnly => WORD_READ_ONLY,
                RuleWord::Writable => WORD_WRITABLE,
                RuleWord::Immovable => WORD_IMMOVABLE,
                RuleWord::ReadOnlyFile => WORD_READ_ONLY_FILE,
            },
            anchored: line.anchored,
            alias: alias_of_line[index],
            components: line.components.clone(),
        });
    }
    if guarded.len() > GUARDED_PATHS {
        return Err(format!(
            "the workspace holds {} guarded objects, and the BPF backend records at most \
             {GUARDED_PATHS}. They are the root, its .git and .ko-agent-sandbox entries, each \
             submodule's gitdir under .git/modules with its worktree's .git file, and each bare \
             repository with the directories above it; the FUSE backend has no such bound. On the \
             host, run `git submodule deinit` on submodules you do not work on, which removes their \
             worktrees' .git files, or add a `read-only` line for a directory that holds many bare \
             repositories to .ko-agent-sandbox/file/rule, then relaunch.",
            guarded.len(),
        ));
    }
    let guarded = guarded
        .iter()
        .map(|object| {
            if object.path.len() >= PATH_BYTES || object.path.contains(&0) {
                return Err(format!(
                    "the guarded object {:?} has a path of {} bytes and the BPF backend records at \
                     most {}. On the host, give the submodule or the directories it belongs to \
                     shorter names, then relaunch.",
                    String::from_utf8_lossy(&object.path),
                    object.path.len(),
                    PATH_BYTES - 1,
                ));
            }
            Ok(GuardedPathRecord {
                kind: match object.kind {
                    GuardedKind::Workspace => ROOT_WORKSPACE,
                    GuardedKind::GitEntry => ROOT_GUARDED_GIT,
                    GuardedKind::SandboxEntry => ROOT_GUARDED_SANDBOX,
                    GuardedKind::Gitdir | GuardedKind::BareRepository => ROOT_READ_ONLY,
                    GuardedKind::AboveBareRepository => ROOT_IMMOVABLE,
                },
                path: object.path.clone(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Records {
        rules: records,
        aliases,
        guarded,
    })
}

/// A rule line's components joined with `/`, as a refusal names the line.
fn spelled(line: &RuleLine) -> String {
    line.components
        .iter()
        .map(|component| String::from_utf8_lossy(component).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// What shortens `line`. The guard adds the anchored lines for the paths that a Git setting or a
/// symlink names, whether or not they exist, so the user points the reference elsewhere; the
/// launcher's lines come from its defaults and the workspace's rule file, where the user edits them.
fn shorten(line: &RuleLine, in_rule_file: &str, shorter_path: &str) -> String {
    if line.anchored {
        format!(
            "The workspace policy added this line for a path that a Git setting or a symlink \
             names. Point that setting or symlink at a path {shorter_path}, and move what it names \
             there if it exists, on the host, then relaunch."
        )
    } else {
        format!(
            "Remove the line from .ko-agent-sandbox/file/rule, or {in_rule_file}, on the host, then \
             relaunch."
        )
    }
}

fn alias_record(context: &RuleContext, line_count: usize) -> Result<AliasContextRecord, String> {
    // The guard computes a symlink's context over the launcher's lines, before any alias exists.
    // So no context here is itself below another alias. The program nests alias contexts at the
    // mutation instead, two at one position.
    if !context.also().is_empty() {
        return Err(
            "an alias context under another alias has no record in the BPF backend; \
             this is a defect in the workspace policy's guard, report it."
                .to_string(),
        );
    }
    let mut partial = [0u8; RULE_LINES];
    for &(line, matched) in context.partial() {
        if line as usize >= line_count || matched == 0 || matched as usize >= RULE_COMPS {
            return Err(format!(
                "an alias context names line {line} at {matched} components, outside the \
                 resolved rules; this is a defect in the workspace policy's guard, report it.",
            ));
        }
        partial[line as usize] |= 1 << matched;
    }
    Ok(AliasContextRecord {
        partial,
        deciding: context.deciding().map_or(-1, |line| line as i32),
        immovable_path: context.immovable_path(),
    })
}

impl Records {
    /// The file's bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            HEADER_BYTES
                + self.rules.len() * RULE_LINE_BYTES
                + self.aliases.len() * ALIAS_CONTEXT_BYTES
                + self.guarded.len() * GUARDED_PATH_BYTES,
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&layout().to_ne_bytes());
        for count in [self.rules.len(), self.aliases.len(), self.guarded.len()] {
            out.extend_from_slice(&(count as u32).to_ne_bytes());
        }
        for rule in &self.rules {
            out.extend_from_slice(&[
                rule.word,
                u8::from(rule.anchored),
                rule.components.len() as u8,
                rule.alias,
            ]);
            for k in 0..RULE_COMPS {
                let component = rule.components.get(k).map_or(&[][..], Vec::as_slice);
                out.extend_from_slice(component);
                out.resize(out.len() + COMP_BYTES - component.len(), 0);
            }
        }
        for alias in &self.aliases {
            out.extend_from_slice(&alias.partial);
            out.extend_from_slice(&alias.deciding.to_ne_bytes());
            out.extend_from_slice(&u32::from(alias.immovable_path).to_ne_bytes());
        }
        for object in &self.guarded {
            out.extend_from_slice(&object.kind.to_ne_bytes());
            out.extend_from_slice(&(object.path.len() as u32).to_ne_bytes());
            out.extend_from_slice(&object.path);
            out.resize(out.len() + PATH_BYTES - object.path.len(), 0);
        }
        out
    }

    /// The records of a file's bytes, or why the file is not one of this layout.
    pub fn parse(bytes: &[u8]) -> Result<Records, String> {
        let mut cursor = Cursor { bytes, at: 0 };
        if cursor.take(8)? != MAGIC {
            return Err("not a records file: the magic differs".to_string());
        }
        let stamp = cursor.u32()?;
        if stamp != layout() {
            return Err(format!(
                "a records file of layout {stamp:#010x}, where this build reads {:#010x}",
                layout(),
            ));
        }
        let (rule_count, alias_count, root_count) = (cursor.u32()?, cursor.u32()?, cursor.u32()?);
        if rule_count as usize > RULE_LINES
            || alias_count as usize > ALIASES
            || root_count as usize > GUARDED_PATHS
        {
            return Err(format!(
                "a records file of {rule_count} rules, {alias_count} aliases and {root_count} \
                 guarded paths, over the bounds {RULE_LINES}, {ALIASES} and {GUARDED_PATHS}",
            ));
        }
        let mut records = Records::default();
        for _ in 0..rule_count {
            let fixed = cursor.take(4)?;
            let (word, anchored, ncomp, alias) = (fixed[0], fixed[1], fixed[2], fixed[3]);
            let mut components = Vec::new();
            for k in 0..RULE_COMPS {
                let component = cursor.take(COMP_BYTES)?;
                if k < ncomp as usize {
                    components.push(zero_terminated(component)?);
                }
            }
            if ncomp as usize > RULE_COMPS
                || !(WORD_READ_ONLY..=WORD_READ_ONLY_FILE).contains(&word)
                || anchored > 1
            {
                return Err("a rule line record outside the layout's codes".to_string());
            }
            records.rules.push(RuleLineRecord {
                word,
                anchored: anchored == 1,
                alias,
                components,
            });
        }
        for _ in 0..alias_count {
            let mut partial = [0u8; RULE_LINES];
            partial.copy_from_slice(cursor.take(RULE_LINES)?);
            let deciding = cursor.u32()? as i32;
            let immovable_path = cursor.u32()?;
            records.aliases.push(AliasContextRecord {
                partial,
                deciding,
                immovable_path: immovable_path != 0,
            });
        }
        for _ in 0..root_count {
            let kind = cursor.u32()?;
            let len = cursor.u32()? as usize;
            let path = cursor.take(PATH_BYTES)?;
            if len >= PATH_BYTES || path[len..].iter().any(|&byte| byte != 0) {
                return Err("a guarded path record whose length and bytes disagree".to_string());
            }
            records.guarded.push(GuardedPathRecord {
                kind,
                path: path[..len].to_vec(),
            });
        }
        if cursor.at != bytes.len() {
            return Err(format!(
                "a records file of {} bytes where its counts take {}",
                bytes.len(),
                cursor.at,
            ));
        }
        Ok(records)
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8], String> {
        let end = self.at + count;
        if end > self.bytes.len() {
            return Err(format!(
                "a records file of {} bytes, cut short at {end}",
                self.bytes.len(),
            ));
        }
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

fn zero_terminated(field: &[u8]) -> Result<Vec<u8>, String> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| "a component record without its terminating zero".to_string())?;
    if field[end..].iter().any(|&byte| byte != 0) {
        return Err("a component record with bytes after its terminating zero".to_string());
    }
    Ok(field[..end].to_vec())
}

/// The C header of this layout, `include/records.h`.
pub fn c_header() -> String {
    let stamp = layout();
    format!(
        "/* Generated by `ko-agent-fs --bpf-records-header` from src/bpf_records.rs, which has the file\n\
         \x20* format; a test compares this file with the generator. The map records of the BPF cgroup-LSM\n\
         \x20* backend, as the guard writes them and the controller loads them\n\
         \x20* (ko-agent-fs/bpf/doc/architecture.md, \"The policy\"), in native byte order. The types are the\n\
         \x20* kernel's: include this after vmlinux.h in a program, after <linux/types.h> in user space. */\n\
         #ifndef KO_AGENT_FS_RECORDS_H\n\
         #define KO_AGENT_FS_RECORDS_H\n\
         \n\
         #define RECORDS_MAGIC \"KOFSBPF1\"\n\
         #define RECORDS_LAYOUT {stamp:#010x}u\n\
         \n\
         #define RULE_LINES {RULE_LINES}\n\
         #define RULE_COMPS {RULE_COMPS}      /* bit k of a partial byte: the line's first k components matched */\n\
         #define COMP_BYTES {COMP_BYTES}\n\
         #define ALIASES {ALIASES}\n\
         #define ROOTS {ROOTS}\n\
         #define GUARDED_PATHS {GUARDED_PATHS}   /* the rest of ROOTS is the controller's: fixture and volume */\n\
         #define PATH_BYTES {PATH_BYTES}\n\
         \n\
         enum rule_word {{\n\
         \tWORD_READ_ONLY = {WORD_READ_ONLY},\n\
         \tWORD_WRITABLE = {WORD_WRITABLE},\n\
         \tWORD_IMMOVABLE = {WORD_IMMOVABLE},\n\
         \tWORD_READ_ONLY_FILE = {WORD_READ_ONLY_FILE},   /* the entry itself, unless it is a directory */\n\
         }};\n\
         \n\
         enum root_kind {{\n\
         \t/* a workspace root, or the proof fixture's: the walk's position is NotGit */\n\
         \tROOT_WORKSPACE = {ROOT_WORKSPACE},\n\
         \t/* a gitdir with entries that git-write opens: the position is InGit([]). The guard records none */\n\
         \tROOT_GITDIR = {ROOT_GITDIR},\n\
         \t/* the persistent volume's root, the controller's own: only sockets are judged beneath it */\n\
         \tROOT_VOLUME = {ROOT_VOLUME},\n\
         \t/* a .git object, the root's or a submodule worktree's pointer file: any name is the gitdir entry */\n\
         \tROOT_GUARDED_GIT = {ROOT_GUARDED_GIT},\n\
         \t/* the root's .ko-agent-sandbox object: any name is the launcher's directory */\n\
         \tROOT_GUARDED_SANDBOX = {ROOT_GUARDED_SANDBOX},\n\
         \t/* a bare repository or a submodule's gitdir: the object and all below it are read-only */\n\
         \tROOT_READ_ONLY = {ROOT_READ_ONLY},\n\
         \t/* a directory above one: the object itself is immovable, and nothing below it is marked */\n\
         \tROOT_IMMOVABLE = {ROOT_IMMOVABLE},\n\
         }};\n\
         \n\
         struct records_header {{\n\
         \tchar magic[8];\n\
         \t__u32 layout;\n\
         \t__u32 rule_count;\n\
         \t__u32 alias_count;\n\
         \t__u32 root_count;\n\
         }};\n\
         \n\
         /* One resolved rule line, folded by the guard. `alias` names the alias context (1-based) the line's\n\
         \x20* end activates, for an anchored immovable-path line at the end of a symlink the guard followed; 0 is\n\
         \x20* none. */\n\
         struct rule_line {{\n\
         \t__u8 word;\n\
         \t__u8 anchored;\n\
         \t__u8 ncomp;\n\
         \t__u8 alias;\n\
         \tchar comp[RULE_COMPS][COMP_BYTES];\n\
         }};\n\
         \n\
         /* The rule context of the symlink whose end an immovable-path line names: what every entry below that\n\
         \x20* end also stands as (policy.rs, FileRules::push_alias). `deciding` is -1 for none. */\n\
         struct alias_context {{\n\
         \t__u8 partial[RULE_LINES];\n\
         \t__s32 deciding;\n\
         \t__u32 immovable_path;\n\
         }};\n\
         \n\
         /* A guarded object by workspace-relative path, empty for the root itself; the controller records\n\
         \x20* its identity with statx. */\n\
         struct guarded_path {{\n\
         \t__u32 kind;\n\
         \t__u32 len;\n\
         \tchar path[PATH_BYTES];\n\
         }};\n\
         \n\
         _Static_assert(sizeof(struct records_header) == {HEADER_BYTES}, \"records_header\");\n\
         _Static_assert(sizeof(struct rule_line) == {RULE_LINE_BYTES}, \"rule_line\");\n\
         _Static_assert(sizeof(struct alias_context) == {ALIAS_CONTEXT_BYTES}, \"alias_context\");\n\
         _Static_assert(sizeof(struct guarded_path) == {GUARDED_PATH_BYTES}, \"guarded_path\");\n\
         \n\
         #endif\n",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{RuleLine, rule_context_of_path};
    use crate::rulefile;

    fn floating(word: RuleWord, name: &str) -> RuleLine {
        RuleLine {
            word,
            components: name.split('/').map(|c| c.as_bytes().to_vec()).collect(),
            anchored: false,
        }
    }

    fn anchored(word: RuleWord, name: &str) -> RuleLine {
        RuleLine {
            anchored: true,
            ..floating(word, name)
        }
    }

    /// The rules of the policy suite (`ko-agent-fs/bpf/test/podman/policy/Policy.scala`):
    /// - an anchored line first;
    /// - then the launcher's lines, with the `.claude` lines at indices 1 to 5;
    /// - the guard's lines last, among them the end of `.claude -> shared/claude`, with `.claude`'s
    ///   context as its alias.
    fn policy_suite_rules() -> FileRules {
        let launcher = rulefile::parse(
            "read-only .claude/settings.json\nread-only .claude/settings.local.json\n\
             read-only .claude/skills\nread-only .claude/agents\nread-only .claude/commands\n\
             read-only .mcp.json\nread-only .vscode\nwritable node_modules\n\
             writable .vscode/settings.json\n",
        )
        .unwrap();
        let mut lines = vec![anchored(RuleWord::ReadOnly, "githooks")];
        lines.extend(launcher.rules.lines().iter().cloned());
        lines.push(anchored(RuleWord::Immovable, "shared"));
        let mut rules = FileRules::new(lines);
        // The context over the map's lines by their indices, as the controller computed it.
        let claude = rule_context_of_path(&rules, &[b".claude"]).unwrap();
        rules.push_alias("shared/claude", claude);
        rules
    }

    #[test]
    fn the_policy_suite_rules_compile_as_its_controller_read_them() {
        // The controller's line in the policy suite's macOS run of 2026-10-23:
        // `alias index=0 path=.claude deciding=-1 immovable_path=0 partial_lines=1:2,2:2,3:2,4:2,5:2,`
        let records = compile(&policy_suite_rules(), &[]).unwrap();
        assert_eq!(records.rules.len(), 12);
        assert_eq!(records.aliases.len(), 1);
        let alias = &records.aliases[0];
        let mut expected = [0u8; RULE_LINES];
        expected[1..=5].fill(0x2);
        assert_eq!(alias.partial, expected);
        assert_eq!((alias.deciding, alias.immovable_path), (-1, false));
        let end = &records.rules[11];
        assert_eq!(
            end,
            &RuleLineRecord {
                word: WORD_IMMOVABLE,
                anchored: true,
                alias: 1,
                components: vec![b"shared".to_vec(), b"claude".to_vec()],
            },
        );
        assert!(records.rules[..11].iter().all(|rule| rule.alias == 0));
        assert_eq!(records.rules[0].word, WORD_READ_ONLY);
        assert!(records.rules[0].anchored);
        assert_eq!(records.rules[8].word, WORD_WRITABLE);
    }

    #[test]
    fn a_bare_repository_takes_only_its_own_line_away() {
        let bare = |path: &str| GuardedPath {
            kind: GuardedKind::BareRepository,
            path: path.as_bytes().to_vec(),
        };
        // The guard's lines for `Store/`, a hook directory, and `store/`, a bare repository.
        let rules = FileRules::new(vec![
            anchored(RuleWord::ReadOnly, "store"),
            anchored(RuleWord::ReadOnly, "store"),
        ]);
        assert_eq!(compile(&rules, &[bare("store")]).unwrap().rules.len(), 1);
        let both = [bare("Store"), bare("store")];
        assert!(compile(&rules, &both).unwrap().rules.is_empty());
    }

    #[test]
    fn the_bytes_round_trip_and_hold_the_layout() {
        let guarded = vec![
            GuardedPath {
                kind: GuardedKind::Workspace,
                path: Vec::new(),
            },
            GuardedPath {
                kind: GuardedKind::GitEntry,
                path: b"sub/.git".to_vec(),
            },
        ];
        let records = compile(&policy_suite_rules(), &guarded).unwrap();
        let bytes = records.to_bytes();
        assert_eq!(
            bytes.len(),
            HEADER_BYTES + 12 * RULE_LINE_BYTES + ALIAS_CONTEXT_BYTES + 2 * GUARDED_PATH_BYTES,
        );
        assert_eq!(&bytes[..8], b"KOFSBPF1");
        assert_eq!(Records::parse(&bytes).unwrap(), records);
        assert_eq!(records.guarded[1].kind, ROOT_GUARDED_GIT);
        // The first rule line's record: word, anchored, ncomp, alias, then the component.
        let first = &bytes[HEADER_BYTES..HEADER_BYTES + 4 + 9];
        assert_eq!(first, b"\x01\x01\x01\x00githooks\x00");

        let mut other_layout = bytes.clone();
        other_layout[8] ^= 1;
        assert!(
            Records::parse(&other_layout)
                .unwrap_err()
                .contains("layout")
        );
        assert!(
            Records::parse(&bytes[..bytes.len() - 1])
                .unwrap_err()
                .contains("cut short")
        );
    }

    #[test]
    fn the_committed_header_is_the_generated_one() {
        assert_eq!(
            include_str!("../include/records.h"),
            c_header(),
            "regenerate include/records.h with `ko-agent-fs --bpf-records-header`",
        );
    }

    #[test]
    fn each_bound_refuses_with_what_to_do() {
        let lines: Vec<RuleLine> = (0..=RULE_LINES)
            .map(|i| floating(RuleWord::ReadOnly, &format!("f{i}")))
            .collect();
        let mut errors = Vec::new();
        let err = compile(&FileRules::new(lines), &[]).unwrap_err();
        assert!(
            err.contains("129 lines")
                && err.contains("129 lines come from")
                && err.contains("remove lines")
                && !err.contains("FUSE"),
            "{err}"
        );
        errors.push(err);
        // For lines the guard added, which no edit of the rule file removes, the refusal also names
        // the FUSE backend.
        let guarded: Vec<RuleLine> = (0..=RULE_LINES)
            .map(|i| anchored(RuleWord::ReadOnly, &format!("h{i}")))
            .collect();
        let err = compile(&FileRules::new(guarded), &[]).unwrap_err();
        assert!(
            err.contains("added 129 for what Git settings") && err.contains("FUSE backend"),
            "{err}"
        );

        // A line the launcher passed is edited in the rule file; a line the guard added names a
        // path on disk, which the user moves or renames instead.
        let rules = FileRules::new(vec![floating(RuleWord::ReadOnly, "a/b/c/d/e/f/g/h")]);
        let err = compile(&rules, &[]).unwrap_err();
        assert!(err.contains("8 components"), "{err}");
        assert!(
            err.contains("Remove the line from .ko-agent-sandbox/file/rule"),
            "{err}"
        );
        errors.push(err);
        let rules = FileRules::new(vec![anchored(RuleWord::ReadOnly, "a/b/c/d/e/f/g/h")]);
        let err = compile(&rules, &[]).unwrap_err();
        assert!(
            err.contains("8 components")
                && err
                    .contains("Point that setting or symlink at a path nearer the workspace root"),
            "{err}"
        );
        assert!(!err.contains(".ko-agent-sandbox/file/rule"), "{err}");
        errors.push(err);

        let rules = FileRules::new(vec![floating(RuleWord::ReadOnly, &"x".repeat(COMP_BYTES))]);
        let err = compile(&rules, &[]).unwrap_err();
        assert!(err.contains("64 bytes"), "{err}");
        assert!(err.contains("rewrite it with shorter names"), "{err}");
        errors.push(err);
        let rules = FileRules::new(vec![anchored(
            RuleWord::Immovable,
            &format!("tools/{}", "x".repeat(COMP_BYTES)),
        )]);
        let err = compile(&rules, &[]).unwrap_err();
        assert!(
            err.contains("64 bytes") && err.contains("at a path with shorter names"),
            "{err}"
        );
        errors.push(err);

        let mut rules = FileRules::new(vec![floating(RuleWord::ReadOnly, ".claude/settings.json")]);
        let claude = rule_context_of_path(&rules, &[b".claude"]).unwrap();
        for i in 0..=ALIASES {
            rules.push_alias(&format!("end{i}"), claude.clone());
        }
        let err = compile(&rules, &[]).unwrap_err();
        assert!(err.contains("more than 16 places"), "{err}");
        assert!(
            err.contains("They lead to end0, end1,") && err.contains(", end16."),
            "{err}"
        );
        errors.push(err);

        let guarded: Vec<GuardedPath> = (0..=GUARDED_PATHS)
            .map(|i| GuardedPath {
                kind: GuardedKind::Gitdir,
                path: format!(".git/modules/m{i}").into_bytes(),
            })
            .collect();
        let err = compile(&FileRules::default(), &guarded).unwrap_err();
        assert!(err.contains("4095 guarded objects"), "{err}");
        // Deleting a submodule's gitdir could lose hooks and config kept only there.
        assert!(
            err.contains("FUSE backend") && !err.contains("remove their gitdirs"),
            "{err}"
        );
        errors.push(err);

        let long = vec![GuardedPath {
            kind: GuardedKind::GitEntry,
            path: vec![b'd'; PATH_BYTES],
        }];
        let err = compile(&FileRules::default(), &long).unwrap_err();
        assert!(err.contains("4096 bytes"), "{err}");
        errors.push(err);

        for err in errors {
            assert!(err.ends_with(", then relaunch."), "{err}");
        }
    }

    #[test]
    fn an_alias_context_under_another_alias_is_refused_as_a_defect() {
        let mut rules = FileRules::new(vec![floating(RuleWord::ReadOnly, "a/b/c")]);
        let a = rule_context_of_path(&rules, &[b"a"]).unwrap();
        rules.push_alias("p", a);
        let under = rule_context_of_path(&rules, &[b"p", b"b"]).unwrap();
        assert!(!under.also().is_empty());
        rules.push_alias("q", under);
        let err = compile(&rules, &[]).unwrap_err();
        assert!(err.contains("under another alias"), "{err}");
    }
}
