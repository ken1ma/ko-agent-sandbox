//! The launch's proof (`ko-agent-fs/bpf/fixture.c`, `run`) expects of a write in `.git/` what the
//! ordered file rules and the Git setting give. No policy is attached here, so the test reads only
//! what the proof expects, never what it gets.
//!
//! Needs a C compiler, `$CC` or `cc`, and the sources beside the crate. The relocated suite of the
//! self-test image has neither (`tests/bpf_equivalence.rs`), so the test does nothing there.
#![cfg(target_os = "linux")]

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// A directory that did not exist before, removed at the test's end, also after a failure.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let name = format!(
            "ko-agent-fs-proof-{}-{}",
            std::process::id(),
            now.as_nanos()
        );
        let dir = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn succeed(command: &mut Command) {
    let output = command.output().unwrap();
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{command:?}: {err}");
}

#[test]
fn the_proof_expects_what_the_rules_give_the_index() {
    if std::env::var_os("KO_AGENT_FS_POLICY_HOST").is_some() {
        return;
    }
    let scratch = Scratch::new();
    let dir = &scratch.0;
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = dir.join("fixture");
    succeed(
        Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".to_string()))
            .arg("-I")
            .arg(crate_dir.join("include"))
            .arg("-o")
            .arg(&fixture)
            .arg(crate_dir.join("../bpf/fixture.c")),
    );
    for (case, (rules, git_write, expected)) in [
        ("read-only .vscode\n", true, "ok"),
        ("read-only .vscode\n", false, "EPERM"),
        ("read-only index\n", true, "EPERM"),
        // No `writable` line decides in a `.git`.
        ("read-only index\nwritable index\n", true, "EPERM"),
        // The line makes an entry `index` immovable, and leaves writing one that exists alone.
        ("read-only index/file\n", true, "ok"),
    ]
    .into_iter()
    .enumerate()
    {
        let rule_file = dir.join(format!("rules-{case}"));
        std::fs::write(&rule_file, rules).unwrap();
        let root = dir.join(format!("root-{case}"));
        succeed(
            Command::new(&fixture)
                .arg("make")
                .arg(&root)
                .arg(&rule_file),
        );
        assert!(root.join(".git/index").is_file());
        let mut run = Command::new(&fixture);
        run.arg("run").arg(&root).arg(&rule_file);
        if git_write {
            run.arg("--git-write");
        }
        // It reports mismatches, since no policy refuses anything.
        let ran = run.output().unwrap();
        assert_eq!(ran.status.code(), Some(1), "{run:?}");
        let printed = String::from_utf8(ran.stdout).unwrap();
        let line = printed
            .lines()
            .find(|line| line.contains(" path=.git/index "));
        let line = line.unwrap_or_else(|| panic!("no write of the index: {printed}"));
        assert!(
            line.contains(&format!("expect={expected} ")),
            "{rules}{line}"
        );
    }
}
