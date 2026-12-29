//! A development and validation program. It classifies workspace-relative paths as OPERATIONAL or
//! CONTROL with the real policy, repeating the FUSE layer's per-inode context walk from the mount
//! root.
//!
//! - It reads newline-separated paths on stdin and writes `VERDICT\tpath` per line.
//! - CONTROL is the stable output label for protected entries, which `probe/observe-git.sh`
//!   reads.
//!
//! Used to check the operational allowlist against the paths real `git` writes:
//! `probe/observe-git.sh` drives git and pipes its write-set through this. What that run settles
//! is recorded as a static corpus in `tests/corpus/mod.rs`, which needs no git at test time.

use std::io::{self, Read};
use std::os::unix::ffi::OsStringExt;

use ko_agent_fs::policy::{GitAccess, GitPathClass, classify_relative_path};

fn main() {
    // Submodule gitdir roots, as workspace-relative paths (`policy::GitContext::ModuleNamespace`).
    // `probe/observe-git.sh` discovers them and passes them here; no argument means there are none.
    let roots: Vec<Vec<u8>> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_vec())
        .collect();
    let roots: Vec<&[u8]> = roots.iter().map(Vec::as_slice).collect();

    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).expect("read stdin");

    for line in input.split(|&byte| byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let verdict = match classify_relative_path(GitAccess::Write, line, &roots) {
            GitPathClass::Operational => "OPERATIONAL",
            GitPathClass::Protected => "CONTROL",
        };
        println!("{verdict}\t{}", String::from_utf8_lossy(line));
    }
}
