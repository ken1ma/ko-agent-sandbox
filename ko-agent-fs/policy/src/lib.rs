//! `ko-agent-fs` — the policy that keeps a sandbox from planting Git metadata that a later
//! host-side `git` would turn into code execution, for both backends:
//! - The FUSE backend (`ko-agent-fs/fuse/`) calls this code.
//! - The BPF backend (`ko-agent-fs/bpf/`) holds the rules of `policy` in C, `policy.bpf.c`, and
//!   applies the file rules and guarded objects from the records `bpf_records` compiles. A change of
//!   a rule here needs the same change there; `tests/bpf_equivalence.rs` compares the two.
//!
//! `doc/git-metadata.md` is the security analysis this code transcribes. `policy` decides
//! *whether* an operation is allowed, apart from the refusals its header names as `fs.rs`'s, and
//! uses only `std`; `guard` here and the FUSE backend's `fs` and `inode` are the code that decides
//! *where* it is (`ko-agent-fs/fuse/doc/architecture.md`,
//! "What stays out of the audited core").

pub mod bpf_records;
pub mod guard;
pub mod policy;
pub mod rulefile;
