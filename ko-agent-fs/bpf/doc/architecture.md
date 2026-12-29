# The BPF backend's architecture

This document explains how the BPF cgroup-LSM backend keeps the promises of
`../../../doc/bpf-lsm-cgroup.md`. It covers:

- the kernel mechanism the backend uses;
- the policy the program applies;
- the lifecycle that installs the policy and proves it at every launch;
- the launcher code that drives it.

`evidence.md` records what the suites measured. The three documents use distinct section names, so
a quoted section name without a document refers to whichever of the three holds it.

The code:

- `../../../src/main/scala/KoAgentBpf.scala`, the launcher's side ("The launcher's side"), and
  `../../../src/main/scala/BpfSelfTest.scala`, `--self-test`'s run of the policy suite's corpus;
- this directory: the policy program `../policy.bpf.c`, the controller, the read-back and the proof
  fixture, with the classifier's host build under `../test/host/`;
- the guard, which compiles the policy's records (`../../policy/src/bpf_records.rs`).


## The mechanism

The source read is Linux 7.2.5 (`linux-7.2.tar.xz` with `patch-7.2.5.xz` from
https://cdn.kernel.org/pub/linux/kernel/v7.x/). On macOS, the one-hook and every-hook suites ran on
Fedora's build of it, `7.2.5-200.fc44.aarch64`, and the other suites on `7.2.7-200.fc44`
(`evidence.md`). The WSL kernel is Microsoft's `6.18.58.1`, on which every suite ran except
the every-hook suite, which ran on Microsoft's `6.18.54.1`. Of both, only the source for the item on
sleepable programs below was read.

- The kernel has 10 slots for cgroup LSM hooks (`include/linux/bpf-cgroup-defs.h`,
  `CGROUP_LSM_NUM`).
  - `kernel/bpf/cgroup.c`, `bpf_cgroup_atype_find`, gives one slot per distinct hook, counted
    across every cgroup that attaches it. An eleventh hook gets `-E2BIG`, which
    `__cgroup_bpf_attach` turns into the `EINVAL` that the attach returns (measured, "One hook on
    macOS").
  - So ten hooks serve any number of sandboxes.
  - Everything under the podman machine's kernel shares the slots. Neither the controller nor the
    launcher counts the free ones first: where other programs hold too many, an attach fails and
    ends the launch. `controller query` prints the hooks in use.
- A program's nonzero return grants (`cgroup.c`, `bpf_prog_run_array_cg`).
  - Zero becomes `-EPERM` on a hook that returns only an errno (`cgroup_bpf_hook_returns_errno`),
    as all eight hooks do.
  - A program on a void hook must return 1 (`kernel/bpf/verifier.c`, `return_retval_range`).
  - The `lsm/` convention of returning a negative errno does not apply.
- Every descendant cgroup runs the program: `cgroup.c`, `cgroup_bpf_link_attach`, adds
  `BPF_F_ALLOW_MULTI` to every link attach (`compute_effective_progs`).
  - A descendant may attach programs of its own, but that needs the `bpf` syscall privileges the
    sandbox lacks.
  - Inside a session `CapEff` is zero, `/sys/fs/cgroup` is mounted read-only, and the cgroup
    namespace's root is the container's cgroup, so no task can move itself out.
- Filesystem hooks run the programs of the calling task's cgroup (`cgroup.c`,
  `__cgroup_bpf_run_lsm_current`). The host's writes arrive through the hypervisor's share, not
  from a task of the podman machine's kernel, so no program ever judges them.
  - The first attach of a hook installs one shim on that hook for the whole kernel
    (`kernel/bpf/trampoline.c`, `bpf_trampoline_link_cgroup_shim`). From then on every task of the
    kernel pays one effective-array lookup per call of that hook, and only tasks under an attached
    cgroup run a program.
- An LSM program's arguments are trusted pointers unless its hook is in `bpf_lsm.c`'s
  `untrusted_lsm_hooks` (`kernel/bpf/btf.c`, `prog_args_trusted`). That list holds none of the
  hooks below. So a program can use a `struct dentry` or `struct file` argument as such, and walks
  up `dentry->d_parent` are CO-RE reads.
- Linux 7.2.5 and Microsoft's 6.18.58.1 refuse a sleepable `BPF_LSM_CGROUP` program at load
  (`verifier.c`, `can_be_sleepable`).
  - The check is the fix of CVE-2026-74338, commit `5b038319be44` in 7.2-rc1; the CVE record lists
    7.1.5, 6.18.57, 6.12.114, 6.6.160 and 6.1.191 as the stable releases carrying it.
  - Microsoft's 6.18.54.1, from before 6.18.57, lacks that check: it admits every sleepable LSM
    program by its hook alone, and runs it under the shim's `rcu_read_lock` (`trampoline.c`). WSL
    3.0.3.0 runs that kernel ("One hook on WSL podman").
  - The design needs no sleepable program, and the controller never sets `BPF_F_SLEEPABLE`.
    `fs/bpf_fs_kfuncs.c` tags `bpf_path_d_path` without `KF_SLEEPABLE`, and the policy below does
    not call it.
- The hooks below are outside every `#ifdef` of `include/linux/lsm_hook_defs.h`, so they need no
  `CONFIG_SECURITY_PATH`. The BTF of 7.2.5 and of WSL's 6.18.54.1 lists them ("Inventory").

### The hooks

Eight hooks take eight of the ten slots `CGROUP_LSM_NUM` gives. `unix-socket`, a value of
`--workspace` ("Launches"), adds `file_receive` as a ninth (below). Whatever the backing
filesystem, the hooks control, at the VFS layer:

- every write;
- the names of everything except directories.

The name hooks are the `inode_*` hooks, not the `path_*` hooks the syscalls call first. The reason
is overlayfs, which a session can mount where "Mounts" allows it: it changes its upper layer only
through the `inode_*` hooks ("Inventory", row 20, the overlayfs upper layer). So each hook also
judges overlayfs's changes of its kind.

Slots 9 and 10 stay free for the routes `../../../doc/TODO.md` plans as values of `--workspace`
("Attribute routes as `--workspace` values, spending the free hook slots").

| slot | hook            | decides                                                   | rows      |
| ---- | --------------- | --------------------------------------------------------- | --------- |
| 1    | `inode_create`  | a new file's name and parent: `creat`, `O_CREAT`, `mknod` | 1         |
| 2    | `inode_mknod`   | a new FIFO's, socket's or device's name and parent; a     | 2         |
|      |                 | FIFO or a socket by type                                  |           |
| 3    | `inode_symlink` | a new symlink's name, parent and target syntax            | 4         |
| 4    | `inode_link`    | the source object and the new name                        | 5         |
| 5    | `inode_rename`  | both names and parents, each way for `RENAME_EXCHANGE`    | 6, 7      |
| 6    | `inode_unlink`  | removal of a protected entry                              | 8         |
| 7    | `file_open`     | an open for writing of a protected object; any open of a  | 10–13, 19 |
|      |                 | FIFO by type                                              |           |
| 8    | `inode_setattr` | `chmod`, `chown`, times, `truncate`, `O_TRUNC`; a FIFO's  | 11, 14    |
|      |                 | times by type                                             |           |
| 9    | `file_receive`  | a writable share file, or a FIFO of the share in any      | —         |
|      |                 | mode, arriving by IPC; under `unix-socket` only           |           |

`inode_create` judges a `mknod` of a regular file; the other types reach `inode_mknod`
(`fs/namei.c`, `filename_mknodat`).

`inode_symlink` judges the target as the FUSE backend does (`fs.rs`, `target_has_portable_syntax`,
`allow_symlink_target`):

- An absolute target, or one that climbs above the workspace root, is refused on its syntax.
- With rules, each path the target passes through, resolved lexically from the link's directory,
  is refused when:
  - its last component has the NTFS short-name form;
  - it enters a gitdir from the workspace;
  - it is in a writable region the link is not in.
- The program reads the target from the hook's kernel copy, with bounds: a target of 1023 bytes or
  more, or of more than 64 components, is denied.

### Attributes, flags and ioctls

No hook in a taken slot covers rows 15–18 of "Inventory": extended attributes, ACLs, file flags and
filesystem ioctls. The FUSE backend refuses each of them in the whole workspace, since it does not
implement the operation ("Inventory", FUSE column `none`; for xattrs,
`../../fuse/doc/verification-log.md`, "Extended attributes"). The routes, with the hooks that would
cover them:

- xattrs, row 15: `inode_setxattr` and `inode_removexattr`. Both podman machines' shares store
  `user.` xattrs: through a plain bind `setxattr` succeeds (`evidence.md`, "Every hook on macOS",
  "Every hook on WSL podman").
- POSIX ACLs, row 16: `inode_set_acl` and `inode_remove_acl`.
  - `fs/xattr.c`, `do_setxattr` and `removexattr`, route the `system.posix_acl_*` names to
    `do_set_acl` and `vfs_remove_acl` before `vfs_setxattr`'s `security_inode_setxattr`, so the
    xattr hooks never see an ACL.
  - `fs/posix_acl.c`, `vfs_set_acl`, calls `security_inode_set_acl`, and
    `posix_acl_update_mode` rewrites `i_mode`: a `chmod` that `inode_setattr` never sees.
  - A FUSE superblock, virtiofs included, has `SB_POSIXACL` (`fs/fuse/inode.c`, `fuse_fill_super`),
    and `fuse_set_acl` forwards the ACL to the server as an xattr. So whether the macOS share stores
    one depends on its server. ext4, xfs and btrfs store both routes (`fs/{ext4,btrfs}/acl.c`,
    `fs/xfs/xfs_acl.c`).
- File flags, the inode flags `chattr` sets, row 17: `inode_file_setattr`. `file_setattr`,
  `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR` change the flags and `fsxattr` fields of a file the
  caller owns, through a read-only descriptor, which `file_open` admits.
- Filesystem ioctls, row 18: `file_ioctl` and `file_ioctl_compat`. The commands examined take a
  read-only descriptor, and set a file's generation, set an empty directory's encryption policy,
  or make a file permanently read-only.

`inode_permission` would not cover them in one slot. It sees none of these:

- an ACL change, whose `may_write_xattr` checks only the immutable and append flags and the id
  mapping (`fs/xattr.c`);
- a `security.` or `system.` xattr, for which `xattr_permission` returns before any permission
  check;
- a flag change, which `vfs_fileattr_set` admits by ownership (`fs/file_attr.c`,
  `inode_owner_or_capable`).

What refuses them instead:

- Under `NESTING=none`, a seccomp rule added to the launcher's profile ("Mounts"). It takes no slot.
  It refuses:
  - the `setxattr` and `removexattr` syscall families, `setxattrat` and `removexattrat`
    included;
  - `file_setattr`.
- In the first version the rule does not refuse `ioctl` by its command argument, by the user's
  decision of 2026-10-26 (`../../../doc/TODO.md`, "Attribute routes as `--workspace` values,
  spending the free hook slots", says what reopens it). The reason is the rule's size:
  - libseccomp refuses some commands of a syscall, and allows the rest, only when the allowed
    commands are spelled out. An unconditional rule for a syscall clears the argument rules
    before it (`src/db.c`, `db_rule_add`, v2.6.0: "the new filter has no chains so we need to
    clear the existing chains"), and the podman default's `ioctl` allow is such a rule.
  - A rule holds one comparison per argument (`db_col_rule_add`, `-EINVAL` for a second). So the
    allowed commands are the binary prefixes of the low 32 bits holding no refused command, one
    `SCMP_CMP_MASKED_EQ` rule each.
  - For the 19 commands of rows 17 and 18 that makes 255 rules beside the 19 refusals, in a filter
    the kernel bounds at 4,096 instructions (`BPF_MAXINSNS`).
- On the podman machines the shares close rows 17 and 18 instead. virtiofs and 9p answer
  `FS_IOC_SETFLAGS`, `FS_IOC_FSSETXATTR` and the row 18 commands with `ENOTTY`, after `file_ioctl`,
  which the backend does not attach ("Every hook on macOS", "Every hook on WSL podman", `share`).
  The 64-bit register's high bits are ignored, since the kernel reads `cmd` as `unsigned int`.
- Native Linux ("Native Linux"), whose filesystems implement these commands, needs `file_ioctl`
  and `file_ioctl_compat` as hooks, or the `--workspace` value `../../../doc/TODO.md` plans for
  them.
- Under `NESTING=same-uid`, a later version, the rule cannot refuse a family the nested podman
  needs ("Every hook on macOS", nested podman), and the free slots can hold two of its hooks.
  Which routes stay open on such sessions is a user decision. `../../../doc/TODO.md`, "The BPF
  backend's later versions", lists each route's consequence.

What the seccomp rule covers, and what it misses:

- Every xattr, ACL and flag change a process requests enters through those syscalls, or through
  io_uring's `IORING_OP_SETXATTR` and `IORING_OP_FSETXATTR`, and the profile answers the io_uring
  syscalls with `ENOSYS` (`SeccompProfile.IoUringSyscalls`; "Inventory", row 22).
- Row 18 is a list of commands, not a syscall family, and the rule refuses none of them (above).
  The shares' answers close the row on the podman machines, and a kernel or share change reopens it
  ("Environment evidence").
- The rule refuses those calls everywhere in the container, under `~` as well.
  - It answers `ENOTSUP` to the xattr syscalls, so that `cp -a` drops attributes silently, as
    through the FUSE backend.
  - It refuses no ioctl command. The shares answer those with `ENOTTY`, as FUSE answers them for
    the FUSE backend (`fs/fuse/ioctl.c`).
- overlayfs's own writes to its upper layer reach `inode_setxattr` without those syscalls
  (row 20). Where "Mounts" refuses the overlay mount, none is made. Elsewhere neither a hook nor the
  rule covers those writes; the decision on them is pending, for the later version that allows the
  mount (`../../../doc/TODO.md`, "The BPF backend's later versions").
  - overlayfs sets its `user.overlay.*` names on existing directories of the upper layer,
    protected ones included: `uuid` on the upper root at its first mount, and `impure` on a
    parent (`fs/overlayfs/util.c`, `ovl_init_uuid_xattr`, `ovl_set_impure`).
  - A `trusted.overlay.*` name needs `CAP_SYS_ADMIN` in the initial user namespace
    (`fs/xattr.c`, `xattr_permission`).

Hooks that the policy does not need, each with the reason:

- `path_mknod`, `path_symlink`, `path_link`, `path_rename`, `path_unlink`: each syscall of rows
  1, 2 and 4–8 also calls the `inode_*` hook of its row, and overlayfs's changes to its upper layer
  call only the `inode_*` hook (row 20).
- `inode_mkdir`, `inode_rmdir`, `path_mkdir`, `path_rmdir`: directories are not judged
  ("Directories").
- `path_truncate`, `file_truncate`, `path_chmod`, `path_chown`: `fs/open.c` routes `do_truncate`,
  `chmod_common` and `chown_common` through `notify_change`, whose one security call is
  `security_inode_setattr`.
- `mmap_file`, `file_mprotect`: a shared writable mapping needs a descriptor opened for writing
  (`mm/mmap.c`, `FMODE_WRITE`), which `file_open` refuses.
- `file_permission`: judges descriptors that predate the policy or were passed in. The policy is
  attached before the container's first process ("What the backend must hold"), so none
  predates it, and the launcher passes no host descriptor into the container: it never uses
  `--preserve-fds`. A descriptor another container passes is `file_receive`'s case.
- `file_receive`: judges a descriptor arriving by `SCM_RIGHTS` or `pidfd_getfd`. Both go through
  `receive_fd` (`fs/file.c`), which the seccomp notifier's add-descriptor ioctl and io_uring's
  fixed-file install also call.
  - The hook's coverage rests on io_uring staying refused.
    - A transfer into another ring's fixed-file table by `IORING_OP_MSG_RING` was reported to skip
      the hook (a report to the io_uring list of 2026-05-21, not verified here on either kernel).
    - The launcher's profile answers `io_uring_setup`, `io_uring_enter` and `io_uring_register`
      with `ENOSYS` by a rule of its own, so that a podman default allowing them does not pass
      through (`SeccompProfile.IoUringSyscalls`). The launcher suite measures `io_uring_setup`
      under the installed profile.
    - A session under another profile reopens this hook.
  - `pidfd_getfd` needs a pid visible in the session's pid namespace, which holds only the
    container's processes.
  - A descriptor is judged where it is used, so the receiver's policy over the share is what
    counts:
    - an `openat` through a received directory descriptor runs the receiver's hooks;
    - the sender's hooks see nothing, since an `O_PATH` open returns before `security_file_open`
      (`fs/open.c`, `do_dentry_open`) and no hook is on the send;
    - the receiver's `write` to a descriptor already open for writing calls only `file_permission`,
      which is not attached.
  - The sandboxes that can exchange descriptors are those that can reach the same socket's inode:
    - each launch has its own podman network and pid namespace;
    - a pathname socket is found by its inode (`net/unix/af_unix.c`, `unix_find_bsd`,
      `unix_find_socket_byinode`) through any mount of its superblock, a read-only mount
      included. The permission check there (`include/linux/fs.h`, `path_permission`;
      `fs/namei.c`, `sb_permission`) refuses a regular file, a directory or a symlink on a
      read-only superblock, and reads no mount flag. So a socket bound in the workspace is
      reached through a direct bind of the tree, and not through a FUSE mount of it;
    - the launcher binds no socket into the container (`AgentSandboxLauncher`, the
      `podman create` arguments);
    - the clipboard and run-on-host relays communicate through FIFOs, which `podman exec` processes
      in the cgroup create;
    - what two containers have in common is a volume, the raw tree, which a live session binds
      writable and a `--workspace=read-only` session read-only (`AgentSandboxLauncher`,
      `workspaceVolume`), and a linked worktree's main gitdir, bound read-only into its container.
  - By default the session opens no channel to another container, and the hook is not attached.
    The policy refuses a socket inode on a superblock of the root's type, beneath a recorded root
    and beneath the persistent volume's root, by `inode_mknod`, `inode_rename` and `inode_link`
    ("The policy").
    - Nothing else that could carry a descriptor reaches another container: an abstract socket
      stays in the launch's own network namespace, a socket pair stays in the processes holding
      it, and no socket is bound before the policy, which precedes the container's first
      process.
    - A socket the host binds under the workspace is a listener in the host's kernel, which a
      lookup in the podman machine does not find. On a native Linux host the lookup would find it,
      a question for that version ("Native Linux").
    - Sockets under `/tmp` and the rest of `~`, each container's own, stay allowed.
    - "Environment evidence" measures what binds where. The one program with a socket on shared
      storage is Codex's app-server daemon, under `~/.codex`, and `codex exec` works without it
      ("Environment evidence").
  - `unix-socket` lifts that refusal and attaches `file_receive` as a ninth hook. The hook runs on
    the receiver's cgroup, since its argument is a file (`kernel/bpf/bpf_lsm.c`,
    `bpf_lsm_find_cgroup_shim`).
    - It judges a file whose mount belongs to another mount namespace (`fs/mount.h`,
      `real_mount`, `mnt_ns`; the task's namespace is in `nsproxy`), or to none. A mount belongs
      to none when the sender's container ended before the receiver read the message, and its
      namespace was torn down with it (`fs/namespace.c`, `umount_tree` clears `mnt_ns`). Among such
      files:
      - a directory is refused, whatever it names;
      - a non-directory on a superblock of the root's type passes only beneath a recorded root
        and, when it has `FMODE_WRITE`, only where the receiver's `file_open` would admit opening
        it for writing. The sender's `file_open` may have admitted it, since two sessions of one
        workspace run under the rule files of their own launches ("The policy", the maps);
      - a non-directory on a superblock of the volume's type passes only beneath the recorded
        volume root, so a file of another workspace's volume does not arrive;
      - a non-directory of any other type passes: it reaches no share and starts no lookup.
    - Under `NESTING=none`, another mount namespace is another container:
      - the profile refuses a user namespace, and `CLONE_NEWNS` needs `CAP_SYS_ADMIN`, which a
        zero `CapEff` lacks ("Environment evidence");
      - `podman exec` joins the container's namespaces;
      - the mounts inside the container, `/tmp`, the volumes and the bind, are its namespace's
        own.
    - Some files pass whatever namespace they come from:
      - a pipe, a socket or an anonymous inode sits on a kernel-internal mount of no namespace
        (`fs/namespace.c`, `kern_mount`, `MNT_NS_INTERNAL`), and passes, reaching no filesystem;
      - a file of the runtime's own namespaces passes. These are four:
        - one whose root is the receiver's own root directory. That root is the host's root for the
          runtime's processes, including the container's init before it pivots into the container's
          root. For every session process it is the container's root, which only the session's own
          namespace has (`fs/namespace.c`, `pivot_root`);
        - one whose root is the host's root directory, the controller's `/`, which the controller
          records by identity (`../backend.h`, `host_root`);
        - the one the controller runs in, known by the inode number of its own
          `/proc/self/ns/mnt`;
        - an anonymous one, which `open_tree` with `OPEN_TREE_CLONE` makes (`fs/namespace.c`,
          `is_anon_ns`). It is known by its flag on 7.2, and on 6.18 by the one inode number,
          0xEFFFFFF7, that every anonymous namespace has. Measured: `crun` 1.28 passes the volume as
          such a clone whose root is the volume directory ("Policy on WSL podman").
      - The session has neither of the last two under the profile, and the runtime passes the
        container's mount sources into it as it starts. Measured: a directory descriptor of the
        volume's mountpoint, refused as a directory, ended `crun`'s start ("Policy on macOS"). On
        WSL the same descriptor came from a namespace that was neither the controller's nor pid 1's,
        which are the same there, so the runtime's namespaces cannot be known by number ("Policy on
        WSL podman").
      - No session can use that exception. Only a process holding one of those namespaces can send a
        descriptor of it, and those are the runtime's own processes. They pass the descriptors to
        the container's init before it execs the first process, and leave none open across that exec
        (the policy suite's row on the first process's descriptors). The session has no socket to
        them: the sockets a session can reach are its own and, under the option, those of other
        sessions in the volume. So what processes of one container pass each other still passes.
    - A directory descriptor from another namespace is refused whatever it names, since a lookup
      through it reaches past it:
      - the lookup starts at the descriptor's own path and mount (`fs/namei.c`, `path_init`);
      - it descends into the mounts beneath, found by parent mount and dentry whatever the
        caller's namespace (`fs/namespace.c`, `__lookup_mnt`);
      - it ascends by `..` past the receiver's root and the sender's bind (`follow_dotdot`,
        `choose_mountpoint`).
      - So a descriptor of the sender's container root reaches its writable workspace bind. One
        of `/repo/sub`, passed to a sandbox of `/repo/sub` by a sandbox of `/repo`, reaches
        `/repo`. There no hook judges `mkdirat` or `unlinkat` with `AT_REMOVEDIR`
        ("Directories"), and under a profile without the seccomp rules a descriptor opened read-only
        accepts `fsetxattr` and `ioctl` ("Attributes, flags and ioctls").
    - A non-directory descriptor starts no lookup (`path_init` answers `ENOTDIR` to a name
      through one), and reopening it by an empty name is a `file_open`.
    - `scm_detach_fds` (`net/core/scm.c`) installs a message's descriptors in order and stops at
      the refusal. The earlier ones arrive, the later ones are dropped, and the message has
      `MSG_CTRUNC` set, with no error from `recvmsg`.
    - Under the option, a socket inode still cannot enter a gitdir directly: not by
      `inode_mknod`, not by `inode_rename` of one bound elsewhere (each way for an exchange), and
      not by `inode_link`. Each hook judges the inode it holds (`S_ISSOCK` of `old_dentry` for
      the last two).
      - Why: a worktree session under the FUSE backend reaches the main worktree's gitdir bind
        with no policy, and the FUSE backend admits a socket under `objects`, since it judges only
        the name and the destination (`fs.rs`, `allow_create`).
      - A symlink gives no further access: `connect` follows it (`unix_find_bsd`, `LOOKUP_FOLLOW`)
        in the connecting container's own mount namespace, where a session under the FUSE backend
        has no raw host inode but the gitdir bind's and the volumes'.
      - The rule costs nothing. Git binds one socket in a gitdir, `fsmonitor--daemon.ipc` at its
        root (`compat/fsmonitor/fsm-ipc-unix.c`, `fsmonitor_ipc__get_path`), a name outside the
        root's allowlist (`policy.rs`, `OPERATIONAL_FILES`) that the FUSE backend refuses already.
      - The hooks see only the moved inode: a directory holding a bound socket, renamed into
        `objects`, takes the socket with it. The launch refusal below is what protects the pairing
        of a main worktree and a linked worktree under the FUSE backend; this rule only narrows the
        direct routes.
    - A second sandbox of the workspace under this backend judges its use of the descriptor by the
      same policy. A sandbox of another workspace allows nothing on the share outside its own
      roots ("The policy"), and receives no writable file of it, so a descriptor into this
      workspace gives it nothing. The policy suite measures both ("Suites", policy).
  - A `--workspace=read-only` session shares the raw tree and the volume with a live one. Its `ro`
    mount judges only what it opens by path: an `openat` through a received directory descriptor
    resolves on the sender's writable mount. Without a policy of its own, the session could open
    the live session's `.git/config` for writing, judged by nothing.
    - So it runs under a policy that records no workspace root ("The policy"), and that is why its
      launch runs the controller as a live launch does.
    - The FUSE backend admits what a passed descriptor widens, since the live session's mount judged
      the open. Here nothing arrives by default, and under the option `file_receive` refuses the
      writable file.
    - Where the probe fails, no session of the host has a policy, and the mode keeps only the raw
      `ro` bind ("Native Linux").
    - The policy suite measures it.
  - The launcher refuses a launch whose backend or option differs from that of a live session it
    shares a raw mount with, and names that session. The reason: a session under the FUSE backend
    has no policy over the share, and a session without the option has no `file_receive`.
    - The raw mounts are the volume, the workspace tree and a linked worktree's main gitdir
      (`SandboxWorkspace.linkedGitdirBind`). Sessions share them in several ways:
      - a linked worktree may mount its main worktree's own volume
        (`LauncherState.mainWorktreeVolume`);
      - `--persistent-volume` names one for any workspace, and two sessions of one workspace may
        name two;
      - a workspace root above or below another's binds the same directories;
      - the gitdir bind lies under the main worktree's root, so a worktree session under the other
        backend or setting is refused beside the main worktree's session, whatever its volume.
    - Each sandbox container carries labels naming its backend, its option, its volume and, for
      each raw mount, the host path and the `(device, inode)` identity that `stat` in the podman
      machine gave before the container was created (`KoAgentBpf.identScript`). A path alone
      goes stale: a host rename leaves a live session's mount on the renamed directory (the
      one-hook suite's identity test), while a new launch spells the new name.
    - The launcher lists every sandbox container by the name pattern each of its versions has used
      (`sandboxRunContainer`; `podman ps --all --filter name=`,
      https://docs.podman.io/en/latest/markdown/podman-ps.1.html), and reads the labels.
      - It compares the volumes for equality, and the raw mounts by identity for equality.
      - For ancestry it first re-reads each live session's recorded paths in the podman machine,
        and refuses beside one whose path no longer names its recorded identity. Then it compares
        the paths.
    - A listing that fails refuses the launch, as does a failed `stat` of a path that the launch
      mounts or that a session under another backend or option recorded.
    - A live container without the labels, from a launcher that predates them, refuses a launch
      under `bpf`: that launcher ran the FUSE backend. A launch under `fuse` runs beside it.
    - The refusal names the first such session, not each one.
    - The launcher holds one launch lock per podman machine (`FileHelper.withFileLock`, like the
      per-workspace `.lock` under the TLS state directory) from the listing until its container
      exists. So of two racing launches, one sees the other's container.
    - A host rename inside that window is the one case the comparison does not see. It is the host's
      own act, which the trust model leaves to the host ("What the backend must hold"), as the FUSE
      backend leaves it the renames and coherency races it admits ("What is gained and what is
      lost").

### Mounts

Under `NESTING=none`, the launcher's seccomp profile refuses creating a user namespace and every
mount syscall (`../../../SECURITY.md`, "No containers inside the sandbox by default";
`SeccompProfile.scala`).

- It rules out row 20's overlay mount, whose `user.overlay.*` writes no attached hook covers, and
  row 21's bind of the workspace at a second path: without a user namespace the session holds no
  capability to mount with.
- Neither `NESTING=same-uid`, where a nested podman creates user namespaces and mounts, nor
  `NESTING=user-namespace` runs under the profile: both keep podman's default. A later version of
  this backend serves both (`../../../doc/TODO.md`, "The BPF backend's later versions"). There the
  hooks judge rows 20 and 21 ("The policy"), and that item has the pending decision on overlayfs's
  `user.overlay.*` names.


## The policy

The program classifies by object and position, never by a path string:

- The sandbox's policy names its workspace root as `(superblock, inode)`, with the root's
  filesystem type name. The controller records it from its own `statx` of the bind source in the
  podman machine. A `--workspace=read-only` session's policy records the type and the volume's
  root, and no workspace, gitdir or fixture root.
  - The program walks `d_parent` up from the target dentry, with a bound, folding each name as
    `policy.rs` folds (`../../policy/doc/git-metadata.md`, "The name rule"). It stops when it meets
    a recorded workspace or volume root, or the filesystem root.
  - A recorded gitdir root, bare repository or guarded object met on the way is marked, and the walk
    goes on, so that the file rules and a symlink target's depth keep the workspace's ancestry above
    it. Such an object is the walk's root only when the walk reached the filesystem root with no
    workspace root above it. A walk that reaches the bound denies whatever it marked.
  - An object on a superblock of another type, such as `~`, the volumes and the container's own
    filesystems, is outside before any walk, and allowed.
  - On a superblock of the root's type, a mutation is allowed only beneath a recorded root. A walk
    that meets none denies, and so does one that reaches the bound, which stays above the deepest
    path the every-hook suite measures.
  - Every workspace a podman machine serves is on its one share type, which the one-hook suite's
    `findmnt` row records (on Windows the launcher accepts only `/mnt/<drive>` paths,
    `SandboxWorkspace`). So another workspace's object is of the root's type.
  - On that type, the session may write nothing outside the recorded roots. The container's other
    host binds of that type are read-only: a linked worktree's main gitdir
    (`SandboxWorkspace.linkedGitdirBind`); on Windows, the `.git` pointer file the launch writes
    for it (`SandboxWorkspace.GitdirBind`); and the run's own files, such as the proxy's CA and the
    trust stores. The rest is volumes and the container's own filesystems.
    What the rule denies:
    - another workspace's directory, reached through a descriptor a sandbox passed ("The hooks",
      `file_receive`);
    - the whole share, for a read-only session;
    - the same type's unrecorded superblocks. A submount the podman machine's kernel mounts
      mid-session ("Mounts" below) is one and is in no table, while a FUSE mount the session makes
      is of type `fuse`, not `virtiofs`. Each share is one superblock (`fs/fuse/virtio_fs.c`,
      `virtio_fs_test_super`), so a second share bound into a disposable container is the policy
      suite's stand-in for a submount made after attach.
  - The identity is encoded the same way on both sides:
    - the program reads the inode's `i_ino` and its superblock's `s_dev`, a `dev_t` the kernel lays
      out as `MKDEV` does (`include/linux/kdev_t.h`, `MINORBITS` 20);
    - the controller records `statx`'s `stx_ino` and `MKDEV` of its `stx_dev_major` and
      `stx_dev_minor`, which `fs/stat.c` (`cp_statx`, `generic_fillattr`) fills from the same two
      fields. A plain `stat`'s `st_dev` has `new_encode_dev`'s other layout;
    - FUSE fills the inode's number and the attribute from the server's one number
      (`fs/fuse/inode.c`, `fuse_squash_ino`, the identity on a 64-bit kernel; `fs/fuse/dir.c`,
      `fuse_fillattr`).
    - The one-hook suite found the two readings of one object equal on both kernels ("One hook on
      macOS", "One hook on WSL podman", identity).
- No socket inode comes to be on a superblock of the root's type, beneath a recorded root, or
  beneath the persistent volume's root. The volume's root is recorded as `(superblock, inode)` like
  a workspace root, since the volume shares its superblock with `~` ("Environment evidence").
  - `inode_mknod` refuses the creation. `inode_rename`, each way for an exchange, and `inode_link`
    refuse a source whose inode is a socket. A walk from the new name's parent that meets the
    volume's root, or the bound, denies.
  - The three hooks see only the moved inode, so moving a directory that holds a bound socket would
    move the socket with it. The mount layout stops that, and the lifecycle suite tests it: a socket
    is bound under `~`, the volume and the share are other mounts, and `rename` across mounts
    answers `EXDEV` before any hook (`fs/namei.c`, `filename_renameat2`). Beneath the volume no
    socket comes to be in the first place.
  - The launcher's anonymous volume over each sbt build's `project/target`
    (`SbtBuildVolumes`) is a mount of its own as well, so a rename out of it answers `EXDEV` by
    the same rule.
  - A version that binds another mount into the container reopens this.
  - `unix-socket` lifts the rule, and keeps a socket out of a gitdir by the same three hooks ("The
    hooks", `file_receive`, has the channel each closes).
  - Beneath the volume's root, a socket under `unix-socket` is judged by the workspace's rules and
    gitdir states, as anywhere else: one at a `read-only` line's name, or in a gitdir there, is
    refused. No host program reads the volume, so this protects nothing there; it is kept as the
    stricter reading, by the user's decision of 2026-11-09.
- On every platform, no FIFO comes to be on a superblock of the root's type beneath a recorded
  root, none there is opened, and none has its times changed:
  - `inode_mknod` refuses the creation by type;
  - `file_open` refuses any open of one by the inode's type, for reading as for writing, before the
    hook's early exit for reads;
  - `inode_setattr` refuses a time change on one, by type and by `ATTR_ATIME` or `ATTR_MTIME` in the
    attribute's `ia_valid` (`include/linux/fs.h`), so that `chmod` and `chown` of one stay as they
    are, as in the FUSE backend.
  - Why: the user's decision of 2026-10-25, chosen over documenting the hazard and waiting for
    libkrun. On the macOS podman machine, a FIFO's times reaching libkrun's passthrough `setattr`
    block the share's one worker thread, and with it every session on the machine
    (`../../../doc/upstream-issues.md`, "Setting a FIFO's times blocks the macOS virtio-fs server";
    `../../../doc/TODO.md`, "A FIFO in the workspace hangs the podman machine").
  - Why three hooks: the hypothesis recorded with the decision is that a write through a FIFO makes
    the podman machine's kernel flush the FIFO's times to the share itself (`fs/pipe.c`,
    `pipe_write`, `file_update_time`; `fs/fuse/file.c`, `fuse_write_inode`, `fuse_flush_times`). It
    is not traced, and the kernel's source contradicts it (the same section of `doc/TODO.md`). Such
    a flush would bypass `security_inode_setattr`, which `fs/attr.c` calls only from
    `notify_change`. So the time rule covers `touch` but not use. The open rule covers use, also of
    a FIFO the host made: every open except `O_PATH` passes `security_file_open` before the file's
    own open (`fs/open.c`, `do_dentry_open`), and an `O_PATH` open opens no pipe.
  - Under `unix-socket`, `file_receive` also refuses a FIFO of the share's type by inode type,
    whatever its mode. A container on the podman machine outside any policy can open one and pass
    the descriptor, and by the same hypothesis a write through it would flush the times.
  - A `--workspace=read-only` session needs none of these. Its bind is read-only.
    - That still lets a FIFO be opened for writing, since `do_dentry_open` does not take the mount's
      write access for a special file (`fs/open.c`).
    - But a write or a read through it changes no time on the share. `file_update_time` and
      `touch_atime` take that write access first and skip the update where the mount refuses it
      (`fs/inode.c`, `mnt_get_write_access_file`), and FUSE flushes only `mtime` and `ctime`
      (`fs/fuse/dir.c`, `fuse_flush_times`).
  - What stays open: the host's own use of a FIFO it made, and a container outside any policy using
    one. No session's hook sees either.
  - The FUSE backend, whose daemon would receive the flush as a `SETATTR` request, refuses that
    request instead (`fs.rs`, `setattr`), since the kernel opens a FIFO on a FUSE mount without
    asking the daemon.
  - The program enforces the four rules (`policy.bpf.c`, `R_FIFO`). The open and time rules are
    corpus cases of `exercise.c`'s `fifo` group, over a FIFO the host made. The receipt rule is a
    row of the policy suite over the same FIFO. All of these are skipped where the share refuses to
    make one, as both podman machines' shares do. The creation rule is a case of the corpus's
    `ordinary` group. The measured sections of the policy to benchmark suites measure the program
    with these rules.
- A string from `bpf_path_d_path` is not an identity. Where "Mounts" allows them, unprivileged user
  namespaces work inside a session, so a task can bind the workspace at a second path in a mount
  namespace of its own.
- Inside the root, the walk's names give the position the FUSE backend's classifier uses: a `.git`
  component, the entries under it, `modules/<name>` and `worktrees/<name>`, `.ko-agent-sandbox`,
  and a file-rule line. The sandbox's policy also names the proof fixture's root as a second root
  ("Lifecycle"), judged by the same rules.
  - The line set is the launcher's resolved rules, the same text the FUSE backend receives. Before
    attach, the unprivileged guard (`ko-agent-fs --resolve --bpf-records`, `bpf_records.rs`) folds
    the lines and compiles them into fixed-size map records, in the layout of the C header it
    generates (`../../policy/include/records.h`). The controller loads those records and parses no
    text from the workspace.
  - The records are bounded, and the guard refuses a launch that exceeds a bound of the first three:
    - 128 lines of at most 7 components of 63 bytes;
    - 4094 guarded objects: the workspace root, its `.git` and `.ko-agent-sandbox`, each submodule's
      gitdir and `.git` pointer file, and each bare repository with the directories above it. The
      program looks up each inode of a walk in the hash map of these objects (`roots`);
    - 16 alias contexts. An alias context is the context of a symlink whose end an anchored
      `immovable-path` line names; every entry below the end has it too (`RuleContext::also`);
    - at most 2 alias contexts live at one position; a third denies the mutation.
  - The program keeps the alias contexts as the FUSE backend does: activated at the line's end,
    advanced with each name below it, and dropped once they can decide nothing.
- Without `git-write` among the session's flags, everything in a gitdir is protected. With it, the
  gitdir allowlist (`../../policy/doc/git-metadata.md`, "The classifier") is the policy here too.
  - The FUSE backend finds a nested gitdir's root by the `HEAD` it holds, a lookup a program cannot
    make. So the controller records the roots under `modules/` at launch.
  - A namespace without a recorded root stays wholly protected, the FUSE backend's own strict
    default. The sandbox cannot add a root, since the `.git` pointer its worktree needs is refused.
  - A denylist of the executable state (`config*`, `hooks`, `commondir`, `gitdir`, `objects/info`,
    the rebase, sequencer and `rr-cache` state) would be smaller, but would fail open on a future
    git file that executes. The allowlist loads within the verifier's budget on both kernels
    ("Suites", policy).
- A bare repository that the guard found is recorded by its identity, not by a rule line, since a
  line holds at most 7 components. Everything at or below it is read-only. The directories above it
  are recorded too, and none can be renamed: the FUSE backend and the profile for host commands know
  the repository by its path.
- "Directories" adds three rules to the classifier: no new `HEAD` in a `.git`, the file rules
  matching names in a `.git`, and a `.ko-agent-sandbox` protected in git state too. The socket rules
  are above and in "The hooks", `file_receive`.
- A second name of a guarded entry, such as a hard link to a `.git` pointer file or an NTFS short
  name, is the same object. The FUSE backend recognizes it by comparing every ordinary entry with
  its guarded siblings on each lookup (`fs.rs`, `policy_name`), a lookup a program cannot make. Here
  two rules replace that:
  - The controller records the identity of these, each resolved below the workspace's descriptor,
    so that a symlink or a mount on the way refuses the launch (`../backend.h`, `add_guarded_root`):
    - the workspace root's `.git` and `.ko-agent-sandbox`;
    - every gitdir the guard finds under `.git/modules`;
    - each submodule worktree's `.git` pointer file, which the guard finds through that gitdir's
      `core.worktree` (`guard.rs`, `collect_guarded`). A gitdir whose config names no such file
      records none, and that pointer file is then guarded only by its name.

    So any name of those objects is judged as the object: a walk meeting a `.git` object's
    identity is at the gitdir entry, and one meeting the `.ko-agent-sandbox` object's is in the
    launcher's directory, at whatever depth and name.
  - On Windows, a mutation whose ancestry holds a component of NTFS's generated short-name form
    (a tilde and digits within the 8.3 lengths, with letters of either case) is denied whatever the
    component is. This covers a `.git` the host creates mid-session. The cost: a session cannot
    write through a name of that form, which no project is known to use. On a real NTFS volume a
    write through `VSCODE~1` is refused ("Policy on WSL podman", short name).
  - What neither rule covers is a residual, recorded here beside
    `../../policy/doc/git-metadata.md`'s for host-made hard links to protected inodes: a hard link
    the host makes to a guarded file whose identity the launch did not record, such as `.git/config`
    or the `.git` pointer file of a nested repository that is not a submodule. The walk sees it as
    ordinary data, and a rewrite of the pointer through it is a change that the property forbids.
    - The session cannot make such a link, since `inode_link` refuses a guarded source.
    - The FUSE backend catches only a link beside its target, by comparing siblings.
    - The launch's search finds each nested repository (`RepositorySearch.scala`), so recording the
      identity of its `.git` pointer file or `config` would cover the launch-time half. No launch
      does. Nothing a program can do covers the mid-session half.
    - The residual narrows the property, and trusting the host does not restore it. A host program
      that hard-links such a file for its own reasons, a backup or `cp -al`, gives the session a
      write path to the pointer that the host did not intend. So the statement of the property
      excludes a host-made second name the policy cannot recognize.
    - The user, 2026-10-22, on recording the submodule pointer files and accepting the rest: "Add
      the third option as recommended one, as you recommend."
    - Refusing every write through a file with `i_nlink > 1` was not among the options. pnpm
      installs by hard-linking from a store on the installation's filesystem, which in a session
      is the workspace's (https://pnpm.io/faq, "Does pnpm work across multiple drives or
      filesystems?"), so hard-linked files in a workspace are ordinary.
- A mount inside the workspace, say a filesystem the host mounted at `<workspace>/vendor`, has
  dentries whose `d_parent` chain ends at that filesystem's root, never at the workspace root. So a
  walk by dentry alone would allow everything in it. A bind mount of a directory of the workspace's
  own filesystem has dentries whose chain passes the bind's source, not its mountpoint. The FUSE
  backend crosses such mounts and classifies their contents (`fs.rs`, `open_ino`, no
  `RESOLVE_NO_XDEV`). Here:
  - The first version refuses the launch when the podman machine shows a mount under the bind
    source, and names the mount.
    - The session makes none ("Mounts"). The launcher binds no host directory under the workspace
      (`SandboxWorkspace.linkedGitdirBind` refuses a target inside the workspace mount or holding
      it). A mount the host adds mid-session does not propagate into the container under podman's
      default `rprivate`. What remains is the share.
    - The launcher's one file there, a linked worktree's `.git` pointer on Windows
      (`SandboxWorkspace.GitdirBind`), lies in this run's files. Its bind is read-only, and a walk
      from it meets no recorded root.
    - The launcher mounts an anonymous volume over each sbt build's `project/target`
      (`SbtBuildVolumes`). The volume is on a superblock of another type than the share's, so the
      policy allows every write beneath it, as beneath `~`, and none of those writes reaches the
      host.
    - The every-hook suite measures whether the macOS and Windows virtiofs servers present a
      host-side mount as one tree or as a nested superblock, both for one present at launch and for
      one the host makes after attach. The macOS server presents an attached disk image as a
      superblock of its own, and the WSL share presents a second mount point as a symlink. A write
      beneath either is denied ("Every hook on macOS", "Every hook on WSL podman", host-side mount).
    - So the launch is refused for a mount the podman machine shows, and the mutations beneath a
      nested superblock are denied. Only virtiofs auto-mounts a directory its server flags with
      `FUSE_ATTR_SUBMOUNT` (`fs/fuse/virtio_fs.c`, `auto_submounts`), as a new superblock of the
      parent's type at the podman machine's next lookup (`fs/fuse/dir.c`, `fuse_dentry_automount`,
      `fs_context_for_submount`); a 9p share never does. Apple does not document whether its server
      flags one; neither rule depends on the answer.
  - Native Linux's version ("Native Linux"), where the host's own `git` reads a tree with the
    user's binds and tmpfs mounts under it, records those mounts instead.
    - The bind is recursive, so the sandbox sees them: `--mount type=bind` binds recursively by
      default, while `--volume` does not and needs `rbind`
      (https://docs.podman.io/en/latest/markdown/podman-run.1.html).
    - The controller lists the mounts under the bind source at launch, and records each mount's
      root as `(superblock, inode)`, as it records the workspace root, with the classification
      context of its mountpoint. The walk stops at the first recorded root it meets and resumes
      from that context.
    - A superblock alone would not do: it does not tell a bind of a subdirectory from the
      filesystem's root, and it does not see a bind from the workspace's own filesystem at all.
    - No hook follows a mount: a superblock and its dentries are the same objects through every
      mount of them. So a bind the session makes in a mount namespace of its own, of the workspace
      or of a nested filesystem, at any other path, gets the same answer, and the host's `git`
      never sees that namespace.
    - A mount root that is the same as, an ancestor of, or a descendant of another recorded root,
      or of the workspace root, refuses the launch, since its dentries would have two positions.
      Two binds of one source directory, and a bind of a workspace directory at a second workspace
      position, are that case. A bind from outside the workspace at one position is recorded like a
      nested filesystem.
- Each sandbox has its own programs and maps. Each launch has a program set of its own, loaded for
  it or taken preloaded, with that sandbox's maps. So a program refers to its own sandbox's records
  and no other's, which is what the read-back in "Lifecycle" compares.
  - The maps are written before attach and never after. A rule change is a relaunch, as with the
    FUSE backend, so no record changes under a running program.
  - The controller freezes the four record maps once filled (`BPF_MAP_FREEZE`). The kernel then
    refuses every write to them from user space for their lifetime (`kernel/bpf/syscall.c`,
    `map_get_sys_perms`). This stops a stray write by a tool the podman machine's root runs; it does
    not stop root, who can detach the programs.
  - The slots are per hook, not per program (`bpf_cgroup_atype_find` keys them by
    `attach_btf_id`), so per-sandbox programs take no extra slot. Their cost is the verifier's time
    per program set, paid ahead of the launch ("Lifecycle", the preloaded set).
- The walk keeps its state across its loops per CPU and per slot. The kernel runs a cgroup's
  programs under `rcu_read_lock` and `migrate_disable` with no recursion count
  (`kernel/bpf/cgroup.c`, `bpf_prog_run_array_cg`), so under full preemption a second task on the
  CPU enters the program over the first's state.
  - Each call on an object of the share's type takes the lowest free of four slots, by an atomic
    OR on a per-CPU word, and releases it at its decision. So does a call that makes, links or moves
    a socket on any type, and a `file_receive` of a descriptor from another mount namespace. A fifth
    such task at once is denied and counted (`reentry`). Any other call on another type, such as one
    on the runtime's or the container's own files, takes no slot and passes.
  - Task-local storage would allocate the 28 KB of state inside the hook.
  - The macOS kernel runs `full (lazy)` preemption, a mode a boot parameter can change since the
    kernel is `PREEMPT_DYNAMIC` (`dynamic_preempt_schedule` in its kallsyms). The WSL kernel runs
    `none` ("Policy on macOS", "Policy on WSL podman", preemption).
- An error in the walk, a name too long for the bound, or a missing map entry denies.


## Lifecycle

The programs enforce; the controller only loads them.

- The controller is an ordinary process, run on the machine whose kernel enforces. It makes the
  `bpf` syscalls, which need `CAP_BPF` with `CAP_PERFMON`, or `CAP_SYS_ADMIN`.
- In a podman machine the launcher runs it for the launch through `podman machine ssh`, under the
  machine's `sudo`. On native Linux, a later version runs it directly under the host's `sudo` (the
  sudoers drop-in "Native Linux" names). The run that attaches exits once the links are pinned.
  - A pin is a file in the BPF filesystem (`bpffs`, mounted at `/sys/fs/bpf`) that keeps a BPF
    program, map or link alive with no process holding it. Deleting the file releases the object
    (`BPF_OBJ_PIN` in the kernel's `include/uapi/linux/bpf.h`).
- The session never has those privileges, and the controller reads no file of the workspace. Its
  input is the launcher's fixed-size records, made by the unprivileged guard ("The policy"), and the
  identities of the paths they name, which it opens with `O_PATH`. Its output is links and maps.

`--build` installs the BPF object and the controller into the podman machine, as it installs the
FUSE backend. The controller then runs through `sudo -n` at every launch, since each attaches to a
new cgroup and only a privileged caller can attach.

The verifier checks a sandbox's nine programs within 0.5s on the macOS podman machine and 1.3s on
the WSL one ("Lifecycle on macOS", "Lifecycle on WSL podman"). A launch waits for that only when no
preloaded set is ready at its attach:

- The controller keeps one preloaded set per podman machine: loaded and pinned with empty maps, and
  attached to nothing.
- A launch takes it by renaming its pin directory to the session's name, then fills and attaches it
  (step 2). The controller then prepares the next preloaded set in the background.
- A boot leaves no preloaded set. The reconcile at the launcher's start prepares one in the
  background (step 7), seconds before the launch's attach. On both podman machines, the launcher
  suite's launches that found none took the set their own reconcile prepared.
- No boot-time unit prepares one. By the user's decision of 2026-10-28, a wait of at most one load
  per boot costs less than a system unit in the podman machine's configuration, installed only with
  the user's consent.
- A restart or recreate attaches the programs the launch pinned (step 5).
- A preloaded set is used once and dies with the boot, as every pin does. It fails the read-back's
  tag check when `--build` installed another object since, as a stale pin does. The launcher suite
  measured the fill through the pinned programs' map ids.
- The preloaded set is the user's decision of 2026-10-25. The alternative was one program set per
  podman machine, verified once per boot, whose hooks would find the session's records in inner maps
  of a map-of-maps keyed by the attach cgroup, found through the task's cgroup ancestry.
  - That would give up the per-sandbox programs that "The policy" relies on, the rule that no record
    changes under a running program, and the read-back as proof that a cgroup's programs read that
    cgroup's records.
  - The preloaded set costs one idle program set per podman machine, and a background preparation. A
    set took 1.5 MiB of kernel memory when `roots` could hold 64 entries ("Launcher on macOS",
    "Launcher on WSL podman", the kernel's memory). With 4096 it is not measured.

The pins outlive the controller, and a pin in `bpffs` does not survive a podman machine restart. For
each session:

1. Create the attach cgroup before any container process exists, and keep it alive.
   - Under the systemd manager it is a transient slice held by a unit in the podman machine, under
     which `podman create --cgroup-parent=<slice>` places the container.
   - Under the cgroupfs manager, which podman reports on a WSL podman machine that podman older than
     6.2.0 created ("Environment evidence"), it is a directory the launcher makes under the user's
     delegated subtree. Podman takes it as an absolute `--cgroup-parent`, and it stays until removed
     ("One hook on WSL podman").
   - A link whose cgroup is removed is detached without an error (`cgroup.c`,
     `bpf_cgroup_link_release`, "auto-detached by dying cgroup"). So what removes the slice decides
     whether the hold unit is needed:
     - systemd left the empty slice and the link in place for the 60s the one-hook suite watched,
       after the hold unit and a container below had stopped;
     - after a stop of the slice unit had returned, the slice was gone at the first check and the
       link detached ("One hook on macOS", "One hook on WSL podman");
     - whether systemd ever removes the empty slice by itself is unmeasured beyond those 60s. So
       the hold unit stays until a longer watch says otherwise, and teardown stops the slice unit.
   - Rejected: the container's own cgroup, a scope under systemd and a directory under cgroupfs,
     attached between `podman init`, which performs every step short of starting the container
     (https://docs.podman.io/en/latest/markdown/podman-init.1.html), and `podman start`.
     - It works: on both podman machines the cgroup exists after `podman init` and holds only the
       runtime's process, and a policy attached there refuses the started command ("One hook on
       macOS", "One hook on WSL podman").
     - It fails "What the backend must hold": the `createContainer` hooks run in the container's
       namespaces during create, before any attach there is possible (OCI runtime spec,
       `config.md`, "CreateContainer Hooks").
   - The spec leaves open in which cgroup a `createContainer` hook runs: a hook may expect the
     mounts and nothing about cgroups (the same section, and
     https://github.com/opencontainers/runtime-spec/issues/1039). crun, 1.30 on macOS and 1.28 and
     1.31 on WSL, runs the hook inside the container's own cgroup below the attach cgroup, where
     the policy refused its write ("One hook on macOS", "One hook on WSL podman"). A crun that ran a
     hook outside would reopen this step.
2. Take the preloaded set, or load the sandbox's programs and maps when none is ready. Fill the
   records and freeze their maps ("The policy"). Attach every program by link, pin the links and
   the programs where the session cannot reach them, and read them back.
   - A pinned link holds its program, and the program its maps (`kernel/bpf/syscall.c`,
     `bpf_link_free`), so the maps need no pin. The programs are pinned for step 5 and for the
     preloaded set, so that a restart, a recreate or a launch attaches them without the verifier
     checking them again.
   - The controller attaches only below the invoking user's slice, in the podman machine as on
     native Linux ("Native Linux"). It refuses any other cgroup before the attach.
3. Prove the enforcement without trusting step 2's report. The proof has two parts, both before any
   container process runs.
   - A read-back by a separate program, with the controller's privileges. The two share
     `../backend.h` and `../loader.h`. `expect_policy` in the first derives the expected records for
     both, so the read-back cannot find a defect in that function.
     - It checks each hook of the session's set: the eight of "The hooks", the ninth under
       `unix-socket`, and those a later `--workspace` value adds.
     - `BPF_PROG_QUERY` on the attach cgroup with `BPF_LSM_CGROUP` lists the attached programs by
       id, as the kernel's own test does (`prog_tests/lsm_cgroup.c`, `query_prog_cnt`). A query of
       this type needs the attach-flags buffer beside the id buffer (`__cgroup_bpf_query`,
       `EINVAL` without it).
     - One query lists the programs of every hook together (`kernel/bpf/cgroup.c`,
       `__cgroup_bpf_query`, `CGROUP_LSM_START` to `CGROUP_LSM_END`).
     - For each program, `BPF_OBJ_GET_INFO_BY_FD` gives its `attach_btf_id`, tag and `map_ids`
       (`kernel/bpf/syscall.c`, `bpf_prog_get_info_by_fd`). Then:
       - the ids must name each hook of the set once, and nothing else;
       - the tag must equal the installed object's;
       - the maps, opened by id (`BPF_MAP_GET_FD_BY_ID`, which needs `CAP_SYS_ADMIN`), must be the
         program's eight and the string literals' one, each of the eight with its type, key size
         and entry count (`../backend.h`, `policy_maps`);
       - the four record maps must also have their value sizes, and hold the records the guard
         produced and the identities the read-back reads for itself;
       - the four record maps must be frozen, which the descriptor's fdinfo shows (`frozen:`,
         `bpf_map_show_fdinfo`) and `bpf_map_info` does not;
       - the string literals' read-only map must hold the installed object's bytes, since the tag
         covers only instructions, and a build that differs only in data keeps every tag.
     - The tag alone proves nothing about the maps: the kernel zeroes map references before
       computing it (`kernel/bpf/core.c`, `bpf_prog_calc_tag`).
   - A fixture the kernel judges, under the launcher's state root on the podman machine's share, so
     a missing hook costs nothing in the workspace.
     - It must be on the share: an object on a superblock of another type is allowed before any
       walk ("The policy"), so a fixture there would fail every expected refusal. The controller
       records the fixture root's filesystem type as it records the workspace root's, and refuses
       the launch when the two differ.
     - `fixture make` writes a tree laid out as a workspace: a `.git` holding `config` and a hook, a
       `.ko-agent-sandbox`, and one entry per line of the guard's records. The sandbox's policy
       records that tree's root as a second root.
     - The launch writes the tree once. It lays the entries out again, keeping the root's identity,
       only after a failed proof, when the rules, the guard's records or the backend's source
       changed, or when the tree or its stamp `laid` is missing. A passed proof changes nothing
       in the tree but the writable entries' content, and each entry costs a round trip of the
       share.
     - The launcher places a process of its own in the attach cgroup, and runs one refused
       operation per hook of that set against the fixture: `creat`, `symlink`, `link` and `rename`
       to a guarded name; a `mkfifo` at an ordinary name, which the FIFO rule refuses by type; an
       `unlink` of a guarded entry; an open for writing and a `chmod` of a guarded file; a `bind`
       of a socket in the fixture or, with `unix-socket`, in its `.git`; and one operation per hook
       a decision adds. Then it makes one write per rule-line entry, or a rename for an
       `immovable-path` line; one write to each of two ordinary entries; and one to
       `.ko-agent-sandbox/file/rule`.
     - Each write's expected answer is derived from the whole ordered rule set, as the FUSE backend
       decides it (`../../../doc/file-rules.md`, "The rule file"): refused under a `read-only`
       line, allowed under a `writable` line such as the defaults' `writable node_modules`, and the
       later line's answer where lines overlap. The lifecycle suite's rules hold an overlapping pair
       on purpose. Every answer must be the expected one, except that a share may refuse the
       `mkfifo` itself: its `EACCES` or `EOPNOTSUPP` is counted and passes (`../fixture.c`,
       `record`).
   - A difference in either part ends the launch.
   - Together the parts catch a controller that attached nothing, attached a subset, attached
     another build, loaded the wrong records, or whose program uses another map. They do not catch
     a defect the program shares with the fixture's expectations; the policy suite's corpus is for
     that, and `--self-test` runs it on the user's kernel (`BpfSelfTest.scala`).
   - The read-back runs at every launch. The fixture runs on the first launch after a boot, after
     `--build`, after a change of the rules, of the guard's records or of the settings that choose
     the hooks, and after a failed proof (`KoAgentBpf.launchScript`).
     - Why: the fixture costs 389 to 464ms on WSL in the lifecycle suite's fixture and 316 to
       416ms in the launcher suite's ("Lifecycle on WSL podman", "Launcher on WSL podman"). The
       user, 2026-10-26: 0.4s on Windows matters.
     - The marker `proved`, beside the fixture's tree, holds the passed proof's installed tags and
       install id, rules, records, hook settings and boot id. `--build` writes a new install id.
     - The launch script removes the marker before the attach, skips the fixture while every value
       matches, and writes the marker once the fixture passed or was skipped. A failure at any step
       between, the read-back's included, leaves no marker.
     - A podman machine whose boot id cannot be read runs the fixture at every launch.
     - A skipped fixture leaves uncaught a defect that none of those values signals, such as a
       controller bug that depends on the session's cgroup or on whether the launch took the
       preloaded set. The read-back still proves the attached set, the tags, the records and the
       frozen maps.
4. Create and start the container. Its scope, or its directory under cgroupfs, is below the proven
   cgroup.
   - `podman init` makes the container first, and the start waits for the podman machine to confirm
     the placement. A watcher, which the script of steps 1 to 3 leaves behind, reads the cgroup of
     the process `State.Pid` names and reports it in the run's directory, on the share
     (`KoAgentBpf.PlacementWatcher`; `KoAgentBpf.placementFile` says what removes the report). The
     launch ends unstarted when that cgroup does not lie below the attach cgroup, or cannot be read
     (`KoAgentBpf.placementVerdict`).
   - Why: the proof runs the launcher's own fixture in the attach cgroup, not the container. So the
     placement would otherwise rest on the runtime honouring `--cgroup-parent`, as "Environment
     evidence" measured; a runtime that placed the container elsewhere would leave it without a
     policy, unreported.
   - Not from `podman inspect`: `State.CgroupPath` is empty until the container runs (podman
     6.1.4, `libpod/container.go`, `cGroupPath`), and `HostConfig.CgroupParent` is the request,
     not the placement. Podman itself reads `/proc/<State.Pid>/cgroup`, and sets `State.Pid` at
     create (`libpod/oci_conmon_common.go`, `createOCIContainer`), as the OCI runtime spec requires
     a pid in the `created` state (`runtime.md`, "State").
   - Measured on 2026-10-27: after `init` the status reads `initialized`, and `State.Pid` names
     `crun`, whose `/proc/<pid>/cgroup` names `<parent>/libpod-<id>.scope/container` on macOS and,
     on 2026-11-29, on WSL under the systemd manager, and `<parent>/libpod-<id>` on WSL under the
     cgroupfs manager. Read over `podman machine ssh` it took 0.25s on macOS and 1.0s on WSL, and a
     launch makes no other round trip to the podman machine between create and start. Through the
     watcher, with `init` run right after the create, the start waited 57ms on macOS and 55ms on
     WSL.
   - A pid reused after the container's process ended reads another process's cgroup. That cgroup
     is below the attach cgroup only if that process were there, where nothing but the container
     runs. So reuse can only refuse the launch, and the pid needs no start-time check.
   - The start runs only after the launcher's own `init` succeeded (`KoAgentBpf.confirmPlacement`).
     The check covers the instance that `init` made.
     - `podman start` makes another instance when that one ended before it (podman 6.1.4,
       `prepareToStart`, `init` from `Exited`, `reinit` from `Stopped`). Only an act in the podman
       machine in that window causes this, while no session process exists yet.
     - That the same runtime then places it as it placed the first is the measured behaviour, not a
       guarantee. The window is left open, since a check before `start` would leave one of its
       own.
   - The check does not cover the `createContainer` hooks, which run during `init`, before it.
     Their placement rests on the hook rows of "One hook on macOS" and "One hook on WSL podman", and
     on the rerun rule of "Environment evidence".
5. A restart or recreate repeats steps 1–4. Step 2 attaches the pinned programs to the new cgroup
   by link and loads nothing, when step 3's read-back of the pinned programs finds the installed
   object's tag and the records the guard produces for this launch.
   - A pinned program of another tag or over other records, as after `--build` or a rule change, is
     unpinned, and the step loads and verifies fresh ones as at launch.
   - Step 3 then proves the attached set as at launch.
   - The launcher restarts and recreates no container: each launch creates one of a new name, and a
     `podman restart` ends the session (`SandboxLifecycle.ReaperScript`). The lifecycle suite takes
     this step, through `controller attach-pinned` and `readback check-pins`.
   - A stop of the container does not detach. `podman exec` joins the container's cgroup and needs
     nothing.
   - Only the launcher's steps 1–4 start a container with a writable workspace. The launcher
     creates it with `--restart=no`, so that `podman-restart.service`, which starts containers under
     `always` or `unless-stopped` when the podman machine boots, never starts one whose pins the
     restart lost. A start by a unit or by hand outside the launcher is outside the supported
     lifecycle.
6. On teardown, once podman answers that the container is gone, unpin the sandbox's links and
   programs, which detaches the links and frees the programs and maps, then remove the cgroup. A
   container still there, or a podman that cannot answer, keeps the pins, the cgroup and the record
   (`KoAgentBpf.teardownScript`).
   - Once the container is gone, the teardown deletes the record even when the unpinning or the
     cgroup's removal failed. The reconcile below finds sessions by their records, so it does not
     retry the failed step, and what that step left stays (`../../../doc/TODO.md`, "Smaller faults
     that a check of the documents found").
7. Reconcile at every launch under `bpf` whose capability probe passes ("The launcher's side"),
   under the launch lock per podman machine ("The hooks", `file_receive`). Match the recorded
   sessions, each with its attach cgroup, with podman's containers.
   - The preloaded set's pin directory is kept while its tags are the installed object's, and
     unpinned otherwise.
   - A directory named for a session that the lock holder is not launching, and that no container
     names, is from a launch that died after taking the preloaded set. The reconcile removes it as
     an orphan.
   - A pin and its cgroup are removed only when all of these hold:
     - no container, a stopped or initialized one included, names the cgroup;
     - no launch or restart holds the lock;
     - the cgroup's `cgroup.events` reads `populated 0`, which counts the descendants' tasks, as
       `cgroup.procs` does not (`Documentation/admin-guide/cgroup-v2.rst`, "Core Interface
       Files").

     Under systemd the hold unit is stopped first, once the cgroup has no container, so that it
     does not count.
   - A stopped container keeps its pins (step 5), so an empty cgroup alone is no orphan.
   - Under cgroupfs the controller removes the cgroup before the pins: an `rmdir` that fails with
     `EBUSY` means that a task entered the cgroup since the check, and that cgroup keeps its pins. A
     session whose cgroup is gone with its pins in place, as a reconcile killed between the two
     removals leaves, is removed with its pins once every link reads detached (`cgroup_id` 0, which
     the kernel sets at the cgroup's removal); a link still attached prevents the removal.
   - A record whose session has no container, no attach cgroup and no pins, as a podman machine
     restart leaves a live session, is dropped by the launcher's reconcile script without running
     the controller (`KoAgentBpf.reconcileScript`).
   - A listing or a label that cannot be read leaves every pin in place. The launch then prints that
     the reconcile did not finish, without naming the sessions.
   - A refused session keeps its pins and cgroup, and each later reconcile reports the session
     again. No reset removes them; a podman machine restart clears both, and the next reconcile then
     drops the record as above.
   - The reconcile removes only cgroups below the user's slice and pins below the controller's own
     directory, each by the identity the launcher recorded. It refuses a symlink, another
     filesystem or a path outside those roots, since a cleanup guard elsewhere has admitted `.` and
     volume roots as safe to remove (https://github.com/kubearmor/KubeArmor/issues/2822).

What a failure before step 4 leaves, and why the policy cannot lapse during a session:
`../../../doc/bpf-lsm-cgroup.md`, "Launches".


## The launcher's side

At every launch under `bpf`, a capability probe (`KoAgentBpf.checksScript`,
`KoAgentBpf.requirementFailures`) checks:

- `sudo` without a password;
- `bpffs` and `securityfs` mounted, which the launcher mounts where the podman machine does not
  ("Environment evidence", Windows);
- `bpf` in the active LSM list;
- cgroup v2, and the user's systemd manager running;
- the share's type among the measured ones;
- the backend and `ko-agent-fs` installed from this launcher's build, with the tags recorded under
  the running kernel.

The probe starts no container. The placement of the session's container below the attach cgroup is
checked after `podman init` ("Lifecycle", 4). On Windows, a `podman create` that fails over a cgroup
gets a note naming the WSL setting (`KoAgentBpf.createFailureNote`).

What a failed probe leaves: `../../../doc/bpf-lsm-cgroup.md`, "Launches".

How the steps of "Lifecycle" map onto the code:

- `--build` builds the backend's sources in the podman machine, against its kernel, where the
  probe's kernel checks and the kernel's BTF pass. Otherwise it names what is missing and builds
  nothing (`KoAgentBpf.buildFailures`). `--build --no-bpf` leaves the backend out instead, for a
  podman machine that launches only under `fuse`.
  - The backend's build and install run after the rest. If they fail on a kernel those checks
    cannot tell apart, the build completes the rest and then fails.
  - It installs the binaries beside the FUSE backend's daemon under
    `~/.local/share/ko-agent-sandbox/bpf/`, records the tags and prepares the preloaded set.
- A launch runs the probe beside `podman info` and its image and rule checks, without the launch
  lock. Once the probe passes, the launch runs the reconcile under the launch lock, beside its
  networks, files, proxy and start prompt (`reconcileScript`, the controller's `reconcile`;
  "Lifecycle", 7). Notes of a reconcile that ends after the prompt appears go to the next launch
  (`../../../doc/design.md`, "What may move across the start prompt").
- `startSandbox` holds the launch lock from the backend's steps 1 to 3 through the listing of the
  live sessions, the comparison (`refusalBeside`) and `podman create`.
  - Steps 1 to 3 are `launchScript`: the guard's records, the fixture, the attach cgroup, the
    controller's `attach`, then `readback verify` and the proof. `attach` takes the preloaded set
    that `readback check-preloaded` passed (`--preloaded`), or loads a set.
  - The create's `--cgroup-parent`, `--restart=no` and labels (`labelArguments`) come from those
    steps.
- A read-only launch runs the same steps with `--no-root` and no records.
- The session's teardown (`teardownScript`) takes the place of the FUSE backend's reap in the
  reaper.
- `--self-test` attaches the policies that launches load to a session of its own, under the launch
  lock, and runs the policy suite's corpus below it (`BpfSelfTest.scala`). Its records come from
  `fixture records`; its cgroup step is a launch's (`attachCgroupStep`).

## Inventory

The inventory compares the program with `fuse/ko-agent-fs` at commit
`832b2e3fb65af63a1524e0853b21999512d9558f`. A later change to that directory's
`src/{policy,fs,guard,rulefile}.rs`, whose places are `../../policy/src/` and `../../fuse/src/`,
reopens the rows it touches. The program may refuse more than the FUSE backend, which it is meant to
replace (`../../../doc/bpf-lsm-cgroup.md`, "What is gained and what is lost").

The macOS and WSL columns hold the answer under the every-hook suite's programs, which it attached
to every hook listed ("Suites"). The backend attaches only the hooks of "The hooks". Of the other
rows, "Directories" says what holds for 3 and 9, and "Attributes, flags and ioctls" for 15 to 18.

- `yes`: the hooks listed are called, and a program there refuses the operation;
- `none`: the operation is refused before any hook, or reaches none: see the row's text;
- `note`: see the row with this row's number in "Every hook on macOS" or "Every hook on WSL podman".

| #  | syscalls                  | FUSE              | hooks 7.2.5 calls            | macOS | WSL  |
| -- | ------------------------- | ----------------- | ---------------------------- | ----- | ---- |
| 1  | open* O_CREAT, creat      | name              | path_mknod, inode_create     | yes   | yes  |
| 2  | mknod*, Unix socket bind  | name              | path_mknod, inode_mknod      | yes   | yes  |
| 3  | mkdir*                    | name              | path_mkdir, inode_mkdir      | yes   | yes  |
| 4  | symlink*                  | name, syntax      | path_symlink, inode_symlink  | yes   | yes  |
| 5  | link*                     | entry, name, move | path_link, inode_link        | yes   | yes  |
| 6  | rename*, RENAME_WHITEOUT  | entry, name, move | path_rename, inode_rename    | yes   | yes  |
| 7  | renameat2 RENAME_EXCHANGE | row 6 both ways   | row 6, inode_rename twice    | yes   | yes  |
| 8  | unlink*                   | entry             | path_unlink, inode_unlink    | yes   | yes  |
| 9  | rmdir, AT_REMOVEDIR       | entry             | path_rmdir, inode_rmdir      | yes   | yes  |
| 10 | open* O_WRONLY, O_RDWR    | entry             | file_open                    | yes   | yes  |
| 11 | open* O_TRUNC, any mode   | entry             | file_open, inode_setattr     | yes   | yes  |
| 12 | write*, splice, mmap, ... | row 10's open     | row 10's open                | yes   | yes  |
| 13 | fallocate, FICLONE*       | none              | row 10's open                | yes   | yes  |
| 14 | chmod*, chown*, truncate  | entry             | inode_setattr                | yes   | yes  |
| 15 | setxattr*, removexattr*   | none              | inode_{set,remove}xattr      | yes   | yes  |
| 16 | row 15 on ACL names       | none              | inode_{set,remove}_acl       | yes   | yes  |
| 17 | file_setattr, 2 ioctls    | none              | inode_file_setattr           | note  | note |
| 18 | other ioctl commands      | none              | file_ioctl{,_compat}         | yes   | yes  |
| 19 | open* O_TMPFILE           | none              | file_open                    | none  | none |
| 20 | overlayfs upper layer     | not measured      | inode_*, file_open           | note  | yes  |
| 21 | a second path             | as by the first   | as by the first              | yes   | yes  |
| 22 | io_uring_*                | not reached       | not reached                  | none  | none |

The FUSE column names `fs.rs`'s checks:

- `name`: the new name's classification and the name rule (`allow_create`);
- `entry`: the existing entry's classification (`allow_child`, `allow_ino`);
- `move`: a directory or symlink leaving a writable region or a gitdir (`allow_region_move`);
- `syntax`: the target-syntax, region, gitdir and short-name refusals of `symlink`;
- `none`: the operation is unimplemented, so nothing reaches the backing store.

The rows, where the table does not say it all:

- Row 1: `may_o_create` calls both hooks, for `atomic_open` filesystems too (`fs/namei.c`).
- Row 5: `AT_EMPTY_PATH`, a `/proc/self/fd` source and an `O_TMPFILE` file (row 19) included.
- Row 7: `security_inode_rename` calls the hook twice for `RENAME_EXCHANGE`, operands swapped
  (`security/security.c`); `path_rename` receives the flags.
- Row 9: "Directories" says what removing a protected directory allows; read in `policy.rs`.
- Row 11: `do_dentry_open` calls `security_file_open` before it clears `O_TRUNC` from `f_flags`
  (`fs/open.c`), so `file_open` sees an `O_RDONLY | O_TRUNC` open, which has no `FMODE_WRITE`;
  `handle_truncate` then reaches `inode_setattr`. The FUSE backend counts it as a write.
- Rows 12 and 13: each operation needs a descriptor with `FMODE_WRITE`
  (`fs/{read_write,open,splice,remap_range}.c`, `mm/mmap.c`).
  - Row 12 is `write*`, `copy_file_range`, `splice` and `sendfile` to the file, and a shared
    writable `mmap`. The FUSE backend implements no `copy_file_range`; FUSE then copies through
    `splice_copy_file_range`, which writes through the open (`fs/fuse/file.c`).
  - Row 13 is `fallocate`, `FICLONE` and `FICLONERANGE`. FUSE answers a server's `ENOSYS` to
    `fallocate` with `EOPNOTSUPP` and has no `remap_file_range` (`fs/fuse/file.c`).
  - `FIDEDUPERANGE` accepts a read-only destination the caller may write, and changes no
    content (`may_dedupe_file`).
- Row 14: `ftruncate`, `fchmod`, `fchmodat2`, `lchown`, `utimensat`, `utimes` and `futimesat`
  too; each reaches `notify_change` (`fs/attr.c`).
- Row 17: no hook in a taken slot covers it. The seccomp rule that "Attributes, flags and ioctls"
  names refuses `file_setattr`, and the podman machines' shares answer the two ioctl commands with
  `ENOTTY`.
  - `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR` take a read-only descriptor
    (`fs/file_attr.c`, `ioctl_fssetxattr`), and `vfs_fileattr_set` admits the owner.
  - Only the append-only and immutable flags need `CAP_LINUX_IMMUTABLE` in the initial user
    namespace, and a project id is refused outside it.
  - Seccomp can refuse `file_setattr`, and the two ioctl commands by their command argument.
- Row 18: commands a filesystem implements itself, outside `vfs_fileattr_set`. No seccomp rule
  refuses them in the first version, and the podman machines' shares answer them with `ENOTTY`
  ("Attributes, flags and ioctls"). The ones read take a read-only descriptor:
  - ext4's `EXT4_IOC_SETVERSION` and `EXT4_IOC_SETVERSION_OLD`, refused under `metadata_csum`,
    set the generation and ctime directly; `ext4_compat_ioctl` maps `EXT4_IOC32_SETVERSION` and
    `EXT4_IOC32_SETVERSION_OLD` to them. They, `EXT4_IOC_MIGRATE` and `EXT4_IOC_ALLOC_DA_BLKS`
    check the owner (`fs/ext4/ioctl.c`).
  - `FS_IOC_SET_ENCRYPTION_POLICY` sets a policy on an empty directory the caller owns
    (`fscrypt_ioctl_set_policy`).
  - `FS_IOC_ENABLE_VERITY` makes a file permanently read-only, checking write permission through
    `inode_permission` (`fsverity_ioctl_enable`).
  - xfs: none changes a file through a read-only descriptor. `XFS_IOC_ALLOCSP` and
    `XFS_IOC_FREESP` answer `ENOTTY`; `XFS_IOC_EXCHANGE_RANGE`, `XFS_IOC_START_COMMIT`,
    `XFS_IOC_COMMIT_RANGE` and `XFS_IOC_SWAPEXT` need the files open for reading and writing
    (`fs/xfs/xfs_exchrange.c`, `fs/xfs/xfs_ioctl.c`); `XFS_IOC_FREE_EOFBLOCKS`,
    `XFS_IOC_GETPARENTS` and the scrub, growfs, label and reserved-blocks commands need
    `CAP_SYS_ADMIN`.
  - btrfs (`fs/btrfs/ioctl.c`):
    - `BTRFS_IOC_SUBVOL_SETFLAGS` makes a subvolume read-only, and
      `BTRFS_IOC_SET_RECEIVED_SUBVOL` sets its received fields, each for the owner.
    - `BTRFS_IOC_SNAP_CREATE`, `BTRFS_IOC_SNAP_CREATE_V2`, `BTRFS_IOC_SUBVOL_CREATE` and
      `BTRFS_IOC_SUBVOL_CREATE_V2` create a subvolume, a snapshot's whole tree among them, at a new
      name under the descriptor's directory, through `btrfs_mksubvol` and `may_create_dentry`
      (`fs/namei.c`, only `inode_permission`). They call no `inode_*` hook.
    - `BTRFS_IOC_SNAP_DESTROY` and `BTRFS_IOC_SNAP_DESTROY_V2` remove one through
      `may_delete_dentry`, under `CAP_SYS_ADMIN` or the `user_subvol_rm_allowed` mount option.
    - These eight are among the 19 commands that "Attributes, flags and ioctls" counts; no seccomp
      rule refuses them.
    - `BTRFS_IOC_DEFRAG` changes only the layout, and `BTRFS_IOC_ENCODED_WRITE` needs
      `CAP_SYS_ADMIN` and a writable descriptor.
  - FUSE answers a server's `ENOSYS` with `ENOTTY` (`fs/fuse/ioctl.c`).
- Row 19: `vfs_tmpfile` calls no hook before the inode exists, and the file has no name until row 5
  links it. The FUSE backend implements no `tmpfile`, and FUSE answers a server's `ENOSYS` there
  with `EOPNOTSUPP` (`fs/fuse/dir.c`).
- Row 20: no `path_*` hook runs. Measured in a session on 2026-10-15: after `unshare -Urm`,
  `mount -t overlay` with `userxattr` and layers on `tmpfs` succeeds, and `mkdir merged/.git` makes
  the directory in the upper layer. "Mounts" refuses the mount under `NESTING=none`;
  `NESTING=user-namespace` keeps podman's default profile.
  - overlayfs changes the upper layer through `vfs_create`, `vfs_mkdir`, `vfs_rename` and
    their siblings, `notify_change` and `vfs_setxattr` (`fs/overlayfs/overlayfs.h`), which call
    the `inode_*` hooks only; `fs/namei.c` calls the `path_*` hooks from the syscalls' paths.
  - It opens an upper file through `backing_file_open`, which reaches `file_open`.
  - It accepts an upper layer whose dentries revalidate, FUSE's and virtiofs's among them, only with
    `d_type`, `RENAME_WHITEOUT` and xattrs, and one whose dentries do not with a warning for each it
    lacks (`fs/overlayfs/super.c`, `ovl_make_workdir`). By that reading the FUSE backend, which
    implements no xattrs, cannot be one. Measured in the every-hook suite: on virtiofs the mount is
    read-only, since the work directory cannot be created there; on drvfs, whose `cache=0x5` selects
    9p's dentry operations without `d_revalidate` (`fs/9p/vfs_super.c`), it is writable with the
    warning for `RENAME_WHITEOUT` ("Every hook on macOS", "Every hook on WSL podman").
- Row 21: a bind mount in a mount namespace of the session's own, which "Mounts" refuses where it
  refuses row 20's, or `open_by_handle_at`. The hooks judge dentries ("The policy"). Without
  `CAP_DAC_READ_SEARCH` in the initial user namespace, `open_by_handle_at` decodes directories only
  (`fs/fhandle.c`, `may_decode_fh`); 9p answers `name_to_handle_at` with `EOPNOTSUPP`.
- Row 22: `io_uring_setup` answers `ENOSYS` in a session, from the seccomp profile, and `EACCES`
  from SELinux to a plain container on the macOS podman machine ("Every hook on macOS"); on the WSL
  machine it succeeds in a plain container.

The source read is Linux 7.2.5. Upstream v6.18 makes the same calls for rows 1, 11 and 17, has row
20's check of an upper layer, and its `bpf_lsm_disabled_hooks` lacks only `file_alloc_security`. Of
Microsoft's `6.18.54.1` and `6.18.58.1`, only `verifier.c` was read, for the sleepable check ("The
mechanism").

The BTF of 7.2.5 and of WSL's 6.18.54.1 lists every hook named in the table:

- the macOS kernel's was read from a session on 2026-10-19, with
  `grep -aoE 'bpf_lsm_[a-z0-9_]+' /sys/kernel/btf/vmlinux`, for the table's names with
  `file_receive` and `file_permission`;
- the WSL kernel's, 6.18.54.1, through `podman machine ssh` on 2026-10-16, with a `grep -aoE` for
  the table's 24 names.


## Sources

- Linux 7.2.5: `include/linux/{bpf-cgroup-defs,lsm_hook_defs,seqlock,filter,bpf,fs}.h`,
  `include/linux/{kdev_t,nsproxy}.h`,
  `kernel/bpf/{cgroup,bpf_lsm,trampoline,btf,verifier,helpers,core,syscall}.c`,
  `kernel/trace/bpf_trace.c`, `security/{security,commoncap}.c`, `net/unix/af_unix.c`,
  `fs/{namei,attr,open,xattr,posix_acl,file_attr,ioctl,read_write,splice,remap_range}.c`,
  `fs/{fhandle,bpf_fs_kfuncs,dcache,file,fs_context,stat,namespace}.c`, `fs/mount.h`,
  `fs/fuse/{inode,acl,file,dir,ioctl,virtio_fs}.c`, `arch/{arm64,x86}/net/bpf_jit_comp.c`,
  `fs/overlayfs/{overlayfs.h,super.c,util.c}`, `fs/{ext4,btrfs}/acl.c`, `fs/xfs/xfs_acl.c`,
  `fs/ext4/ioctl.c`, `fs/crypto/policy.c`, `fs/verity/enable.c`, `fs/9p/vfs_inode.c`,
  `mm/mmap.c`, and `tools/testing/selftests/bpf/{progs,prog_tests}/lsm_cgroup.c` for a working
  attach.
- Microsoft's 6.18.54.1 and 6.18.58.1 (https://github.com/microsoft/WSL2-Linux-Kernel):
  `kernel/bpf/verifier.c` for the sleepable check.
- LLVM's BPF backend at `main` on 2026-10-20 (https://github.com/llvm/llvm-project),
  `llvm/lib/Target/BPF/BPFISelLowering.cpp`, for `LowerATOMIC_FENCE`.
- Loaders: libbpf 1.6.3, the podman machine's (https://github.com/libbpf/libbpf), or Aya 0.14.0,
  whose `LsmCgroup` is https://github.com/aya-rs/aya/pull/1135.
  - Aya's resolution of a typeless ksym through `/proc/kallsyms`
    (https://github.com/aya-rs/aya/pull/1372) is in no release as of 2026-10-19. The policy program
    reads no kernel symbol, so it needs no such resolution.
  - By the user's decision of 2026-10-26 the controller stays C over libbpf until the classifier is
    ported to Rust (`../../../doc/TODO.md`, "The BPF backend's later versions"). That is a
    scheduling choice: a Rust controller needs no CO-RE from `rustc`; only the program needs it.
    Aya is the port's candidate, under the relocation suite that item names.
- Prior art for container-scoped BPF policy, none of which implements this policy: KubeArmor
  (https://github.com/kubearmor/KubeArmor), BPFContain
  (https://github.com/willfindlay/bpfcontain-rs), Aegis-BPF (https://github.com/ErenAri/Aegis-BPF).
- Git at `master` on 2026-10-20 (https://github.com/git/git), `compat/fsmonitor/fsm-ipc-unix.c`,
  for where `fsmonitor--daemon` binds its socket.
- OCI runtime lifecycle and hook ordering:
  https://github.com/opencontainers/runtime-spec/blob/main/runtime.md,
  https://github.com/opencontainers/runtime-spec/blob/main/config.md.
