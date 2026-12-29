# How git finds a repository

This document states what git does, and why the launcher does not set `safe.bareRepository`. What
the workspace policy does about git's behavior is in `../policy/doc/git-metadata.md`.

The statements about git come from `setup.c` of git 2.47.3 and 2.52.0, and from runs of git 2.47.3
on 2026-12-29. Check them again on each git upgrade (`../policy/doc/git-metadata.md`, P5).


## What git accepts as a gitdir

A gitdir is the directory that holds a repository's state, usually `.git/`. Git accepts a
directory of any name that has both of these (`is_git_directory`):

1. A valid `HEAD` (`validate_headref`), which is one of:
   - a file that begins with `ref:`, optional white space and `refs/`, within its first 255 bytes;
   - a file that begins with a commit hash, 40 hex digits, whatever follows;
   - a symlink whose target's text begins with `refs/`, whether or not the target exists.
2. `objects/` and `refs/`, in the directory itself or, if it has a `commondir` file, in the
   directory whose path is in that file.
   - Git asks only whether it may execute them, so an executable file passes as well as a directory.
   - `GIT_OBJECT_DIRECTORY` in the environment replaces `objects/`.
   - `GIT_COMMON_DIR` in the environment replaces the `commondir` file. Git then also reads `config`
     from the directory in the variable.

About these conditions:

- **Every form needs a `HEAD`.** Without one, git rejects the directory, even when a command
  gives its path with `--git-dir`.
  - A directory named `HEAD` does not count.
- `config` and `hooks/` are not needed. Git reads them where they exist.
- A repository with reftable references has the same three entries, so that old gits recognize it.


## Where git looks

Git starts in the current directory and goes up. In each directory it tries, in this order
(`setup_git_directory_gently_1`):

1. A file named `.git`, holding `gitdir: <path>` (a pointer file). Git uses the gitdir at that path.
   If git cannot use that gitdir, the command fails and the search ends.
2. A directory `.git/`, or a symlink to one, if git accepts it as a gitdir. If not, as with an empty
   `.git/`, the search goes on.
3. The directory itself, if git accepts it as a gitdir.

So the nearest repository wins. Inside an ordinary repository, a command run in or below a
subdirectory that is itself a gitdir uses that one.

- The search ends at the filesystem's boundary, unless `GIT_DISCOVERY_ACROSS_FILESYSTEM` is true,
  and at a directory in `GIT_CEILING_DIRECTORIES`.
- With `--git-dir` or `GIT_DIR`, git takes the gitdir's path from there and does not search. It
  still tests whether it accepts that directory.


## The layouts

| Layout | `.git` | The gitdir | `config` and `hooks/` |
|---|---|---|---|
| Ordinary repository | a directory | `.git/` | in the gitdir |
| `git init --separate-git-dir` | a pointer file | any path | in the gitdir |
| Submodule | a pointer file | `modules/<name>/` in the superproject's gitdir | in the gitdir |
| Linked worktree | a pointer file | `worktrees/<name>/` in the main gitdir | in the main gitdir |
| Bare repository | none | the directory itself | in the directory, as ordinary names |

- The pointer file of a linked worktree leads to a gitdir that belongs to this worktree, inside the
  main gitdir. The main gitdir can be a bare repository.
  - The worktree's gitdir has its own `HEAD`, since each worktree can be on its own branch.
  - Its `commondir` file has the path of the main gitdir, where `config` and `hooks/` are.
- `git init --bare`, `git clone --bare` and `git clone --mirror` make a bare repository. In this
  document, "bare repository" means a directory with this layout, whatever its `core.bare` says:
  git does not read `core.bare` to accept a gitdir.

For example, after `git worktree add ../feature` in the repository `/work/main/`:

```text
/work/feature/
  .git                    a file: "gitdir: /work/main/.git/worktrees/feature"

/work/main/.git/
  HEAD                    main's branch
  config, hooks/          shared by both worktrees
  worktrees/feature/      feature's gitdir
    HEAD                  feature's branch
    commondir             a file: "../.."
```


## Why a bare repository matters

Its `config` and `hooks/` can contain commands that git runs (`../policy/doc/git-metadata.md`, "How
a repository makes `git` run a program or open a path"), and a rule that protects `.git` does not
cover them. The same document has the rules that do ("Nested and bare repositories").

`git status` fails in a bare repository, which has no worktree. A `config` with `core.worktree = .`
gives it one, once the line `core.bare = true`, which `git init --bare` writes, is gone. With such a
`config`, `git status`, `git diff` and `git ls-files` run the command in `core.fsmonitor`, in that
directory and below it. The user does not have to type any of them: a shell prompt or an editor can
run them.


## What works when `.git/` is read-only

Measured with git 2.47.3 and git-lfs 3.6.1 on 2026-12-29, with file permissions that made `.git/`
unwritable. A command that fails here changed no file in the worktree.

| Works | Commands |
|---|---|
| Read the changes | `status`, `diff`, `diff --cached`, `ls-files`, `submodule status` |
| Read the history | `log`, `show`, `blame`, `grep`, `reflog`, `describe`, `stash show` |
| List | `branch`, `tag`, `stash list`, `worktree list`, `ls-remote`, `config --list` |
| Make a file or a patch | `show <commit>:<file> > <new file>`, `format-patch`, `archive` |
| Change only the worktree | `apply`, `clean`, `checkout-index` |
| Copy the repository | `clone` to a directory outside it, where every command works |

| Fails | Commands |
|---|---|
| Stage | `add`, `rm`, `mv`, `reset`, `restore --staged`, `apply --index` |
| Commit | `commit`, `cherry-pick`, `revert`, `merge`, `rebase`, `am`, `stash`, `notes add` |
| Restore a file or switch | `restore`, `checkout`, `switch`, `reset --hard` |
| Change refs or fetch | `branch <name>`, `tag <name>`, `fetch`, `pull`, `bisect`, `worktree add` |
| Maintain | `gc`, `config <name> <value>`, `submodule update`, `merge-tree`, `update-index` |

- **`git show <commit>:<file>`** needs a new file as its destination. The shell empties an existing
  one before git runs, so a wrong commit or a missing object loses its contents.
- **Git LFS:** `status` and `diff` fail when a file that LFS tracks may have changed, since the LFS
  filter writes `.git/lfs/tmp/`. They work with `lfs.storage` set to a writable directory.
- **A partial clone** fails to show an object that it does not have, since git cannot store what it
  fetches.
- **`git diff-index --quiet HEAD`** reports a change for a file that has only a new timestamp, until
  the index can be refreshed. `git diff --quiet HEAD` compares the contents.

With a private index (`GIT_INDEX_FILE`) and a private object store (`GIT_OBJECT_DIRECTORY`, with
`.git/objects/` in `GIT_ALTERNATE_OBJECT_DIRECTORIES`), `add`, `restore` and `diff --cached` work
and write nothing to `.git/`. `git commit` still fails, since it writes `.git/COMMIT_EDITMSG`.


## What git's own settings stop

`safe.bareRepository=explicit` makes git refuse a bare repository that it finds by the search:

| How git reaches the bare repository | With `explicit` |
|---|---|
| From the current directory, or with `git -C` | refused |
| Through the pointer file of its linked worktree | used |
| By the path in `--git-dir` or `GIT_DIR` | used, and its `config` runs commands |

- Git reads the setting only from the system's and the user's configuration and the command line.
  It has no effect in a repository's own `config`, or in a file that the user's configuration
  includes with `includeIf "gitdir:..."`.
- A `.git/` directory, and what is below `.git/worktrees/` or `.git/modules/`, is exempt.
- The default is `all`. Git plans `explicit` for version 3.0 (`Documentation/BreakingChanges.adoc`
  of git 2.55.0).

The launcher neither sets nor requires it, and none of this project's protections depends on it:

- Git ignores the setting when a command gives it the repository's path with `--git-dir` or
  `GIT_DIR`. Swift's package manager does so from 6.4.0 on (Xcode 27).
- The setting applies to all of the user's work, and breaks a tool that runs git in a bare
  repository without giving the path that way. Swift's package manager is such a tool up to 6.3.3
  (Xcode 26.6 has Swift 6.3).

The versions were read in the package manager's `Sources/SourceControl/GitRepository.swift` and in
the Xcode release notes on 2026-12-29.

By default, git refuses a repository that another user owns, unless `safe.directory` lists it. This
does not help where the files that a session writes belong to the host's user.
