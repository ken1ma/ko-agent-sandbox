# Project instructions

## Adding project instructions

Put a project's rules for how agents write, code, review and use git in `AGENTS.md` at the
project root: `codex`, `agy`, `kiro-cli`, `copilot` and `opencode` read it.

For `claude`, add a `.claude/CLAUDE.md` whose content is `@../AGENTS.md`, as this repository's
[.claude/CLAUDE.md](../.claude/CLAUDE.md) does.

- The import loads that one file. `claude` skips a subdirectory's `AGENTS.md` unless that
  subdirectory has its own `.claude/CLAUDE.md` that imports it.
- Claude Code reads `AGENTS.md` itself, subdirectories included, but not under the image's
  `allowManagedHooksOnly`:
  https://code.claude.com/docs/en/memory#when-agents-md-support-is-unavailable

The sandbox's own instructions describe the container and the session's permissions. Where they
also say what to do, they tell the agent to follow the project's instructions over their own. To
stop the offer of `/ko-review`, for example, write "Do not offer a review" in `AGENTS.md`
([design.md](design.md#a-workspace-can-replace-what-the-image-says-about-how-to-work)).

## Holding agents to a line width

Without a program that measures, an agent checking a width limit spends tokens three ways:

1. It counts a line it has written and can still misjudge its width. Claude Fable 5.1 miscounted.
2. The commands it improvises disagree wherever a line is not ASCII, so one check leads to
   another. On this repository's Markdown files at a limit of 100 (2026-10-07):
   - `awk 'length($0) > 100'` reports 125 lines, because the image's `awk` counts bytes;
   - Python's `len()` reports 45, because it counts code points;
   - 65 lines are wider than 100 columns.
3. It rewraps lines a wrong count reported, and counts again.

The image has `ko-sandbox-text-width`, which the sandbox's own instructions tell every agent to
use in place of counting:

```sh
ko-sandbox-text-width --over 100 FILE...  # path:line:width for every line wider than 100 columns
ko-sandbox-text-width FILE...             # per file, its widest line: the first of that width
```

Add `--show-text` to include the original line after each result, so the agent can inspect it for
project-permitted exceptions, such as a URL, without opening the file.

1. The program has no limit of its own. State yours in the project's `AGENTS.md`, with the files
   it applies to and the lines that may exceed it, as this repository's
   [AGENTS.md](../AGENTS.md#coding-style) does.
2. A file containing a tab is an error unless `--tab-width COLUMNS` is given. If your files have
   tabs, state the tab width beside the limit.
3. East Asian Wide and Fullwidth characters and emoji sequences count as 2 columns, and a line
   counts the same in NFC and NFD.
4. East Asian Ambiguous characters (`—`, `“`, `…`, `→`, `α`, `§`, `é`) also count as 2,
   matching Japanese, Korean or Chinese display settings configured to draw them wide.
   An editor drawing them in 1 column shows such a line shorter than the reported width.

## Finding the links a rename broke

Renaming a heading or moving a file breaks links in files the change did not touch, and nothing
shows the broken links. An agent looking for them greps for the old name, which misses a link
spelled another way, and opens each target to compare headings.

The image has `ko-sandbox-markdown-link-check`, which the sandbox's own instructions tell every
agent to run after such a change:

```sh
ko-sandbox-markdown-link-check          # every *.md file of the repository that git does not ignore
ko-sandbox-markdown-link-check FILE...  # these files
```

```text
doc/setup.md:18: missing-file: scripts/install.sh
doc/setup.md:42: missing-anchor: README.md#install
doc/setup.md:57: unchecked-fragment: src/Main.scala#L10
summary: files 8; local references 40: valid 37, broken 2, unchecked 1; external excluded 12
```

1. [lychee](https://lychee.cli.rs) finds and checks the links. The program chooses lychee's
   options and shortens lychee's report. The program does not read the repository's own
   `lychee.toml` and `.lycheeignore`: either file can exclude a broken link, and the summary would
   count that link as external.
2. Anchors follow lychee's rules, and the program's `--help` says how far they match GitHub's.
   Another renderer can build anchors differently.
3. The working tree is checked, not the commit: a link to an untracked or ignored file is valid.
4. lychee looks for a fragment only in Markdown and HTML files. A fragment on any other file,
   such as `#L10` on a source file, is reported as `unchecked-fragment` and does not fail the run.
5. Links to `https:` and other schemes are counted and never fetched.
6. A link that resolves can still point at the wrong section. The program says that references
   resolve, not that they are right.
