# Agent settings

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

## Restoring permission prompts

1. `claude`: edit the managed settings in the Containerfile and rebuild the image. They take
   precedence over user settings.
1. `codex`: set `approval_policy = "on-request"` in `~/.codex/config.toml`. Your configuration
   overrides the image's defaults.
1. `agy`: set `"toolPermission": "request-review"` in `~/.gemini/antigravity-cli/settings.json`
   (or via `/config`).
1. `kiro-cli`: remove entries from `allowedTools` in the supplied agent configuration,
   `~/.kiro/agents/ko-agent-sandbox.json`.
1. `copilot`: set `COPILOT_ALLOW_ALL=false`.
1. `opencode`: pass `OPENCODE_PERMISSION` with the value `{"*":"ask"}` through `--env` to
   override the image's permission setting for one launch.

## Claude Code status line

Show the model and effort level, like Codex, by setting the format in the
[options file](../README.md#options-file):

```text
--env "KO_CLAUDE_STATUSLINE_FORMAT=\${model.display_name} \${effort.level} · context \${context_window.used_percentage.getOrElse(0)}%"
```

1. The option can also be given as a launch argument: a POSIX shell reads this line the same way.
2. The line runs past this document's width because an option takes one line.
3. The quotes enclose the whole value after `--env`.
4. Each `$` of the format is spelled `\$`, since the file expands `${NAME}` from the launcher's
   environment and refuses an unset name.

Use `${jsonField}` to insert a value from
[Available data](https://code.claude.com/docs/en/statusline#available-data),
using syntax like Scala’s:

| String | Shows | Example output |
| --- | --- | --- |
| `${model.display_name}` | Current model | `Fable 5.1` |
| `context=${context_window.used_percentage}%` | Context usage | `context=42%` |
| `cost=$$${cost.total_cost_usd}` | Estimated session cost | `cost=$1.25` |

1. Missing or null fields appear as empty text unless a fallback is supplied.
2. Without the variable, or with it set to `""`, the status line stays hidden.

Use `${context_window.used_percentage.getOrElse(0)}%` to show `0%` before usage is available.
`.getOrElse(literal)` supplies a fallback for missing or null fields. The literal can be a number,
boolean or double-quoted string, using JSON syntax. Existing `0`, `false` and empty strings
stay as-is.

### Format limits

1. Placeholders insert text, numbers or booleans. Objects and arrays produce empty text.
2. Only field paths and `.getOrElse(literal)` are supported; expressions, array indexing and
   environment lookups are unsupported.
3. Invalid placeholders stay literal, and inserted values are never evaluated.
4. Templates and output are limited to 4096 characters.
5. The command strips non-printable characters and outer whitespace from the output. So the output
   cannot contain terminal control sequences (including OSC 8 hyperlinks) or multiple lines.

### Mechanism

1. The image registers `/etc/claude-code/command/statusLine.py` through
   `/etc/claude-code/managed-settings.d/statusLine.json`.
2. An organization's remote policy can supersede these settings. `/status` identifies the active
   source.
3. Claude Code runs the command with `/usr/local/bin/python3 -I` on status refreshes,
   even when the format is empty or displayed values have not changed.
4. The command accepts at most 2 MiB of status JSON, runs no external tools or network requests,
   and writes no files.
5. A repository's `.claude/settings.json` cannot set the variable:
   - Claude Code starts a managed hook, such as the status line, without the `env` of the
     repository's settings. Claude Code 2.1.310 logs this in its debug log: `statusLine is the
     organization's and starts without the repository settings' env of
     KO_CLAUDE_STATUSLINE_FORMAT`.
   - A variable that the launch sets belongs to the Claude Code process itself, so the command
     receives it.

## Claude Code plugins and mods

The image's `allowManagedHooksOnly` runs the hooks and the mod of a plugin only when managed
settings force-enable it from a marketplace directory. A plugin installed in a session, or loaded
through `--plugin-dir` or `CLAUDE_CODE_PLUGIN_DIRS`, loads with its hooks and mod inert. To run a
plugin's hooks and mod, name its directory in the [options file](../README.md#options-file), once
per plugin, in the order the mods run:

```text
--claude-plugin-dir=${HOME}/src/dotclaude/mods/questions
--claude-plugin-dir=${HOME}/src/dotclaude/mods/status-band
```

The option can also be given as a launch argument. A directory given that way runs after the
file's directories.

What to expect:

1. The launch prints `claude plugins: questions@host (from <options file>), status-band@host (from
   <options file>); their hooks and mods run as managed`. A plugin that a launch argument names has
   no `(from ...)`. The plugin's name is its directory's name.
2. `/plugin` lists them under the marketplace `host`, and `claude --debug` logs each one's
   `hooks module` line with `tier prepend`.
3. The directory is mounted read-only. Edit it on the host and run `/reload-plugins`.
4. A plugin that draws a status band duplicates the image's status line. Hide that line by setting
   `KO_CLAUDE_STATUSLINE_FORMAT` to `""` ([above](#claude-code-status-line)).
5. The launch refuses these directories:
   - a directory that contains or is inside the workspace;
   - a directory that contains or is inside a directory `--run-on-host` commands write: the
     launcher's cache directory, a cache a symlink redirects out of it, or
     `/private/tmp/ko-agent-<uid>`;
   - a directory with a symlink, a hard-linked file, a junction or a pipe under it;
   - a directory whose name or manifest name is an image plugin's name (`ko-review`);
   - two plugins whose manifests have the same name;
   - on an SELinux-enforcing host, a directory the container cannot read.
6. An organization's remote managed settings replace the image's managed files, the drop-in
   included, when the session's login receives them. The replacement applies under the default
   `managedSourcesBehavior`, first-wins, and the plugins then do not load. `/status` lists the
   sources in use.
   - Under `merge`, the organization has opted the image's files in, and each key combines by its
     kind. The documentation's table names none of these three keys
     (https://code.claude.com/docs/en/settings-reference#managedsourcesbehavior, read 2026-10-18).
   - `prependPlugins` is a list, so its entries from every source combine.
   - `enabledPlugins` and `extraKnownMarketplaces` fall under the table's "every other key" row:
     Claude Code takes each from the highest-ranked source that sets it. So an organization that
     sets either key hides the drop-in's value.

To check the mechanism before naming a mod of your own, launch with a copy of this repository's
[`src/test/claude-plugins/managed-probe`](../src/test/claude-plugins/managed-probe/README.md):
its one hook draws a band above the prompt, and draws nothing where the hooks are inert.

The plugin runs inside Claude Code with the session's access and no permission prompt. Before you
name it, review it with `claude plugin validate <dir>` and read its `hooks:` and `calls:` lines
(https://code.claude.com/docs/en/plugins/mods/admin#review-what-a-mod-can-do). A session can neither
add nor change a managed plugin; [SECURITY.md](../SECURITY.md#defended), under hooks, says why.

Mechanism:

1. The launcher generates a marketplace root with a `marketplace.json` that lists each plugin by a
   relative path.
2. The launcher binds each directory under that root at `/etc/claude-code/host-plugins/<name>`.
3. The launcher mounts a drop-in at `/etc/claude-code/managed-settings.d/50-host-plugins.json`. The
   drop-in names the marketplace under `extraKnownMarketplaces`, each plugin under
   `enabledPlugins`, and the order under `prependPlugins`, with `sec-default@builtin` last.

Those are the conditions under which Claude Code counts a mod as the organization's
(https://code.claude.com/docs/en/plugins/mods/admin#install-your-organizations-mods).

Measured on Windows (WSL2 6.18.58.1), with plugins under `%TEMP%`:

- A plugin holding a file with a second name (`New-Item -ItemType HardLink`) is refused with "has
  a second name (a hard link)", so `FFMHelper.kernel32.numberOfLinks` counts links (podman 6.2.0,
  2026-11-23).
- A plugin holding a directory junction (`New-Item -ItemType Junction`) is refused as "a junction,
  device or pipe" (podman 6.2.0, 2026-11-23).
- In a `live,bpf` session launched with managed-probe, `SessionBoundaryTest`'s plugin test passed:
  the marketplace root, the plugin and the drop-in are read-only mounts (podman 6.2.1, 2026-12-19).
  The run does not show whether the plugin's hooks run.

### LSP plugin recommendations

The recommendation dialog is off in a session: the entrypoint sets `lspRecommendationDisabled`
in `~/.claude/.claude.json` at launch when the key is absent.

- To get the dialog, set the key to `false` there. A launch leaves an existing key as it is.
- Left on, the dialog returns in every session, not once per project. Claude Code shows the dialog
  on the first file edited in a language it has a plugin for, until the user chooses "Never for
  this plugin" or "Disable all LSP recommendations".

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
