# Claude Code — `claude`

This file is named `claude-code.md`, so that it is not `CLAUDE.md` on a case-insensitive
filesystem, such as APFS or NTFS: Claude Code would load that file as project instructions.

1. Log in the first time with `--accept-any-login claude auth login`
   ([Login](../../README.md#login)). It prints an authorization URL; open it in an external browser
   and paste the resulting code back.
1. The egress proxy brokers the login: the persistent volume holds placeholders, and the real
   tokens stay in its store ([egress-proxy.md](../egress-proxy.md#brokered-logins)).
    1. When Claude Code reports `API Error: 403` with "a login for which the launch allows no
       account", quit and do what the launcher's warning says. Claude Code starts as if logged in,
       so the launcher warns before the start prompt.
    1. When Claude Code reports `Failed to authenticate`, run `/login`.
    1. For a Console account, choose "Sign in with your Console account". "Create an API key
       (legacy)" fails with "Unable to create API key", because the proxy refuses the request that
       creates the key.
    1. Remote Control runs with placeholders too. Where you or your organization turned on "Require
       trusted devices", launch with `--egress-login claude:no-broker` to run it, which keeps real
       tokens in the volume: the proxy refuses the enrollment of a device.
    1. Run `claude setup-token` outside the sandbox: the proxy refuses its token request.
    1. At `api.anthropic.com` the proxy refuses every login and key except an allowed account's
       login and the keys that you select, so that no process in the session can send your files to
       an account that the launch does not allow ([SECURITY.md](../../SECURITY.md#not-defended)).
       For a key of your own, launch with `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic`.
1. Ctrl-V pastes a copied image only under `--clipboard=paste` or `--clipboard=bidirectional`.
1. `/voice` needs the `--audio=mic` launcher option.
1. Under `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic`, Claude Code asks once per agent-state
   volume whether to use the key, with "No (recommended)" preselected: choose Yes. A declined key
   stays declined on that volume until `/config`'s "Use custom API key" toggle turns it on
   (anthropics/claude-code #74858). `claude -p` uses the key without asking.
1. The image keeps Claude Code's conversation in the terminal's scrollback, where you can select
   and copy it. For the fullscreen renderer, launch with `--env CLAUDE_CODE_NO_FLICKER=1`: the
   image's managed setting overrides `/tui fullscreen`.
1. Under `--clipboard=bidirectional` on a Linux host, `/copy` sets the clipboard and the primary
   selection, which a middle click pastes. Selecting text in the fullscreen renderer sets both too.
1. `/ko-review` has Codex or a separate Claude Code session review the working tree
   ([ko-review.md](../ko-review.md)). For a Codex reviewer, launch with `--egress-preset=openai`.
1. To have a classifier screen Claude's actions, such as sending workspace data out on an injected
   instruction, launch `claude --permission-mode auto`. It adds a check, not a boundary
   ([SECURITY.md](../../SECURITY.md#not-defended), "Prompt injection").
   - A `claude` started without the flag, such as one in the session's shell or the `/ko-review`
     reviewer, runs under the image's managed `bypassPermissions`.
1. A prompt remains for some `rm` commands
   ([limitations.md](../limitations.md#permission-prompts-that-remain)).

## Restoring permission prompts

Edit the managed settings in the Containerfile and rebuild the image. They take
precedence over user settings.

## Status line

Show the model and effort level, like Codex, by setting the format in the
[options file](../../README.md#options-file):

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

## Plugins and mods

The image's `allowManagedHooksOnly` runs the hooks and the mod of a plugin only when managed
settings force-enable it from a marketplace directory. A plugin installed in a session, or loaded
through `--plugin-dir` or `CLAUDE_CODE_PLUGIN_DIRS`, loads with its hooks and mod inert. To run a
plugin's hooks and mod, name its directory in the [options file](../../README.md#options-file), once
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
   `KO_CLAUDE_STATUSLINE_FORMAT` to `""` ([above](#status-line)).
5. The launch refuses these directories:
   - a directory that contains or is inside the workspace;
   - a directory that contains or is inside a directory `--run-on-host` commands write: the
     launcher's cache directory, a cache a symlink redirects out of it, or
     `/private/tmp/ko-agent-<uid>`;
   - a directory with a symlink, a hard-linked file, a junction or a pipe under it;
   - a directory whose name or manifest name is an image plugin's name (`ko-check` or `ko-review`);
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
[`src/test/claude-plugins/managed-probe`](../../src/test/claude-plugins/managed-probe/README.md):
its one hook draws a band above the prompt, and draws nothing where the hooks are inert.

The plugin runs inside Claude Code with the session's access and no permission prompt. Before you
name it, review it with `claude plugin validate <dir>` and read its `hooks:` and `calls:` lines
(https://code.claude.com/docs/en/plugins/mods/admin#review-what-a-mod-can-do). A session can neither
add nor change a managed plugin; [SECURITY.md](../../SECURITY.md#defended), under hooks, says why.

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
