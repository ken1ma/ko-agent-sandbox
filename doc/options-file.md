# Options file

Put the options you give every launch in the options file, one per line, spelled as on the
command line:

    --egress-preset=anthropic,openai
    --egress-login claude:email=me@example.com
    --memory=8g
    --clipboard=paste
    --env GH_TOKEN          # forwards the host's value, read at each launch

1. The file is `$XDG_CONFIG_HOME/ko-agent-sandbox/options`, by default
   `~/.config/ko-agent-sandbox/options`; on Windows, `%APPDATA%\ko-agent-sandbox\options`. An
   absent file supplies nothing.
1. Every launch, `--egress-effective` and `--egress-check` print each option that they take from the
   file, and say so: the first note shows the file's path, as in
   `--memory=8g (from ~/.config/ko-agent-sandbox/options)`, and later notes say `options file` in
   place of the path. For an option that has a line of its own, such as `run-on-host:` or
   `egress:`, that line has the note.
1. An option on the command line replaces the file's for that launch.

    1. `--workspace` replaces the parts it states: `--workspace=read-only` keeps the file's
       `fuse`.
    1. `--env`, `--egress-cred` and `--egress-preset-cred` replace the file's entry of the same
       name, `--egress-login` the file's entries for the same login, and `--cache-overlay` the
       file's entry of the same kind; `--claude-plugin-dir` loads a directory only once when both
       spell it alike, and `--egress-preset` adds its names to the file's.
    1. An empty value returns an option to its default: `--memory=`, `--run-on-host=`. An option
       with fixed values refuses an empty one, so write its default: `--clipboard=off`,
       `--nesting=none`.
    1. The empty value of `--env`, `--egress-cred`, `--egress-preset-cred`, `--egress-login`,
       `--cache-overlay`, `--claude-plugin-dir` or `--egress-preset` drops the file's entries of
       that option; later ones on the command line still add entries.

1. `--no-options-file`, before the command, skips the file for one launch or action.
1. `--accept-any-login` adds an `--egress-login` line to the file when you confirm a login
   ([Login](../README.md#login)). Such a launch reads only the options that `--help` lists under
   `--accept-any-login`. It ignores the file's other options, and refuses them on the command line.
1. The following actions also read the file, to match what a launch would do; the other actions
   read none.

    1. `--reset` reads `--persistent-volume` and leaves that shared volume in place.
    1. `--reset-login` reads `--persistent-volume`, and drops the login from that volume's store.
    1. `--egress-effective` reads `--egress`, `--egress-preset`, `--egress-cred`,
       `--egress-preset-cred`, `--egress-login` and `--proxy-image`, and prints the ruleset a launch
       would enforce.
    1. `--egress-check` reads the same options except `--egress-cred`, `--egress-preset-cred` and
       `--egress-login`, because it sends no credential and brokers no login.
1. Forward a secret as `--env <name>`, with the value in the launcher's environment. A value in the
   file, as `--env <name>=<value>` or `--env <name>=${SECRET}`, ends up in podman's arguments
   and in the create command that podman records for the container.

## Format

- `#` outside double quotes starts a comment, even inside a word. The parser removes the whitespace
  around the line, the name and the value.
- A value in double quotes keeps its whitespace and `#`, and supports the escapes `\"`, `\\` and
  `\$`. Outside quotes every backslash is literal, so a Windows path needs no quotes.
- `${NAME}` in a value, quoted or not, expands to the launcher's environment variable `NAME`. An
  unset variable fails the launch, and so does a `$` that starts no `${`.
- The launch fails, naming the file and the line, on invalid UTF-8 or syntax, a command, `--`, a
  management action, `--no-options-file` or an unknown option.
- The launch also fails on a file inside the workspace: a repository must not choose what
  its own launch allows.
