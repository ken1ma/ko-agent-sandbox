# Codex — `codex`

1. Log in the first time with `--accept-any-login codex login --device-auth`, after turning on the
   setting that [Login](../../README.md#login) names on the ChatGPT website. In Codex's own login
   UI, choose "Sign in with Device Code".
1. The egress proxy brokers the login, as it does [Claude Code's](claude-code.md).
    1. Codex's remote control does not work: the proxy refuses its enrollment, and the WebSocket
       that it opens afterwards.
1. The image keeps Codex's conversation in the terminal's scrollback, where you can select and copy
   it. To restore Codex's default, pass `-c tui.fullscreen_transcript=true` for one launch, or set
   `tui.fullscreen_transcript = true` in `~/.codex/config.toml`.
1. The image runs Codex without its background app-server daemon, so the TUI runs the image's
   Codex and `--update` updates it.
1. Ctrl-V pastes no image in any `--clipboard` mode
   ([clipboard plan](../plan-clipboard.md)).
1. `/voice` under `--audio=mic` reports "voice transport could not connect"
   ([mic.md](../mic.md#codex)).
1. `$ko-review` has Claude Code or a separate Codex session review the working tree
   ([ko-review.md](../ko-review.md)). For a Claude reviewer, launch with
   `--egress-preset=anthropic`.

## Restoring permission prompts

Set `approval_policy = "on-request"` in `~/.codex/config.toml`. Your configuration
overrides the image's defaults.
