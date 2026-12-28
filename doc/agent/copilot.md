# Copilot CLI — `copilot`

1. Log in with `copilot login --device-code`, or run `/login` in `copilot` and choose "Sign in with
   a device code"; open https://github.com/login/device

    1. Unlike the other logins, the stored token grants access to your private repositories
       (SECURITY.md, "The web reached through the model provider").
    1. `/logout` fails in the sandbox. To switch accounts, run `/login`, which replaces the
       login.

1. Prompts for paths outside the workspace and for URLs remain unless you run `copilot --yolo`.
1. `copilot`'s fullscreen TUI cannot be turned off, so use `/copy` to copy text out.

    1. `/copy` writes OSC 52, which sets the clipboard on a terminal that honors it
       ([SECURITY.md](../../SECURITY.md#terminal-clipboard-requests-osc-52)).
    1. On another terminal, `/copy` needs `--clipboard=bidirectional`.
    1. Under `--clipboard=bidirectional` on a Linux host, selecting text with the mouse sets the
       primary selection, which a middle click pastes.

## Restoring permission prompts

Set `COPILOT_ALLOW_ALL=false`.
