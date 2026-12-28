# OpenCode — `opencode`

1. Launch with `--egress-preset=<names>`, listing the presets of the providers you will connect.
1. Run `/connect`, then `/models` to pick a model from the connected provider.
    1. For a Claude plan, log in with [`claude`](claude-code.md) on the same persistent volume
       first, then choose "Claude Agent": OpenCode runs the image's Claude Code under that login, so
       `--egress-login claude:…` allows the account for OpenCode too.
    1. Anthropic's API needs an API key. The proxy refuses a key typed into `/connect` at
       `api.anthropic.com`: launch with `--egress-preset-cred=ANTHROPIC_API_KEY@anthropic` instead,
       and choose an `anthropic/` model.
       OpenCode prefers a key that `/connect` saved, so remove one with
       `opencode auth logout anthropic`.
    1. To stay on your Claude plan, launch without `ANTHROPIC_API_KEY`: where it is set, "Claude
       Agent" uses that key without asking, and the API bills it.
    1. Google's API needs an API key, and the line
       `allow https://generativelanguage.googleapis.com/ tunnel` in
       `.ko-agent-sandbox/egress/rule`: the defaults have no line for the Gemini API.
    1. For a ChatGPT plan, choose "Sign in with ChatGPT", and paste back the `127.0.0.1` address
       that the browser shows at the end. The egress proxy brokers this login, as it does
       [Claude Code's](claude-code.md): log in the first time with
       `--accept-any-login --egress-preset=openai opencode auth login openai`
       ([Login](../../README.md#login)). The `opencode` login covers only this method, not
       OpenCode's other providers. A second account logs the first one out.
    1. To use a Claude plan and a ChatGPT plan in one session, launch with
       `--egress-preset=anthropic,openai`, and allow an account for both the `claude` and the
       `opencode` login.
    1. The methods marked "Codex … (legacy)" share Codex's login: on one persistent volume, legacy
       OpenCode and Codex log each other out. To use both, choose "Sign in with ChatGPT", or give
       each its own volume with `--persistent-volume=<name>`.
    1. GitHub Copilot prints a device code, and the token it stores has the `read:user` scope,
       not `repo`. `/models` lists only the models that Copilot marks for its model picker, and
       none when Copilot marks none.
1. The default model, `opencode/big-pickle`, posts to `opencode.ai`, where the proxy allows only
   reads, so its requests are refused.

## Restoring permission prompts

Pass `OPENCODE_PERMISSION` with the value `{"*":"ask"}` through `--env` to
override the image's permission setting for one launch.
