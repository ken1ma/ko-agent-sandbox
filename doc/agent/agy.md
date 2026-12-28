# Antigravity — `agy`

1. Log in with `agy login --no-browser`, or in `agy` itself: open the URL in an external browser and
   paste the resulting code back.
1. `/voice` needs `--audio=mic` and the line `allow https://aicode.googleapis.com/ tunnel` in
   `.ko-agent-sandbox/egress/rule`: agy streams the recording over gRPC (HTTP/2), which the proxy
   forwards only through a tunnel.
1. A `GEMINI_API_KEY` session or a Business login with a Gemini Enterprise license needs its
   hosts as `tunnel` lines in `.ko-agent-sandbox/egress/rule`. The proxy image's
   `defaults/preset/google` lists them with Google's pages; no measurement covers those
   modes yet.
1. `agy`'s terminal sandbox fails to start in a session, so in Auto mode its commands run without
   that sandbox ([limitations.md](../limitations.md#agys-terminal-sandbox-and-auto-mode)).

## Restoring permission prompts

Set `"toolPermission": "request-review"` in `~/.gemini/antigravity-cli/settings.json`
(or via `/config`).
