# Kiro CLI — `kiro-cli`

1. `kiro-cli login --use-device-flow` prints a URL and a one-time code to enter there, and exits
   once logged in; run `kiro-cli` again to chat.
1. Kiro's V2 engine, which `kiro-cli --v2` and a headless run without `--trust-all-tools` start,
   sends its model calls to `q.us-east-1.amazonaws.com`, which the defaults refuse. Pass `--v3`, or
   add `allow https://q.us-east-1.amazonaws.com/ read method=POST,PUT,PATCH,DELETE` to
   `.ko-agent-sandbox/egress/rule`.

## Restoring permission prompts

Remove entries from `allowedTools` in the supplied agent configuration,
`~/.kiro/agents/ko-agent-sandbox.json`.
