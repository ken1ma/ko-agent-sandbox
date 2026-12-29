# Reviewing changes with `/ko-review`

`/ko-review` in `claude`, or `$ko-review` in `codex`, has a separate Codex or Claude Code session,
the reviewer, review the working tree. The agent that you ask fixes or disputes each finding on the
same reviewer thread until the reviewer approves every change in the scope or asks for a decision
only you can make. The image's `ko-review` plugin provides the command.

## Before you launch

A reviewer of the agent's own kind needs no preparation. For the other one:

1. Log in to the reviewer once ([README.md](../README.md#login)), before you launch the agent: the
   login can be refused beside a running session, and a running session does not accept an account
   that you allow later. The reviewer uses its own login on this workspace's persistent volume.
1. Launch `claude` with `--egress-preset=openai`, or `codex` with `--egress-preset=anthropic`.

## Starting a review

In Codex, type `$ko-review` in place of `/ko-review`:

```text
/ko-review                    # the uncommitted changes
/ko-review HEAD~1             # the last commit and the uncommitted changes
/ko-review main               # whatever differs from main
/ko-review codex main Check the error messages against the code.
/ko-review material issues only   # no suggestions; the check below still runs
/ko-review REVIEW_ID          # continues that review
```

1. The argument can name the reviewer, model, effort, base commit and instructions for the
   reviewer. The agent asks for the reviewer, model and effort that the argument leaves out, where
   there is a choice.
1. When an earlier review with the same base and instructions approved some of the files as they are
   now, the agent offers to continue it, unless the argument names another reviewer, model or
   effort.

## Checking without a review

`/ko-check` in `claude`, or `$ko-check` in `codex`, has a subagent that did not write
the changes check them once against the project's instructions, such as `AGENTS.md`. The agent then
fixes what it accepts, and tells you what it rejected and why. The check uses the agent's own login.

```text
/ko-check                 # the uncommitted changes
/ko-check main            # whatever differs from main
/ko-check doc/design.md   # the whole file
```

`/ko-review` runs this check before its first turn.

## During the review

1. Do not edit the workspace's files while the reviewer runs: a change discards the reviewer's
   answer, and the agent has to ask again. Staging and committing do not discard it.
1. An approval covers the working files. The index can hold an earlier version that no reviewer
   approved, so check what is staged before you commit.
1. The agent reports each turn, and asks you about what only you can decide. Codex asks in its
   replies, since it has no question tool outside Plan mode.
1. The reviewer's suggestions, such as a simpler design, a broken project rule or an unclear phrase,
   do not block approval. The agent adopts or disputes them, and lists the adopted ones that changed
   the design.
1. A review without an approval ends after the reviewer's twelfth answer.

## Reading a review afterwards

Run these in a session of the same workspace:

```sh
ko-review list                  # the workspace's reviews, with their ids
ko-review transcript REVIEW_ID  # every turn
ko-review diff REVIEW_ID        # what changed since the approved turn, or else since the last turn
```

`ko-review diff REVIEW_ID --from 1 --to 2` compares the files that the reviewer read in two turns.

The reviews are in the workspace's persistent volume. Starting a review deletes those not updated
for 30 days.

[ko-review/doc/design.md](../ko-review/doc/design.md) describes the cycle, every command and the
stored files.
