---
name: ko-check
description: >-
  Have a second reader, a subagent that did not write the changes, check them once against the
  project's instructions, such as AGENTS.md, then fix the problems you accept. Invoke it only when
  the user requests this check or when a skill running a user-requested review tells you to.
argument-hint: "[base-commit | files]"
---

# Check by a second reader

The skill's argument is the text after `/ko-check` in Claude Code, or after `$ko-check`
in the user's message in Codex. It names what to check:

- nothing: the uncommitted changes, new files included;
- a commit or a branch: the changes since it, committed or not;
- files: the whole text of these files.

1. Start one subagent with this session's model and effort, and without this conversation. Give it
   only the text below, with SCOPE replaced by what to check. Do not tell it what the changes are
   for or what you know about them.

   > Check SCOPE against the project's instructions. You did not write this text. Change no file,
   > and run only read-only git commands.
   >
   > 1. Read the project's instructions: AGENTS.md, AGENTS.override.md or CLAUDE.md at the
   >    repository's root and in each directory above a file in that scope, and the files they refer
   >    to with `@`. An instruction applies to the files below its directory. Where two conflict,
   >    follow the one nearer to the file. An AGENTS.override.md replaces the AGENTS.md beside it.
   > 2. Read every passage in that scope, and the unchanged lines around each changed one.
   > 3. Read each passage by itself, before you open any other file, and note each phrase whose
   >    meaning you had to guess. Then check the passage against every rule of the instructions that
   >    applies to it. Open other files only to check a claim or a duplication.
   >
   > Report each problem that you can support, the most serious first, with the file and line, the
   > exact text, the rule it breaks and the corrected text. Report no praise, no summary of the
   > changes, and nothing that is only a matter of taste.

2. Check each reported problem that rests on a fact, by running or reading. Fix what you accept, and
   run the tests that cover it.
3. Tell the user what you fixed, and what you rejected with the reason.
