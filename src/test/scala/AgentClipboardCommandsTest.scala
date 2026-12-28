// Tests that the image's clipboard shim serves the commands that the image's Claude Code runs to paste an image and to
// copy a reply.
//
// An agent update can spell a command differently, and the shim refuses a spelling it does not know. Claude Code
// then reports "no image in clipboard", or a copy that never reaches the host, with nothing that mentions the shim.
// The suite presses Ctrl+V and runs /copy in the installed Claude Code, with logging wrappers around the installed
// shim, so such an update fails here first.
//
// Claude Code 2.1.346 ships its code as bytecode, from which no command can be read, so the suite runs it instead. The
// suite does not run the screenshot copy, which no key sent through a pseudo-terminal started: doc/plan-clipboard.md
// ("Agents") records its form, and ClipboardRelayTest runs it through the shim.
//
// The suite covers no other agent. Copilot, the other agent whose commands could change unseen, runs only text copies
// through the shim, from functions of its native module that the suite would have to load through node.
//
// The session test runs only under testWithPodman, like the other container-launching suites (WithPodman has the
// condition):
//
//     sbt "testWithPodman *AgentClipboardCommandsTest"

package agentsandbox.launcher

import java.nio.file.{Files, Path}

import WithPodman.*

class AgentClipboardCommandsTest extends munit.FunSuite:

  override val munitTimeout = scala.concurrent.duration.Duration(15, "min")

  /** Starts a relay stand-in that answers as the relay does for a clipboard that holds a PNG, appends each request
    * line to `requests`, and keeps a copy's text in `copied` or `primary`. Writes a wrapper for each shim name that
    * runs the shim and appends `start <command>`, then `<exit> <command>`, to the file that CLIPBOARD_CALLS names.
    * Writes a home whose Claude Code opens at its prompt with no login and no network, holding one conversation.
    * Arguments: the relay's directory, then the scratch directory. */
  private val Setup =
    """d=$1 t=$2
      |mkdir -p -m 700 "$d" && mkfifo -m 600 "$d/req" "$d/rsp" || exit 1
      |cat > "$d/stand-in" <<'EOF'
      |while :; do
      |  {
      |    IFS= read -r line
      |    printf '%s\n' "$line" >> "$0/requests"
      |    case $line in
      |      types) echo image/png > "$0/rsp" ;;
      |      'get image/png') echo 'the PNG' > "$0/rsp" ;;
      |      'set '*) cat > "$0/copied"; echo ok > "$0/rsp" ;;
      |      'primary '*) cat > "$0/primary"; echo ok > "$0/rsp" ;;
      |      *) : > "$0/rsp" ;;
      |    esac
      |  } < "$0/req"
      |done
      |EOF
      |nohup sh -c ". $d/stand-in" "$d" >/dev/null 2>&1 </dev/null &
      |mkdir -p "$t/bin" "$t/home/w" || exit 1
      |for name in xclip xsel wl-paste wl-copy; do
      |  # A command logged only once it ended could still be running when the driver stops.
      |  sed "s/NAME/$name/g" > "$t/bin/$name" <<'EOF' && chmod +x "$t/bin/$name" || exit 1
      |#!/bin/sh
      |echo "start NAME $*" >> "$CLIPBOARD_CALLS"
      |/usr/local/bin/NAME "$@"
      |status=$?
      |echo "$status NAME $*" >> "$CLIPBOARD_CALLS"
      |exit $status
      |EOF
      |done
      |# Claude Code asks whether to use the key in ANTHROPIC_API_KEY until the key's last 20 characters are approved.
      |key=sk-ant-api03-placeholder-placeholder-placeholder-placeholder-placeholder-placeholderAA
      |printf '%s' "$key" > "$t/key"
      |printf '{"hasCompletedOnboarding":true,"customApiKeyResponses":{"approved":["%s"],"rejected":[]},%s}' \
      |  "$(printf '%s' "$key" | tail -c 20)" "\"projects\":{\"$t/home/w\":{\"hasTrustDialogAccepted\":true}}" \
      |  > "$t/home/.claude.json"
      |# A one-turn conversation that `claude --continue` opens, so that /copy has a reply to copy without a model.
      |projects="$t/home/projects/$(printf '%s' "$t/home/w" | sed 's/[^A-Za-z0-9]/-/g')"
      |session=11111111-2222-4333-8444-555555555555
      |line='{"type":"%s","uuid":"%s","parentUuid":%s,"sessionId":"%s","cwd":"%s","timestamp":"%s",'
      |line="$line"'"isSidechain":false,"userType":"external","message":%s}\n'
      |mkdir -p "$projects" && {
      |  printf "$line" user aaaaaaaa-0000-4000-8000-000000000001 null "$session" "$t/home/w" 2026-12-14T00:00:00Z \
      |    '{"role":"user","content":"Say hello"}'
      |  printf "$line" assistant aaaaaaaa-0000-4000-8000-000000000002 '"aaaaaaaa-0000-4000-8000-000000000001"' \
      |    "$session" "$t/home/w" 2026-12-14T00:00:01Z \
      |    '{"id":"msg_0","type":"message","role":"assistant","model":"claude-opus-5-5","stop_reason":"end_turn",'\
      |'"content":[{"type":"text","text":"the copied reply"}],"usage":{"input_tokens":1,"output_tokens":1}}'
      |} > "$projects/$session.jsonl" || exit 1
      |cat > "$t/drive.py" <<'EOF'
      |import base64, os, re, sys, time
      |from pseudo_terminal import Terminal
      |scratch, action, calls = sys.argv[1:4]
      |# The image's CLAUDE_CONFIG_DIR would choose the session's own Claude Code configuration.
      |env = {
      |    name: value for name, value in os.environ.items()
      |    if name not in ("DISPLAY", "WAYLAND_DISPLAY") and not name.startswith(("CLAUDE", "ANTHROPIC"))
      |}
      |env.update(dict(assignment.split("=", 1) for assignment in sys.argv[4:]))
      |env.update(
      |    HOME=scratch + "/home", CLAUDE_CONFIG_DIR=scratch + "/home", TERM="xterm-256color",
      |    PATH=scratch + "/bin:" + env["PATH"], CLIPBOARD_CALLS=calls,
      |    ANTHROPIC_API_KEY=open(scratch + "/key").read(),
      |)
      |def logged():
      |    with open(calls) as log:
      |        return log.read().splitlines()
      |terminal = Terminal(["claude"] if action == "paste" else ["claude", "--continue"], scratch + "/home/w", env)
      |try:
      |    deadline = time.monotonic() + 90
      |    if action == "paste":
      |        # A Ctrl+V before the prompt is ready runs nothing: the key repeats each second until a command starts.
      |        while not logged():
      |            if time.monotonic() > deadline:
      |                raise AssertionError(f"no command started after Ctrl+V; the screen ends: {terminal.tail()}")
      |            terminal.type("\x16")
      |            terminal.pause("Ctrl+V", 1)
      |    else:
      |        terminal.wait("the stored reply", lambda: terminal.shows("the copied reply"), 60)
      |        terminal.type("/copy")
      |        terminal.pause("the /copy command in the menu", 2)
      |        entered = terminal.type("\r")
      |        terminal.wait("the OSC 52 copy", lambda: b"\x1b]52;" in terminal.screen[entered:], 30)
      |    # A repeated Ctrl+V, or a copy after its OSC 52, can start commands later: every command must have ended, and
      |    # the log must be still for 3 seconds.
      |    seen = None
      |    while (lines := logged()) != seen or 2 * sum(line.startswith("start ") for line in lines) != len(lines):
      |        if time.monotonic() > deadline:
      |            raise AssertionError("a command logged no end within 90 seconds, still running or killed:\n" +
      |                                 "\n".join(lines))
      |        seen = lines
      |        terminal.pause("the commands' end", 3)
      |finally:
      |    terminal.close()
      |with open(scratch + "/osc52", "w") as written:
      |    for payload in re.findall(rb"\x1b\]52;[a-z]*;([A-Za-z0-9+/=]*)", bytes(terminal.screen)):
      |        written.write(base64.b64decode(payload).decode() + "\n")
      |EOF
      |""".stripMargin

  /** Presses Ctrl+V or runs /copy, then prints the commands that ended, as `<exit> <command>`. Each action logs to a
    * file of its own, so that a command of an earlier action cannot enter its log. Arguments: the relay's directory,
    * the scratch directory, `paste` or `copy`, then the variables to set. */
  private val Act =
    """d=$1 t=$2 action=$3
      |shift 3
      |calls=$(mktemp "$t/calls.XXXXXX") && : > "$d/requests" && rm -f "$d/copied" "$d/primary" || exit 1
      |PYTHONPATH=$t python3 "$t/drive.py" "$t" "$action" "$calls" "$@" || exit 1
      |sed '/^start /d' "$calls"
      |""".stripMargin

  /** Whether a logged `<exit> <command>` lists the clipboard's types or reads an image, in any spelling that the shim
    * serves: `wl-paste -l` lists as `wl-paste --list-types` does. */
  private def imageCall(call: String): Boolean =
    call.split(' ').drop(2).exists(word => Set("TARGETS", "--list-types", "-l")(word) || word.contains("image/"))

  test("a type listing or an image read is an image call in each spelling, and a text read is not"):
    val image = Vector(
      "0 xclip -selection clipboard -o -t TARGETS",
      "0 xclip -selection clipboard -o -t image/png",
      "64 wl-paste -l --primary",
      "0 wl-paste --list-types",
      "0 wl-paste -t image/png",
      "64 wl-paste --type=image/png",
    )
    val text = Vector("64 wl-paste --no-newline", "64 xclip -selection clipboard -o", "64 xsel --clipboard --output")
    assertEquals(image.filterNot(imageCall), Vector.empty)
    assertEquals(text.filter(imageCall), Vector.empty)

  test("the image's shim serves each command that the image's Claude Code runs to paste an image or copy a reply"):
    requireTestWithPodman()
    val workspaceRoot = scratchWorkspace()
    try
      // A launch without --clipboard starts no relay, so the stand-in is the only reader of the FIFOs.
      val session = launch(workspaceRoot, workspaceRoot.resolve("session.log"))
      try
        val dir = ClipboardRelay.SandboxDir
        val scratch = "/tmp/clipboard-commands"
        val setup = execSh(session, Setup, dir, scratch)
        assert(setup.ok, setup.err)
        val terminal = Files.readString(Path.of("src/test/python/pseudo_terminal.py"))
        val copiedIn = execSh(session, s"cat > $scratch/pseudo_terminal.py <<'EOF'\n${terminal}EOF\n")
        assert(copiedIn.ok, copiedIn.err)
        // Claude Code lists with xclip first, and with wl-paste first when WAYLAND_DISPLAY is set. A listing that
        // succeeds ends the search, so each case runs one program's forms.
        for (variables, program) <- Seq(Vector.empty -> "xclip", Vector("WAYLAND_DISPLAY=wayland-0") -> "wl-paste") do
          val pasted = execSh(session, Act, (Vector(dir, scratch, "paste") ++ variables)*)
          assert(pasted.ok, pasted.err)
          // Outside a WSL kernel, Ctrl+V also reads text, which the shim refuses by design: only image calls count.
          val imageCalls = pasted.text.linesIterator.toVector.filter(imageCall)
          // A command that the shim refuses exits 64, and Claude Code then tries the other program.
          assert(imageCalls.nonEmpty && imageCalls.forall(_.startsWith(s"0 $program ")), s"$variables:\n${pasted.text}")
          val requests = execSh(session, s"cat $dir/requests").text.linesIterator.toSet
          assert(Set("types", "get image/png").subsetOf(requests), s"$variables: $requests\n${pasted.text}")

        // Claude Code copies with wl-copy when WAYLAND_DISPLAY is set, which a launch with --clipboard=bidirectional
        // sets. Under a WSL kernel, as on a Windows host, Claude Code copies only through OSC 52.
        val copied = execSh(session, Act, dir, scratch, "copy", "WAYLAND_DISPLAY=wayland-0")
        assert(copied.ok, copied.err)
        val calls = copied.text.linesIterator.toVector
        val osc52 = execSh(session, s"cat $scratch/osc52").text
        if execSh(session, "grep -qi microsoft /proc/version").ok then
          assertEquals(calls, Vector.empty, "a command that Claude Code runs to copy under a WSL kernel")
          assert(osc52.linesIterator.contains("the copied reply"), s"the OSC 52 copies:\n$osc52")
        else
          assert(calls.nonEmpty && calls.forall(_.startsWith("0 wl-copy")), s"${copied.text}\nOSC 52: $osc52")
          assertEquals(execSh(session, s"cat $dir/copied").text, "the copied reply", copied.text)
          if calls.exists(_.contains("--primary")) then
            assertEquals(execSh(session, s"cat $dir/primary").text, "the copied reply", copied.text)
      finally stop(session)
    finally discard(workspaceRoot)
