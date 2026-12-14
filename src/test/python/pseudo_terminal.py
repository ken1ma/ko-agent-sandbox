"""A command in a pseudo-terminal, which a test drives by typing and reads by its screen. ko_sandbox_mic_test.py runs it
on the host, and AgentClipboardCommandsTest copies it into a session."""

import os
import re
import select
import signal
import subprocess
import time


def screen_text(screen):
    """A pseudo-terminal's bytes without the escape sequences, its words separated by single spaces."""
    text = re.sub(r"\x1b\[[0-9;?<>=]*[A-Za-z~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>]", "",
                  screen.decode("utf-8", "replace"))
    return " ".join(text.split())


class Terminal:
    """A command in a pseudo-terminal, read until a condition holds. Each read names the stage it waits for, and fails
    with that stage and the screen's end when the command ends or the stage times out."""

    def __init__(self, command, cwd, env):
        self.leader, follower = os.openpty()
        self.process = subprocess.Popen(
            command, cwd=cwd, env=env, stdin=follower, stdout=follower, stderr=follower, start_new_session=True,
        )
        os.close(follower)
        self.screen = bytearray()

    def read(self, stage, seconds):
        """Reads what the command printed within `seconds`."""
        if select.select([self.leader], [], [], seconds)[0]:
            try:
                chunk = os.read(self.leader, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                raise AssertionError(f"{stage}: the CLI ended first; the screen ends: {self.tail()}")
            self.screen.extend(chunk)

    def wait(self, stage, done, seconds, key=None):
        """Reads until `done()` holds; with `key`, types it meanwhile at a held key's repeat rate."""
        deadline = time.monotonic() + seconds
        while not done():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"{stage}: not seen after {seconds}s; the screen ends: {self.tail()}")
            if key is None:
                self.read(stage, min(remaining, 0.2))
            else:
                self.type(key)
                time.sleep(0.03)
                self.read(stage, 0)

    def pause(self, stage, seconds):
        """Reads for `seconds` while the CLI settles."""
        deadline = time.monotonic() + seconds
        while (remaining := deadline - time.monotonic()) > 0:
            self.read(stage, min(remaining, 0.2))

    def type(self, text):
        """Types `text`, and gives the screen's length before it, from which `shows` searches."""
        since = len(self.screen)
        os.write(self.leader, text.encode())
        return since

    def shows(self, text, since=0):
        """Whether the screen printed `text` from byte `since` on. The CLI's redraws drop spaces between words, so the
        match ignores spaces."""
        return text.replace(" ", "") in screen_text(bytes(self.screen[since:])).replace(" ", "")

    def tail(self):
        return screen_text(bytes(self.screen))[-600:]

    def close(self):
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()
        os.close(self.leader)
