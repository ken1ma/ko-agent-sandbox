# Clipboard — recorded measurements

This document records what a check on a host and sandbox sessions on that host measured about the
clipboard channel that [SECURITY.md](../../SECURITY.md#clipboard) describes.
[design-win.md](../design-win.md) keeps the measurements of a copied PNG's bitmap beside the
decision that depends on them ("A copied PNG is stored with a bitmap, which the sandbox converts").

## Windows, measured

`ClipboardRelayWindowsCheck` runs the relay's own commands against the host's clipboard, and its
header lists the six checks. Every check passed (2026-12-14). In check 3, another program held the
clipboard open for 2495 ms and so refused `Png` an open attempt, and `get image/png` returned the
PNG after that.

In sessions:

- Under `bidirectional`, Notepad pasted two lines with non-ASCII characters that `wl-copy` had
  copied (2026-12-13).
- Under `bidirectional`, three copies each of a 2560×1440 and a 5120×2880 PNG took 3.0 to 4.1 s
  and 4.4 to 5.0 s, and `get image/png` read each back unchanged (2026-12-13).
- Under `bidirectional`, a PNG body without the PNG signature failed the copy and left the host
  clipboard as it was (2026-12-12).
- Under `paste`, `wl-copy` exited 0 and left the host clipboard as it was (2026-12-12).
- Under `off`, `wl-copy` exited 1 within 4 ms (2026-12-12).
