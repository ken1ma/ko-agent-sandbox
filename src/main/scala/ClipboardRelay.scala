// The relays offer the host clipboard to the sandbox on request. This file holds:
//
// - the protocol that both relays follow;
// - the POSIX relay's shell, which runs as a job of the reaper (SandboxLifecycle);
// - the Windows relay, which runs as a thread of the resident launcher.
//
// SECURITY.md, "Clipboard", says what the channel grants and withholds.

package agentsandbox.launcher

import java.io.IOException
import java.nio.{ByteBuffer, ByteOrder}
import java.nio.charset.StandardCharsets.{UTF_16LE, UTF_8}
import java.nio.file.Path

import HostCommands.{Os, findOnPath, hostProcess, relayRequest, run}
import Podman.{ExecWithInput, quoteFreeSh, serveWhileRunning}

object ClipboardRelay:

  /**
   * The directory of the channel's two FIFOs in the sandbox. The relay's first exec makes both FIFOs, so a
   * session without a relay has neither and the shim fails at once.
   *
   * - The shim opens `req` once per request and writes one line: `types`, `get image/<type>`, or
   *   `set <bytes>`, `set image/png <bytes>` or `primary <bytes>` followed by that many bytes of text or PNG.
   * - A `primary` sets a Linux host's primary selection, which a middle click pastes, and leaves the
   *   clipboard as it is. macOS and Windows have no such selection, so their relays drop the body.
   * - The shim then reads `rsp` to EOF. For `types`, the response is the MIME type or nothing. For
   *   `get`, the response is the PNG, or nothing, as for every type other than `image/png`.
   * - For `set` and `primary`, the response is one word, which the shim turns into its exit status and
   *   message:
   *   - `ok`: the host clipboard or primary selection is set, or the relay has dropped the body, as
   *     paste mode drops every copy and a macOS or Windows host drops a `primary`.
   *   - `failed`: the host's clipboard program failed.
   *   - `not-png`: the body of a `set image/png` lacks the PNG signature. Only the Windows relay
   *     checks the body ([[startsAsPng]]).
   * - The relay reads requests through an exec that ends with the FIFO's writers, whether one open of
   *   the FIFO or several that overlap. The relay parses the requests by line and count, and answers
   *   each request through an exec of its own.
   * - The sandbox therefore opens no connection to the host, and starts no process there itself.
   * - The response writer is bounded from inside the sandbox, because the host may have no `timeout`.
   *   A shim that gave up waiting therefore cannot hold the relay on a FIFO that nobody reads.
   */
  val SandboxDir = s"${SandboxWorkspace.SessionStateDir}/clipboard"

  /**
   * The most that the host reads of one exec's stream, lines and bodies together.
   *
   * - Anything in the sandbox can write the FIFO. This limit, not the writer, bounds what the host
   *   holds: the resident launcher's heap on Windows, and the clipboard program's memory on POSIX.
   * - The stream is cut here, whatever a request declares.
   * - The relay refuses a `set` or `primary` whose count passes this limit. The largest text copy a TUI makes is a
   *   transcript, well under a megabyte.
   * - The relay sends no response to a request that passes this limit. The shim has the same limit, and
   *   fails a longer copy, text or PNG, before it sends the request.
   * - The relay copies only a whole body, so neither the cut nor a writer that stopped short puts part
   *   of a body on the clipboard.
   * - A request that the grammar refuses ends the reading of the stream, and the rest of the stream
   *   stays unread.
   */
  val MaxRequestBytes = 16 * 1024 * 1024

  /**
   * The most that the Windows relay reads of one host command's output, and of the registered `PNG` format's handle.
   *
   * - Any host program can put a format of any size on the clipboard, and the resident launcher holds the whole
   *   response before writing it to `rsp`. This limit bounds that heap.
   * - A paste is bounded as a copy is ([[MaxRequestBytes]]): a response past it reads as no image.
   * - The POSIX relay streams the clipboard program's output into the response exec and holds none of it.
   */
  val MaxPasteBytes = MaxRequestBytes

  /**
   * The most that the Windows relay reads of the bitmap that the sandbox converts a copied PNG to ([[sandboxBitmap]]).
   *
   * - A bitmap takes four bytes a pixel, whatever the PNG's size: a 3840×2160 image takes 31.6 MiB and a 5120×2880
   *   image 56.3 MiB. A limit at [[MaxRequestBytes]] would refuse both bitmaps, and Paint and Edge paste nothing
   *   from a PNG stored alone (doc/design-win.md, "A copied PNG is stored with a bitmap, which the sandbox converts").
   * - Anything in the sandbox can answer the converter's exec. This limit bounds what the resident launcher holds
   *   of the answer, beside the PNG, and what PowerShell then stores.
   * - A bitmap past this limit is not stored, and the PNG is stored alone.
   */
  val MaxBitmapBytes = 64 * 1024 * 1024

  // Both functions take the directory rather than read the constant, so a test can serve a channel of
  // its own. A suite on the live channel would delete the FIFOs that this session's relay holds.
  def sandboxRequestReader(sandboxDir: String = SandboxDir): String =
    Podman.fifoRequestReader(sandboxDir, Seq("req", "rsp"), "cat")

  def sandboxResponseWriter(sandboxDir: String = SandboxDir): String =
    s"timeout 10 sh -c \"cat > $sandboxDir/rsp\""

  /**
   * The POSIX relay, `clipboard_relay <podman> <sandbox> <mode> <xclip> <wl-paste> <wl-copy>`, for the
   * reaper to run as a job.
   *
   * - The programs are [[hostBackend]]'s, as absolute paths, because the reaper's PATH is
   *   [[HostCommands.ScriptPath]], not the PATH the programs were found on.
   * - A program is empty where it is absent. All three are empty on macOS, whose osascript and pbcopy
   *   are in /usr/bin.
   * - The relay tries xclip first, and the Wayland program answers when xclip fails, as on a Wayland
   *   session without XWayland.
   * - The relay serves one request at a time, which the shim's lock guarantees.
   * - A subshell parses an exec's stream, cut at [[MaxRequestBytes]], as the requests the stream contains.
   *   [[requests]] is the same grammar in Scala, except that it refuses a short body in paste mode too.
   * - In paste mode, the relay reads a copy's body by its count, drops the body, and answers `ok` as for
   *   a copied body, because that mode is meant to drop copies.
   * - A stream with no request in it pauses the loop for a second: an exec that failed, or a writer
   *   that wrote nothing. A container that is gone, or a writer that opens and closes the FIFO, then
   *   costs one exec a second rather than a spin.
   */
  def hostShellFunctions(sandboxDir: String = SandboxDir): String =
    """# The host clipboard as five commands: is there an image, print it as PNG, set the clipboard
      |# from stdin as text or as PNG, set the primary selection from stdin as text. macOS prints the
      |# PNG as AppleScript hex («data PNGf...»), and has no primary selection.
      |# Each PNG copy stores the bytes as the host's PNG type and decodes nothing on the host.
      |clipboard_relay() {
      |  clipboard_xclip=$4
      |  clipboard_wl_paste=$5
      |  clipboard_wl_copy=$6
      |  case "$(uname -s)" in
      |    Darwin)
      |      has_image() { osascript -e 'clipboard info' 2>/dev/null | grep -q PNGf; }
      |      png() {
      |        osascript -e 'the clipboard as «class PNGf»' | LC_ALL=C sed 's/^«data PNGf//; s/»$//' | xxd -r -p
      |      }
      |      copy() { pbcopy; }
      |      copy_primary() { cat >/dev/null; }
      |      # JXA rather than AppleScript, whose `read` needs a named file; the body has no name.
      |      copy_png() {
      |        osascript -l JavaScript -e 'ObjC.import("AppKit")' \
      |          -e 'var png = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile' \
      |          -e 'var board = $.NSPasteboard.generalPasteboard' -e 'board.clearContents' \
      |          -e 'if (!board.setDataForType(png, "public.png")) throw new Error("the pasteboard refused the PNG")'
      |      }
      |      ;;
      |    *)
      |      has_image() {
      |        { { [ -n "$clipboard_xclip" ] && "$clipboard_xclip" -selection clipboard -t TARGETS -o 2>/dev/null; } ||
      |          { [ -n "$clipboard_wl_paste" ] && "$clipboard_wl_paste" -l 2>/dev/null; }; } | grep -qx image/png
      |      }
      |      png() {
      |        { [ -n "$clipboard_xclip" ] && "$clipboard_xclip" -selection clipboard -t image/png -o 2>/dev/null; } ||
      |          { [ -n "$clipboard_wl_paste" ] && "$clipboard_wl_paste" --type image/png; }
      |      }
      |      # xclip can fail after it has read the body, so the Wayland program reads its own descriptor, 6.
      |      # Without --type, wl-copy guesses a type from the text, and offers no text type for a guess
      |      # such as application/mbox.
      |      copy() {
      |        { [ -n "$clipboard_xclip" ] && "$clipboard_xclip" -selection clipboard -i 2>/dev/null; } ||
      |          { [ -n "$clipboard_wl_copy" ] && "$clipboard_wl_copy" --type text/plain <&6; }
      |      }
      |      copy_primary() {
      |        { [ -n "$clipboard_xclip" ] && "$clipboard_xclip" -selection primary -i 2>/dev/null; } ||
      |          { [ -n "$clipboard_wl_copy" ] && "$clipboard_wl_copy" --primary --type text/plain <&6; }
      |      }
      |      copy_png() {
      |        { [ -n "$clipboard_xclip" ] && "$clipboard_xclip" -selection clipboard -t image/png -i 2>/dev/null; } ||
      |          { [ -n "$clipboard_wl_copy" ] && "$clipboard_wl_copy" --type image/png <&6; }
      |      }
      |      ;;
      |  esac
      |  reply() { "$1" """.stripMargin + ExecWithInput.mkString(" ") + """ "$2" sh -c '""" +
      sandboxResponseWriter(sandboxDir) + """'; }
      |  while [ "$("$1" container inspect --format '{{.State.Running}}' "$2" 2>/dev/null)" = true ]; do
      |    "$1" """.stripMargin + ExecWithInput.mkString(" ") + """ "$2" sh -c '""" +
      sandboxRequestReader(sandboxDir) + s"""' |
      |      head -c $MaxRequestBytes | {
      |        # A line the grammar refuses ends the reading and leaves the rest of the stream unread. The
      |        # status is 1 until a request is served; `|| sleep 1` reads it.
      |        status=1
      |        while IFS= read -r line; do
      |          case "$$line" in *" "*) action=$${line%% *}; arg=$${line#* } ;; *) action=$$line; arg= ;; esac
      |          case "$$action" in
      |            set|primary)
      |              copier=copy
      |              case "$$line" in
      |                "set image/png "*) copier=copy_png; arg=$${arg#image/png } ;;
      |                "primary "*) copier=copy_primary ;;
      |              esac
      |              # Digits, no leading zero (octal to the shell, decimal to head), within the cap's
      |              # width before `[` compares: a longer number is undefined there.
      |              case "$$arg" in ''|*[!0-9]*|0?*) exit $$status ;; esac
      |              [ "$${#arg}" -le ${MaxRequestBytes.toString.length} ] || exit $$status
      |              [ "$$arg" -le $MaxRequestBytes ] || exit $$status
      |              if [ "$$3" = bidirectional ]; then
      |                # Only a whole body is copied: head -c gives no error where the writer or the cut ends it.
      |                # The file is unlinked before a byte reaches it and read through descriptors
      |                # opened first: the reaper KILLs this tree at the session's end, a copy blocked
      |                # in the clipboard program included, and a named file would outlive that.
      |                body=$$(mktemp) || exit $$status
      |                exec 3<> "$$body" 4< "$$body" 5< "$$body" 6< "$$body"
      |                rm -f "$$body" || exit $$status
      |                head -c "$$arg" >&3
      |                # Answered only for a whole body: a short one (which only a raw writer,
      |                # never the shim, sends) is dropped unanswered, so a FIFO that writer never
      |                # reads does not hold the relay. The copy's stdout is not the response pipe:
      |                # xclip forks a child that serves the selection and inherits stdout, and on
      |                # the pipe it would hold the shim's read past `ok` until the response
      |                # writer's timeout (wl-copy's child has stdout on /dev/null already).
      |                [ "$$(wc -c <&4 | tr -d ' ')" -eq "$$arg" ] &&
      |                  { if "$$copier" <&5 >/dev/null; then echo ok; else echo failed; fi; } | reply "$$1" "$$2"
      |                exec 3<&- 4<&- 5<&- 6<&-
      |              else head -c "$$arg" >/dev/null; echo ok | reply "$$1" "$$2"; fi ;;
      |            types) [ "$$line" = types ] || exit $$status; { has_image && echo image/png; } | reply "$$1" "$$2" ;;
      |            get) [ "$$line" != get ] || exit $$status; { [ "$$arg" = image/png ] && png; } | reply "$$1" "$$2" ;;
      |            *) exit $$status ;;
      |          esac
      |          status=0
      |        done
      |        exit $$status
      |      } || sleep 1
      |  done
      |}
      |
      |""".stripMargin

  // -------------------------------------------------------------------------
  // The Windows relay
  // -------------------------------------------------------------------------
  //
  // Windows has no reaper, because the launcher stays resident there. The relay is therefore a daemon
  // thread here, and the thread ends when its loop finds the sandbox stopped. The relay runs Windows
  // PowerShell rather than pwsh: Windows PowerShell is always present, and the clipboard API demands
  // its default STA apartment.

  // Each command is passed as -EncodedCommand, as MicRelay's diagnostics are: Java's Windows argument quoting does not
  // escape a double quote inside an argument, and Png's declarations hold double quotes.
  private val PowerShellArgs = Vector("-NoProfile", "-NonInteractive", "-Sta", "-EncodedCommand")

  private[launcher] def powershellCommand(powershell: Path, command: String): Vector[String] =
    val encoded = java.util.Base64.getEncoder.encodeToString(command.getBytes(UTF_16LE))
    (powershell.toString +: PowerShellArgs) :+ encoded

  /**
   * What the host runs for the mode: PowerShell for the Windows relay, or the programs that the POSIX
   * relay calls.
   *
   * - Each program is the path that [[findOnPath]] resolved. A bare name would be searched for in the
   *   workspace root (design.md, "No repository-controlled host executable resolution").
   * - Each program has its own field rather than a name that the shell would classify. findOnPath
   *   canonicalizes, so the file need not be called `xclip`.
   * - The xclip, wl-paste and wl-copy fields are empty where the program is absent, and always on
   *   macOS.
   */
  final case class HostBackend(
    powershell: Option[Path] = None,
    xclip: String = "",
    wlPaste: String = "",
    wlCopy: String = "",
    /** The `ps` with which the reaper ends a relay's process tree. The field is empty on Windows, and where neither
      * the clipboard nor the microphone has a relay. */
    ps: String = "",
  )

  /**
   * The launcher resolves the backend before the launch makes anything, because a program missing at
   * request time would read as an empty clipboard or a successful copy.
   *
   * - On Linux, xclip serves both directions. Without xclip, the relay needs wl-paste, and wl-copy when
   *   the mode writes.
   * - macOS always has osascript and pbcopy.
   * - Linux and macOS both need the `ps` that the reaper's cleanup uses (probedPs).
   */
  def hostBackend(mode: String, os: Os, pathValue: String): Either[String, HostBackend] =
    def program(name: String): String = findOnPath(name, pathValue, os).map(_.toString).getOrElse("")
    if mode == "off" then Right(HostBackend())
    else os match
      case Os.Windows =>
        findOnPath("powershell", pathValue, os).map(path => HostBackend(powershell = Some(path)))
          .toRight(s"error: --clipboard=$mode needs powershell.exe on PATH")
      case Os.Linux =>
        probedPs(s"--clipboard=$mode", os, pathValue).flatMap: ps =>
          val found =
            HostBackend(xclip = program("xclip"), wlPaste = program("wl-paste"), wlCopy = program("wl-copy"), ps = ps)
          val reads = found.xclip.nonEmpty || found.wlPaste.nonEmpty
          val writes = found.xclip.nonEmpty || (found.wlPaste.nonEmpty && found.wlCopy.nonEmpty)
          if reads && (mode == "paste" || writes) then Right(found)
          else Left(s"error: --clipboard=$mode needs xclip or wl-clipboard installed on this host")
      case _ => probedPs(s"--clipboard=$mode", os, pathValue).map(ps => HostBackend(ps = ps))

  /**
   * The `ps` with which the reaper enumerates a relay's process tree. The launcher proves the `ps` on
   * this host before it accepts the `option` that needs a relay.
   *
   * - An absent `ps`, or a `ps` that answers `ps -A -o pid=,ppid=` with nothing, would leave a blocked
   *   clipboard program or a recorder alive after the session. The cleanup would silently end only the
   *   job itself. A BusyBox built without CONFIG_DESKTOP has a `ps` without `-o`.
   * - The proof is this launcher's own row in exactly the output that the reaper parses: the launcher's
   *   pid, and its parent's pid when the JVM knows the parent.
   */
  def probedPs(option: String, os: Os, pathValue: String): Either[String, String] =
    findOnPath("ps", pathValue, os).map(_.toString)
      .toRight(s"error: $option needs ps on PATH; the reaper ends the relay's processes with it")
      .flatMap: ps =>
        val me = ProcessHandle.current
        val listed =
          try Some(run(ps, "-A", "-o", "pid=,ppid="))
          catch case _: IOException => None
        val own = listed.filter(_.ok).toVector.flatMap(_.text.linesIterator).map(_.trim.split("\\s+")).exists: row =>
          row.length == 2 && row(0) == me.pid.toString
            && me.parent.map[Boolean](parent => row(1) == parent.pid.toString).orElse(row(1).forall(_.isDigit))
        if own then Right(ps)
        else
          Left(
            s"error: $option needs a ps answering `ps -A -o pid=,ppid=`, which $ps did not; put procps's or the " +
              "system's ps ahead of it on PATH",
          )

  // The registered "PNG" format comes first, as stored, and a bitmap is encoded as PNG otherwise. Windows synthesizes
  // no bitmap from "PNG", so a "PNG" that copyPng stored without a bitmap would otherwise read as no image.
  private val HasImage =
    "Add-Type -AssemblyName System.Windows.Forms; " +
      "if ([System.Windows.Forms.Clipboard]::ContainsData('PNG') -or " +
      "[System.Windows.Forms.Clipboard]::ContainsImage()) { 'image/png' }"

  //
  // The "PNG" format is read as the raw bytes of its clipboard handle, never through WinForms' GetData: GetData
  // deserializes a custom format whose bytes start with its serialized-object header, whichever program put them
  // there (Microsoft's BinaryFormatter migration guidance for WinForms). The bytes go out only when they start with the
  // PNG signature, and a bitmap is the fallback.
  //
  // A handle past MaxPasteBytes is not copied, and the bitmap is encoded into a stream that cannot grow past it, whose
  // bytes go out only once the encoding succeeds. OpenClipboard fails while another window holds the clipboard
  // (Microsoft's OpenClipboard remarks), and the bitmap fallback cannot recover a PNG that copyPng stored without a
  // bitmap, so the open gets ten attempts 100 ms apart.
  private[launcher] val ClipboardDeclarations =
    Seq(
      """[DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr owner);""",
      """[DllImport("user32.dll")] public static extern bool CloseClipboard();""",
      """[DllImport("user32.dll")] public static extern bool EmptyClipboard();""",
      """[DllImport("user32.dll")] public static extern IntPtr SetClipboardData(uint format, IntPtr handle);""",
      """[DllImport("kernel32.dll")] public static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);""",
      """[DllImport("kernel32.dll")] public static extern IntPtr GlobalFree(IntPtr handle);""",
      """[DllImport("user32.dll", CharSet = CharSet.Unicode)] """ +
        """public static extern uint RegisterClipboardFormat(string name);""",
      """[DllImport("user32.dll")] public static extern bool IsClipboardFormatAvailable(uint format);""",
      """[DllImport("user32.dll")] public static extern IntPtr GetClipboardData(uint format);""",
      """[DllImport("kernel32.dll")] public static extern IntPtr GlobalLock(IntPtr handle);""",
      """[DllImport("kernel32.dll")] public static extern bool GlobalUnlock(IntPtr handle);""",
      """[DllImport("kernel32.dll")] public static extern UIntPtr GlobalSize(IntPtr handle);""",
    ).mkString(" ")

  private[launcher] val Png =
    "Add-Type -AssemblyName System.Windows.Forms; " +
      s"Add-Type -Namespace KoSandbox -Name Clip -MemberDefinition '$ClipboardDeclarations'; " +
      "$o = [System.Console]::OpenStandardOutput(); $b = $null; " +
      "$f = [KoSandbox.Clip]::RegisterClipboardFormat('PNG'); " +
      "$open = $false; if ($f -ne 0 -and [KoSandbox.Clip]::IsClipboardFormatAvailable($f)) { " +
      "for ($t = 0; -not $open -and $t -lt 10; $t++) { if ($t -gt 0) { Start-Sleep -Milliseconds 100 }; " +
      "$open = [KoSandbox.Clip]::OpenClipboard([IntPtr]::Zero) } }; " +
      "if ($open) { try { " +
      "$h = [KoSandbox.Clip]::GetClipboardData($f); $p = [KoSandbox.Clip]::GlobalLock($h); " +
      "if ($p -ne [IntPtr]::Zero) { try { $n = [KoSandbox.Clip]::GlobalSize($h).ToUInt64(); " +
      s"if ($$n -le $MaxPasteBytes) { $$b = New-Object byte[] ([int]$$n); " +
      "[System.Runtime.InteropServices.Marshal]::Copy($p, $b, 0, $b.Length) } } " +
      "finally { [void][KoSandbox.Clip]::GlobalUnlock($h) } } } " +
      "finally { [void][KoSandbox.Clip]::CloseClipboard() } }; " +
      "if ($b -and $b.Length -ge 8 -and $b[0] -eq 0x89 -and $b[1] -eq 0x50 -and $b[2] -eq 0x4E -and " +
      "$b[3] -eq 0x47 -and $b[4] -eq 0x0D -and $b[5] -eq 0x0A -and $b[6] -eq 0x1A -and $b[7] -eq 0x0A) { " +
      "$o.Write($b, 0, $b.Length) } else { " +
      "$i = [System.Windows.Forms.Clipboard]::GetImage(); if ($i) { " +
      s"$$e = New-Object byte[] $MaxPasteBytes; $$m = [System.IO.MemoryStream]::new($$e); $$m.SetLength(0); " +
      "try { $i.Save($m, [System.Drawing.Imaging.ImageFormat]::Png); $o.Write($e, 0, [int]$m.Length) } " +
      "catch { } } }; $o.Flush()"

  // `Stop` turns a Set-Clipboard failure into a nonzero exit, which the caller reads as a copy that did
  // not reach the host. Without `Stop`, the cmdlet's error is non-terminating, and PowerShell still exits 0.
  private[launcher] val Copy =
    "$ErrorActionPreference = 'Stop'; " +
      "[System.Console]::InputEncoding = [System.Text.Encoding]::UTF8; " +
      "try { Set-Clipboard -Value ([System.Console]::In.ReadToEnd()) } catch { exit 1 }"

  /**
   * Stores a PNG copy: stdin holds the PNG's `pngBytes`, then the `bitmapBytes` of the bitmap that [[sandboxBitmap]]
   * gave, which are none when it gave no bitmap.
   *
   * - The PNG goes on the clipboard as the registered "PNG" format, and is not decoded here: Clipboard.SetImage
   *   would decode sandbox-supplied bytes in a host process.
   * - The bitmap goes on as `CF_DIBV5` (17), because some programs read only a bitmap format and others only "PNG".
   *   Windows converts a `CF_DIBV5` to `CF_DIB` and `CF_BITMAP` for a program that asks for either
   *   (https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats#synthesized-clipboard-formats),
   *   and Chromium offers a page an image only when `CF_DIB` is available (`GetStandardFormatsInternal` in
   *   `ui/base/clipboard/clipboard_win.cc`).
   * - "PNG" is stored first, as Chromium's `ClipboardWin::WriteBitmap` stores it in the same file: a program may
   *   take the first format it reads, and Word reads `CF_DIBV5` wrongly.
   * - The bitmap is stored only when stdin held exactly both counts. A launcher that ended while it wrote the bitmap
   *   would otherwise leave a bitmap shorter than the pixels its header announces, which a program that pastes it
   *   would read past.
   * - Each handle is zero-filled when allocated (`GHND`, 0x42), as Chromium's are. GlobalAlloc may give more bytes
   *   than asked (Microsoft's GlobalSize remarks), and [[Png]] returns a handle's whole size to the sandbox, so
   *   bytes that this process left there would reach the sandbox.
   * - Both handles are filled before the clipboard is emptied, so a copy that fails for want of memory leaves the
   *   clipboard as it was.
   * - The formats are stored with SetClipboardData, which keeps their order, under a window of this process:
   *   EmptyClipboard on a clipboard opened without a window leaves it without an owner, and SetClipboardData then
   *   fails (Microsoft's OpenClipboard remarks). The open is retried as [[Png]]'s is.
   * - A bitmap that cannot be stored leaves the PNG stored alone, as a PNG without a bitmap is.
   */
  private[launcher] def copyPng(pngBytes: Int, bitmapBytes: Int): String =
    "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Windows.Forms; " +
      s"Add-Type -Namespace KoSandbox -Name Clip -MemberDefinition '$ClipboardDeclarations'; " +
      "try { $m = New-Object System.IO.MemoryStream; [System.Console]::OpenStandardInput().CopyTo($m); " +
      // The stream's own buffer, which is longer than what the stream holds, and not a copy of it.
      s"$$a = $$m.GetBuffer(); $$length = $$m.Length; $$n = $pngBytes; $$b = $bitmapBytes; " +
      "if ($length -lt $n) { throw 'stdin ended before the PNG did' }; " +
      "$f = [KoSandbox.Clip]::RegisterClipboardFormat('PNG'); if ($f -eq 0) { throw 'no PNG format' }; " +
      "$handle = { param($from, $count) " +
      "$h = [KoSandbox.Clip]::GlobalAlloc(0x42, [UIntPtr]::new([uint64]$count)); " +
      "if ($h -eq [IntPtr]::Zero) { throw 'no memory' }; " +
      "$p = [KoSandbox.Clip]::GlobalLock($h); " +
      "if ($p -eq [IntPtr]::Zero) { [void][KoSandbox.Clip]::GlobalFree($h); throw 'no lock' }; " +
      "[System.Runtime.InteropServices.Marshal]::Copy($a, $from, $p, $count); " +
      "[void][KoSandbox.Clip]::GlobalUnlock($h); $h }; " +
      "$png = & $handle 0 $n; $bitmap = [IntPtr]::Zero; " +
      "try { if ($b -gt 0 -and $length -eq $n + $b) { try { $bitmap = & $handle $n $b } catch { } }; " +
      "$w = New-Object System.Windows.Forms.Form; $open = $false; " +
      "for ($t = 0; -not $open -and $t -lt 10; $t++) { if ($t -gt 0) { Start-Sleep -Milliseconds 100 }; " +
      "$open = [KoSandbox.Clip]::OpenClipboard($w.Handle) }; if (-not $open) { throw 'clipboard held' }; " +
      "try { if (-not [KoSandbox.Clip]::EmptyClipboard()) { throw 'not emptied' }; " +
      // The clipboard owns a handle that it accepted, and this process frees one that it still holds.
      "if ([KoSandbox.Clip]::SetClipboardData($f, $png) -eq [IntPtr]::Zero) { throw 'not stored' }; " +
      "$png = [IntPtr]::Zero; " +
      "if ($bitmap -ne [IntPtr]::Zero -and [KoSandbox.Clip]::SetClipboardData(17, $bitmap) -ne [IntPtr]::Zero) { " +
      "$bitmap = [IntPtr]::Zero } } " +
      "finally { [void][KoSandbox.Clip]::CloseClipboard() } } " +
      "finally { foreach ($h in @($png, $bitmap)) { " +
      "if ($h -ne [IntPtr]::Zero) { [void][KoSandbox.Clip]::GlobalFree($h) } } } } catch { exit 1 }"

  // The responses to a `set` (SandboxDir).
  private val Ok = "ok".getBytes(UTF_8)
  private val Failed = "failed".getBytes(UTF_8)
  private val NotPng = "not-png".getBytes(UTF_8)

  private val ImagePng = "image/png\n".getBytes(UTF_8)

  /** The `types` response, the POSIX relay's `image/png` line or nothing. PowerShell ends the line that HasImage
    * prints with CRLF, which the shim would pass on to the agent. */
  private[launcher] def types(powershell: Path): Array[Byte] =
    if String(host(powershell, HasImage, Array.empty)._1, UTF_8).trim == "image/png" then ImagePng
    else Array.empty

  private val PngSignature = Array[Byte](0x89.toByte, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n')

  /** Whether a copied body starts with the PNG signature. copyPng stores only such a body, so the "PNG" format that
    * the relay writes holds a PNG for every program that reads it, WinForms' GetData among them (Png). */
  private[launcher] def startsAsPng(body: Array[Byte]): Boolean = body.startsWith(PngSignature)

  private[launcher] val BitmapHeaderBytes = 124

  /**
   * The `BITMAPV5HEADER` of the one bitmap that the relay stores: 32 bits a pixel, uncompressed (`BI_RGB`), the
   * alpha in each pixel's high byte, the Windows color space (`LCS_WINDOWS_COLOR_SPACE`) and rows bottom-up, which a
   * positive height says. Every other field is zero.
   *
   * - The layout is the one Chromium writes (`CreateBitmapV5HeaderForARGB8888` in `skia/ext/skia_utils_win.cc`),
   *   which programs that paste an image copied in a browser already read.
   * - The image's converter writes the same header, in Rust (`container/ko-agent-sandbox/programs/png-to-dibv5`).
   *   `ClipboardBitmapTest` compares the converter's output with this one.
   */
  private[launcher] def bitmapHeader(width: Int, height: Int): Array[Byte] =
    val header = ByteBuffer.allocate(BitmapHeaderBytes).order(ByteOrder.LITTLE_ENDIAN)
    header.putInt(0, BitmapHeaderBytes) // bV5Size
    header.putInt(4, width) // bV5Width
    header.putInt(8, height) // bV5Height
    header.putShort(12, 1) // bV5Planes
    header.putShort(14, 32) // bV5BitCount
    header.putInt(52, 0xff000000) // bV5AlphaMask
    header.putInt(56, 0x57696e20) // bV5CSType: LCS_WINDOWS_COLOR_SPACE, the characters `Win `
    header.putInt(108, 4) // bV5Intent: LCS_GM_IMAGES
    header.array()

  /**
   * Whether the sandbox's bytes are a bitmap that copyPng may store: [[bitmapHeader]] for a width and a height, then
   * exactly the four bytes a pixel that the two announce.
   *
   * Anything in the sandbox can answer the converter's exec, and Windows and the pasting program read the header.
   * So the relay compares every header byte and the length, and stores no other header. The pixels need no check:
   * each value of each byte is a color.
   */
  private[launcher] def isStorableBitmap(bitmap: Array[Byte]): Boolean =
    bitmap.length > BitmapHeaderBytes && {
      val fields = ByteBuffer.wrap(bitmap).order(ByteOrder.LITTLE_ENDIAN)
      val (width, height) = (fields.getInt(4), fields.getInt(8))
      width > 0 && height > 0 && BitmapHeaderBytes + width.toLong * height * 4 == bitmap.length
      && bitmap.startsWith(bitmapHeader(width, height))
    }

  /** The seconds that the image's converter may take. A PNG whose bitmap the relay stores converts within 0.5 s
    * (doc/design-win.md), and the shim waits 10 s for the copy's answer. */
  private val BitmapSeconds = 5

  /** The image's converter of a PNG on stdin to its bitmap on stdout, which refuses a bitmap past [[MaxBitmapBytes]]
    * before it decodes. `timeout` bounds it from inside the sandbox, as the response writer is bounded. */
  private[launcher] def bitmapCommand(podman: String, sandboxContainer: String): Vector[String] =
    (podman +: ExecWithInput :+ sandboxContainer) ++
      Vector("timeout", BitmapSeconds.toString, "ko-sandbox-png-to-dibv5", MaxBitmapBytes.toString)

  /**
   * The bitmap of a copied PNG, or nothing when the sandbox gives none that [[isStorableBitmap]] accepts.
   *
   * The relay decodes no PNG on the host, so the PNG goes back into the sandbox, where the image's converter decodes
   * it. No failure here fails the copy: an exec that cannot start or be read, an image without the converter, a PNG
   * that does not decode, a bitmap past the limit and a converter that `timeout` ends all leave the PNG stored alone.
   */
  private[launcher] def sandboxBitmap(podman: String, sandboxContainer: String, png: Array[Byte]): Array[Byte] =
    val (bitmap, status) =
      try bounded(bitmapCommand(podman, sandboxContainer), Seq(png), MaxBitmapBytes)
      catch case _: IOException => (Array.empty[Byte], -1)
    if status == 0 && isStorableBitmap(bitmap) then bitmap else Array.empty

  def startResident(powershell: Path, podman: String, sandboxContainer: String, mode: String): Unit =
    if mode != "off" then
      val thread = Thread(() => serve(powershell, podman, sandboxContainer, mode), "ko-agent-sandbox-clipboard")
      thread.setDaemon(true)
      thread.start()

  private def serve(powershell: Path, podman: String, sandboxContainer: String, mode: String): Unit =
    serveWhileRunning(podman, sandboxContainer)(() => serveOnce(powershell, podman, sandboxContainer, mode))

  /** What one request asks. */
  enum Request:
    case Types
    case Get(mime: String)
    case Set(body: Array[Byte])
    case SetPng(body: Array[Byte])
    /** Windows has no primary selection, so the relay reads the body and keeps none of it. */
    case Primary

  /**
   * The requests that one stream contains, in order. A stream is one exec's output, at most
   * [[MaxRequestBytes]]. The method stops at the first request that it cannot read, and reads nothing
   * past that request:
   *
   * - a line without its newline;
   * - a line outside the grammar;
   * - a `set` or `primary` whose count is not digits without a leading zero, within the cap's width, or a
   *   `set` whose type is other than `image/png`;
   * - a `set` or `primary` whose whole body is not in the stream, because the writer stopped short or the
   *   relay cut the stream.
   *
   * The POSIX relay parses this grammar in `hostShellFunctions`, whose comment gives the one difference.
   */
  def requests(stream: Array[Byte]): Vector[Request] =
    val found = Vector.newBuilder[Request]
    var offset = 0
    var reading = true
    while reading do
      val newline = stream.indexOf('\n'.toByte, offset)
      if newline < 0 then reading = false
      else
        def body(count: String): Option[Array[Byte]] =
          Option.when(
            agentsandbox.egress.HTTPHelper.isDecimal(count) && count.length <= MaxRequestBytes.toString.length
              && (count == "0" || !count.startsWith("0")) && newline + 1 + count.toInt <= stream.length,
          )(stream.slice(newline + 1, newline + 1 + count.toInt))
        def take(request: Array[Byte] => Request)(read: Option[Array[Byte]]): Unit =
          read match
            case Some(bytes) =>
              found += request(bytes)
              offset = newline + 1 + bytes.length
            case None => reading = false
        String(stream, offset, newline - offset, UTF_8).split(" ", 2) match
          case Array("set", typed) if typed.startsWith("image/png ") =>
            take(Request.SetPng(_))(body(typed.stripPrefix("image/png ")))
          case Array("set", count) => take(Request.Set(_))(body(count))
          case Array("primary", count) => take(_ => Request.Primary)(body(count))
          case Array("types") =>
            found += Request.Types
            offset = newline + 1
          case Array("get", mime) =>
            found += Request.Get(mime)
            offset = newline + 1
          case _ => reading = false
    found.result()

  /** Serves the requests of one exec's stream in order, and returns whether the stream held a request.
    * A stream that reaches the cap is cut there, and the method ends the exec under it. */
  private def serveOnce(powershell: Path, podman: String, sandboxContainer: String, mode: String): Boolean =
    val command = (podman +: ExecWithInput :+ sandboxContainer) ++ quoteFreeSh(sandboxRequestReader())
    val found = requests(relayRequest(command, MaxRequestBytes))
    found.foreach: request =>
      respond(podman, sandboxContainer, answer(powershell, podman, sandboxContainer, mode, request))
    found.nonEmpty

  /** Does what one request asks of the host clipboard, and returns the response. */
  private[launcher] def answer(
    powershell: Path,
    podman: String,
    sandboxContainer: String,
    mode: String,
    request: Request,
  ): Array[Byte] =
    def copied(status: Int): Array[Byte] = if status == 0 then Ok else Failed
    request match
      case Request.Set(_) | Request.SetPng(_) if mode != "bidirectional" => Ok
      case Request.Primary => Ok
      case Request.Set(body) => copied(host(powershell, Copy, body)._2)
      case Request.SetPng(body) if !startsAsPng(body) => NotPng
      case Request.SetPng(body) =>
        val bitmap = sandboxBitmap(podman, sandboxContainer, body)
        copied(host(powershell, copyPng(body.length, bitmap.length), body, bitmap)._2)
      case Request.Types => types(powershell)
      case Request.Get("image/png") => host(powershell, Png, Array.empty)._1
      case Request.Get(_) => Array.empty

  /** The PowerShell command's stdout and its exit status: Types and Get read the bytes, Set and SetPng the status. */
  private[launcher] def host(powershell: Path, command: String, stdin: Array[Byte]*): (Array[Byte], Int) =
    bounded(powershellCommand(powershell, command), stdin, MaxPasteBytes)

  /** The command's stdout and its exit status, with `stdin`'s parts written in order. Output past `mostBytes` ends
    * the command, and the result is no bytes and status -1. A read that fails ends the command too, before the
    * failure reaches the caller. */
  private def bounded(command: Seq[String], stdin: Seq[Array[Byte]], mostBytes: Int): (Array[Byte], Int) =
    val process = hostProcess(command)
      .redirectError(ProcessBuilder.Redirect.DISCARD)
      .start()
    def end(): Unit =
      process.destroyForcibly()
      process.waitFor()
      ()
    val feeder = Thread(() =>
      try
        stdin.foreach(process.getOutputStream.write)
        process.getOutputStream.close()
      catch case _: IOException => (),
    )
    feeder.start()
    val out =
      try process.getInputStream.readNBytes(mostBytes + 1)
      catch
        case ex: IOException =>
          end()
          throw ex
    if out.length > mostBytes then
      end()
      (Array.empty[Byte], -1)
    else (out, process.waitFor())

  private def respond(podman: String, sandboxContainer: String, body: Array[Byte]): Unit =
    val command = (podman +: ExecWithInput :+ sandboxContainer) ++ quoteFreeSh(sandboxResponseWriter())
    val writer = hostProcess(command)
      .redirectOutput(ProcessBuilder.Redirect.DISCARD)
      .redirectError(ProcessBuilder.Redirect.DISCARD)
      .start()
    try
      writer.getOutputStream.write(body)
      writer.getOutputStream.close()
    catch case _: IOException => ()
    writer.waitFor()
