// Runs the Windows relay's PowerShell commands against the real clipboard of a Windows host, which no sandbox and no
// test suite can use. The run replaces the clipboard's content and clears it at the end. On the host, from the
// workspace root:
//
//     sbt "Test/runMain agentsandbox.launcher.ClipboardRelayWindowsCheck"
//
// Copy nothing until the run ends, on the host or from a sandbox session: a check then reads the copy instead of
// its own image and fails, and the run's last step clears the copy.
//
// - The driver calls ClipboardRelay.host with the relay's own commands, as serveOnce does.
// - It writes its lines to log/clipboard-relay-windows-check.log, where a session's agent reads them, and exits 1
//   when a check fails.
// - The driver lives in test scope, as MeasurementReport does: a check in the shipped jar would be a command that no
//   user runs.
//
// Each PASS or FAIL line starts with the number of its check:
//
// 1. `types` answers `image/png` for a PNG and for a bitmap only, and nothing for an empty clipboard.
// 2. `get image/png` returns the PNG's bytes as stored, and a bitmap only encoded as PNG. A PNG over MaxPasteBytes
//    with no bitmap beside it, and a bitmap whose PNG would pass that limit, each read as no image.
// 3. When another program holds the clipboard open, refuses Png an open attempt, and releases it while Png is still
//    retrying, `get image/png` still returns a PNG that the relay wrote.
// 4. copyPng without a bitmap stores only the registered "PNG" format, and Png reads the PNG back.
// 5. Copy puts UTF-8 text on the clipboard.
// 6. copyPng with a bitmap stores the "PNG" format first and CF_DIBV5 second. Png still reads the PNG's bytes, and a
//    program that reads a bitmap format gets the bitmap's pixels. A copy whose stdin ends before the bitmap does
//    stores only the "PNG" format, and a copy whose stdin ends before the PNG does fails.
//
// - serveOnce runs `types` and `get` alike under `paste` and `bidirectional`, so the run covers both modes.
// - The driver runs no sandbox, so it builds check 6's bitmap itself. ClipboardBitmapTest compares the image's
//   converter with the same bitmap.
// - doc/evidence/clipboard.md records the run's results, and what sessions on a Windows host add to them.

package agentsandbox.launcher

import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Path, Paths}
import java.util.concurrent.{CompletableFuture, Future, TimeUnit}
import javax.imageio.ImageIO

import ClipboardBitmaps.{bitmap, image, png}
import ClipboardRelay.{ClipboardDeclarations, Copy, MaxPasteBytes, Png, copyPng, host, powershellCommand, types}
import HostCommands.{Os, hostProcess}

object ClipboardRelayWindowsCheck:

  private val Clear = "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.Clipboard]::Clear()"

  // Clipboard.SetImage offers bitmap formats and no registered "PNG" format.
  private val SetBitmap =
    "$ErrorActionPreference = 'Stop'; Add-Type -AssemblyName System.Windows.Forms; " +
      "$m = New-Object System.IO.MemoryStream; [System.Console]::OpenStandardInput().CopyTo($m); $m.Position = 0; " +
      "[System.Windows.Forms.Clipboard]::SetImage((New-Object System.Drawing.Bitmap $m))"

  private val GetText =
    "Add-Type -AssemblyName System.Windows.Forms; " +
      "$b = [System.Text.Encoding]::UTF8.GetBytes([System.Windows.Forms.Clipboard]::GetText()); " +
      "$o = [System.Console]::OpenStandardOutput(); $o.Write($b, 0, $b.Length); $o.Flush()"

  private val Declarations = s"Add-Type -Namespace KoSandbox -Name Clip -MemberDefinition '$ClipboardDeclarations'"

  /** The clipboard's formats in the order that EnumClipboardFormats gives them, which is the order they were stored
    * in, then the formats that Windows converts them to. The registered "PNG" format prints as `PNG`, and every other
    * format as its number. */
  private val Formats =
    s"$Declarations; Add-Type -Namespace KoSandbox -Name Order -MemberDefinition " +
      """'[DllImport("user32.dll")] public static extern uint EnumClipboardFormats(uint format);'; """ +
      "$png = [KoSandbox.Clip]::RegisterClipboardFormat('PNG'); " +
      "if (-not [KoSandbox.Clip]::OpenClipboard([IntPtr]::Zero)) { exit 1 }; $f = 0; $found = @(); " +
      "while (($f = [KoSandbox.Order]::EnumClipboardFormats($f)) -ne 0) { " +
      "if ($f -eq $png) { $found += 'PNG' } else { $found += $f } }; " +
      "[void][KoSandbox.Clip]::CloseClipboard(); [System.Console]::Out.Write($found -join ' ')"

  /** The clipboard's image as a program that reads a bitmap format gets it, encoded as PNG. */
  private val BitmapAsPng =
    "Add-Type -AssemblyName System.Windows.Forms; $i = [System.Windows.Forms.Clipboard]::GetImage(); " +
      "if ($i) { $m = New-Object System.IO.MemoryStream; $i.Save($m, [System.Drawing.Imaging.ImageFormat]::Png); " +
      "$o = [System.Console]::OpenStandardOutput(); $o.Write($m.GetBuffer(), 0, [int]$m.Length); $o.Flush() }"

  /**
   * Holds the clipboard open, as another program may, from `open` on stdout until a line arrives on stdin. The holder
   * then prints how long it held the clipboard.
   *
   * The holder passes a hidden form's handle as the owner window, as a program with a window does. A holder that
   * passed no window did not keep another process's OpenClipboard from succeeding (Windows, 2026-12-01).
   */
  private val Holder =
    s"Add-Type -AssemblyName System.Windows.Forms; $Declarations; " +
      "if (-not [KoSandbox.Clip]::OpenClipboard(($w = New-Object System.Windows.Forms.Form).Handle)) { exit 1 }; " +
      "$s = [System.Diagnostics.Stopwatch]::StartNew(); " +
      "[System.Console]::Out.WriteLine('open'); [System.Console]::Out.Flush(); " +
      "[void][System.Console]::In.ReadLine(); [void][KoSandbox.Clip]::CloseClipboard(); " +
      "[System.Console]::Out.WriteLine(\"held $($s.ElapsedMilliseconds) ms\")"

  // One OpenClipboard attempt from another process.
  private val OpenProbe =
    s"$Declarations; " +
      "if ([KoSandbox.Clip]::OpenClipboard([IntPtr]::Zero)) { [void][KoSandbox.Clip]::CloseClipboard(); 'opened' } " +
      "else { 'refused' }"

  // The open attempt in Png that a hold refuses. When Png no longer spells the line this way, the check fails rather
  // than watch the attempts of a command that the relay does not run.
  private val OpenAttempt = "$open = [KoSandbox.Clip]::OpenClipboard([IntPtr]::Zero)"

  /** Png, writing the file `marker` at its first refused open attempt, and exiting 0 only when an attempt was
    * refused, and 3 otherwise. No hook in the shipped command reports a refused attempt. */
  private def refusalReportingPng(marker: Path): String =
    val spelled = Png.split(java.util.regex.Pattern.quote(OpenAttempt), -1).length - 1
    require(spelled == 1, s"Png spells `$OpenAttempt` $spelled times, not once")
    val path = HostCommands.powerShellPathArgument(marker.toString)
    val report =
      s"if (-not $$open -and -not $$refused) { $$refused = $$true; [System.IO.File]::WriteAllText($path, '') }"
    Png.replace(OpenAttempt, s"$OpenAttempt; $report") + "; if ($refused) { exit 0 } else { exit 3 }"

  val ReportFile: Path = Paths.get("log/clipboard-relay-windows-check.log")

  def main(args: Array[String]): Unit =
    if HostCommands.currentOs != Os.Windows then
      System.err.println("clipboard relay check: runs only on a Windows host, against its clipboard")
      sys.exit(2)
    val powershell = ClipboardRelay.hostBackend("paste", Os.Windows, HostCommands.env("PATH").getOrElse("")) match
      case Right(backend) => backend.powershell.get
      case Left(refusal) =>
        System.err.println(refusal)
        sys.exit(2)
    val lines = Vector.newBuilder[String]
    def check(name: String)(failure: => Option[String]): Unit =
      val result =
        try failure
        catch case ex: Exception => Some(ex.toString)
      val line = result.fold(s"PASS $name")(reason => s"FAIL $name: $reason")
      println(line)
      lines += line
    /** A line of the report that is neither a check's PASS nor its FAIL. */
    def note(text: String): Unit =
      val line = s"NOTE $text"
      println(line)
      lines += line
    def run(command: String, stdin: Array[Byte] = Array.empty): (Array[Byte], Int) = host(powershell, command, stdin)
    /** copyPng as serveOnce runs it: the PNG, then its bitmap or nothing. */
    def copy(png: Array[Byte], bitmap: Array[Byte] = Array.empty): Unit =
      val status = host(powershell, copyPng(png.length, bitmap.length), png, bitmap)._2
      if status != 0 then throw IllegalStateException(s"copyPng exited $status")
    def set(command: String, stdin: Array[Byte]): Unit =
      val status = run(command, stdin)._2
      if status != 0 then throw IllegalStateException(s"setting the clipboard exited $status")
    def get(): Array[Byte] = run(Png)._1
    def expectTypes(expected: String): Option[String] =
      def shown(text: String): String = text.replace("\r", "\\r").replace("\n", "\\n")
      Option(String(types(powershell), UTF_8)).filter(_ != expected).map: found =>
        s"types answered '${shown(found)}', expected '${shown(expected)}'"
    def expectNoImage(): Option[String] =
      expectTypes("image/png\n").orElse:
        Option(get()).filter(_.nonEmpty).map(png => s"get returned ${png.length} bytes")

    // A clipboard that cannot be set, or a holder that cannot open it, ends the run with the checks so far.
    try
      val source = image(64, 48)((x, y) => (x * 4 << 16) | (y * 5 << 8) | (x + y) * 2)
      val sourcePng = png(source)

      copy(sourcePng)
      check("1 types answers image/png for the registered PNG format"):
        expectTypes("image/png\n")
      check("2, 4 get returns the bytes that copyPng stored as the registered PNG format")(sameBytes(get(), sourcePng))
      check("4 copyPng without a bitmap stores only the registered PNG format"):
        Option(String(run(Formats)._1, UTF_8)).filter(_ != "PNG").map(found => s"the clipboard's formats are '$found'")

      copy(sourcePng, bitmap(source.getWidth, source.getHeight)((x, y) => 0xff000000 | source.getRGB(x, y)))
      check("6 copyPng with a bitmap stores the registered PNG format first and CF_DIBV5 (17) second"):
        Option(String(run(Formats)._1, UTF_8)).filterNot(_.startsWith("PNG 17")).map: found =>
          s"the clipboard's formats are '$found'"
      check("6 get returns the PNG's bytes when a bitmap is stored beside them")(sameBytes(get(), sourcePng))
      check("6 a program that reads a bitmap format gets the stored bitmap's pixels"):
        val found = run(BitmapAsPng)._1
        if ClipboardRelay.startsAsPng(found) then samePixels(found, source)
        else Some(s"${found.length} bytes without the PNG signature")
      check("6 a PNG copy whose stdin ends before the bitmap does stores only the registered PNG format"):
        val whole = bitmap(source.getWidth, source.getHeight)((x, y) => 0xff000000 | source.getRGB(x, y))
        val status = host(powershell, copyPng(sourcePng.length, whole.length), sourcePng, whole.dropRight(1))._2
        if status != 0 then Some(s"copyPng exited $status")
        else Option(String(run(Formats)._1, UTF_8)).filter(_ != "PNG").map(found => s"the formats are '$found'")
      check("6 a PNG copy whose stdin ends before the PNG does fails"):
        Option(run(copyPng(sourcePng.length + 1, 0), sourcePng)._2).filter(_ == 0).map(_ => "copyPng exited 0")

      set(SetBitmap, sourcePng)
      check("1 types answers image/png for a bitmap only")(expectTypes("image/png\n"))
      check("2 get returns a bitmap only encoded as PNG"):
        val found = get()
        if ClipboardRelay.startsAsPng(found) then samePixels(found, source)
        else Some(s"${found.length} bytes without the PNG signature")

      set(Clear, Array.empty)
      check("1 types answers nothing for an empty clipboard")(expectTypes(""))
      check("2 get returns nothing for an empty clipboard"):
        Option(get()).filter(_.nonEmpty).map(png => s"get returned ${png.length} bytes")

      copy(sourcePng.take(8) ++ Array.fill[Byte](MaxPasteBytes - 7)(0))
      check("2 a registered PNG format over MaxPasteBytes, with no bitmap beside it, reads as no image"):
        expectNoImage()

      val random = scala.util.Random(1)
      set(SetBitmap, png(image(4096, 2048)((_, _) => random.nextInt(0x1000000))))
      check("2 a bitmap whose PNG would pass MaxPasteBytes reads as no image")(expectNoImage())

      // Png makes its first OpenClipboard attempt only after PowerShell has started and compiled its declarations, so
      // no hold ends at a fixed time: each ends on an event.
      // - The probe's and the control's holds end when their command has exited. The control thereby holds the
      //   clipboard past every attempt: the bitmap fallback cannot recover a PNG that copyPng stored without a bitmap.
      // - The releasing check runs a copy of Png that writes a file at its first refused attempt, and its hold ends
      //   when the file appears. A hold that ended at a fixed time let a Png that started late through unrefused.
      // - Each failure includes what the holder reports, which tells a hold that ended early from one that did
      //   not block Png.
      copy(sourcePng)
      def whileHeld[A](until: Future[A] => Unit)(action: () => A): (A, String) =
        val holding = hostProcess(powershellCommand(powershell, Holder))
          .redirectError(ProcessBuilder.Redirect.DISCARD)
          .start()
        try
          val opened = String(holding.getInputStream.readNBytes(4), UTF_8)
          if opened != "open" then throw IllegalStateException(s"the holder could not open the clipboard: '$opened'")
          val acting = CompletableFuture.supplyAsync(() => action())
          until(acting)
          val alive = if holding.isAlive then "" else "the holder had exited at the release; "
          holding.getOutputStream.write('\n')
          holding.getOutputStream.close()
          val result = acting.get(60, TimeUnit.SECONDS)
          (result, alive + String(holding.getInputStream.readAllBytes(), UTF_8).trim)
        finally
          holding.destroy()
          holding.waitFor()
      // A command that outlasts the wait fails its check here, with the hold still on: a result that came only
      // after the release would not show what the command did while the clipboard was held.
      def untilExited[A](acting: Future[A]): Unit =
        acting.get(60, TimeUnit.SECONDS)
        ()
      check("3 the holder keeps another process from opening the clipboard"):
        val (probe, held) = whileHeld[String](untilExited)(() => String(run(OpenProbe)._1, UTF_8).trim)
        Option.when(probe != "refused")(s"the probe answered '$probe'; $held")
      check("3 a holder past every open attempt leaves get with nothing"):
        val (png, held) = whileHeld[Array[Byte]](untilExited)(() => get())
        Option.when(png.nonEmpty):
          val which = if png.sameElements(sourcePng) then "the stored PNG" else "a PNG other than the stored one"
          s"get returned ${png.length} bytes, $which; $held"
      check("3 get returns the PNG after a hold that refused an open attempt and then ended"):
        val marker = Files.createTempFile("clipboard-relay-check", ".refused")
        Files.delete(marker)
        // The bound ends the hold of a Png that never reports, so that the check fails rather than waits.
        def untilRefused[A](acting: Future[A]): Unit =
          val deadline = System.nanoTime() + 30L * 1000 * 1000 * 1000
          while !Files.exists(marker) && !acting.isDone && System.nanoTime() < deadline do Thread.sleep(10)
        try
          val ((png, status), held) =
            whileHeld[(Array[Byte], Int)](untilRefused)(() => run(refusalReportingPng(marker)))
          val unrefused = Option.when(status != 0)(s"no open attempt was refused (exit $status)")
          val failure = sameBytes(png, sourcePng).orElse(unrefused).map(reason => s"$reason; $held")
          if failure.isEmpty then note(s"3 the hold that refused an open attempt: $held")
          failure
        finally Files.deleteIfExists(marker)

      val text = "ko-agent-sandbox ✓ é 日本\r\nsecond line"
      check("5 Copy puts UTF-8 text on the clipboard"):
        val status = run(Copy, text.getBytes(UTF_8))._2
        if status != 0 then Some(s"Copy exited $status")
        else Option(String(run(GetText)._1, UTF_8)).filter(_ != text).map(found => s"the clipboard holds '$found'")
    catch
      case ex: Exception =>
        val line = s"FAIL the run ended early: $ex"
        println(line)
        lines += line
    check("the driver clears the clipboard"):
      Option(run(Clear)._2).filter(_ != 0).map(status => s"Clear exited $status")
    val report = lines.result()
    val saved = MeasurementReport.saved(ReportFile, report.mkString("\n"))
    println(s"report: $saved")
    sys.exit(if report.exists(_.startsWith("FAIL")) then 1 else 0)

  private def sameBytes(found: Array[Byte], expected: Array[Byte]): Option[String] =
    Option.when(!found.sameElements(expected)):
      if found.startsWith(expected) then s"the PNG's bytes followed by ${found.length - expected.length} more"
      else s"${found.length} bytes, expected ${expected.length}"

  private def samePixels(found: Array[Byte], expected: BufferedImage): Option[String] =
    Option(ImageIO.read(ByteArrayInputStream(found))) match
      case None => Some(s"${found.length} bytes that ImageIO does not decode")
      case Some(decoded) if decoded.getWidth != expected.getWidth || decoded.getHeight != expected.getHeight =>
        Some(s"a ${decoded.getWidth}x${decoded.getHeight} image, expected ${expected.getWidth}x${expected.getHeight}")
      case Some(decoded) =>
        val differing =
          for y <- 0 until expected.getHeight; x <- 0 until expected.getWidth
          if ((decoded.getRGB(x, y) ^ expected.getRGB(x, y)) & 0xffffff) != 0 yield (x, y)
        differing.headOption.map((x, y) => s"${differing.length} pixels differ, the first at ($x, $y)")
