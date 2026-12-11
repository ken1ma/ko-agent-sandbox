// Runs the Windows relay's PowerShell commands against the real clipboard of a Windows host, where no sandbox and no
// test suite reaches. doc/TODO-win.md, "The clipboard relay's Windows checks", lists what the run checks;
// each PASS or FAIL line starts with the number of the check there. The run replaces the clipboard's content and clears
// it at the end. On the host, from the workspace root:
//
//     sbt "Test/runMain agentsandbox.launcher.ClipboardRelayWindowsCheck"
//
// - The driver calls ClipboardRelay.host with the relay's own commands, as serveOnce does.
// - It writes its lines to log/clipboard-relay-windows-check.log, where a session's agent reads them, and exits 1
//   when a check fails.
// - The driver lives in test scope, as MeasurementReport does: a check in the shipped jar would be a command that no
//   user runs.

package agentsandbox.launcher

import java.awt.image.BufferedImage
import java.io.{ByteArrayInputStream, ByteArrayOutputStream}
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Path, Paths}
import java.util.concurrent.{CompletableFuture, TimeUnit}
import javax.imageio.ImageIO

import ClipboardRelay.{ClipboardDeclarations, Copy, CopyPng, MaxPasteBytes, Png, host, powershellCommand, types}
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

  // The open attempt in Png that a hold refuses. When the line is no longer spelled so, the check fails rather than
  // watch the attempts of a command that the relay does not run.
  private val OpenAttempt = "$open = [KoSandbox.Clip]::OpenClipboard([IntPtr]::Zero)"

  /** Png, exiting 0 only when an open attempt failed, and 3 otherwise. No hook in the shipped command reports a
    * failed attempt. */
  private def refusalReportingPng: String =
    val spelled = Png.split(java.util.regex.Pattern.quote(OpenAttempt), -1).length - 1
    require(spelled == 1, s"Png spells `$OpenAttempt` $spelled times, not once")
    Png.replace(OpenAttempt, s"$OpenAttempt; if (-not $$open) { $$refused = $$true }") +
      "; if ($refused) { exit 0 } else { exit 3 }"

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
    def run(command: String, stdin: Array[Byte] = Array.empty): (Array[Byte], Int) = host(powershell, command, stdin)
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

      set(CopyPng, sourcePng)
      check("1 types answers image/png for the registered PNG format"):
        expectTypes("image/png\n")
      check("2, 4 get returns the bytes that CopyPng stored as the registered PNG format")(sameBytes(get(), sourcePng))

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

      set(CopyPng, sourcePng.take(8) ++ Array.fill[Byte](MaxPasteBytes - 7)(0))
      check("2 a registered PNG format over MaxPasteBytes, with no bitmap beside it, reads as no image"):
        expectNoImage()

      val random = scala.util.Random(1)
      set(SetBitmap, png(image(4096, 2048)((_, _) => random.nextInt(0x1000000))))
      check("2 a bitmap whose PNG would pass MaxPasteBytes reads as no image")(expectNoImage())

      // Png makes its first OpenClipboard attempt after PowerShell starts and compiles its declarations, which takes
      // most of an uncontended run, so the holds end relative to that run. A timed release alone cannot show that the
      // hold refused an attempt, so the releasing checks run a copy of Png that reports one. The control
      // holds the clipboard past every attempt: the bitmap fallback cannot recover a PNG that CopyPng wrote. Each
      // failure carries what the holder reports, which tells a hold that ended early from one that did not block Png.
      set(CopyPng, sourcePng)
      val uncontended = Vector.fill(3)(timed(get())).sorted.apply(1)
      def whileHeld[A](releaseAfterMillis: Long)(action: () => A): (A, String) =
        val holding = hostProcess(powershellCommand(powershell, Holder))
          .redirectError(ProcessBuilder.Redirect.DISCARD)
          .start()
        try
          val opened = String(holding.getInputStream.readNBytes(4), UTF_8)
          if opened != "open" then throw IllegalStateException(s"the holder could not open the clipboard: '$opened'")
          val acting = CompletableFuture.supplyAsync(() => action())
          Thread.sleep(releaseAfterMillis)
          val alive = if holding.isAlive then "" else "the holder had exited at the release; "
          holding.getOutputStream.write('\n')
          holding.getOutputStream.close()
          val result = acting.get(60, TimeUnit.SECONDS)
          (result, alive + String(holding.getInputStream.readAllBytes(), UTF_8).trim)
        finally
          holding.destroy()
          holding.waitFor()
      check("3 the holder keeps another process from opening the clipboard"):
        val (probe, held) = whileHeld(uncontended + 1000)(() => String(run(OpenProbe)._1, UTF_8).trim)
        Option.when(probe != "refused")(s"the probe answered '$probe'; $held")
      def heldGet(releaseAfterMillis: Long): (Array[Byte], String) = whileHeld(releaseAfterMillis)(() => get())
      check(s"3 a holder past every open attempt (${uncontended + 3000} ms) leaves get with nothing"):
        val (png, held) = heldGet(uncontended + 3000)
        Option.when(png.nonEmpty):
          val which = if png.sameElements(sourcePng) then "the stored PNG" else "a PNG other than the stored one"
          s"get returned ${png.length} bytes, $which; $held"
      for releaseAfter <- Vector(uncontended + 300, uncontended + 600) do
        check(s"3 get returns the PNG after a hold, released $releaseAfter ms after the request, refused an attempt"):
          val ((png, status), held) = whileHeld(releaseAfter)(() => run(refusalReportingPng))
          val unrefused = Option.when(status != 0)(s"no open attempt was refused (exit $status)")
          sameBytes(png, sourcePng).orElse(unrefused).map(reason => s"$reason; $held")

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

  private def timed(action: => Unit): Long =
    val start = System.nanoTime()
    action
    (System.nanoTime() - start) / 1_000_000

  private def image(width: Int, height: Int)(rgb: (Int, Int) => Int): BufferedImage =
    val drawn = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
    for y <- 0 until height; x <- 0 until width do drawn.setRGB(x, y, rgb(x, y))
    drawn

  private def png(drawn: BufferedImage): Array[Byte] =
    val out = ByteArrayOutputStream()
    ImageIO.write(drawn, "png", out)
    out.toByteArray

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
