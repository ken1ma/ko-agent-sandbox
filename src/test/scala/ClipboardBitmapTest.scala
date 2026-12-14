// Runs the image's PNG converter, which the suite builds with cargo, and compares what it writes with the bitmap
// that the Windows relay accepts. The converter is Rust and the relay is Scala, so each holds its own copy of the
// header, and this suite holds the contract between the two (doc/design.md, "The image's programs: shell while
// simple, Rust otherwise").

package agentsandbox.launcher

import java.awt.image.{BufferedImage, IndexColorModel}
import java.io.ByteArrayOutputStream
import java.nio.file.{Files, Path, Paths}
import javax.imageio.{IIOImage, ImageIO, ImageWriteParam}
import javax.imageio.stream.MemoryCacheImageOutputStream

import ClipboardBitmaps.{bitmap, png}

class ClipboardBitmapTest extends munit.FunSuite:

  private val Workspace = Paths.get("container/ko-agent-sandbox/programs")

  // cargo keeps its output here between runs, under the directory that sbt's own output already makes git ignore.
  private val TargetDir = Paths.get("target/ko-sandbox-programs")

  private def onPath(program: String): Boolean =
    sys.env.getOrElse("PATH", "").split(java.io.File.pathSeparator).exists: dir =>
      Files.isExecutable(Paths.get(dir, program))

  /** The converter, built as the image builds it, or a skipped test where no cargo is. The first build downloads the
    * crates that Cargo.lock names. */
  private lazy val built: Either[String, Path] =
    val build = ProcessBuilder(
      "cargo", "build", "--locked", "--release",
      "--manifest-path", Workspace.resolve("Cargo.toml").toString, "--target-dir", TargetDir.toString,
    ).redirectErrorStream(true).start()
    val output = String(build.getInputStream.readAllBytes())
    Either.cond(build.waitFor() == 0, TargetDir.resolve("release/ko-sandbox-png-to-dibv5"), output)

  private def converter: Path =
    assume(!scala.util.Properties.isWin, "the converter runs in the image")
    assume(onPath("cargo"), "needs cargo to build the converter")
    built.fold(output => fail(s"cargo did not build the converter:\n$output"), identity)

  /** The converter's stdout and exit status for `stdin` and its arguments. */
  private def convert(stdin: Array[Byte], arguments: String*): (Array[Byte], Int) =
    val process = ProcessBuilder((converter.toString +: arguments)*)
      .redirectError(ProcessBuilder.Redirect.DISCARD).start()
    val feeder = Thread(() =>
      try
        process.getOutputStream.write(stdin)
        process.getOutputStream.close()
      catch case _: java.io.IOException => (),
    )
    feeder.start()
    val out = process.getInputStream.readAllBytes()
    (out, process.waitFor())

  private val Most = ClipboardRelay.MaxBitmapBytes.toString

  private def interlacedPng(drawn: BufferedImage): Array[Byte] =
    val writer = ImageIO.getImageWritersByFormatName("png").next()
    val settings = writer.getDefaultWriteParam
    settings.setProgressiveMode(ImageWriteParam.MODE_DEFAULT)
    val out = ByteArrayOutputStream()
    val stream = MemoryCacheImageOutputStream(out)
    writer.setOutput(stream)
    writer.write(null, IIOImage(drawn, null, null), settings)
    stream.close()
    writer.dispose()
    out.toByteArray

  private def drawn(width: Int, height: Int, kind: Int)(argb: (Int, Int) => Int): BufferedImage =
    val image = BufferedImage(width, height, kind)
    for y <- 0 until height; x <- 0 until width do image.setRGB(x, y, argb(x, y))
    image

  test("the converter writes the bitmap that the relay stores, for each kind of PNG"):
    val (width, height) = (7, 5)
    def colors(x: Int, y: Int): Int = ((x * 37 + 3) << 16) | ((y * 61 + 5) << 8) | (x * y * 7 + 11)
    val alphas = Vector(0, 1, 127, 128, 254, 255, 64)
    def stored(name: String, source: Array[Byte])(argb: (Int, Int) => Int): Unit =
      val (found, status) = convert(source, Most)
      assertEquals(status, 0, name)
      assert(ClipboardRelay.isStorableBitmap(found), name)
      assertEquals(found.toVector, bitmap(width, height)(argb).toVector, name)

    val opaque = drawn(width, height, BufferedImage.TYPE_INT_RGB)(colors)
    stored("colors", png(opaque))((x, y) => 0xff000000 | colors(x, y))
    stored("colors, interlaced", interlacedPng(opaque))((x, y) => 0xff000000 | colors(x, y))

    def translucent(x: Int, y: Int): Int = (alphas(x) << 24) | colors(x, y)
    stored("colors with alpha", png(drawn(width, height, BufferedImage.TYPE_INT_ARGB)(translucent)))(translucent)

    // A gray image's samples are compared as stored: getRGB would convert them from Java's linear gray.
    def gray(samples: BufferedImage, shift: Int)(x: Int, y: Int): Int =
      val sample = samples.getRaster.getSample(x, y, 0) >> shift
      0xff000000 | (sample << 16) | (sample << 8) | sample
    val gray8 = BufferedImage(width, height, BufferedImage.TYPE_BYTE_GRAY)
    val gray16 = BufferedImage(width, height, BufferedImage.TYPE_USHORT_GRAY)
    for y <- 0 until height; x <- 0 until width do
      gray8.getRaster.setSample(x, y, 0, x * 36 + y)
      gray16.getRaster.setSample(x, y, 0, x * 9000 + y * 300 + 77)
    stored("gray", png(gray8))(gray(gray8, 0))
    stored("gray, 16 bits a sample", png(gray16))(gray(gray16, 8))

    // A palette with alpha, which a PNG holds as PLTE and tRNS chunks.
    val entries = Vector(0xff102030, 0x80ff0000, 0x0000ff00, 0xfffefdfc)
    def channel(shift: Int): Array[Byte] = entries.map(entry => (entry >>> shift).toByte).toArray
    val palette = IndexColorModel(2, entries.length, channel(16), channel(8), channel(0), channel(24))
    val indexed = BufferedImage(width, height, BufferedImage.TYPE_BYTE_BINARY, palette)
    for y <- 0 until height; x <- 0 until width do indexed.getRaster.setSample(x, y, 0, (x + y) % entries.length)
    stored("palette with alpha", png(indexed))((x, y) => entries((x + y) % entries.length))

  test("the converter writes a 3840×2160 PNG's bitmap within the relay's limit"):
    val (width, height) = (3840, 2160)
    // Blocks of one color each, so that the PNG stays within what a request carries.
    val source = png(ClipboardBitmaps.image(width, height)((x, y) => (x / 64 * 0x030507) ^ (y / 64 * 0x0b0d11)))
    assert(source.length <= ClipboardRelay.MaxRequestBytes, source.length)
    val (found, status) = convert(source, Most)
    assertEquals(found.length -> status, (ClipboardRelay.BitmapHeaderBytes + width * height * 4) -> 0)
    assert(ClipboardRelay.isStorableBitmap(found))

  test("the converter applies no gamma: a gAMA chunk changes no byte of the bitmap"):
    val source = png(drawn(7, 5, BufferedImage.TYPE_INT_RGB)((x, y) => (x * 30 << 16) | (y * 50 << 8) | 0x7f))
    // gAMA for a gamma of 1.0, which says that the samples are linear, as a chunk after IHDR: length, type, data, CRC.
    val body = "gAMA".getBytes ++ java.nio.ByteBuffer.allocate(4).putInt(100000).array()
    val crc = java.util.zip.CRC32()
    crc.update(body)
    val chunk = java.nio.ByteBuffer.allocate(4).putInt(4).array() ++ body ++
      java.nio.ByteBuffer.allocate(4).putInt(crc.getValue.toInt).array()
    val headerEnd = 8 + 4 + 4 + 13 + 4
    val (plain, plainStatus) = convert(source, Most)
    val (linear, linearStatus) = convert(source.take(headerEnd) ++ chunk ++ source.drop(headerEnd), Most)
    assertEquals(plainStatus -> linearStatus, 0 -> 0)
    assertEquals(linear.toVector, plain.toVector)

  test("the converter refuses a bitmap past the most bytes, and writes nothing of it"):
    val source = png(drawn(4, 3, BufferedImage.TYPE_INT_RGB)((x, y) => x * y))
    val bytes = ClipboardRelay.BitmapHeaderBytes + 4 * 3 * 4
    assertEquals(convert(source, bytes.toString)._1.length -> convert(source, bytes.toString)._2, bytes -> 0)
    val (refused, status) = convert(source, (bytes - 1).toString)
    assertEquals(refused.length -> status, 0 -> 1)

  test("bytes that are no PNG fail, and anything but one decimal argument is a usage error"):
    val source = png(drawn(4, 3, BufferedImage.TYPE_INT_RGB)((x, y) => x * y))
    for bytes <- Seq(Array.empty[Byte], "PNG binary".getBytes, source.take(source.length / 2), source.drop(1)) do
      val (found, status) = convert(bytes, Most)
      assertEquals(found.length -> status, 0 -> 1, bytes.length)
    for arguments <- Seq(Seq.empty, Seq(Most, Most), Seq("12x"), Seq(""), Seq("-1"), Seq("99999999999999999999999")) do
      val (found, status) = convert(source, arguments*)
      assertEquals(found.length -> status, 0 -> 64, arguments)
