// Images for the clipboard suites and the Windows check: a drawn image, its PNG, and the bitmap that the Windows
// relay stores for it, built here from the relay's own header and the pixels.

package agentsandbox.launcher

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import javax.imageio.ImageIO

object ClipboardBitmaps:

  def image(width: Int, height: Int)(rgb: (Int, Int) => Int): BufferedImage =
    val drawn = BufferedImage(width, height, BufferedImage.TYPE_INT_RGB)
    for y <- 0 until height; x <- 0 until width do drawn.setRGB(x, y, rgb(x, y))
    drawn

  def png(drawn: BufferedImage): Array[Byte] =
    val out = ByteArrayOutputStream()
    ImageIO.write(drawn, "png", out)
    out.toByteArray

  /** The stored bitmap of an image whose pixel at (x, y) is `argb`, alpha not multiplied in: the header, then the
    * rows bottom-up, each pixel as blue, green, red and alpha with the colors multiplied by the alpha and rounded to
    * the nearest value. */
  def bitmap(width: Int, height: Int)(argb: (Int, Int) => Int): Array[Byte] =
    val pixels =
      for
        y <- (0 until height).reverse
        x <- 0 until width
        pixel = argb(x, y)
        alpha = pixel >>> 24
        color <- Vector(pixel & 0xff, (pixel >>> 8) & 0xff, (pixel >>> 16) & 0xff).map(_ * alpha + 127).map(_ / 255)
          :+ alpha
      yield color.toByte
    ClipboardRelay.bitmapHeader(width, height) ++ pixels
