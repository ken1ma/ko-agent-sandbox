//! `ko-sandbox-png-to-dibv5 <most-bytes>` reads a PNG on stdin and writes it to stdout as the bitmap that the
//! Windows clipboard relay stores beside the PNG, in the clipboard's `CF_DIBV5` format (`ClipboardRelay.sandboxBitmap`
//! says why the relay runs this program in the sandbox).
//!
//! - The bitmap is the one that Chromium writes to the clipboard (`CreateDIBV5ImageDataFromN32SkBitmap` in
//!   `skia/ext/skia_utils_win.cc`), since programs that paste an image copied in a browser read that layout: a
//!   124-byte `BITMAPV5HEADER` for 32 bits a pixel, then the rows bottom-up, each pixel as blue, green, red and
//!   alpha, with the three colors multiplied by the alpha.
//! - The relay accepts only this header and exactly the bytes it announces (`ClipboardRelay.isStorableBitmap`), so
//!   `ClipboardBitmapTest` compares this program's output with the relay's own header.
//! - A bitmap of more than `<most-bytes>` is refused before the PNG's pixels are decoded. The relay passes the
//!   most that it reads, so a large image costs neither a conversion nor a transfer.
//! - The program converts only the default image of an animated PNG.
//! - The samples go into the bitmap as the PNG holds them: a gamma or a color profile in the PNG is not applied. A
//!   program that pastes the bitmap can therefore show such an image in other colors than one that pastes the PNG.
//!
//! Exit status: 0 with the bitmap written, 1 with a reason on stderr and nothing written, 64 for other arguments.

use std::io::{Cursor, Read, Write};
use std::process::ExitCode;

const HEADER_BYTES: usize = 124;
const BI_RGB: u32 = 0;
const ALPHA_MASK: u32 = 0xff00_0000;
/// `LCS_WINDOWS_COLOR_SPACE`, the characters `Win `.
const WINDOWS_COLOR_SPACE: u32 = 0x5769_6e20;
/// `LCS_GM_IMAGES`.
const INTENT_IMAGES: u32 = 4;

/// The `BITMAPV5HEADER` of a `width` by `height` bitmap. Every field that is absent here is zero. A positive
/// height says that the rows run bottom-up; Chromium records that not every program reads a negative one.
fn header(width: u32, height: u32) -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    let mut field =
        |offset: usize, bytes: &[u8]| header[offset..offset + bytes.len()].copy_from_slice(bytes);
    field(0, &(HEADER_BYTES as u32).to_le_bytes()); // bV5Size
    field(4, &width.to_le_bytes()); // bV5Width
    field(8, &height.to_le_bytes()); // bV5Height
    field(12, &1u16.to_le_bytes()); // bV5Planes
    field(14, &32u16.to_le_bytes()); // bV5BitCount
    field(16, &BI_RGB.to_le_bytes()); // bV5Compression
    field(52, &ALPHA_MASK.to_le_bytes()); // bV5AlphaMask
    field(56, &WINDOWS_COLOR_SPACE.to_le_bytes()); // bV5CSType
    field(108, &INTENT_IMAGES.to_le_bytes()); // bV5Intent
    header
}

/// One pixel as the bitmap holds it. Each color rounds to the nearest value, so an opaque pixel keeps its colors.
fn premultiplied_bgra(red: u8, green: u8, blue: u8, alpha: u8) -> [u8; 4] {
    let scaled = |color: u8| ((u32::from(color) * u32::from(alpha) + 127) / 255) as u8;
    [scaled(blue), scaled(green), scaled(red), alpha]
}

fn bitmap(png: &[u8], most_bytes: u64) -> Result<Vec<u8>, String> {
    let mut decoder = png::Decoder::new(Cursor::new(png));
    // Eight bits a sample, a palette as its colors, and a tRNS chunk as alpha.
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder
        .read_info()
        .map_err(|error| format!("cannot decode the PNG: {error}"))?;
    let (width, height) = (reader.info().width, reader.info().height);
    // A positive i32 each, as the header's fields are.
    if i32::try_from(width).is_err() || i32::try_from(height).is_err() {
        return Err(format!(
            "a {width}x{height} image does not fit the bitmap's header"
        ));
    }
    let pixel_bytes = u64::from(width) * u64::from(height) * 4;
    let bitmap_bytes = HEADER_BYTES as u64 + pixel_bytes;
    if bitmap_bytes > most_bytes {
        return Err(format!(
            "the {width}x{height} bitmap takes {bitmap_bytes} bytes, more than {most_bytes}"
        ));
    }
    let decoded_bytes = reader
        .output_buffer_size()
        .ok_or("the decoded image does not fit in memory")?;
    let mut decoded = vec![0u8; decoded_bytes];
    let frame = reader
        .next_frame(&mut decoded)
        .map_err(|error| format!("cannot decode the PNG: {error}"))?;
    if (frame.width, frame.height) != (width, height) || frame.bit_depth != png::BitDepth::Eight {
        return Err(format!(
            "the decoder returned a {}x{} image at {:?} bits",
            frame.width, frame.height, frame.bit_depth
        ));
    }
    let samples = frame.color_type.samples();
    let pixel: fn(&[u8]) -> [u8; 4] = match frame.color_type {
        png::ColorType::Grayscale => |gray| premultiplied_bgra(gray[0], gray[0], gray[0], 0xff),
        png::ColorType::GrayscaleAlpha => {
            |gray| premultiplied_bgra(gray[0], gray[0], gray[0], gray[1])
        }
        png::ColorType::Rgb => |rgb| premultiplied_bgra(rgb[0], rgb[1], rgb[2], 0xff),
        png::ColorType::Rgba => |rgba| premultiplied_bgra(rgba[0], rgba[1], rgba[2], rgba[3]),
        png::ColorType::Indexed => {
            return Err("the decoder left the palette unexpanded".to_string());
        }
    };
    let (width, height) = (width as usize, height as usize);
    let mut bitmap = vec![0u8; HEADER_BYTES + pixel_bytes as usize];
    bitmap[..HEADER_BYTES].copy_from_slice(&header(width as u32, height as u32));
    let rows = decoded[..width * height * samples].chunks_exact(width * samples);
    let bottom_up = bitmap[HEADER_BYTES..].chunks_exact_mut(width * 4).rev();
    for (row, stored) in rows.zip(bottom_up) {
        for (source, target) in row.chunks_exact(samples).zip(stored.as_chunks_mut::<4>().0) {
            *target = pixel(source);
        }
    }
    Ok(bitmap)
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let most_bytes = match arguments.as_slice() {
        [most] if !most.is_empty() && most.bytes().all(|byte| byte.is_ascii_digit()) => {
            most.parse::<u64>().ok()
        }
        _ => None,
    };
    let Some(most_bytes) = most_bytes else {
        eprintln!("usage: ko-sandbox-png-to-dibv5 <most-bytes> < image.png > image.dibv5");
        return ExitCode::from(64);
    };
    let mut png = Vec::new();
    let converted = std::io::stdin()
        .read_to_end(&mut png)
        .map_err(|error| format!("reading stdin: {error}"))
        .and_then(|_| bitmap(&png, most_bytes))
        .and_then(|bitmap| {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&bitmap)
                .and_then(|()| stdout.flush())
                .map_err(|error| format!("writing stdout: {error}"))
        });
    match converted {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("ko-sandbox-png-to-dibv5: {reason}");
            ExitCode::FAILURE
        }
    }
}
