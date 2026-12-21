//! Image loading and dimension sniffing (no image library needed).

use super::{arg_str, display_path, fs::human_size, resolve, Ctx, Output};
use crate::message::Image;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::Value;
use std::path::Path;

const MAX_IMAGE_BYTES: u64 = 15 * 1024 * 1024;

pub fn mime_for(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    Some(match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        _ => return None,
    })
}

/// Width/height from the file header for PNG, JPEG, GIF, WebP and BMP.
pub fn dimensions(b: &[u8]) -> Option<(u32, u32)> {
    let be16 =
        |i: usize| -> Option<u32> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as u32) };
    let le16 =
        |i: usize| -> Option<u32> { Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as u32) };
    let be32 =
        |i: usize| -> Option<u32> { Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)) };
    let le32 =
        |i: usize| -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?)) };

    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some((be32(16)?, be32(20)?));
    }
    if b.starts_with(b"GIF8") {
        return Some((le16(6)?, le16(8)?));
    }
    if b.starts_with(b"BM") {
        return Some((le32(18)?, (le32(22)? as i32).unsigned_abs()));
    }
    if b.len() > 30 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        return match &b[12..16] {
            b"VP8 " => Some((le16(26)? & 0x3fff, le16(28)? & 0x3fff)),
            b"VP8L" => {
                let bits = le32(21)?;
                Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
            }
            b"VP8X" => {
                let w = 1 + (b[24] as u32 | (b[25] as u32) << 8 | (b[26] as u32) << 16);
                let h = 1 + (b[27] as u32 | (b[28] as u32) << 8 | (b[29] as u32) << 16);
                Some((w, h))
            }
            _ => None,
        };
    }
    if b.starts_with(&[0xFF, 0xD8]) {
        let mut i = 2;
        while i + 9 < b.len() {
            if b[i] != 0xFF {
                i += 1;
                continue;
            }
            let marker = b[i + 1];
            if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                i += 2;
                continue;
            }
            let len = be16(i + 2)? as usize;
            if matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
                return Some((be16(i + 7)?, be16(i + 5)?));
            }
            i += 2 + len;
        }
    }
    None
}

pub type Loaded = (Image, Option<(u32, u32)>, u64);

pub fn load(path: &Path) -> Result<Loaded, String> {
    let mime = mime_for(path).ok_or("unsupported image type (png, jpg, gif, webp, bmp)")?;
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > MAX_IMAGE_BYTES {
        return Err(format!(
            "image is {} (max {})",
            human_size(meta.len()),
            human_size(MAX_IMAGE_BYTES)
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let dims = dimensions(&bytes);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok((
        Image {
            name,
            mime: mime.into(),
            data: B64.encode(&bytes),
        },
        dims,
        meta.len(),
    ))
}

pub fn view_image(args: &Value, ctx: &Ctx) -> Output {
    let Some(p) = arg_str(args, "path") else {
        return Output::err("missing 'path'");
    };
    let path = resolve(&ctx.cwd, p);
    match load(&path) {
        Ok((img, dims, size)) => {
            let d = dims
                .map(|(w, h)| format!("{w}×{h}"))
                .unwrap_or_else(|| "?×?".into());
            let shown = display_path(&ctx.cwd, &path);
            // The image itself goes into the next user message; dumping base64 into the
            // tool result (as the old version did) wastes the whole context window.
            Output {
                ok: true,
                content: format!(
                    "Loaded {shown} ({d}, {}). The image is attached in the next message.",
                    human_size(size)
                ),
                summary: format!("{d} · {}", human_size(size)),
                image: Some(img),
            }
        }
        Err(e) => Output::err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_png_and_gif() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        png.extend(640u32.to_be_bytes());
        png.extend(480u32.to_be_bytes());
        assert_eq!(dimensions(&png), Some((640, 480)));
        let gif = [b'G', b'I', b'F', b'8', b'9', b'a', 0x20, 0x00, 0x10, 0x00];
        assert_eq!(dimensions(&gif), Some((32, 16)));
    }

    #[test]
    fn sniffs_jpeg() {
        // SOI, APP0 (len 16), SOF0 with 100x200
        let mut j = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        j.extend([0u8; 14]);
        j.extend([0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0xC8, 0x00, 0x64, 0x03]);
        j.extend([0u8; 10]);
        assert_eq!(dimensions(&j), Some((100, 200)));
    }
}
