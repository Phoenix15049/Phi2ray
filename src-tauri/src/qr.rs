//! QR codes: drawing one for a share link, and reading them from the screen or a picture.
//! Everything happens on this computer, and what is read only fills the "add" box: the user still
//! decides whether to add it.

use qrcode::{Color, EcLevel, QrCode};
use serde::Serialize;

/// A picture with more pixels than this isn't read (three 4K screens fit).
const MAX_PIXELS: usize = 50_000_000;
/// Longer than any real link; also more than one QR code can hold.
const MAX_TEXT: usize = 16 * 1024;

/// The dark squares as an SVG path on a `size` × `size` grid, with the blank border included.
#[derive(Serialize)]
pub struct Drawing {
    size: usize,
    path: String,
}

/// None when the text doesn't fit in a QR code.
pub fn draw(text: &str) -> Option<Drawing> {
    const BORDER: usize = 4;
    let code = QrCode::with_error_correction_level(text, EcLevel::L).ok()?;
    let width = code.width();
    let mut path = String::new();
    for (y, row) in code.to_colors().chunks(width).enumerate() {
        let mut x = 0;
        while x < width {
            let run = row[x..].iter().take_while(|c| **c == Color::Dark).count();
            if run > 0 {
                path.push_str(&format!("M{} {}h{run}v1h-{run}z", x + BORDER, y + BORDER));
            }
            x += run.max(1);
        }
    }
    Some(Drawing { size: width + 2 * BORDER, path })
}

/// A picture with one byte of brightness per pixel, row by row.
pub struct Picture {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

impl Picture {
    pub fn new(width: usize, height: usize, pixels: Vec<u8>) -> Result<Self, String> {
        let size = width.checked_mul(height).filter(|&n| n > 0 && n <= MAX_PIXELS).ok_or("The picture is too large.")?;
        if pixels.len() != size {
            return Err("The picture is damaged.".into());
        }
        Ok(Self { width, height, pixels })
    }
}

/// The text of every QR code in the picture.
pub fn read(picture: &Picture) -> Vec<String> {
    let mut found = Vec::new();
    // Light codes on a dark background only show up in the negative.
    for negative in [false, true] {
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(picture.width, picture.height, |x, y| {
            let value = picture.pixels[y * picture.width + x];
            if negative { 255 - value } else { value }
        });
        for grid in image.detect_grids() {
            let Ok((_, text)) = grid.decode() else { continue };
            let text = text.trim().to_string();
            if !text.is_empty() && text.len() <= MAX_TEXT && !text.contains('\0') && !found.contains(&text) {
                found.push(text);
            }
        }
        if !found.is_empty() {
            break;
        }
    }
    found
}

/// Everything on all the screens right now.
#[cfg(windows)]
pub fn capture() -> Result<Picture, String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC,
        SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
    };

    let (x, y, width, height) = unsafe {
        (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN))
    };
    let (w, h) = (usize::try_from(width).unwrap_or(0), usize::try_from(height).unwrap_or(0));
    if w == 0 || h == 0 || w.saturating_mul(h) > MAX_PIXELS {
        return Err("The screen couldn't be read.".into());
    }
    let mut pixels = vec![0u8; w * h * 4];
    let copied = unsafe {
        let screen = GetDC(null_mut());
        let memory = CreateCompatibleDC(screen);
        let bitmap = CreateCompatibleBitmap(screen, width, height);
        let old = SelectObject(memory, bitmap);
        let mut ok = BitBlt(memory, 0, 0, width, height, screen, x, y, SRCCOPY | CAPTUREBLT) != 0;
        // GetDIBits wants the bitmap out of the device context.
        SelectObject(memory, old);
        if ok {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                // Negative: rows from top to bottom.
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..std::mem::zeroed()
            };
            ok = GetDIBits(screen, bitmap, 0, height as u32, pixels.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS) == height;
        }
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(null_mut(), screen);
        ok
    };
    if !copied {
        return Err("The screen couldn't be read.".into());
    }
    let grey = pixels.chunks_exact(4)
        .map(|p| ((p[0] as u32 * 29 + p[1] as u32 * 150 + p[2] as u32 * 77) >> 8) as u8)
        .collect();
    Picture::new(w, h, grey)
}

/// Wayland lets no program read the screen by itself; a screenshot can be opened instead.
#[cfg(not(windows))]
pub fn capture() -> Result<Picture, String> {
    Err("Reading the screen works on Windows only. Take a screenshot and open the picture instead.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drawing as a picture on a larger background, `scale` pixels per square.
    fn picture(text: &str, scale: usize, dark: u8, light: u8) -> Picture {
        let drawing = draw(text).unwrap();
        let (width, height) = (drawing.size * scale + 200, drawing.size * scale + 120);
        let mut pixels = vec![light; width * height];
        for run in drawing.path.split('M').filter(|r| !r.is_empty()) {
            let (at, rest) = run.split_once('h').unwrap();
            let (x, y) = at.split_once(' ').map(|(x, y)| (x.parse::<usize>().unwrap(), y.parse::<usize>().unwrap())).unwrap();
            let length: usize = rest.split('v').next().unwrap().parse().unwrap();
            for py in y * scale..(y + 1) * scale {
                for px in x * scale..(x + length) * scale {
                    pixels[(py + 60) * width + px + 130] = dark;
                }
            }
        }
        Picture::new(width, height, pixels).unwrap()
    }

    #[test]
    fn drawn_codes_are_read_back() {
        let link = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=reality&sni=b.example&fp=chrome&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=01ab&type=tcp#%D9%86%D8%A7%D9%85";
        assert_eq!(read(&picture(link, 4, 10, 245)), [link]);
        // Light on dark, as in a dark theme.
        assert_eq!(read(&picture(link, 3, 230, 25)), [link]);
        assert!(draw(&"x".repeat(3000)).is_none());
    }

    #[test]
    fn pictures_without_a_code_give_nothing() {
        assert!(read(&Picture::new(320, 200, vec![128; 320 * 200]).unwrap()).is_empty());
        assert!(Picture::new(10, 10, vec![0; 99]).is_err());
        assert!(Picture::new(usize::MAX, 2, vec![]).is_err());
    }
}
