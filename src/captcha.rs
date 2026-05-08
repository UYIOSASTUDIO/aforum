//! Server-rendered, JS-free coordinate puzzle CAPTCHA.
//!
//! The form uses an `<input type="image">`, so the browser submits
//! the click coordinates as normal form fields.  The image shows a
//! large textured panel and a smaller preview tile copied from that
//! panel; the human task is to click the matching location in the
//! large panel.  No client-side script is needed.

use image::{ExtendedColorType, ImageBuffer, ImageEncoder, Rgb, RgbImage, codecs::png::PngEncoder};
use rand_core::{OsRng, RngCore};

pub const IMG_W: u32 = 260;
pub const IMG_H: u32 = 110;

const BOARD_W: u32 = 190;
const TILE: u32 = 30;
const PREVIEW_X: u32 = 214;
const PREVIEW_Y: u32 = (IMG_H - TILE) / 2;
const TOLERANCE_PX: i64 = 9;
const VERSION: &str = "p1";

const BG: Rgb<u8> = Rgb([242, 242, 242]);
const BORDER: Rgb<u8> = Rgb([30, 30, 30]);
const MID: Rgb<u8> = Rgb([130, 130, 130]);

#[derive(Clone, Debug)]
struct Challenge {
    seed: u64,
    target_x: u32,
    target_y: u32,
}

/// Mint the persisted challenge payload.  The token table stores this
/// string server-side; the browser only receives the random token.
pub fn generate_challenge() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let seed = u64::from_le_bytes(raw[0..8].try_into().expect("slice len"));
    let mut rng = SplitMix64::new(u64::from_le_bytes(
        raw[8..16].try_into().expect("slice len"),
    ));
    let half = TILE / 2;
    let min_x = half + 8;
    let max_x = BOARD_W - half - 8;
    let min_y = half + 8;
    let max_y = IMG_H - half - 8;
    let target_x = min_x + rng.range(max_x - min_x + 1);
    let target_y = min_y + rng.range(max_y - min_y + 1);
    format!("{VERSION}:{seed:016x}:{target_x}:{target_y}")
}

/// Render the challenge payload into a PNG.
pub fn render_png(payload: &str) -> Option<Vec<u8>> {
    let challenge = Challenge::parse(payload)?;
    let mut canvas: RgbImage = ImageBuffer::from_pixel(IMG_W, IMG_H, BG);
    paint_board(&mut canvas, challenge.seed);
    draw_frame(&mut canvas, 0, 0, BOARD_W - 1, IMG_H - 1, BORDER);

    let tile_x = challenge.target_x - TILE / 2;
    let tile_y = challenge.target_y - TILE / 2;
    let mut tile = Vec::with_capacity((TILE * TILE) as usize);
    for y in 0..TILE {
        for x in 0..TILE {
            tile.push(*canvas.get_pixel(tile_x + x, tile_y + y));
        }
    }

    draw_line(&mut canvas, 202, 14, 202, IMG_H - 15, MID);
    for y in 0..TILE {
        for x in 0..TILE {
            canvas.put_pixel(PREVIEW_X + x, PREVIEW_Y + y, tile[(y * TILE + x) as usize]);
        }
    }
    draw_frame(
        &mut canvas,
        PREVIEW_X - 1,
        PREVIEW_Y - 1,
        PREVIEW_X + TILE,
        PREVIEW_Y + TILE,
        BORDER,
    );
    draw_corner_marks(&mut canvas);

    let mut bytes = Vec::with_capacity(12 * 1024);
    PngEncoder::new(&mut bytes)
        .write_image(canvas.as_raw(), IMG_W, IMG_H, ExtendedColorType::Rgb8)
        .expect("PNG encoding of an in-memory RGB buffer cannot fail");
    Some(bytes)
}

/// Validate a submitted image-click coordinate against the stored
/// target.  The tolerance accepts normal human click imprecision but
/// only inside the large panel, never on the preview tile.
pub fn verify_click(payload: &str, x: i64, y: i64) -> bool {
    let Some(challenge) = Challenge::parse(payload) else {
        return false;
    };
    if x < 0 || y < 0 || x >= BOARD_W as i64 || y >= IMG_H as i64 {
        return false;
    }
    (x - challenge.target_x as i64).abs() <= TOLERANCE_PX
        && (y - challenge.target_y as i64).abs() <= TOLERANCE_PX
}

impl Challenge {
    fn parse(payload: &str) -> Option<Self> {
        let mut parts = payload.split(':');
        if parts.next()? != VERSION {
            return None;
        }
        let seed = u64::from_str_radix(parts.next()?, 16).ok()?;
        let target_x = parts.next()?.parse().ok()?;
        let target_y = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let half = TILE / 2;
        if target_x < half
            || target_x + half >= BOARD_W
            || target_y < half
            || target_y + half >= IMG_H
        {
            return None;
        }
        Some(Self {
            seed,
            target_x,
            target_y,
        })
    }
}

fn paint_board(canvas: &mut RgbImage, seed: u64) {
    for y in 0..IMG_H {
        for x in 0..BOARD_W {
            let n = hash_u32(seed, x, y);
            let base = 218u8.saturating_add((n % 26) as u8);
            canvas.put_pixel(x, y, Rgb([base, base, base]));
        }
    }

    let mut rng = SplitMix64::new(seed ^ 0x9e37_79b9_7f4a_7c15);
    for _ in 0..70 {
        let x1 = rng.range(BOARD_W);
        let y1 = rng.range(IMG_H);
        let x2 = rng.range(BOARD_W);
        let y2 = rng.range(IMG_H);
        let shade = 40u8.saturating_add(rng.range(170) as u8);
        draw_line(canvas, x1, y1, x2, y2, Rgb([shade, shade, shade]));
    }
    for _ in 0..34 {
        let x = rng.range(BOARD_W.saturating_sub(12)) + 6;
        let y = rng.range(IMG_H.saturating_sub(12)) + 6;
        let r = 2 + rng.range(5);
        let shade = 35u8.saturating_add(rng.range(180) as u8);
        draw_ring(canvas, x, y, r, Rgb([shade, shade, shade]));
    }
}

fn draw_corner_marks(canvas: &mut RgbImage) {
    let x = PREVIEW_X - 10;
    let y = PREVIEW_Y + TILE / 2;
    draw_line(canvas, x, y, x + 5, y, BORDER);
    draw_line(canvas, x + 3, y - 3, x + 6, y, BORDER);
    draw_line(canvas, x + 3, y + 3, x + 6, y, BORDER);
}

fn draw_frame(img: &mut RgbImage, x1: u32, y1: u32, x2: u32, y2: u32, color: Rgb<u8>) {
    draw_line(img, x1, y1, x2, y1, color);
    draw_line(img, x2, y1, x2, y2, color);
    draw_line(img, x2, y2, x1, y2, color);
    draw_line(img, x1, y2, x1, y1, color);
}

fn draw_ring(img: &mut RgbImage, cx: u32, cy: u32, r: u32, color: Rgb<u8>) {
    let r2 = (r * r) as i32;
    let inner = r.saturating_sub(1);
    let inner2 = (inner * inner) as i32;
    let min_x = cx.saturating_sub(r);
    let max_x = (cx + r).min(BOARD_W - 1);
    let min_y = cy.saturating_sub(r);
    let max_y = (cy + r).min(IMG_H - 1);
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let dx = x as i32 - cx as i32;
            let dy = y as i32 - cy as i32;
            let d = dx * dx + dy * dy;
            if d <= r2 && d >= inner2 {
                img.put_pixel(x, y, color);
            }
        }
    }
}

/// Bresenham's line algorithm clipped to the CAPTCHA canvas.
fn draw_line(img: &mut RgbImage, x1: u32, y1: u32, x2: u32, y2: u32, color: Rgb<u8>) {
    let (w, h) = (img.width() as i32, img.height() as i32);
    let mut x = x1 as i32;
    let mut y = y1 as i32;
    let x_end = x2 as i32;
    let y_end = y2 as i32;
    let dx = (x_end - x).abs();
    let dy = -(y_end - y).abs();
    let sx = if x < x_end { 1 } else { -1 };
    let sy = if y < y_end { 1 } else { -1 };
    let mut err = dx + dy;

    loop {
        if x >= 0 && x < w && y >= 0 && y < h {
            img.put_pixel(x as u32, y as u32, color);
        }
        if x == x_end && y == y_end {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            x += sx;
        }
        if e2 <= dx {
            err += dx;
            y += sy;
        }
    }
}

fn hash_u32(seed: u64, x: u32, y: u32) -> u32 {
    let mut z = seed ^ ((x as u64) << 32) ^ y as u64;
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (z ^ (z >> 31)) as u32
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: u32) -> u32 {
        if upper <= 1 {
            return 0;
        }
        (self.next() % upper as u64) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_challenge_renders_and_accepts_target() {
        let payload = generate_challenge();
        let challenge = Challenge::parse(&payload).expect("valid challenge payload");

        assert!(render_png(&payload).expect("png").starts_with(b"\x89PNG"));
        assert!(verify_click(
            &payload,
            challenge.target_x as i64,
            challenge.target_y as i64
        ));
    }

    #[test]
    fn generated_challenge_rejects_far_click_and_preview_area() {
        let payload = generate_challenge();
        let challenge = Challenge::parse(&payload).expect("valid challenge payload");

        assert!(!verify_click(
            &payload,
            challenge.target_x as i64 + TOLERANCE_PX + 2,
            challenge.target_y as i64
        ));
        assert!(!verify_click(
            &payload,
            PREVIEW_X as i64 + TILE as i64 / 2,
            PREVIEW_Y as i64 + TILE as i64 / 2
        ));
    }
}
