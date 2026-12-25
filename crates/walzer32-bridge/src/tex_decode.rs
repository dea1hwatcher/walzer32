//! Pure-Rust software decoders for legacy mobile compressed texture formats
//! (ETC1 RGB8 and PVRTC v1 2bpp/4bpp RGB/RGBA) used as fallback when the host
//! GPU driver does not advertise native support.

pub const GL_COMPRESSED_RGB_S3TC_DXT1_EXT: u32 = 0x83F0;
pub const GL_COMPRESSED_RGBA_S3TC_DXT1_EXT: u32 = 0x83F1;
pub const GL_COMPRESSED_RGBA_S3TC_DXT3_EXT: u32 = 0x83F2;
pub const GL_COMPRESSED_RGBA_S3TC_DXT5_EXT: u32 = 0x83F3;
pub const GL_COMPRESSED_SRGB_S3TC_DXT1_EXT: u32 = 0x8C4C;
pub const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT: u32 = 0x8C4D;
pub const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT: u32 = 0x8C4E;
pub const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT: u32 = 0x8C4F;
pub const GL_COMPRESSED_RGB_PVRTC_4BPPV1_IMG: u32 = 0x8C00;
pub const GL_COMPRESSED_RGB_PVRTC_2BPPV1_IMG: u32 = 0x8C01;
pub const GL_COMPRESSED_RGBA_PVRTC_4BPPV1_IMG: u32 = 0x8C02;
pub const GL_COMPRESSED_RGBA_PVRTC_2BPPV1_IMG: u32 = 0x8C03;
pub const GL_ETC1_RGB8_OES: u32 = 0x8D64;
const MAX_TEXTURE_DIM: usize = 8192;

/// Returns `true` when `internal_format` carries sRGB-encoded color channels.
pub fn is_srgb_compressed_format(internal_format: u32) -> bool {
    matches!(
        internal_format,
        GL_COMPRESSED_SRGB_S3TC_DXT1_EXT
            | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT
            | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT
            | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT
    )
}

/// Returns the GL extension name providing native GPU support for a software-decodable
/// compressed internal format, or `None` if this decoder does not handle `internal_format`.
pub fn required_ext_for_compressed(internal_format: u32) -> Option<&'static str> {
    match internal_format {
        GL_ETC1_RGB8_OES => Some("GL_OES_compressed_ETC1_RGB8_texture"),
        GL_COMPRESSED_RGB_PVRTC_4BPPV1_IMG
        | GL_COMPRESSED_RGB_PVRTC_2BPPV1_IMG
        | GL_COMPRESSED_RGBA_PVRTC_4BPPV1_IMG
        | GL_COMPRESSED_RGBA_PVRTC_2BPPV1_IMG => Some("GL_IMG_texture_compression_pvrtc"),
        GL_COMPRESSED_RGB_S3TC_DXT1_EXT
        | GL_COMPRESSED_RGBA_S3TC_DXT1_EXT
        | GL_COMPRESSED_RGBA_S3TC_DXT3_EXT
        | GL_COMPRESSED_RGBA_S3TC_DXT5_EXT
        | GL_COMPRESSED_SRGB_S3TC_DXT1_EXT
        | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT
        | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT
        | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT => Some("GL_EXT_texture_compression_s3tc"),
        _ => None,
    }
}

/// Decoded RGBA8888 texture image returned by software compressed texture fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedTexture {
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

/// Dispatches software decoding for supported compressed GL internal formats.
/// Returns `None` if `internal_format` is not handled or if dimensions/data are invalid.
pub fn decode_compressed_texture(
    internal_format: u32,
    data: &[u8],
    width: usize,
    height: usize,
) -> Option<DecodedTexture> {
    let rgba = match internal_format {
        GL_ETC1_RGB8_OES => decode_etc1(data, width, height)?,
        GL_COMPRESSED_RGB_PVRTC_4BPPV1_IMG => decode_pvrtc(data, width, height, false, false)?,
        GL_COMPRESSED_RGBA_PVRTC_4BPPV1_IMG => decode_pvrtc(data, width, height, false, true)?,
        GL_COMPRESSED_RGB_PVRTC_2BPPV1_IMG => decode_pvrtc(data, width, height, true, false)?,
        GL_COMPRESSED_RGBA_PVRTC_2BPPV1_IMG => decode_pvrtc(data, width, height, true, true)?,
        GL_COMPRESSED_RGB_S3TC_DXT1_EXT | GL_COMPRESSED_SRGB_S3TC_DXT1_EXT => {
            decode_dxt1(data, width, height, false)?
        }
        GL_COMPRESSED_RGBA_S3TC_DXT1_EXT | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT => {
            decode_dxt1(data, width, height, true)?
        }
        GL_COMPRESSED_RGBA_S3TC_DXT3_EXT | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT => {
            decode_dxt3(data, width, height)?
        }
        GL_COMPRESSED_RGBA_S3TC_DXT5_EXT | GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT => {
            decode_dxt5(data, width, height)?
        }
        _ => return None,
    };
    Some(DecodedTexture { width, height, rgba })
}

// -----------------------------------------------------------------------------
// ETC1 RGB8 (OES_compressed_ETC1_RGB8_texture)
// -----------------------------------------------------------------------------

const ETC1_MODIFIERS: [[i32; 4]; 8] = [
    [2, 8, -2, -8],
    [5, 17, -5, -17],
    [9, 29, -9, -29],
    [13, 42, -13, -42],
    [18, 60, -18, -60],
    [24, 80, -24, -80],
    [33, 106, -33, -106],
    [47, 183, -47, -183],
];

#[inline]
fn extend_4_to_8(v: u8) -> i32 {
    ((v << 4) | v) as i32
}

#[inline]
fn extend_5_to_8(v: u8) -> i32 {
    ((v << 3) | (v >> 2)) as i32
}

#[inline]
fn clamp_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

#[inline]
fn sign_extend_3bit(v: u8) -> i32 {
    let val = (v & 0x7) as i32;
    if val >= 4 { val - 8 } else { val }
}

fn decode_etc1_block(block: [u8; 8], out: &mut [[u8; 4]; 16]) {
    let high = u32::from_be_bytes([block[0], block[1], block[2], block[3]]);
    let low = u32::from_be_bytes([block[4], block[5], block[6], block[7]]);

    let diff = (high & 0x2) != 0;
    let flip = (high & 0x1) != 0;
    let table0 = ((high >> 5) & 0x7) as usize;
    let table1 = ((high >> 2) & 0x7) as usize;

    let (base0, base1) = if diff {
        let r0 = ((high >> 27) & 0x1F) as u8;
        let dr = sign_extend_3bit(((high >> 24) & 0x7) as u8);
        let g0 = ((high >> 19) & 0x1F) as u8;
        let dg = sign_extend_3bit(((high >> 16) & 0x7) as u8);
        let b0 = ((high >> 11) & 0x1F) as u8;
        let db = sign_extend_3bit(((high >> 8) & 0x7) as u8);

        let r1 = (r0 as i32 + dr).clamp(0, 31) as u8;
        let g1 = (g0 as i32 + dg).clamp(0, 31) as u8;
        let b1 = (b0 as i32 + db).clamp(0, 31) as u8;
        (
            [extend_5_to_8(r0), extend_5_to_8(g0), extend_5_to_8(b0)],
            [extend_5_to_8(r1), extend_5_to_8(g1), extend_5_to_8(b1)],
        )
    } else {
        let r0 = ((high >> 28) & 0xF) as u8;
        let r1 = ((high >> 24) & 0xF) as u8;
        let g0 = ((high >> 20) & 0xF) as u8;
        let g1 = ((high >> 16) & 0xF) as u8;
        let b0 = ((high >> 12) & 0xF) as u8;
        let b1 = ((high >> 8) & 0xF) as u8;
        (
            [extend_4_to_8(r0), extend_4_to_8(g0), extend_4_to_8(b0)],
            [extend_4_to_8(r1), extend_4_to_8(g1), extend_4_to_8(b1)],
        )
    };

    // Pixel index order in ETC1 is column-major within the 4x4 block.
    for x in 0..4usize {
        for y in 0..4usize {
            let bit = x * 4 + y;
            let lsb = (low >> bit) & 1;
            let msb = (low >> (bit + 16)) & 1;
            // ETC1 pixel index map: (msb, lsb) -> {00: +small, 01: +big, 10: -small, 11: -big}
            let mod_idx = ((msb << 1) | lsb) as usize;
            let use_sub1 = if flip { y >= 2 } else { x >= 2 };
            let (base, table) = if use_sub1 { (base1, table1) } else { (base0, table0) };
            let delta = ETC1_MODIFIERS[table][mod_idx];
            out[y * 4 + x] = [
                clamp_u8(base[0] + delta),
                clamp_u8(base[1] + delta),
                clamp_u8(base[2] + delta),
                255,
            ];
        }
    }
}

/// Decodes ETC1 RGB8 into tightly packed top-down RGBA8888 (alpha = 255).
pub fn decode_etc1(data: &[u8], width: usize, height: usize) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_TEXTURE_DIM || height > MAX_TEXTURE_DIM {
        return None;
    }
    let blocks_x = width.checked_add(3)? / 4;
    let blocks_y = height.checked_add(3)? / 4;
    let required = blocks_x.checked_mul(blocks_y)?.checked_mul(8)?;
    if data.len() < required {
        return None;
    }
    let out_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut out = vec![0u8; out_len];
    let mut tile = [[0u8; 4]; 16];

    let mut offset = 0usize;
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let block: [u8; 8] = data[offset..offset + 8].try_into().ok()?;
            offset += 8;
            decode_etc1_block(block, &mut tile);
            for ty in 0..4usize {
                let y = by * 4 + ty;
                if y >= height {
                    continue;
                }
                for tx in 0..4usize {
                    let x = bx * 4 + tx;
                    if x >= width {
                        continue;
                    }
                    let dst = (y * width + x) * 4;
                    out[dst..dst + 4].copy_from_slice(&tile[ty * 4 + tx]);
                }
            }
        }
    }
    Some(out)
}

// -----------------------------------------------------------------------------
// PVRTC v1 2bpp / 4bpp (IMG_texture_compression_pvrtc)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Rgba32 {
    r: i32,
    g: i32,
    b: i32,
    a: i32,
}

#[derive(Clone, Copy)]
struct PvrtcWord {
    modulation: u32,
    color_data: u32,
}

impl PvrtcWord {
    #[inline]
    fn from_bytes(data: &[u8], word_idx: usize) -> Self {
        let base = word_idx * 8;
        let modulation = u32::from_le_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]);
        let color_data =
            u32::from_le_bytes([data[base + 4], data[base + 5], data[base + 6], data[base + 7]]);
        Self { modulation, color_data }
    }

    #[inline]
    fn punchthrough_alpha(&self) -> bool {
        (self.color_data & 1) != 0
    }

    #[inline]
    fn decode_color_a(&self) -> Rgba32 {
        let raw = (self.color_data >> 1) & 0x3FFF;
        if (self.color_data & 0x8000) != 0 {
            // Opaque RGB554
            let r = ((raw >> 9) & 0x1F) as i32;
            let g = ((raw >> 4) & 0x1F) as i32;
            let b = (raw & 0x0F) as i32;
            Rgba32 {
                r: (r << 3) | (r >> 2),
                g: (g << 3) | (g >> 2),
                b: (b << 4) | b,
                a: 255,
            }
        } else {
            // Translucent ARGB3443
            let a = ((raw >> 11) & 0x07) as i32;
            let r = ((raw >> 7) & 0x0F) as i32;
            let g = ((raw >> 3) & 0x0F) as i32;
            let b = (raw & 0x07) as i32;
            Rgba32 {
                r: (r << 4) | r,
                g: (g << 4) | g,
                b: (b << 5) | (b << 2) | (b >> 1),
                a: (a << 5) | (a << 2) | (a >> 1),
            }
        }
    }

    #[inline]
    fn decode_color_b(&self) -> Rgba32 {
        let raw = (self.color_data >> 16) & 0x7FFF;
        if (self.color_data & 0x8000_0000) != 0 {
            // Opaque RGB555
            let r = ((raw >> 10) & 0x1F) as i32;
            let g = ((raw >> 5) & 0x1F) as i32;
            let b = (raw & 0x1F) as i32;
            Rgba32 {
                r: (r << 3) | (r >> 2),
                g: (g << 3) | (g >> 2),
                b: (b << 3) | (b >> 2),
                a: 255,
            }
        } else {
            // Translucent ARGB3444
            let a = ((raw >> 12) & 0x07) as i32;
            let r = ((raw >> 8) & 0x0F) as i32;
            let g = ((raw >> 4) & 0x0F) as i32;
            let b = (raw & 0x0F) as i32;
            Rgba32 {
                r: (r << 4) | r,
                g: (g << 4) | g,
                b: (b << 4) | b,
                a: (a << 5) | (a << 2) | (a >> 1),
            }
        }
    }
}

/// Computes the Morton (Z-order) index for PVRTC block coordinates `(x, y)` in a
/// power-of-two grid of size `blocks_x * blocks_y`.
fn pvrtc_twiddle_index(mut x: usize, mut y: usize, mut blocks_x: usize, mut blocks_y: usize) -> usize {
    let mut index = 0usize;
    let mut shift = 0usize;
    while blocks_x > 1 || blocks_y > 1 {
        if blocks_y > 1 {
            index |= (y & 1) << shift;
            y >>= 1;
            blocks_y >>= 1;
            shift += 1;
        }
        if blocks_x > 1 {
            index |= (x & 1) << shift;
            x >>= 1;
            blocks_x >>= 1;
            shift += 1;
        }
    }
    index
}

#[inline]
fn lerp_colors(c00: Rgba32, c10: Rgba32, c01: Rgba32, c11: Rgba32, wx: i32, wy: i32, bx: i32, by: i32) -> Rgba32 {
    let scale = bx * by;
    let w00 = (bx - wx) * (by - wy);
    let w10 = wx * (by - wy);
    let w01 = (bx - wx) * wy;
    let w11 = wx * wy;
    Rgba32 {
        r: (c00.r * w00 + c10.r * w10 + c01.r * w01 + c11.r * w11) / scale,
        g: (c00.g * w00 + c10.g * w10 + c01.g * w01 + c11.g * w11) / scale,
        b: (c00.b * w00 + c10.b * w10 + c01.b * w01 + c11.b * w11) / scale,
        a: (c00.a * w00 + c10.a * w10 + c01.a * w01 + c11.a * w11) / scale,
    }
}

fn pvrtc_modulation_weights(
    words: &[PvrtcWord],
    blocks_x: usize,
    blocks_y: usize,
    px: usize,
    py: usize,
    bw: usize,
    bh: usize,
    two_bit: bool,
) -> (i32, bool) {
    let bx = (px / bw) % blocks_x;
    let by = (py / bh) % blocks_y;
    let lx = px % bw;
    let ly = py % bh;
    let word = words[pvrtc_twiddle_index(bx, by, blocks_x, blocks_y)];

    if !two_bit {
        let code = (word.modulation >> ((ly * 4 + lx) * 2)) & 0x3;
        return if word.punchthrough_alpha() {
            match code {
                0 => (0, false),
                1 => (4, false),
                2 => (4, true),
                _ => (8, false),
            }
        } else {
            match code {
                0 => (0, false),
                1 => (3, false),
                2 => (5, false),
                _ => (8, false),
            }
        };
    }

    // 2bpp mode: punchthrough_alpha bit doubles as modulation mode flag:
    // 0 = direct 1-bit per pixel; 1 = checkerboard bilinear interpolation.
    let bit_at = |x: usize, y: usize| -> i32 {
        let bbx = (x / bw) % blocks_x;
        let bby = (y / bh) % blocks_y;
        let blx = x % bw;
        let bly = y % bh;
        let w = words[pvrtc_twiddle_index(bbx, bby, blocks_x, blocks_y)];
        if ((w.modulation >> (bly * 8 + blx)) & 1) != 0 { 8 } else { 0 }
    };

    if !word.punchthrough_alpha() {
        return (bit_at(px, py), false);
    }

    let even_x = (lx & 1) == 0;
    let even_y = (ly & 1) == 0;
    if even_x && even_y {
        return (bit_at(px, py), false);
    }
    let width = blocks_x * bw;
    let height = blocks_y * bh;
    let weight = if even_y {
        // Odd x, even y: horizontal interpolation between left and right samples.
        let left = bit_at((px + width - 1) % width, py);
        let right = bit_at((px + 1) % width, py);
        (left + right) / 2
    } else if even_x {
        // Even x, odd y: vertical interpolation between up and down samples.
        let up = bit_at(px, (py + height - 1) % height);
        let down = bit_at(px, (py + 1) % height);
        (up + down) / 2
    } else {
        let left = bit_at((px + width - 1) % width, py);
        let right = bit_at((px + 1) % width, py);
        let up = bit_at(px, (py + height - 1) % height);
        let down = bit_at(px, (py + 1) % height);
        (left + right + up + down) / 4
    };
    (weight, false)
}

/// Decodes PVRTC v1 (2bpp or 4bpp, RGB or RGBA) into tightly packed top-down RGBA8888.
/// Validates power-of-two dimensions and minimum compressed buffer size.
pub fn decode_pvrtc(
    data: &[u8],
    width: usize,
    height: usize,
    two_bit: bool,
    has_alpha: bool,
) -> Option<Vec<u8>> {
    if width == 0
        || height == 0
        || width > MAX_TEXTURE_DIM
        || height > MAX_TEXTURE_DIM
        || !width.is_power_of_two()
        || !height.is_power_of_two()
    {
        return None;
    }
    let bw = if two_bit { 8usize } else { 4usize };
    let bh = 4usize;
    let min_w = if two_bit { 16usize } else { 8usize };
    let min_h = 8usize;
    let padded_w = width.max(min_w);
    let padded_h = height.max(min_h);
    let bpp = if two_bit { 2usize } else { 4usize };
    let required = padded_w.checked_mul(padded_h)?.checked_mul(bpp)? / 8;
    if data.len() < required {
        return None;
    }

    let blocks_x = padded_w / bw;
    let blocks_y = padded_h / bh;
    let word_count = blocks_x.checked_mul(blocks_y)?;
    let mut words = Vec::with_capacity(word_count);
    for i in 0..word_count {
        words.push(PvrtcWord::from_bytes(data, i));
    }

    let out_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut out = vec![0u8; out_len];

    let half_w = (bw / 2) as i32;
    let half_h = (bh / 2) as i32;

    for y in 0..height {
        let cy = (y as i32 - half_h).rem_euclid(padded_h as i32) as usize;
        let by0 = (cy / bh) % blocks_y;
        let by1 = (by0 + 1) % blocks_y;
        let wy = (cy % bh) as i32;

        for x in 0..width {
            let cx = (x as i32 - half_w).rem_euclid(padded_w as i32) as usize;
            let bx0 = (cx / bw) % blocks_x;
            let bx1 = (bx0 + 1) % blocks_x;
            let wx = (cx % bw) as i32;

            let w00 = words[pvrtc_twiddle_index(bx0, by0, blocks_x, blocks_y)];
            let w10 = words[pvrtc_twiddle_index(bx1, by0, blocks_x, blocks_y)];
            let w01 = words[pvrtc_twiddle_index(bx0, by1, blocks_x, blocks_y)];
            let w11 = words[pvrtc_twiddle_index(bx1, by1, blocks_x, blocks_y)];

            let ca = lerp_colors(
                w00.decode_color_a(),
                w10.decode_color_a(),
                w01.decode_color_a(),
                w11.decode_color_a(),
                wx,
                wy,
                bw as i32,
                bh as i32,
            );
            let cb = lerp_colors(
                w00.decode_color_b(),
                w10.decode_color_b(),
                w01.decode_color_b(),
                w11.decode_color_b(),
                wx,
                wy,
                bw as i32,
                bh as i32,
            );

            let (mod_w, punch_zero) =
                pvrtc_modulation_weights(&words, blocks_x, blocks_y, x, y, bw, bh, two_bit);
            let inv_w = 8 - mod_w;

            let r = clamp_u8((ca.r * inv_w + cb.r * mod_w) >> 3);
            let g = clamp_u8((ca.g * inv_w + cb.g * mod_w) >> 3);
            let b = clamp_u8((ca.b * inv_w + cb.b * mod_w) >> 3);
            let a = if !has_alpha {
                255
            } else if punch_zero {
                0
            } else {
                clamp_u8((ca.a * inv_w + cb.a * mod_w) >> 3)
            };

            let dst = (y * width + x) * 4;
            out[dst] = r;
            out[dst + 1] = g;
            out[dst + 2] = b;
            out[dst + 3] = a;
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_etc1_individual_block_decodes_expected_colors() {
        // Individual mode (diff=0, flip=0), table0=0 (+2,+8,-2,-8), table1=0.
        // Subblock 0 (x=0,1): base=(0x8,0x4,0x2) -> (0x88,0x44,0x22)
        // Subblock 1 (x=2,3): base=(0x0,0xF,0x0) -> (0x00,0xFF,0x00)
        // low=0 -> every pixel picks mod_idx=0 (+2)
        let block = [0x80, 0x4F, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00];
        let rgba = decode_etc1(&block, 4, 4).unwrap();
        assert_eq!(rgba.len(), 4 * 4 * 4);
        // Pixel (0, 0) -> subblock 0: (136+2, 68+2, 34+2, 255)
        assert_eq!(&rgba[0..4], &[138, 70, 36, 255]);
        // Pixel (2, 0) -> subblock 1: (0+2, 255, 0+2, 255)
        assert_eq!(&rgba[8..12], &[2, 255, 2, 255]);
    }

    #[test]
    fn test_etc1_differential_flip_and_negative_index() {
        // diff=1, flip=1, table0=0, table1=0.
        // R0=16 (0x10), dR=-2 (0b110), G0=16, dG=0, B0=16, dB=+2 (0b010).
        let high: u32 = (16 << 27) | (0b110 << 24) | (16 << 19) | (0 << 16) | (16 << 11) | (0b010 << 8) | 0b11;
        // All pixels pick msb=1, lsb=1 -> mod_idx=3 (-8)
        let low: u32 = 0xFFFF_FFFF;
        let mut block = [0u8; 8];
        block[0..4].copy_from_slice(&high.to_be_bytes());
        block[4..8].copy_from_slice(&low.to_be_bytes());
        let rgba = decode_etc1(&block, 4, 4).unwrap();
        let base_r0 = extend_5_to_8(16);
        let base_r1 = extend_5_to_8(14);
        let base_b1 = extend_5_to_8(18);
        assert_eq!(rgba[0], (base_r0 - 8) as u8);
        // Row y=2 is subblock 1 because flip=1.
        let p_row2 = (2 * 4) * 4;
        assert_eq!(rgba[p_row2], (base_r1 - 8) as u8);
        assert_eq!(rgba[p_row2 + 2], (base_b1 - 8) as u8);
        assert_eq!(rgba[p_row2 + 3], 255);
    }

    #[test]
    fn test_etc1_validation_rejects_bad_dims_and_short_buffer() {
        assert!(decode_etc1(&[0u8; 8], 0, 4).is_none());
        assert!(decode_etc1(&[0u8; 8], 4, 0).is_none());
        assert!(decode_etc1(&[0u8; 7], 4, 4).is_none());
        assert!(decode_etc1(&[0u8; 8], 8, 4).is_none());
        // Non-multiple-of-4 valid dimensions crop cleanly
        assert_eq!(decode_etc1(&[0u8; 8], 3, 2).unwrap().len(), 3 * 2 * 4);
    }

    #[test]
    fn test_pvrtc_validation_and_uniform_decode() {
        // Non-POT rejected
        assert!(decode_pvrtc(&[0u8; 32], 6, 8, false, true).is_none());
        assert!(decode_pvrtc(&[0u8; 32], 0, 8, false, true).is_none());
        // Truncated buffer rejected (4bpp minimum 8x8 = 32 bytes; 2bpp minimum 16x8 = 32 bytes)
        assert!(decode_pvrtc(&[0u8; 31], 8, 8, false, true).is_none());
        assert!(decode_pvrtc(&[0u8; 31], 16, 8, true, true).is_none());

        // Solid white opaque 4bpp 8x8 PVRTC: color_a=RGB554(31,31,15), color_b=RGB555(31,31,31).
        let color_data: u32 = 0x8000_0000 | (0x7FFF << 16) | 0x8000 | (0x3FFF << 1);
        let mut buf = Vec::with_capacity(32);
        for _ in 0..4 {
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&color_data.to_le_bytes());
        }
        let rgba = decode_pvrtc(&buf, 8, 8, false, false).unwrap();
        assert_eq!(rgba.len(), 8 * 8 * 4);
        for px in rgba.chunks_exact(4) {
            assert_eq!(px, &[255, 255, 255, 255]);
        }

        // Solid white 2bpp 16x8 RGB forces alpha opaque
        let rgba2 = decode_pvrtc(&buf, 16, 8, true, false).unwrap();
        assert_eq!(rgba2.len(), 16 * 8 * 4);
        assert_eq!(&rgba2[0..4], &[255, 255, 255, 255]);

        // 4bpp RGBA punch-through alpha=0 at modulation code 2
        let pt_color = color_data | 1;
        let pt_mod = 0xAAAA_AAAAu32; // every 2-bit code == 2
        let mut pt_buf = Vec::with_capacity(32);
        for _ in 0..4 {
            pt_buf.extend_from_slice(&pt_mod.to_le_bytes());
            pt_buf.extend_from_slice(&pt_color.to_le_bytes());
        }
        let pt = decode_pvrtc(&pt_buf, 8, 8, false, true).unwrap();
        assert_eq!(pt[3], 0);
        // With has_alpha=false, alpha must still be forced opaque (255)
        let pt_rgb = decode_pvrtc(&pt_buf, 8, 8, false, false).unwrap();
        assert_eq!(pt_rgb[3], 255);

        // Oversized dimensions rejected before allocating
        assert!(decode_etc1(&[], 16384, 16384).is_none());
        assert!(decode_pvrtc(&[], 16384, 16384, false, true).is_none());

        // 2bpp mode-1 interpolation parity: (even y, odd x) averages horizontal neighbors,
        // (even x, odd y) averages vertical neighbors.
        let mut mode1_words = [PvrtcWord { modulation: 0, color_data: color_data | 1 }; 4];
        // Set bit at (x=0, y=0) = 1 (weight 8), all other bits 0
        mode1_words[0].modulation = 1;
        // Pixel (1, 0) is (odd x, even y) -> avg(left=(0,0)=8, right=(2,0)=0) = 4
        assert_eq!(pvrtc_modulation_weights(&mode1_words, 2, 2, 1, 0, 8, 4, true), (4, false));
        // Pixel (0, 1) is (even x, odd y) -> avg(up=(0,0)=8, down=(0,2)=0) = 4
        assert_eq!(pvrtc_modulation_weights(&mode1_words, 2, 2, 0, 1, 8, 4, true), (4, false));
        // Pixel (1, 1) is (odd x, odd y) -> avg(0,0,0,0) = 0
        assert_eq!(pvrtc_modulation_weights(&mode1_words, 2, 2, 1, 1, 8, 4, true), (0, false));
    }

    #[test]
    fn test_s3tc_dxt1_dxt3_dxt5_and_srgb() {
        // DXT1 4-color opaque: c0=red (0xF800), c1=blue (0x001F), index 2 -> (2R+B)/3
        let mut dxt1 = [0u8; 8];
        dxt1[0..2].copy_from_slice(&0xF800u16.to_le_bytes());
        dxt1[2..4].copy_from_slice(&0x001Fu16.to_le_bytes());
        // pixel0=0, pixel1=1, pixel2=2, pixel3=3
        dxt1[4..8].copy_from_slice(&0b11_10_01_00u32.to_le_bytes());
        let rgba = decode_dxt1(&dxt1, 4, 4, false).unwrap();
        assert_eq!(&rgba[0..4], &[255, 0, 0, 255]);
        assert_eq!(&rgba[4..8], &[0, 0, 255, 255]);
        assert_eq!(&rgba[8..12], &[170, 0, 85, 255]);
        assert_eq!(&rgba[12..16], &[85, 0, 170, 255]);

        // DXT1 1-bit punch-through alpha: c0 <= c1, index 3 -> transparent black (when has_alpha=true)
        let mut dxt1_a = [0u8; 8];
        dxt1_a[0..2].copy_from_slice(&0x001Fu16.to_le_bytes());
        dxt1_a[2..4].copy_from_slice(&0xF800u16.to_le_bytes());
        dxt1_a[4..8].copy_from_slice(&0b11_10_01_00u32.to_le_bytes());
        let rgba_a = decode_dxt1(&dxt1_a, 4, 4, true).unwrap();
        assert_eq!(&rgba_a[12..16], &[0, 0, 0, 0]);
        let rgba_rgb = decode_dxt1(&dxt1_a, 4, 4, false).unwrap();
        assert_eq!(&rgba_rgb[12..16], &[0, 0, 0, 255]);

        // DXT3 explicit 4-bit alpha
        let mut dxt3 = [0u8; 16];
        dxt3[0] = 0xF0; // pixel 0 alpha=0, pixel 1 alpha=0xF -> 255
        dxt3[8..16].copy_from_slice(&dxt1);
        let rgba3 = decode_dxt3(&dxt3, 4, 4).unwrap();
        assert_eq!(rgba3[3], 0);
        assert_eq!(rgba3[7], 255);
        assert_eq!(&rgba3[0..3], &[255, 0, 0]);

        // DXT5 interpolated alpha: a0=255, a1=0 -> index 0=255, index 1=0, index 2=(6*255+3)/7=219
        let mut dxt5 = [0u8; 16];
        dxt5[0] = 255;
        dxt5[1] = 0;
        // pixel0=0 (000), pixel1=1 (001), pixel2=2 (010)
        let abits: u64 = 0 | (1 << 3) | (2 << 6);
        dxt5[2..8].copy_from_slice(&abits.to_le_bytes()[..6]);
        dxt5[8..16].copy_from_slice(&dxt1);
        let rgba5 = decode_dxt5(&dxt5, 4, 4).unwrap();
        assert_eq!(rgba5[3], 255);
        assert_eq!(rgba5[7], 0);
        assert_eq!(rgba5[11], 219);

        // sRGB dispatch flag & bounds guards
        assert!(is_srgb_compressed_format(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT));
        assert!(!is_srgb_compressed_format(GL_COMPRESSED_RGBA_S3TC_DXT5_EXT));
        assert!(decode_compressed_texture(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT, &dxt5, 4, 4).is_some());
        assert!(decode_dxt1(&[], 16384, 16384, true).is_none());
        assert!(decode_dxt3(&[0u8; 15], 4, 4).is_none());
        assert!(decode_dxt5(&[0u8; 15], 4, 4).is_none());
    }
}

// -----------------------------------------------------------------------------
// S3TC / BC1 / BC2 / BC3 (DXT1, DXT3, DXT5, sRGB variants)
// -----------------------------------------------------------------------------

#[inline]
fn decode_rgb565(c: u16) -> [u8; 3] {
    let r = ((c >> 11) & 0x1F) as u8;
    let g = ((c >> 5) & 0x3F) as u8;
    let b = (c & 0x1F) as u8;
    [
        (r << 3) | (r >> 2),
        (g << 2) | (g >> 4),
        (b << 3) | (b >> 2),
    ]
}

fn decode_dxt_color_block(block: &[u8], force_four_color: bool, has_alpha: bool) -> [[u8; 4]; 16] {
    let c0 = u16::from_le_bytes([block[0], block[1]]);
    let c1 = u16::from_le_bytes([block[2], block[3]]);
    let bits = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
    let p0 = decode_rgb565(c0);
    let p1 = decode_rgb565(c1);

    let mut palette = [[0u8; 4]; 4];
    palette[0] = [p0[0], p0[1], p0[2], 255];
    palette[1] = [p1[0], p1[1], p1[2], 255];
    if force_four_color || c0 > c1 {
        palette[2] = [
            ((2 * p0[0] as u32 + p1[0] as u32 + 1) / 3) as u8,
            ((2 * p0[1] as u32 + p1[1] as u32 + 1) / 3) as u8,
            ((2 * p0[2] as u32 + p1[2] as u32 + 1) / 3) as u8,
            255,
        ];
        palette[3] = [
            ((p0[0] as u32 + 2 * p1[0] as u32 + 1) / 3) as u8,
            ((p0[1] as u32 + 2 * p1[1] as u32 + 1) / 3) as u8,
            ((p0[2] as u32 + 2 * p1[2] as u32 + 1) / 3) as u8,
            255,
        ];
    } else {
        palette[2] = [
            ((p0[0] as u32 + p1[0] as u32) / 2) as u8,
            ((p0[1] as u32 + p1[1] as u32) / 2) as u8,
            ((p0[2] as u32 + p1[2] as u32) / 2) as u8,
            255,
        ];
        palette[3] = [0, 0, 0, if has_alpha { 0 } else { 255 }];
    }

    let mut out = [[0u8; 4]; 16];
    for i in 0..16usize {
        out[i] = palette[((bits >> (i * 2)) & 0x3) as usize];
    }
    out
}

fn decode_s3tc_blocks(
    data: &[u8],
    width: usize,
    height: usize,
    block_bytes: usize,
    mut decode_block: impl FnMut(&[u8], &mut [[u8; 4]; 16]),
) -> Option<Vec<u8>> {
    if width == 0 || height == 0 || width > MAX_TEXTURE_DIM || height > MAX_TEXTURE_DIM {
        return None;
    }
    let blocks_x = width.checked_add(3)? / 4;
    let blocks_y = height.checked_add(3)? / 4;
    let required = blocks_x.checked_mul(blocks_y)?.checked_mul(block_bytes)?;
    if data.len() < required {
        return None;
    }
    let out_len = width.checked_mul(height)?.checked_mul(4)?;
    let mut out = vec![0u8; out_len];
    let mut tile = [[0u8; 4]; 16];
    let mut offset = 0usize;
    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            decode_block(&data[offset..offset + block_bytes], &mut tile);
            offset += block_bytes;
            for ty in 0..4usize {
                let y = by * 4 + ty;
                if y >= height {
                    continue;
                }
                for tx in 0..4usize {
                    let x = bx * 4 + tx;
                    if x >= width {
                        continue;
                    }
                    let dst = (y * width + x) * 4;
                    out[dst..dst + 4].copy_from_slice(&tile[ty * 4 + tx]);
                }
            }
        }
    }
    Some(out)
}

/// Decodes S3TC DXT1 (BC1) RGB or 1-bit punch-through RGBA into RGBA8888.
pub fn decode_dxt1(data: &[u8], width: usize, height: usize, has_alpha: bool) -> Option<Vec<u8>> {
    decode_s3tc_blocks(data, width, height, 8, |blk, tile| {
        *tile = decode_dxt_color_block(blk, false, has_alpha);
    })
}

/// Decodes S3TC DXT3 (BC2) with explicit 4-bit alpha into RGBA8888.
pub fn decode_dxt3(data: &[u8], width: usize, height: usize) -> Option<Vec<u8>> {
    decode_s3tc_blocks(data, width, height, 16, |blk, tile| {
        let mut colors = decode_dxt_color_block(&blk[8..16], true, false);
        let alpha_bits = u64::from_le_bytes([
            blk[0], blk[1], blk[2], blk[3], blk[4], blk[5], blk[6], blk[7],
        ]);
        for i in 0..16usize {
            let a4 = ((alpha_bits >> (i * 4)) & 0xF) as u8;
            colors[i][3] = (a4 << 4) | a4;
        }
        *tile = colors;
    })
}

/// Decodes S3TC DXT5 (BC3) with interpolated 3-bit alpha into RGBA8888.
pub fn decode_dxt5(data: &[u8], width: usize, height: usize) -> Option<Vec<u8>> {
    decode_s3tc_blocks(data, width, height, 16, |blk, tile| {
        let mut colors = decode_dxt_color_block(&blk[8..16], true, false);
        let a0 = blk[0] as u32;
        let a1 = blk[1] as u32;
        let mut alphas = [0u8; 8];
        alphas[0] = a0 as u8;
        alphas[1] = a1 as u8;
        if a0 > a1 {
            alphas[2] = ((6 * a0 + 1 * a1 + 3) / 7) as u8;
            alphas[3] = ((5 * a0 + 2 * a1 + 3) / 7) as u8;
            alphas[4] = ((4 * a0 + 3 * a1 + 3) / 7) as u8;
            alphas[5] = ((3 * a0 + 4 * a1 + 3) / 7) as u8;
            alphas[6] = ((2 * a0 + 5 * a1 + 3) / 7) as u8;
            alphas[7] = ((1 * a0 + 6 * a1 + 3) / 7) as u8;
        } else {
            alphas[2] = ((4 * a0 + 1 * a1 + 2) / 5) as u8;
            alphas[3] = ((3 * a0 + 2 * a1 + 2) / 5) as u8;
            alphas[4] = ((2 * a0 + 3 * a1 + 2) / 5) as u8;
            alphas[5] = ((1 * a0 + 4 * a1 + 2) / 5) as u8;
            alphas[6] = 0;
            alphas[7] = 255;
        }
        let abits = u64::from_le_bytes([
            blk[2], blk[3], blk[4], blk[5], blk[6], blk[7], 0, 0,
        ]);
        for i in 0..16usize {
            let idx = ((abits >> (i * 3)) & 0x7) as usize;
            colors[i][3] = alphas[idx];
        }
        *tile = colors;
    })
}
