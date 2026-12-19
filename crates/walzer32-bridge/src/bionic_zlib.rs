//! Native 32-bit ABI compatible zlib/gzip HLE bridge backed by `miniz_oxide`.
//!
//! Translates 32-bit ARM `z_stream` structs (`56` bytes) cleanly into safe host
//! streaming compression/decompression state without pointer-width ABI mismatch.

use miniz_oxide::deflate::core::{create_comp_flags_from_zip_params, CompressorOxide};
use miniz_oxide::deflate::stream::deflate as mz_deflate;
use miniz_oxide::inflate::stream::{inflate as mz_inflate, FullReset, InflateState};
use miniz_oxide::{mz_adler32_oxide, DataFormat, MZError, MZFlush, MZStatus};
use walzer32_core::{GuestAddr, Memory, MemoryError};

pub const Z_NO_FLUSH: i32 = 0;
pub const Z_PARTIAL_FLUSH: i32 = 1;
pub const Z_SYNC_FLUSH: i32 = 2;
pub const Z_FULL_FLUSH: i32 = 3;
pub const Z_FINISH: i32 = 4;

pub const Z_OK: i32 = 0;
pub const Z_STREAM_END: i32 = 1;
pub const Z_NEED_DICT: i32 = 2;
pub const Z_ERRNO: i32 = -1;
pub const Z_STREAM_ERROR: i32 = -2;
pub const Z_DATA_ERROR: i32 = -3;
pub const Z_MEM_ERROR: i32 = -4;
pub const Z_BUF_ERROR: i32 = -5;

/// Guest `z_stream` offsets on ARM32 (32-bit pointers & `uLong`).
pub mod zstream_off {
    pub const NEXT_IN: u32 = 0;
    pub const AVAIL_IN: u32 = 4;
    pub const TOTAL_IN: u32 = 8;
    pub const NEXT_OUT: u32 = 12;
    pub const AVAIL_OUT: u32 = 16;
    pub const TOTAL_OUT: u32 = 20;
    pub const MSG: u32 = 24;
    pub const STATE: u32 = 28;
    pub const DATA_TYPE: u32 = 44;
    pub const ADLER: u32 = 48;
    pub const RESERVED: u32 = 52;
}

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if crc & 1 != 0 {
                crc = 0xEDB8_8320 ^ (crc >> 1);
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Standard IEEE 802.3 incremental CRC32 matching zlib `crc32(crc, buf, len)`.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Computes `zlib` Adler-32 checksum.
#[inline]
pub fn adler32_update(adler: u32, data: &[u8]) -> u32 {
    mz_adler32_oxide(adler, data)
}

#[inline]
pub fn compress_bound(source_len: u32) -> u32 {
    source_len
        .saturating_add(source_len >> 12)
        .saturating_add(source_len >> 14)
        .saturating_add(source_len >> 25)
        .saturating_add(13)
}

/// Reads guest `z_stream` cursor fields `(next_in, avail_in, total_in, next_out, avail_out, total_out)`.
pub fn read_zstream_cursors(
    mem: &(impl Memory + ?Sized),
    strm_ptr: GuestAddr,
) -> Result<(u32, u32, u32, u32, u32, u32), MemoryError> {
    Ok((
        mem.read_u32(strm_ptr.add(zstream_off::NEXT_IN))?,
        mem.read_u32(strm_ptr.add(zstream_off::AVAIL_IN))?,
        mem.read_u32(strm_ptr.add(zstream_off::TOTAL_IN))?,
        mem.read_u32(strm_ptr.add(zstream_off::NEXT_OUT))?,
        mem.read_u32(strm_ptr.add(zstream_off::AVAIL_OUT))?,
        mem.read_u32(strm_ptr.add(zstream_off::TOTAL_OUT))?,
    ))
}

pub fn write_zstream_cursors(
    mem: &mut (impl Memory + ?Sized),
    strm_ptr: GuestAddr,
    next_in: u32,
    avail_in: u32,
    total_in: u32,
    next_out: u32,
    avail_out: u32,
    total_out: u32,
    adler: u32,
) -> Result<(), MemoryError> {
    mem.write_u32(strm_ptr.add(zstream_off::NEXT_IN), next_in)?;
    mem.write_u32(strm_ptr.add(zstream_off::AVAIL_IN), avail_in)?;
    mem.write_u32(strm_ptr.add(zstream_off::TOTAL_IN), total_in)?;
    mem.write_u32(strm_ptr.add(zstream_off::NEXT_OUT), next_out)?;
    mem.write_u32(strm_ptr.add(zstream_off::AVAIL_OUT), avail_out)?;
    mem.write_u32(strm_ptr.add(zstream_off::TOTAL_OUT), total_out)?;
    mem.write_u32(strm_ptr.add(zstream_off::ADLER), adler)?;
    Ok(())
}

pub fn init_guest_zstream_fields(mem: &mut (impl Memory + ?Sized), strm_ptr: GuestAddr) -> Result<(), MemoryError> {
    mem.write_u32(strm_ptr.add(zstream_off::TOTAL_IN), 0)?;
    mem.write_u32(strm_ptr.add(zstream_off::TOTAL_OUT), 0)?;
    mem.write_u32(strm_ptr.add(zstream_off::MSG), 0)?;
    mem.write_u32(strm_ptr.add(zstream_off::STATE), strm_ptr.as_u32().max(1))?;
    mem.write_u32(strm_ptr.add(zstream_off::DATA_TYPE), 0)?;
    mem.write_u32(strm_ptr.add(zstream_off::ADLER), 1)?;
    mem.write_u32(strm_ptr.add(zstream_off::RESERVED), 0)?;
    Ok(())
}

#[derive(Debug, Clone)]
enum GzipStage {
    FixedHeader { pos: usize, buf: [u8; 10] },
    ExtraLen { pos: usize, buf: [u8; 2], flg: u8 },
    ExtraData { remaining: usize, flg: u8 },
    ZeroString { flg: u8, stage: u8 }, // stage 0 = FNAME, 1 = FCOMMENT
    HeaderCrc { remaining: usize },
    Body,
    Trailer { buf: [u8; 8], len: usize },
    Done,
}

#[derive(Debug, Clone)]
enum InflateKind {
    Zlib,
    Raw,
    AutoDetect,
    Gzip(GzipStage),
}

pub struct ZlibInflateStream {
    window_bits: i32,
    kind: InflateKind,
    state: Box<InflateState>,
    pub adler: u32,
    crc: u32,
    isize_mod: u32,
    gzip_flg: u8,
    done: bool,
}

impl ZlibInflateStream {
    pub fn new(window_bits: i32) -> Result<Self, i32> {
        let abs = window_bits.abs();
        let (kind, fmt, adler) = if window_bits < 0 {
            if abs < 8 || abs > 15 {
                return Err(Z_STREAM_ERROR);
            }
            (InflateKind::Raw, DataFormat::Raw, 1)
        } else if window_bits == 0 || (8..=15).contains(&window_bits) {
            (InflateKind::Zlib, DataFormat::Zlib, 1)
        } else if (16..=31).contains(&window_bits) {
            (
                InflateKind::Gzip(GzipStage::FixedHeader {
                    pos: 0,
                    buf: [0u8; 10],
                }),
                DataFormat::Raw,
                0,
            )
        } else if (32..=47).contains(&window_bits) {
            (InflateKind::AutoDetect, DataFormat::Zlib, 1)
        } else {
            return Err(Z_STREAM_ERROR);
        };

        Ok(Self {
            window_bits,
            kind,
            state: InflateState::new_boxed(fmt),
            adler,
            crc: 0,
            isize_mod: 0,
            gzip_flg: 0,
            done: false,
        })
    }

    pub fn reset(&mut self) -> i32 {
        let Ok(fresh) = Self::new(self.window_bits) else {
            return Z_STREAM_ERROR;
        };
        let fmt = match fresh.kind {
            InflateKind::Raw | InflateKind::Gzip(_) => DataFormat::Raw,
            InflateKind::Zlib | InflateKind::AutoDetect => DataFormat::Zlib,
        };
        self.kind = fresh.kind;
        self.state.reset_as(FullReset(fmt));
        self.adler = fresh.adler;
        self.crc = 0;
        self.isize_mod = 0;
        self.gzip_flg = 0;
        self.done = false;
        Z_OK
    }

    /// Processes as much of `input` into `output` as possible, returning `(status, consumed, written)`.
    pub fn step(&mut self, input: &[u8], output: &mut [u8], _flush: i32) -> (i32, usize, usize) {
        if self.done {
            return (Z_STREAM_END, 0, 0);
        }

        let mut total_in = 0usize;
        let mut total_out = 0usize;

        if matches!(self.kind, InflateKind::AutoDetect) {
            if input.is_empty() {
                return (Z_BUF_ERROR, 0, 0);
            }
            if input[0] == 0x1F {
                self.kind = InflateKind::Gzip(GzipStage::FixedHeader {
                    pos: 0,
                    buf: [0u8; 10],
                });
                self.state.reset_as(FullReset(DataFormat::Raw));
                self.adler = 0;
            } else {
                self.kind = InflateKind::Zlib;
                self.state.reset_as(FullReset(DataFormat::Zlib));
                self.adler = 1;
            }
        }

        if let InflateKind::Gzip(ref mut stage) = self.kind {
            while !matches!(stage, GzipStage::Body | GzipStage::Trailer { .. } | GzipStage::Done) {
                if total_in >= input.len() {
                    return (Z_OK, total_in, 0);
                }
                let b = input[total_in];
                total_in += 1;
                match stage {
                    GzipStage::FixedHeader { pos, buf } => {
                        buf[*pos] = b;
                        *pos += 1;
                        if *pos == 10 {
                            if buf[0] != 0x1F || buf[1] != 0x8B || buf[2] != 8 {
                                return (Z_DATA_ERROR, total_in, 0);
                            }
                            let flg = buf[3];
                            self.gzip_flg = flg;
                            if flg & 0x04 != 0 {
                                *stage = GzipStage::ExtraLen {
                                    pos: 0,
                                    buf: [0; 2],
                                    flg,
                                };
                            } else if flg & 0x08 != 0 {
                                *stage = GzipStage::ZeroString { flg, stage: 0 };
                            } else if flg & 0x10 != 0 {
                                *stage = GzipStage::ZeroString { flg, stage: 1 };
                            } else if flg & 0x02 != 0 {
                                *stage = GzipStage::HeaderCrc { remaining: 2 };
                            } else {
                                *stage = GzipStage::Body;
                            }
                        }
                    }
                    GzipStage::ExtraLen { pos, buf, flg } => {
                        let flg_val = *flg;
                        buf[*pos] = b;
                        *pos += 1;
                        if *pos == 2 {
                            let xlen = u16::from_le_bytes(*buf) as usize;
                            if xlen > 0 {
                                *stage = GzipStage::ExtraData {
                                    remaining: xlen,
                                    flg: flg_val,
                                };
                            } else if flg_val & 0x08 != 0 {
                                *stage = GzipStage::ZeroString {
                                    flg: flg_val,
                                    stage: 0,
                                };
                            } else if flg_val & 0x10 != 0 {
                                *stage = GzipStage::ZeroString {
                                    flg: flg_val,
                                    stage: 1,
                                };
                            } else if flg_val & 0x02 != 0 {
                                *stage = GzipStage::HeaderCrc { remaining: 2 };
                            } else {
                                *stage = GzipStage::Body;
                            }
                        }
                    }
                    GzipStage::ExtraData { remaining, flg } => {
                        *remaining -= 1;
                        if *remaining == 0 {
                            let flg_val = *flg;
                            if flg_val & 0x08 != 0 {
                                *stage = GzipStage::ZeroString {
                                    flg: flg_val,
                                    stage: 0,
                                };
                            } else if flg_val & 0x10 != 0 {
                                *stage = GzipStage::ZeroString {
                                    flg: flg_val,
                                    stage: 1,
                                };
                            } else if flg_val & 0x02 != 0 {
                                *stage = GzipStage::HeaderCrc { remaining: 2 };
                            } else {
                                *stage = GzipStage::Body;
                            }
                        }
                    }
                    GzipStage::ZeroString { flg, stage: str_stage } => {
                        if b == 0 {
                            let flg_val = *flg;
                            let cur_stage = *str_stage;
                            if cur_stage == 0 && (flg_val & 0x10 != 0) {
                                *stage = GzipStage::ZeroString {
                                    flg: flg_val,
                                    stage: 1,
                                };
                            } else if flg_val & 0x02 != 0 {
                                *stage = GzipStage::HeaderCrc { remaining: 2 };
                            } else {
                                *stage = GzipStage::Body;
                            }
                        }
                    }
                    GzipStage::HeaderCrc { remaining } => {
                        *remaining -= 1;
                        if *remaining == 0 {
                            *stage = GzipStage::Body;
                        }
                    }
                    GzipStage::Body | GzipStage::Trailer { .. } | GzipStage::Done => {}
                }
            }

            if let GzipStage::Trailer { buf, len } = stage {
                let take = (8 - *len).min(input.len() - total_in);
                buf[*len..*len + take].copy_from_slice(&input[total_in..total_in + take]);
                *len += take;
                total_in += take;
                if *len < 8 {
                    return (Z_OK, total_in, 0);
                }
                let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let expected_isize = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if expected_crc != self.crc || expected_isize != self.isize_mod {
                    return (Z_DATA_ERROR, total_in, 0);
                }
                *stage = GzipStage::Done;
                self.done = true;
                return (Z_STREAM_END, total_in, 0);
            }
        }

        // Always drive `miniz_oxide` with `MZFlush::None` for streaming inflate so small output chunks
        // never permanently poison the decompressor via first-call `USING_NON_WRAPPING_OUTPUT_BUF`.
        // Drain any already-buffered dictionary output with `&[]` first, then feed input 1 byte at a
        // time so `miniz_oxide` never eagerly consumes past the deflate stream into trailers or past
        // available output when `libpng` stops calling `inflate()` as soon as `avail_in == 0`.
        let mut try_empty_drain = true;
        loop {
            let in_slice = if try_empty_drain {
                try_empty_drain = false;
                &input[total_in..total_in]
            } else if total_in < input.len() {
                &input[total_in..total_in + 1]
            } else {
                return if total_in > 0 || total_out > 0 {
                    (Z_OK, total_in, total_out)
                } else {
                    (Z_BUF_ERROR, 0, 0)
                };
            };

            let res = mz_inflate(
                &mut self.state,
                in_slice,
                &mut output[total_out..],
                MZFlush::None,
            );
            total_in += res.bytes_consumed;
            if res.bytes_written > 0 {
                let written = &output[total_out..total_out + res.bytes_written];
                self.adler = adler32_update(self.adler, written);
                if matches!(self.kind, InflateKind::Gzip(_)) {
                    self.crc = crc32_update(self.crc, written);
                    self.isize_mod = self.isize_mod.wrapping_add(res.bytes_written as u32);
                    self.adler = self.crc;
                }
                total_out += res.bytes_written;
            }

            match res.status {
                Ok(MZStatus::Ok) => {
                    if total_out >= output.len() && !output.is_empty() {
                        return (Z_OK, total_in, total_out);
                    }
                    // Keep draining buffered dictionary or feeding next input byte.
                }
                Ok(MZStatus::StreamEnd) => {
                    if let InflateKind::Gzip(ref mut stage) = self.kind {
                        let mut buf = [0u8; 8];
                        let take = 8.min(input.len() - total_in);
                        buf[..take].copy_from_slice(&input[total_in..total_in + take]);
                        total_in += take;
                        if take < 8 {
                            *stage = GzipStage::Trailer { buf, len: take };
                            return (Z_OK, total_in, total_out);
                        }
                        let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                        let expected_isize = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                        if expected_crc != self.crc || expected_isize != self.isize_mod {
                            return (Z_DATA_ERROR, total_in, total_out);
                        }
                        *stage = GzipStage::Done;
                        self.done = true;
                        return (Z_STREAM_END, total_in, total_out);
                    } else {
                        self.done = true;
                        return (Z_STREAM_END, total_in, total_out);
                    }
                }
                Ok(MZStatus::NeedDict) => return (Z_NEED_DICT, total_in, total_out),
                Err(MZError::Buf) => {
                    if total_out >= output.len() && !output.is_empty() {
                        return (Z_OK, total_in, total_out);
                    }
                    if total_in < input.len() && (in_slice.is_empty() || res.bytes_consumed > 0) {
                        continue;
                    }
                    return if total_in > 0 || total_out > 0 {
                        (Z_OK, total_in, total_out)
                    } else {
                        (Z_BUF_ERROR, 0, 0)
                    };
                }
                Err(MZError::Data) => return (Z_DATA_ERROR, total_in, total_out),
                Err(_) => return (Z_STREAM_ERROR, total_in, total_out),
            }
        }
    }
}

pub struct ZlibDeflateStream {
    compressor: Box<CompressorOxide>,
    pub adler: u32,
}

impl ZlibDeflateStream {
    pub fn new(level: i32, window_bits: i32, strategy: i32) -> Result<Self, i32> {
        let adj_wb = if window_bits == 0 { 15 } else if window_bits >= 16 { -(window_bits & 15).max(8) } else { window_bits };
        let flags = create_comp_flags_from_zip_params(level, adj_wb, strategy);
        Ok(Self {
            compressor: Box::new(CompressorOxide::new(flags)),
            adler: 1,
        })
    }

    pub fn reset(&mut self) -> i32 {
        self.compressor.reset();
        self.adler = 1;
        Z_OK
    }

    pub fn step(&mut self, input: &[u8], output: &mut [u8], flush: i32) -> (i32, usize, usize) {
        let mz_flush = match MZFlush::new(flush) {
            Ok(f) => f,
            Err(_) => return (Z_STREAM_ERROR, 0, 0),
        };
        let res = mz_deflate(&mut self.compressor, input, output, mz_flush);
        if res.bytes_consumed > 0 {
            self.adler = self.compressor.adler32();
        }
        let code = match res.status {
            Ok(MZStatus::Ok) => Z_OK,
            Ok(MZStatus::StreamEnd) => Z_STREAM_END,
            Ok(MZStatus::NeedDict) => Z_NEED_DICT,
            Err(MZError::Buf) => Z_BUF_ERROR,
            Err(MZError::Data) => Z_DATA_ERROR,
            Err(_) => Z_STREAM_ERROR,
        };
        (code, res.bytes_consumed, res.bytes_written)
    }
}

/// Decompresses an entire gzip (RFC 1952) byte buffer, or falls back to transparent bytes if requested.
pub fn decompress_gzip_all(raw: &[u8]) -> Result<Vec<u8>, i32> {
    let mut stream = ZlibInflateStream::new(15 + 16)?;
    let mut out = Vec::with_capacity(raw.len().saturating_mul(2).max(256));
    let mut chunk = [0u8; 16 * 1024];
    let mut pos = 0usize;
    loop {
        let (status, consumed, written) = stream.step(&raw[pos..], &mut chunk, Z_FINISH);
        pos += consumed;
        if written > 0 {
            out.extend_from_slice(&chunk[..written]);
        }
        match status {
            Z_STREAM_END => return Ok(out),
            Z_OK => {
                if consumed == 0 && written == 0 {
                    return Err(Z_DATA_ERROR);
                }
            }
            err => return Err(err),
        }
    }
}

/// Buffered read handle for zlib `gzopen`/`gzread`/`gzgets`/`gzeof`/`gzseek`/`gzclose`.
pub struct GzStream {
    pub data: Vec<u8>,
    pub pos: usize,
    pub eof: bool,
}

impl GzStream {
    pub fn from_raw_bytes(bytes: Vec<u8>) -> Result<Self, i32> {
        let data = if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
            decompress_gzip_all(&bytes)?
        } else {
            // Standard zlib `gzopen` reads uncompressed files transparently when no gzip magic header is present.
            bytes
        };
        Ok(Self {
            data,
            pos: 0,
            eof: false,
        })
    }

    pub fn read(&mut self, len: usize) -> &[u8] {
        if self.pos >= self.data.len() {
            self.eof = true;
            return &[];
        }
        let avail = self.data.len() - self.pos;
        let n = len.min(avail);
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        if n < len || self.pos >= self.data.len() {
            if n == 0 {
                self.eof = true;
            }
        }
        slice
    }
}

/// One-shot `uncompress()` supporting arbitrarily large guest destination buffers with bounded heap chunks.
pub fn zlib_uncompress(source: &[u8], max_out: usize) -> Result<Vec<u8>, i32> {
    let mut state = InflateState::new_boxed(DataFormat::Zlib);
    let mut out = Vec::new();
    let mut chunk = [0u8; 32 * 1024];
    let mut in_pos = 0usize;
    loop {
        let remaining_cap = max_out.saturating_sub(out.len());
        let out_slice_len = chunk.len().min(remaining_cap.max(1));
        let res = mz_inflate(
            &mut state,
            &source[in_pos..],
            &mut chunk[..out_slice_len],
            MZFlush::None,
        );
        in_pos += res.bytes_consumed;
        if res.bytes_written > 0 {
            if res.bytes_written > remaining_cap {
                return Err(Z_BUF_ERROR);
            }
            out.extend_from_slice(&chunk[..res.bytes_written]);
        }
        match res.status {
            Ok(MZStatus::StreamEnd) => return Ok(out),
            Ok(MZStatus::Ok) => {
                if out.len() >= max_out && in_pos >= source.len() {
                    return Err(Z_BUF_ERROR);
                }
                if res.bytes_consumed == 0 && res.bytes_written == 0 {
                    return Err(Z_BUF_ERROR);
                }
            }
            Err(MZError::Buf) => return Err(Z_BUF_ERROR),
            Err(MZError::Data) => return Err(Z_DATA_ERROR),
            Err(_) => return Err(Z_STREAM_ERROR),
            Ok(MZStatus::NeedDict) => return Err(Z_DATA_ERROR),
        }
    }
}

pub fn zlib_compress(source: &[u8], level: i32) -> Vec<u8> {
    let clamped = if level < 0 { 6 } else { level.clamp(0, 9) as u8 };
    miniz_oxide::deflate::compress_to_vec_zlib(source, clamped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_known_vector_and_chaining() {
        assert_eq!(crc32_update(0, b"123456789"), 0xCBF4_3926);
        let c1 = crc32_update(0, b"1234");
        let c2 = crc32_update(c1, b"56789");
        assert_eq!(c2, 0xCBF4_3926);
    }

    #[test]
    fn test_compress_and_chunked_inflate_roundtrip() {
        let payload = b"IHDR_and_IDAT_test_payload_for_png_decompression_in_walzer32_bridge!".repeat(25);
        let compressed = zlib_compress(&payload, 6);

        let one_shot = zlib_uncompress(&compressed, payload.len() + 64).unwrap();
        assert_eq!(one_shot, payload);

        let mut inf = ZlibInflateStream::new(15).unwrap();
        let mut decoded = Vec::new();
        let mut in_pos = 0usize;
        let mut out_chunk = [0u8; 17];
        loop {
            let in_end = (in_pos + 11).min(compressed.len());
            let (st, cons, writ) = inf.step(&compressed[in_pos..in_end], &mut out_chunk, Z_PARTIAL_FLUSH);
            in_pos += cons;
            decoded.extend_from_slice(&out_chunk[..writ]);
            if st == Z_STREAM_END {
                break;
            }
            assert!(st == Z_OK || st == Z_BUF_ERROR, "unexpected status: {st}");
        }
        assert_eq!(decoded, payload);
    }

    #[test]
    fn test_streaming_deflate_and_gzip_inflate_chunks() {
        let payload = b"gzip payload with metadata filename check!".repeat(10);
        let flags = create_comp_flags_from_zip_params(6, -15, 0);
        let mut raw_comp = CompressorOxide::new(flags);
        let mut raw_deflate = Vec::new();
        let mut chunk = [0u8; 64];
        let mut pos = 0usize;
        loop {
            let flush = if pos == payload.len() { MZFlush::Finish } else { MZFlush::None };
            let r = mz_deflate(&mut raw_comp, &payload[pos..], &mut chunk, flush);
            pos += r.bytes_consumed;
            raw_deflate.extend_from_slice(&chunk[..r.bytes_written]);
            if matches!(r.status, Ok(MZStatus::StreamEnd)) {
                break;
            }
        }

        let mut gz = vec![0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 3];
        gz.extend_from_slice(b"test.bin\0");
        gz.extend_from_slice(&raw_deflate);
        gz.extend_from_slice(&crc32_update(0, &payload).to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut inf = ZlibInflateStream::new(15 + 32).unwrap(); // auto zlib/gzip
        let mut out = Vec::new();
        let mut gp = 0usize;
        let mut out_buf = [0u8; 13];
        loop {
            let ge = (gp + 5).min(gz.len());
            let (st, c, w) = inf.step(&gz[gp..ge], &mut out_buf, Z_FINISH);
            gp += c;
            out.extend_from_slice(&out_buf[..w]);
            if st == Z_STREAM_END {
                break;
            }
            assert_eq!(st, Z_OK);
        }
        assert_eq!(out, payload);

        let gs = GzStream::from_raw_bytes(gz).unwrap();
        assert_eq!(gs.data, payload);
    }

    #[test]
    fn test_libpng_no_empty_input_step_pattern() {
        // Simulate libpng reading a 500x429 filtered image:
        // - IDAT is fed in 8192-byte chunks
        // - png_read_row NEVER calls inflate() once avail_in == 0 & idat_size == 0
        // - after all 429 rows finish, png_read_finish_row calls inflate() with avail_out = 1
        //   expecting Z_STREAM_END on the final trailer bytes.
        const ROWS: usize = 429;
        const ROW_BYTES: usize = 2001;
        let mut raw = Vec::with_capacity(ROWS * ROW_BYTES);
        for y in 0..ROWS {
            raw.push(0); // filter byte
            for x in 0..(ROW_BYTES - 1) {
                raw.push(((y.wrapping_mul(131) ^ x.wrapping_mul(17)) & 0xFF) as u8);
            }
        }
        let idat = zlib_compress(&raw, 6);

        let mut inf = ZlibInflateStream::new(15).unwrap();
        let mut pos = 0usize;
        let mut chunk_end = 8192.min(idat.len());
        let mut decoded = Vec::with_capacity(raw.len());
        let mut row = [0u8; ROW_BYTES];
        let mut got_stream_end = false;

        for r in 0..ROWS {
            let mut row_off = 0;
            loop {
                if pos == chunk_end {
                    assert!(
                        chunk_end < idat.len(),
                        "libpng reached IEND at row={r}, total_out={}, row_off={row_off} (pos={pos}/{})",
                        decoded.len(),
                        idat.len()
                    );
                    chunk_end = (chunk_end + 8192).min(idat.len());
                }
                let (st, cons, writ) =
                    inf.step(&idat[pos..chunk_end], &mut row[row_off..], Z_PARTIAL_FLUSH);
                pos += cons;
                row_off += writ;
                if st == Z_STREAM_END {
                    got_stream_end = true;
                    assert_eq!(row_off, ROW_BYTES);
                    break;
                }
                assert_eq!(st, Z_OK, "unexpected status {st} at row={r}");
                if row_off == ROW_BYTES {
                    break;
                }
            }
            decoded.extend_from_slice(&row);
        }

        // Simulate png_read_finish_row draining trailer with a 1-byte dummy buffer
        while !got_stream_end {
            if pos == chunk_end {
                assert!(chunk_end < idat.len(), "finish_row ran out of IDAT bytes");
                chunk_end = (chunk_end + 8192).min(idat.len());
            }
            let mut dummy = [0u8; 1];
            let (st, cons, writ) = inf.step(&idat[pos..chunk_end], &mut dummy, Z_PARTIAL_FLUSH);
            pos += cons;
            assert_eq!(writ, 0, "unexpected trailing output byte");
            if st == Z_STREAM_END {
                got_stream_end = true;
            } else {
                assert_eq!(st, Z_OK);
            }
        }
        assert_eq!(pos, idat.len());
        assert_eq!(decoded, raw);
    }
}
