//! Shared IEEE 802.3 CRC32 helper (polynomial `0xEDB8_8320`).

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if c & 1 != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Incremental IEEE 802.3 CRC32 matching zlib `crc32(crc, buf, len)`.
#[inline]
pub fn crc32_ieee_update(crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in data {
        c = CRC32_TABLE[((c ^ (b as u32)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// Computes the standard IEEE 802.3 CRC32 checksum of `data`.
#[inline]
pub fn calculate_crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}
