//! xxHash32, the hash of the LZ4 frame format's header, block and content checksums.

const P1: u32 = 0x9E37_79B1;
const P2: u32 = 0x85EB_CA77;
const P3: u32 = 0xC2B2_AE3D;
const P4: u32 = 0x27D4_EB2F;
const P5: u32 = 0x1656_67B1;

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

const fn round(acc: u32, input: u32) -> u32 {
    acc.wrapping_add(input.wrapping_mul(P2))
        .rotate_left(13)
        .wrapping_mul(P1)
}

/// xxHash32 of `data` with `seed` (the LZ4 frame format uses seed 0).
///
/// ```
/// assert_eq!(akio_lz4::xxh32(b"", 0), 0x02CC_5D05);
/// assert_eq!(akio_lz4::xxh32(b"a", 0), 0x550D_7456);
/// ```
#[must_use]
pub fn xxh32(data: &[u8], seed: u32) -> u32 {
    let mut b = data;
    let mut h = if b.len() >= 16 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        let mut chunks = b.chunks_exact(16);
        for c in &mut chunks {
            v[0] = round(v[0], le32(&c[0..]));
            v[1] = round(v[1], le32(&c[4..]));
            v[2] = round(v[2], le32(&c[8..]));
            v[3] = round(v[3], le32(&c[12..]));
        }
        b = chunks.remainder();
        v[0].rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };
    // The length modulo 2^32, as the reference adds it.
    #[allow(clippy::cast_possible_truncation)]
    {
        h = h.wrapping_add(data.len() as u32);
    }
    let mut words = b.chunks_exact(4);
    for w in &mut words {
        h = h
            .wrapping_add(le32(w).wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
    }
    for &c in words.remainder() {
        h = h
            .wrapping_add(u32::from(c).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::xxh32;

    #[test]
    fn reference_values() {
        // xxhsum -H32 and the reference implementation's sanity checks.
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxh32(b"", 0x9E37_79B1), 0x36B7_8AE7);
        assert_eq!(xxh32(b"abc", 0), 0x32D1_53FF);
        assert_eq!(
            xxh32(b"Nobody inspects the spammish repetition", 0),
            0xE229_3B2F
        );
    }
}
