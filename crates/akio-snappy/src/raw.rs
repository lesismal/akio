//! Snappy's raw format: the content's length as a varint, then literals and copies.

use crate::Error;

/// Fragments compressed apart (matches stay inside one), as the reference compressor does.
const FRAGMENT: usize = 64 << 10;
const HASH_LOG: u32 = 14;
/// Shorter inputs are not worth searching (the reference's `kInputMarginBytes` + 2).
const MIN_SEARCH: usize = 17;
/// A match is not looked for in the last 15 bytes of a fragment.
const MARGIN: usize = 15;

/// The largest output [`compress`] writes for `n` bytes of input (the reference's
/// `MaxCompressedLength`).
#[must_use]
pub const fn max_compressed_len(n: usize) -> usize {
    32 + n + n / 6
}

/// `data` in Snappy's raw format, as the reference compressor and Pulsar write it.
///
/// ```
/// let data = b"snappy snappy snappy snappy snappy snappy".repeat(20);
/// let packed = akio_snappy::compress(&data);
/// assert!(packed.len() < data.len() / 10);
/// assert_eq!(akio_snappy::decompress(&packed, data.len()).unwrap(), data);
/// ```
///
/// # Panics
///
/// If `data` is 4 GiB or longer, which the format cannot describe.
#[must_use]
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_compressed_len(data.len()));
    compress_into(data, &mut out, &mut vec![0u16; 1 << HASH_LOG]);
    out
}

/// Appends `data` in the raw format to `out`; `table` (of 2^14 entries) is clobbered.
pub(crate) fn compress_into(data: &[u8], out: &mut Vec<u8>, table: &mut [u16]) {
    let n = u32::try_from(data.len()).expect("snappy: input of 4 GiB or more");
    out.reserve(max_compressed_len(data.len()));
    let mut v = n;
    while v >= 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.push(v as u8);
    for f in data.chunks(FRAGMENT) {
        fragment(f, out, table);
    }
}

fn load32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn load64(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn hash(v: u32) -> usize {
    (v.wrapping_mul(0x1E35_A7BD) >> (32 - HASH_LOG)) as usize
}

#[allow(clippy::cast_possible_truncation)]
fn literal(out: &mut Vec<u8>, lit: &[u8]) {
    let n = lit.len() - 1;
    if n < 60 {
        out.push((n as u8) << 2);
    } else {
        let bytes = (usize::BITS - n.leading_zeros()).div_ceil(8) as usize;
        out.push(((59 + bytes) as u8) << 2);
        out.extend_from_slice(&n.to_le_bytes()[..bytes]);
    }
    out.extend_from_slice(lit);
}

#[allow(clippy::cast_possible_truncation)]
fn copy2(out: &mut Vec<u8>, offset: usize, len: usize) {
    out.push((((len - 1) as u8) << 2) | 2);
    out.extend_from_slice(&(offset as u16).to_le_bytes());
}

#[allow(clippy::cast_possible_truncation)]
fn copy(out: &mut Vec<u8>, offset: usize, mut len: usize) {
    while len >= 68 {
        copy2(out, offset, 64);
        len -= 64;
    }
    if len > 64 {
        copy2(out, offset, 60);
        len -= 60;
    }
    if len >= 12 || offset >= 2048 {
        copy2(out, offset, len);
    } else {
        out.push((((offset >> 8) as u8) << 5) | (((len - 4) as u8) << 2) | 1);
        out.push(offset as u8);
    }
}

/// The length of the common prefix of `src[a..]` and `src[b..]` (`a < b`).
fn common(src: &[u8], mut a: usize, mut b: usize) -> usize {
    let start = b;
    while b + 8 <= src.len() {
        let x = load64(src, a) ^ load64(src, b);
        if x != 0 {
            return b - start + (x.trailing_zeros() / 8) as usize;
        }
        a += 8;
        b += 8;
    }
    while b < src.len() && src[a] == src[b] {
        a += 1;
        b += 1;
    }
    b - start
}

/// One fragment (at most 64 KiB, so positions fit the `u16` table), the reference's
/// `CompressFragment`.
#[allow(clippy::cast_possible_truncation)]
fn fragment(src: &[u8], out: &mut Vec<u8>, table: &mut [u16]) {
    let n = src.len();
    let mut next_emit = 0;
    if n >= MIN_SEARCH {
        table.fill(0);
        let limit = n - MARGIN;
        let mut s = 1;
        let mut next_hash = hash(load32(src, s));
        'outer: loop {
            // Look for a match, skipping further apart the longer none is found.
            let mut skip = 32usize;
            let mut next_s = s;
            let mut cand;
            loop {
                s = next_s;
                let step = skip >> 5;
                next_s = s + step;
                skip += step;
                if next_s > limit {
                    break 'outer;
                }
                cand = usize::from(table[next_hash]);
                table[next_hash] = s as u16;
                next_hash = hash(load32(src, next_s));
                if load32(src, s) == load32(src, cand) {
                    break;
                }
            }
            literal(out, &src[next_emit..s]);
            // Copies follow one another while the next position matches too.
            loop {
                let base = s;
                s += 4 + common(src, cand + 4, s + 4);
                copy(out, base - cand, s - base);
                next_emit = s;
                if s >= limit {
                    break 'outer;
                }
                let x = load64(src, s - 1);
                table[hash(x as u32)] = (s - 1) as u16;
                let h = hash((x >> 8) as u32);
                cand = usize::from(table[h]);
                table[h] = s as u16;
                if (x >> 8) as u32 != load32(src, cand) {
                    s += 1;
                    next_hash = hash((x >> 16) as u32);
                    break;
                }
            }
        }
    }
    if next_emit < n {
        literal(out, &src[next_emit..]);
    }
}

/// The length of the content of raw Snappy `data` as its header gives it, and the header's
/// size.
pub(crate) fn header(data: &[u8]) -> Result<(usize, usize), Error> {
    let mut v = 0u64;
    for (i, &b) in data.iter().enumerate().take(5) {
        v |= u64::from(b & 0x7F) << (7 * i);
        if b < 0x80 {
            let n = u32::try_from(v).map_err(|_| Error::BadLength)?;
            return Ok((n as usize, i + 1));
        }
    }
    Err(if data.len() < 5 {
        Error::Truncated
    } else {
        Error::BadLength
    })
}

/// The length of the content of raw Snappy `data`, from its header alone.
///
/// ```
/// let packed = akio_snappy::compress(&[1u8; 300]);
/// assert_eq!(akio_snappy::decompressed_len(&packed), Ok(300));
/// ```
pub fn decompressed_len(data: &[u8]) -> Result<usize, Error> {
    header(data).map(|(n, _)| n)
}

/// The content of raw Snappy `data`, refused with [`Error::TooLarge`] past `limit` bytes; the
/// header's length is checked against the limit before anything is allocated.
///
/// ```
/// use akio_snappy::{Error, compress, decompress};
///
/// let packed = compress(&[0u8; 10_000]);
/// assert_eq!(decompress(&packed, 10_000).unwrap().len(), 10_000);
/// assert_eq!(decompress(&packed, 9_999), Err(Error::TooLarge));
/// ```
pub fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    decompress_into(data, &mut out, limit)?;
    Ok(out)
}

/// Appends the content of raw Snappy `data` to `out`, which may hold at most `limit` bytes in
/// all.
pub(crate) fn decompress_into(data: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), Error> {
    let (n, mut i) = header(data)?;
    if n > limit - out.len() {
        return Err(Error::TooLarge);
    }
    let start = out.len();
    let end = start + n;
    out.reserve_exact(n);
    while i < data.len() {
        let tag = data[i];
        i += 1;
        let (len, off) = match tag & 3 {
            0 => {
                let mut len = usize::from(tag >> 2);
                if len >= 60 {
                    let k = len - 59;
                    let b = data.get(i..i + k).ok_or(Error::Truncated)?;
                    let mut a = [0u8; 4];
                    a[..k].copy_from_slice(b);
                    len = u32::from_le_bytes(a) as usize;
                    i += k;
                }
                // `len + 1` without overflow on 32-bit targets.
                if len >= data.len() - i {
                    return Err(Error::Truncated);
                }
                len += 1;
                if len > end - out.len() {
                    return Err(Error::SizeMismatch);
                }
                out.extend_from_slice(&data[i..i + len]);
                i += len;
                continue;
            }
            1 => {
                let b = *data.get(i).ok_or(Error::Truncated)?;
                i += 1;
                (
                    usize::from((tag >> 2) & 7) + 4,
                    (usize::from(tag >> 5) << 8) | usize::from(b),
                )
            }
            2 => {
                let b = data.get(i..i + 2).ok_or(Error::Truncated)?;
                i += 2;
                (
                    usize::from(tag >> 2) + 1,
                    usize::from(u16::from_le_bytes([b[0], b[1]])),
                )
            }
            _ => {
                let b = data.get(i..i + 4).ok_or(Error::Truncated)?;
                i += 4;
                (
                    usize::from(tag >> 2) + 1,
                    u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize,
                )
            }
        };
        if off == 0 || off > out.len() - start {
            return Err(Error::BadOffset);
        }
        if len > end - out.len() {
            return Err(Error::SizeMismatch);
        }
        copy_match(out, off, len);
    }
    if out.len() != end {
        return Err(Error::SizeMismatch);
    }
    Ok(())
}

/// Appends `len` bytes copied from `off` bytes back (the copy may overlap what it writes).
fn copy_match(out: &mut Vec<u8>, off: usize, len: usize) {
    let start = out.len() - off;
    if off >= len {
        out.extend_from_within(start..start + len);
        return;
    }
    let mut done = 0;
    while done < len {
        let k = (out.len() - start).min(len - done);
        out.extend_from_within(start..start + k);
        done += k;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn element_encodings() {
        // Literal lengths of 1..=60 in the tag, then one to four extra bytes.
        for n in [1, 60, 61, 256, 257, 65_536, 65_537, 1 << 24, (1 << 24) + 1] {
            let lit = vec![7u8; n];
            let mut out = Vec::new();
            literal(&mut out, &lit);
            let extra = match n - 1 {
                0..60 => 0,
                60..256 => 1,
                256..65_536 => 2,
                65_536..16_777_216 => 3,
                _ => 4,
            };
            assert_eq!(out.len(), 1 + extra + n, "literal of {n}");
            assert_eq!(
                usize::from(out[0] >> 2),
                if extra == 0 { n - 1 } else { 59 + extra }
            );
        }
        // Copies: one-byte offsets for lengths 4..=11 under 2048, two-byte ones otherwise.
        let mut out = Vec::new();
        copy(&mut out, 2047, 11);
        assert_eq!(out, [0b1111_1101, 0xFF]); // offset 7 << 8, length 11 - 4, kind 1
        out.clear();
        copy(&mut out, 2048, 4);
        assert_eq!(out, [(3 << 2) | 2, 0x00, 0x08]);
        out.clear();
        copy(&mut out, 5, 67);
        assert_eq!(out, [(59 << 2) | 2, 5, 0, 0b0000_1101, 5]);
        out.clear();
        copy(&mut out, 5, 68);
        assert_eq!(out, [(63 << 2) | 2, 5, 0, 0b0000_0001, 5]);
    }

    #[test]
    fn varint_header() {
        assert_eq!(header(&[0x00]), Ok((0, 1)));
        assert_eq!(header(&[0xFE, 0xFF, 0x7F]), Ok((0x1F_FFFE, 3)));
        assert_eq!(
            header(&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F]),
            Ok((u32::MAX as usize, 5))
        );
        assert_eq!(
            header(&[0xFF, 0xFF, 0xFF, 0xFF, 0x10]),
            Err(Error::BadLength)
        );
        assert_eq!(
            header(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00]),
            Err(Error::BadLength)
        );
        assert_eq!(header(&[0x80]), Err(Error::Truncated));
        assert_eq!(header(&[]), Err(Error::Truncated));
    }
}
