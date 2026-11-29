//! The LZ4 block format: sequences of literals and matches (offsets of at most 65535 bytes).

use crate::Error;

const MIN_MATCH: usize = 4;
/// A block ends with at least five literals.
const LAST_LITERALS: usize = 5;
/// A match starts at least twelve bytes before the end of the block.
const MF_LIMIT: usize = 12;
const MAX_OFFSET: usize = 65_535;
const HASH_LOG: u32 = 12;
/// Entries of the compressor's hash table.
pub(crate) const TABLE_SIZE: usize = 1 << HASH_LOG;
/// Misses before the search step grows by one (LZ4's skip strength).
const SKIP_TRIGGER: u32 = 6;

/// The largest block [`compress_block`] writes for `n` bytes of input (LZ4's
/// `LZ4_compressBound`).
#[must_use]
pub const fn compress_block_bound(n: usize) -> usize {
    n + n / 255 + 16
}

/// `data` as one raw LZ4 block, without a frame around it: the format of Pulsar's LZ4
/// payloads, whose reader learns the decompressed size apart. Matches are found greedily on a
/// hash of four bytes, as LZ4's default (`LZ4_compress_default`) does.
///
/// ```
/// let data = b"abcabcabcabcabcabcabcabcabcabcabcabc".repeat(10);
/// let block = akio_lz4::compress_block(&data);
/// assert!(block.len() < data.len() / 4);
/// assert_eq!(akio_lz4::decompress_block(&block, data.len()).unwrap(), data);
/// ```
#[must_use]
pub fn compress_block(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(compress_block_bound(data.len()));
    let mut table = vec![0u32; TABLE_SIZE];
    compress_into(data, &mut out, &mut table);
    out
}

/// The content of one raw LZ4 block, refused with [`Error::TooLarge`] past `out_len_limit`
/// bytes: no more than that is ever allocated. Matches may not reach before the block.
///
/// ```
/// use akio_lz4::{Error, compress_block, decompress_block};
///
/// let block = compress_block(&[7u8; 1000]);
/// assert_eq!(decompress_block(&block, 1000).unwrap(), [7u8; 1000]);
/// assert_eq!(decompress_block(&block, 999), Err(Error::TooLarge));
/// ```
pub fn decompress_block(data: &[u8], out_len_limit: usize) -> Result<Vec<u8>, Error> {
    // An LZ4 block expands at most about 255 times; reserve a guess, never past the limit.
    let mut out = Vec::with_capacity(out_len_limit.min(data.len().saturating_mul(4)));
    decompress_into(data, &mut out, 0, out_len_limit)?;
    Ok(out)
}

fn read32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn read64(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

fn hash(seq: u32) -> usize {
    (seq.wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)) as usize
}

/// Positions are kept in the table as `u32`: a block longer than 4 GiB is compressed as
/// literals past that point.
fn pos32(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// The length of the common prefix of `src[a..]` and `src[b..]` (`a < b`), not reading past
/// `end`.
fn common(src: &[u8], mut a: usize, mut b: usize, end: usize) -> usize {
    let start = b;
    while b + 8 <= end {
        let x = read64(src, a) ^ read64(src, b);
        if x != 0 {
            return b - start + (x.trailing_zeros() / 8) as usize;
        }
        a += 8;
        b += 8;
    }
    while b < end && src[a] == src[b] {
        a += 1;
        b += 1;
    }
    b - start
}

/// Appends `src` to `out` as one LZ4 block; `table` (of [`TABLE_SIZE`] entries) is clobbered.
pub(crate) fn compress_into(src: &[u8], out: &mut Vec<u8>, table: &mut [u32]) {
    let n = src.len();
    out.reserve(compress_block_bound(n));
    let mut anchor = 0;
    if n > MF_LIMIT {
        table.fill(0);
        let search_end = n - MF_LIMIT; // the last position a match may start at
        let match_end = n - LAST_LITERALS;
        let mut i = 1;
        table[hash(read32(src, 0))] = 0;
        'outer: loop {
            // Look for a match, stepping further apart after every 64 misses.
            let mut search = 1u32 << SKIP_TRIGGER;
            let mut cand;
            loop {
                if i > search_end {
                    break 'outer;
                }
                let seq = read32(src, i);
                let h = hash(seq);
                cand = table[h] as usize;
                table[h] = pos32(i);
                if cand < i && i - cand <= MAX_OFFSET && read32(src, cand) == seq {
                    break;
                }
                i += (search >> SKIP_TRIGGER) as usize;
                search += 1;
            }
            // Extend backwards over the pending literals.
            while i > anchor && cand > 0 && src[i - 1] == src[cand - 1] {
                i -= 1;
                cand -= 1;
            }
            let len = MIN_MATCH + common(src, cand + MIN_MATCH, i + MIN_MATCH, match_end);
            sequence(out, &src[anchor..i], i - cand, len);
            i += len;
            anchor = i;
            if i > search_end {
                break;
            }
            table[hash(read32(src, i - 2))] = pos32(i - 2);
        }
    }
    sequence(out, &src[anchor..], 0, 0);
}

fn length(out: &mut Vec<u8>, n: usize) {
    if n < 15 {
        return;
    }
    let mut n = n - 15;
    while n >= 255 {
        out.push(255);
        n -= 255;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.push(n as u8);
}

/// Appends literals and a match (none when `match_len` is 0: the block's last sequence).
fn sequence(out: &mut Vec<u8>, lits: &[u8], offset: usize, match_len: usize) {
    let ml = match_len.saturating_sub(MIN_MATCH);
    #[allow(clippy::cast_possible_truncation)]
    out.push(((lits.len().min(15) as u8) << 4) | ml.min(15) as u8);
    length(out, lits.len());
    out.extend_from_slice(lits);
    if match_len == 0 {
        return;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.extend_from_slice(&(offset as u16).to_le_bytes());
    length(out, ml);
}

/// Reads the bytes of a length past the token's 15, refused past `cap` with `err`.
fn read_length(
    src: &[u8],
    i: &mut usize,
    mut n: usize,
    cap: usize,
    err: Error,
) -> Result<usize, Error> {
    loop {
        let b = *src.get(*i).ok_or(Error::Truncated)?;
        *i += 1;
        n += usize::from(b);
        if n > cap {
            return Err(err);
        }
        if b != 255 {
            return Ok(n);
        }
    }
}

/// Appends `len` bytes copied from `off` bytes back (the copy may overlap what it writes).
pub(crate) fn copy_match(out: &mut Vec<u8>, off: usize, len: usize) {
    let start = out.len() - off;
    if off >= len {
        out.extend_from_within(start..start + len);
        return;
    }
    // A run: what lies from `start` repeats with period `off`; double the copy each time.
    let mut done = 0;
    while done < len {
        let k = (out.len() - start).min(len - done);
        out.extend_from_within(start..start + k);
        done += k;
    }
}

/// Appends the content of the LZ4 block `src` to `out`. Matches may refer to `out[hist..]`;
/// `out` grows to at most `limit` bytes ([`Error::TooLarge`] beyond).
pub(crate) fn decompress_into(
    src: &[u8],
    out: &mut Vec<u8>,
    hist: usize,
    limit: usize,
) -> Result<(), Error> {
    let mut i = 0;
    loop {
        let tok = *src.get(i).ok_or(Error::Truncated)?;
        i += 1;
        let mut ll = usize::from(tok >> 4);
        if ll == 15 {
            ll = read_length(src, &mut i, ll, src.len(), Error::Truncated)?;
        }
        if ll > src.len() - i {
            return Err(Error::Truncated);
        }
        if ll > limit - out.len() {
            return Err(Error::TooLarge);
        }
        out.extend_from_slice(&src[i..i + ll]);
        i += ll;
        if i == src.len() {
            return Ok(()); // the last sequence has no match
        }
        if src.len() - i < 2 {
            return Err(Error::Truncated);
        }
        let off = usize::from(u16::from_le_bytes([src[i], src[i + 1]]));
        i += 2;
        if off == 0 || off > out.len() - hist {
            return Err(Error::BadOffset);
        }
        let mut ml = usize::from(tok & 15);
        let room = limit - out.len();
        if ml == 15 {
            ml = read_length(src, &mut i, ml, room, Error::TooLarge)?;
        }
        ml += MIN_MATCH;
        if ml > room {
            return Err(Error::TooLarge);
        }
        copy_match(out, off, ml);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_inputs_are_literals() {
        for n in 0..=13 {
            let data: Vec<u8> = (0..n).map(|i| (i % 3) as u8).collect();
            let b = compress_block(&data);
            assert_eq!(decompress_block(&b, n).unwrap(), data, "n = {n}");
        }
        assert_eq!(compress_block(b""), [0]);
    }

    #[test]
    fn end_conditions_hold() {
        // The last match ends at least five bytes before the end; the last five bytes are
        // literals.
        let data = vec![b'x'; 100];
        let b = compress_block(&data);
        assert_eq!(
            b,
            [0x1F, b'x', 1, 0, 0x4B, 0x50, b'x', b'x', b'x', b'x', b'x']
        );
    }

    #[test]
    fn hostile_blocks() {
        // Empty input, a match offset of zero or before the start, a cut length.
        assert_eq!(decompress_block(b"", 10), Err(Error::Truncated));
        assert_eq!(
            decompress_block(&[0x10, b'a', 0, 0], 10),
            Err(Error::BadOffset)
        );
        assert_eq!(
            decompress_block(&[0x10, b'a', 2, 0], 10),
            Err(Error::BadOffset)
        );
        assert_eq!(decompress_block(&[0xF0, 255], 10), Err(Error::Truncated));
        assert_eq!(
            decompress_block(&[0x10, b'a', 1], 10),
            Err(Error::Truncated)
        );
        // A run of a byte announced longer than the limit fails before it is written.
        let bomb = [0x1F, b'a', 1, 0, 255, 255, 255, 255, 255, 255, 255, 0, 0x00];
        assert_eq!(decompress_block(&bomb, 1000), Err(Error::TooLarge));
        assert_eq!(
            decompress_block(&bomb, 1 + 4 + 15 + 7 * 255).unwrap().len(),
            1805
        );
    }
}
