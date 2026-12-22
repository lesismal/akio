//! Snappy's raw format: the content's length as a varint, then literals and copies.

use std::cell::RefCell;

use crate::Error;

/// Fragments compressed apart (matches stay inside one), as the reference compressor does.
const FRAGMENT: usize = 64 << 10;
/// Maximum initial preallocation from an untrusted length header before bytes are decoded.
const INITIAL_RESERVE_CAP: usize = 64 << 10;
const HASH_LOG: u32 = 14;
const TABLE_SIZE: usize = 1 << HASH_LOG;
/// Shorter inputs are not worth searching (the reference's `kInputMarginBytes` + 2).
const MIN_SEARCH: usize = 17;
/// A match is not looked for in the last 15 bytes of a fragment.
const MARGIN: usize = 15;
const SCRATCH_BOUND: usize = max_compressed_len(FRAGMENT);
const WORD_MASK: [u32; 5] = [0, 0xFF, 0xFFFF, 0x00FF_FFFF, 0xFFFF_FFFF];

/// Lookup table for Snappy copy tags (`tag & 3 != 0`):
/// - bits `0..=6`: match length (`1..=64`)
/// - bits `7..=9`: extra offset bytes (`1`, `2`, `4`)
/// - bits `10..=12`: high 3 bits of offset for Copy1 (`0..=7`), `0` otherwise.
const COPY_TABLE: [u16; 256] = {
    let mut t = [0u16; 256];
    let mut tag = 0usize;
    while tag < 256 {
        let kind = tag & 3;
        if kind == 1 {
            let len = ((tag >> 2) & 7) + 4;
            let hi = tag >> 5;
            t[tag] = (len as u16) | (1 << 7) | ((hi as u16) << 10);
        } else if kind == 2 {
            let len = (tag >> 2) + 1;
            t[tag] = (len as u16) | (2 << 7);
        } else if kind == 3 {
            let len = (tag >> 2) + 1;
            t[tag] = (len as u16) | (4 << 7);
        }
        tag += 1;
    }
    t
};

struct Scratch {
    table: Vec<u16>,
    buf: Vec<u8>,
}

impl Scratch {
    fn new() -> Self {
        Self {
            table: vec![0u16; TABLE_SIZE],
            buf: vec![0u8; SCRATCH_BOUND],
        }
    }
}

thread_local! {
    static SNAPPY_SCRATCH: RefCell<Scratch> = RefCell::new(Scratch::new());
}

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
    let n = u32::try_from(data.len()).expect("snappy: input of 4 GiB or more");
    if data.len() <= FRAGMENT {
        return SNAPPY_SCRATCH.with(|cell| {
            if let Ok(mut s) = cell.try_borrow_mut() {
                let s = &mut *s;
                let mut d = write_varint(&mut s.buf, n);
                d = fragment_slice(data, &mut s.buf, d, &mut s.table);
                return s.buf[..d].to_vec();
            }
            compress_alloc(data, n)
        });
    }
    compress_alloc(data, n)
}

fn compress_alloc(data: &[u8], n: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_compressed_len(data.len()));
    let mut hdr = [0u8; 5];
    let hlen = write_varint(&mut hdr, n);
    out.extend_from_slice(&hdr[..hlen]);
    SNAPPY_SCRATCH.with(|cell| {
        if let Ok(mut s) = cell.try_borrow_mut() {
            let s = &mut *s;
            for f in data.chunks(FRAGMENT) {
                let d = fragment_slice(f, &mut s.buf, 0, &mut s.table);
                out.extend_from_slice(&s.buf[..d]);
            }
        } else {
            let mut s = Scratch::new();
            for f in data.chunks(FRAGMENT) {
                let d = fragment_slice(f, &mut s.buf, 0, &mut s.table);
                out.extend_from_slice(&s.buf[..d]);
            }
        }
    });
    out
}

/// Compresses one `<= 64 KiB` fragment (including its varint header) into the thread-local
/// scratch buffer and passes the exact slice to `f`.
pub(crate) fn compress_block_with<R>(chunk: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    let n = u32::try_from(chunk.len()).expect("snappy: input of 4 GiB or more");
    SNAPPY_SCRATCH.with(|cell| {
        if let Ok(mut s) = cell.try_borrow_mut() {
            let s = &mut *s;
            let mut d = write_varint(&mut s.buf, n);
            d = fragment_slice(chunk, &mut s.buf, d, &mut s.table);
            return f(&s.buf[..d]);
        }
        let packed = compress_alloc(chunk, n);
        f(&packed)
    })
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn write_varint(dst: &mut [u8], mut v: u32) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        dst[i] = (v as u8) | 0x80;
        v >>= 7;
        i += 1;
    }
    dst[i] = v as u8;
    i + 1
}

#[inline(always)]
fn load32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[inline(always)]
fn load64(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

#[inline(always)]
fn hash_shift(v: u32, shift: u32) -> usize {
    (v.wrapping_mul(0x1E35_A7BD) >> shift) as usize
}

/// Picks the power-of-two table log (`8..=14`) sized to `n`, matching the reference
/// compressor's `ComputeTableSize`.
#[inline]
fn table_log_for(n: usize) -> u32 {
    let mut log = 8u32;
    while (1usize << log) < n && log < HASH_LOG {
        log += 1;
    }
    log
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn literal_slice(dst: &mut [u8], mut d: usize, lit: &[u8]) -> usize {
    let n = lit.len() - 1;
    if n < 60 {
        dst[d] = (n as u8) << 2;
        d += 1;
    } else {
        let bytes = (usize::BITS - n.leading_zeros()).div_ceil(8) as usize;
        dst[d] = ((59 + bytes) as u8) << 2;
        d += 1;
        let nb = n.to_le_bytes();
        dst[d..d + bytes].copy_from_slice(&nb[..bytes]);
        d += bytes;
    }
    let len = lit.len();
    if len < 4 {
        dst[d] = lit[0];
        if len >= 2 {
            dst[d + 1] = lit[1];
            dst[d + len - 1] = lit[len - 1];
        }
    } else if len < 8 {
        dst[d..d + 4].copy_from_slice(&lit[..4]);
        dst[d + len - 4..d + len].copy_from_slice(&lit[len - 4..]);
    } else if len <= 16 {
        dst[d..d + 8].copy_from_slice(&lit[..8]);
        dst[d + len - 8..d + len].copy_from_slice(&lit[len - 8..]);
    } else {
        dst[d..d + len].copy_from_slice(lit);
    }
    d + len
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn literal_slice_in(src: &[u8], lit_start: usize, lit_end: usize, dst: &mut [u8], d: usize) -> usize {
    let len = lit_end - lit_start;
    if len <= 16 && lit_start + 16 <= src.len() && d + 17 <= dst.len() {
        dst[d] = ((len - 1) as u8) << 2;
        dst[d + 1..d + 17].copy_from_slice(&src[lit_start..lit_start + 16]);
        return d + 1 + len;
    }
    literal_slice(dst, d, &src[lit_start..lit_end])
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn copy2_slice(dst: &mut [u8], d: usize, offset: usize, len: usize) -> usize {
    dst[d] = (((len - 1) as u8) << 2) | 2;
    let off = (offset as u16).to_le_bytes();
    dst[d + 1] = off[0];
    dst[d + 2] = off[1];
    d + 3
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn copy_slice(dst: &mut [u8], mut d: usize, offset: usize, mut len: usize) -> usize {
    while len >= 68 {
        d = copy2_slice(dst, d, offset, 64);
        len -= 64;
    }
    if len > 64 {
        d = copy2_slice(dst, d, offset, 60);
        len -= 60;
    }
    if len >= 12 || offset >= 2048 {
        copy2_slice(dst, d, offset, len)
    } else {
        dst[d] = (((offset >> 8) as u8) << 5) | (((len - 4) as u8) << 2) | 1;
        dst[d + 1] = offset as u8;
        d + 2
    }
}

/// The length of the common prefix of `src[a..]` and `src[b..]` (`a < b`).
#[inline]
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
/// `CompressFragment`, writing into `dst[d..]`.
#[allow(clippy::cast_possible_truncation)]
fn fragment_slice(src: &[u8], dst: &mut [u8], mut d: usize, table: &mut [u16]) -> usize {
    let n = src.len();
    let mut next_emit = 0;
    if n >= MIN_SEARCH {
        let log = table_log_for(n);
        let shift = 32 - log;
        let table = &mut table[..1usize << log];
        table.fill(0);
        let limit = n - MARGIN;
        let mut s = 1;
        let mut next_hash = hash_shift(load32(src, s), shift);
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
                next_hash = hash_shift(load32(src, next_s), shift);
                if load32(src, s) == load32(src, cand) {
                    break;
                }
            }
            d = literal_slice_in(src, next_emit, s, dst, d);
            // Copies follow one another while the next position matches too.
            loop {
                let base = s;
                s += 4 + common(src, cand + 4, s + 4);
                d = copy_slice(dst, d, base - cand, s - base);
                next_emit = s;
                if s >= limit {
                    break 'outer;
                }
                let x = load64(src, s - 1);
                table[hash_shift(x as u32, shift)] = (s - 1) as u16;
                let h = hash_shift((x >> 8) as u32, shift);
                cand = usize::from(table[h]);
                table[h] = s as u16;
                if (x >> 8) as u32 != load32(src, cand) {
                    s += 1;
                    next_hash = hash_shift((x >> 16) as u32, shift);
                    break;
                }
            }
        }
    }
    if next_emit < n {
        d = literal_slice(dst, d, &src[next_emit..]);
    }
    d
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
    let (n, hdr_len) = header(data)?;
    if n > limit {
        return Err(Error::TooLarge);
    }
    let body = &data[hdr_len..];
    let mut out = Out::exact(n, body.len(), limit);
    decompress_body(body, &mut out, 0, n)?;
    Ok(out.finish())
}

/// Output buffer for Snappy decompression, bounded strictly by `limit`.
pub(crate) struct Out {
    buf: Vec<u8>,
    pos: usize,
    limit: usize,
}

impl Out {
    pub(crate) fn exact(n: usize, input_len: usize, limit: usize) -> Self {
        let initial = n
            .min(input_len.saturating_mul(4).max(4096))
            .min(limit)
            .min(INITIAL_RESERVE_CAP);
        let mut buf = Vec::new();
        if initial > 0 {
            buf.reserve_exact(initial);
            buf.resize(initial, 0);
        }
        Self { buf, pos: 0, limit }
    }

    pub(crate) fn with_guess(guess: usize, limit: usize) -> Self {
        let g = guess.min(limit).min(INITIAL_RESERVE_CAP);
        let mut buf = Vec::new();
        if g > 0 {
            buf.reserve_exact(g);
        }
        Self { buf, pos: 0, limit }
    }

    #[inline(always)]
    fn ensure_chunk(&mut self, n: usize, input_len: usize) {
        let initial = n
            .min(input_len.saturating_mul(4).max(4096))
            .min(INITIAL_RESERVE_CAP);
        let target = self.pos + initial;
        if target <= self.buf.len() {
            return;
        }
        let end = self.pos + n;
        if self.buf.capacity() < target {
            let cap = if self.buf.is_empty() && self.buf.capacity() == 0 {
                target
            } else {
                target
                    .max(self.buf.capacity().saturating_mul(2))
                    .min(end)
                    .min(self.limit)
            };
            self.buf.reserve_exact(cap - self.buf.len());
        }
        self.buf.resize(target, 0);
    }

    #[inline(always)]
    fn ensure_room(&mut self, target: usize, end: usize) {
        if target > self.buf.len() {
            if target > self.buf.capacity() {
                let cap = target
                    .max(self.buf.capacity().saturating_mul(2))
                    .min(end)
                    .min(self.limit);
                self.buf.reserve_exact(cap - self.buf.len());
            }
            self.buf.resize(target, 0);
        }
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.buf.truncate(self.pos);
        self.buf
    }
}

/// Appends the content of raw Snappy `data` to `out`, checking against `out.limit`.
pub(crate) fn decompress_into(data: &[u8], out: &mut Out) -> Result<(), Error> {
    let (n, hdr_len) = header(data)?;
    if n > out.limit - out.pos {
        return Err(Error::TooLarge);
    }
    let start = out.pos;
    let end = start + n;
    let body = &data[hdr_len..];
    out.ensure_chunk(n, body.len());
    decompress_body(body, out, start, end)
}

fn decompress_body(data: &[u8], out: &mut Out, start: usize, end: usize) -> Result<(), Error> {
    let mut i = 0usize;
    let mut pos = out.pos;
    while i < data.len() {
        // Fast path inside pre-zeroed frontier `out.buf.len() <= end`.
        let buf = out.buf.as_mut_slice();
        while i < data.len() {
            let tag = data[i];
            if tag & 3 == 0 {
                let len_code = usize::from(tag >> 2);
                if len_code < 16 && i + 17 <= data.len() && pos + 16 <= buf.len() {
                    let len = len_code + 1;
                    buf[pos..pos + 16].copy_from_slice(&data[i + 1..i + 17]);
                    i += 1 + len;
                    pos += len;
                    continue;
                }
                break;
            }
            if i + 5 <= data.len() && pos + 64 <= buf.len() {
                let entry = COPY_TABLE[usize::from(tag)];
                let len = usize::from(entry & 0x7F);
                let extra = usize::from((entry >> 7) & 7);
                let hi = usize::from(entry >> 10) << 8;
                let word = u32::from_le_bytes([
                    data[i + 1],
                    data[i + 2],
                    data[i + 3],
                    data[i + 4],
                ]);
                let off = hi | ((word & WORD_MASK[extra]) as usize);
                i += 1 + extra;
                if off == 0 || off > pos - start {
                    return Err(Error::BadOffset);
                }
                let mstart = pos - off;
                if off >= 16 {
                    if len <= 16 {
                        buf.copy_within(mstart..mstart + 16, pos);
                    } else {
                        let mut k = 0;
                        while k < len {
                            buf.copy_within(mstart + k..mstart + k + 16, pos + k);
                            k += 16;
                        }
                    }
                } else if off == 1 {
                    let b = buf[mstart];
                    buf[pos..pos + len].fill(b);
                } else if off >= len {
                    buf.copy_within(mstart..mstart + len, pos);
                } else {
                    copy_overlap(buf, mstart, pos, len);
                }
                pos += len;
                continue;
            }
            break;
        }
        if i >= data.len() {
            break;
        }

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
                if len > end - pos {
                    return Err(Error::SizeMismatch);
                }
                if pos + len > out.buf.len() {
                    // Zero ahead proportionally to the bytes produced so far (at most
                    // 64 KiB), not a fixed 64 KiB past them: a tiny malformed frame
                    // with a large declared size must not force a fixed zero-fill
                    // beyond the output (X-36b3a78e31, as the LZ4 grow() fix).
                    let ahead = (pos + len).min(64 << 10);
                    out.ensure_room((pos + len).saturating_add(ahead).min(end), end);
                }
                out.buf[pos..pos + len].copy_from_slice(&data[i..i + len]);
                i += len;
                pos += len;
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
        if off == 0 || off > pos - start {
            return Err(Error::BadOffset);
        }
        if len > end - pos {
            return Err(Error::SizeMismatch);
        }
        if pos + len > out.buf.len() {
            // Zero ahead proportionally to the bytes produced so far (at most 64 KiB),
            // not a fixed 64 KiB past them (X-36b3a78e31, as the LZ4 grow() fix).
            let ahead = (pos + len).min(64 << 10);
            out.ensure_room((pos + len).saturating_add(ahead).min(end), end);
        }
        let mstart = pos - off;
        copy_match_slice(&mut out.buf, mstart, pos, off, len);
        pos += len;
    }
    if pos != end {
        return Err(Error::SizeMismatch);
    }
    out.pos = pos;
    Ok(())
}

#[inline(always)]
fn copy_overlap(buf: &mut [u8], mstart: usize, pos: usize, len: usize) {
    let mut done = 0;
    while done < len {
        let k = (pos + done - mstart).min(len - done);
        buf.copy_within(mstart..mstart + k, pos + done);
        done += k;
    }
}

#[inline(always)]
fn copy_match_slice(buf: &mut [u8], mstart: usize, pos: usize, off: usize, len: usize) {
    if off >= len {
        buf.copy_within(mstart..mstart + len, pos);
        return;
    }
    if off == 1 {
        let b = buf[mstart];
        buf[pos..pos + len].fill(b);
        return;
    }
    copy_overlap(buf, mstart, pos, len);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literal(out: &mut Vec<u8>, lit: &[u8]) {
        let start = out.len();
        out.resize(start + 5 + lit.len(), 0);
        let end = literal_slice(out, start, lit);
        out.truncate(end);
    }

    fn copy(out: &mut Vec<u8>, offset: usize, len: usize) {
        let start = out.len();
        out.resize(start + 64, 0);
        let end = copy_slice(out, start, offset, len);
        out.truncate(end);
    }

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

    #[test]
    fn literal_over_64k_round_trips() {
        // A single raw Snappy literal larger than the 64 KiB pre-zeroed frontier must grow
        // `Out::buf` to cover `pos + len`, not clamp to `pos + 64 KiB`.
        let payload: Vec<u8> = (0..70_000usize).map(|i| ((i * 73) ^ (i >> 3)) as u8).collect();
        let mut encoded = Vec::with_capacity(10 + payload.len());
        let mut hdr = [0u8; 5];
        #[allow(clippy::cast_possible_truncation)]
        let hlen = write_varint(&mut hdr, payload.len() as u32);
        encoded.extend_from_slice(&hdr[..hlen]);
        literal(&mut encoded, &payload);
        assert_eq!(decompress(&encoded, payload.len()).unwrap(), payload);

        // Also test a >64 KiB literal starting at a non-zero offset followed by a copy.
        let mut combined = Vec::with_capacity(100 + payload.len() + 32);
        combined.extend(std::iter::repeat_n(b'k', 100));
        combined.extend_from_slice(&payload);
        combined.extend_from_slice(&payload[payload.len() - 32..]);

        let mut encoded2 = Vec::with_capacity(16 + combined.len());
        #[allow(clippy::cast_possible_truncation)]
        let hlen2 = write_varint(&mut hdr, combined.len() as u32);
        encoded2.extend_from_slice(&hdr[..hlen2]);
        literal(&mut encoded2, &combined[..100]);
        literal(&mut encoded2, &payload);
        copy(&mut encoded2, 32, 32);
        assert_eq!(decompress(&encoded2, combined.len()).unwrap(), combined);
    }

    #[test]
    fn truncated_payload_with_huge_header_does_not_preallocate() {
        let declared = 1u32 << 30; // 1 GiB
        let limit = declared as usize;
        let out = Out::exact(limit, 2, limit);
        assert!(out.buf.capacity() <= INITIAL_RESERVE_CAP);
        let out_guess = Out::with_guess(limit, limit);
        assert!(out_guess.buf.capacity() <= INITIAL_RESERVE_CAP);

        // Raw Snappy: varint declaring 1 GiB + truncated 2-byte literal tag (`0x04`, 1 byte present).
        let mut raw_truncated = [0u8; 7];
        let hlen = write_varint(&mut raw_truncated, declared);
        raw_truncated[hlen] = 0x04;
        raw_truncated[hlen + 1] = b'a';
        assert_eq!(
            decompress(&raw_truncated[..hlen + 2], limit),
            Err(Error::Truncated)
        );
        // Header alone with no elements fails with SizeMismatch without preallocating 1 GiB.
        assert_eq!(decompress(&raw_truncated[..hlen], limit), Err(Error::SizeMismatch));

        // Xerial-framed block declaring 1 GiB with truncated literal also avoids preallocation.
        let mut framed = Vec::new();
        framed.extend_from_slice(&crate::xerial::MAGIC);
        framed.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1]);
        let block = &raw_truncated[..hlen + 2];
        #[allow(clippy::cast_possible_truncation)]
        framed.extend_from_slice(&(block.len() as u32).to_be_bytes());
        framed.extend_from_slice(block);
        assert_eq!(
            crate::decompress_any(&framed, limit),
            Err(Error::Truncated)
        );
    }
}
