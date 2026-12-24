//! The LZ4 block format: sequences of literals and matches (offsets of at most 65535 bytes).

use std::cell::RefCell;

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
/// Maximum input size for a single 64 KiB frame chunk (`u16` table + thread-local scratch).
pub(crate) const FRAME_BLOCK_MAX: usize = 64 << 10;
/// Maximum initial preallocation from untrusted size hints before bytes are decoded.
pub(crate) const INITIAL_RESERVE_CAP: usize = 64 << 10;
const SCRATCH_BOUND: usize = compress_block_bound(FRAME_BLOCK_MAX);
/// Extra pre-zeroed room in the decoder window so 16-byte fast copies stay in bounds.
const WILD: usize = 32;

thread_local! {
    static LZ4_U32_TABLE: RefCell<Vec<u32>> = RefCell::new(vec![0u32; TABLE_SIZE]);
    static LZ4_SCRATCH: RefCell<Vec<u8>> = RefCell::new(vec![0u8; SCRATCH_BOUND]);
}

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
    if data.len() <= FRAME_BLOCK_MAX {
        return LZ4_SCRATCH.with(|cell| {
            if let Ok(mut scratch) = cell.try_borrow_mut() {
                let mut table = [0u16; TABLE_SIZE];
                let n = compress_into_slice(data, &mut scratch, &mut table);
                return scratch[..n].to_vec();
            }
            let mut out = Vec::new();
            let mut table = [0u16; TABLE_SIZE];
            compress_into_chunked(data, &mut out, &mut table);
            out
        });
    }
    let mut out = Vec::new();
    LZ4_U32_TABLE.with(|cell| {
        if let Ok(mut table) = cell.try_borrow_mut() {
            compress_into_chunked(data, &mut out, table.as_mut_slice());
        } else {
            let mut table = vec![0u32; TABLE_SIZE];
            compress_into_chunked(data, &mut out, table.as_mut_slice());
        }
    });
    out
}

/// Compresses one `<= 64 KiB` chunk using the thread-local scratch buffer and passes the exact
/// compressed slice to `f`.
pub(crate) fn compress_chunk_with<R>(chunk: &[u8], f: impl FnOnce(&[u8]) -> R) -> R {
    LZ4_SCRATCH.with(|cell| {
        if let Ok(mut scratch) = cell.try_borrow_mut() {
            let mut table = [0u16; TABLE_SIZE];
            let n = compress_into_slice(chunk, &mut scratch, &mut table);
            return f(&scratch[..n]);
        }
        let mut out = Vec::new();
        let mut table = [0u16; TABLE_SIZE];
        compress_into_chunked(chunk, &mut out, &mut table);
        f(&out)
    })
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
    let guess = out_len_limit.min(data.len().saturating_mul(4).max(64));
    let mut out = Out::with_guess(guess, out_len_limit);
    decompress_into(data, &mut out, 0, out_len_limit)?;
    Ok(out.finish())
}

trait HashTable {
    fn clear(&mut self);
    fn get(&self, h: usize) -> usize;
    fn set(&mut self, h: usize, pos: usize);
}

impl HashTable for [u16; TABLE_SIZE] {
    #[inline(always)]
    fn clear(&mut self) {
        self.fill(0);
    }

    #[inline(always)]
    fn get(&self, h: usize) -> usize {
        usize::from(self[h])
    }

    #[inline(always)]
    #[allow(clippy::cast_possible_truncation)]
    fn set(&mut self, h: usize, pos: usize) {
        self[h] = pos as u16;
    }
}

impl HashTable for [u32] {
    #[inline(always)]
    fn clear(&mut self) {
        self.fill(0);
    }

    #[inline(always)]
    fn get(&self, h: usize) -> usize {
        self[h] as usize
    }

    #[inline(always)]
    fn set(&mut self, h: usize, pos: usize) {
        self[h] = pos32(pos);
    }
}

#[inline(always)]
fn read32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[inline(always)]
fn read64(b: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[i..i + 8]);
    u64::from_le_bytes(a)
}

#[inline(always)]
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
#[inline]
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

#[inline]
fn fast_copy_short(dst: &mut [u8], src: &[u8]) {
    let len = src.len();
    if len == 0 {
        return;
    }
    if len < 4 {
        dst[0] = src[0];
        if len >= 2 {
            dst[1] = src[1];
            dst[len - 1] = src[len - 1];
        }
        return;
    }
    if len < 8 {
        dst[..4].copy_from_slice(&src[..4]);
        dst[len - 4..len].copy_from_slice(&src[len - 4..]);
        return;
    }
    if len <= 16 {
        dst[..8].copy_from_slice(&src[..8]);
        dst[len - 8..len].copy_from_slice(&src[len - 8..]);
        return;
    }
    dst[..len].copy_from_slice(src);
}

/// Writes a sequence whose literal length fits in 16 bytes and whose match length fits in a
/// single extension byte (`match_len < 15 + MIN_MATCH + 255`) into `dst[d..]` (caller guarantees
/// `lit_len <= 16`, `lit_start + 16 <= src.len()`, `match_len < 15 + MIN_MATCH + 255`, and
/// `d + 32 <= dst.len()`, which covers the 21-byte worst case).
#[inline(always)]
#[allow(clippy::cast_possible_truncation)]
fn write_short_seq(
    dst: &mut [u8],
    mut d: usize,
    src: &[u8],
    lit_start: usize,
    lit_len: usize,
    offset: usize,
    match_len: usize,
) -> usize {
    let ml = match_len.saturating_sub(MIN_MATCH);
    dst[d] = ((lit_len.min(15) as u8) << 4) | ml.min(15) as u8;
    d += 1;
    if lit_len >= 15 {
        dst[d] = (lit_len - 15) as u8;
        d += 1;
    }
    dst[d..d + 16].copy_from_slice(&src[lit_start..lit_start + 16]);
    d += lit_len;
    if match_len == 0 {
        return d;
    }
    let off = (offset as u16).to_le_bytes();
    dst[d] = off[0];
    dst[d + 1] = off[1];
    d += 2;
    if ml >= 15 {
        dst[d] = (ml - 15) as u8;
        d += 1;
    }
    d
}

const SHORT_MATCH_MAX: usize = 15 + MIN_MATCH + 255;

trait EncSink {
    fn write_seq(
        &mut self,
        src: &[u8],
        lit_start: usize,
        lit_end: usize,
        offset: usize,
        match_len: usize,
    );
}

struct SliceEnc<'a> {
    dst: &'a mut [u8],
    d: usize,
}

impl EncSink for SliceEnc<'_> {
    #[inline(always)]
    fn write_seq(
        &mut self,
        src: &[u8],
        lit_start: usize,
        lit_end: usize,
        offset: usize,
        match_len: usize,
    ) {
        let lit_len = lit_end - lit_start;
        if lit_len <= 16
            && match_len < SHORT_MATCH_MAX
            && lit_start + 16 <= src.len()
            && self.d + 32 <= self.dst.len()
        {
            self.d = write_short_seq(self.dst, self.d, src, lit_start, lit_len, offset, match_len);
            return;
        }
        self.d = sequence_slice(
            self.dst,
            self.d,
            &src[lit_start..lit_end],
            offset,
            match_len,
        );
    }
}

struct StackEnc<'a> {
    buf: [u8; 8192],
    d: usize,
    out: &'a mut Vec<u8>,
}

impl<'a> StackEnc<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            buf: [0u8; 8192],
            d: 0,
            out,
        }
    }

    fn flush(&mut self) {
        if self.d > 0 {
            self.out.extend_from_slice(&self.buf[..self.d]);
            self.d = 0;
        }
    }
}

impl EncSink for StackEnc<'_> {
    #[inline(always)]
    fn write_seq(
        &mut self,
        src: &[u8],
        lit_start: usize,
        lit_end: usize,
        offset: usize,
        match_len: usize,
    ) {
        let lit_len = lit_end - lit_start;
        if lit_len <= 16
            && match_len < SHORT_MATCH_MAX
            && lit_start + 16 <= src.len()
            && self.d + 32 <= self.buf.len()
        {
            self.d = write_short_seq(
                &mut self.buf,
                self.d,
                src,
                lit_start,
                lit_len,
                offset,
                match_len,
            );
            return;
        }
        self.write_seq_slow(src, lit_start, lit_end, offset, match_len);
    }
}

impl StackEnc<'_> {
    #[cold]
    fn write_seq_slow(
        &mut self,
        src: &[u8],
        lit_start: usize,
        lit_end: usize,
        offset: usize,
        match_len: usize,
    ) {
        let lit_len = lit_end - lit_start;
        let need = 1 + (lit_len / 255 + 1) + lit_len.max(16) + 2 + (match_len / 255 + 1);
        if self.d + need > self.buf.len() {
            self.flush();
        }
        if need <= self.buf.len() {
            self.d = sequence_slice(
                &mut self.buf,
                self.d,
                &src[lit_start..lit_end],
                offset,
                match_len,
            );
            return;
        }
        let ml = match_len.saturating_sub(MIN_MATCH);
        #[allow(clippy::cast_possible_truncation)]
        self.out
            .push(((lit_len.min(15) as u8) << 4) | ml.min(15) as u8);
        push_length(self.out, lit_len);
        self.out.extend_from_slice(&src[lit_start..lit_end]);
        if match_len == 0 {
            return;
        }
        #[allow(clippy::cast_possible_truncation)]
        self.out.extend_from_slice(&(offset as u16).to_le_bytes());
        push_length(self.out, ml);
    }
}

fn push_length(out: &mut Vec<u8>, n: usize) {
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

fn compress_core<T: HashTable + ?Sized, S: EncSink>(src: &[u8], sink: &mut S, table: &mut T) {
    let n = src.len();
    let mut anchor = 0;
    if n > MF_LIMIT {
        table.clear();
        let search_end = n - MF_LIMIT; // the last position a match may start at
        let match_end = n - LAST_LITERALS;
        let mut i = 1;
        table.set(hash(read32(src, 0)), 0);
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
                cand = table.get(h);
                table.set(h, i);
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
            sink.write_seq(src, anchor, i, i - cand, len);
            i += len;
            anchor = i;
            if i > search_end {
                break;
            }
            table.set(hash(read32(src, i - 2)), i - 2);
        }
    }
    sink.write_seq(src, anchor, n, 0, 0);
}

/// Writes `src` into `dst` (which must have at least `compress_block_bound(src.len())` bytes)
/// as one LZ4 block; returns the compressed length.
fn compress_into_slice<T: HashTable + ?Sized>(src: &[u8], dst: &mut [u8], table: &mut T) -> usize {
    let mut sink = SliceEnc { dst, d: 0 };
    compress_core(src, &mut sink, table);
    sink.d
}

fn compress_into_chunked<T: HashTable + ?Sized>(src: &[u8], out: &mut Vec<u8>, table: &mut T) {
    out.reserve(compress_block_bound(src.len()));
    let mut sink = StackEnc::new(out);
    compress_core(src, &mut sink, table);
    sink.flush();
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn length_slice(dst: &mut [u8], mut d: usize, n: usize) -> usize {
    if n < 15 {
        return d;
    }
    let mut n = n - 15;
    while n >= 255 {
        dst[d] = 255;
        d += 1;
        n -= 255;
    }
    dst[d] = n as u8;
    d + 1
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
fn sequence_slice(
    dst: &mut [u8],
    mut d: usize,
    lits: &[u8],
    offset: usize,
    match_len: usize,
) -> usize {
    let ml = match_len.saturating_sub(MIN_MATCH);
    dst[d] = ((lits.len().min(15) as u8) << 4) | ml.min(15) as u8;
    d += 1;
    d = length_slice(dst, d, lits.len());
    if !lits.is_empty() {
        fast_copy_short(&mut dst[d..d + lits.len()], lits);
        d += lits.len();
    }
    if match_len == 0 {
        return d;
    }
    let off = (offset as u16).to_le_bytes();
    dst[d] = off[0];
    dst[d + 1] = off[1];
    d += 2;
    length_slice(dst, d, ml)
}

/// Decoder output window backed by `Vec<u8>`, bounded strictly by `limit`.
pub(crate) struct Out {
    buf: Vec<u8>,
    pub(crate) pos: usize,
    limit: usize,
    guess: usize,
}

impl Out {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            limit,
            guess: 0,
        }
    }

    pub(crate) fn with_guess(guess: usize, limit: usize) -> Self {
        let g = guess.min(limit).min(INITIAL_RESERVE_CAP);
        let mut buf = Vec::new();
        if g > 0 {
            buf.reserve_exact(g);
            buf.resize(g, 0);
        }
        Self {
            buf,
            pos: 0,
            limit,
            guess: g,
        }
    }

    pub(crate) fn reserve_hint(&mut self, hint: usize) {
        let capped = hint.min(INITIAL_RESERVE_CAP);
        let target = self.pos.saturating_add(capped).min(self.limit);
        if self.buf.capacity() < target {
            self.buf.reserve_exact(target - self.buf.len());
        }
        self.guess = self.guess.max(target);
    }

    #[inline(always)]
    pub(crate) fn ensure(&mut self, need: usize) {
        let end = self.pos + need;
        if end <= self.buf.len() {
            return;
        }
        self.grow(end);
    }

    #[cold]
    fn grow(&mut self, end: usize) {
        let want_cap = end.saturating_add(WILD).min(self.limit);
        if self.buf.capacity() < want_cap {
            let cap = self
                .buf
                .capacity()
                .saturating_mul(2)
                .max(want_cap)
                .max(self.guess.min(self.limit))
                .min(self.limit);
            self.buf.reserve_exact(cap - self.buf.len());
        }
        // Zero ahead proportionally to output already produced (at least 512 B, at most 64 KiB)
        // so a tiny malformed frame with a large declared content_size cannot force 64 KiB of
        // zero-fill on its first literal.
        let ahead = end.clamp(512, 64 << 10);
        let zero_to = end
            .saturating_add(ahead)
            .min(self.buf.capacity())
            .min(self.limit);
        self.buf.resize(zero_to.max(end), 0);
    }

    #[inline(always)]
    pub(crate) fn write_slice(&mut self, src: &[u8]) {
        self.ensure(src.len());
        self.buf[self.pos..self.pos + src.len()].copy_from_slice(src);
        self.pos += src.len();
    }

    #[inline(always)]
    pub(crate) fn written(&self, start: usize) -> &[u8] {
        &self.buf[start..self.pos]
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        self.buf.truncate(self.pos);
        self.buf
    }
}

/// Reads the bytes of a length past the token's 15, refused past `cap` with `err`.
#[inline]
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

/// Copies `len` bytes from `start` to `pos` inside `buf` (`start < pos`), handling overlap.
#[inline(always)]
fn copy_match_slice(buf: &mut [u8], start: usize, pos: usize, off: usize, len: usize) {
    if off >= 16 && pos + len + 16 <= buf.len() {
        let mut k = 0;
        loop {
            buf.copy_within(start + k..start + k + 16, pos + k);
            k += 16;
            if k >= len {
                return;
            }
        }
    }
    if off >= len {
        buf.copy_within(start..start + len, pos);
        return;
    }
    if off == 1 {
        let b = buf[start];
        buf[pos..pos + len].fill(b);
        return;
    }
    let mut done = 0;
    while done < len {
        let k = (pos + done - start).min(len - done);
        buf.copy_within(start..start + k, pos + done);
        done += k;
    }
}

#[inline(always)]
fn copy_overlap_short(buf: &mut [u8], start: usize, pos: usize, off: usize, ml: usize) {
    if off == 1 {
        let b = buf[start];
        buf[pos..pos + ml].fill(b);
        return;
    }
    let mut done = 0;
    while done < ml {
        let k = (pos + done - start).min(ml - done);
        buf.copy_within(start..start + k, pos + done);
        done += k;
    }
}

/// Appends the content of the LZ4 block `src` to `out`. Matches may refer to `out` at `hist..`;
/// `out.pos` grows to at most `limit` bytes ([`Error::TooLarge`] beyond).
pub(crate) fn decompress_into(
    src: &[u8],
    out: &mut Out,
    hist: usize,
    limit: usize,
) -> Result<(), Error> {
    let mut i = 0;
    loop {
        let mut tok = *src.get(i).ok_or(Error::Truncated)?;
        i += 1;

        // Fast path: short literals (< 15) and short match (< 15 -> 4..=18), away from buffer ends.
        // `out.buf` may be pre-zeroed past a frame block's `limit` (`block_end < out.limit`), so
        // clamp to `fast_end = buf.len().min(limit)` to keep both slice writes and `pos` in bounds.
        let mut pos = out.pos;
        let buf = out.buf.as_mut_slice();
        let fast_end = buf.len().min(limit);
        while (tok & 0x0F) != 0x0F
            && (tok & 0xF0) != 0xF0
            && i + 16 <= src.len()
            && pos + WILD <= fast_end
        {
            let ll = usize::from(tok >> 4);
            buf[pos..pos + 16].copy_from_slice(&src[i..i + 16]);
            pos += ll;
            i += ll;
            let off = usize::from(u16::from_le_bytes([src[i], src[i + 1]]));
            i += 2;
            if off == 0 || off > pos - hist {
                out.pos = pos;
                return Err(Error::BadOffset);
            }
            let ml = usize::from(tok & 0x0F) + MIN_MATCH;
            let start = pos - off;
            if off >= 18 {
                buf.copy_within(start..start + 18, pos);
            } else if off >= 16 {
                buf.copy_within(start..start + 16, pos);
                if ml > 16 {
                    buf[pos + 16] = buf[start + 16];
                    buf[pos + 17] = buf[start + 17];
                }
            } else {
                copy_overlap_short(buf, start, pos, off, ml);
            }
            pos += ml;
            tok = *src.get(i).ok_or(Error::Truncated)?;
            i += 1;
        }
        out.pos = pos;

        let mut ll = usize::from(tok >> 4);
        if ll == 15 {
            ll = read_length(src, &mut i, ll, src.len(), Error::Truncated)?;
        }
        if ll > src.len() - i {
            return Err(Error::Truncated);
        }
        if ll > limit - out.pos {
            return Err(Error::TooLarge);
        }
        out.write_slice(&src[i..i + ll]);
        i += ll;
        if i == src.len() {
            return Ok(()); // the last sequence has no match
        }
        if src.len() - i < 2 {
            return Err(Error::Truncated);
        }
        let off = usize::from(u16::from_le_bytes([src[i], src[i + 1]]));
        i += 2;
        if off == 0 || off > out.pos - hist {
            return Err(Error::BadOffset);
        }
        let mut ml = usize::from(tok & 15);
        let room = limit - out.pos;
        if ml == 15 {
            ml = read_length(src, &mut i, ml, room, Error::TooLarge)?;
        }
        ml += MIN_MATCH;
        if ml > room {
            return Err(Error::TooLarge);
        }
        out.ensure(ml);
        let start = out.pos - off;
        copy_match_slice(&mut out.buf, start, out.pos, off, ml);
        out.pos += ml;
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

    #[test]
    fn stack_enc_long_match_near_buffer_end() {
        // Inputs > 64 KiB use `StackEnc` (`[u8; 8192]`). Drive `StackEnc::d` close to 8160 before
        // a long run (`ml >= 15 + 255`) so `write_short_seq` would overflow `[u8; 8192]` if it
        // accepted arbitrarily long matches.
        let mut x = 0x1234_5678u32;
        let mut noise = Vec::with_capacity(8200);
        for _ in 0..8200 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            noise.push((x >> 24) as u8);
        }
        for prefix_len in (8080..=8160).step_by(4) {
            let mut data = Vec::with_capacity(prefix_len + 60_020);
            data.extend_from_slice(&noise[..prefix_len]);
            // Anchor a short match back into `noise[0..4]` so `StackEnc::write_seq_slow` places
            // `d` right near 8160, followed immediately by a long run of a single byte.
            data.extend_from_slice(&noise[..4]);
            data.extend(std::iter::repeat_n(0xAAu8, 60_000));
            data.extend_from_slice(b"tail!");
            assert!(data.len() > FRAME_BLOCK_MAX);
            let packed = compress_block(&data);
            assert_eq!(
                decompress_block(&packed, data.len()).unwrap(),
                data,
                "prefix_len = {prefix_len}"
            );
        }
        // Also exercise exact SHORT_MATCH_MAX boundaries on both SliceEnc (<= 64 KiB) and StackEnc.
        for run in [18usize, 19, 273, 274, 275, 4096] {
            let mut small = vec![b'A'; run + 16];
            small.extend_from_slice(b"end!!");
            let packed = compress_block(&small);
            assert_eq!(decompress_block(&packed, small.len()).unwrap(), small);

            let mut large = vec![0u8; FRAME_BLOCK_MAX];
            for (idx, b) in large.iter_mut().enumerate() {
                *b = ((idx * 37) ^ (idx >> 5)) as u8;
            }
            large.extend(std::iter::repeat_n(b'Z', run + 8));
            large.extend_from_slice(b"end!!");
            let packed = compress_block(&large);
            assert_eq!(decompress_block(&packed, large.len()).unwrap(), large);
        }
    }

    #[test]
    fn initial_preallocation_is_capped() {
        let huge = (usize::MAX / 2).min(1 << 40);
        let out = Out::with_guess(huge, huge);
        assert!(out.buf.capacity() <= INITIAL_RESERVE_CAP);

        let mut out2 = Out::new(huge);
        out2.reserve_hint(huge);
        assert!(out2.buf.capacity() <= INITIAL_RESERVE_CAP);
    }

    #[test]
    fn grow_does_not_zero_64k_on_first_small_write() {
        let mut out = Out::new(1 << 20);
        out.reserve_hint(64 << 10);
        out.write_slice(b"x");
        assert!(
            out.buf.len() <= 1024,
            "first 1-byte write zeroed {} bytes",
            out.buf.len()
        );
        assert_eq!(out.finish(), b"x");
    }
}
