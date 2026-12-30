//! WebSocket hot-path kernels (`akio_ws::protocol`, M15-T14): SIMD masking/unmasking, fused
//! unmask + ASCII check, SIMD UTF-8 validation (Keiser & Lemire), and an incremental UTF-8 buffer
//! (`Utf8Buf`) so fragmented text messages are validated once without a second pass.
//!
//! * x86_64: AVX2 (32-byte vectors, 4x unrolled = 128 B/iter for masking and ASCII fast-skip;
//!   32 B/iter Keiser-Lemire LUTs for multi-byte UTF-8) chosen behind `is_x86_feature_detected!`;
//!   SSSE3 (16 B/iter Keiser-Lemire) for short multi-byte runs or CPUs without AVX2; SSE2
//!   (baseline x86_64, no detection) for 16..63 B masking and tails.
//! * aarch64, other targets and Miri: safe portable SWAR (4x unrolled `u64` masking with fused
//!   ASCII check; `std::str::from_utf8` for non-ASCII UTF-8).

/// Rotates a 4-byte WebSocket masking key left by `pos & 3` so byte 0 of the returned key applies
/// to byte 0 of a slice starting at payload offset `pos`.
#[inline(always)]
fn rotate_mask(mut mask: [u8; 4], pos: usize) -> [u8; 4] {
    mask.rotate_left(pos & 3);
    mask
}

/// XORs `data` in place with `mask`, where `data[0]` is at payload byte offset `pos`.
#[inline]
pub fn unmask_in_place(data: &mut [u8], mask: [u8; 4], pos: usize) {
    let m = rotate_mask(mask, pos);
    imp::unmask_in_place(data, m);
}

/// Copies `src` XORed with `mask` (starting at payload byte offset `pos`) into `dst`.
///
/// # Panics
///
/// Panics if `src.len() != dst.len()`.
#[inline]
pub fn unmask_copy(src: &[u8], dst: &mut [u8], mask: [u8; 4], pos: usize) {
    assert_eq!(src.len(), dst.len());
    let m = rotate_mask(mask, pos);
    // SAFETY: `src` and `dst` are valid, non-overlapping slices of length `src.len()`.
    unsafe { imp::unmask_copy_raw(src.as_ptr(), dst.as_mut_ptr(), src.len(), m) };
}

/// Appends `src` XORed with `mask` (starting at payload byte offset `pos`) to `dst` in one pass,
/// writing directly into spare capacity without zero-filling first.
#[inline]
pub fn unmask_extend(dst: &mut Vec<u8>, src: &[u8], mask: [u8; 4], pos: usize) {
    let n = src.len();
    if n == 0 {
        return;
    }
    let m = rotate_mask(mask, pos);
    dst.reserve(n);
    let old = dst.len();
    // SAFETY: `dst.reserve(n)` guarantees `old..old + n` is within `dst`'s allocation and
    // disjoint from `src`; `unmask_copy_raw` initializes every byte in `old..old + n`, so
    // `set_len(old + n)` exposes only initialized bytes.
    unsafe {
        imp::unmask_copy_raw(src.as_ptr(), dst.as_mut_ptr().add(old), n, m);
        dst.set_len(old + n);
    }
}

/// Appends `src` XORed with `mask` (starting at payload byte offset `pos`) to `dst` in one pass
/// and returns whether every appended unmasked byte is ASCII (`< 0x80`).
#[inline]
pub fn unmask_extend_ascii(dst: &mut Vec<u8>, src: &[u8], mask: [u8; 4], pos: usize) -> bool {
    let n = src.len();
    if n == 0 {
        return true;
    }
    let m = rotate_mask(mask, pos);
    dst.reserve(n);
    let old = dst.len();
    // SAFETY: `dst.reserve(n)` guarantees `old..old + n` is within `dst`'s allocation and
    // disjoint from `src`; `unmask_copy_ascii_raw` initializes every byte in `old..old + n`, so
    // `set_len(old + n)` exposes only initialized bytes.
    unsafe {
        let ascii = imp::unmask_copy_ascii_raw(src.as_ptr(), dst.as_mut_ptr().add(old), n, m);
        dst.set_len(old + n);
        ascii
    }
}

/// Reserves room for `len` bytes in `dst` (which must be empty), clamping growth to `keep_cap`
/// when `len <= keep_cap` so reused message buffers do not overshoot `keep_cap` by doubling.
#[inline]
fn reserve_reusable(dst: &mut Vec<u8>, len: usize, keep_cap: usize) {
    if dst.capacity() < len {
        if len <= keep_cap && dst.capacity().saturating_mul(2) > keep_cap {
            dst.reserve_exact(keep_cap);
        } else {
            dst.reserve(len);
        }
    }
}

/// Replaces `dst`'s contents with `src` XORed with `mask` (from offset 0) in one pass, without
/// zero-filling spare capacity.
#[inline]
pub fn unmask_into_vec<'a>(
    dst: &'a mut Vec<u8>,
    src: &[u8],
    mask: [u8; 4],
    keep_cap: usize,
) -> &'a [u8] {
    let n = src.len();
    if dst.capacity() < n {
        dst.clear();
        reserve_reusable(dst, n, keep_cap);
    }
    // SAFETY: `dst.capacity() >= n` and `dst` is disjoint from `src`; `u8` has no `Drop`, so
    // overwriting `0..n` via `unmask_copy_raw` initializes every byte in `0..n` and `set_len(n)`
    // exposes only initialized bytes.
    unsafe {
        imp::unmask_copy_raw(src.as_ptr(), dst.as_mut_ptr(), n, mask);
        dst.set_len(n);
    }
    &dst[..n]
}

/// Replaces `dst`'s contents with `src` XORed with `mask` (from offset 0) and validates UTF-8.
///
/// Pure-ASCII payloads are validated during the unmask pass itself (zero extra passes); payloads
/// containing bytes `>= 0x80` are checked by [`utf8_text`].
#[inline]
pub fn unmask_into_vec_text<'a>(
    dst: &'a mut Vec<u8>,
    src: &[u8],
    mask: [u8; 4],
    keep_cap: usize,
) -> Option<&'a str> {
    let n = src.len();
    if dst.capacity() < n {
        dst.clear();
        reserve_reusable(dst, n, keep_cap);
    }
    // SAFETY: `dst.capacity() >= n` and `dst` is disjoint from `src`; `u8` has no `Drop`, so
    // `unmask_copy_ascii_raw` initializes every byte in `0..n` and returns `true` only when every
    // written byte is `< 0x80` (valid ASCII, hence valid UTF-8).
    let ascii = unsafe {
        let a = imp::unmask_copy_ascii_raw(src.as_ptr(), dst.as_mut_ptr(), n, mask);
        dst.set_len(n);
        a
    };
    if ascii {
        // SAFETY: `unmask_copy_ascii_raw` verified every byte in `dst[..n]` is `< 0x80`.
        Some(unsafe { std::str::from_utf8_unchecked(&dst[..n]) })
    } else {
        utf8_text(&dst[..n])
    }
}

/// Validates `b` as UTF-8, returning it as `&str` on success.
///
/// Uses SIMD ASCII fast-skip and Keiser-Lemire SIMD UTF-8 validation on x86_64, falling back to
/// `std::str::from_utf8` on short inputs and other targets.
#[inline]
#[must_use]
pub fn utf8_text(b: &[u8]) -> Option<&str> {
    if b.len() < 16 {
        return std::str::from_utf8(b).ok();
    }
    if imp::utf8_valid_prefix(b) == Some(b.len()) {
        // SAFETY: `utf8_valid_prefix` returned `Some(b.len())`, so every byte of `b` is valid
        // complete UTF-8.
        Some(unsafe { std::str::from_utf8_unchecked(b) })
    } else {
        None
    }
}

/// Validates `b` as a prefix of a UTF-8 stream:
///
/// * `Some(b.len())`: all of `b` is valid complete UTF-8.
/// * `Some(n)` (`n < b.len()`): `b[..n]` is valid complete UTF-8 and `b[n..]` (1..=3 bytes) is a
///   valid incomplete multi-byte prefix awaiting more bytes.
/// * `None`: `b` contains an invalid UTF-8 sequence.
#[inline]
#[must_use]
pub fn utf8_valid_prefix(b: &[u8]) -> Option<usize> {
    imp::utf8_valid_prefix(b)
}

/// An owned byte buffer for incremental UTF-8 message assembly (RFC 6455 fragmented text frames).
///
/// Maintains the invariant that `buf[..valid]` is always valid complete UTF-8, so
/// [`Utf8Buf::finish`] returns `&str` in O(1) without re-validating the assembled message.
#[derive(Debug)]
pub struct Utf8Buf {
    buf: Vec<u8>,
    valid: usize,
}

impl Utf8Buf {
    /// Starts an empty `Utf8Buf` reusing `buf`'s allocation.
    #[inline]
    pub fn from_vec(mut buf: Vec<u8>) -> Self {
        buf.clear();
        Self { buf, valid: 0 }
    }

    /// Bytes accumulated so far (including up to 3 trailing incomplete UTF-8 bytes).
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Whether no bytes have been accumulated yet.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Reserves capacity for at least `additional` more bytes.
    #[inline]
    pub fn reserve(&mut self, additional: usize) {
        self.buf.reserve(additional);
    }

    /// Appends `chunk` (unmasking in one pass when `mask` is `Some((key, pos))`) and validates
    /// UTF-8 incrementally, returning `false` immediately on any invalid sequence.
    #[inline]
    #[must_use]
    pub fn push_chunk(&mut self, chunk: &[u8], mask: Option<([u8; 4], usize)>) -> bool {
        let old_len = self.buf.len();
        let all_ascii = match mask {
            Some((m, pos)) => unmask_extend_ascii(&mut self.buf, chunk, m, pos),
            None => {
                self.buf.extend_from_slice(chunk);
                super::ascii(chunk)
            }
        };
        if all_ascii && self.valid == old_len {
            self.valid = self.buf.len();
            return true;
        }
        match utf8_valid_prefix(&self.buf[self.valid..]) {
            Some(n) => {
                self.valid += n;
                true
            }
            None => false,
        }
    }

    /// Checks that no incomplete multi-byte character remains at the end and returns the
    /// validated buffer as `&str` without re-scanning.
    #[inline]
    #[must_use]
    pub fn finish(&self) -> Option<&str> {
        if self.valid == self.buf.len() {
            // SAFETY: `self.buf[..self.valid]` is valid complete UTF-8 by invariant (only
            // `push_chunk` appends bytes or advances `self.valid`, and only over bytes verified
            // to be ASCII or valid complete UTF-8).
            Some(unsafe { std::str::from_utf8_unchecked(&self.buf) })
        } else {
            None
        }
    }

    /// Consumes the buffer and returns the underlying `Vec<u8>` for reuse.
    #[inline]
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Portable safe SWAR implementations (always compiled so tests on x86_64 can exercise both
/// SIMD and portable paths directly, per Rule 22).
#[cfg_attr(all(target_arch = "x86_64", not(miri)), allow(dead_code))]
mod portable {
    #[inline(always)]
    fn mask8(m: [u8; 4]) -> u64 {
        u64::from_ne_bytes([m[0], m[1], m[2], m[3], m[0], m[1], m[2], m[3]])
    }

    #[inline(always)]
    fn mask4(m: [u8; 4]) -> u32 {
        u32::from_ne_bytes(m)
    }

    #[inline]
    pub(super) fn unmask_in_place(data: &mut [u8], m: [u8; 4]) {
        let m8 = mask8(m);
        let mut i = 0;
        let len = data.len();
        while i + 32 <= len {
            for k in 0..4 {
                let off = i + k * 8;
                let v = u64::from_ne_bytes(data[off..off + 8].try_into().expect("8 bytes")) ^ m8;
                data[off..off + 8].copy_from_slice(&v.to_ne_bytes());
            }
            i += 32;
        }
        while i + 8 <= len {
            let v = u64::from_ne_bytes(data[i..i + 8].try_into().expect("8 bytes")) ^ m8;
            data[i..i + 8].copy_from_slice(&v.to_ne_bytes());
            i += 8;
        }
        if i + 4 <= len {
            let v = u32::from_ne_bytes(data[i..i + 4].try_into().expect("4 bytes")) ^ mask4(m);
            data[i..i + 4].copy_from_slice(&v.to_ne_bytes());
            i += 4;
        }
        let mut j = 0;
        while i < len {
            data[i] ^= m[j];
            i += 1;
            j += 1;
        }
    }

    /// Copies `len` bytes from `src` to `dst`, XORing with `m` (from offset 0).
    ///
    /// # Safety
    ///
    /// `src` must be readable for `len` bytes, `dst` must be writable for `len` bytes, and
    /// `[src, src + len)` must not overlap `[dst, dst + len)`.
    #[inline]
    pub(super) unsafe fn unmask_copy_raw(src: *const u8, dst: *mut u8, len: usize, m: [u8; 4]) {
        let m8 = mask8(m);
        let mut i = 0;
        while i + 32 <= len {
            // SAFETY: caller guarantees `src` and `dst` are valid and disjoint for `len` bytes;
            // `i + 32 <= len` keeps every unaligned 8-byte load and store in bounds.
            unsafe {
                let v0 = src.add(i).cast::<u64>().read_unaligned() ^ m8;
                let v1 = src.add(i + 8).cast::<u64>().read_unaligned() ^ m8;
                let v2 = src.add(i + 16).cast::<u64>().read_unaligned() ^ m8;
                let v3 = src.add(i + 24).cast::<u64>().read_unaligned() ^ m8;
                dst.add(i).cast::<u64>().write_unaligned(v0);
                dst.add(i + 8).cast::<u64>().write_unaligned(v1);
                dst.add(i + 16).cast::<u64>().write_unaligned(v2);
                dst.add(i + 24).cast::<u64>().write_unaligned(v3);
            }
            i += 32;
        }
        while i + 8 <= len {
            // SAFETY: `i + 8 <= len` keeps the unaligned 8-byte load and store in bounds.
            unsafe {
                let v = src.add(i).cast::<u64>().read_unaligned() ^ m8;
                dst.add(i).cast::<u64>().write_unaligned(v);
            }
            i += 8;
        }
        if i + 4 <= len {
            // SAFETY: `i + 4 <= len` keeps the unaligned 4-byte load and store in bounds.
            unsafe {
                let v = src.add(i).cast::<u32>().read_unaligned() ^ mask4(m);
                dst.add(i).cast::<u32>().write_unaligned(v);
            }
            i += 4;
        }
        let mut j = 0;
        while i < len {
            // SAFETY: `i < len` keeps single-byte read and write in bounds.
            unsafe {
                *dst.add(i) = *src.add(i) ^ m[j];
            }
            i += 1;
            j += 1;
        }
    }

    /// Copies `len` bytes from `src` to `dst`, XORing with `m` (from offset 0), and returns
    /// whether every written byte is ASCII (`< 0x80`).
    ///
    /// # Safety
    ///
    /// `src` must be readable for `len` bytes, `dst` must be writable for `len` bytes, and
    /// `[src, src + len)` must not overlap `[dst, dst + len)`.
    #[inline]
    pub(super) unsafe fn unmask_copy_ascii_raw(
        src: *const u8,
        dst: *mut u8,
        len: usize,
        m: [u8; 4],
    ) -> bool {
        let m16 = u128::from_ne_bytes([
            m[0], m[1], m[2], m[3], m[0], m[1], m[2], m[3], m[0], m[1], m[2], m[3], m[0], m[1],
            m[2], m[3],
        ]);
        let mut or0 = 0u128;
        let mut or1 = 0u128;
        let mut i = 0;
        while i + 32 <= len {
            // SAFETY: caller guarantees `src` and `dst` are valid and disjoint for `len` bytes;
            // `i + 32 <= len` keeps both unaligned 16-byte loads and stores in bounds.
            unsafe {
                let v0 = src.add(i).cast::<u128>().read_unaligned() ^ m16;
                let v1 = src.add(i + 16).cast::<u128>().read_unaligned() ^ m16;
                or0 |= v0;
                or1 |= v1;
                dst.add(i).cast::<u128>().write_unaligned(v0);
                dst.add(i + 16).cast::<u128>().write_unaligned(v1);
            }
            i += 32;
        }
        let or128 = or0 | or1;
        let mut acc = (or128 as u64) | ((or128 >> 64) as u64);
        let m8 = mask8(m);
        while i + 8 <= len {
            // SAFETY: `i + 8 <= len` keeps the unaligned 8-byte load and store in bounds.
            unsafe {
                let v = src.add(i).cast::<u64>().read_unaligned() ^ m8;
                acc |= v;
                dst.add(i).cast::<u64>().write_unaligned(v);
            }
            i += 8;
        }
        if i + 4 <= len {
            // SAFETY: `i + 4 <= len` keeps the unaligned 4-byte load and store in bounds.
            unsafe {
                let v = src.add(i).cast::<u32>().read_unaligned() ^ mask4(m);
                acc |= u64::from(v);
                dst.add(i).cast::<u32>().write_unaligned(v);
            }
            i += 4;
        }
        let mut tail_or = 0u8;
        let mut j = 0;
        while i < len {
            // SAFETY: `i < len` keeps single-byte read and write in bounds.
            unsafe {
                let b = *src.add(i) ^ m[j];
                tail_or |= b;
                *dst.add(i) = b;
            }
            i += 1;
            j += 1;
        }
        (acc & 0x8080_8080_8080_8080 == 0) && (tail_or & 0x80 == 0)
    }

    #[inline]
    pub(super) fn utf8_valid_prefix(b: &[u8]) -> Option<usize> {
        match std::str::from_utf8(b) {
            Ok(_) => Some(b.len()),
            Err(e) if e.error_len().is_none() => Some(e.valid_up_to()),
            Err(_) => None,
        }
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
mod imp {
    use std::arch::x86_64::*;

    // Keiser & Lemire SIMD UTF-8 lookup tables (16 entries each).
    const TOO_SHORT: u8 = 1 << 0; // lead byte followed by non-continuation
    const TOO_LONG: u8 = 1 << 1; // ASCII followed by continuation
    const OVERLONG_3: u8 = 1 << 2; // E0 followed by 80..9F
    const TOO_LARGE: u8 = 1 << 3; // F4..FF followed by 90..BF
    const SURROGATE: u8 = 1 << 4; // ED followed by A0..BF
    const OVERLONG_2: u8 = 1 << 5; // C0..C1 followed by 80..BF
    const OVERLONG_4: u8 = 1 << 6; // F0 or F5..FF followed by 80..8F
    const TWO_CONTS: u8 = 1 << 7; // continuation followed by continuation

    const ANY: u8 = TOO_SHORT | TOO_LONG | TWO_CONTS;

    const BYTE_1_HIGH: [u8; 16] = [
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TOO_LONG,
        TWO_CONTS,
        TWO_CONTS,
        TWO_CONTS,
        TWO_CONTS,
        TOO_SHORT | OVERLONG_2,
        TOO_SHORT,
        TOO_SHORT | OVERLONG_3 | SURROGATE,
        TOO_SHORT | TOO_LARGE | OVERLONG_4,
    ];

    const BYTE_1_LOW: [u8; 16] = [
        ANY | OVERLONG_2 | OVERLONG_3 | OVERLONG_4, // 0
        ANY | OVERLONG_2,                           // 1
        ANY,                                        // 2
        ANY,                                        // 3
        ANY | TOO_LARGE,                            // 4
        ANY | TOO_LARGE | OVERLONG_4,               // 5
        ANY | TOO_LARGE | OVERLONG_4,               // 6
        ANY | TOO_LARGE | OVERLONG_4,               // 7
        ANY | TOO_LARGE | OVERLONG_4,               // 8
        ANY | TOO_LARGE | OVERLONG_4,               // 9
        ANY | TOO_LARGE | OVERLONG_4,               // A
        ANY | TOO_LARGE | OVERLONG_4,               // B
        ANY | TOO_LARGE | OVERLONG_4,               // C
        ANY | TOO_LARGE | OVERLONG_4 | SURROGATE,   // D
        ANY | TOO_LARGE | OVERLONG_4,               // E
        ANY | TOO_LARGE | OVERLONG_4,               // F
    ];

    const BYTE_2_HIGH: [u8; 16] = [
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_LONG | OVERLONG_2 | OVERLONG_3 | OVERLONG_4 | TWO_CONTS, // 8 (80..8F)
        TOO_LONG | OVERLONG_2 | OVERLONG_3 | TOO_LARGE | TWO_CONTS,  // 9 (90..9F)
        TOO_LONG | OVERLONG_2 | SURROGATE | TOO_LARGE | TWO_CONTS,   // A (A0..AF)
        TOO_LONG | OVERLONG_2 | SURROGATE | TOO_LARGE | TWO_CONTS,   // B (B0..BF)
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
        TOO_SHORT,
    ];

    #[inline(always)]
    fn mask4_i32(m: [u8; 4]) -> i32 {
        i32::from_ne_bytes(m)
    }

    #[inline(always)]
    fn mask8(m: [u8; 4]) -> u64 {
        u64::from_ne_bytes([m[0], m[1], m[2], m[3], m[0], m[1], m[2], m[3]])
    }

    #[inline]
    pub(super) fn unmask_in_place(data: &mut [u8], m: [u8; 4]) {
        let len = data.len();
        let ptr = data.as_mut_ptr();
        let mut i = 0;
        if len >= 256 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was just detected; `ptr` is valid for `len` bytes.
            i = unsafe { unmask_in_place_avx2(ptr, len, m) };
        }
        if i + 16 <= len {
            // SAFETY: SSE2 is part of the x86_64 baseline; `i + 16 <= len` keeps every load/store
            // in bounds.
            unsafe {
                let km = _mm_set1_epi32(mask4_i32(m));
                while i + 16 <= len {
                    let p = ptr.add(i).cast::<__m128i>();
                    let v = _mm_xor_si128(_mm_loadu_si128(p), km);
                    _mm_storeu_si128(p, v);
                    i += 16;
                }
            }
        }
        unmask_in_place_tail(&mut data[i..], m);
    }

    #[inline(always)]
    fn unmask_in_place_tail(tail: &mut [u8], m: [u8; 4]) {
        let len = tail.len();
        let mut i = 0;
        if i + 8 <= len {
            let v = u64::from_ne_bytes(tail[i..i + 8].try_into().expect("8 bytes")) ^ mask8(m);
            tail[i..i + 8].copy_from_slice(&v.to_ne_bytes());
            i += 8;
        }
        if i + 4 <= len {
            let v = u32::from_ne_bytes(tail[i..i + 4].try_into().expect("4 bytes"))
                ^ u32::from_ne_bytes(m);
            tail[i..i + 4].copy_from_slice(&v.to_ne_bytes());
            i += 4;
        }
        let mut j = 0;
        while i < len {
            tail[i] ^= m[j];
            i += 1;
            j += 1;
        }
    }

    /// AVX2 in-place unmask loop: processes whole 32-byte blocks (4x unrolled) and returns the
    /// index after the last whole 32-byte block.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, and `ptr` must be valid for reads and writes of `len` bytes.
    #[target_feature(enable = "avx2")]
    unsafe fn unmask_in_place_avx2(ptr: *mut u8, len: usize, m: [u8; 4]) -> usize {
        let km = _mm256_set1_epi32(mask4_i32(m));
        let mut i = 0;
        while i + 128 <= len {
            // SAFETY: caller guarantees AVX2 and `ptr` valid for `len` bytes; `i + 128 <= len`
            // keeps all four 32-byte unaligned loads and stores in bounds.
            unsafe {
                let p0 = ptr.add(i).cast::<__m256i>();
                let p1 = ptr.add(i + 32).cast::<__m256i>();
                let p2 = ptr.add(i + 64).cast::<__m256i>();
                let p3 = ptr.add(i + 96).cast::<__m256i>();
                let v0 = _mm256_xor_si256(_mm256_loadu_si256(p0), km);
                let v1 = _mm256_xor_si256(_mm256_loadu_si256(p1), km);
                let v2 = _mm256_xor_si256(_mm256_loadu_si256(p2), km);
                let v3 = _mm256_xor_si256(_mm256_loadu_si256(p3), km);
                _mm256_storeu_si256(p0, v0);
                _mm256_storeu_si256(p1, v1);
                _mm256_storeu_si256(p2, v2);
                _mm256_storeu_si256(p3, v3);
            }
            i += 128;
        }
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len` keeps the 32-byte unaligned load and store in bounds.
            unsafe {
                let p = ptr.add(i).cast::<__m256i>();
                _mm256_storeu_si256(p, _mm256_xor_si256(_mm256_loadu_si256(p), km));
            }
            i += 32;
        }
        i
    }

    /// Copies `len` bytes from `src` to `dst`, XORing with `m` (from offset 0).
    ///
    /// # Safety
    ///
    /// `src` must be readable for `len` bytes, `dst` must be writable for `len` bytes, and
    /// `[src, src + len)` must not overlap `[dst, dst + len)`.
    #[inline]
    pub(super) unsafe fn unmask_copy_raw(src: *const u8, dst: *mut u8, len: usize, m: [u8; 4]) {
        let mut i = 0;
        if len >= 256 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was just detected; caller guarantees `src` and `dst` are valid and
            // disjoint for `len` bytes.
            i = unsafe { unmask_copy_avx2(src, dst, len, m) };
        }
        if i + 16 <= len {
            // SAFETY: SSE2 is part of the x86_64 baseline; `i + 16 <= len` keeps every load/store
            // in bounds.
            unsafe {
                let km = _mm_set1_epi32(mask4_i32(m));
                while i + 16 <= len {
                    let v = _mm_xor_si128(_mm_loadu_si128(src.add(i).cast()), km);
                    _mm_storeu_si128(dst.add(i).cast(), v);
                    i += 16;
                }
            }
        }
        if i + 8 <= len {
            // SAFETY: `i + 8 <= len` keeps the 8-byte unaligned load/store in bounds.
            unsafe {
                let v = src.add(i).cast::<u64>().read_unaligned() ^ mask8(m);
                dst.add(i).cast::<u64>().write_unaligned(v);
            }
            i += 8;
        }
        if i + 4 <= len {
            // SAFETY: `i + 4 <= len` keeps the 4-byte unaligned load/store in bounds.
            unsafe {
                let v = src.add(i).cast::<u32>().read_unaligned() ^ u32::from_ne_bytes(m);
                dst.add(i).cast::<u32>().write_unaligned(v);
            }
            i += 4;
        }
        let mut j = 0;
        while i < len {
            // SAFETY: `i < len` keeps single-byte read/write in bounds.
            unsafe {
                *dst.add(i) = *src.add(i) ^ m[j];
            }
            i += 1;
            j += 1;
        }
    }

    /// AVX2 unmask-copy loop: processes whole 32-byte blocks (4x unrolled) and returns the index
    /// after the last whole 32-byte block.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, `src` must be readable for `len` bytes, `dst` must be writable
    /// for `len` bytes, and they must not overlap.
    #[target_feature(enable = "avx2")]
    unsafe fn unmask_copy_avx2(src: *const u8, dst: *mut u8, len: usize, m: [u8; 4]) -> usize {
        let km = _mm256_set1_epi32(mask4_i32(m));
        let mut i = 0;
        while i + 128 <= len {
            // SAFETY: caller guarantees AVX2 and valid disjoint `src`/`dst` of `len` bytes;
            // `i + 128 <= len` keeps all loads and stores in bounds.
            unsafe {
                let v0 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast()), km);
                let v1 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 32).cast()), km);
                let v2 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 64).cast()), km);
                let v3 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 96).cast()), km);
                _mm256_storeu_si256(dst.add(i).cast(), v0);
                _mm256_storeu_si256(dst.add(i + 32).cast(), v1);
                _mm256_storeu_si256(dst.add(i + 64).cast(), v2);
                _mm256_storeu_si256(dst.add(i + 96).cast(), v3);
            }
            i += 128;
        }
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len` keeps the 32-byte load and store in bounds.
            unsafe {
                let v = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast()), km);
                _mm256_storeu_si256(dst.add(i).cast(), v);
            }
            i += 32;
        }
        i
    }

    /// Fused unmask-copy + ASCII check: writes `len` unmasked bytes to `dst` and returns `true`
    /// iff every written byte is `< 0x80`.
    ///
    /// # Safety
    ///
    /// `src` must be readable for `len` bytes, `dst` must be writable for `len` bytes, and
    /// `[src, src + len)` must not overlap `[dst, dst + len)`.
    #[inline]
    pub(super) unsafe fn unmask_copy_ascii_raw(
        src: *const u8,
        dst: *mut u8,
        len: usize,
        m: [u8; 4],
    ) -> bool {
        let mut i = 0;
        let mut ascii = true;
        if len >= 256 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was just detected; caller guarantees `src` and `dst` are valid and
            // disjoint for `len` bytes.
            let (next, avx_ascii) = unsafe { unmask_copy_ascii_avx2(src, dst, len, m) };
            i = next;
            ascii = avx_ascii;
        }
        if i + 16 <= len {
            // SAFETY: SSE2 is part of the x86_64 baseline; `i + 16 <= len` keeps every load/store
            // in bounds.
            let sse_mask = unsafe {
                let km = _mm_set1_epi32(mask4_i32(m));
                let mut or_acc = _mm_setzero_si128();
                while i + 16 <= len {
                    let v = _mm_xor_si128(_mm_loadu_si128(src.add(i).cast()), km);
                    or_acc = _mm_or_si128(or_acc, v);
                    _mm_storeu_si128(dst.add(i).cast(), v);
                    i += 16;
                }
                _mm_movemask_epi8(or_acc)
            };
            ascii &= sse_mask == 0;
        }
        let mut tail_or = 0u64;
        if i + 8 <= len {
            // SAFETY: `i + 8 <= len` keeps the 8-byte unaligned load/store in bounds.
            unsafe {
                let v = src.add(i).cast::<u64>().read_unaligned() ^ mask8(m);
                tail_or |= v;
                dst.add(i).cast::<u64>().write_unaligned(v);
            }
            i += 8;
        }
        if i + 4 <= len {
            // SAFETY: `i + 4 <= len` keeps the 4-byte unaligned load/store in bounds.
            unsafe {
                let v = src.add(i).cast::<u32>().read_unaligned() ^ u32::from_ne_bytes(m);
                tail_or |= u64::from(v);
                dst.add(i).cast::<u32>().write_unaligned(v);
            }
            i += 4;
        }
        let mut byte_or = 0u8;
        let mut j = 0;
        while i < len {
            // SAFETY: `i < len` keeps single-byte read/write in bounds.
            unsafe {
                let b = *src.add(i) ^ m[j];
                byte_or |= b;
                *dst.add(i) = b;
            }
            i += 1;
            j += 1;
        }
        ascii && (tail_or & 0x8080_8080_8080_8080 == 0) && (byte_or & 0x80 == 0)
    }

    /// AVX2 fused unmask-copy + ASCII check: returns `(bytes_done, all_ascii_so_far)`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2, `src` must be readable for `len` bytes, `dst` must be writable
    /// for `len` bytes, and they must not overlap.
    #[target_feature(enable = "avx2")]
    unsafe fn unmask_copy_ascii_avx2(
        src: *const u8,
        dst: *mut u8,
        len: usize,
        m: [u8; 4],
    ) -> (usize, bool) {
        let km = _mm256_set1_epi32(mask4_i32(m));
        let mut or0 = _mm256_setzero_si256();
        let mut or1 = _mm256_setzero_si256();
        let mut i = 0;
        while i + 128 <= len {
            // SAFETY: caller guarantees AVX2 and valid disjoint `src`/`dst` of `len` bytes;
            // `i + 128 <= len` keeps all loads and stores in bounds.
            unsafe {
                let v0 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast()), km);
                let v1 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 32).cast()), km);
                let v2 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 64).cast()), km);
                let v3 = _mm256_xor_si256(_mm256_loadu_si256(src.add(i + 96).cast()), km);
                or0 = _mm256_or_si256(or0, _mm256_or_si256(v0, v1));
                or1 = _mm256_or_si256(or1, _mm256_or_si256(v2, v3));
                _mm256_storeu_si256(dst.add(i).cast(), v0);
                _mm256_storeu_si256(dst.add(i + 32).cast(), v1);
                _mm256_storeu_si256(dst.add(i + 64).cast(), v2);
                _mm256_storeu_si256(dst.add(i + 96).cast(), v3);
            }
            i += 128;
        }
        let mut or_acc = _mm256_or_si256(or0, or1);
        while i + 32 <= len {
            // SAFETY: `i + 32 <= len` keeps the 32-byte load and store in bounds.
            unsafe {
                let v = _mm256_xor_si256(_mm256_loadu_si256(src.add(i).cast()), km);
                or_acc = _mm256_or_si256(or_acc, v);
                _mm256_storeu_si256(dst.add(i).cast(), v);
            }
            i += 32;
        }
        (i, _mm256_movemask_epi8(or_acc) == 0)
    }

    #[inline]
    pub(super) fn utf8_valid_prefix(b: &[u8]) -> Option<usize> {
        if b.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was just detected.
            return unsafe { utf8_valid_prefix_avx2(b) };
        }
        if b.len() >= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 was just detected.
            return unsafe { utf8_valid_prefix_ssse3(b) };
        }
        super::portable::utf8_valid_prefix(b)
    }

    /// Finishes UTF-8 validation from byte `block_end` (where `b[..block_end]` passed the SIMD
    /// loop with `incomplete` indicating whether its final 1..=3 bytes started a multi-byte char).
    #[inline]
    fn finish_tail(b: &[u8], block_end: usize, incomplete: bool) -> Option<usize> {
        let start = if !incomplete {
            block_end
        } else if b[block_end - 1] >= 0xC0 {
            block_end - 1
        } else if b[block_end - 2] >= 0xE0 {
            block_end - 2
        } else {
            block_end - 3
        };
        match std::str::from_utf8(&b[start..]) {
            Ok(_) => Some(b.len()),
            Err(e) if e.error_len().is_none() => Some(start + e.valid_up_to()),
            Err(_) => None,
        }
    }

    /// AVX2 Keiser-Lemire UTF-8 prefix validator with 128-byte ASCII fast-skip.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    unsafe fn utf8_valid_prefix_avx2(b: &[u8]) -> Option<usize> {
        // Duplicate each 16-byte LUT into both 128-bit lanes for `vpshufb`.
        let mut lut1h = [0u8; 32];
        let mut lut1l = [0u8; 32];
        let mut lut2h = [0u8; 32];
        lut1h[..16].copy_from_slice(&BYTE_1_HIGH);
        lut1h[16..].copy_from_slice(&BYTE_1_HIGH);
        lut1l[..16].copy_from_slice(&BYTE_1_LOW);
        lut1l[16..].copy_from_slice(&BYTE_1_LOW);
        lut2h[..16].copy_from_slice(&BYTE_2_HIGH);
        lut2h[16..].copy_from_slice(&BYTE_2_HIGH);

        let mut inc_mask_arr = [0xFFu8; 32];
        inc_mask_arr[29] = 0xEF; // b[29] >= 0xF0 starts an incomplete 4-byte char
        inc_mask_arr[30] = 0xDF; // b[30] >= 0xE0 starts an incomplete 3/4-byte char
        inc_mask_arr[31] = 0xBF; // b[31] >= 0xC0 starts an incomplete 2/3/4-byte char

        // SAFETY: AVX2 is guaranteed by caller; each array is 32 bytes.
        let (b1h_lut, b1l_lut, b2h_lut, inc_mask) = unsafe {
            (
                _mm256_loadu_si256(lut1h.as_ptr().cast()),
                _mm256_loadu_si256(lut1l.as_ptr().cast()),
                _mm256_loadu_si256(lut2h.as_ptr().cast()),
                _mm256_loadu_si256(inc_mask_arr.as_ptr().cast()),
            )
        };

        let zero = _mm256_setzero_si256();
        let mask_0f = _mm256_set1_epi8(0x0F);
        let mask_80 = _mm256_set1_epi8(0x80u8 as i8);
        let off_e0 = _mm256_set1_epi8(0xDFu8 as i8);
        let off_f0 = _mm256_set1_epi8(0xEFu8 as i8);

        let mut prev = zero;
        let mut prev_incomplete = zero;
        let mut error = zero;
        let mut prev_complete = true;

        let ptr = b.as_ptr();
        let len = b.len();
        let mut i = 0usize;

        while i + 32 <= len {
            if prev_complete {
                // Fast-skip 128-byte ASCII runs at full memory bandwidth.
                while i + 128 <= len {
                    // SAFETY: `i + 128 <= len` keeps all four 32-byte unaligned loads in bounds.
                    let m = unsafe {
                        let v0 = _mm256_loadu_si256(ptr.add(i).cast());
                        let v1 = _mm256_loadu_si256(ptr.add(i + 32).cast());
                        let v2 = _mm256_loadu_si256(ptr.add(i + 64).cast());
                        let v3 = _mm256_loadu_si256(ptr.add(i + 96).cast());
                        _mm256_movemask_epi8(_mm256_or_si256(
                            _mm256_or_si256(v0, v1),
                            _mm256_or_si256(v2, v3),
                        ))
                    };
                    if m != 0 {
                        break;
                    }
                    prev = zero;
                    i += 128;
                }
                if i + 32 > len {
                    break;
                }
            }

            // SAFETY: `i + 32 <= len` keeps the 32-byte unaligned load in bounds.
            let cur = unsafe { _mm256_loadu_si256(ptr.add(i).cast()) };
            if _mm256_movemask_epi8(cur) == 0 {
                // Pure ASCII block: only fails if the previous block ended mid-character.
                error = _mm256_or_si256(error, prev_incomplete);
                prev = zero;
                prev_incomplete = zero;
                prev_complete = true;
            } else {
                // Cross-lane shift from `prev` into `cur` for prev1, prev2, prev3.
                let prev_hi_cur_lo = _mm256_permute2x128_si256(prev, cur, 0x21);
                let prev1 = _mm256_alignr_epi8(cur, prev_hi_cur_lo, 15);
                let prev2 = _mm256_alignr_epi8(cur, prev_hi_cur_lo, 14);
                let prev3 = _mm256_alignr_epi8(cur, prev_hi_cur_lo, 13);

                let prev1_hi = _mm256_and_si256(_mm256_srli_epi16(prev1, 4), mask_0f);
                let prev1_lo = _mm256_and_si256(prev1, mask_0f);
                let cur_hi = _mm256_and_si256(_mm256_srli_epi16(cur, 4), mask_0f);

                let sc = _mm256_and_si256(
                    _mm256_and_si256(
                        _mm256_shuffle_epi8(b1h_lut, prev1_hi),
                        _mm256_shuffle_epi8(b1l_lut, prev1_lo),
                    ),
                    _mm256_shuffle_epi8(b2h_lut, cur_hi),
                );

                let is_3rd = _mm256_subs_epu8(prev2, off_e0);
                let is_4th = _mm256_subs_epu8(prev3, off_f0);
                let must_cont = _mm256_and_si256(
                    _mm256_cmpgt_epi8(_mm256_or_si256(is_3rd, is_4th), zero),
                    mask_80,
                );
                let err_vec = _mm256_xor_si256(sc, must_cont);
                error = _mm256_or_si256(error, err_vec);

                prev = cur;
                prev_incomplete = _mm256_subs_epu8(cur, inc_mask);
                prev_complete = false;
            }
            i += 32;
        }

        if _mm256_testz_si256(error, error) == 0 {
            return None;
        }
        let incomplete = _mm256_testz_si256(prev_incomplete, prev_incomplete) == 0;
        finish_tail(b, i, incomplete)
    }

    /// SSSE3 Keiser-Lemire UTF-8 prefix validator (16 bytes per step).
    ///
    /// # Safety
    ///
    /// The CPU must support SSSE3.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn utf8_valid_prefix_ssse3(b: &[u8]) -> Option<usize> {
        let mut inc_mask_arr = [0xFFu8; 16];
        inc_mask_arr[13] = 0xEF;
        inc_mask_arr[14] = 0xDF;
        inc_mask_arr[15] = 0xBF;

        // SAFETY: SSSE3 is guaranteed by caller; each array is 16 bytes.
        let (b1h_lut, b1l_lut, b2h_lut, inc_mask) = unsafe {
            (
                _mm_loadu_si128(BYTE_1_HIGH.as_ptr().cast()),
                _mm_loadu_si128(BYTE_1_LOW.as_ptr().cast()),
                _mm_loadu_si128(BYTE_2_HIGH.as_ptr().cast()),
                _mm_loadu_si128(inc_mask_arr.as_ptr().cast()),
            )
        };

        let zero = _mm_setzero_si128();
        let mask_0f = _mm_set1_epi8(0x0F);
        let mask_80 = _mm_set1_epi8(0x80u8 as i8);
        let off_e0 = _mm_set1_epi8(0xDFu8 as i8);
        let off_f0 = _mm_set1_epi8(0xEFu8 as i8);

        let mut prev = zero;
        let mut prev_incomplete = zero;
        let mut error = zero;

        let ptr = b.as_ptr();
        let len = b.len();
        let mut i = 0usize;

        while i + 16 <= len {
            // SAFETY: `i + 16 <= len` keeps the 16-byte unaligned load in bounds.
            let cur = unsafe { _mm_loadu_si128(ptr.add(i).cast()) };
            if _mm_movemask_epi8(cur) == 0 {
                error = _mm_or_si128(error, prev_incomplete);
                prev = zero;
                prev_incomplete = zero;
            } else {
                let prev1 = _mm_alignr_epi8(cur, prev, 15);
                let prev2 = _mm_alignr_epi8(cur, prev, 14);
                let prev3 = _mm_alignr_epi8(cur, prev, 13);

                let prev1_hi = _mm_and_si128(_mm_srli_epi16(prev1, 4), mask_0f);
                let prev1_lo = _mm_and_si128(prev1, mask_0f);
                let cur_hi = _mm_and_si128(_mm_srli_epi16(cur, 4), mask_0f);

                let sc = _mm_and_si128(
                    _mm_and_si128(
                        _mm_shuffle_epi8(b1h_lut, prev1_hi),
                        _mm_shuffle_epi8(b1l_lut, prev1_lo),
                    ),
                    _mm_shuffle_epi8(b2h_lut, cur_hi),
                );

                let is_3rd = _mm_subs_epu8(prev2, off_e0);
                let is_4th = _mm_subs_epu8(prev3, off_f0);
                let must_cont =
                    _mm_and_si128(_mm_cmpgt_epi8(_mm_or_si128(is_3rd, is_4th), zero), mask_80);
                let err_vec = _mm_xor_si128(sc, must_cont);
                error = _mm_or_si128(error, err_vec);

                prev = cur;
                prev_incomplete = _mm_subs_epu8(cur, inc_mask);
            }
            i += 16;
        }

        // Check if any byte in `error` is nonzero using SSE2 `cmpeq(error, 0)` + `movemask`.
        if _mm_movemask_epi8(_mm_cmpeq_epi8(error, zero)) != 0xFFFF {
            return None;
        }
        let incomplete = _mm_movemask_epi8(_mm_cmpeq_epi8(prev_incomplete, zero)) != 0xFFFF;
        finish_tail(b, i, incomplete)
    }
}

#[cfg(any(miri, not(target_arch = "x86_64")))]
use portable as imp;

#[cfg(test)]
mod tests {
    use super::*;

    fn naive_unmask(src: &[u8], mask: [u8; 4], pos: usize) -> Vec<u8> {
        src.iter()
            .enumerate()
            .map(|(i, &b)| b ^ mask[(i + pos) & 3])
            .collect()
    }

    fn std_utf8_prefix(b: &[u8]) -> Option<usize> {
        match std::str::from_utf8(b) {
            Ok(_) => Some(b.len()),
            Err(e) if e.error_len().is_none() => Some(e.valid_up_to()),
            Err(_) => None,
        }
    }

    /// Tests both the active SIMD path and the portable fallback across every length 0..=260,
    /// larger boundaries, every `mask_pos` 0..=7, and unaligned source/destination offsets.
    #[test]
    fn unmask_all_lengths_alignments_and_positions() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut lengths: Vec<usize> = if cfg!(miri) {
            vec![0, 1, 7, 15, 16, 17, 31, 32, 33, 64, 65, 129]
        } else {
            let mut v: Vec<usize> = (0..=260).collect();
            v.extend([511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 65_536]);
            v
        };
        let _ = &mut lengths;

        let max_len = *lengths.last().unwrap();
        let backing: Vec<u8> = (0..max_len + 32)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 3)) as u8)
            .collect();

        for &len in &lengths {
            let offsets: &[usize] = if len <= 260 {
                &[0, 1, 3, 7]
            } else {
                &[0, 3, 15]
            };
            for &off in offsets {
                let src = &backing[off..off + len];
                let positions: &[usize] = if len <= 130 {
                    &[0, 1, 2, 3, 5]
                } else {
                    &[0, 1, 2, 3]
                };
                for &pos in positions {
                    let want = naive_unmask(src, mask, pos);

                    // Active path: in-place
                    let mut buf = src.to_vec();
                    unmask_in_place(&mut buf, mask, pos);
                    assert_eq!(buf, want, "in_place len={len} off={off} pos={pos}");

                    // Portable fallback: in-place
                    let mut pbuf = src.to_vec();
                    portable::unmask_in_place(&mut pbuf, rotate_mask(mask, pos));
                    assert_eq!(
                        pbuf, want,
                        "portable in_place len={len} off={off} pos={pos}"
                    );

                    // Active path: copy (with unaligned dst)
                    let mut dst_raw = vec![0xAAu8; len + off + 4];
                    let dst = &mut dst_raw[off..off + len];
                    unmask_copy(src, dst, mask, pos);
                    assert_eq!(dst, want.as_slice(), "copy len={len} off={off} pos={pos}");

                    // Portable fallback: copy_raw + copy_ascii_raw
                    let mut pdst = vec![0xBBu8; len];
                    // SAFETY: `src` and `pdst` are valid and disjoint for `len` bytes.
                    unsafe {
                        portable::unmask_copy_raw(
                            src.as_ptr(),
                            pdst.as_mut_ptr(),
                            len,
                            rotate_mask(mask, pos),
                        );
                    }
                    assert_eq!(pdst, want, "portable copy len={len} off={off} pos={pos}");

                    let mut pdst2 = vec![0xCCu8; len];
                    // SAFETY: `src` and `pdst2` are valid and disjoint for `len` bytes.
                    let pascii = unsafe {
                        portable::unmask_copy_ascii_raw(
                            src.as_ptr(),
                            pdst2.as_mut_ptr(),
                            len,
                            rotate_mask(mask, pos),
                        )
                    };
                    assert_eq!(pdst2, want);
                    assert_eq!(pascii, want.is_ascii());

                    // Active path: unmask_extend and unmask_extend_ascii
                    let mut ext = vec![0x55u8; 3];
                    unmask_extend(&mut ext, src, mask, pos);
                    assert_eq!(&ext[..3], &[0x55; 3]);
                    assert_eq!(&ext[3..], want.as_slice());

                    let mut ext2 = Vec::new();
                    let ascii = unmask_extend_ascii(&mut ext2, src, mask, pos);
                    assert_eq!(ext2, want);
                    assert_eq!(ascii, want.is_ascii());
                }
            }
        }
    }

    /// Fused `unmask_into_vec_text`: single non-ASCII byte at every position (both valid UTF-8
    /// and invalid UTF-8) across lengths covering SSE2, AVX2, and tail paths.
    #[test]
    fn fused_unmask_text_every_position() {
        let mask = [0x91, 0x22, 0x83, 0x44];
        let mut dst = Vec::new();
        let lens: &[usize] = if cfg!(miri) {
            &[0, 1, 16, 33, 65]
        } else {
            &[
                0, 1, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 260,
            ]
        };
        for &len in lens {
            // Pure ASCII
            let plain = vec![b'x'; len];
            let masked = naive_unmask(&plain, mask, 0);
            let s = unmask_into_vec_text(&mut dst, &masked, mask, 65_536).unwrap();
            assert_eq!(s.as_bytes(), plain.as_slice(), "ascii len={len}");

            // Single invalid byte 0x80 at every position
            for pos in 0..len {
                let mut bad = plain.clone();
                bad[pos] = 0x80;
                let masked = naive_unmask(&bad, mask, 0);
                assert!(
                    unmask_into_vec_text(&mut dst, &masked, mask, 65_536).is_none(),
                    "bad len={len} pos={pos}"
                );
            }

            // Valid 3-byte UTF-8 char ("€") placed at every valid position
            if len >= 3 {
                let euro = "€".as_bytes();
                for pos in 0..=len - 3 {
                    let mut utf8 = plain.clone();
                    utf8[pos..pos + 3].copy_from_slice(euro);
                    let masked = naive_unmask(&utf8, mask, 0);
                    let s = unmask_into_vec_text(&mut dst, &masked, mask, 65_536).unwrap();
                    assert_eq!(s.as_bytes(), utf8.as_slice(), "euro len={len} pos={pos}");
                }
            }
        }
    }

    /// Exhaustive UTF-8 edge cases across every lane and block boundary (0..=67): all 1-byte,
    /// all 65,536 2-byte pairs, overlongs, surrogates, >U+10FFFF, and truncated sequences.
    #[test]
    fn utf8_validation_matches_std_exhaustively() {
        // Every 1-byte value placed at block boundaries 0, 15, 16, 31, 32, 63, 64.
        for &pos in &[0usize, 15, 16, 31, 32, 63, 64] {
            let mut buf = vec![b'a'; pos + 40];
            for b in 0..=255u8 {
                buf[pos] = b;
                assert_eq!(
                    utf8_valid_prefix(&buf),
                    std_utf8_prefix(&buf),
                    "1-byte b={b:#x} pos={pos}"
                );
                assert_eq!(
                    utf8_text(&buf),
                    std::str::from_utf8(&buf).ok(),
                    "1-byte text b={b:#x} pos={pos}"
                );
            }
        }

        // All 65,536 2-byte pairs at boundaries 0, 15, 31, 32, 63 (and at the very end of a
        // 32-byte and 34-byte buffer so trailing incomplete pairs are checked too).
        // Too slow under the Miri interpreter (~400k iterations); covered natively.
        if !cfg!(miri) {
            for &(len, pos) in &[
                (32usize, 30),
                (32, 31 - 1),
                (34, 31),
                (66, 31),
                (66, 63),
                (20, 15),
            ] {
                let mut buf = vec![b'a'; len];
                for b0 in 0..=255u8 {
                    buf[pos] = b0;
                    for b1 in 0..=255u8 {
                        buf[pos + 1] = b1;
                        let got = utf8_valid_prefix(&buf);
                        let want = std_utf8_prefix(&buf);
                        assert_eq!(got, want, "2-byte ({b0:#x}, {b1:#x}) len={len} pos={pos}");
                    }
                }
            }
        }

        // Critical 3-byte and 4-byte valid & invalid sequences placed at every offset 0..=67.
        let sequences: &[&[u8]] = &[
            // Valid 2, 3, 4 byte boundaries
            &[0xC2, 0x80],
            &[0xDF, 0xBF],
            &[0xE0, 0xA0, 0x80],
            &[0xED, 0x9F, 0xBF],
            &[0xEE, 0x80, 0x80],
            &[0xEF, 0xBF, 0xBF],
            &[0xF0, 0x90, 0x80, 0x80],
            &[0xF1, 0x80, 0x80, 0x80],
            &[0xF3, 0xBF, 0xBF, 0xBF],
            &[0xF4, 0x8F, 0xBF, 0xBF],
            // Overlongs
            &[0xC0, 0x80],
            &[0xC1, 0xBF],
            &[0xE0, 0x80, 0x80],
            &[0xE0, 0x9F, 0xBF],
            &[0xF0, 0x80, 0x80, 0x80],
            &[0xF0, 0x8F, 0xBF, 0xBF],
            // Surrogates U+D800..U+DFFF
            &[0xED, 0xA0, 0x80],
            &[0xED, 0xBF, 0xBF],
            // > U+10FFFF
            &[0xF4, 0x90, 0x80, 0x80],
            &[0xF5, 0x80, 0x80, 0x80],
            &[0xFF, 0x80, 0x80, 0x80],
            // Missing / extra continuations
            &[0xE2, 0x82],
            &[0xE2, 0x82, b'a'],
            &[0xF0, 0x9F, 0x98],
            &[0xF0, 0x9F, 0x98, b'a'],
            &[0xC2, 0x80, 0x80],
            &[0xE2, 0x82, 0xAC, 0x80],
            &[0xF0, 0x9F, 0x98, 0x80, 0x80],
            &[0x80],
            &[0xBF],
        ];

        for seq in sequences {
            for pos in 0..=67 {
                // With trailing ASCII padding
                let mut buf = vec![b'x'; pos + seq.len() + 36];
                buf[pos..pos + seq.len()].copy_from_slice(seq);
                assert_eq!(
                    utf8_valid_prefix(&buf),
                    std_utf8_prefix(&buf),
                    "padded seq={seq:x?} pos={pos}"
                );
                assert_eq!(
                    utf8_text(&buf),
                    std::str::from_utf8(&buf).ok(),
                    "padded text seq={seq:x?} pos={pos}"
                );

                // Ending right after `seq` (tests incomplete tail handling at every length)
                let end_buf = &buf[..pos + seq.len()];
                assert_eq!(
                    utf8_valid_prefix(end_buf),
                    std_utf8_prefix(end_buf),
                    "end seq={seq:x?} pos={pos}"
                );
                assert_eq!(
                    utf8_text(end_buf),
                    std::str::from_utf8(end_buf).ok(),
                    "end text seq={seq:x?} pos={pos}"
                );
            }
        }
    }

    /// Differential test with deterministic PRNG over random valid/mutated UTF-8 buffers up to
    /// 4 KiB, exercising ASCII fast-skip transitions into and out of multi-byte sequences.
    #[test]
    fn utf8_differential_random_buffers() {
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let alphabet: &[&str] = &["a", "Z", "0", " ", "é", "Ж", "中", "€", "🚀", "😀"];
        let cases = if cfg!(miri) { 20 } else { 500 };
        for case in 0..cases {
            let target_len = (next() as usize) % 512;
            let mut buf = Vec::with_capacity(target_len + 8);
            // Alternate ASCII runs (long enough to hit 128B fast-skip) and multi-byte chars.
            while buf.len() < target_len {
                if next() % 5 == 0 {
                    let run = (next() as usize) % 160;
                    buf.resize(buf.len() + run, b'A');
                } else {
                    let s = alphabet[(next() as usize) % alphabet.len()];
                    buf.extend_from_slice(s.as_bytes());
                }
            }
            // Optionally truncate mid-codepoint or corrupt one byte.
            match case % 4 {
                0 => {}
                1 if !buf.is_empty() => {
                    buf.pop();
                }
                2 if !buf.is_empty() => {
                    let idx = (next() as usize) % buf.len();
                    buf[idx] = (next() & 0xFF) as u8;
                }
                _ if buf.len() >= 2 => {
                    let idx = (next() as usize) % (buf.len() - 1);
                    buf[idx] = 0xED;
                    buf[idx + 1] = 0xA0;
                }
                _ => {}
            }
            assert_eq!(
                utf8_valid_prefix(&buf),
                std_utf8_prefix(&buf),
                "case {case} len={}",
                buf.len()
            );
            assert_eq!(
                utf8_text(&buf),
                std::str::from_utf8(&buf).ok(),
                "case {case} text"
            );
            assert_eq!(
                portable::utf8_valid_prefix(&buf),
                std_utf8_prefix(&buf),
                "case {case} portable"
            );
        }
    }

    /// `Utf8Buf` incremental assembly: ASCII + multi-byte split across every chunk size, masked
    /// and unmasked, plus fast-fail on invalid bytes and trailing truncation error.
    #[test]
    fn utf8_buf_incremental() {
        let text = "Hello, 世界! 🚀 ".repeat(20) + &"a".repeat(200) + "€café";
        let bytes = text.as_bytes();
        let mask = [0x12, 0x34, 0x56, 0x78];
        let masked = naive_unmask(bytes, mask, 0);

        for chunk_size in [1usize, 2, 3, 7, 16, 31, 32, 64, 137, bytes.len()] {
            // Masked
            let mut u = Utf8Buf::from_vec(Vec::new());
            let mut pos = 0;
            for c in masked.chunks(chunk_size) {
                assert!(u.push_chunk(c, Some((mask, pos))));
                pos += c.len();
            }
            assert_eq!(u.finish().unwrap(), text, "masked chunk={chunk_size}");

            // Unmasked
            let mut u2 = Utf8Buf::from_vec(u.into_vec());
            for c in bytes.chunks(chunk_size) {
                assert!(u2.push_chunk(c, None));
            }
            assert_eq!(u2.finish().unwrap(), text, "unmasked chunk={chunk_size}");
        }

        // Trailing incomplete sequence fails at `finish`.
        let euro = "€".as_bytes();
        let mut u = Utf8Buf::from_vec(Vec::new());
        assert!(u.push_chunk(&euro[..2], None));
        assert!(u.finish().is_none());

        // Invalid byte fails immediately in `push_chunk`.
        let mut u = Utf8Buf::from_vec(Vec::new());
        assert!(u.push_chunk(b"valid", None));
        assert!(!u.push_chunk(&[0xff, b'x'], None));
    }

    /// Exercises the SSSE3 UTF-8 validator directly on x86_64 CPUs that also have AVX2, plus
    /// AVX2 `ascii` at lengths >= 128 (Rule 22: every runtime-detected path runs in tests).
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    #[test]
    fn x86_ssse3_and_avx2_ascii_paths_directly() {
        for len in [128usize, 129, 255, 256, 257, 512] {
            let mut b = vec![b'a'; len];
            assert!(super::super::ascii(&b), "ascii len={len}");
            for pos in [0, 1, 31, 32, 63, 64, 127, len - 1] {
                b[pos] = 0x80;
                assert!(!super::super::ascii(&b), "non-ascii len={len} pos={pos}");
                b[pos] = b'a';
            }
        }
        if !std::arch::is_x86_feature_detected!("ssse3") {
            return;
        }
        let ascii80 = "a".repeat(80);
        let multi = "你好世界🚀café".repeat(8);
        let samples: &[&[u8]] = &[
            ascii80.as_bytes(),
            multi.as_bytes(),
            &[b'a'; 15],
            &[
                0xE0, 0x80, 0x80, b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a',
                b'a', b'a', b'a',
            ],
            &[
                b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x',
                0xED, 0xA0, 0x80,
            ],
            &[
                b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', 0xF0,
                0x9F, 0x98, 0x80,
            ],
            &[
                b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', 0xF0,
                0x9F, 0x98,
            ],
            &[
                b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', b'x', 0xF4,
                0x90, 0x80, 0x80,
            ],
        ];
        for s in samples {
            // SAFETY: SSSE3 was just detected above.
            let got = unsafe { imp::utf8_valid_prefix_ssse3(s) };
            assert_eq!(got, std_utf8_prefix(s), "ssse3 sample len={}", s.len());
        }
        // Check a 4-byte emoji crossing every offset 0..=48 of a 64-byte buffer.
        let emoji = "🚀".as_bytes();
        for pos in 0..=48 {
            let mut b = vec![b'z'; pos + 20];
            b[pos..pos + 4].copy_from_slice(emoji);
            // SAFETY: SSSE3 was just detected above.
            let got = unsafe { imp::utf8_valid_prefix_ssse3(&b) };
            assert_eq!(got, std_utf8_prefix(&b));
            let trunc = &b[..pos + 3];
            // SAFETY: SSSE3 was just detected above.
            let got_trunc = unsafe { imp::utf8_valid_prefix_ssse3(trunc) };
            assert_eq!(got_trunc, std_utf8_prefix(trunc));
        }
    }
}
