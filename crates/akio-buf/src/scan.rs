//! Byte-class scans for the HTTP/1 head parser (`akio_ws::http1`, ADR-225): where a request
//! target, a field value or a line ends, tokens and visible-ASCII runs as text, and a head as
//! text when it is ASCII.
//!
//! Each function returns the index of the first byte at or after `i` that leaves the class (or
//! `b.len()`, `None` for [`find_lf`]), and is exact: the result is the same on every path. The
//! vector paths compare 16 or 32 bytes at once:
//!
//! - x86_64: SSE2 (part of the x86_64 baseline, so always present) 16 bytes at a time for the
//!   first 32 bytes of a run, then AVX2 32 bytes at a time when the CPU has it
//!   (`is_x86_feature_detected!`, cached by std) and at least 64 bytes are left;
//! - elsewhere (aarch64 included): SWAR, 8 bytes at a time in a `u64` (safe code). On aarch64
//!   NEON was measured slower for these runs, which are mostly 10 to 40 bytes: turning a vector
//!   compare into a byte index costs more there than the word test (ADR-225);
//! - for the last bytes of a buffer: a byte loop.
//!
//! `unsafe` here is the x86_64 intrinsics (unaligned loads of 16 or 32 bytes inside `b`, which
//! the loop conditions keep in bounds, and the `#[target_feature]` call of the AVX2 loop, made only after
//! detection) and `str::from_utf8_unchecked` on bytes this module has just found to be ASCII
//! (docs/unsafe-review.md). That lets `akio-ws` (`#![forbid(unsafe_code)]`) hand out tokens,
//! targets and an ASCII head as `&str` without a second pass to validate them.
//!
//! `#[doc(hidden)]`: for `akio-ws`; outside the stability promise.
#![allow(unsafe_code)]

mod ws;

pub use ws::{
    Utf8Buf, unmask_copy, unmask_extend, unmask_extend_ascii, unmask_in_place, unmask_into_vec,
    unmask_into_vec_text, utf8_text, utf8_valid_prefix,
};

/// The first index at or after `i` whose byte is not visible ASCII (`0x21..=0x7e`: a request
/// target, RFC 9112 §3.2), or `b.len()`.
#[inline]
#[must_use]
pub fn visible_end(b: &[u8], i: usize) -> usize {
    let i = simd::visible(b, i);
    tail(b, i, |c| !matches!(c, 0x21..=0x7e))
}

/// The first index at or after `i` whose byte may not appear in a field value (a control
/// character other than HTAB, or DEL; RFC 9110 §5.5: `field-vchar`, SP, HTAB and obs-text are
/// allowed), or `b.len()`.
#[inline]
#[must_use]
pub fn value_end(b: &[u8], i: usize) -> usize {
    let i = simd::value(b, i);
    tail(b, i, |c| matches!(c, 0..=0x08 | 0x0a..=0x1f | 0x7f))
}

/// The index of the first LF at or after `i`.
#[inline]
#[must_use]
pub fn find_lf(b: &[u8], i: usize) -> Option<usize> {
    let i = simd::lf(b, i);
    let j = tail(b, i, |c| c == b'\n');
    (j < b.len()).then_some(j)
}

/// `tchar` (RFC 9110 §5.6.2): the bytes of a token (a method, a field name).
static TCHAR: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        t[i] = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        i += 1;
    }
    t
};

/// The token at `b[i..]`: the run of `tchar` bytes starting there (empty when `b[i]` is not one,
/// or `i >= b.len()`), as text.
#[inline]
#[must_use]
pub fn tchar_str(b: &[u8], i: usize) -> &str {
    let i = i.min(b.len());
    let mut e = i;
    while e < b.len() && TCHAR[usize::from(b[e])] {
        e += 1;
    }
    let t = &b[i..e];
    // SAFETY: every `tchar` byte is ASCII, so `t` is UTF-8.
    unsafe { std::str::from_utf8_unchecked(t) }
}

/// The visible-ASCII run at `b[i..]` (bytes `0x21..=0x7e`, up to [`visible_end`]), as text.
#[inline]
#[must_use]
pub fn visible_str(b: &[u8], i: usize) -> &str {
    let e = visible_end(b, i);
    let t = &b[i.min(e)..e];
    // SAFETY: `visible_end` stops at the first byte outside `0x21..=0x7e`, so `t` is ASCII.
    unsafe { std::str::from_utf8_unchecked(t) }
}

/// `b` as text: at once when every byte is ASCII (the vector check of [`ascii`]), else when it
/// is UTF-8 (`str::from_utf8`); `None` otherwise.
#[inline]
#[must_use]
pub fn text(b: &[u8]) -> Option<&str> {
    if ascii(b) {
        // SAFETY: `ascii` found every byte below 0x80, so `b` is UTF-8.
        Some(unsafe { std::str::from_utf8_unchecked(b) })
    } else {
        std::str::from_utf8(b).ok()
    }
}

/// Whether every byte of `b` is ASCII (below 0x80).
#[inline]
#[must_use]
pub fn ascii(b: &[u8]) -> bool {
    let i = simd::ascii_prefix(b);
    i != usize::MAX && b[i.min(b.len())..].is_ascii()
}

/// The first index at or after `i` (clamped to `b.len()`) whose byte satisfies `stop`, or
/// `b.len()`.
#[inline(always)]
fn tail(b: &[u8], i: usize, stop: impl Fn(u8) -> bool) -> usize {
    let i = i.min(b.len());
    b[i..]
        .iter()
        .position(|&c| stop(c))
        .map_or(b.len(), |k| i + k)
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
mod simd {
    use std::arch::x86_64::*;

    /// A scan: the classifier for 16 bytes (SSE2) and for 32 bytes (AVX2), each giving a mask
    /// with bit `k` set when byte `k` leaves the class.
    macro_rules! scan {
        ($name:ident, $avx:ident, |$x:ident| $sse:expr, |$y:ident| $wide:expr) => {
            /// The first index at or after `i` where the class ends within whole 16- or
            /// 32-byte blocks, or the index after the last whole block (at most `b.len()`).
            #[inline]
            pub(super) fn $name(b: &[u8], mut i: usize) -> usize {
                // Most runs (field values, targets) end within 32 bytes: two inline SSE2 blocks
                // first, and only a longer run pays for the AVX2 call.
                let mut blocks = 0;
                while i + 16 <= b.len() {
                    if blocks == 2
                        && b.len() - i >= 64
                        && std::arch::is_x86_feature_detected!("avx2")
                    {
                        // SAFETY: AVX2 was just detected.
                        match unsafe { $avx(b, i) } {
                            Ok(end) => return end,
                            Err(next) => i = next,
                        }
                        blocks += 1;
                        continue;
                    }
                    blocks += 1;
                    // SAFETY: SSE2 is part of the x86_64 baseline; the load reads
                    // `b[i..i + 16]`, in bounds by the loop condition (unaligned).
                    let m = unsafe {
                        let $x = _mm_loadu_si128(b.as_ptr().add(i).cast());
                        _mm_movemask_epi8($sse) as u32
                    };
                    if m != 0 {
                        return i + m.trailing_zeros() as usize;
                    }
                    i += 16;
                }
                i
            }

            /// The AVX2 loop: `Ok` with the end found in whole 32-byte blocks, or `Err` with
            /// the index after the last whole block.
            ///
            /// # Safety
            ///
            /// The CPU must support AVX2.
            #[target_feature(enable = "avx2")]
            unsafe fn $avx(b: &[u8], mut i: usize) -> Result<usize, usize> {
                while i + 32 <= b.len() {
                    // SAFETY: the caller guarantees AVX2; the load reads `b[i..i + 32]`, in
                    // bounds by the loop condition (unaligned).
                    let m = unsafe {
                        let $y = _mm256_loadu_si256(b.as_ptr().add(i).cast());
                        _mm256_movemask_epi8($wide) as u32
                    };
                    if m != 0 {
                        return Ok(i + m.trailing_zeros() as usize);
                    }
                    i += 32;
                }
                Err(i)
            }
        };
    }

    // Unsigned `x <= n` is `min(x, n) == x`; `x >= n` is `max(x, n) == x`.
    scan!(
        visible,
        visible_avx2,
        |x| _mm_or_si128(
            _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(0x20)), x),
            _mm_cmpeq_epi8(_mm_max_epu8(x, _mm_set1_epi8(0x7f)), x),
        ),
        |y| _mm256_or_si256(
            _mm256_cmpeq_epi8(_mm256_min_epu8(y, _mm256_set1_epi8(0x20)), y),
            _mm256_cmpeq_epi8(_mm256_max_epu8(y, _mm256_set1_epi8(0x7f)), y),
        )
    );
    scan!(
        value,
        value_avx2,
        |x| _mm_or_si128(
            _mm_andnot_si128(
                _mm_cmpeq_epi8(x, _mm_set1_epi8(0x09)),
                _mm_cmpeq_epi8(_mm_min_epu8(x, _mm_set1_epi8(0x1f)), x),
            ),
            _mm_cmpeq_epi8(x, _mm_set1_epi8(0x7f)),
        ),
        |y| _mm256_or_si256(
            _mm256_andnot_si256(
                _mm256_cmpeq_epi8(y, _mm256_set1_epi8(0x09)),
                _mm256_cmpeq_epi8(_mm256_min_epu8(y, _mm256_set1_epi8(0x1f)), y),
            ),
            _mm256_cmpeq_epi8(y, _mm256_set1_epi8(0x7f)),
        )
    );
    scan!(
        lf,
        lf_avx2,
        |x| _mm_cmpeq_epi8(x, _mm_set1_epi8(0x0a)),
        |y| _mm256_cmpeq_epi8(y, _mm256_set1_epi8(0x0a))
    );

    /// `usize::MAX` when a byte of `b` at or above 0x80 was found in its whole 16- or 32-byte
    /// blocks (so `b` is not ASCII), else the index after them (the caller checks the rest).
    #[inline]
    pub(super) fn ascii_prefix(b: &[u8]) -> usize {
        let mut i = 0;
        if b.len() >= 128 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was just detected.
            match unsafe { ascii_prefix_avx2(b) } {
                Some(next) => i = next,
                None => return usize::MAX,
            }
        }
        // Four 16-byte blocks at a time, OR-ed, then one at a time.
        while i + 64 <= b.len() {
            // SAFETY: SSE2 is part of the x86_64 baseline; the loads read `b[i..i + 64]`, in
            // bounds by the loop condition (unaligned).
            let m = unsafe {
                let p = b.as_ptr().add(i);
                let x = _mm_or_si128(
                    _mm_or_si128(_mm_loadu_si128(p.cast()), _mm_loadu_si128(p.add(16).cast())),
                    _mm_or_si128(
                        _mm_loadu_si128(p.add(32).cast()),
                        _mm_loadu_si128(p.add(48).cast()),
                    ),
                );
                _mm_movemask_epi8(x)
            };
            if m != 0 {
                return usize::MAX;
            }
            i += 64;
        }
        while i + 16 <= b.len() {
            // SAFETY: as above, `b[i..i + 16]`.
            let m = unsafe { _mm_movemask_epi8(_mm_loadu_si128(b.as_ptr().add(i).cast())) };
            if m != 0 {
                return usize::MAX;
            }
            i += 16;
        }
        i
    }

    /// AVX2 ASCII prefix check: 128 bytes (4 × 32) at a time. Returns `None` if any byte >= 0x80
    /// was found, else `Some(next_index)`.
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2.
    #[target_feature(enable = "avx2")]
    unsafe fn ascii_prefix_avx2(b: &[u8]) -> Option<usize> {
        let mut i = 0;
        let ptr = b.as_ptr();
        while i + 128 <= b.len() {
            // SAFETY: caller guarantees AVX2; `i + 128 <= b.len()` keeps all four 32-byte loads
            // in bounds (unaligned).
            let m = unsafe {
                let p = ptr.add(i);
                let x = _mm256_or_si256(
                    _mm256_or_si256(
                        _mm256_loadu_si256(p.cast()),
                        _mm256_loadu_si256(p.add(32).cast()),
                    ),
                    _mm256_or_si256(
                        _mm256_loadu_si256(p.add(64).cast()),
                        _mm256_loadu_si256(p.add(96).cast()),
                    ),
                );
                _mm256_movemask_epi8(x)
            };
            if m != 0 {
                return None;
            }
            i += 128;
        }
        Some(i)
    }
}

/// SWAR (8 bytes in a `u64`, safe code): the scans on aarch64 and other targets.
#[cfg(any(miri, not(target_arch = "x86_64")))]
mod simd {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;

    #[inline(always)]
    fn word(b: &[u8], i: usize) -> u64 {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[i..i + 8]);
        u64::from_le_bytes(a)
    }
    /// High bit set in each byte of `w` below `n` (exact for the lowest such byte; `n <= 128`).
    #[inline(always)]
    const fn less(w: u64, n: u8) -> u64 {
        w.wrapping_sub(LO * n as u64) & !w & HI
    }
    /// High bit set in each byte of `w` equal to `n` (exact for the lowest such byte).
    #[inline(always)]
    const fn equal(w: u64, n: u8) -> u64 {
        let x = w ^ (LO * n as u64);
        x.wrapping_sub(LO) & !x & HI
    }
    macro_rules! scan {
        ($name:ident, |$w:ident| $bad:expr) => {
            #[inline]
            pub(super) fn $name(b: &[u8], mut i: usize) -> usize {
                while i + 8 <= b.len() {
                    let $w = word(b, i);
                    let bad = $bad;
                    if bad != 0 {
                        return i + (bad.trailing_zeros() / 8) as usize;
                    }
                    i += 8;
                }
                i
            }
        };
    }
    scan!(visible, |w| less(w, 0x21) | (w & HI) | equal(w, 0x7f));
    // A tab is a control byte that is allowed: the lowest flagged byte is exact, so a tab found
    // there is skipped by the caller's byte loop.
    scan!(value_raw, |w| less(w, 0x20) | equal(w, 0x7f));
    scan!(lf, |w| equal(w, b'\n'));
    /// `value_raw`, continuing past tabs.
    #[inline]
    pub(super) fn value(b: &[u8], mut i: usize) -> usize {
        loop {
            i = value_raw(b, i);
            if i < b.len() && b[i] == b'\t' {
                i += 1;
                continue;
            }
            return i;
        }
    }
    #[inline]
    pub(super) fn ascii_prefix(b: &[u8]) -> usize {
        if b.is_ascii() { b.len() } else { usize::MAX }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visible_ref(b: &[u8], i: usize) -> usize {
        tail(b, i, |c| !matches!(c, 0x21..=0x7e))
    }
    fn value_ref(b: &[u8], i: usize) -> usize {
        tail(b, i, |c| c < 0x20 && c != b'\t' || c == 0x7f)
    }

    /// Every byte value at every position of buffers up to 100 bytes, from every start: the
    /// vector paths agree with the byte loop.
    #[test]
    fn every_byte_every_position() {
        let lens: &[usize] = if cfg!(miri) {
            &[0, 1, 16, 33]
        } else {
            &[0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100]
        };
        let bytes: Vec<u8> = if cfg!(miri) {
            vec![0, b'\t', b'\n', b'\r', b' ', b'!', b'a', 0x7e, 0x7f, 0xff]
        } else {
            (0..=255u8).collect()
        };
        for &len in lens {
            let pos_step = if cfg!(miri) { (len / 4).max(1) } else { 1 };
            for pos in (0..len).step_by(pos_step) {
                for &c in &bytes {
                    let mut b = vec![b'a'; len];
                    b[pos] = c;
                    let mut v = vec![b' '; len];
                    v[pos] = c;
                    for i in [0, 1, pos.saturating_sub(1), pos, pos + 1] {
                        assert_eq!(
                            visible_end(&b, i),
                            visible_ref(&b, i),
                            "{len} {pos} {c} {i}"
                        );
                        assert_eq!(value_end(&v, i), value_ref(&v, i), "{len} {pos} {c} {i}");
                        let want = tail(&b, i, |c| c == b'\n');
                        assert_eq!(find_lf(&b, i), (want < len).then_some(want));
                    }
                }
            }
        }
    }

    /// Tokens, visible runs and text against their definitions, for every byte at every
    /// position.
    #[test]
    fn strings() {
        let lens: &[usize] = if cfg!(miri) {
            &[0, 1, 17, 40]
        } else {
            &[0, 1, 16, 17, 40, 64, 65, 130]
        };
        let bytes: Vec<u8> = if cfg!(miri) {
            vec![0, b'\t', b'\n', b' ', b'!', b'a', 0x7e, 0x7f, 0x80, 0xff]
        } else {
            (0..=255u8).collect()
        };
        for &len in lens {
            let pos_step = if cfg!(miri) { (len / 4).max(1) } else { 1 };
            for pos in (0..len).step_by(pos_step) {
                for &c in &bytes {
                    let mut b = vec![b'a'; len];
                    b[pos] = c;
                    let tok = tchar_str(&b, 0);
                    let want = b
                        .iter()
                        .position(|&x| !TCHAR[usize::from(x)])
                        .unwrap_or(len);
                    assert_eq!(tok.len(), want);
                    assert_eq!(visible_str(&b, 0).len(), visible_end(&b, 0));
                    assert_eq!(ascii(&b), b.is_ascii(), "{len} {pos} {c}");
                    assert_eq!(text(&b), std::str::from_utf8(&b).ok());
                }
            }
        }
        assert_eq!(tchar_str(b"GET /", 0), "GET");
        assert_eq!(tchar_str(b"Host:", 0), "Host");
        assert_eq!(tchar_str(b"x", 5), "");
        assert_eq!(visible_str(b"/a?b=c HTTP", 0), "/a?b=c");
        assert_eq!(text("caf\u{e9}".as_bytes()), Some("caf\u{e9}"));
        assert_eq!(text(b"\xff"), None);
        // RFC 9110 tchar, exactly.
        for c in 0..=255u8 {
            let want = c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
            assert_eq!(TCHAR[usize::from(c)], want, "{c}");
        }
    }

    /// Two stopping bytes: the first one wins, on every path.
    #[test]
    fn first_of_two() {
        let lens: &[usize] = if cfg!(miri) { &[40] } else { &[40, 70, 130] };
        let step = if cfg!(miri) { 7 } else { 1 };
        for &len in lens {
            for p in (0..len).step_by(step) {
                for q in (p..len).step_by(step) {
                    let mut b = vec![b'x'; len];
                    b[p] = b' ';
                    b[q] = 0x7f;
                    assert_eq!(visible_end(&b, 0), p);
                    let mut v = vec![b'x'; len];
                    v[p] = b'\r';
                    v[q] = b'\n';
                    assert_eq!(value_end(&v, 0), p);
                    assert_eq!(find_lf(&v, 0), Some(q));
                }
            }
        }
    }
}
