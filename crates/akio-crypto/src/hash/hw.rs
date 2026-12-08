//! SHA-1 and SHA-256 compression on the CPU's SHA instructions: SHA-NI on x86_64, the ARMv8
//! SHA1/SHA2 instructions on aarch64; on x86_64 with AVX2 and BMI2, SHA-512 with its message
//! schedule on vectors interleaved with the scalar rounds. Chosen at run time when the CPU has them; the message
//! schedule and rounds are the instructions' own, so the result is bit-for-bit the FIPS 180-4
//! compression of the portable code (hashes have no secret-dependent control flow either way).
//!
//! One of the crate's hardware modules (docs/unsafe-review.md): `unsafe` only for the
//! `#[target_feature]` functions and their intrinsics, called after the feature was detected.
#![allow(unsafe_code)]
// The intrinsics are `unsafe fn` at the MSRV (1.86) and safe inside `#[target_feature]` functions
// on newer compilers.
#![allow(unused_unsafe)]

use crate::cpu::{self, Feature};

/// Whether to use the SHA instructions (detected and not switched off).
#[inline]
pub(super) fn enabled() -> bool {
    cpu::has(Feature::Sha)
}

/// SHA-1 compression of every 64-byte block of `blocks` into `state`, if the CPU has the SHA
/// instructions; `false` (nothing done) otherwise.
#[inline]
pub(super) fn sha1(state: &mut [u32; 5], blocks: &[u8]) -> bool {
    debug_assert_eq!(blocks.len() % 64, 0);
    if !cpu::cpu_has(Feature::Sha) {
        return false;
    }
    // SAFETY: `cpu_has` confirmed the features `imp::sha1` is compiled for.
    unsafe { imp::sha1(state, blocks) };
    true
}

/// SHA-256 compression of every 64-byte block of `blocks` into `state`, if the CPU has the SHA
/// instructions; `false` (nothing done) otherwise.
#[inline]
pub(super) fn sha256(state: &mut [u32; 8], blocks: &[u8]) -> bool {
    debug_assert_eq!(blocks.len() % 64, 0);
    if !cpu::cpu_has(Feature::Sha) {
        return false;
    }
    // SAFETY: `cpu_has` confirmed the features `imp::sha256` is compiled for.
    unsafe { imp::sha256(state, blocks) };
    true
}

/// SHA-512 compression of every 128-byte block of `blocks` into `state` with the message schedule
/// on vectors interleaved with the rounds (x86_64 with AVX2 and BMI2), unless the portable code
/// is forced; `false` (nothing done) otherwise.
#[inline]
pub(super) fn sha512(state: &mut [u64; 8], blocks: &[u8]) -> bool {
    debug_assert_eq!(blocks.len() % 128, 0);
    #[cfg(target_arch = "x86_64")]
    if cpu::has(Feature::Avx2) && cpu::has(Feature::Adx) {
        if !(cpu::cpu_has(Feature::Avx2) && cpu::cpu_has(Feature::Adx)) {
            return false;
        }
        // SAFETY: `cpu_has` confirmed AVX2 and BMI2 (`Feature::Adx` is BMI2 and ADX), which
        // `imp::sha512` is compiled for.
        unsafe { imp::sha512(state, blocks) };
        return true;
    }
    let _ = (state, blocks);
    false
}

/// Argon2's compression function G ([`crate::kdf`]'s portable code compiled for AVX2, x86_64),
/// unless the portable code is forced; `false` (nothing done) otherwise.
#[inline]
pub(crate) fn argon2_g(
    prev: &[u64; 128],
    reference: &[u64; 128],
    next: &mut [u64; 128],
    xor: bool,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if cpu::has(Feature::Avx2) && cpu::cpu_has(Feature::Avx2) {
        // SAFETY: `cpu_has` confirmed AVX2, which `argon2_g_avx2` is compiled for.
        unsafe { argon2_g_avx2(prev, reference, next, xor) };
        return true;
    }
    let _ = (prev, reference, next, xor);
    false
}

/// # Safety
///
/// The CPU must have AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn argon2_g_avx2(
    prev: &[u64; 128],
    reference: &[u64; 128],
    next: &mut [u64; 128],
    xor: bool,
) {
    crate::kdf::argon2::compress(prev, reference, next, xor);
}

/// The SHA-256 round constants, four per group.
const K32X4: [[u32; 4]; 16] = {
    let k = super::sha256::K;
    let mut out = [[0u32; 4]; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = [k[4 * i], k[4 * i + 1], k[4 * i + 2], k[4 * i + 3]];
        i += 1;
    }
    out
};

#[cfg(target_arch = "x86_64")]
mod imp {
    use super::K32X4;
    use std::arch::x86_64::*;

    /// `x` rotated right by `N` bits in each 64-bit lane (`M` = 64 - `N`).
    ///
    /// # Safety
    ///
    /// Only called from functions compiled with SSE2.
    #[inline(always)]
    unsafe fn ror<const N: i32, const M: i32>(x: __m128i) -> __m128i {
        // SAFETY: SSE2 shifts on registers.
        unsafe { _mm_or_si128(_mm_srli_epi64::<N>(x), _mm_slli_epi64::<M>(x)) }
    }

    /// SHA-512 compression of every 128-byte block of `blocks`, the message schedule on vectors
    /// interleaved with the scalar rounds: each pass of sixteen rounds computes the sixteen
    /// schedule words of the next pass, two words per vector, one pair after every two rounds,
    /// so the vector work fills the rounds' idle issue slots. `W[t] + K[t]` goes through a ring
    /// of sixteen words: rounds `2j, 2j + 1` of a pass read entries `2j, 2j + 1`, which the pair
    /// computed after them overwrites. Vector `j` holds `W[2j], W[2j + 1]` (mod 16), so
    /// `W[t-15], W[t-14]` and `W[t-7], W[t-6]` are `palignr` of neighbouring vectors and
    /// `W[t-2], W[t-1]` is the previous vector (FIPS 180-4, 6.4.2).
    ///
    /// # Safety
    ///
    /// The CPU must support AVX2 and BMI2; `blocks.len()` is a multiple of 128.
    #[target_feature(enable = "avx2,bmi2")]
    pub(super) unsafe fn sha512(state: &mut [u64; 8], blocks: &[u8]) {
        /// One round on scalar registers (the names rotate in the caller).
        macro_rules! round {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {
                let t1 = $h
                    .wrapping_add($e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41))
                    .wrapping_add($g ^ ($e & ($f ^ $g)))
                    .wrapping_add($wk);
                $d = $d.wrapping_add(t1);
                $h = t1
                    .wrapping_add($a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39))
                    .wrapping_add(($a & $b) | ($c & ($a | $b)));
            };
        }
        // SAFETY: the caller guarantees the features; loads read 16-byte pieces of 128-byte
        // chunks of `blocks` and of the 80-entry `K`, stores write 16-byte pieces of the 16-entry
        // ring `wk` (unaligned).
        unsafe {
            let k = &super::super::sha512::K;
            let bswap = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
            for block in blocks.chunks_exact(128) {
                let mut wk = [0u64; 16];
                let mut w = [_mm_setzero_si128(); 8];
                for (j, w) in w.iter_mut().enumerate() {
                    *w = _mm_shuffle_epi8(_mm_loadu_si128(block[16 * j..].as_ptr().cast()), bswap);
                    let kv = _mm_loadu_si128(k[2 * j..].as_ptr().cast());
                    _mm_storeu_si128(wk[2 * j..].as_mut_ptr().cast(), _mm_add_epi64(*w, kv));
                }
                let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
                for pass in 1..5 {
                    let kn = &k[16 * pass..16 * pass + 16];
                    /// The schedule pair `j` of the next pass into `w[j]` and the ring.
                    macro_rules! sched {
                        ($j:literal, $j1:literal, $j4:literal, $j5:literal, $j7:literal) => {
                            let w15 = _mm_alignr_epi8::<8>(w[$j1], w[$j]);
                            let w7 = _mm_alignr_epi8::<8>(w[$j5], w[$j4]);
                            let w2 = w[$j7];
                            let s0 = _mm_xor_si128(
                                _mm_xor_si128(ror::<1, 63>(w15), ror::<8, 56>(w15)),
                                _mm_srli_epi64::<7>(w15),
                            );
                            let s1 = _mm_xor_si128(
                                _mm_xor_si128(ror::<19, 45>(w2), ror::<61, 3>(w2)),
                                _mm_srli_epi64::<6>(w2),
                            );
                            let v = _mm_add_epi64(_mm_add_epi64(w[$j], s0), _mm_add_epi64(w7, s1));
                            w[$j] = v;
                            let kv = _mm_loadu_si128(kn[2 * $j..].as_ptr().cast());
                            _mm_storeu_si128(
                                wk[2 * $j..].as_mut_ptr().cast(),
                                _mm_add_epi64(v, kv),
                            );
                        };
                    }
                    round!(a, b, c, d, e, f, g, h, wk[0]);
                    round!(h, a, b, c, d, e, f, g, wk[1]);
                    sched!(0, 1, 4, 5, 7);
                    round!(g, h, a, b, c, d, e, f, wk[2]);
                    round!(f, g, h, a, b, c, d, e, wk[3]);
                    sched!(1, 2, 5, 6, 0);
                    round!(e, f, g, h, a, b, c, d, wk[4]);
                    round!(d, e, f, g, h, a, b, c, wk[5]);
                    sched!(2, 3, 6, 7, 1);
                    round!(c, d, e, f, g, h, a, b, wk[6]);
                    round!(b, c, d, e, f, g, h, a, wk[7]);
                    sched!(3, 4, 7, 0, 2);
                    round!(a, b, c, d, e, f, g, h, wk[8]);
                    round!(h, a, b, c, d, e, f, g, wk[9]);
                    sched!(4, 5, 0, 1, 3);
                    round!(g, h, a, b, c, d, e, f, wk[10]);
                    round!(f, g, h, a, b, c, d, e, wk[11]);
                    sched!(5, 6, 1, 2, 4);
                    round!(e, f, g, h, a, b, c, d, wk[12]);
                    round!(d, e, f, g, h, a, b, c, wk[13]);
                    sched!(6, 7, 2, 3, 5);
                    round!(c, d, e, f, g, h, a, b, wk[14]);
                    round!(b, c, d, e, f, g, h, a, wk[15]);
                    sched!(7, 0, 3, 4, 6);
                }
                round!(a, b, c, d, e, f, g, h, wk[0]);
                round!(h, a, b, c, d, e, f, g, wk[1]);
                round!(g, h, a, b, c, d, e, f, wk[2]);
                round!(f, g, h, a, b, c, d, e, wk[3]);
                round!(e, f, g, h, a, b, c, d, wk[4]);
                round!(d, e, f, g, h, a, b, c, wk[5]);
                round!(c, d, e, f, g, h, a, b, wk[6]);
                round!(b, c, d, e, f, g, h, a, wk[7]);
                round!(a, b, c, d, e, f, g, h, wk[8]);
                round!(h, a, b, c, d, e, f, g, wk[9]);
                round!(g, h, a, b, c, d, e, f, wk[10]);
                round!(f, g, h, a, b, c, d, e, wk[11]);
                round!(e, f, g, h, a, b, c, d, wk[12]);
                round!(d, e, f, g, h, a, b, c, wk[13]);
                round!(c, d, e, f, g, h, a, b, wk[14]);
                round!(b, c, d, e, f, g, h, a, wk[15]);
                for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                    *s = s.wrapping_add(v);
                }
            }
        }
    }

    /// # Safety
    ///
    /// Only called from functions compiled with the needed features, after detection; `p`
    /// points to 16 readable bytes.
    #[inline(always)]
    unsafe fn load(p: *const u8, mask: __m128i) -> __m128i {
        // SAFETY: the caller guarantees 16 readable bytes at `p` (unaligned load) and SSSE3.
        unsafe { _mm_shuffle_epi8(_mm_loadu_si128(p.cast()), mask) }
    }

    /// # Safety
    ///
    /// The CPU must support SHA, SSE2, SSSE3 and SSE4.1; `blocks.len()` is a multiple of 64.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn sha1(state: &mut [u32; 5], blocks: &[u8]) {
        // SAFETY: the caller guarantees the features; loads read 16-byte pieces of 64-byte
        // chunks of `blocks`.
        unsafe {
            // Byte-reverse the whole register: big-endian words, W0 in the top lane.
            let mask = _mm_set_epi64x(0x0001_0203_0405_0607, 0x0809_0a0b_0c0d_0e0f);
            let mut abcd = _mm_set_epi32(
                state[0] as i32,
                state[1] as i32,
                state[2] as i32,
                state[3] as i32,
            );
            let mut e0 = _mm_set_epi32(state[4] as i32, 0, 0, 0);
            for b in blocks.chunks_exact(64) {
                let (abcd_save, e_save) = (abcd, e0);
                let p = b.as_ptr();
                let mut w = [
                    load(p, mask),
                    load(p.add(16), mask),
                    load(p.add(32), mask),
                    load(p.add(48), mask),
                ];
                // `prev` is ABCD four rounds back: SHA1NEXTE derives E from its A.
                let mut prev = abcd;
                abcd = _mm_sha1rnds4_epu32::<0>(abcd, _mm_add_epi32(e0, w[0]));
                macro_rules! step {
                    ($f:literal, $wk:expr) => {{
                        let e = _mm_sha1nexte_epu32(prev, $wk);
                        prev = abcd;
                        abcd = _mm_sha1rnds4_epu32::<$f>(abcd, e);
                    }};
                }
                macro_rules! sched {
                    () => {{
                        let n = _mm_sha1msg2_epu32(
                            _mm_xor_si128(_mm_sha1msg1_epu32(w[0], w[1]), w[2]),
                            w[3],
                        );
                        w = [w[1], w[2], w[3], n];
                        n
                    }};
                }
                step!(0, w[1]);
                step!(0, w[2]);
                step!(0, w[3]);
                step!(0, sched!());
                for _ in 0..5 {
                    step!(1, sched!());
                }
                for _ in 0..5 {
                    step!(2, sched!());
                }
                for _ in 0..5 {
                    step!(3, sched!());
                }
                abcd = _mm_add_epi32(abcd, abcd_save);
                e0 = _mm_sha1nexte_epu32(prev, e_save);
            }
            let mut out = [0u32; 4];
            _mm_storeu_si128(out.as_mut_ptr().cast(), abcd);
            state[..4].copy_from_slice(&[out[3], out[2], out[1], out[0]]);
            state[4] = _mm_extract_epi32::<3>(e0) as u32;
        }
    }

    /// # Safety
    ///
    /// The CPU must support SHA, SSE2, SSSE3 and SSE4.1; `blocks.len()` is a multiple of 64.
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn sha256(state: &mut [u32; 8], blocks: &[u8]) {
        // SAFETY: the caller guarantees the features; loads read 16-byte pieces of 64-byte
        // chunks of `blocks` and of `state` / `K32X4`, stores write `state`.
        unsafe {
            // Byte-swap each 32-bit word: W0 in the low lane.
            let mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
            let dcba = _mm_loadu_si128(state.as_ptr().cast());
            let hgfe = _mm_loadu_si128(state.as_ptr().add(4).cast());
            let cdab = _mm_shuffle_epi32::<0xb1>(dcba);
            let efgh = _mm_shuffle_epi32::<0x1b>(hgfe);
            let mut abef = _mm_alignr_epi8::<8>(cdab, efgh);
            let mut cdgh = _mm_blend_epi16::<0xf0>(efgh, cdab);
            for b in blocks.chunks_exact(64) {
                let (abef_save, cdgh_save) = (abef, cdgh);
                let p = b.as_ptr();
                let mut w = [
                    load(p, mask),
                    load(p.add(16), mask),
                    load(p.add(32), mask),
                    load(p.add(48), mask),
                ];
                macro_rules! rounds4 {
                    ($w:expr, $k:expr) => {{
                        let k = _mm_loadu_si128($k.as_ptr().cast());
                        let t = _mm_add_epi32($w, k);
                        cdgh = _mm_sha256rnds2_epu32(cdgh, abef, t);
                        abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(t));
                    }};
                }
                rounds4!(w[0], K32X4[0]);
                rounds4!(w[1], K32X4[1]);
                rounds4!(w[2], K32X4[2]);
                rounds4!(w[3], K32X4[3]);
                for k in &K32X4[4..] {
                    let t = _mm_add_epi32(
                        _mm_sha256msg1_epu32(w[0], w[1]),
                        _mm_alignr_epi8::<4>(w[3], w[2]),
                    );
                    let n = _mm_sha256msg2_epu32(t, w[3]);
                    w = [w[1], w[2], w[3], n];
                    rounds4!(n, k);
                }
                abef = _mm_add_epi32(abef, abef_save);
                cdgh = _mm_add_epi32(cdgh, cdgh_save);
            }
            let feba = _mm_shuffle_epi32::<0x1b>(abef);
            let dchg = _mm_shuffle_epi32::<0xb1>(cdgh);
            let dcba = _mm_blend_epi16::<0xf0>(feba, dchg);
            let hgfe = _mm_alignr_epi8::<8>(dchg, feba);
            _mm_storeu_si128(state.as_mut_ptr().cast(), dcba);
            _mm_storeu_si128(state.as_mut_ptr().add(4).cast(), hgfe);
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod imp {
    use super::K32X4;
    use std::arch::aarch64::*;

    /// Four big-endian message words.
    ///
    /// # Safety
    ///
    /// Only called from functions compiled with the needed features, after detection; `p`
    /// points to 16 readable bytes.
    #[inline(always)]
    unsafe fn load(p: *const u8) -> uint32x4_t {
        // SAFETY: the caller guarantees 16 readable bytes at `p`.
        unsafe { vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))) }
    }

    /// # Safety
    ///
    /// The CPU must support the `sha2` feature (which includes the SHA-1 instructions);
    /// `blocks.len()` is a multiple of 64.
    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn sha1(state: &mut [u32; 5], blocks: &[u8]) {
        // SAFETY: the caller guarantees the feature; loads read 16-byte pieces of 64-byte chunks
        // of `blocks` and of `state`, the store writes `state[..4]`.
        unsafe {
            let k = [
                vdupq_n_u32(0x5a82_7999),
                vdupq_n_u32(0x6ed9_eba1),
                vdupq_n_u32(0x8f1b_bcdc),
                vdupq_n_u32(0xca62_c1d6),
            ];
            let mut abcd = vld1q_u32(state.as_ptr());
            let mut e0 = state[4];
            for b in blocks.chunks_exact(64) {
                let (abcd_save, e_save) = (abcd, e0);
                let p = b.as_ptr();
                let mut w = [load(p), load(p.add(16)), load(p.add(32)), load(p.add(48))];
                for s in 0..20 {
                    let wk = if s < 4 {
                        w[s]
                    } else {
                        let n = vsha1su1q_u32(vsha1su0q_u32(w[0], w[1], w[2]), w[3]);
                        w = [w[1], w[2], w[3], n];
                        n
                    };
                    let t = vaddq_u32(wk, k[s / 5]);
                    let e_next = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                    abcd = match s / 5 {
                        0 => vsha1cq_u32(abcd, e0, t),
                        2 => vsha1mq_u32(abcd, e0, t),
                        _ => vsha1pq_u32(abcd, e0, t),
                    };
                    e0 = e_next;
                }
                abcd = vaddq_u32(abcd, abcd_save);
                e0 = e0.wrapping_add(e_save);
            }
            vst1q_u32(state.as_mut_ptr(), abcd);
            state[4] = e0;
        }
    }

    /// # Safety
    ///
    /// The CPU must support the `sha2` feature; `blocks.len()` is a multiple of 64.
    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn sha256(state: &mut [u32; 8], blocks: &[u8]) {
        // SAFETY: the caller guarantees the feature; loads read 16-byte pieces of 64-byte chunks
        // of `blocks`, of `state` and of `K32X4`, stores write `state`.
        unsafe {
            let mut abcd = vld1q_u32(state.as_ptr());
            let mut efgh = vld1q_u32(state.as_ptr().add(4));
            for b in blocks.chunks_exact(64) {
                let (abcd_save, efgh_save) = (abcd, efgh);
                let p = b.as_ptr();
                let mut w = [load(p), load(p.add(16)), load(p.add(32)), load(p.add(48))];
                for (i, k) in K32X4.iter().enumerate() {
                    let wk = if i < 4 {
                        w[i]
                    } else {
                        let n = vsha256su1q_u32(vsha256su0q_u32(w[0], w[1]), w[2], w[3]);
                        w = [w[1], w[2], w[3], n];
                        n
                    };
                    let t = vaddq_u32(wk, vld1q_u32(k.as_ptr()));
                    let abcd_prev = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, t);
                    efgh = vsha256h2q_u32(efgh, abcd_prev, t);
                }
                abcd = vaddq_u32(abcd, abcd_save);
                efgh = vaddq_u32(efgh, efgh_save);
            }
            vst1q_u32(state.as_mut_ptr(), abcd);
            vst1q_u32(state.as_mut_ptr().add(4), efgh);
        }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
mod imp {
    /// # Safety
    ///
    /// Never called: the SHA feature is never detected on this architecture.
    pub(super) unsafe fn sha1(_: &mut [u32; 5], _: &[u8]) {
        unreachable!("no SHA instructions on this architecture")
    }
    /// # Safety
    ///
    /// Never called: the SHA feature is never detected on this architecture.
    pub(super) unsafe fn sha256(_: &mut [u32; 8], _: &[u8]) {
        unreachable!("no SHA instructions on this architecture")
    }
}

#[cfg(test)]
mod tests {
    /// The AVX2 compilation of Argon2's compression gives the portable code's result (a no-op
    /// where AVX2 is absent or the portable code is forced).
    #[test]
    fn argon2_avx2_matches_the_portable_code() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..64 {
            let mut prev = [0u64; 128];
            let mut reference = [0u64; 128];
            let mut out = [0u64; 128];
            prev.fill_with(&mut next);
            reference.fill_with(&mut next);
            out.fill_with(&mut next);
            let mut want = out;
            let xor = round % 2 == 1;
            if super::argon2_g(&prev, &reference, &mut out, xor) {
                crate::kdf::argon2::compress(&prev, &reference, &mut want, xor);
                assert_eq!(out, want, "argon2 round {round}");
            }
        }
    }
}
