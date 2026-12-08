//! Hash functions: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 (FIPS 180-4), MD4 (RFC 1320), MD5
//! (RFC 1321) and
//! BLAKE2b (RFC 7693; [`Blake2b`] with any digest length from 1 to 64 bytes and an optional key,
//! [`Blake2b512`] behind the [`Hash`] trait), and the extendable-output functions SHAKE128 and
//! SHAKE256 (FIPS 202; [`Shake256`] has its own `squeeze` interface instead of the [`Hash`]
//! trait).
//!
//! Each type hashes incrementally ([`update`](Hash::update) any number of times, then
//! [`finalize`](Hash::finalize)) or in one call ([`digest`](Hash::digest)). The same methods
//! exist as inherent methods, so the [`Hash`] trait only needs to be in scope for generic code
//! such as [`Hmac`](crate::mac::Hmac).
//!
//! ```
//! use akio_crypto::hash::Sha1;
//!
//! let mut h = Sha1::new();
//! h.update(b"The quick brown fox ");
//! h.update(b"jumps over the lazy dog");
//! assert_eq!(h.finalize(), Sha1::digest(b"The quick brown fox jumps over the lazy dog"));
//! ```
//!
//! SHA-1, MD4 and MD5 are broken as collision-resistant hashes; they are here because protocols
//! still use them (WebSocket handshakes, BitTorrent info hashes, STUN, HMAC-SHA1, RTSP digest
//! authentication, NTLM).

mod blake2b;
pub(crate) mod hw;
mod md4;
mod md5;
mod sha1;
mod sha256;
mod sha3;
mod sha512;

pub use blake2b::{Blake2b, Blake2b512};
pub use md4::Md4;
pub use md5::Md5;
pub use sha1::Sha1;
pub use sha3::{Sha3_256, Sha3_512, Shake128, Shake256};
pub use sha256::{Sha224, Sha256};
pub use sha512::{Sha384, Sha512};

/// A cryptographic hash function with an incremental interface.
pub trait Hash: Clone + Default + std::fmt::Debug {
    /// The input block size in bytes (64 or 128), as HMAC needs it.
    const BLOCK_LEN: usize;
    /// The digest size in bytes.
    const OUTPUT_LEN: usize;
    /// The digest: `[u8; OUTPUT_LEN]`.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy + Eq + std::fmt::Debug + Send + Sync + 'static;

    /// Absorbs `data`.
    fn update(&mut self, data: &[u8]);

    /// Finishes the hash and returns the digest.
    fn finalize(self) -> Self::Output;

    /// The digest of `data` in one call.
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::default();
        h.update(data);
        h.finalize()
    }

    /// PBKDF2's inner loop, for [`kdf::pbkdf2_hmac`](crate::kdf::pbkdf2_hmac): `n` times,
    /// `u = HMAC(u)` with the keyed HMAC states `inner` and `outer`, and `t ^= u`. The hashes of
    /// this crate with a fixed-padding fast path override it.
    #[doc(hidden)]
    fn hmac_iterate(
        inner: &Self,
        outer: &Self,
        u: &mut Self::Output,
        t: &mut Self::Output,
        n: u32,
    ) {
        hmac_iterate_generic(inner, outer, u, t, n);
    }

    /// HMAC's outer hash of the inner digest `x`, with the keyed outer state `outer`, for
    /// [`Hmac::finalize`](crate::mac::Hmac::finalize). The hashes of this crate with a
    /// fixed-padding fast path override it.
    #[doc(hidden)]
    fn hmac_outer(mut outer: Self, x: &Self::Output) -> Self::Output {
        outer.update(x.as_ref());
        outer.finalize()
    }
}

/// [`Hash::hmac_iterate`] through the incremental interface.
pub(crate) fn hmac_iterate_generic<H: Hash>(
    inner: &H,
    outer: &H,
    u: &mut H::Output,
    t: &mut H::Output,
    n: u32,
) {
    for _ in 0..n {
        let mut i = inner.clone();
        i.update(u.as_ref());
        let x = i.finalize();
        let mut o = outer.clone();
        o.update(x.as_ref());
        *u = o.finalize();
        for (t, u) in t.as_mut().iter_mut().zip(u.as_ref()) {
            *t ^= u;
        }
    }
}

/// The padded block of an HMAC message that is one key block and an `O`-byte digest:
/// `digest || 0x80 || 0… || length`, the digest bytes left zero for the caller.
#[inline(always)]
fn hmac_block<const B: usize, const O: usize>(len_field: usize) -> [u8; B] {
    let mut blk = [0u8; B];
    blk[O] = 0x80;
    let bits = ((B + O) as u128) << 3;
    blk[B - len_field..].copy_from_slice(&bits.to_be_bytes()[16 - len_field..]);
    blk
}

/// [`Hash::hmac_outer`] on the raw compression state: one fixed-padding block.
#[inline(always)]
pub(crate) fn hmac_outer_raw<W: Copy, const S: usize, const B: usize, const O: usize>(
    outer: &[W; S],
    x: &[u8; O],
    len_field: usize,
    to_bytes: impl Fn(&[W; S], &mut [u8; O]),
    compress: impl Fn(&mut [W; S], &[u8; B]),
) -> [u8; O] {
    let mut blk = hmac_block::<B, O>(len_field);
    blk[..O].copy_from_slice(x);
    let mut s = *outer;
    compress(&mut s, &blk);
    let mut out = [0u8; O];
    to_bytes(&s, &mut out);
    out
}

/// The fixed-padding HMAC fast paths of a hash type: inherent `hmac_raw` (PBKDF2's loop) and
/// `hmac_outer_fast`, both on the keyed raw state, `None` / `false` unless it holds exactly the
/// key block. `$state` and `$buf` reach the state and the buffer from `self`.
macro_rules! raw_hmac {
    ($t:ident, $out:literal, $word:ty, $words:literal, $block:literal, $len:literal,
     |$h:ident| ($state:expr, $buf:expr), $compress:expr) => {
        impl $t {
            fn hmac_raw(
                inner: &Self,
                outer: &Self,
                u: &mut [u8; $out],
                t: &mut [u8; $out],
                n: u32,
            ) -> bool {
                let (i_state, i_buf) = {
                    let $h = inner;
                    ($state, $buf)
                };
                let (o_state, o_buf) = {
                    let $h = outer;
                    ($state, $buf)
                };
                if !i_buf.one_block() || !o_buf.one_block() {
                    return false;
                }
                $crate::hash::hmac_iterate_raw(
                    i_state,
                    o_state,
                    u,
                    t,
                    n,
                    $len,
                    Self::raw_bytes,
                    $compress,
                );
                true
            }

            fn hmac_outer_fast(outer: &Self, x: &[u8; $out]) -> Option<[u8; $out]> {
                let (o_state, o_buf) = {
                    let $h = outer;
                    ($state, $buf)
                };
                if !o_buf.one_block() {
                    return None;
                }
                Some($crate::hash::hmac_outer_raw(
                    o_state,
                    x,
                    $len,
                    Self::raw_bytes,
                    $compress,
                ))
            }

            /// The first `$out` bytes of a state, big-endian words.
            fn raw_bytes(s: &[$word; $words], o: &mut [u8; $out]) {
                const W: usize = core::mem::size_of::<$word>();
                for (o, s) in o.chunks_exact_mut(W).zip(s) {
                    o.copy_from_slice(&s.to_be_bytes());
                }
            }
        }
    };
}
pub(crate) use raw_hmac;

/// [`Hash::hmac_iterate`] on raw compression states: both HMAC messages are one key block and
/// an `O`-byte digest, so each is a single fixed-padding block `digest || 0x80 || 0… || length`
/// compressed on a copy of the keyed state, with no buffering or finalisation.
/// `to_bytes` writes a state's first `O` bytes in the hash's byte order.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub(crate) fn hmac_iterate_raw<W: Copy, const S: usize, const B: usize, const O: usize>(
    inner: &[W; S],
    outer: &[W; S],
    u: &mut [u8; O],
    t: &mut [u8; O],
    n: u32,
    len_field: usize,
    to_bytes: impl Fn(&[W; S], &mut [u8; O]),
    compress: impl Fn(&mut [W; S], &[u8; B]),
) {
    let mut blk = hmac_block::<B, O>(len_field);
    let mut x = [0u8; O];
    for _ in 0..n {
        blk[..O].copy_from_slice(u);
        let mut s = *inner;
        compress(&mut s, &blk);
        to_bytes(&s, &mut x);
        blk[..O].copy_from_slice(&x);
        let mut s = *outer;
        compress(&mut s, &blk);
        to_bytes(&s, u);
        for (t, u) in t.iter_mut().zip(u.iter()) {
            *t ^= u;
        }
    }
}

/// The Merkle–Damgård block buffer shared by the hash functions: collects input into `N`-byte
/// blocks and appends the final padding with the message length.
#[derive(Clone)]
pub(crate) struct Buffer<const N: usize> {
    buf: [u8; N],
    pos: usize,
    /// Bytes absorbed so far.
    total: u64,
}

impl<const N: usize> Buffer<N> {
    /// Exactly one block absorbed and compressed (an HMAC key block), nothing buffered.
    pub(crate) fn one_block(&self) -> bool {
        self.pos == 0 && self.total == N as u64
    }

    pub(crate) const fn new() -> Self {
        Buffer {
            buf: [0; N],
            pos: 0,
            total: 0,
        }
    }

    /// Absorbs `data`; `compress` gets runs of whole `N`-byte blocks (a slice whose length is a
    /// non-zero multiple of `N`).
    #[inline]
    pub(crate) fn update(&mut self, mut data: &[u8], mut compress: impl FnMut(&[u8])) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.pos > 0 {
            let n = (N - self.pos).min(data.len());
            self.buf[self.pos..self.pos + n].copy_from_slice(&data[..n]);
            self.pos += n;
            data = &data[n..];
            if self.pos < N {
                return;
            }
            compress(&self.buf);
            self.pos = 0;
        }
        let whole = data.len() - data.len() % N;
        if whole > 0 {
            compress(&data[..whole]);
        }
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.pos = rest.len();
    }

    /// Appends `0x80`, zeros and the message length in bits as a `len_field`-byte integer
    /// (big-endian for SHA, little-endian for MD5), compressing the final block(s).
    pub(crate) fn finish(
        &mut self,
        len_field: usize,
        big_endian: bool,
        mut compress: impl FnMut(&[u8]),
    ) {
        let bits = u128::from(self.total) << 3;
        self.buf[self.pos] = 0x80;
        self.pos += 1;
        if self.pos > N - len_field {
            self.buf[self.pos..].fill(0);
            compress(&self.buf);
            self.pos = 0;
        }
        self.buf[self.pos..N - len_field].fill(0);
        let len = if big_endian {
            bits.to_be_bytes()
        } else {
            bits.to_le_bytes()
        };
        if big_endian {
            self.buf[N - len_field..].copy_from_slice(&len[16 - len_field..]);
        } else {
            self.buf[N - len_field..].copy_from_slice(&len[..len_field]);
        }
        compress(&self.buf);
        self.pos = 0;
    }
}

/// The `N`-byte blocks of `data` (whose length is a multiple of `N`).
#[inline]
pub(crate) fn blocks<const N: usize>(data: &[u8]) -> impl Iterator<Item = &[u8; N]> {
    data.chunks_exact(N)
        .map(|b| b.try_into().unwrap_or_else(|_| unreachable!()))
}

/// Implements [`Hash`], `Default` and `Debug` for a hash type with `new` / `update` / `finalize`
/// inherent methods, and adds an inherent `digest`.
macro_rules! impl_hash {
    ($t:ident, $block:expr, $out:expr, raw) => {
        $crate::hash::impl_hash!(@impl $t, $block, $out,
            fn hmac_outer(outer: Self, x: &[u8; $out]) -> [u8; $out] {
                match $t::hmac_outer_fast(&outer, x) {
                    Some(d) => d,
                    None => {
                        let mut outer = outer;
                        outer.update(x);
                        outer.finalize()
                    }
                }
            }
            fn hmac_iterate(
                inner: &Self,
                outer: &Self,
                u: &mut [u8; $out],
                t: &mut [u8; $out],
                n: u32,
            ) {
                if !$t::hmac_raw(inner, outer, u, t, n) {
                    $crate::hash::hmac_iterate_generic(inner, outer, u, t, n);
                }
            }
        );
    };
    ($t:ident, $block:expr, $out:expr) => {
        $crate::hash::impl_hash!(@impl $t, $block, $out,);
    };
    (@impl $t:ident, $block:expr, $out:expr, $($extra:item)*) => {
        impl $t {
            /// The digest of `data` in one call.
            #[must_use]
            pub fn digest(data: &[u8]) -> [u8; $out] {
                let mut h = Self::new();
                h.update(data);
                h.finalize()
            }
        }

        impl Default for $t {
            fn default() -> Self {
                Self::new()
            }
        }

        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($t)).finish_non_exhaustive()
            }
        }

        impl $crate::hash::Hash for $t {
            const BLOCK_LEN: usize = $block;
            const OUTPUT_LEN: usize = $out;
            type Output = [u8; $out];

            fn update(&mut self, data: &[u8]) {
                $t::update(self, data);
            }

            fn finalize(self) -> [u8; $out] {
                $t::finalize(self)
            }

            fn digest(data: &[u8]) -> [u8; $out] {
                $t::digest(data)
            }

            $($extra)*
        }
    };
}
pub(crate) use impl_hash;

#[cfg(test)]
pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
