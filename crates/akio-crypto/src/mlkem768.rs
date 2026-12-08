//! ML-KEM-768 (FIPS 203): the module-lattice key-encapsulation mechanism at security category 3,
//! as TLS 1.3's hybrid `X25519MLKEM768` group uses it (draft-ietf-tls-ecdhe-mlkem).
//!
//! A [`DecapsulationKey`] is generated from 64 random bytes (the seed `d ‖ z`); its
//! [`EncapsulationKey`] (1184 bytes) goes to the peer, which [encapsulates](EncapsulationKey::encapsulate)
//! to it: a 1088-byte ciphertext and a 32-byte shared secret. [`decapsulate`](DecapsulationKey::decapsulate)
//! recovers the same secret from the ciphertext; a ciphertext that was tampered with yields an
//! unrelated secret (implicit rejection), never an error, so the handshake that uses it fails at
//! its next authenticated message.
//!
//! ```
//! use akio_crypto::mlkem768::DecapsulationKey;
//!
//! let dk = DecapsulationKey::generate().unwrap();
//! let (ct, k1) = dk.encapsulation_key().encapsulate().unwrap();
//! let k2 = dk.decapsulate(&ct).unwrap();
//! assert_eq!(k1, k2);
//! ```
//!
//! Timing: everything that touches secrets (sampling, the NTT, reductions, compression, the
//! re-encryption check and the final selection) runs without secret-dependent branches, table
//! indices or divisions: reductions are Barrett multiplications with masked corrections, and
//! `Compress` divides by `q` the same way (no `/` or `%` on a secret, the KyberSlash timing leak).
//! Rejection sampling of the public matrix branches only on public data.

use crate::Error;
use crate::hash::{Sha3_256, Sha3_512, Shake128, Shake256};

/// Length of an encoded [`EncapsulationKey`].
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Length of an encoded [`DecapsulationKey`] (FIPS 203's expanded form).
pub const DECAPSULATION_KEY_LEN: usize = 2400;
/// Length of a ciphertext.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Length of the shared secret.
pub const SHARED_SECRET_LEN: usize = 32;
/// Length of the seed `d ‖ z` a key pair is derived from.
pub const SEED_LEN: usize = 64;

const N: usize = 256;
const Q: u32 = 3329;
const K: usize = 3;
/// η₁ and η₂, both 2 for ML-KEM-768: one noise sampler serves both.
const ETA: usize = 2;
const DU: u32 = 10;
const DV: u32 = 4;
/// Bytes of one 12-bit encoded polynomial.
const POLY_BYTES: usize = 384;
const C1_LEN: usize = 32 * DU as usize * K;

/// A polynomial of `R_q` (or of `T_q`, in the NTT domain), coefficients in `[0, q)`.
type Poly = [u16; N];
type Vector = [Poly; K];

/// `ζ^BitRev7(i) mod q` for `ζ = 17`, `i` in `0..128` (FIPS 203 Appendix A).
const ZETAS: [u16; 128] = zetas();
/// `ζ^(2·BitRev7(i)+1) mod q`, the moduli of the degree-2 base multiplications.
const GAMMAS: [u16; 128] = gammas();

const fn pow_mod(mut b: u32, mut e: u32) -> u32 {
    let mut r = 1;
    b %= Q;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q;
        }
        b = b * b % Q;
        e >>= 1;
    }
    r
}

const fn bitrev7(i: u32) -> u32 {
    let mut r = 0;
    let mut k = 0;
    while k < 7 {
        r |= ((i >> k) & 1) << (6 - k);
        k += 1;
    }
    r
}

const fn zetas() -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, bitrev7(i as u32)) as u16;
        i += 1;
    }
    t
}

const fn gammas() -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        t[i] = pow_mod(17, 2 * bitrev7(i as u32) + 1) as u16;
        i += 1;
    }
    t
}

/// `x - q` if `x ≥ q`, else `x`, for `x < 2q`; no branch.
#[inline(always)]
fn csub(x: u32) -> u32 {
    let t = x.wrapping_sub(Q);
    // The top bit of `t` is set exactly when `x < q` (x < 2q < 2³¹). The mask goes through
    // `black_box`: without it LLVM sees a select and, in the NTT's scalar layers on x86_64,
    // turns it into a conditional branch on the coefficient (found by `tools/ct-dudect`,
    // 2026-12-08: thousands of mispredictions per decapsulation).
    let keep = std::hint::black_box(0u32.wrapping_sub(t >> 31));
    (t & !keep) | (x & keep)
}

/// `⌊2³² / q⌋`, the Barrett constant.
const BARRETT: u64 = (1u64 << 32) / Q as u64;

/// `x mod q` for any `x < 2³²`: the Barrett estimate is `⌊x/q⌋` or one less.
#[inline(always)]
fn reduce(x: u32) -> u32 {
    let quot = ((u64::from(x) * BARRETT) >> 32) as u32;
    csub(x - quot * Q)
}

/// `⌊x/q⌋` for any `x < 2³²`, without a division instruction.
#[inline(always)]
fn div_q(x: u32) -> u32 {
    let quot = ((u64::from(x) * BARRETT) >> 32) as u32;
    let r = x - quot * Q;
    // One more if the remainder is still ≥ q.
    let t = r.wrapping_sub(Q);
    quot + (1 - (t >> 31))
}

#[inline(always)]
fn add(a: u16, b: u16) -> u16 {
    csub(u32::from(a) + u32::from(b)) as u16
}

#[inline(always)]
fn sub(a: u16, b: u16) -> u16 {
    csub(u32::from(a) + Q - u32::from(b)) as u16
}

#[inline(always)]
fn mul(a: u16, b: u16) -> u16 {
    reduce(u32::from(a) * u32::from(b)) as u16
}

/// The number-theoretic transform (FIPS 203 Algorithm 9), in place.
fn ntt(f: &mut Poly) {
    let mut i = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(zeta, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// The inverse transform (FIPS 203 Algorithm 10), in place.
fn ntt_inv(f: &mut Poly) {
    let mut i = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < N {
            let zeta = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(zeta, sub(f[j + len], t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    // 128⁻¹ mod q.
    for c in f.iter_mut() {
        *c = mul(*c, 3303);
    }
}

/// `acc += f × g` in `T_q` (FIPS 203 Algorithms 11 and 12).
fn mul_acc(acc: &mut Poly, f: &Poly, g: &Poly) {
    for i in 0..128 {
        let (a0, a1) = (u32::from(f[2 * i]), u32::from(f[2 * i + 1]));
        let (b0, b1) = (u32::from(g[2 * i]), u32::from(g[2 * i + 1]));
        let a1b1 = reduce(a1 * b1);
        let c0 = reduce(a0 * b0 + a1b1 * u32::from(GAMMAS[i]));
        let c1 = reduce(a0 * b1 + a1 * b0);
        acc[2 * i] = add(acc[2 * i], c0 as u16);
        acc[2 * i + 1] = add(acc[2 * i + 1], c1 as u16);
    }
}

fn poly_add(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = add(*x, *y);
    }
}

/// `SampleNTT` (FIPS 203 Algorithm 7): a uniform element of `T_q` from SHAKE128(ρ ‖ j ‖ i). The
/// rejection branches on public data only.
fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly {
    let mut xof = Shake128::new();
    xof.update(rho);
    xof.update(&[j, i]);
    let mut f = [0u16; N];
    let mut n = 0;
    let mut buf = [0u8; 168];
    while n < N {
        xof.squeeze(&mut buf);
        for c in buf.chunks_exact(3) {
            let d1 = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
            let d2 = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
            if u32::from(d1) < Q {
                f[n] = d1;
                n += 1;
            }
            if u32::from(d2) < Q && n < N {
                f[n] = d2;
                n += 1;
            }
            if n == N {
                break;
            }
        }
    }
    f
}

/// The matrix `Â` with `Â[i][j] = SampleNTT(ρ ‖ j ‖ i)`.
fn expand_a(rho: &[u8; 32]) -> [Vector; K] {
    let mut a = [[[0u16; N]; K]; K];
    for (i, row) in a.iter_mut().enumerate() {
        for (j, p) in row.iter_mut().enumerate() {
            *p = sample_ntt(rho, j as u8, i as u8);
        }
    }
    a
}

/// `SamplePolyCBD_2(PRF_2(s, b))` (FIPS 203 Algorithms 8 and 2); `η₁ = η₂ = 2`.
fn sample_cbd2(s: &[u8; 32], b: u8) -> Poly {
    let mut prf = Shake256::new();
    prf.update(s);
    prf.update(&[b]);
    // PRF_η gives 64·η bytes.
    const _: () = assert!(ETA == 2, "the sampler below is for η = 2");
    let mut buf = [0u8; 64 * ETA];
    prf.squeeze(&mut buf);
    let mut f = [0u16; N];
    for (i, w) in buf.chunks_exact(4).enumerate() {
        let t = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        // Each 4-bit group holds x0 x1 y0 y1: the sum of the bit pairs, then x − y.
        let d = (t & 0x5555_5555) + ((t >> 1) & 0x5555_5555);
        for k in 0..8 {
            let x = (d >> (4 * k)) & 3;
            let y = (d >> (4 * k + 2)) & 3;
            f[8 * i + k] = csub(x + Q - y) as u16;
        }
    }
    f
}

/// Packs `f` into `out`, `D` bits per coefficient, little-endian (FIPS 203 Algorithm 5).
fn encode<const D: u32>(f: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * D as usize);
    let mut acc: u64 = 0;
    let mut bits = 0;
    let mut o = 0;
    for &c in f {
        acc |= u64::from(c) << bits;
        bits += D;
        while bits >= 8 {
            out[o] = acc as u8;
            o += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// Unpacks `D`-bit coefficients (FIPS 203 Algorithm 6, before the reduction modulo `q`).
fn decode<const D: u32>(b: &[u8]) -> Poly {
    debug_assert_eq!(b.len(), 32 * D as usize);
    let mut f = [0u16; N];
    let mut acc: u64 = 0;
    let mut bits = 0;
    let mut n = 0;
    let mask = (1u64 << D) - 1;
    for &byte in b {
        acc |= u64::from(byte) << bits;
        bits += 8;
        while bits >= D {
            f[n] = (acc & mask) as u16;
            n += 1;
            acc >>= D;
            bits -= D;
        }
    }
    f
}

/// `Compress_d`: `⌈(2^d / q)·x⌋ mod 2^d`, with the division done by [`div_q`].
fn compress<const D: u32>(f: &Poly) -> Poly {
    let mut r = [0u16; N];
    for (o, &x) in r.iter_mut().zip(f) {
        let num = (u32::from(x) << D) + Q / 2;
        *o = (div_q(num) & ((1 << D) - 1)) as u16;
    }
    r
}

/// `Decompress_d`: `⌈(q / 2^d)·y⌋`.
fn decompress<const D: u32>(f: &Poly) -> Poly {
    let mut r = [0u16; N];
    for (o, &y) in r.iter_mut().zip(f) {
        *o = ((u32::from(y) * Q + (1 << (D - 1))) >> D) as u16;
    }
    r
}

/// The 12-bit encoding of a vector.
fn encode_vector(v: &Vector, out: &mut [u8]) {
    for (p, chunk) in v.iter().zip(out.chunks_exact_mut(POLY_BYTES)) {
        encode::<12>(p, chunk);
    }
}

/// The 12-bit decoding of a vector; `None` if a coefficient is not below `q` (the modulus check
/// of FIPS 203 section 7.2).
fn decode_vector(b: &[u8]) -> Option<Vector> {
    let mut v = [[0u16; N]; K];
    let mut bad = 0u32;
    for (p, chunk) in v.iter_mut().zip(b.chunks_exact(POLY_BYTES)) {
        *p = decode::<12>(chunk);
        for &c in p.iter() {
            // Set when c ≥ q.
            bad |= 1 ^ (u32::from(c).wrapping_sub(Q) >> 31);
        }
    }
    (bad == 0).then_some(v)
}

/// A public key: the encoded `t̂ ‖ ρ`, decoded, with its hash and the expanded matrix.
#[derive(Clone)]
pub struct EncapsulationKey {
    bytes: Box<[u8; ENCAPSULATION_KEY_LEN]>,
    t_hat: Box<Vector>,
    a_hat: Box<[Vector; K]>,
    /// `H(ek)`.
    h: [u8; 32],
}

impl std::fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncapsulationKey").finish_non_exhaustive()
    }
}

impl PartialEq for EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for EncapsulationKey {}

impl EncapsulationKey {
    /// Decodes a peer's key, with FIPS 203's input checks: the length, and every coefficient of
    /// `t̂` below `q` ([`Error::InvalidKey`] otherwise).
    pub fn from_bytes(b: &[u8]) -> Result<EncapsulationKey, Error> {
        let bytes: &[u8; ENCAPSULATION_KEY_LEN] = b.try_into().map_err(|_| Error::InvalidLength)?;
        let t_hat = decode_vector(&bytes[..K * POLY_BYTES]).ok_or(Error::InvalidKey)?;
        Ok(Self::from_parts(Box::new(*bytes), t_hat))
    }

    fn from_parts(bytes: Box<[u8; ENCAPSULATION_KEY_LEN]>, t_hat: Vector) -> EncapsulationKey {
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&bytes[K * POLY_BYTES..]);
        let h = Sha3_256::digest(&bytes[..]);
        EncapsulationKey {
            bytes,
            t_hat: Box::new(t_hat),
            a_hat: Box::new(expand_a(&rho)),
            h,
        }
    }

    /// The encoded key, as sent to the peer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        &self.bytes
    }

    /// Encapsulates to this key with fresh randomness: the ciphertext for the key's owner and
    /// the shared secret.
    pub fn encapsulate(&self) -> Result<([u8; CIPHERTEXT_LEN], [u8; SHARED_SECRET_LEN]), Error> {
        let mut m = [0u8; 32];
        crate::rand::fill_random(&mut m).map_err(|_| Error::Random)?;
        Ok(self.encapsulate_with(&m))
    }

    /// Encapsulates with the given randomness `m` (`ML-KEM.Encaps_internal`): deterministic, for
    /// known-answer tests. `m` must be fresh random bytes for any real use.
    #[must_use]
    pub fn encapsulate_with(
        &self,
        m: &[u8; 32],
    ) -> ([u8; CIPHERTEXT_LEN], [u8; SHARED_SECRET_LEN]) {
        let mut g = Sha3_512::new();
        g.update(m);
        g.update(&self.h);
        let kr = g.finalize();
        let mut k = [0u8; 32];
        let mut r = [0u8; 32];
        k.copy_from_slice(&kr[..32]);
        r.copy_from_slice(&kr[32..]);
        let mut ct = [0u8; CIPHERTEXT_LEN];
        self.encrypt(m, &r, &mut ct);
        (ct, k)
    }

    /// `K-PKE.Encrypt` (FIPS 203 Algorithm 14).
    fn encrypt(&self, m: &[u8; 32], r: &[u8; 32], ct: &mut [u8; CIPHERTEXT_LEN]) {
        let mut nonce = 0u8;
        let mut y = [[0u16; N]; K];
        for p in &mut y {
            *p = sample_cbd2(r, nonce);
            nonce += 1;
            ntt(p);
        }
        let mut e1 = [[0u16; N]; K];
        for p in &mut e1 {
            *p = sample_cbd2(r, nonce);
            nonce += 1;
        }
        let e2 = sample_cbd2(r, nonce);
        // u = NTT⁻¹(Âᵀ ∘ ŷ) + e₁
        let (c1, c2) = ct.split_at_mut(C1_LEN);
        for (i, chunk) in c1.chunks_exact_mut(32 * DU as usize).enumerate() {
            let mut u = [0u16; N];
            for (j, yj) in y.iter().enumerate() {
                mul_acc(&mut u, &self.a_hat[j][i], yj);
            }
            ntt_inv(&mut u);
            poly_add(&mut u, &e1[i]);
            encode::<DU>(&compress::<DU>(&u), chunk);
        }
        // v = NTT⁻¹(t̂ᵀ ∘ ŷ) + e₂ + Decompress₁(m)
        let mut v = [0u16; N];
        for (t, yj) in self.t_hat.iter().zip(&y) {
            mul_acc(&mut v, t, yj);
        }
        ntt_inv(&mut v);
        poly_add(&mut v, &e2);
        let mu = decompress::<1>(&decode::<1>(m));
        poly_add(&mut v, &mu);
        encode::<DV>(&compress::<DV>(&v), c2);
    }
}

/// A private key: `ŝ`, the public key, and the implicit-rejection secret `z`.
#[derive(Clone)]
pub struct DecapsulationKey {
    s_hat: Box<Vector>,
    ek: EncapsulationKey,
    z: [u8; 32],
}

impl std::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    /// A fresh key pair from the operating system's randomness.
    pub fn generate() -> Result<DecapsulationKey, Error> {
        let mut seed = [0u8; SEED_LEN];
        crate::rand::fill_random(&mut seed).map_err(|_| Error::Random)?;
        Ok(Self::from_seed(&seed))
    }

    /// The key pair derived from the seed `d ‖ z` (`ML-KEM.KeyGen_internal`): deterministic,
    /// for known-answer tests and for keys stored as their seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> DecapsulationKey {
        let (d, z) = seed.split_at(32);
        // (ρ, σ) = G(d ‖ k)
        let mut g = Sha3_512::new();
        g.update(d);
        g.update(&[K as u8]);
        let rs = g.finalize();
        let mut rho = [0u8; 32];
        let mut sigma = [0u8; 32];
        rho.copy_from_slice(&rs[..32]);
        sigma.copy_from_slice(&rs[32..]);
        let a_hat = expand_a(&rho);
        let mut nonce = 0u8;
        let mut s_hat = [[0u16; N]; K];
        for p in &mut s_hat {
            *p = sample_cbd2(&sigma, nonce);
            nonce += 1;
            ntt(p);
        }
        let mut t_hat = [[0u16; N]; K];
        for (i, t) in t_hat.iter_mut().enumerate() {
            let mut e = sample_cbd2(&sigma, nonce);
            nonce += 1;
            ntt(&mut e);
            for (a, s) in a_hat[i].iter().zip(&s_hat) {
                mul_acc(t, a, s);
            }
            poly_add(t, &e);
        }
        let mut bytes = Box::new([0u8; ENCAPSULATION_KEY_LEN]);
        encode_vector(&t_hat, &mut bytes[..K * POLY_BYTES]);
        bytes[K * POLY_BYTES..].copy_from_slice(&rho);
        let h = Sha3_256::digest(&bytes[..]);
        let mut zz = [0u8; 32];
        zz.copy_from_slice(z);
        DecapsulationKey {
            s_hat: Box::new(s_hat),
            ek: EncapsulationKey {
                bytes,
                t_hat: Box::new(t_hat),
                a_hat: Box::new(a_hat),
                h,
            },
            z: zz,
        }
    }

    /// Decodes FIPS 203's expanded form `ŝ ‖ ek ‖ H(ek) ‖ z`, with its input checks: the
    /// length, the encapsulation key's coefficients and the hash.
    pub fn from_bytes(b: &[u8]) -> Result<DecapsulationKey, Error> {
        if b.len() != DECAPSULATION_KEY_LEN {
            return Err(Error::InvalidLength);
        }
        let (s, rest) = b.split_at(K * POLY_BYTES);
        let (ek, rest) = rest.split_at(ENCAPSULATION_KEY_LEN);
        let (h, z) = rest.split_at(32);
        let ek = EncapsulationKey::from_bytes(ek)?;
        if !crate::ct_eq(&ek.h, h) {
            return Err(Error::InvalidKey);
        }
        // ŝ is reduced modulo q on decoding (FIPS 203 Algorithm 6).
        let mut s_hat = [[0u16; N]; K];
        for (p, chunk) in s_hat.iter_mut().zip(s.chunks_exact(POLY_BYTES)) {
            *p = decode::<12>(chunk);
            for c in p.iter_mut() {
                *c = reduce(u32::from(*c)) as u16;
            }
        }
        let mut zz = [0u8; 32];
        zz.copy_from_slice(z);
        Ok(DecapsulationKey {
            s_hat: Box::new(s_hat),
            ek,
            z: zz,
        })
    }

    /// FIPS 203's expanded encoding `ŝ ‖ ek ‖ H(ek) ‖ z`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; DECAPSULATION_KEY_LEN];
        encode_vector(&self.s_hat, &mut out[..K * POLY_BYTES]);
        let mut o = K * POLY_BYTES;
        out[o..o + ENCAPSULATION_KEY_LEN].copy_from_slice(&self.ek.bytes[..]);
        o += ENCAPSULATION_KEY_LEN;
        out[o..o + 32].copy_from_slice(&self.ek.h);
        out[o + 32..].copy_from_slice(&self.z);
        out
    }

    /// The public key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.ek
    }

    /// The shared secret for a ciphertext from [`EncapsulationKey::encapsulate`]
    /// (`ML-KEM.Decaps`). Only a wrong length is an error ([`Error::InvalidLength`]); any other
    /// ciphertext yields a secret, a pseudorandom one derived from `z` when it was not produced
    /// by encapsulation to this key.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; SHARED_SECRET_LEN], Error> {
        let ct: &[u8; CIPHERTEXT_LEN] = ct.try_into().map_err(|_| Error::InvalidLength)?;
        let m = self.decrypt(ct);
        let mut g = Sha3_512::new();
        g.update(&m);
        g.update(&self.ek.h);
        let kr = g.finalize();
        let mut r = [0u8; 32];
        r.copy_from_slice(&kr[32..]);
        // K̄ = J(z ‖ c)
        let mut j = Shake256::new();
        j.update(&self.z);
        j.update(ct);
        let mut k_bar = [0u8; 32];
        j.squeeze(&mut k_bar);
        let mut ct2 = [0u8; CIPHERTEXT_LEN];
        self.ek.encrypt(&m, &r, &mut ct2);
        // All ones when the re-encryption matches.
        let ok = 0u8.wrapping_sub(u8::from(crate::ct_eq(ct, &ct2)));
        let ok = std::hint::black_box(ok);
        let mut k = [0u8; 32];
        for ((o, a), b) in k.iter_mut().zip(&kr[..32]).zip(&k_bar) {
            *o = (a & ok) | (b & !ok);
        }
        Ok(k)
    }

    /// `K-PKE.Decrypt` (FIPS 203 Algorithm 15).
    fn decrypt(&self, ct: &[u8; CIPHERTEXT_LEN]) -> [u8; 32] {
        let (c1, c2) = ct.split_at(C1_LEN);
        let mut w = [0u16; N];
        for (chunk, s) in c1.chunks_exact(32 * DU as usize).zip(self.s_hat.iter()) {
            let mut u = decompress::<DU>(&decode::<DU>(chunk));
            ntt(&mut u);
            mul_acc(&mut w, s, &u);
        }
        ntt_inv(&mut w);
        let v = decompress::<DV>(&decode::<DV>(c2));
        let mut d = [0u16; N];
        for ((o, a), b) in d.iter_mut().zip(&v).zip(&w) {
            *o = sub(*a, *b);
        }
        let mut m = [0u8; 32];
        encode::<1>(&compress::<1>(&d), &mut m);
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic() {
        for x in [
            0u32,
            1,
            Q - 1,
            Q,
            2 * Q - 1,
            Q * Q,
            u32::MAX,
            0x8000_0000,
            123_456_789,
        ] {
            assert_eq!(reduce(x), x % Q, "{x}");
            assert_eq!(div_q(x), x / Q, "{x}");
        }
        let mut s = 0x1234_5678u32;
        for _ in 0..100_000 {
            s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            assert_eq!(reduce(s), s % Q);
            assert_eq!(div_q(s), s / Q);
        }
        assert_eq!(ZETAS[0], 1);
        assert_eq!(ZETAS[1], 1729);
        assert_eq!(GAMMAS[0], 17);
        // ζ is a primitive 256th root of unity: ζ¹²⁸ = −1.
        assert_eq!(pow_mod(17, 128), Q - 1);
        // Compress / Decompress against the definition with exact rationals.
        for x in 0..Q as u16 {
            let p = [x; N];
            for (d, c) in [
                (1, compress::<1>(&p)[0]),
                (4, compress::<4>(&p)[0]),
                (10, compress::<10>(&p)[0]),
                (11, compress::<11>(&p)[0]),
            ] {
                let want = ((u32::from(x) << d) * 2 + Q) / (2 * Q) % (1 << d);
                assert_eq!(u32::from(c), want, "x={x} d={d}");
            }
        }
    }

    #[test]
    fn ntt_round_trip_and_product() {
        let mut f = [0u16; N];
        let mut g = [0u16; N];
        for i in 0..N {
            f[i] = ((i * 7 + 3) % Q as usize) as u16;
            g[i] = ((i * i + 11) % Q as usize) as u16;
        }
        // Schoolbook product in Z_q[X]/(X^256 + 1).
        let mut want = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let p = i64::from(f[i]) * i64::from(g[j]);
                if i + j < N {
                    want[i + j] += p;
                } else {
                    want[i + j - N] -= p;
                }
            }
        }
        let (mut fh, mut gh) = (f, g);
        ntt(&mut fh);
        ntt(&mut gh);
        let mut back = fh;
        ntt_inv(&mut back);
        assert_eq!(back, f);
        let mut h = [0u16; N];
        mul_acc(&mut h, &fh, &gh);
        ntt_inv(&mut h);
        for i in 0..N {
            assert_eq!(i64::from(h[i]), want[i].rem_euclid(i64::from(Q)), "{i}");
        }
    }

    #[test]
    fn encode_decode() {
        let mut f = [0u16; N];
        for (i, c) in f.iter_mut().enumerate() {
            *c = (i * 13 % 1024) as u16;
        }
        let mut b = [0u8; 320];
        encode::<10>(&f, &mut b);
        assert_eq!(decode::<10>(&b), f);
        let mut b = [0u8; 384];
        let g = f.map(|c| c * 3);
        encode::<12>(&g, &mut b);
        assert_eq!(decode::<12>(&b), g);
    }

    #[test]
    fn round_trip_and_implicit_rejection() {
        let dk = DecapsulationKey::generate().unwrap();
        let ek = EncapsulationKey::from_bytes(dk.encapsulation_key().as_bytes()).unwrap();
        assert_eq!(&ek, dk.encapsulation_key());
        let (ct, k) = ek.encapsulate().unwrap();
        assert_eq!(dk.decapsulate(&ct).unwrap(), k);
        // A flipped bit: a different, deterministic secret (J(z ‖ c)).
        let mut bad = ct;
        bad[100] ^= 1;
        let kb = dk.decapsulate(&bad).unwrap();
        assert_ne!(kb, k);
        let mut j = Shake256::new();
        j.update(&dk.z);
        j.update(&bad);
        let mut want = [0u8; 32];
        j.squeeze(&mut want);
        assert_eq!(kb, want);
        assert_eq!(dk.decapsulate(&ct[1..]), Err(Error::InvalidLength));
        assert_eq!(dk.decapsulate(&[]), Err(Error::InvalidLength));
        // Expanded encoding round trip.
        let bytes = dk.to_bytes();
        let dk2 = DecapsulationKey::from_bytes(&bytes).unwrap();
        assert_eq!(dk2.decapsulate(&ct).unwrap(), k);
        assert_eq!(dk2.to_bytes(), bytes);
        let mut wrong_hash = bytes.clone();
        wrong_hash[K * POLY_BYTES + ENCAPSULATION_KEY_LEN] ^= 1;
        assert_eq!(
            DecapsulationKey::from_bytes(&wrong_hash).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(
            DecapsulationKey::from_bytes(&bytes[1..]).err(),
            Some(Error::InvalidLength)
        );
    }

    #[test]
    fn modulus_check() {
        let dk = DecapsulationKey::from_seed(&[7; SEED_LEN]);
        let mut b = *dk.encapsulation_key().as_bytes();
        assert!(EncapsulationKey::from_bytes(&b).is_ok());
        // First coefficient = 0xfff ≥ q.
        b[0] = 0xff;
        b[1] |= 0x0f;
        assert_eq!(
            EncapsulationKey::from_bytes(&b).err(),
            Some(Error::InvalidKey)
        );
        // Exactly q (0xd01) is refused, q − 1 accepted.
        b[0] = 0x01;
        b[1] = (b[1] & 0xf0) | 0x0d;
        assert_eq!(
            EncapsulationKey::from_bytes(&b).err(),
            Some(Error::InvalidKey)
        );
        b[0] = 0x00;
        assert!(EncapsulationKey::from_bytes(&b).is_ok());
        assert_eq!(
            EncapsulationKey::from_bytes(&b[1..]).err(),
            Some(Error::InvalidLength)
        );
    }

    #[test]
    fn deterministic() {
        let a = DecapsulationKey::from_seed(&[1; SEED_LEN]);
        let b = DecapsulationKey::from_seed(&[1; SEED_LEN]);
        assert_eq!(a.to_bytes(), b.to_bytes());
        let (c1, k1) = a.encapsulation_key().encapsulate_with(&[2; 32]);
        let (c2, k2) = b.encapsulation_key().encapsulate_with(&[2; 32]);
        assert_eq!((c1, k1), (c2, k2));
        assert_eq!(a.decapsulate(&c1).unwrap(), k1);
    }
}
