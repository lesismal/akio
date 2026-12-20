//! RSA signatures: PKCS#1 v1.5 and PSS (RFC 8017) with SHA-256/384/512 (and SHA-1 for legacy
//! verification), and encryption with OAEP (RFC 8017 §7.1, MGF1 over the OAEP hash, SHA-1 as
//! MySQL's `caching_sha2_password` uses it), moduli of 2048 to 8192 bits.
//!
//! Private-key operations use the CRT with constant-time Montgomery exponentiation (fixed
//! 5-bit windows over the full exponent length), base blinding (a random `r`, `rᵉ` and `r⁻¹`
//! kept per key and squared after each use), and check the result against the public key
//! before releasing it (fault attacks). Verification is variable time (public data) and
//! compares the full encoded message, so BER variations of the DigestInfo never verify.
//! OAEP decryption checks the padding in constant time and fails the same way whichever check
//! fails (Manger's attack).
//!
//! Key generation is not provided; load keys with [`PrivateKey::from_pkcs1_der`] or through
//! [`pkey`](crate::pkey).

use std::sync::Mutex;

use crate::Error;
use crate::bignum::{self, Mont};
use crate::ct;
use crate::hash::{Hash, Sha1, Sha224, Sha256, Sha384, Sha512};

/// The smallest accepted modulus in bits.
pub const MIN_BITS: usize = 2048;
/// The largest accepted modulus in bits.
pub const MAX_BITS: usize = 8192;

/// The hash function of an RSA signature or of OAEP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-1: legacy, for verifying old signatures and for OAEP (not offered for signing).
    Sha1,
    /// SHA-224 (DSA signatures; not offered for RSA signing).
    Sha224,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlg {
    /// The digest length in bytes.
    #[must_use]
    pub fn output_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha224 => 28,
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    /// The digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.digest_parts(&[data])
    }

    fn digest_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<H: Hash>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = H::default();
            for p in parts {
                h.update(p);
            }
            h.finalize().as_ref().to_vec()
        }
        match self {
            HashAlg::Sha1 => run::<Sha1>(parts),
            HashAlg::Sha224 => run::<Sha224>(parts),
            HashAlg::Sha256 => run::<Sha256>(parts),
            HashAlg::Sha384 => run::<Sha384>(parts),
            HashAlg::Sha512 => run::<Sha512>(parts),
        }
    }

    /// The DER `DigestInfo` prefix of PKCS#1 v1.5 (RFC 8017 §9.2 note 1).
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            HashAlg::Sha1 => &[
                0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04,
                0x14,
            ],
            HashAlg::Sha224 => &[
                0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x04, 0x05, 0x00, 0x04, 0x1c,
            ],
            HashAlg::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            HashAlg::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            HashAlg::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    /// MGF1 (RFC 8017 B.2.1) of `seed`, XORed into `out`.
    fn mgf1_xor(self, seed: &[u8], out: &mut [u8]) {
        for (counter, chunk) in (0u32..).zip(out.chunks_mut(self.output_len())) {
            let m = self.digest_parts(&[seed, &counter.to_be_bytes()]);
            for (o, x) in chunk.iter_mut().zip(m) {
                *o ^= x;
            }
        }
    }
}

/// An RSA public key `(n, e)`.
#[derive(Clone)]
pub struct PublicKey {
    n: Mont,
    /// The modulus length in bytes.
    len: usize,
    bits: usize,
    e: u64,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("rsa::PublicKey")
            .field("bits", &self.bits)
            .field("e", &self.e)
            .finish_non_exhaustive()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, o: &Self) -> bool {
        self.n.m == o.n.m && self.e == o.e
    }
}
impl Eq for PublicKey {}

impl PublicKey {
    /// From the big-endian modulus and exponent. The modulus must have 2048 to 8192 bits and
    /// be odd; the exponent odd, at least 3 and below 2³³ (as ring and BoringSSL require).
    pub fn from_components(n: &[u8], e: &[u8]) -> Result<PublicKey, Error> {
        let k = n.len().div_ceil(8).max(1);
        let nl = bignum::from_be(n, k).ok_or(Error::InvalidKey)?;
        let bits = bignum::bit_len_vartime(&nl);
        if !(MIN_BITS..=MAX_BITS).contains(&bits) {
            return Err(Error::InvalidKey);
        }
        let nl = bignum::resize(&nl, bits.div_ceil(64));
        let el = bignum::from_be(e, 1).ok_or(Error::InvalidKey)?;
        let e = el[0];
        if e < 3 || e & 1 == 0 || e >= 1 << 33 {
            return Err(Error::InvalidKey);
        }
        let n = Mont::new_public(&nl).ok_or(Error::InvalidKey)?;
        Ok(PublicKey {
            n,
            len: bits.div_ceil(8),
            bits,
            e,
        })
    }

    /// From the PKCS#1 `RSAPublicKey` DER (`SEQUENCE { n, e }`).
    pub fn from_pkcs1_der(der: &[u8]) -> Result<PublicKey, Error> {
        let mut r = crate::der::Reader::new(der);
        let mut s = r.sequence()?;
        let n = s.read_uint()?;
        let e = s.read_uint()?;
        s.finish()?;
        r.finish()?;
        Self::from_components(n, e)
    }

    /// From a DER `SubjectPublicKeyInfo` of an `rsaEncryption` key (a key restricted to
    /// RSASSA-PSS is refused: [`Error::Unsupported`]).
    pub fn from_spki_der(der: &[u8]) -> Result<PublicKey, Error> {
        match crate::pkey::PublicKey::from_spki_der(der)? {
            crate::pkey::PublicKey::Rsa(k) => Ok(k),
            _ => Err(Error::Unsupported),
        }
    }

    /// From the first PEM block of `text` that holds an RSA public key: `PUBLIC KEY` (SPKI, as
    /// [`from_spki_der`](Self::from_spki_der)) or `RSA PUBLIC KEY` (PKCS#1). [`Error::Encoding`]
    /// if there is none.
    pub fn from_pem(text: &[u8]) -> Result<PublicKey, Error> {
        for (label, der) in crate::pem::decode(text)? {
            match label.as_str() {
                "PUBLIC KEY" => return Self::from_spki_der(&der),
                "RSA PUBLIC KEY" => return Self::from_pkcs1_der(&der),
                _ => {}
            }
        }
        Err(Error::Encoding)
    }

    /// The PKCS#1 `RSAPublicKey` DER.
    #[must_use]
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        let mut w = crate::der::Writer::new();
        w.sequence(|w| {
            w.uint(&self.modulus());
            w.small_uint(self.e);
        });
        w.into_vec()
    }

    /// The modulus, big-endian, without leading zeros.
    #[must_use]
    pub fn modulus(&self) -> Vec<u8> {
        bignum::to_be(&self.n.m, self.len)
    }

    /// The public exponent.
    #[must_use]
    pub fn exponent(&self) -> u64 {
        self.e
    }

    /// The modulus size in bits.
    #[must_use]
    pub fn bits(&self) -> usize {
        self.bits
    }

    /// The signature length in bytes (the modulus length).
    #[must_use]
    pub fn signature_len(&self) -> usize {
        self.len
    }

    /// `s^e mod n` as `len` bytes; fails unless `s` has exactly the modulus length and is
    /// below `n`.
    fn public_op(&self, sig: &[u8]) -> Result<Vec<u8>, Error> {
        if sig.len() != self.len {
            return Err(Error::Verification);
        }
        let k = self.n.limbs();
        let s = bignum::from_be(sig, k).ok_or(Error::Verification)?;
        if !bignum::lt_vartime(&s, &self.n.m) {
            return Err(Error::Verification);
        }
        Ok(bignum::to_be(&self.n.pow_public(&s, self.e), self.len))
    }

    /// The longest message [`encrypt_oaep`](Self::encrypt_oaep) takes with `hash`: the modulus
    /// length less twice the digest length less 2 (214 bytes for a 2048-bit key and SHA-1).
    #[must_use]
    pub fn max_oaep_len(&self, hash: HashAlg) -> usize {
        self.len.saturating_sub(2 * hash.output_len() + 2)
    }

    /// RSAES-OAEP encryption of `msg` (RFC 8017 §7.1.1) with `hash` for the label's digest and
    /// for MGF1, a random seed and the optional `label` (most uses pass `b""`); as Go's
    /// `rsa.EncryptOAEP` and OpenSSL's `RSA_PKCS1_OAEP_PADDING` (with SHA-1). The ciphertext
    /// has the modulus length. [`Error::InvalidLength`] if `msg` is longer than
    /// [`max_oaep_len`](Self::max_oaep_len), [`Error::Random`] if no randomness could be had.
    pub fn encrypt_oaep(&self, hash: HashAlg, msg: &[u8], label: &[u8]) -> Result<Vec<u8>, Error> {
        let mut seed = vec![0u8; hash.output_len()];
        crate::rand::fill_random(&mut seed).map_err(|_| Error::Random)?;
        self.encrypt_oaep_seeded(hash, msg, label, &seed)
    }

    /// [`encrypt_oaep`](Self::encrypt_oaep) with the seed given (tests compare it with Go's).
    fn encrypt_oaep_seeded(
        &self,
        hash: HashAlg,
        msg: &[u8],
        label: &[u8],
        seed_in: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let h_len = hash.output_len();
        if self.len < 2 * h_len + 2 || msg.len() > self.max_oaep_len(hash) {
            return Err(Error::InvalidLength);
        }
        // EM = 0x00 || maskedSeed || maskedDB, DB = lHash || PS || 0x01 || M.
        let mut em = vec![0u8; self.len];
        let (seed, db) = em[1..].split_at_mut(h_len);
        seed.copy_from_slice(seed_in);
        db[..h_len].copy_from_slice(&hash.digest(label));
        let m_at = db.len() - msg.len();
        db[m_at - 1] = 1;
        db[m_at..].copy_from_slice(msg);
        hash.mgf1_xor(seed, db);
        hash.mgf1_xor(db, seed);
        // EM starts with 0x00, so it is below n: `m^e mod n` needs no range check. The base is
        // secret; `pow_public` varies in time with `n` and `e` only.
        let m = bignum::from_be(&em, self.n.limbs()).ok_or(Error::InvalidLength)?;
        Ok(bignum::to_be(&self.n.pow_public(&m, self.e), self.len))
    }

    /// Verifies a PKCS#1 v1.5 signature (RSASSA-PKCS1-v1_5) on `msg`.
    pub fn verify_pkcs1v15(&self, hash: HashAlg, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.verify_pkcs1v15_prehash(hash, &hash.digest(msg), sig)
    }

    /// Verifies a PKCS#1 v1.5 signature on a precomputed digest.
    pub fn verify_pkcs1v15_prehash(
        &self,
        hash: HashAlg,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<(), Error> {
        let em = self.public_op(sig)?;
        let want = pkcs1v15_encode(hash, digest, self.len)?;
        if crate::ct_eq(&em, &want) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    /// Verifies an RSASSA-PSS signature on `msg` with MGF1 over the same hash and a salt of
    /// `salt_len` bytes (TLS 1.3 and X.509 use the hash length).
    pub fn verify_pss(
        &self,
        hash: HashAlg,
        msg: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        self.verify_pss_prehash(hash, &hash.digest(msg), sig, salt_len)
    }

    /// Verifies an RSASSA-PSS signature on a precomputed digest (RFC 8017 §9.1.2).
    pub fn verify_pss_prehash(
        &self,
        hash: HashAlg,
        m_hash: &[u8],
        sig: &[u8],
        salt_len: usize,
    ) -> Result<(), Error> {
        let em_full = self.public_op(sig)?;
        let em_bits = self.bits - 1;
        let em_len = em_bits.div_ceil(8);
        // When emBits is a multiple of 8, the leading byte of the k-byte result must be 0.
        let em = if em_len < em_full.len() {
            if em_full[0] != 0 {
                return Err(Error::Verification);
            }
            &em_full[1..]
        } else {
            &em_full[..]
        };
        let h_len = hash.output_len();
        let Some(min_len) = h_len.checked_add(salt_len).and_then(|n| n.checked_add(2)) else {
            return Err(Error::Verification);
        };
        if m_hash.len() != h_len || em_len < min_len || em[em_len - 1] != 0xbc {
            return Err(Error::Verification);
        }
        let (masked_db, rest) = em.split_at(em_len - h_len - 1);
        let h = &rest[..h_len];
        let top_bits = 8 * em_len - em_bits;
        if top_bits > 0 && masked_db[0] >> (8 - top_bits) != 0 {
            return Err(Error::Verification);
        }
        let mut db = masked_db.to_vec();
        hash.mgf1_xor(h, &mut db);
        if top_bits > 0 {
            db[0] &= 0xff >> top_bits;
        }
        let ps_len = em_len - h_len - salt_len - 2; // `min_len <= em_len` was checked above.
        if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 1 {
            return Err(Error::Verification);
        }
        let salt = &db[ps_len + 1..];
        let h2 = hash.digest_parts(&[&[0u8; 8], m_hash, salt]);
        if crate::ct_eq(h, &h2) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

/// `00 01 FF.. 00 DigestInfo` of length `k`.
fn pkcs1v15_encode(hash: HashAlg, digest: &[u8], k: usize) -> Result<Vec<u8>, Error> {
    let prefix = hash.digest_info_prefix();
    if digest.len() != hash.output_len() {
        return Err(Error::InvalidLength);
    }
    let t_len = prefix.len() + digest.len();
    if k < t_len + 11 {
        return Err(Error::InvalidLength);
    }
    let mut em = vec![0xffu8; k];
    em[0] = 0;
    em[1] = 1;
    em[k - t_len - 1] = 0;
    em[k - t_len..k - digest.len()].copy_from_slice(prefix);
    em[k - digest.len()..].copy_from_slice(digest);
    Ok(em)
}

/// The blinding pair `(rᵉ, r⁻¹)` mod n, both in Montgomery form.
#[derive(Clone)]
struct Blinding {
    r_e: Vec<u64>,
    r_inv: Vec<u64>,
}

/// An RSA private key with its CRT parameters.
pub struct PrivateKey {
    public: PublicKey,
    d: Vec<u64>,
    p: Mont,
    q: Mont,
    dp: Vec<u64>,
    dq: Vec<u64>,
    /// `q⁻¹ mod p`, Montgomery form mod p.
    qinv: Vec<u64>,
    blinding: Mutex<Option<Blinding>>,
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        PrivateKey {
            public: self.public.clone(),
            d: self.d.clone(),
            p: self.p.clone(),
            q: self.q.clone(),
            dp: self.dp.clone(),
            dq: self.dq.clone(),
            qinv: self.qinv.clone(),
            blinding: Mutex::new(None),
        }
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("rsa::PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// From the PKCS#1 `RSAPrivateKey` DER (two-prime, version 0).
    pub fn from_pkcs1_der(der: &[u8]) -> Result<PrivateKey, Error> {
        let mut r = crate::der::Reader::new(der);
        let mut s = r.sequence()?;
        if s.read_small_uint()? != 0 {
            return Err(Error::Unsupported); // multi-prime
        }
        let n = s.read_uint()?;
        let e = s.read_uint()?;
        let d = s.read_uint()?;
        let p = s.read_uint()?;
        let q = s.read_uint()?;
        let dp = s.read_uint()?;
        let dq = s.read_uint()?;
        let qi = s.read_uint()?;
        s.finish()?;
        r.finish()?;
        Self::from_components(n, e, d, p, q, dp, dq, qi)
    }

    /// From the big-endian components. Checks `n = p·q`, the sizes, `dp, dq` below `p - 1`,
    /// `q - 1`, `qinv < p` and `qinv·q ≡ 1 (mod p)`, and that a test signature verifies.
    #[allow(clippy::too_many_arguments, clippy::many_single_char_names)]
    pub fn from_components(
        n: &[u8],
        e: &[u8],
        d: &[u8],
        p: &[u8],
        q: &[u8],
        dp: &[u8],
        dq: &[u8],
        qinv: &[u8],
    ) -> Result<PrivateKey, Error> {
        let public = PublicKey::from_components(n, e)?;
        let k = public.n.limbs();
        // Neither factor can be larger than the modulus. Reject before allocating limbs or
        // multiplying an attacker-sized p/q.
        if p.len() > public.len || q.len() > public.len {
            return Err(Error::InvalidKey);
        }
        let kp = p.len().div_ceil(8).max(1);
        let kq = q.len().div_ceil(8).max(1);
        let pl = bignum::from_be(p, kp).ok_or(Error::InvalidKey)?;
        let ql = bignum::from_be(q, kq).ok_or(Error::InvalidKey)?;
        // Trim leading zero limbs (the limb counts of p and q are public).
        let pl = bignum::resize(&pl, bignum::bit_len_vartime(&pl).div_ceil(64).max(1));
        let ql = bignum::resize(&ql, bignum::bit_len_vartime(&ql).div_ceil(64).max(1));
        let (kp, kq) = (pl.len(), ql.len());
        if kp + kq < k {
            return Err(Error::InvalidKey);
        }
        // n = p·q.
        let pq = bignum::mul_plain(&pl, &ql);
        if pq[k..].iter().any(|&x| x != 0) || pq[..k] != public.n.m[..] {
            return Err(Error::InvalidKey);
        }
        let pm = Mont::new(&pl).ok_or(Error::InvalidKey)?;
        let qm = Mont::new(&ql).ok_or(Error::InvalidKey)?;
        let dpl = bignum::from_be(dp, kp).ok_or(Error::InvalidKey)?;
        let dql = bignum::from_be(dq, kq).ok_or(Error::InvalidKey)?;
        let qil = bignum::from_be(qinv, kp).ok_or(Error::InvalidKey)?;
        if !bignum::lt_vartime(&dpl, &pl)
            || !bignum::lt_vartime(&dql, &ql)
            || !bignum::lt_vartime(&qil, &pl)
        {
            return Err(Error::InvalidKey);
        }
        let qinv = pm.to_mont(&qil);
        // qinv·q ≡ 1 (mod p): mul(qinv·R, q) = qinv·q (normal form).
        let one = pm.mul(&qinv, &pm.reduce_any(&ql));
        let mut want = vec![0u64; kp];
        want[0] = 1;
        if one != want {
            return Err(Error::InvalidKey);
        }
        let dl = bignum::from_be(d, k).ok_or(Error::InvalidKey)?;
        let key = PrivateKey {
            public,
            d: dl,
            p: pm,
            q: qm,
            dp: dpl,
            dq: dql,
            qinv,
            blinding: Mutex::new(None),
        };
        // A consistency check of e, dp, dq: sign a fixed message and verify it.
        let probe = key.sign_pkcs1v15(HashAlg::Sha256, b"akio-crypto rsa key check")?;
        key.public
            .verify_pkcs1v15(HashAlg::Sha256, b"akio-crypto rsa key check", &probe)
            .map_err(|_| Error::InvalidKey)?;
        Ok(key)
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The PKCS#1 `RSAPrivateKey` DER.
    #[must_use]
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        let (lp, lq) = (self.p.limbs() * 8, self.q.limbs() * 8);
        let qinv = self.p.out_of_mont(&self.qinv);
        let mut w = crate::der::Writer::new();
        w.sequence(|w| {
            w.small_uint(0);
            w.uint(&self.public.modulus());
            w.small_uint(self.public.e);
            w.uint(&bignum::to_be(&self.d, self.public.len));
            w.uint(&bignum::to_be(&self.p.m, lp));
            w.uint(&bignum::to_be(&self.q.m, lq));
            w.uint(&bignum::to_be(&self.dp, lp));
            w.uint(&bignum::to_be(&self.dq, lq));
            w.uint(&bignum::to_be(&qinv, lp));
        });
        w.into_vec()
    }

    /// A fresh blinding pair: random `r`, `rᵉ` and `r⁻¹ = CRT(r^(p-2) mod p, r^(q-2) mod q)`
    /// (inversion by Fermat in each prime field: constant time).
    fn new_blinding(&self) -> Result<Blinding, Error> {
        let n = &self.public.n;
        let k = n.limbs();
        for _ in 0..64 {
            let mut bytes = vec![0u8; 8 * k];
            crate::rand::fill_random(&mut bytes).map_err(|_| Error::Random)?;
            let r = n.reduce(&bignum::from_be(&bytes, k).ok_or(Error::Random)?);
            let inv_mod = |m: &Mont| {
                let mut e = m.m.clone();
                let mut two = vec![0u64; e.len()];
                two[0] = 2;
                ct::sub_limbs(&mut e, &m.m, &two);
                let rm = m.to_mont(&m.reduce_any(&r));
                m.out_of_mont(&m.pow(&rm, &e))
            };
            let r_inv = self.crt_combine(&inv_mod(&self.p), &inv_mod(&self.q));
            let r_m = n.to_mont(&r);
            let r_inv_m = n.to_mont(&r_inv);
            let check = n.out_of_mont(&n.mul(&r_m, &r_inv_m));
            let mut one = vec![0u64; k];
            one[0] = 1;
            if check != one {
                continue; // r shares a factor with n (negligible) or r = 0
            }
            let r_e = n.pow_vartime(&r_m, &[self.public.e]);
            return Ok(Blinding {
                r_e,
                r_inv: r_inv_m,
            });
        }
        Err(Error::InvalidKey)
    }

    /// `m2 + q·(qinv·(m1 - m2) mod p)` for `m1` mod p and `m2` mod q (normal form).
    fn crt_combine(&self, m1: &[u64], m2: &[u64]) -> Vec<u64> {
        let k = self.public.n.limbs();
        let m2p = self.p.reduce_any(m2);
        let diff = self.p.sub(m1, &m2p);
        let h = self.p.mul(&self.qinv, &diff);
        let mut m = bignum::mul_plain(&h, &self.q.m);
        let mut carry = 0u64;
        for (i, limb) in m.iter_mut().enumerate() {
            let add = if i < m2.len() { m2[i] } else { 0 };
            let (s, c1) = limb.overflowing_add(add);
            let (s, c2) = s.overflowing_add(carry);
            *limb = s;
            carry = u64::from(c1 | c2);
        }
        bignum::resize(&m, k)
    }

    /// The raw private operation `c^d mod n` with blinding and a check of the result.
    fn private_op(&self, c: &[u8]) -> Result<Vec<u8>, Error> {
        let n = &self.public.n;
        let k = n.limbs();
        let cl = bignum::from_be(c, k).ok_or(Error::InvalidLength)?;
        let bl = {
            let mut g = self.blinding.lock().unwrap_or_else(|e| e.into_inner());
            let b = match g.take() {
                Some(b) => b,
                None => self.new_blinding()?,
            };
            let mut next = b.clone();
            n.sqr_into(&mut next.r_e, &b.r_e);
            n.sqr_into(&mut next.r_inv, &b.r_inv);
            *g = Some(next);
            b
        };
        // c·rᵉ in normal form: a Montgomery product with rᵉ·R.
        let cb = n.mul(&cl, &bl.r_e);
        let to_half = |h: &Mont| {
            if cb.len() <= 2 * h.limbs() {
                h.to_mont_wide(&cb)
            } else {
                h.to_mont(&h.reduce_any(&cb))
            }
        };
        let (m1, m2) = Mont::pow2(
            &self.p,
            &to_half(&self.p),
            &self.dp,
            &self.q,
            &to_half(&self.q),
            &self.dq,
        );
        let (m1, m2) = (self.p.out_of_mont(&m1), self.q.out_of_mont(&m2));
        let mb = self.crt_combine(&m1, &m2);
        // m·r⁻¹ in normal form, likewise.
        let m = n.mul(&mb, &bl.r_inv);
        // Fault check: mᵉ = c.
        let back = n.pow_public(&m, self.public.e);
        if back != cl {
            return Err(Error::Verification);
        }
        Ok(bignum::to_be(&m, self.public.len))
    }

    /// RSAES-OAEP decryption (RFC 8017 §7.1.2) of `ciphertext` made by
    /// [`PublicKey::encrypt_oaep`] with the same `hash` and `label`. Every failure (a
    /// ciphertext of the wrong length or not below the modulus, a wrong label, damaged padding)
    /// is [`Error::Verification`]; the padding is checked in constant time, so which check failed
    /// does not show.
    pub fn decrypt_oaep(
        &self,
        hash: HashAlg,
        ciphertext: &[u8],
        label: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let pubk = &self.public;
        let h_len = hash.output_len();
        if ciphertext.len() != pubk.len || pubk.len < 2 * h_len + 2 {
            return Err(Error::Verification);
        }
        // The range check is on the public ciphertext.
        let c = bignum::from_be(ciphertext, pubk.n.limbs()).ok_or(Error::Verification)?;
        if !bignum::lt_vartime(&c, &pubk.n.m) {
            return Err(Error::Verification);
        }
        let mut em = self.private_op(ciphertext)?;
        let (y, rest) = em.split_at_mut(1);
        let (seed, db) = rest.split_at_mut(h_len);
        hash.mgf1_xor(db, seed);
        hash.mgf1_xor(seed, db);
        let mut good = ct::is_zero(u64::from(y[0]));
        good &= ct::mask(u64::from(crate::ct_eq(&db[..h_len], &hash.digest(label))));
        // After lHash: zeros, then 0x01, then the message. `looking` is all ones until the 0x01.
        let mut looking = u64::MAX;
        let mut at = 0u64;
        for (i, &b) in (0u64..).zip(&db[h_len..]) {
            let one = ct::eq(u64::from(b), 1);
            let zero = ct::is_zero(u64::from(b));
            at = ct::select(looking & one, i, at);
            good &= !(looking & !one & !zero);
            looking &= !one;
        }
        good &= !looking;
        if good == 0 {
            return Err(Error::Verification);
        }
        let start = h_len + 1 + usize::try_from(at).map_err(|_| Error::Verification)?;
        Ok(db[start..].to_vec())
    }

    /// A PKCS#1 v1.5 signature of `msg`.
    pub fn sign_pkcs1v15(&self, hash: HashAlg, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_pkcs1v15_prehash(hash, &hash.digest(msg))
    }

    /// A PKCS#1 v1.5 signature of a precomputed digest.
    pub fn sign_pkcs1v15_prehash(&self, hash: HashAlg, digest: &[u8]) -> Result<Vec<u8>, Error> {
        let em = pkcs1v15_encode(hash, digest, self.public.len)?;
        self.private_op(&em)
    }

    /// An RSASSA-PSS signature of `msg` with MGF1 over the same hash and a random salt as
    /// long as the digest.
    pub fn sign_pss(&self, hash: HashAlg, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_pss_prehash(hash, &hash.digest(msg))
    }

    /// An RSASSA-PSS signature of a precomputed digest (RFC 8017 §9.1.1).
    pub fn sign_pss_prehash(&self, hash: HashAlg, m_hash: &[u8]) -> Result<Vec<u8>, Error> {
        let h_len = hash.output_len();
        if m_hash.len() != h_len {
            return Err(Error::InvalidLength);
        }
        let em_bits = self.public.bits - 1;
        let em_len = em_bits.div_ceil(8);
        let s_len = h_len;
        if em_len < h_len + s_len + 2 {
            return Err(Error::InvalidLength);
        }
        let mut salt = vec![0u8; s_len];
        crate::rand::fill_random(&mut salt).map_err(|_| Error::Random)?;
        let h = hash.digest_parts(&[&[0u8; 8], m_hash, &salt]);
        let db_len = em_len - h_len - 1;
        let mut db = vec![0u8; db_len];
        db[db_len - s_len - 1] = 1;
        db[db_len - s_len..].copy_from_slice(&salt);
        hash.mgf1_xor(&h, &mut db);
        let top_bits = 8 * em_len - em_bits;
        db[0] &= 0xff >> top_bits;
        let mut em = Vec::with_capacity(self.public.len);
        if em_len < self.public.len {
            em.push(0);
        }
        em.extend_from_slice(&db);
        em.extend_from_slice(&h);
        em.push(0xbc);
        self.private_op(&em)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pkey;

    fn data(name: &str) -> String {
        let p = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn key(file: &str) -> PrivateKey {
        let der = &crate::pem::decode_label(data(file).as_bytes(), "PRIVATE KEY").unwrap()[0];
        match pkey::PrivateKey::from_pkcs8_der(der).unwrap() {
            pkey::PrivateKey::Rsa(k) => *k,
            _ => unreachable!(),
        }
    }

    /// Go's `rsa.EncryptOAEP` given the same seed makes the same ciphertext
    /// (`tests/data/go_rsa_oaep.txt`), and it decrypts back.
    #[test]
    fn oaep_matches_go() {
        let mut n = 0;
        for l in data("go_rsa_oaep.txt")
            .lines()
            .filter(|l| l.starts_with("oaep "))
        {
            let f: Vec<&str> = l.split(' ').collect();
            let k = key(f[1]);
            let h = match f[2] {
                "sha1" => HashAlg::Sha1,
                "sha256" => HashAlg::Sha256,
                "sha384" => HashAlg::Sha384,
                "sha512" => HashAlg::Sha512,
                x => panic!("{x}"),
            };
            let (seed, label, msg, ct) = (unhex(f[3]), unhex(f[4]), unhex(f[5]), unhex(f[6]));
            let pubk = k.public_key();
            assert_eq!(
                pubk.encrypt_oaep_seeded(h, &msg, &label, &seed).unwrap(),
                ct,
                "{l}"
            );
            assert_eq!(k.decrypt_oaep(h, &ct, &label).unwrap(), msg, "{l}");
            if msg.len() == pubk.max_oaep_len(h) {
                let long = [msg.as_slice(), &[0]].concat();
                assert_eq!(
                    pubk.encrypt_oaep(h, &long, &label),
                    Err(Error::InvalidLength)
                );
            }
            n += 1;
        }
        assert_eq!(n, 48);
    }

    #[test]
    fn oaep_failures() {
        let k = key("rsa2048_test_key.pem");
        let pubk = k.public_key();
        assert_eq!(pubk.max_oaep_len(HashAlg::Sha1), 214);
        assert_eq!(pubk.max_oaep_len(HashAlg::Sha256), 190);
        let ct = pubk.encrypt_oaep(HashAlg::Sha1, b"secret", b"").unwrap();
        assert_eq!(ct.len(), 256);
        assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &ct, b"").unwrap(), b"secret");
        let fail = Err(Error::Verification);
        assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &ct, b"x"), fail);
        assert_eq!(k.decrypt_oaep(HashAlg::Sha256, &ct, b""), fail);
        assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &ct[1..], b""), fail);
        let mut bad = ct;
        bad[100] ^= 1;
        assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &bad, b""), fail);
        // The modulus itself: not below n.
        assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &pubk.modulus(), b""), fail);
        // An empty message, and the longest.
        for m in [&[][..], &[7u8; 214][..]] {
            let ct = pubk.encrypt_oaep(HashAlg::Sha1, m, b"l").unwrap();
            assert_eq!(k.decrypt_oaep(HashAlg::Sha1, &ct, b"l").unwrap(), m);
        }
    }

    #[test]
    fn pss_salt_len_out_of_range_is_rejected() {
        let k = key("rsa2048_test_key.pem");
        let pubk = k.public_key();
        let msg = b"pss salt length";
        let sig = k.sign_pss(HashAlg::Sha256, msg).unwrap();
        let h_len = HashAlg::Sha256.output_len();
        assert_eq!(pubk.verify_pss(HashAlg::Sha256, msg, &sig, h_len), Ok(()));
        for salt_len in [usize::MAX, usize::MAX - 33, usize::MAX - 31, 256, 100_000] {
            assert_eq!(
                pubk.verify_pss(HashAlg::Sha256, msg, &sig, salt_len),
                Err(Error::Verification),
                "salt_len {salt_len}"
            );
        }
    }

    #[test]
    fn public_key_from_pem() {
        let k = key("rsa3072_test_key.pem");
        let pubk = k.public_key();
        let spki = pkey::PublicKey::Rsa(pubk.clone()).to_spki_der();
        assert_eq!(PublicKey::from_spki_der(&spki).unwrap(), *pubk);
        // As MySQL sends it, after other text.
        let text = format!("note\n{}", crate::pem::encode("PUBLIC KEY", &spki));
        assert_eq!(PublicKey::from_pem(text.as_bytes()).unwrap(), *pubk);
        let pkcs1 = crate::pem::encode("RSA PUBLIC KEY", &pubk.to_pkcs1_der());
        assert_eq!(PublicKey::from_pem(pkcs1.as_bytes()).unwrap(), *pubk);
        assert_eq!(
            PublicKey::from_pem(crate::pem::encode("CERTIFICATE", &spki).as_bytes()),
            Err(Error::Encoding)
        );
        // A key restricted to PSS, and another type, are not RSA encryption keys.
        let pss = &crate::pem::decode_label(data("rsa_pss_test_key.pem").as_bytes(), "PRIVATE KEY")
            .unwrap()[0];
        let pss = pkey::PrivateKey::from_pkcs8_der(pss).unwrap().public_key();
        assert!(matches!(pss, pkey::PublicKey::RsaPss(..)));
        assert_eq!(
            PublicKey::from_spki_der(&pss.to_spki_der()),
            Err(Error::Unsupported)
        );
        let ed = pkey::PublicKey::Ed25519(
            crate::ed25519::SigningKey::from_seed(&[1; 32]).verifying_key(),
        );
        assert_eq!(
            PublicKey::from_spki_der(&ed.to_spki_der()),
            Err(Error::Unsupported)
        );
    }
}
