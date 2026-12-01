//! SHA-384 and SHA-512 (FIPS 180-4, section 6.4 and 6.5).

use super::{Buffer, blocks, impl_hash, raw_hmac};

/// The round constants (FIPS 180-4, 4.2.3).
pub(super) const K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

const H512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const H384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

#[derive(Clone)]
struct Core {
    state: [u64; 8],
    buf: Buffer<128>,
}

impl Core {
    const fn new(h: [u64; 8]) -> Self {
        Core {
            state: h,
            buf: Buffer::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.buf.update(data, |d| compress_blocks(state, d));
    }

    fn finish(mut self, out: &mut [u8]) {
        let state = &mut self.state;
        self.buf.finish(16, true, |d| compress_blocks(state, d));
        for (o, s) in out.chunks_mut(8).zip(self.state) {
            o.copy_from_slice(&s.to_be_bytes()[..o.len()]);
        }
    }
}

/// SHA-512: 64-byte digests.
#[derive(Clone)]
pub struct Sha512(Core);

impl Sha512 {
    /// A fresh hasher.
    #[must_use]
    pub const fn new() -> Self {
        Sha512(Core::new(H512))
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finishes the hash and returns the digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.0.finish(&mut out);
        out
    }
}

impl_hash!(Sha512, 128, 64, raw);

raw_hmac!(
    Sha512,
    64,
    u64,
    8,
    128,
    16,
    |h| (&h.0.state, &h.0.buf),
    |s: &mut [u64; 8], b: &[u8; 128]| compress_blocks(s, b)
);

/// SHA-384: SHA-512 with other initial values, truncated to 48 bytes.
#[derive(Clone)]
pub struct Sha384(Core);

impl Sha384 {
    /// A fresh hasher.
    #[must_use]
    pub const fn new() -> Self {
        Sha384(Core::new(H384))
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Finishes the hash and returns the digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 48] {
        let mut out = [0u8; 48];
        self.0.finish(&mut out);
        out
    }
}

impl_hash!(Sha384, 128, 48, raw);

raw_hmac!(
    Sha384,
    48,
    u64,
    8,
    128,
    16,
    |h| (&h.0.state, &h.0.buf),
    |s: &mut [u64; 8], b: &[u8; 128]| compress_blocks(s, b)
);

/// Compresses whole 128-byte blocks: the vector-schedule kernel when the CPU has AVX2 and BMI2
/// (`hw::sha512`), else [`compress`].
#[inline]
fn compress_blocks(state: &mut [u64; 8], data: &[u8]) {
    if super::hw::sha512(state, data) {
        return;
    }
    blocks(data).for_each(|b| compress(state, b));
}

/// One round: `d` and `h` take the new values and the caller rotates the names (`h` becomes
/// the next round's `a`), so no variables are shuffled.
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {
        let t1 = $h
            .wrapping_add($e.rotate_right(14) ^ $e.rotate_right(18) ^ $e.rotate_right(41))
            .wrapping_add($g ^ ($e & ($f ^ $g)))
            .wrapping_add($k)
            .wrapping_add($w);
        $d = $d.wrapping_add(t1);
        $h = t1
            .wrapping_add($a.rotate_right(28) ^ $a.rotate_right(34) ^ $a.rotate_right(39))
            .wrapping_add(($a & $b) | ($c & ($a | $b)));
    };
}

/// The message schedule in a ring of sixteen words: `w[j]` becomes the word of round
/// `16 * pass + j` (FIPS 180-4, 6.4.2 step 1).
macro_rules! sched {
    ($w:ident, $j:literal) => {
        let w15 = $w[($j + 1) & 15];
        let w2 = $w[($j + 14) & 15];
        let s0 = w15.rotate_right(1) ^ w15.rotate_right(8) ^ (w15 >> 7);
        let s1 = w2.rotate_right(19) ^ w2.rotate_right(61) ^ (w2 >> 6);
        $w[$j] = $w[$j]
            .wrapping_add(s0)
            .wrapping_add($w[($j + 9) & 15])
            .wrapping_add(s1);
    };
}

/// The compression function, unrolled sixteen rounds at a time so that every schedule index is
/// a constant and the eight working variables stay in registers.
fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 16];
    for (w, b) in w.iter_mut().zip(block.chunks_exact(8)) {
        *w = u64::from_be_bytes(b.try_into().unwrap_or_else(|_| unreachable!()));
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    {
        let k = &K[..16];
        round!(a, b, c, d, e, f, g, h, k[0], w[0]);
        round!(h, a, b, c, d, e, f, g, k[1], w[1]);
        round!(g, h, a, b, c, d, e, f, k[2], w[2]);
        round!(f, g, h, a, b, c, d, e, k[3], w[3]);
        round!(e, f, g, h, a, b, c, d, k[4], w[4]);
        round!(d, e, f, g, h, a, b, c, k[5], w[5]);
        round!(c, d, e, f, g, h, a, b, k[6], w[6]);
        round!(b, c, d, e, f, g, h, a, k[7], w[7]);
        round!(a, b, c, d, e, f, g, h, k[8], w[8]);
        round!(h, a, b, c, d, e, f, g, k[9], w[9]);
        round!(g, h, a, b, c, d, e, f, k[10], w[10]);
        round!(f, g, h, a, b, c, d, e, k[11], w[11]);
        round!(e, f, g, h, a, b, c, d, k[12], w[12]);
        round!(d, e, f, g, h, a, b, c, k[13], w[13]);
        round!(c, d, e, f, g, h, a, b, k[14], w[14]);
        round!(b, c, d, e, f, g, h, a, k[15], w[15]);
    }
    for k in K[16..].chunks_exact(16) {
        sched!(w, 0);
        round!(a, b, c, d, e, f, g, h, k[0], w[0]);
        sched!(w, 1);
        round!(h, a, b, c, d, e, f, g, k[1], w[1]);
        sched!(w, 2);
        round!(g, h, a, b, c, d, e, f, k[2], w[2]);
        sched!(w, 3);
        round!(f, g, h, a, b, c, d, e, k[3], w[3]);
        sched!(w, 4);
        round!(e, f, g, h, a, b, c, d, k[4], w[4]);
        sched!(w, 5);
        round!(d, e, f, g, h, a, b, c, k[5], w[5]);
        sched!(w, 6);
        round!(c, d, e, f, g, h, a, b, k[6], w[6]);
        sched!(w, 7);
        round!(b, c, d, e, f, g, h, a, k[7], w[7]);
        sched!(w, 8);
        round!(a, b, c, d, e, f, g, h, k[8], w[8]);
        sched!(w, 9);
        round!(h, a, b, c, d, e, f, g, k[9], w[9]);
        sched!(w, 10);
        round!(g, h, a, b, c, d, e, f, k[10], w[10]);
        sched!(w, 11);
        round!(f, g, h, a, b, c, d, e, k[11], w[11]);
        sched!(w, 12);
        round!(e, f, g, h, a, b, c, d, k[12], w[12]);
        sched!(w, 13);
        round!(d, e, f, g, h, a, b, c, k[13], w[13]);
        sched!(w, 14);
        round!(c, d, e, f, g, h, a, b, k[14], w[14]);
        sched!(w, 15);
        round!(b, c, d, e, f, g, h, a, k[15], w[15]);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    #[test]
    fn vectors() {
        assert_eq!(
            hex(&Sha512::digest(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hex(&Sha384::digest(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    /// The dispatching path (the vector-schedule kernel on x86_64 with AVX2 and BMI2) agrees
    /// with the portable compression on runs of 1 to 9 random blocks.
    #[test]
    fn kernel_matches_portable() {
        let mut rng = crate::rand::ChaChaRng::from_seed([5; 32]);
        for n in 1..10 {
            let mut data = vec![0u8; 128 * n];
            rng.fill(&mut data);
            let mut init = [0u64; 8];
            for w in &mut init {
                let mut b = [0u8; 8];
                rng.fill(&mut b);
                *w = u64::from_le_bytes(b);
            }
            let (mut a, mut b) = (init, init);
            compress_blocks(&mut a, &data);
            blocks(&data).for_each(|blk| compress(&mut b, blk));
            assert_eq!(a, b, "{n} blocks");
        }
    }
}
