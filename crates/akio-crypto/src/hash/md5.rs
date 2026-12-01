//! MD5 (RFC 1321).

use super::{Buffer, blocks, impl_hash};

const K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// MD5: 16-byte digests. Broken; here only for protocols that still use it (STUN long-term
/// credential keys, RTSP digest authentication).
#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    buf: Buffer<64>,
}

impl Md5 {
    /// A fresh hasher.
    #[must_use]
    pub const fn new() -> Self {
        Md5 {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buf: Buffer::new(),
        }
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        let state = &mut self.state;
        self.buf
            .update(data, |d| blocks(d).for_each(|b| compress(state, b)));
    }

    /// Finishes the hash and returns the digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        let state = &mut self.state;
        self.buf
            .finish(8, false, |d| blocks(d).for_each(|b| compress(state, b)));
        let mut out = [0u8; 16];
        for (o, s) in out.chunks_exact_mut(4).zip(self.state) {
            o.copy_from_slice(&s.to_le_bytes());
        }
        out
    }
}

impl_hash!(Md5, 64, 16);

/// The four round functions of RFC 1321, section 3.4 (`F` and `G` in their two-operation
/// forms).
macro_rules! fun {
    (f, $b:ident, $c:ident, $d:ident) => {
        $d ^ ($b & ($c ^ $d))
    };
    (g, $b:ident, $c:ident, $d:ident) => {
        $c ^ ($d & ($b ^ $c))
    };
    (h, $b:ident, $c:ident, $d:ident) => {
        $b ^ $c ^ $d
    };
    (i, $b:ident, $c:ident, $d:ident) => {
        $c ^ ($b | !$d)
    };
}

/// One step: `a = b + ((a + F(b, c, d) + K[i] + M[g]) <<< s)`; the caller rotates the names.
macro_rules! step {
    ($m:ident, $f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $g:literal, $i:literal, $s:literal) => {
        $a = $b.wrapping_add(
            $a.wrapping_add(fun!($f, $b, $c, $d))
                .wrapping_add(K[$i])
                .wrapping_add($m[$g])
                .rotate_left($s),
        );
    };
}

/// The compression function, fully unrolled: every shift, message index and constant is a
/// literal, and the four state words rotate by name.
fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (m, b) in m.iter_mut().zip(block.chunks_exact(4)) {
        *m = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    }
    let [mut a, mut b, mut c, mut d] = *state;
    step!(m, f, a, b, c, d, 0, 0, 7);
    step!(m, f, d, a, b, c, 1, 1, 12);
    step!(m, f, c, d, a, b, 2, 2, 17);
    step!(m, f, b, c, d, a, 3, 3, 22);
    step!(m, f, a, b, c, d, 4, 4, 7);
    step!(m, f, d, a, b, c, 5, 5, 12);
    step!(m, f, c, d, a, b, 6, 6, 17);
    step!(m, f, b, c, d, a, 7, 7, 22);
    step!(m, f, a, b, c, d, 8, 8, 7);
    step!(m, f, d, a, b, c, 9, 9, 12);
    step!(m, f, c, d, a, b, 10, 10, 17);
    step!(m, f, b, c, d, a, 11, 11, 22);
    step!(m, f, a, b, c, d, 12, 12, 7);
    step!(m, f, d, a, b, c, 13, 13, 12);
    step!(m, f, c, d, a, b, 14, 14, 17);
    step!(m, f, b, c, d, a, 15, 15, 22);
    step!(m, g, a, b, c, d, 1, 16, 5);
    step!(m, g, d, a, b, c, 6, 17, 9);
    step!(m, g, c, d, a, b, 11, 18, 14);
    step!(m, g, b, c, d, a, 0, 19, 20);
    step!(m, g, a, b, c, d, 5, 20, 5);
    step!(m, g, d, a, b, c, 10, 21, 9);
    step!(m, g, c, d, a, b, 15, 22, 14);
    step!(m, g, b, c, d, a, 4, 23, 20);
    step!(m, g, a, b, c, d, 9, 24, 5);
    step!(m, g, d, a, b, c, 14, 25, 9);
    step!(m, g, c, d, a, b, 3, 26, 14);
    step!(m, g, b, c, d, a, 8, 27, 20);
    step!(m, g, a, b, c, d, 13, 28, 5);
    step!(m, g, d, a, b, c, 2, 29, 9);
    step!(m, g, c, d, a, b, 7, 30, 14);
    step!(m, g, b, c, d, a, 12, 31, 20);
    step!(m, h, a, b, c, d, 5, 32, 4);
    step!(m, h, d, a, b, c, 8, 33, 11);
    step!(m, h, c, d, a, b, 11, 34, 16);
    step!(m, h, b, c, d, a, 14, 35, 23);
    step!(m, h, a, b, c, d, 1, 36, 4);
    step!(m, h, d, a, b, c, 4, 37, 11);
    step!(m, h, c, d, a, b, 7, 38, 16);
    step!(m, h, b, c, d, a, 10, 39, 23);
    step!(m, h, a, b, c, d, 13, 40, 4);
    step!(m, h, d, a, b, c, 0, 41, 11);
    step!(m, h, c, d, a, b, 3, 42, 16);
    step!(m, h, b, c, d, a, 6, 43, 23);
    step!(m, h, a, b, c, d, 9, 44, 4);
    step!(m, h, d, a, b, c, 12, 45, 11);
    step!(m, h, c, d, a, b, 15, 46, 16);
    step!(m, h, b, c, d, a, 2, 47, 23);
    step!(m, i, a, b, c, d, 0, 48, 6);
    step!(m, i, d, a, b, c, 7, 49, 10);
    step!(m, i, c, d, a, b, 14, 50, 15);
    step!(m, i, b, c, d, a, 5, 51, 21);
    step!(m, i, a, b, c, d, 12, 52, 6);
    step!(m, i, d, a, b, c, 3, 53, 10);
    step!(m, i, c, d, a, b, 10, 54, 15);
    step!(m, i, b, c, d, a, 1, 55, 21);
    step!(m, i, a, b, c, d, 8, 56, 6);
    step!(m, i, d, a, b, c, 15, 57, 10);
    step!(m, i, c, d, a, b, 6, 58, 15);
    step!(m, i, b, c, d, a, 13, 59, 21);
    step!(m, i, a, b, c, d, 4, 60, 6);
    step!(m, i, d, a, b, c, 11, 61, 10);
    step!(m, i, c, d, a, b, 2, 62, 15);
    step!(m, i, b, c, d, a, 9, 63, 21);
    for (s, v) in state.iter_mut().zip([a, b, c, d]) {
        *s = s.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    #[test]
    fn rfc1321_vectors() {
        for (input, want) in [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ] {
            assert_eq!(hex(&Md5::digest(input.as_bytes())), want, "{input}");
        }
    }
}
