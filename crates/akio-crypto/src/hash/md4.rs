//! MD4 (RFC 1320).

use super::{Buffer, blocks, impl_hash};

/// MD4: 16-byte digests. Broken; here only for protocols that still use it (NTLM's NT hash,
/// which SQL Server's and SMB's Windows logins take).
#[derive(Clone)]
pub struct Md4 {
    state: [u32; 4],
    buf: Buffer<64>,
}

impl Md4 {
    /// A fresh hasher.
    #[must_use]
    pub const fn new() -> Self {
        Md4 {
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

impl_hash!(Md4, 64, 16);

/// Round 2's and 3's word orders and every round's shifts (RFC 1320 section 3.4).
const R2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
const R3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
const S1: [u32; 4] = [3, 7, 11, 19];
const S2: [u32; 4] = [3, 5, 9, 13];
const S3: [u32; 4] = [3, 9, 11, 15];

fn compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut x = [0u32; 16];
    for (x, b) in x.iter_mut().zip(block.chunks_exact(4)) {
        *x = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    }
    let mut v = *state;
    // Each step changes the word at (4 - i % 4) % 4: a, d, c, b in turn.
    let step = |v: &mut [u32; 4], i: usize, f: u32, k: usize, add: u32, s: u32| {
        let t = (4 - i % 4) % 4;
        v[t] = v[t]
            .wrapping_add(f)
            .wrapping_add(x[k])
            .wrapping_add(add)
            .rotate_left(s);
    };
    for i in 0..16 {
        let t = (4 - i % 4) % 4;
        let (b, c, d) = (v[(t + 1) % 4], v[(t + 2) % 4], v[(t + 3) % 4]);
        step(&mut v, i, (b & c) | (!b & d), i, 0, S1[i % 4]);
    }
    for i in 0..16 {
        let t = (4 - i % 4) % 4;
        let (b, c, d) = (v[(t + 1) % 4], v[(t + 2) % 4], v[(t + 3) % 4]);
        step(
            &mut v,
            i,
            (b & c) | (b & d) | (c & d),
            R2[i],
            0x5a82_7999,
            S2[i % 4],
        );
    }
    for i in 0..16 {
        let t = (4 - i % 4) % 4;
        let (b, c, d) = (v[(t + 1) % 4], v[(t + 2) % 4], v[(t + 3) % 4]);
        step(&mut v, i, b ^ c ^ d, R3[i], 0x6ed9_eba1, S3[i % 4]);
    }
    for (s, n) in state.iter_mut().zip(v) {
        *s = s.wrapping_add(n);
    }
}

#[cfg(test)]
mod tests {
    use super::super::hex;
    use super::*;

    #[test]
    fn rfc1320_vectors() {
        for (input, want) in [
            ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
            ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
            ("message digest", "d9130a8164549fe818874806e1c7014b"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "d79e1c308aa5bbcdeea8ed63df412da9",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "043f8582f241db351ce627e153e7f0e4",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "e33b4ddc9c38f2199c3e7b164fcc0536",
            ),
        ] {
            assert_eq!(hex(&Md4::digest(input.as_bytes())), want, "{input}");
        }
        // Fed in pieces across the block boundary.
        let data = [0x5au8; 200];
        let mut h = Md4::new();
        for c in data.chunks(7) {
            h.update(c);
        }
        assert_eq!(h.finalize(), Md4::digest(&data));
    }
}
