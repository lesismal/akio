//! Reed-Solomon over GF(2^8) with the matrix github.com/klauspost/reedsolomon builds (a
//! Vandermonde matrix times the inverse of its top square), so parity matches kcp-go's.

struct Gf {
    exp: [u8; 510],
    log: [u8; 256],
    mul: Vec<[u8; 256]>,
}

fn gf() -> &'static Gf {
    static G: std::sync::OnceLock<Gf> = std::sync::OnceLock::new();
    G.get_or_init(|| {
        let mut g = Gf {
            exp: [0; 510],
            log: [0; 256],
            mul: vec![[0; 256]; 256],
        };
        let mut x: u32 = 1;
        for i in 0..255 {
            g.exp[i] = x as u8;
            g.exp[i + 255] = x as u8;
            g.log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for a in 1..=255u8 {
            let la = g.log[a as usize] as usize;
            for b in 1..=255u8 {
                g.mul[a as usize][b as usize] = g.exp[la + g.log[b as usize] as usize];
            }
        }
        g
    })
}

fn mul(a: u8, b: u8) -> u8 {
    gf().mul[a as usize][b as usize]
}

fn inv(a: u8) -> u8 {
    let g = gf();
    g.exp[255 - g.log[a as usize] as usize]
}

fn pow(a: u8, n: usize) -> u8 {
    if n == 0 {
        return 1;
    }
    if a == 0 {
        return 0;
    }
    let g = gf();
    g.exp[(g.log[a as usize] as usize * n) % 255]
}

type Matrix = Vec<Vec<u8>>;

fn matmul(a: &Matrix, b: &Matrix) -> Matrix {
    let mut out = vec![vec![0u8; b[0].len()]; a.len()];
    for r in 0..a.len() {
        for c in 0..b[0].len() {
            let mut v = 0;
            for (i, row) in b.iter().enumerate() {
                v ^= mul(a[r][i], row[c]);
            }
            out[r][c] = v;
        }
    }
    out
}

fn invert(m: &Matrix) -> Option<Matrix> {
    let n = m.len();
    let mut w: Matrix = m
        .iter()
        .enumerate()
        .map(|(r, row)| {
            let mut v = row.clone();
            v.resize(2 * n, 0);
            v[n + r] = 1;
            v
        })
        .collect();
    for r in 0..n {
        if w[r][r] == 0 {
            if let Some(below) = (r + 1..n).find(|&b| w[b][r] != 0) {
                w.swap(r, below);
            }
        }
        if w[r][r] == 0 {
            return None;
        }
        let d = w[r][r];
        if d != 1 {
            let i = inv(d);
            w[r].iter_mut().for_each(|x| *x = mul(*x, i));
        }
        for o in 0..n {
            if o == r || w[o][r] == 0 {
                continue;
            }
            let f = w[o][r];
            let pivot = w[r].clone();
            w[o].iter_mut()
                .zip(&pivot)
                .for_each(|(x, p)| *x ^= mul(f, *p));
        }
    }
    Some(w.into_iter().map(|row| row[n..].to_vec()).collect())
}

fn mul_add(c: u8, input: &[u8], out: &mut [u8]) {
    match c {
        0 => {}
        1 => out.iter_mut().zip(input).for_each(|(o, i)| *o ^= i),
        _ => {
            let row = &gf().mul[c as usize];
            out.iter_mut()
                .zip(input)
                .for_each(|(o, i)| *o ^= row[*i as usize]);
        }
    }
}

/// An encoder/decoder for `data` + `parity` shards.
pub(crate) struct Rs {
    pub data: usize,
    pub parity: usize,
    m: Matrix,
}

/// Most data shards a configuration may use. The cost of building (and of recovering with)
/// the matrix grows with the cube of this; large values turn tiny FEC datagrams into heavy
/// CPU work.
pub(crate) const MAX_DATA_SHARDS: usize = 32;

/// The default matrix for `(data, parity)`, built once per configuration and shared.
fn rs_matrix(data: usize, parity: usize) -> Option<Matrix> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<(usize, usize), Matrix>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(m) = cache
        .lock()
        .ok()
        .and_then(|c| c.get(&(data, parity)).cloned())
    {
        return Some(m);
    }
    let total = data + parity;
    let vm: Matrix = (0..total)
        .map(|r| (0..data).map(|c| pow(r as u8, c)).collect())
        .collect();
    let top = invert(&vm[..data].to_vec())?;
    let m = matmul(&vm, &top);
    if let Ok(mut c) = cache.lock() {
        if c.len() < 16 {
            c.insert((data, parity), m.clone());
        }
    }
    Some(m)
}

/// The inverse of the `data` rows of `m` selected by `rows`, memoized (bounded).
fn rs_inverse(data: usize, parity: usize, m: &Matrix, rows: &[usize]) -> Option<Matrix> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    type InverseCache = Mutex<HashMap<(usize, usize, Vec<usize>), Matrix>>;
    static CACHE: OnceLock<InverseCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (data, parity, rows.to_vec());
    if let Some(dec) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return Some(dec);
    }
    let sub: Matrix = rows.iter().map(|&r| m[r].clone()).collect();
    let dec = invert(&sub)?;
    if let Ok(mut c) = cache.lock() {
        if c.len() >= 64 {
            c.clear();
        }
        c.insert(key, dec.clone());
    }
    Some(dec)
}

impl Rs {
    /// 1..=255 parity shards, at most 32 data shards (see [`MAX_DATA_SHARDS`]), 256 in all.
    pub(crate) fn new(data: usize, parity: usize) -> Option<Rs> {
        if data == 0 || parity == 0 || data > MAX_DATA_SHARDS || data + parity > 256 {
            return None;
        }
        Some(Rs {
            data,
            parity,
            m: rs_matrix(data, parity)?,
        })
    }

    /// Fills the parity shards (indices `data..`) from the data shards; all of equal length.
    pub(crate) fn encode(&self, shards: &mut [Vec<u8>]) {
        for p in 0..self.parity {
            let (dat, par) = shards.split_at_mut(self.data);
            let out = &mut par[p];
            out.fill(0);
            let row = &self.m[self.data + p];
            for (d, shard) in dat.iter().enumerate() {
                mul_add(row[d], shard, out);
            }
        }
    }

    /// Rebuilds the data shards whose bits are clear in `present` from any `data` present ones
    /// of `size` bytes.
    pub(crate) fn reconstruct(&self, shards: &mut [Vec<u8>], present: &[u64], size: usize) -> bool {
        let has = |i: usize| present[i / 64] & (1 << (i % 64)) != 0;
        let rows: Vec<usize> = (0..shards.len())
            .filter(|&i| has(i))
            .take(self.data)
            .collect();
        if rows.len() < self.data {
            return false;
        }
        let Some(dec) = rs_inverse(self.data, self.parity, &self.m, &rows) else {
            return false;
        };
        for (d, shard) in shards[..self.data].iter_mut().enumerate() {
            if !has(d) {
                shard.clear();
                shard.resize(size, 0);
            }
        }
        for d in 0..self.data {
            if has(d) {
                continue;
            }
            let (before, rest) = shards.split_at_mut(d);
            let (out, after) = rest.split_at_mut(1);
            let out = &mut out[0];
            for (i, &r) in rows.iter().enumerate() {
                let source = if r < d {
                    &before[r]
                } else {
                    debug_assert_ne!(r, d);
                    &after[r - d - 1]
                };
                mul_add(dec[d][i], source, out);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_shards_are_capped() {
        assert!(Rs::new(32, 3).is_some());
        assert!(Rs::new(33, 3).is_none());
        assert!(Rs::new(10, 3).is_some());
        // The matrix cache returns the same table for the same configuration.
        let a = Rs::new(10, 3).unwrap();
        let b = Rs::new(10, 3).unwrap();
        assert_eq!(a.m, b.m);
    }

    #[test]
    fn recovers_any_lost_data_shards() {
        let rs = Rs::new(10, 3).unwrap();
        let mut shards: Vec<Vec<u8>> = (0..13)
            .map(|i| (0..64).map(|j| (i * 31 + j * 7) as u8).collect())
            .collect();
        rs.encode(&mut shards);
        let original = shards.clone();
        for lost in [[0, 1, 2], [3, 9, 12], [0, 5, 10]] {
            let mut s = original.clone();
            let mut present = [0u64; 4];
            for idx in 0..13 {
                if !lost.contains(&idx) {
                    present[idx / 64] |= 1 << (idx % 64);
                }
            }
            assert!(rs.reconstruct(&mut s, &present, 64));
            for d in 0..10 {
                assert_eq!(s[d], original[d], "lost {lost:?}");
            }
        }
        // klauspost's matrix: the top square is the identity (systematic code).
        assert_eq!(rs.m[0][0], 1);
        assert_eq!(rs.m[0][1], 0);
    }
}
