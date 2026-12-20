//! kcp-go's forward error correction: every `data` packets are followed by `parity` shards.

use crate::rs::Rs;

pub(crate) const HEADER: usize = 6; // seqid(4) type(2)
pub(crate) const HEADER_PLUS2: usize = HEADER + 2;
pub(crate) const TYPE_DATA: u16 = 0xf1;
pub(crate) const TYPE_PARITY: u16 = 0xf2;
pub(crate) const TYPE_OOB: u16 = 0xf3;
const MAX_SETS: i64 = 3;
const ENCODE_LATENCY_MS: i64 = 500;

fn diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

pub(crate) struct Encoder {
    rs: Rs,
    paws: u32,
    next: u32,
    count: usize,
    max_size: usize,
    shards: Vec<Vec<u8>>,
    last_ms: i64,
    started: bool,
}

impl Encoder {
    pub(crate) fn new(data: usize, parity: usize) -> Option<Encoder> {
        let rs = Rs::new(data, parity)?;
        let total = (data + parity) as u32;
        Some(Encoder {
            rs,
            paws: u32::MAX / total * total,
            next: 0,
            count: 0,
            max_size: 0,
            shards: vec![Vec::new(); data + parity],
            last_ms: 0,
            started: false,
        })
    }

    /// Stamps the FEC header at the start of `pkt` (`HEADER_PLUS2` bytes reserved) and returns
    /// the parity datagrams (FEC header + shard) the packet completes.
    pub(crate) fn add(&mut self, pkt: &mut [u8], now_ms: i64) -> Vec<Vec<u8>> {
        pkt[..4].copy_from_slice(&self.next.to_le_bytes());
        pkt[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
        let size = (pkt.len() - HEADER) as u16;
        pkt[6..8].copy_from_slice(&size.to_le_bytes());
        self.next = (self.next + 1) % self.paws;
        let payload = &pkt[HEADER..];
        self.shards[self.count].clear();
        self.shards[self.count].extend_from_slice(payload);
        self.count += 1;
        self.max_size = self.max_size.max(payload.len());
        let last = self.last_ms;
        self.last_ms = now_ms;
        if self.count < self.rs.data {
            return Vec::new();
        }
        let size = self.max_size;
        self.count = 0;
        self.max_size = 0;
        if self.started && now_ms - last >= ENCODE_LATENCY_MS {
            self.next = (self.next + self.rs.parity as u32) % self.paws;
            return Vec::new();
        }
        self.started = true;
        for s in &mut self.shards {
            s.resize(size, 0);
        }
        self.rs.encode(&mut self.shards);
        let mut out = Vec::with_capacity(self.rs.parity);
        for p in 0..self.rs.parity {
            let mut b = Vec::with_capacity(HEADER + size);
            b.extend_from_slice(&self.next.to_le_bytes());
            b.extend_from_slice(&TYPE_PARITY.to_le_bytes());
            b.extend_from_slice(&self.shards[self.rs.data + p]);
            self.next = (self.next + 1) % self.paws;
            out.push(b);
        }
        out
    }
}

struct Set {
    id: Option<u32>,
    shards: Vec<Vec<u8>>,
    present: [u64; 4],
    have: usize,
    done: bool,
}

impl Set {
    fn new(total: usize) -> Set {
        Set {
            id: None,
            shards: vec![Vec::new(); total],
            present: [0; 4],
            have: 0,
            done: false,
        }
    }

    fn has(&self, idx: usize) -> bool {
        self.present[idx / 64] & (1 << (idx % 64)) != 0
    }

    fn put(&mut self, idx: usize) -> bool {
        let bit = 1 << (idx % 64);
        if self.present[idx / 64] & bit != 0 {
            return false;
        }
        self.present[idx / 64] |= bit;
        self.have += 1;
        true
    }
}

pub(crate) struct Decoder {
    rs: Rs,
    total: u32,
    paws: u32,
    /// At most `MAX_SETS + 1` groups live at once; the slots keep their shard buffers.
    sets: Vec<Set>,
    newest: Option<u32>,
}

impl Decoder {
    pub(crate) fn new(data: usize, parity: usize) -> Option<Decoder> {
        let rs = Rs::new(data, parity)?;
        let total = (data + parity) as u32;
        Some(Decoder {
            rs,
            total,
            paws: u32::MAX / total * total,
            sets: (0..=MAX_SETS as usize)
                .map(|_| Set::new(total as usize))
                .collect(),
            newest: None,
        })
    }

    fn slot(&mut self, id: u32) -> Option<usize> {
        if let Some(i) = self.sets.iter().position(|s| s.id == Some(id)) {
            return Some(i);
        }
        let t = self.total;
        let at = id.wrapping_mul(t);
        let newest = match self.newest {
            Some(n) if diff(at, n.wrapping_mul(t)) <= 0 => n,
            _ => id,
        };
        self.newest = Some(newest);
        let newest_at = newest.wrapping_mul(t);
        for s in &mut self.sets {
            if s.id.is_some_and(|k| {
                i64::from(diff(newest_at, k.wrapping_mul(t))) > MAX_SETS * i64::from(t)
            }) {
                s.id = None;
                s.present = [0; 4];
                s.have = 0;
                s.done = false;
            }
        }
        if i64::from(diff(newest_at, at)) > MAX_SETS * i64::from(t) {
            return None;
        }
        let i = self.sets.iter().position(|s| s.id.is_none()).or_else(|| {
            // Only reachable if all slots hold ids in the window: reuse the oldest.
            self.sets
                .iter()
                .enumerate()
                .filter(|(_, s)| s.id != Some(newest))
                .max_by_key(|(_, s)| diff(newest_at, s.id.unwrap_or(0).wrapping_mul(t)))
                .map(|(i, _)| i)
        })?;
        let s = &mut self.sets[i];
        for shard in &mut s.shards {
            shard.clear();
        }
        s.id = Some(id);
        s.present = [0; 4];
        s.have = 0;
        s.done = false;
        Some(i)
    }

    /// Takes a datagram (FEC header first), feeds its `input` callback each data packet FEC
    /// recovers, and returns how many it recovered. Each recovered packet has its 2-byte size
    /// prefix removed.
    pub(crate) fn decode(&mut self, b: &[u8], input: &mut dyn FnMut(&[u8])) -> usize {
        // Shards cannot be larger than the largest datagram the framing allows.
        if b.len() < HEADER || b.len() > crate::crypt::MAX_PACKET {
            return 0;
        }
        let seqid = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let is_data = u16::from_le_bytes([b[4], b[5]]) == TYPE_DATA;
        if seqid >= self.paws {
            return 0;
        }
        let idx = (seqid % self.total) as usize;
        if (idx < self.rs.data) != is_data {
            return 0;
        }
        let id = seqid / self.total;
        let Some(slot) = self.slot(id) else {
            return 0;
        };
        let Decoder {
            rs, total, sets, ..
        } = self;
        let set = &mut sets[slot];
        if set.done || !set.put(idx) {
            return 0;
        }
        set.shards[idx].extend_from_slice(&b[HEADER..]);
        if set.have < rs.data {
            return 0;
        }
        set.done = true;
        if (0..rs.data).all(|i| set.has(i)) {
            return 0;
        }
        let size = (0..*total as usize)
            .filter(|&i| set.has(i))
            .map(|i| set.shards[i].len())
            .max()
            .unwrap_or(0);
        for i in 0..*total as usize {
            if set.has(i) {
                set.shards[i].resize(size, 0);
            }
        }
        if !rs.reconstruct(&mut set.shards, &set.present, size) {
            return 0;
        }
        let mut recovered = 0;
        for (i, s) in set.shards[..rs.data].iter().enumerate() {
            if set.has(i) {
                continue;
            }
            let sz = u16::from_le_bytes([s[0], s[1]]) as usize;
            if sz >= 2 && sz <= s.len() {
                recovered += 1;
                input(&s[2..sz]);
            }
        }
        recovered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoder_reuses_and_evicts_sets() {
        let (mut enc, mut dec) = (Encoder::new(10, 3).unwrap(), Decoder::new(10, 3).unwrap());
        let mut wire = Vec::new();
        for i in 0u8..50 {
            let mut pkt = vec![i; HEADER + 2 + 20];
            let parity = enc.add(&mut pkt, 0);
            wire.push(pkt);
            wire.extend(parity);
        }
        assert_eq!(wire.len(), 65);

        let mut got = Vec::new();
        for (at, d) in wire.iter().enumerate() {
            let (group, pos) = (at / 13, at % 13);
            if pos == 0 || (group % 2 == 1 && pos == 3) {
                continue;
            }
            dec.decode(d, &mut |p| got.push(p.to_vec()));
        }
        let mut want = Vec::new();
        for g in 0..5u8 {
            want.push(vec![g * 10; 20]);
            if g % 2 == 1 {
                want.push(vec![g * 10 + 3; 20]);
            }
        }
        assert_eq!(got, want);

        let ids: Vec<u32> = dec.sets.iter().filter_map(|s| s.id).collect();
        assert_eq!(ids.len(), 4);
        assert!(
            !ids.contains(&0),
            "oldest group evicted after four newer ones"
        );
        assert!(dec.sets.iter().all(|s| s.shards.len() == 13));
    }

    #[test]
    fn shards_larger_than_a_datagram_are_dropped() {
        let mut enc = Encoder::new(2, 1).unwrap();
        let mut dec = Decoder::new(2, 1).unwrap();
        let mut pkt = vec![0u8; HEADER + 2 + 20];
        let parity = enc.add(&mut pkt, 0);
        assert!(parity.is_empty());
        let mut got = 0;
        // A shard far larger than any datagram the framing allows is not stored.
        let mut huge = vec![0u8; crate::crypt::MAX_PACKET + 1];
        huge[..4].copy_from_slice(&0u32.to_le_bytes());
        huge[4..6].copy_from_slice(&TYPE_DATA.to_le_bytes());
        assert_eq!(dec.decode(&huge, &mut |_| got += 1), 0);
        assert!(
            dec.sets
                .iter()
                .all(|s| s.shards.iter().all(|b| b.is_empty()))
        );
        assert_eq!(got, 0);
    }
}
