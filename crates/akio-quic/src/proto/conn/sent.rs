//! The packets of one number space that were sent and are neither acknowledged nor lost.
//!
//! Packet numbers only grow, and packets leave this table mostly in the order they entered it,
//! so the common case uses a dense ring indexed by `pn - base`: inserting is a push at the
//! back, an acknowledgment takes a run of slots, and slots emptied at the front are dropped.
//! If a peer withholds acknowledgments while forcing non-in-flight packets (e.g. ACK-only
//! replies), old non-in-flight entries are evicted to keep memory bounded, and a large packet
//! number gap promotes storage to a sparse `BTreeMap` until emptied so holes never bloat the
//! ring.

use std::collections::{BTreeMap, VecDeque, btree_map, vec_deque};
use std::ops::Range;

use super::Sent;

/// Maximum non-in-flight packets (e.g. ACK-only replies) kept per number space.
pub(crate) const MAX_NON_IN_FLIGHT: usize = 64;

/// A ring stays dense while its total slot count (including a pending gap) is at most
/// `live * 4 + RING_SLACK`. Beyond that, storage switches to a sparse map.
const RING_SLACK: usize = 256;

#[derive(Debug)]
enum Storage {
    Ring {
        /// The packet number of `slots[0]`.
        base: u64,
        /// `None`: a number not sent in this space, or a packet already acknowledged or lost
        /// (never at the front).
        slots: VecDeque<Option<Sent>>,
    },
    Sparse(BTreeMap<u64, Sent>),
}

impl Default for Storage {
    fn default() -> Self {
        Self::Ring {
            base: 0,
            slots: VecDeque::new(),
        }
    }
}

impl Storage {
    fn contains(&self, pn: u64) -> bool {
        match self {
            Self::Ring { base, slots } => pn
                .checked_sub(*base)
                .and_then(|off| usize::try_from(off).ok())
                .and_then(|i| slots.get(i))
                .is_some_and(Option::is_some),
            Self::Sparse(map) => map.contains_key(&pn),
        }
    }

    fn promote_to_sparse(&mut self) {
        if let Self::Ring { base, slots } = self {
            let b = *base;
            let mut map = BTreeMap::new();
            for (i, slot) in std::mem::take(slots).into_iter().enumerate() {
                if let Some(p) = slot {
                    map.insert(b + i as u64, p);
                }
            }
            *self = Self::Sparse(map);
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct SentPackets {
    storage: Storage,
    live: usize,
    non_in_flight: usize,
    /// Packet numbers of inserted non-in-flight entries, in ascending order (may contain
    /// already-removed entries that are skipped on eviction or compacted periodically).
    non_in_flight_pns: VecDeque<u64>,
}

impl SentPackets {
    /// Records packet `pn`, which is above every packet recorded before.
    ///
    /// Returns an evicted oldest non-in-flight packet if the per-space non-in-flight bound
    /// was reached, so the caller can recycle its frame buffer.
    pub(crate) fn insert(&mut self, pn: u64, p: Sent) -> Option<Sent> {
        let mut evicted = None;
        if !p.in_flight {
            while self.non_in_flight >= MAX_NON_IN_FLIGHT {
                let Some(old) = self.non_in_flight_pns.pop_front() else {
                    break;
                };
                if let Some(s) = self.remove(old) {
                    evicted = Some(s);
                }
            }
            if self.non_in_flight_pns.len() >= MAX_NON_IN_FLIGHT * 2 {
                self.non_in_flight_pns
                    .retain(|&old| self.storage.contains(old));
            }
            self.non_in_flight_pns.push_back(pn);
            self.non_in_flight += 1;
        }
        match &mut self.storage {
            Storage::Ring { base, slots } => {
                if slots.is_empty() {
                    *base = pn;
                    slots.push_back(Some(p));
                } else {
                    let end = *base + slots.len() as u64;
                    debug_assert!(pn >= end, "packet numbers must grow");
                    let gap = pn - end;
                    let max_slots = self.live.saturating_mul(4).saturating_add(RING_SLACK);
                    let projected = (slots.len() as u64).saturating_add(gap);
                    if projected > max_slots as u64 {
                        self.storage.promote_to_sparse();
                        if let Storage::Sparse(map) = &mut self.storage {
                            map.insert(pn, p);
                        }
                    } else {
                        for _ in 0..gap {
                            slots.push_back(None);
                        }
                        slots.push_back(Some(p));
                    }
                }
            }
            Storage::Sparse(map) => {
                debug_assert!(
                    map.last_key_value().is_none_or(|(&last, _)| pn > last),
                    "packet numbers must grow"
                );
                map.insert(pn, p);
            }
        }
        self.live += 1;
        evicted
    }

    /// Takes packet `pn` out.
    pub(crate) fn remove(&mut self, pn: u64) -> Option<Sent> {
        let p = match &mut self.storage {
            Storage::Ring { base, slots } => {
                let span = ring_span(*base, slots.len(), pn..pn.saturating_add(1));
                if span.is_empty() {
                    return None;
                }
                slots[span.start].take()?
            }
            Storage::Sparse(map) => map.remove(&pn)?,
        };
        self.live -= 1;
        if !p.in_flight {
            self.non_in_flight = self.non_in_flight.saturating_sub(1);
        }
        self.trim();
        Some(p)
    }

    /// Takes the packets numbered in `r` out, lowest first, appending them to `out`.
    pub(crate) fn remove_range(&mut self, r: Range<u64>, out: &mut Vec<(u64, Sent)>) {
        match &mut self.storage {
            Storage::Ring { base, slots } => {
                let span = ring_span(*base, slots.len(), r);
                let b = *base;
                for i in span {
                    if let Some(p) = slots[i].take() {
                        if !p.in_flight {
                            self.non_in_flight = self.non_in_flight.saturating_sub(1);
                        }
                        out.push((b + i as u64, p));
                        self.live -= 1;
                    }
                }
            }
            Storage::Sparse(map) => {
                while let Some(&pn) = map.range(r.clone()).next().map(|(k, _)| k) {
                    if let Some(p) = map.remove(&pn) {
                        if !p.in_flight {
                            self.non_in_flight = self.non_in_flight.saturating_sub(1);
                        }
                        out.push((pn, p));
                        self.live -= 1;
                    }
                }
            }
        }
        self.trim();
    }

    /// Drops emptied slots at the front (and reverts an empty sparse map to a ring).
    fn trim(&mut self) {
        if self.live == 0 {
            self.storage = Storage::default();
            self.non_in_flight = 0;
            self.non_in_flight_pns.clear();
            return;
        }
        if let Storage::Ring { base, slots } = &mut self.storage {
            while matches!(slots.front(), Some(None)) {
                slots.pop_front();
                *base += 1;
            }
            while self.non_in_flight_pns.front().is_some_and(|&pn| pn < *base) {
                self.non_in_flight_pns.pop_front();
            }
        }
    }

    /// The packets numbered up to `largest`, lowest first.
    pub(crate) fn up_to(&self, largest: u64) -> UpTo<'_> {
        match &self.storage {
            Storage::Ring { base, slots } => {
                let span = ring_span(*base, slots.len(), 0..largest.saturating_add(1));
                UpTo::Ring {
                    base: *base,
                    iter: slots.range(span.clone()).zip(span),
                }
            }
            Storage::Sparse(map) => UpTo::Sparse(map.range(..=largest)),
        }
    }

    /// Every packet, lowest number first.
    pub(crate) fn values(&self) -> Values<'_> {
        match &self.storage {
            Storage::Ring { slots, .. } => Values::Ring(slots.iter()),
            Storage::Sparse(map) => Values::Sparse(map.values()),
        }
    }

    /// Takes every packet out, lowest number first.
    pub(crate) fn drain(&mut self) -> Drain {
        self.live = 0;
        self.non_in_flight = 0;
        self.non_in_flight_pns.clear();
        match std::mem::take(&mut self.storage) {
            Storage::Ring { slots, .. } => Drain::Ring(slots.into_iter()),
            Storage::Sparse(map) => Drain::Sparse(map.into_values()),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.storage = Storage::default();
        self.live = 0;
        self.non_in_flight = 0;
        self.non_in_flight_pns.clear();
    }

    /// Number of packets recorded.
    pub(crate) fn len(&self) -> usize {
        self.live
    }

    /// Underlying slot or map entry count (for tests checking that gaps do not bloat memory).
    #[cfg(test)]
    pub(crate) fn slot_count(&self) -> usize {
        match &self.storage {
            Storage::Ring { slots, .. } => slots.len(),
            Storage::Sparse(map) => map.len(),
        }
    }
}

/// Slot indices of the packet numbers in `r` that a ring `[base .. base + len)` covers.
fn ring_span(base: u64, len: usize, r: Range<u64>) -> Range<usize> {
    let end = base + len as u64;
    let lo = r.start.clamp(base, end);
    let hi = r.end.clamp(lo, end);
    (lo - base) as usize..(hi - base) as usize
}

pub(crate) enum UpTo<'a> {
    Ring {
        base: u64,
        iter: std::iter::Zip<vec_deque::Iter<'a, Option<Sent>>, Range<usize>>,
    },
    Sparse(btree_map::Range<'a, u64, Sent>),
}

impl<'a> Iterator for UpTo<'a> {
    type Item = (u64, &'a Sent);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring { base, iter } => loop {
                let (slot, i) = iter.next()?;
                if let Some(p) = slot {
                    return Some((*base + i as u64, p));
                }
            },
            Self::Sparse(iter) => iter.next().map(|(&pn, p)| (pn, p)),
        }
    }
}

pub(crate) enum Values<'a> {
    Ring(vec_deque::Iter<'a, Option<Sent>>),
    Sparse(btree_map::Values<'a, u64, Sent>),
}

impl<'a> Iterator for Values<'a> {
    type Item = &'a Sent;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(iter) => loop {
                if let Some(p) = iter.next()? {
                    return Some(p);
                }
            },
            Self::Sparse(iter) => iter.next(),
        }
    }
}

pub(crate) enum Drain {
    Ring(vec_deque::IntoIter<Option<Sent>>),
    Sparse(btree_map::IntoValues<u64, Sent>),
}

impl Iterator for Drain {
    type Item = Sent;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(iter) => loop {
                if let Some(p) = iter.next()? {
                    return Some(p);
                }
            },
            Self::Sparse(iter) => iter.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn pkt(size: u16) -> Sent {
        Sent {
            time: Instant::now(),
            size,
            ack_eliciting: true,
            in_flight: true,
            mtu_probe: false,
            ecn: false,
            delivered: 0,
            delivered_age: 0,
            first_sent_age: 0,
            app_limited: false,
            frames: Vec::new(),
        }
    }

    fn ack_only_pkt(size: u16) -> Sent {
        Sent {
            ack_eliciting: false,
            in_flight: false,
            ..pkt(size)
        }
    }

    #[test]
    fn ring_tracks_packets_by_number() {
        let mut s = SentPackets::default();
        assert!(s.remove(0).is_none());
        for pn in [3u64, 4, 5, 7, 8, 10] {
            assert!(s.insert(pn, pkt(pn as u16)).is_none());
        }
        assert_eq!(s.len(), 6);
        assert!(s.remove(6).is_none() && s.remove(2).is_none() && s.remove(99).is_none());
        assert_eq!(
            s.up_to(7).map(|(pn, _)| pn).collect::<Vec<_>>(),
            [3, 4, 5, 7]
        );
        let mut out = Vec::new();
        s.remove_range(4..9, &mut out);
        assert_eq!(
            out.iter().map(|(pn, _)| *pn).collect::<Vec<_>>(),
            [4, 5, 7, 8]
        );
        assert_eq!(s.len(), 2);
        assert_eq!(s.remove(3).map(|p| p.size), Some(3));
        // The front advanced to the next packet left.
        assert_eq!(s.slot_count(), 1);
        assert_eq!(s.values().map(|p| p.size).collect::<Vec<_>>(), [10]);
        assert_eq!(s.up_to(9).count(), 0);
        s.remove_range(0..u64::MAX, &mut out);
        assert_eq!(s.len(), 0);
        assert_eq!(s.slot_count(), 0);
        // Empty: the next packet starts a new base.
        s.insert(20, pkt(20));
        s.insert(21, pkt(21));
        assert_eq!(s.drain().map(|p| p.size).collect::<Vec<_>>(), [20, 21]);
        assert_eq!(s.len(), 0);
        s.insert(30, pkt(30));
        s.clear();
        assert_eq!((s.len(), s.values().count()), (0, 0));
    }

    #[test]
    fn non_in_flight_is_bounded_and_promotes_sparse_on_pinned_gap() {
        let mut s = SentPackets::default();
        // Pin one in-flight packet at pn=0, then insert thousands of non-in-flight packets.
        assert!(s.insert(0, pkt(1200)).is_none());
        for pn in 1..=2_000u64 {
            let evicted = s.insert(pn, ack_only_pkt(40));
            if pn > MAX_NON_IN_FLIGHT as u64 {
                assert!(evicted.is_some());
            }
        }
        assert_eq!(s.len(), 1 + MAX_NON_IN_FLIGHT);
        assert_eq!(s.slot_count(), 1 + MAX_NON_IN_FLIGHT);
        assert!(matches!(s.storage, Storage::Sparse(_)));
        // The pinned in-flight packet and the newest non-in-flight window are retained.
        let pns: Vec<u64> = s.up_to(u64::MAX).map(|(pn, _)| pn).collect();
        assert_eq!(pns[0], 0);
        assert_eq!(*pns.last().unwrap(), 2_000);
        assert_eq!(pns.len(), 1 + MAX_NON_IN_FLIGHT);
        // Removing all entries reverts back to an empty Ring.
        let mut out = Vec::new();
        s.remove_range(0..u64::MAX, &mut out);
        assert_eq!(out.len(), 1 + MAX_NON_IN_FLIGHT);
        assert_eq!(s.len(), 0);
        assert!(matches!(s.storage, Storage::Ring { .. }));
    }
}
