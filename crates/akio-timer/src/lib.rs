#![forbid(unsafe_code)]
//! Hierarchical timer wheel: 4 levels of 64 slots (64⁴ ticks) plus an overflow list.
//!
//! The wheel is single-threaded and clock-agnostic: the owner maps wall time to integer ticks
//! (`akio` uses milliseconds), calls [`Wheel::advance`], and sleeps until [`Wheel::next_deadline`].
//!
//! Costs (ADR-208): scheduling and cancelling are O(1) and allocate nothing once the wheel has
//! held as many timers as it holds now: the timers live in one slab, and each slot is an
//! intrusive doubly linked list through it (a cancelled timer leaves its list at once). A bitmap
//! per level says which slots hold timers, so [`Wheel::next_deadline`] is O(1) and
//! [`Wheel::advance`] skips empty ticks: it stops only at occupied level-0 ticks and at the
//! 64-tick boundaries where higher levels cascade. Timers due on the same tick fire in the order
//! they were scheduled, unless one of them came down from a higher level meanwhile.
//!
//! Guide: [Architecture](https://lesismal.github.io/akio/en/architecture.html)
//! (中文: [架构](https://lesismal.github.io/akio/zh-CN/architecture.html)).
#![warn(clippy::unwrap_used)]

const LEVELS: usize = 4;
const SLOTS: usize = 64;
const SPAN: u64 = (SLOTS as u64).pow(LEVELS as u32);
/// No entry (end of a list).
const NIL: u32 = u32::MAX;
/// `Entry::loc` of the overflow list.
const OVERFLOW: u16 = (LEVELS * SLOTS) as u16;
/// `Entry::loc` of an entry on the free list.
const FREE: u16 = OVERFLOW + 1;

/// Identifies a scheduled timer; stale ids (already fired or cancelled) are harmless.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerId {
    idx: u32,
    /// Never 0, so `Option<TimerId>` is as small as a `TimerId` (ADR-233).
    gen_: std::num::NonZeroU32,
}

struct Entry<T> {
    deadline: u64,
    gen_: u32,
    /// Neighbours in the entry's list (`NIL` at the ends); `next` links the free list too.
    prev: u32,
    next: u32,
    /// The list the entry is on: `level * SLOTS + slot`, [`OVERFLOW`] or [`FREE`].
    loc: u16,
    val: Option<T>,
}

/// A list's ends.
#[derive(Clone, Copy)]
struct List {
    head: u32,
    tail: u32,
}

const EMPTY: List = List {
    head: NIL,
    tail: NIL,
};

/// A hierarchical timer wheel holding values of type `T`.
pub struct Wheel<T> {
    now: u64,
    /// `lists[level * SLOTS + slot]`, then the overflow list.
    lists: [List; LEVELS * SLOTS + 1],
    /// Per level, bit `slot` is set while that slot's list is not empty.
    occupied: [u64; LEVELS],
    entries: Vec<Entry<T>>,
    /// Head of the free list (linked through `Entry::next`).
    free: u32,
    len: usize,
}

impl<T> std::fmt::Debug for Wheel<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wheel").finish_non_exhaustive()
    }
}

impl<T> Wheel<T> {
    /// A wheel whose clock starts at tick `now`.
    pub fn new(now: u64) -> Self {
        Wheel {
            now,
            lists: [EMPTY; LEVELS * SLOTS + 1],
            occupied: [0; LEVELS],
            entries: Vec::new(),
            free: NIL,
            len: 0,
        }
    }

    /// The wheel's current tick.
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Number of pending timers.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no timer is pending.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Schedules `val` for tick `deadline`. A deadline not after `now` fires on the next tick.
    pub fn schedule(&mut self, deadline: u64, val: T) -> TimerId {
        let deadline = deadline.max(self.now + 1);
        let idx = if self.free != NIL {
            let i = self.free;
            let e = &mut self.entries[i as usize];
            self.free = e.next;
            e.deadline = deadline;
            e.val = Some(val);
            i
        } else {
            let i = u32::try_from(self.entries.len())
                .ok()
                .filter(|&i| i != NIL)
                .expect("timer wheel: too many timers");
            self.entries.push(Entry {
                deadline,
                gen_: 1,
                prev: NIL,
                next: NIL,
                loc: FREE,
                val: Some(val),
            });
            i
        };
        self.len += 1;
        self.place(idx);
        TimerId {
            idx,
            gen_: std::num::NonZeroU32::new(self.entries[idx as usize].gen_)
                .unwrap_or(std::num::NonZeroU32::MIN),
        }
    }

    /// Cancels a timer, returning its value if it was still pending.
    pub fn cancel(&mut self, id: TimerId) -> Option<T> {
        let e = self.entries.get(id.idx as usize)?;
        if e.gen_ != id.gen_.get() || e.val.is_none() {
            return None;
        }
        self.unlink(id.idx);
        let v = self.release(id.idx);
        self.len -= 1;
        v
    }

    /// The earliest tick at which something may fire (a lower bound), or `None` when empty.
    /// Exact when the next timer is due within the current 64-tick revolution of level 0, or
    /// when only level 0 holds timers.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        let base = self.now - self.now % SLOTS as u64;
        let boundary = base + SLOTS as u64;
        // Level-0 ticks still ahead in this revolution: `now + 1 ..= base + 63`.
        let ahead = self.occupied[0] & above(self.now % SLOTS as u64);
        if ahead != 0 {
            return Some(base + u64::from(ahead.trailing_zeros()));
        }
        // Everything above level 0 (and the overflow) is due at `boundary` or later.
        if self.occupied[1..].iter().any(|&b| b != 0) || self.lists[OVERFLOW as usize].head != NIL {
            return Some(boundary);
        }
        // Level 0 alone, in the next revolution (slots `0 ..= now % 64`).
        Some(boundary + u64::from(self.occupied[0].trailing_zeros()))
    }

    /// Advances the clock to `to`, calling `fire` for every timer due on the way, in deadline
    /// order (ties in the order they were scheduled, unless one of them came down from a higher
    /// level meanwhile).
    pub fn advance(&mut self, to: u64, mut fire: impl FnMut(T)) {
        while self.now < to {
            if self.len == 0 {
                self.now = to; // nothing pending: skip ahead
                return;
            }
            // The next tick with work: an occupied level-0 slot in this revolution, else the
            // revolution's end, where higher levels cascade.
            let base = self.now - self.now % SLOTS as u64;
            let ahead = self.occupied[0] & above(self.now % SLOTS as u64);
            let next = if ahead != 0 {
                base + u64::from(ahead.trailing_zeros())
            } else {
                base + SLOTS as u64
            };
            if next > to {
                self.now = to; // no slot and no boundary on the way
                return;
            }
            self.now = next;
            let now = next;
            // Cascade higher levels first: entries whose deadline == now land in level 0 below.
            if now % SLOTS as u64 == 0 {
                if now % SPAN == 0 {
                    self.cascade(OVERFLOW as usize);
                }
                for lvl in (1..LEVELS).rev() {
                    if now % (SLOTS as u64).pow(lvl as u32) == 0 {
                        let slot = ((now >> (6 * lvl)) % SLOTS as u64) as usize;
                        self.cascade(lvl * SLOTS + slot);
                    }
                }
            }
            let slot = (now % SLOTS as u64) as usize;
            let mut i = self.take_list(slot);
            while i != NIL {
                let next = self.entries[i as usize].next;
                debug_assert_eq!(self.entries[i as usize].deadline, now);
                let v = self.release(i);
                self.len -= 1;
                if let Some(v) = v {
                    fire(v);
                }
                i = next;
            }
        }
    }

    /// Re-places every entry of list `l` (relative to the current tick), in order.
    fn cascade(&mut self, l: usize) {
        let mut i = self.take_list(l);
        while i != NIL {
            let next = self.entries[i as usize].next;
            self.place(i);
            i = next;
        }
    }

    /// Empties list `l` and returns its head; the entries keep their `next` links.
    fn take_list(&mut self, l: usize) -> u32 {
        let head = self.lists[l].head;
        self.lists[l] = EMPTY;
        if l < OVERFLOW as usize {
            self.occupied[l / SLOTS] &= !(1u64 << (l % SLOTS));
        }
        head
    }

    /// Takes entry `i`'s value, bumps its generation and puts it on the free list. The entry
    /// must already be off its list (or its list taken).
    fn release(&mut self, i: u32) -> Option<T> {
        let free = self.free;
        let e = &mut self.entries[i as usize];
        // Skipping 0, which no `TimerId` holds.
        e.gen_ = e.gen_.wrapping_add(1).max(1);
        e.loc = FREE;
        e.prev = NIL;
        e.next = free;
        self.free = i;
        e.val.take()
    }

    /// Removes entry `i` from the list it is on.
    fn unlink(&mut self, i: u32) {
        let (prev, next, loc) = {
            let e = &self.entries[i as usize];
            (e.prev, e.next, e.loc as usize)
        };
        debug_assert!(loc <= OVERFLOW as usize);
        if prev == NIL {
            self.lists[loc].head = next;
        } else {
            self.entries[prev as usize].next = next;
        }
        if next == NIL {
            self.lists[loc].tail = prev;
        } else {
            self.entries[next as usize].prev = prev;
        }
        if self.lists[loc].head == NIL && loc < OVERFLOW as usize {
            self.occupied[loc / SLOTS] &= !(1u64 << (loc % SLOTS));
        }
    }

    /// Appends entry `i` to the list its deadline belongs in, relative to the current tick.
    fn place(&mut self, i: u32) {
        let deadline = self.entries[i as usize].deadline;
        let d = deadline.saturating_sub(self.now);
        let loc = match (0..LEVELS).find(|&l| d < (SLOTS as u64).pow(l as u32 + 1)) {
            Some(l) => {
                let slot = ((deadline >> (6 * l)) % SLOTS as u64) as usize;
                self.occupied[l] |= 1u64 << slot;
                l * SLOTS + slot
            }
            None => OVERFLOW as usize,
        };
        let tail = self.lists[loc].tail;
        {
            let e = &mut self.entries[i as usize];
            e.loc = loc as u16;
            e.prev = tail;
            e.next = NIL;
        }
        if tail == NIL {
            self.lists[loc].head = i;
        } else {
            self.entries[tail as usize].next = i;
        }
        self.lists[loc].tail = i;
    }
}

/// The bits above bit `n` (`n` < 64).
#[inline]
fn above(n: u64) -> u64 {
    u64::MAX.checked_shl(n as u32 + 1).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(w: &mut Wheel<u64>, to: u64) -> Vec<(u64, u64)> {
        let mut out = vec![];
        for t in w.now() + 1..=to {
            w.advance(t, |v| out.push((t, v)));
        }
        out
    }

    #[test]
    fn fires_at_deadline_across_levels() {
        let mut w = Wheel::new(0);
        // Miri is ~1000x slower: keep the far deadlines for native runs only.
        let ds: &[u64] = if cfg!(miri) {
            &[1, 5, 63, 64, 65, 130]
        } else {
            &[1, 5, 63, 64, 65, 200, 4095, 4096, 5000, 300_000, 20_000_000]
        };
        for &d in ds {
            w.schedule(d, d);
        }
        let got = run(&mut w, ds[ds.len() - 1] + 1);
        assert_eq!(got.len(), ds.len());
        for (t, v) in got {
            assert_eq!(t, v, "timer {v} fired at {t}");
        }
        assert!(w.is_empty());
    }

    #[test]
    fn past_deadline_fires_next_tick() {
        let mut w = Wheel::new(100);
        w.schedule(10, 7);
        assert_eq!(run(&mut w, 101), vec![(101, 7)]);
    }

    #[test]
    fn cancel_prevents_fire_and_stale_id_is_harmless() {
        let mut w = Wheel::new(0);
        let a = w.schedule(10, 1);
        let _b = w.schedule(10, 2);
        assert_eq!(w.cancel(a), Some(1));
        assert_eq!(w.cancel(a), None);
        assert_eq!(run(&mut w, 20), vec![(10, 2)]);
        assert_eq!(w.len(), 0);
        // slot reuse must not resurrect the stale id
        let c = w.schedule(30, 3);
        assert_eq!(w.cancel(a), None);
        assert_eq!(w.cancel(c), Some(3));
    }

    #[test]
    fn next_deadline_is_a_lower_bound() {
        let mut w = Wheel::new(0);
        assert_eq!(w.next_deadline(), None);
        w.schedule(10, 1);
        assert_eq!(w.next_deadline(), Some(10));
        w.schedule(100_000, 2);
        let mut w2 = Wheel::new(0);
        w2.schedule(100_000, 2);
        assert!(w2.next_deadline().unwrap() <= 100_000);
    }

    #[test]
    fn matches_naive_model_on_random_workload() {
        // xorshift: deterministic, no dependency
        let mut s = 0x9E3779B97F4A7C15u64;
        let mut rnd = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut w = Wheel::new(0);
        let mut model: Vec<(u64, u64, Option<TimerId>)> = vec![];
        let mut id = 0;
        let mut fired = vec![];
        let ticks: u64 = if cfg!(miri) { 150 } else { 20_000 };
        for t in 1..=ticks {
            for _ in 0..(rnd() % 3) {
                let dl = t + rnd() % if cfg!(miri) { 300 } else { 70_000 };
                id += 1;
                model.push((dl, id, Some(w.schedule(dl, id))));
            }
            if rnd() % 5 == 0 && !model.is_empty() {
                let k = (rnd() as usize) % model.len();
                if let Some(tid) = model[k].2.take() {
                    if w.cancel(tid).is_some() {
                        model[k].0 = u64::MAX; // cancelled
                    }
                }
            }
            w.advance(t, |v| fired.push((t, v)));
        }
        for (t, v) in &fired {
            let m = model.iter().find(|m| m.1 == *v).unwrap();
            assert_eq!(m.0, *t, "timer {v} fired at wrong tick");
        }
        let due = model.iter().filter(|m| m.0 <= ticks).count();
        assert_eq!(fired.len(), due);
    }
    #[test]
    fn same_tick_fires_in_schedule_order_and_cancel_unlinks() {
        let mut w = Wheel::new(0);
        let ids: Vec<TimerId> = (0..6).map(|v| w.schedule(40, v)).collect();
        // From the middle, the head and the tail of the slot's list.
        assert_eq!(w.cancel(ids[2]), Some(2));
        assert_eq!(w.cancel(ids[0]), Some(0));
        assert_eq!(w.cancel(ids[5]), Some(5));
        assert_eq!(w.len(), 3);
        // Cascaded timers keep their order too.
        for v in 10..14 {
            w.schedule(5000, v);
        }
        assert_eq!(run(&mut w, 40), vec![(40, 1), (40, 3), (40, 4)]);
        let got: Vec<u64> = run(&mut w, 5000).into_iter().map(|(_, v)| v).collect();
        assert_eq!(got, [10, 11, 12, 13]);
        // Cancelling every timer of a slot clears it: nothing is pending any more.
        let a = w.schedule(5010, 1);
        assert_eq!(w.next_deadline(), Some(5010));
        w.cancel(a);
        assert_eq!(w.next_deadline(), None);
    }

    #[test]
    fn slab_is_reused() {
        let mut w = Wheel::new(0);
        for round in 0..50u64 {
            let now = w.now();
            for v in 0..100 {
                w.schedule(now + 1 + v % 7, v);
            }
            let mut n = 0;
            w.advance(now + 10, |_| n += 1);
            assert_eq!(n, 100, "round {round}");
        }
        assert_eq!(w.entries.len(), 100);
        // A deadline cancelled long before it is due (a request answered in time) gives its
        // entry back at once: the slab holds what is pending, not what was ever scheduled.
        for v in 0..10_000 {
            let now = w.now();
            let t = w.schedule(now + 30_000, v);
            assert_eq!(w.cancel(t), Some(v));
            w.advance(now + 1, drop);
        }
        assert_eq!(w.entries.len(), 100);
        assert!(w.is_empty());
    }

    #[test]
    fn advance_in_big_steps_and_exact_next_deadline() {
        // xorshift: deterministic, no dependency
        let mut s = 0x2545F4914F6CDD1Du64;
        let mut rnd = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut w = Wheel::new(0);
        let mut pending: Vec<(u64, u64, TimerId)> = vec![];
        let mut id = 0;
        let rounds = if cfg!(miri) { 60 } else { 5_000 };
        for _ in 0..rounds {
            for _ in 0..(rnd() % 4) {
                let span = [3, 70, 5_000, 300_000][(rnd() % 4) as usize];
                let dl = w.now() + 1 + rnd() % span;
                id += 1;
                pending.push((dl, id, w.schedule(dl, id)));
            }
            if rnd() % 3 == 0 && !pending.is_empty() {
                let k = (rnd() as usize) % pending.len();
                let (_, v, t) = pending.swap_remove(k);
                assert_eq!(w.cancel(t), Some(v));
            }
            let earliest = pending.iter().map(|p| p.0).min();
            match (w.next_deadline(), earliest) {
                (None, None) => {}
                (Some(n), Some(e)) => {
                    assert!(n > w.now() && n <= e, "next {n}, earliest {e}");
                }
                (n, e) => panic!("next {n:?}, earliest {e:?}"),
            }
            let to = w.now() + rnd() % [1, 10, 200, 9_000][(rnd() % 4) as usize];
            let mut fired = vec![];
            w.advance(to, |v| fired.push(v));
            // In deadline order (ties: any order), and exactly the ones due.
            let deadline = |v: &u64| pending.iter().find(|p| p.1 == *v).map(|p| p.0);
            let at: Vec<_> = fired.iter().map(deadline).collect();
            assert!(at.windows(2).all(|w| w[0] <= w[1]), "out of order: {at:?}");
            let mut due: Vec<u64> = pending.iter().filter(|p| p.0 <= to).map(|p| p.1).collect();
            due.sort_unstable();
            fired.sort_unstable();
            assert_eq!(fired, due);
            pending.retain(|p| p.0 > to);
            assert_eq!(w.len(), pending.len());
        }
    }
}
