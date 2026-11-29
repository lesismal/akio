//! Choosing a port of `TurnConfig::relay_ports` for a relay (ADR-186 and its update).
//!
//! A scan starts at a random port of the range, so that a port just freed (a peer may still be
//! sending to it) is not handed out again at once, and tries each port in turn. Ports another
//! socket of the host was found to hold are remembered per address and skipped by later scans:
//! a range other processes nearly fill then costs about one bind per allocation, not one per
//! port they hold. Only when every other port of the range is taken does a scan try the
//! remembered ones again (each once), so a port they release is found then. A port one of this
//! server's relays gave back (`released`) may still be held while its socket closes: it is
//! not taken for another socket's until a bind on it succeeds.

use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Mutex, PoisonError},
};

/// What trying one port gave.
pub(crate) enum Try<T> {
    /// Bound: the scan is over.
    Bound(T),
    /// One of this server's own relays: not remembered as busy.
    Ours,
    /// Held by a socket (another's, unless this server released the port).
    Busy,
}

/// The ports other sockets were found to hold, per relay address.
#[derive(Default)]
pub(crate) struct BusyPorts(Mutex<HashMap<IpAddr, Ports>>);

/// One address's ports of `range`, a bit each: held by another socket (`busy`), given back by
/// one of our relays and maybe still closing (`ours`).
struct Ports {
    range: (u16, u16),
    busy: Vec<u64>,
    ours: Vec<u64>,
}

fn bit(v: &[u64], i: usize) -> bool {
    v[i / 64] & (1 << (i % 64)) != 0
}

fn put(v: &mut [u64], i: usize, on: bool) {
    if on {
        v[i / 64] |= 1 << (i % 64);
    } else {
        v[i / 64] &= !(1 << (i % 64));
    }
}

impl BusyPorts {
    /// Tries the ports of `min..=max` on `ip` with `f`, from a random one on, skipping those
    /// known to be busy until all the others were tried. `AddrInUse` when none could be bound;
    /// an error of `f` ends the scan.
    pub(crate) fn scan<T>(
        &self,
        ip: IpAddr,
        (min, max): (u16, u16),
        mut f: impl FnMut(u16) -> io::Result<Try<T>>,
    ) -> io::Result<T> {
        let range = (min, max);
        let n = u32::from(max - min) + 1;
        let mut r = [0u8; 4];
        crate::fill_random(&mut r);
        let start = u32::from_ne_bytes(r) % n;
        // The usual case first: the start port is not known busy and binds. Only its two bits
        // are read, under the lock, nothing is copied.
        let first = start as usize;
        let (first_busy, first_ours) = self.peek(ip, range, first);
        if !first_busy {
            match f(min + first as u16)? {
                Try::Bound(t) => {
                    if first_ours {
                        self.update(ip, range, |p| put(&mut p.ours, first, false));
                    }
                    return Ok(t);
                }
                Try::Ours => {}
                Try::Busy => {
                    if !first_ours {
                        self.update(ip, range, |p| put(&mut p.busy, first, true));
                    }
                }
            }
        }
        // What is known, read once: a port marked meanwhile by another scan is tried again
        // (a bind more), never skipped wrongly for long.
        let (busy, ours) = self.snapshot(ip, range);
        let known = |v: &Option<Vec<u64>>, i| v.as_ref().is_some_and(|b| bit(b, i));
        for again in [false, true] {
            for k in 0..n {
                let i = ((start + k) % n) as usize;
                if known(&busy, i) != again || (i == first && !again) {
                    continue;
                }
                let port = min + i as u16;
                match f(port)? {
                    Try::Bound(t) => {
                        if again || known(&ours, i) {
                            self.update(ip, range, |p| {
                                put(&mut p.busy, i, false);
                                put(&mut p.ours, i, false);
                            });
                        }
                        return Ok(t);
                    }
                    Try::Ours => {
                        if again {
                            self.update(ip, range, |p| put(&mut p.busy, i, false));
                        }
                    }
                    Try::Busy => {
                        // A port we released is probably our own socket still closing.
                        if !again && !known(&ours, i) {
                            self.update(ip, range, |p| put(&mut p.busy, i, true));
                        }
                    }
                }
            }
        }
        Err(io::ErrorKind::AddrInUse.into())
    }

    /// One of this server's relays gave `port` back (its socket closes): not another's.
    pub(crate) fn released(&self, ip: IpAddr, range: Option<(u16, u16)>, port: u16) {
        let Some(range) = range.filter(|r| (r.0..=r.1).contains(&port)) else {
            return;
        };
        let i = usize::from(port - range.0);
        self.update(ip, range, |p| {
            put(&mut p.busy, i, false);
            put(&mut p.ours, i, true);
        });
    }

    /// The two bits of port index `i`: busy, ours.
    fn peek(&self, ip: IpAddr, range: (u16, u16), i: usize) -> (bool, bool) {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match m.get(&ip) {
            Some(p) if p.range == range => (bit(&p.busy, i), bit(&p.ours, i)),
            _ => (false, false),
        }
    }

    fn snapshot(&self, ip: IpAddr, range: (u16, u16)) -> (Option<Vec<u64>>, Option<Vec<u64>>) {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match m.get(&ip) {
            Some(p) if p.range == range => (Some(p.busy.clone()), Some(p.ours.clone())),
            _ => (None, None),
        }
    }

    fn update(&self, ip: IpAddr, range: (u16, u16), f: impl FnOnce(&mut Ports)) {
        let mut m = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let words = (usize::from(range.1 - range.0) + 1).div_ceil(64);
        let p = m.entry(ip).or_insert_with(|| Ports {
            range,
            busy: Vec::new(),
            ours: Vec::new(),
        });
        if p.range != range || p.busy.len() != words {
            // A new range (the setting changed): what was known of the old one goes.
            p.range = range;
            p.busy = vec![0; words];
            p.ours = vec![0; words];
        }
        f(p);
    }

    #[cfg(test)]
    fn get(&self, ip: IpAddr, range: (u16, u16), port: u16) -> bool {
        self.snapshot(ip, range)
            .0
            .is_some_and(|b| bit(&b, usize::from(port - range.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// A range where all ports but one are busy: the first scan tries them all, later ones
    /// skip what they learned and bind at once; a port released is found again once the
    /// others are taken.
    #[test]
    fn busy_ports_are_tried_once() {
        let b = BusyPorts::default();
        let range = (1000, 1099);
        let free = std::cell::Cell::new(1042u16);
        let tries = std::cell::Cell::new(0);
        let pick = |b: &BusyPorts| {
            tries.set(0);
            b.scan(IP, range, |p| {
                tries.set(tries.get() + 1);
                Ok(if p == free.get() {
                    Try::Bound(p)
                } else {
                    Try::Busy
                })
            })
        };
        // Each busy port is tried once in all: five allocations of the free port cost at most
        // the 99 busy ports plus one bind each.
        let mut total = 0;
        for _ in 0..5 {
            assert_eq!(pick(&b).unwrap(), 1042);
            total += tries.get();
        }
        assert!(total <= 99 + 5, "{total} tries");
        // By now every port is known: the next allocation is one bind.
        if (1000..1100)
            .filter(|&p| p != 1042)
            .all(|p| b.get(IP, range, p))
        {
            assert_eq!(pick(&b).unwrap(), 1042);
            assert_eq!(tries.get(), 1);
        }
        // 1042 taken now, 1007 released by its holder: the scan tries 1042 (unknown, busy),
        // then the remembered ones, and finds 1007; from then on 1007 is not remembered.
        free.set(1007);
        assert_eq!(pick(&b).unwrap(), 1007);
        assert!(!b.get(IP, range, 1007));
        assert!(b.get(IP, range, 1042));
        // Nothing free at all: every port tried, then AddrInUse.
        free.set(0);
        let e = pick(&b).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
    }

    /// Our own relays are not remembered as busy, and a changed range starts afresh.
    #[test]
    fn ours_and_a_new_range() {
        let b = BusyPorts::default();
        let r = b.scan(IP, (10, 13), |p| {
            Ok(if p == 13 { Try::Bound(p) } else { Try::Ours })
        });
        assert_eq!(r.unwrap(), 13);
        assert!(!(10..13).any(|p| b.get(IP, (10, 13), p)));
        let r = b.scan(IP, (10, 13), |p| {
            Ok::<_, io::Error>(if p == 12 { Try::Bound(p) } else { Try::Busy })
        });
        assert_eq!(r.unwrap(), 12);
        assert!(!b.get(IP, (10, 13), 12));
        assert!(!b.get(IP, (20, 23), 21));
    }

    /// A port our relay gave back and still holds while it closes is not remembered as
    /// another's: once its socket is gone, the next scan binds it.
    #[test]
    fn released_ports_are_ours() {
        let b = BusyPorts::default();
        let range = (500, 503);
        b.released(IP, Some(range), 501);
        let closing = std::cell::Cell::new(true);
        let r = b.scan(IP, range, |p| {
            Ok::<_, io::Error>(match p {
                501 if !closing.get() => Try::Bound(p),
                _ => Try::Busy,
            })
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert!(!b.get(IP, range, 501));
        assert!(b.get(IP, range, 500) && b.get(IP, range, 502) && b.get(IP, range, 503));
        closing.set(false);
        let tries = std::cell::Cell::new(0);
        let r = b.scan(IP, range, |p| {
            tries.set(tries.get() + 1);
            Ok::<_, io::Error>(if p == 501 { Try::Bound(p) } else { Try::Busy })
        });
        assert_eq!(r.unwrap(), 501);
        assert_eq!(tries.get(), 1);
    }
}
