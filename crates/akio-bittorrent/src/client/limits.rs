//! The client's peer filter and its bounds of connections, dials and bytes waiting for the disk
//! (ADR-192), shared by every torrent and changed at run time.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use super::RateLimits;

/// Decides whether a peer address may be talked to: `true` allows it. Called with the address
/// as the client sees it (an IPv4-mapped IPv6 address as IPv4), on I/O threads and under a
/// torrent's lock: keep it to a lookup, never block.
pub type PeerFilter = Arc<dyn Fn(&SocketAddr) -> bool + Send + Sync>;

/// The client's limits, read by [`Client::limits`](super::Client::limits) and changed in place
/// by [`Client::set_limits`](super::Client::set_limits). `#[non_exhaustive]`: start from
/// `Client::limits()` or `Limits::default()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Peer connections of every torrent together, handshaken (default 200). Past it an
    /// incoming connection is closed as it opens and no peer is dialed.
    pub max_conns: usize,
    /// Dials in progress at once, from the connect to the end of the handshake (default 32).
    pub max_half_open: usize,
    /// Connections per torrent, for torrents without their own (default 50).
    pub max_peers_per_torrent: usize,
    /// Upload slots per torrent besides the optimistic unchoke, for torrents without their own
    /// (default 4).
    pub upload_slots: usize,
    /// Bytes of downloaded pieces waiting to be hash-checked and written, every torrent
    /// together (default 64 MiB). Past it no block is requested from peers or web seeds until
    /// the disk catches up; blocks already asked for still arrive.
    pub disk_queue_bytes: u64,
    /// The client-wide rates (the same as [`Client::set_rate_limits`](super::Client::set_rate_limits)).
    pub rate_limits: RateLimits,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_conns: 200,
            max_half_open: 32,
            max_peers_per_torrent: 50,
            upload_slots: 4,
            disk_queue_bytes: 64 << 20,
            rate_limits: RateLimits::default(),
        }
    }
}

/// A torrent's own limits ([`Torrent::set_limits`](super::Torrent::set_limits)); `None` follows
/// the client's [`Limits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TorrentLimits {
    /// Connections of this torrent.
    pub max_peers: Option<usize>,
    /// Upload slots of this torrent besides the optimistic unchoke.
    pub upload_slots: Option<usize>,
    /// This torrent's rates (the client's apply as well).
    pub rate_limits: RateLimits,
}

/// The filter, the bounds and their counters.
pub(crate) struct Gate {
    filter: RwLock<Option<PeerFilter>>,
    max_conns: AtomicUsize,
    max_half_open: AtomicUsize,
    max_peers_per_torrent: AtomicUsize,
    upload_slots: AtomicUsize,
    disk_queue_bytes: AtomicU64,
    conns: AtomicUsize,
    half_open: AtomicUsize,
    disk_queued: AtomicU64,
}

impl Gate {
    pub(crate) fn new(filter: Option<PeerFilter>, l: &Limits) -> Arc<Gate> {
        Arc::new(Gate {
            filter: RwLock::new(filter),
            max_conns: AtomicUsize::new(l.max_conns),
            max_half_open: AtomicUsize::new(l.max_half_open),
            max_peers_per_torrent: AtomicUsize::new(l.max_peers_per_torrent),
            upload_slots: AtomicUsize::new(l.upload_slots),
            disk_queue_bytes: AtomicU64::new(l.disk_queue_bytes),
            conns: AtomicUsize::new(0),
            half_open: AtomicUsize::new(0),
            disk_queued: AtomicU64::new(0),
        })
    }

    pub(crate) fn set(&self, l: &Limits) {
        self.max_conns.store(l.max_conns, Ordering::Relaxed);
        self.max_half_open.store(l.max_half_open, Ordering::Relaxed);
        self.max_peers_per_torrent
            .store(l.max_peers_per_torrent, Ordering::Relaxed);
        self.upload_slots.store(l.upload_slots, Ordering::Relaxed);
        self.disk_queue_bytes
            .store(l.disk_queue_bytes, Ordering::Relaxed);
    }

    /// The limits but the rates.
    pub(crate) fn get(&self, rate_limits: RateLimits) -> Limits {
        Limits {
            max_conns: self.max_conns(),
            max_half_open: self.max_half_open.load(Ordering::Relaxed),
            max_peers_per_torrent: self.max_peers_per_torrent(),
            upload_slots: self.upload_slots(),
            disk_queue_bytes: self.disk_queue_bytes.load(Ordering::Relaxed),
            rate_limits,
        }
    }

    pub(crate) fn set_filter(&self, f: Option<PeerFilter>) {
        *self.filter.write().unwrap_or_else(|p| p.into_inner()) = f;
    }

    /// Whether the filter allows `addr` (a filter that panics refuses).
    pub(crate) fn allows(&self, addr: &SocketAddr) -> bool {
        let f = self
            .filter
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(f) = f else { return true };
        let a = crate::port::canonical(*addr);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&a))).unwrap_or(false)
    }

    pub(crate) fn max_conns(&self) -> usize {
        self.max_conns.load(Ordering::Relaxed)
    }

    pub(crate) fn max_peers_per_torrent(&self) -> usize {
        self.max_peers_per_torrent.load(Ordering::Relaxed)
    }

    pub(crate) fn upload_slots(&self) -> usize {
        self.upload_slots.load(Ordering::Relaxed)
    }

    /// Handshaken connections of every torrent.
    pub(crate) fn conns(&self) -> usize {
        self.conns.load(Ordering::Relaxed)
    }

    /// Dials in progress.
    pub(crate) fn half_open(&self) -> usize {
        self.half_open.load(Ordering::Relaxed)
    }

    /// Whether another connection may be taken.
    pub(crate) fn conn_room(&self) -> bool {
        self.conns() < self.max_conns()
    }

    /// A connection slot, held by the peer while it is connected.
    pub(crate) fn take_conn(self: &Arc<Self>) -> ConnSlot {
        self.conns.fetch_add(1, Ordering::Relaxed);
        ConnSlot(self.clone())
    }

    /// Reserves a dial, within both bounds; `None` when there is no room.
    pub(crate) fn reserve_dial(self: &Arc<Self>) -> Option<DialSlot> {
        let max = self.max_half_open.load(Ordering::Relaxed);
        let mut cur = self.half_open.load(Ordering::Relaxed);
        loop {
            if cur >= max || self.conns() + cur >= self.max_conns() {
                return None;
            }
            match self.half_open.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(DialSlot(self.clone())),
                Err(c) => cur = c,
            }
        }
    }

    /// Whether the pieces waiting for the disk reached their bound.
    pub(crate) fn disk_full(&self) -> bool {
        self.disk_queued.load(Ordering::Relaxed) >= self.disk_queue_bytes.load(Ordering::Relaxed)
    }

    /// Counts `n` bytes waiting for the disk until the returned guard is dropped.
    pub(crate) fn queue_disk(self: &Arc<Self>, n: u64) -> DiskBytes {
        self.disk_queued.fetch_add(n, Ordering::Relaxed);
        DiskBytes(self.clone(), n)
    }

    /// Bytes waiting for the disk.
    pub(crate) fn disk_queued(&self) -> u64 {
        self.disk_queued.load(Ordering::Relaxed)
    }
}

/// A connected peer's place in [`Limits::max_conns`].
pub(crate) struct ConnSlot(Arc<Gate>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.conns.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A dial's place in [`Limits::max_half_open`], until its handshake ends.
pub(crate) struct DialSlot(Arc<Gate>);

impl Drop for DialSlot {
    fn drop(&mut self) {
        self.0.half_open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A piece's bytes waiting for the disk.
pub(crate) struct DiskBytes(Arc<Gate>, u64);

impl Drop for DiskBytes {
    fn drop(&mut self) {
        self.0.disk_queued.fetch_sub(self.1, Ordering::Relaxed);
    }
}
