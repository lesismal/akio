//! Relaying between two connections, paced both ways (ADR-191).
//!
//! akio pushes what it reads to `on_data`, so a relay that sends it on to another connection
//! must pace itself: past a backlog on the other side it holds this side's reads, and lets them
//! go once that backlog fell back. [`Relay`] does it for both directions with read holds of its
//! own ([`HoldBy::Relay`]) and queue thresholds
//! ([`ConnInner::on_queued_below`]), so the application's [`hold_reads`](ConnInner::hold_reads)
//! and [`on_drain`](ConnInner::on_drain) stay its own, and reads resume at the low watermark
//! rather than once the other side's queue is empty.
//!
//! ```ignore
//! // The client's handler, once the upstream is connected:
//! let relay = Relay::of(&client, &upstream, RelayConfig::default());
//! // client on_data:   relay.forward(End::A, data);
//! // client on_eof:    relay.eof(End::A);
//! // client on_close:  relay.closed(End::A, err.as_ref());
//! // upstream handler: the same with End::B (akio's `relay::Peer`).
//! ```

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::{Conn, ConnInner, Error, Handler, HoldBy};

/// How a [`Relay`] paces its two directions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayConfig {
    /// Hold a side's reads while the other side has more than this queued: 256 KiB.
    pub high: usize,
    /// Let them go once the other side's queue is back to this: `high / 2`. Values above
    /// `high` act as `high`.
    pub low: usize,
    /// An idle timeout for both sides, counting what they send as activity too
    /// (`set_idle_counts_writes`), so a one-way transfer does not idle out its quiet side.
    /// `None` (the default): the connections keep the timeouts they have.
    pub idle_timeout: Option<Duration>,
    /// Pass a side's end of stream on to the other ([`Relay::eof`]): `true` (the default).
    /// `false`: a side's end of stream closes it, and the other side with it.
    pub half_close: bool,
}

impl Default for RelayConfig {
    fn default() -> RelayConfig {
        RelayConfig {
            high: RelayConfig::HIGH,
            low: RelayConfig::HIGH / 2,
            idle_timeout: None,
            half_close: true,
        }
    }
}

impl RelayConfig {
    /// The default high watermark: 256 KiB.
    pub const HIGH: usize = 256 << 10;

    /// Sets the high watermark, and the low one to half of it.
    #[must_use]
    pub fn watermark(mut self, high: usize) -> RelayConfig {
        self.high = high;
        self.low = high / 2;
        self
    }

    /// Sets the low watermark.
    #[must_use]
    pub fn low(mut self, low: usize) -> RelayConfig {
        self.low = low;
        self
    }

    /// Sets the idle timeout of both sides.
    #[must_use]
    pub fn idle_timeout(mut self, t: Option<Duration>) -> RelayConfig {
        self.idle_timeout = t;
        self
    }

    /// Sets whether a side's end of stream is passed on to the other ([`Relay::eof`]).
    #[must_use]
    pub fn half_close(mut self, on: bool) -> RelayConfig {
        self.half_close = on;
        self
    }
}

/// One side of a [`Relay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum End {
    /// The first connection given to [`Relay::new`] (usually the client).
    A,
    /// The second (usually the upstream).
    B,
}

impl End {
    /// The other side.
    #[must_use]
    pub fn other(self) -> End {
        match self {
            End::A => End::B,
            End::B => End::A,
        }
    }

    fn index(self) -> usize {
        match self {
            End::A => 0,
            End::B => 1,
        }
    }

    fn bit(self) -> u8 {
        1 << self.index()
    }
}

/// One direction: what one side reads, sent to the other. Not padded to a cache line of its own:
/// that made every tunnel's relay 160 bytes larger (ADR-191, memory per tunnel).
#[derive(Default)]
struct Dir {
    /// The reading side is held until the other side's queue falls to `low`. Taken only when
    /// the backlog crosses `high`, and by the release: it orders "set and hold" against "clear
    /// and release", so a release never lifts a newer hold.
    held: Mutex<bool>,
    /// Bytes relayed this way.
    bytes: AtomicU64,
}

/// A relay between two connections, paced both ways: while one side has more than
/// [`RelayConfig::high`] queued, the other side's reads are held ([`HoldBy::Relay`]), until
/// that queue is back to [`RelayConfig::low`].
///
/// Both connections are marked relayed ([`ConnInner::set_relayed`]): this pacing stands in for
/// the engine's own write backpressure, which would stop reading a side because the *other*
/// side's data is queued on it, and hang a peer that only reads once its writes go through.
pub struct Relay {
    ends: [Arc<ConnInner>; 2],
    high: usize,
    low: usize,
    half_close: bool,
    /// The sides whose end of stream came ([`End::bit`]).
    eofs: AtomicU8,
    dirs: [Dir; 2],
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("a", &self.ends[0].id())
            .field("b", &self.ends[1].id())
            .field("high", &self.high)
            .field("low", &self.low)
            .finish_non_exhaustive()
    }
}

impl Relay {
    /// A relay between `a` and `b`: marks both relayed and applies `cfg.idle_timeout`.
    #[must_use]
    pub fn new(a: &Arc<ConnInner>, b: &Arc<ConnInner>, cfg: RelayConfig) -> Arc<Relay> {
        for c in [a, b] {
            c.set_relayed(true);
            if let Some(t) = cfg.idle_timeout {
                // Unsupported backends keep the engine's timeout; a closed side ends the relay.
                let _ = c.set_idle_timeout(Some(t));
                let _ = c.set_idle_counts_writes(true);
            }
        }
        Arc::new(Relay {
            ends: [a.clone(), b.clone()],
            high: cfg.high,
            low: cfg.low.min(cfg.high),
            half_close: cfg.half_close,
            eofs: AtomicU8::new(0),
            dirs: [Dir::default(), Dir::default()],
        })
    }

    /// [`new`](Self::new) for two typed connections.
    #[must_use]
    pub fn of<A: Handler, B: Handler>(a: &Conn<A>, b: &Conn<B>, cfg: RelayConfig) -> Arc<Relay> {
        Relay::new(a.inner(), b.inner(), cfg)
    }

    /// The connection at `end`.
    #[must_use]
    pub fn conn(&self, end: End) -> &Arc<ConnInner> {
        &self.ends[end.index()]
    }

    /// Sends what `from` read to the other side, holding `from`'s reads while the other side
    /// is backed up. Call it from `from`'s `on_data`. When the send fails (the other side is
    /// closed, or over its queue bound), `from` closes once what it has queued is written.
    pub fn forward(self: &Arc<Self>, from: End, data: &[u8]) {
        let to = self.conn(from.other());
        let Ok(queued) = to.send_and_queued(data) else {
            self.conn(from).close_after_send();
            return;
        };
        self.sent(from, to, data.len(), queued);
    }

    /// [`forward`](Self::forward) of an owned buffer, which is queued without a copy.
    pub fn forward_owned(self: &Arc<Self>, from: End, data: Vec<u8>) {
        let to = self.conn(from.other());
        let n = data.len();
        let Ok(queued) = to.send_owned_and_queued(data) else {
            self.conn(from).close_after_send();
            return;
        };
        self.sent(from, to, n, queued);
    }

    #[inline]
    fn sent(self: &Arc<Self>, from: End, to: &ConnInner, n: usize, queued: usize) {
        let dir = &self.dirs[from.index()];
        dir.bytes.fetch_add(n as u64, Ordering::Relaxed);
        if queued <= self.high {
            return;
        }
        self.pause(from, to);
    }

    #[cold]
    fn pause(self: &Arc<Self>, from: End, to: &ConnInner) {
        {
            let mut held = self.dirs[from.index()]
                .held
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *held {
                return;
            }
            *held = true;
            self.conn(from).hold_reads_for(HoldBy::Relay, true);
        }
        // Registered only once the hold is on, so that a release coming at once lifts it.
        let me = Arc::clone(self);
        if !to.on_queued_below(self.low, Box::new(move || me.release(from))) {
            self.release(from);
        }
    }

    fn release(&self, from: End) {
        let mut held = self.dirs[from.index()]
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *held = false;
        self.conn(from).hold_reads_for(HoldBy::Relay, false);
    }

    /// `from`'s peer finished sending: call it from `from`'s `on_eof`. The other side's send
    /// direction is shut once what `from` relayed to it is written
    /// ([`shutdown_write_after_send`](ConnInner::shutdown_write_after_send)), and `from` stays
    /// open, so the other side's replies still reach it. Once both sides' ends of stream came,
    /// both close as soon as their queues are written.
    ///
    /// With [`RelayConfig::half_close`] off, or when the other side cannot shut its send
    /// direction alone ([`ConnInner::can_half_close`]: a datagram or virtual connection, kernel
    /// TLS), `from` closes once what it owes is written, as a handler without `on_eof` does,
    /// and its close closes the other side ([`closed`](Self::closed)).
    #[cold]
    pub fn eof(&self, from: End) {
        let to = self.conn(from.other());
        if !self.half_close || !to.can_half_close() {
            self.conn(from).close_after_responses();
            return;
        }
        to.shutdown_write_after_send();
        let both = End::A.bit() | End::B.bit();
        if self.eofs.fetch_or(from.bit(), Ordering::AcqRel) | from.bit() == both {
            for c in &self.ends {
                c.close_after_send();
            }
        }
    }

    /// `from` closed: call it from its `on_close`. The other side closes once what it has
    /// queued (what `from` sent last) is written.
    pub fn closed(&self, from: End, _err: Option<&Error>) {
        self.conn(from.other()).close_after_send();
    }

    /// Bytes relayed from `from` to the other side so far (for access logs).
    #[must_use]
    pub fn bytes(&self, from: End) -> u64 {
        self.dirs[from.index()].bytes.load(Ordering::Relaxed)
    }

    /// Whether the relay holds `from`'s reads now (tests, diagnostics).
    #[must_use]
    pub fn holding(&self, from: End) -> bool {
        *self.dirs[from.index()]
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One side of a relay whose other side is not connected yet (an upstream being dialed): its
/// reads are held ([`HoldBy::Relay`]), and what it read already is kept, up to
/// [`RelayConfig::high`] bytes, to go out first once the other side opens.
///
/// The side's handler passes what it reads to [`forward`](Self::forward) until it ends, before
/// and after the other side opened alike: the data goes out in the order it was read.
pub struct Pending {
    a: Arc<ConnInner>,
    cfg: RelayConfig,
    state: Mutex<Early>,
}

#[derive(Default)]
struct Early {
    buf: Vec<u8>,
    /// Set by [`Pending::open`].
    relay: Option<Arc<Relay>>,
    /// Opened or failed.
    settled: bool,
    /// `a`'s end of stream came before the relay opened ([`Pending::eof`]).
    eof: bool,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("a", &self.a.id())
            .finish_non_exhaustive()
    }
}

impl Pending {
    /// Holds `a`'s reads until [`open`](Self::open) or [`fail`](Self::fail). `a` is marked
    /// relayed at once, so its own queue does not pause its reads meanwhile.
    #[must_use]
    pub fn new(a: &Arc<ConnInner>, cfg: RelayConfig) -> Arc<Pending> {
        a.set_relayed(true);
        a.hold_reads_for(HoldBy::Relay, true);
        Arc::new(Pending {
            a: a.clone(),
            cfg,
            state: Mutex::new(Early::default()),
        })
    }

    /// [`new`](Self::new) for a typed connection.
    #[must_use]
    pub fn of<H: Handler>(a: &Conn<H>, cfg: RelayConfig) -> Arc<Pending> {
        Pending::new(a.inner(), cfg)
    }

    /// The side waiting for its peer.
    #[must_use]
    pub fn conn(&self) -> &Arc<ConnInner> {
        &self.a
    }

    /// The relay, once [`open`](Self::open)ed.
    #[must_use]
    pub fn relay(&self) -> Option<Arc<Relay>> {
        self.lock().relay.clone()
    }

    /// Keeps `data`, read on `a` before the other side opened (reads are held, but a read may
    /// have completed already). `false`, with nothing kept, past [`RelayConfig::high`] bytes in
    /// all or after [`fail`](Self::fail): the caller closes `a`. Once opened, `data` is
    /// forwarded through the relay.
    pub fn early(&self, data: &[u8]) -> bool {
        let mut e = self.lock();
        if let Some(r) = &e.relay {
            let r = r.clone();
            drop(e);
            r.forward(End::A, data);
            return true;
        }
        if e.settled || e.buf.len() + data.len() > self.cfg.high {
            return false;
        }
        e.buf.extend_from_slice(data);
        true
    }

    /// What `a` read: forwarded once opened, kept before ([`early`](Self::early)); past the
    /// bound, or after a failure, `a` is closed.
    pub fn forward(&self, data: &[u8]) {
        if !self.early(data) {
            self.a.close();
        }
    }

    /// The other side `b` is connected: sends the early data to it, ahead of anything `a`
    /// reads later, and lets `a`'s reads go. Returns the relay, or `None` when settled already
    /// (failed, or opened before) or `a` is gone; `b` is then the caller's to close.
    pub fn open(&self, b: &Arc<ConnInner>) -> Option<Arc<Relay>> {
        let mut e = self.lock();
        if e.settled || !self.a.is_open() {
            e.settled = true;
            return None;
        }
        e.settled = true;
        let relay = Relay::new(&self.a, b, self.cfg.clone());
        e.relay = Some(relay.clone());
        let early = std::mem::take(&mut e.buf);
        // Let go before the early data goes out, so that the relay's own hold, if that data
        // backs `b` up, is not undone; a read that comes meanwhile waits for the lock above.
        self.a.hold_reads_for(HoldBy::Relay, false);
        if !early.is_empty() {
            relay.forward_owned(End::A, early);
        }
        let eof = e.eof;
        drop(e);
        if eof {
            relay.eof(End::A);
        }
        Some(relay)
    }

    /// The other side could not be connected: `a` closes once what it has queued (a failure
    /// reply, say) is written; early data is dropped. Nothing once settled.
    pub fn fail(&self) {
        let early = {
            let mut e = self.lock();
            if e.settled {
                return;
            }
            e.settled = true;
            std::mem::take(&mut e.buf)
        };
        drop(early);
        self.a.close_after_send();
    }

    /// `a`'s peer finished sending: call it from `a`'s `on_eof`. Once opened, the relay passes
    /// it on ([`Relay::eof`]); before, it is passed on once the other side opens, after the
    /// early data. After a failure `a` is closing already.
    pub fn eof(&self) {
        let relay = {
            let mut e = self.lock();
            if e.relay.is_none() {
                if e.settled {
                    drop(e);
                    self.a.close_after_responses();
                } else {
                    e.eof = true;
                }
                return;
            }
            e.relay.clone()
        };
        if let Some(r) = relay {
            r.eof(End::A);
        }
    }

    /// `a` closed: call it from its `on_close`. Once opened, the other side closes once what
    /// it has queued is written ([`Relay::closed`]); before, the dial's connection is closed as
    /// soon as it opens ([`open`](Self::open) returns `None`).
    pub fn closed(&self) {
        let relay = {
            let mut e = self.lock();
            e.settled = true;
            e.buf = Vec::new();
            e.relay.clone()
        };
        if let Some(r) = relay {
            r.closed(End::A, None);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Early> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
