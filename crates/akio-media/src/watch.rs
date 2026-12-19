//! Connection deadlines for the TCP media servers (RTMP, RTSP): a handshake (or first request)
//! deadline, an idle deadline on received bytes, and a deadline for a message once its first
//! bytes arrived (a peer trickling a byte at a time must not keep a half-received request
//! alive). The I/O thread only stores timestamps; checks run on the media timer thread, a few
//! times per deadline, and close the connection when one passed.

use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use akio_core::ConnInner;

/// Deadlines of one connection; `Duration::ZERO` disables one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadlines {
    /// From accept until [`Watch::ready`].
    pub handshake: Duration,
    /// Without received bytes (while not [`Watch::set_exempt`]); [`Watch::set_idle`] changes
    /// it.
    pub idle: Duration,
    /// From the first byte of a message until it is complete ([`Watch::set_partial`]).
    pub message: Duration,
    /// From accept until [`Watch::started`] (an RTMP client's first publish or play).
    pub start: Duration,
}

/// Shared between the connection's handler and the timer thread.
#[derive(Debug)]
pub(crate) struct Watch {
    start: Instant,
    /// Milliseconds since `start` of the last read.
    last: AtomicU64,
    /// Milliseconds since `start` until which media may still extend the idle deadline after
    /// a successfully authorized request. Zero: no media touch is authorized.
    authorized_until: AtomicU64,
    /// Milliseconds since `start` (+1) when the pending partial message began; 0: none.
    partial: AtomicU64,
    ready: AtomicBool,
    started: AtomicBool,
    exempt: AtomicBool,
    /// The idle deadline in milliseconds (0: none).
    idle: AtomicU64,
    /// The check timer runs (it stops while no deadline is active).
    armed: AtomicBool,
    /// The check timer's epoch: a timer of an older one stops ([`Watch::set_idle`]
    /// starts a new one when the idle deadline shortens).
    epoch: AtomicU64,
    conn: Weak<ConnInner>,
    /// The handshake and message deadlines (`idle` is the field above).
    d: Deadlines,
}

impl Watch {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Bytes arrived.
    pub(crate) fn touch(&self) {
        self.last.store(self.now_ms(), Ordering::Relaxed);
    }

    /// A gate-approved request: refresh the idle deadline and allow media to do so until
    /// `window` passes. A zero window keeps the authorization for the connection's lifetime.
    pub(crate) fn authorize_touch(&self, window: Duration) {
        let now = self.now_ms();
        self.last.store(now, Ordering::Relaxed);
        self.authorized_until.store(
            if window.is_zero() {
                u64::MAX
            } else {
                now.saturating_add(window.as_millis() as u64)
            },
            Ordering::Relaxed,
        );
    }

    /// Media or RTCP arrived: it keeps the session alive only while the last gate-approved
    /// request's authorization window is still open.
    pub(crate) fn touch_authorized(&self) {
        let now = self.now_ms();
        if now < self.authorized_until.load(Ordering::Relaxed) {
            self.last.store(now, Ordering::Relaxed);
        }
    }

    /// The handshake is done (the handshake deadline no longer applies).
    pub(crate) fn ready(&self) {
        self.ready.store(true, Ordering::Relaxed);
    }

    /// The connection publishes or plays (the start deadline no longer applies).
    pub(crate) fn started(&self) {
        self.started.store(true, Ordering::Relaxed);
    }

    /// Whether a partial message is held (its deadline starts with the first such call).
    pub(crate) fn set_partial(&self, pending: bool) {
        if !pending {
            self.partial.store(0, Ordering::Relaxed);
        } else if self.partial.load(Ordering::Relaxed) == 0 {
            self.partial.store(self.now_ms() + 1, Ordering::Relaxed);
        }
    }

    /// Exempts the connection from the idle deadline (a player that legitimately sends
    /// nothing; stalled players are bounded by the engine's write timeout).
    pub(crate) fn set_exempt(&self, exempt: bool) {
        self.exempt.store(exempt, Ordering::Relaxed);
        if !exempt {
            self.touch();
        }
    }

    /// Changes the idle deadline (`Duration::ZERO` disables it), counted from the last read.
    pub(crate) fn set_idle(self: &Arc<Self>, idle: Duration) {
        let new = idle.as_millis() as u64;
        let old = self.idle.swap(new, Ordering::Relaxed);
        if new == 0 {
            return;
        }
        if old == 0 || new < old {
            // A running timer may check too seldom for the shorter deadline: a new one
            // replaces it.
            self.armed.store(true, Ordering::Release);
            let g = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
            arm(Arc::downgrade(self), g);
        } else if !self.armed.swap(true, Ordering::AcqRel) {
            arm(Arc::downgrade(self), self.epoch.load(Ordering::Acquire));
        }
    }

    /// The deadlines in force.
    fn deadlines(&self) -> Deadlines {
        Deadlines {
            idle: Duration::from_millis(self.idle.load(Ordering::Relaxed)),
            ..self.d
        }
    }

    /// Whether a deadline is active (the handshake's until [`ready`](Self::ready), the start's
    /// until [`started`](Self::started)).
    fn active(&self) -> bool {
        let d = self.deadlines();
        !d.idle.is_zero()
            || !d.message.is_zero()
            || (!d.handshake.is_zero() && !self.ready.load(Ordering::Relaxed))
            || (!d.start.is_zero() && !self.started.load(Ordering::Relaxed))
    }

    /// Whether a deadline passed.
    fn expired(&self, d: &Deadlines) -> bool {
        let now = self.now_ms();
        let ms = |t: Duration| t.as_millis() as u64;
        if !self.ready.load(Ordering::Relaxed) && !d.handshake.is_zero() && now >= ms(d.handshake) {
            return true;
        }
        if !self.started.load(Ordering::Relaxed) && !d.start.is_zero() && now >= ms(d.start) {
            return true;
        }
        let p = self.partial.load(Ordering::Relaxed);
        if p != 0 && !d.message.is_zero() && now + 1 >= p + ms(d.message) {
            return true;
        }
        let last = self.last.load(Ordering::Relaxed);
        !self.exempt.load(Ordering::Relaxed) && !d.idle.is_zero() && now >= last + ms(d.idle)
    }
}

/// Starts watching `conn` with `d`; the returned handle is updated by the connection's handler.
pub(crate) fn watch(conn: &Arc<ConnInner>, d: Deadlines) -> Arc<Watch> {
    let w = Arc::new(Watch {
        start: Instant::now(),
        last: AtomicU64::new(0),
        authorized_until: AtomicU64::new(0),
        partial: AtomicU64::new(0),
        ready: AtomicBool::new(false),
        started: AtomicBool::new(false),
        exempt: AtomicBool::new(false),
        idle: AtomicU64::new(d.idle.as_millis() as u64),
        armed: AtomicBool::new(false),
        epoch: AtomicU64::new(0),
        conn: Arc::downgrade(conn),
        d,
    });
    if w.active() {
        w.armed.store(true, Ordering::Relaxed);
        arm(Arc::downgrade(&w), 0);
    }
    w
}

/// The check period: a quarter of the shortest active deadline (deadlines fire up to 25 %
/// late), at least 10 ms.
fn period(w: &Watch, d: &Deadlines) -> Duration {
    let mut p = d.idle;
    for t in [
        d.message,
        if w.ready.load(Ordering::Relaxed) {
            Duration::ZERO
        } else {
            d.handshake
        },
        if w.started.load(Ordering::Relaxed) {
            Duration::ZERO
        } else {
            d.start
        },
    ] {
        if !t.is_zero() && (p.is_zero() || t < p) {
            p = t;
        }
    }
    (p / 4).max(Duration::from_millis(10))
}

fn arm(w: Weak<Watch>, epoch: u64) {
    let Some(ws) = w.upgrade() else { return };
    let every = period(&ws, &ws.deadlines());
    drop(ws);
    crate::timer::after(every, move || {
        let Some(ws) = w.upgrade() else { return };
        if ws.epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        let Some(c) = ws.conn.upgrade() else { return };
        if !c.is_open() {
            return;
        }
        if ws.expired(&ws.deadlines()) {
            c.close();
            return;
        }
        if !ws.active() {
            // Nothing to watch: stop, unless a deadline came back meanwhile
            // ([`Watch::set_idle`] arms again when it finds the timer stopped).
            ws.armed.store(false, Ordering::Release);
            if !ws.active() || ws.armed.swap(true, Ordering::AcqRel) {
                return;
            }
        }
        drop((c, ws));
        arm(w, epoch);
    });
}
