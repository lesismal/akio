//! Timers that run on the I/O loop that set them (ADR-103).
//!
//! [`after`] schedules a closure on the **calling** I/O thread's own timer wheel: no lock, no
//! other thread, no wakeup. When it is due, the loop runs it on that same thread, between two
//! polls, like any other callback. A handler that wants to answer later ("reply in 10 ms", a
//! retry, a per-request deadline) sets one from its callback and sends from the timer, so the
//! response is written by the thread that owns the connection.
//!
//! The closure need not be `Send`: it never leaves the thread. Only I/O threads have a wheel;
//! anywhere else [`after`] returns [`Error::Closed`] (use the logical pool and a channel, or a
//! thread of your own, there).
//!
//! Timing: a timer never fires early; it fires on the first loop iteration at least `delay`
//! later, normally within a millisecond (the wheel counts milliseconds), later if the thread is
//! busy. Timers still pending when the loop exits are dropped without running.
//!
//! **Off the I/O threads**, [`after_send`] (ADR-154) runs a `Send` closure on akio's one
//! process-wide timer thread (`akio-timer`, started on first use), and [`SendTimer::cancel`]
//! works from any thread. It is for control-plane code with no loop of its own (health probes
//! and their deadlines, periodic sweeps, refreshes); its jobs must be quick and must not block,
//! since they share the thread: a job that has real work to do posts it elsewhere (to a
//! connection's loop with `Conn::run_on_loop`, to a pool, to a channel). On an I/O thread,
//! [`after`] is cheaper (no lock, no other thread).
//!
//! ```
//! use std::time::Duration;
//! let (tx, rx) = std::sync::mpsc::channel();
//! let t = akio_core::timer::after_send(Duration::from_millis(5), move || {
//!     let _ = tx.send("fired");
//! })
//! .expect("overloaded");
//! assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok("fired"));
//! assert!(!t.cancel(), "it already ran");
//! ```
//!
//! ```no_run
//! use std::time::Duration;
//! # fn demo(c: &akio_core::Conn<impl akio_core::Handler>) {
//! let c = c.clone();
//! let _ = akio_core::timer::after(Duration::from_millis(10), move || {
//!     let _ = c.send(b"later\n");
//! });
//! # }
//! ```
//!
//! Guide: [Timers](https://lesismal.github.io/akio/en/concepts/timers.html)
//! (中文: [定时器](https://lesismal.github.io/akio/zh-CN/concepts/timers.html)).

use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use akio_timer::{TimerId, Wheel};

use crate::{Error, Result};

mod send;
pub use send::{MAX_SEND_TIMERS, SendTimer};

/// Runs `f` once `delay` has passed, on akio's process-wide timer thread, whatever the calling
/// thread (ADR-154; see the [module docs](self)). Never blocks for long: it takes the timers'
/// lock for one insert (and starts the thread on first use, or after it left idle).
///
/// `f` must be quick and must not block: every timer of the process runs on that one thread.
/// It never runs early; it runs once the thread gets to it, normally within a millisecond. A
/// panic in `f` is caught and logged; the thread goes on. A delay over [`MAX_DELAY`] is clamped
/// to it. Timers still pending when the process exits do not run.
///
/// Errors: [`Error::Overloaded`] when [`MAX_SEND_TIMERS`] timers are pending (`f` is dropped
/// unrun); [`Error::Io`] when the timer thread cannot be started.
pub fn after_send(delay: Duration, f: impl FnOnce() + Send + 'static) -> Result<SendTimer> {
    send::after_send(delay, Box::new(f))
}

/// Timers one loop may hold at once; past it [`after`] returns [`Error::Overloaded`].
pub const MAX_TIMERS_PER_LOOP: usize = 1 << 20;

/// The longest delay accepted (about 49 days); longer ones are clamped to it.
pub const MAX_DELAY: Duration = Duration::from_millis(u32::MAX as u64);

type Job = Box<dyn FnOnce()>;

/// Tick resolution of a loop's timer wheel (250 µs: 4 ticks/ms, ~70 min per 4-level span
/// before the overflow list). Finer ticks reduce quantization overshoot and split synchronized
/// bursts into smaller waves.
const TICK_NS: u64 = 250_000;

/// A loop's wheel: ticks are [`TICK_NS`] nanoseconds since `epoch`.
struct LoopTimers {
    /// Distinguishes this installation from any other (a loop that exited, another thread).
    uid: u64,
    epoch: Instant,
    wheel: Wheel<Job>,
    /// Jobs taken off the wheel and not run yet (kept to reuse the allocation).
    due: VecDeque<Job>,
    /// Reusable chunk buffer drained from `due` when firing with a budget.
    batch: Vec<Job>,
}

static NEXT_UID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static TIMERS: RefCell<Option<LoopTimers>> = const { RefCell::new(None) };
    /// The uid of the wheel installed on this thread (0: none), readable without a borrow.
    static UID: Cell<u64> = const { Cell::new(0) };
    /// The batch of due timers [`fire`] is running on this thread (0: none), and the last
    /// batch number handed out here.
    static FIRING: Cell<u64> = const { Cell::new(0) };
    static BATCHES: Cell<u64> = const { Cell::new(0) };
}

/// The batch of due loop timers this thread is running, or 0 outside one: each call of
/// [`fire`] that runs timers is a new batch, with a number of its own on this thread. A batch's
/// timers run one after the other within microseconds, so they may share what is read once per
/// batch: akio-http reads the clock for the `Date` of their responses once (ADR-229).
#[doc(hidden)]
pub fn firing() -> u64 {
    FIRING.with(Cell::get)
}

/// A pending timer set by [`after`]. Dropping it does **not** cancel the timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "dropping a Timer does not cancel it; bind it to `_` if that is intended"]
pub struct Timer {
    uid: u64,
    id: TimerId,
}

impl Timer {
    /// Cancels the timer: its closure is dropped without running. `true` if it was still
    /// pending; `false` if it already ran, was cancelled, or this is not the thread that set it.
    pub fn cancel(self) -> bool {
        if UID.with(Cell::get) != self.uid {
            return false;
        }
        let job = TIMERS.with(|t| {
            let mut g = t.try_borrow_mut().ok()?;
            g.as_mut()?.wheel.cancel(self.id)
        });
        // Dropped outside the borrow: its destructor may set or cancel timers.
        job.is_some()
    }
}

/// Runs `f` on this I/O thread once `delay` has passed (see the [module docs](self)).
///
/// Returns [`Error::Closed`] when the calling thread is not an I/O thread (or its loop is
/// exiting), [`Error::Overloaded`] when the loop already holds [`MAX_TIMERS_PER_LOOP`] timers.
/// A delay over [`MAX_DELAY`] is clamped to it.
pub fn after(delay: Duration, f: impl FnOnce() + 'static) -> Result<Timer> {
    let job: Job = Box::new(f);
    // On failure the job comes back and is dropped here, outside the borrow: its destructor
    // may touch timers.
    TIMERS
        .with(|t| {
            let Ok(mut g) = t.try_borrow_mut() else {
                return Err((Error::Closed, job));
            };
            let Some(t) = g.as_mut() else {
                return Err((Error::Closed, job));
            };
            if t.wheel.len() >= MAX_TIMERS_PER_LOOP {
                return Err((Error::Overloaded, job));
            }
            let now = t.epoch.elapsed();
            if t.wheel.is_empty() {
                // An idle wheel's clock is not advanced; catch it up first, or the next
                // `advance` would step through every tick since it was last used.
                let now_tick = (now.as_nanos() / u128::from(TICK_NS)) as u64;
                t.wheel.advance(now_tick, |_| {});
            }
            // The first tick at or after `now + delay`: never early.
            let at = now + delay.min(MAX_DELAY);
            let at_ns = at.as_nanos();
            let tick =
                (at_ns / u128::from(TICK_NS)) as u64 + u64::from(at_ns % u128::from(TICK_NS) != 0);
            let id = t.wheel.schedule(tick, job);
            Ok(Timer { uid: t.uid, id })
        })
        .map_err(|(e, _job)| e)
}

/// Whether the calling thread is an I/O thread with a timer wheel ([`after`] works here).
pub fn on_loop() -> bool {
    UID.with(Cell::get) != 0
}

/// Backends: gives the calling loop thread its timer wheel (once, before its first poll).
#[doc(hidden)]
pub fn install() {
    let uid = NEXT_UID.fetch_add(1, Ordering::Relaxed);
    let old = TIMERS.with(|t| {
        t.borrow_mut().replace(LoopTimers {
            uid,
            epoch: Instant::now(),
            wheel: Wheel::new(0),
            due: VecDeque::new(),
            batch: Vec::new(),
        })
    });
    UID.with(|u| u.set(uid));
    drop(old);
}

/// Backends: removes the calling thread's wheel when its loop exits; pending timers are dropped
/// without running.
#[doc(hidden)]
pub fn uninstall() {
    UID.with(|u| u.set(0));
    let old = TIMERS.with(|t| t.borrow_mut().take());
    drop(old); // destructors run with the wheel already gone: `after` from them fails cleanly
}

/// Backends: how long the loop may sleep before the next timer is due (`None`: no timer).
/// Returns [`Duration::ZERO`] when previously collected due timers are waiting for their turn
/// (see [`fire_budget`]), and otherwise the exact remaining duration until the next tick.
#[doc(hidden)]
pub fn next_wait() -> Option<Duration> {
    if UID.with(Cell::get) == 0 {
        return None;
    }
    TIMERS.with(|t| {
        let t = t.try_borrow().ok()?;
        let t = t.as_ref()?;
        if !t.due.is_empty() {
            return Some(Duration::ZERO);
        }
        let next = t.wheel.next_deadline()?;
        let target_ns = u128::from(next).saturating_mul(u128::from(TICK_NS));
        let left_ns = target_ns.saturating_sub(t.epoch.elapsed().as_nanos());
        Some(Duration::from_nanos(
            u64::try_from(left_ns).unwrap_or(u64::MAX),
        ))
    })
}

/// Backends: runs every timer that is due, on the calling loop thread; returns how many ran.
/// A timer's panic is caught and logged; the others still run.
#[doc(hidden)]
pub fn fire() -> usize {
    fire_budget(usize::MAX).0
}

/// Backends: runs at most `max` due timers on the calling loop thread, returning
/// `(ran, more_due)`. Leaving excess due timers queued lets an event loop interleave
/// non-blocking I/O polling with large synchronized timer waves instead of stalling incoming
/// requests while thousands of timers run back to back.
#[doc(hidden)]
pub fn fire_budget(max: usize) -> (usize, bool) {
    if UID.with(Cell::get) == 0 || max == 0 {
        return (0, false);
    }
    let (mut batch, more) = TIMERS.with(|t| {
        let mut g = t.borrow_mut();
        let Some(t) = g.as_mut() else {
            return (Vec::new(), false);
        };
        if !t.wheel.is_empty() {
            let now = (t.epoch.elapsed().as_nanos() / u128::from(TICK_NS)) as u64;
            let due = &mut t.due;
            t.wheel.advance(now, |j| due.push_back(j));
        }
        if t.due.is_empty() {
            return (Vec::new(), false);
        }
        let take = t.due.len().min(max);
        let mut batch = std::mem::take(&mut t.batch);
        batch.clear();
        batch.reserve(take);
        for _ in 0..take {
            if let Some(j) = t.due.pop_front() {
                batch.push(j);
            }
        }
        if t.due.is_empty() && t.due.capacity() > 4096 {
            t.due.shrink_to(1024);
        }
        let more = !t.due.is_empty();
        (batch, more)
    });
    let n = batch.len();
    if n == 0 {
        return (0, more);
    }
    // Run with the wheel released: a job may set or cancel timers. A job's panic is caught,
    // so the batch always ends here.
    let batch_id = BATCHES.with(|b| {
        b.set(b.get().wrapping_add(1).max(1));
        b.get()
    });
    let outer = FIRING.with(|f| f.replace(batch_id));
    for job in batch.drain(..) {
        if catch_unwind(AssertUnwindSafe(job)).is_err() {
            crate::telemetry::log_or_stderr(
                akio_log::Level::Error,
                format_args!("a loop timer panicked; the loop goes on"),
            );
        }
    }
    FIRING.with(|f| f.set(outer));
    TIMERS.with(|t| {
        if let Some(t) = t.borrow_mut().as_mut() {
            if t.batch.capacity() < batch.capacity() && batch.capacity() <= 4096 {
                t.batch = batch;
            }
        }
    });
    (n, more)
}

/// The timeout a loop should poll with: the shorter of its own `timeout` and [`next_wait`].
#[doc(hidden)]
pub fn poll_timeout(timeout: Option<Duration>) -> Option<Duration> {
    match (timeout, next_wait()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    fn run_until(cond: impl Fn() -> bool, limit: Duration) {
        let start = Instant::now();
        while !cond() {
            assert!(start.elapsed() < limit, "timed out");
            std::thread::sleep(next_wait().unwrap_or(Duration::from_millis(1)));
            fire();
        }
    }

    #[test]
    fn not_on_a_loop() {
        std::thread::spawn(|| {
            assert!(!on_loop());
            assert!(matches!(after(Duration::ZERO, || {}), Err(Error::Closed)));
            assert_eq!(next_wait(), None);
            assert_eq!(fire(), 0);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn batches_are_numbered() {
        std::thread::spawn(|| {
            install();
            assert_eq!(firing(), 0);
            let seen = Rc::new(RefCell::new(Vec::new()));
            // Two timers due together run in one batch; a later one in another.
            for ms in [0u64, 0] {
                let seen = seen.clone();
                let _ = after(Duration::from_millis(ms), move || {
                    seen.borrow_mut().push(firing());
                })
                .unwrap();
            }
            run_until(|| seen.borrow().len() == 2, Duration::from_secs(5));
            assert_eq!(firing(), 0);
            let s = seen.clone();
            let _ = after(Duration::from_millis(1), move || {
                s.borrow_mut().push(firing());
            })
            .unwrap();
            run_until(|| seen.borrow().len() == 3, Duration::from_secs(5));
            let b = seen.borrow();
            assert!(b[0] != 0 && b[0] == b[1], "{b:?}");
            assert!(b[2] != 0 && b[2] != b[0], "{b:?}");
            assert_eq!(firing(), 0);
            uninstall();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn fires_in_order_and_never_early() {
        std::thread::spawn(|| {
            install();
            assert!(on_loop());
            let log = Rc::new(RefCell::new(Vec::new()));
            let start = Instant::now();
            let scale = if cfg!(miri) { 10 } else { 1 };
            for (i, ms) in [30u64, 5, 15, 0].into_iter().enumerate() {
                let ms = ms * scale;
                let log = log.clone();
                let _ = after(Duration::from_millis(ms), move || {
                    assert!(start.elapsed() >= Duration::from_millis(ms));
                    log.borrow_mut().push(i);
                })
                .unwrap();
            }
            run_until(|| log.borrow().len() == 4, Duration::from_secs(5));
            assert_eq!(*log.borrow(), [3, 1, 2, 0]);
            assert_eq!(next_wait(), None);
            uninstall();
            assert!(!on_loop());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn cancel_and_rearm_from_a_timer() {
        std::thread::spawn(|| {
            install();
            let hits = Rc::new(Cell::new(0));
            let h = hits.clone();
            let t = after(Duration::from_millis(1), move || h.set(h.get() + 100)).unwrap();
            assert!(t.cancel());
            assert!(!t.cancel());
            let h = hits.clone();
            let _ = after(Duration::from_millis(1), move || {
                h.set(h.get() + 1);
                // Set from inside a timer: runs on a later iteration.
                let _ = after(Duration::from_millis(1), move || h.set(h.get() + 1)).unwrap();
            })
            .unwrap();
            run_until(|| hits.get() == 2, Duration::from_secs(5));
            // A handle is only good on its own thread.
            let other = after(Duration::from_secs(60), || {}).unwrap();
            assert!(!std::thread::spawn(move || other.cancel()).join().unwrap());
            assert!(other.cancel());
            uninstall();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_panicking_timer_does_not_stop_the_others() {
        std::thread::spawn(|| {
            install();
            let ok = Rc::new(Cell::new(false));
            let o = ok.clone();
            let _ = after(Duration::ZERO, || panic!("boom")).unwrap();
            let _ = after(Duration::ZERO, move || o.set(true)).unwrap();
            run_until(|| ok.get(), Duration::from_secs(5));
            uninstall();
        })
        .join()
        .unwrap();
    }

    #[test]
    fn pending_timers_are_dropped_at_exit_and_idle_wheel_catches_up() {
        std::thread::spawn(|| {
            install();
            struct Flag(Rc<Cell<bool>>);
            impl Drop for Flag {
                fn drop(&mut self) {
                    self.0.set(true);
                    // The wheel is gone by now: setting a timer fails, it does not panic.
                    assert!(after(Duration::ZERO, || {}).is_err());
                }
            }
            // Idle for a while, then a short timer still fires promptly.
            std::thread::sleep(Duration::from_millis(20));
            let hit = Rc::new(Cell::new(false));
            let h = hit.clone();
            let _ = after(Duration::from_millis(1), move || h.set(true)).unwrap();
            assert!(next_wait().unwrap() <= Duration::from_millis(2));
            run_until(|| hit.get(), Duration::from_secs(5));
            let dropped = Rc::new(Cell::new(false));
            let f = Flag(dropped.clone());
            let _ = after(Duration::from_secs(3600), move || drop(f)).unwrap();
            uninstall();
            assert!(dropped.get());
        })
        .join()
        .unwrap();
    }

    #[test]
    fn fire_budget_splits_due_wave_and_reports_zero_wait() {
        std::thread::spawn(|| {
            install();
            let ran = Rc::new(Cell::new(0usize));
            for _ in 0..10 {
                let r = ran.clone();
                let _ = after(Duration::ZERO, move || r.set(r.get() + 1)).unwrap();
            }
            std::thread::sleep(Duration::from_millis(2));
            let (n1, more1) = fire_budget(4);
            assert_eq!(n1, 4);
            assert!(more1);
            assert_eq!(next_wait(), Some(Duration::ZERO));
            let (n2, more2) = fire_budget(4);
            assert_eq!(n2, 4);
            assert!(more2);
            let (n3, more3) = fire_budget(4);
            assert_eq!(n3, 2);
            assert!(!more3);
            assert_eq!(ran.get(), 10);
            assert_eq!(next_wait(), None);
            uninstall();
        })
        .join()
        .unwrap();
    }
}
