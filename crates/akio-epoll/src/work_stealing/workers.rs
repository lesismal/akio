//! The worker pool of work-stealing scheduling (ADR-104): a fixed set of threads, each with its
//! own queue of connections whose round is due.
//!
//! Who waits for readiness depends on the mode:
//!
//! * **Dedicated pollers**: poller threads of their own wait in `epoll_wait` and spread the
//!   connections over the workers' queues in turn.
//! * **Driver mode** (as Tokio's multi-thread runtime): there are no poller threads. Each poller
//!   is a *driver* behind a lock; the connections a worker's poll finds go to its own queue (the
//!   others steal). A busy worker polls the drivers without blocking, one in turn every
//!   [`POLL_INTERVAL`] rounds divided by their number, so under load events are picked up
//!   without any thread waking another and each driver is polled as often as a single one
//!   would be. With one driver, an idle worker waits in its `epoll_wait` (taking it in turn; the others
//!   park). With several, idle workers wait in the *hub* (ADR-226), one more epoll instance in
//!   which every driver's descriptor is registered edge-triggered: a driver that gets events
//!   wakes one of them, which polls that driver without blocking. The hub's waiters wait no
//!   longer than the drivers' earliest timer, and a timer armed earlier wakes its driver.
//!
//! A worker that runs dry steals half of another's queue, spins a little, and parks; when every
//! other worker is already idle, it waits for events at once instead (ADR-205). A poster
//! wakes a parked worker when the queue it pushed to belongs to one, or when no worker is
//! spinning (so some idle worker comes to steal the job instead of it waiting behind a busy one);
//! in driver mode, when no parked worker is left to wake, a worker waiting for events is woken
//! through the driver's eventfd or the hub's. What a worker's own poll collects wakes no one
//! until the poll is over, and then only for the jobs it will not run next itself; a worker that
//! found work by searching wakes another if more is queued. One parked worker (the watch) wakes
//! every 10 ms to look at the drivers; the others sleep until woken.
//!
//! Jobs are rounds of connections and accept jobs of listening sockets ([`Job`]).

use std::{
    cell::Cell,
    collections::VecDeque,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{JoinHandle, Thread},
    time::Duration,
};

use akio_core::{Config, LoopMeta, LoopStats};
use akio_sys::{Event, Poller, Waker};

use super::conn::RConn;
use super::poller::{ListenJob, PollerShared, RLoop};

/// Cache-line-padded wrapper (128 bytes covers adjacent-line prefetchers on x86_64/arm64) so
/// hot per-worker and pool-wide atomics never false-share across cores.
#[repr(align(128))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Target total shard probes per idle spin when `AKIO_WORK_STEALING_SPIN` is unset.
const SPIN: usize = 64;
/// Driver mode: rounds a busy worker runs between two non-blocking polls of the drivers
/// (Tokio's `event_interval`).
const POLL_INTERVAL: u32 = 61;
/// Driver mode: how long the watch (one parked worker) sleeps before it looks at the drivers.
const WATCH: Duration = Duration::from_millis(10);

/// `AKIO_WORK_STEALING_SPIN` override, if set (diagnostic knob).
fn spin_override() -> Option<usize> {
    std::env::var("AKIO_WORK_STEALING_SPIN")
        .ok()
        .and_then(|v| v.parse().ok())
}

/// `POLL_INTERVAL`, or `AKIO_WORK_STEALING_POLL_INTERVAL` (diagnostic knob).
fn poll_interval() -> u32 {
    std::env::var("AKIO_WORK_STEALING_POLL_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n: &u32| n > 0)
        .unwrap_or(POLL_INTERVAL)
}

static NEXT_POOL_UID: AtomicUsize = AtomicUsize::new(1);

thread_local! {
    /// `(pool uid, worker index)` of the worker running on this thread (uid 0: not a worker).
    static CURRENT: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
    /// This worker is polling a driver: what the poll queues goes to its own queue without
    /// waking anyone; afterwards it wakes others only for what it cannot run itself next.
    static POLLING: Cell<bool> = const { Cell::new(false) };
}

/// What a worker runs.
pub(crate) enum Job {
    /// A round of a connection.
    Round(Arc<RConn>),
    /// Accepts on a listening socket.
    Accept(Arc<ListenJob>),
}

impl Job {
    fn run(self, ctx: &mut WorkerCtx) {
        match self {
            Job::Round(c) => c.run_round(ctx),
            Job::Accept(l) => l.run(ctx),
        }
    }
}

#[repr(align(128))]
struct Shard {
    q: Mutex<VecDeque<Job>>,
    /// `q.len()`, readable without the lock (emptiness checks of stealers and parkers).
    len: AtomicUsize,
    /// The worker is parked (or about to): a poster that swaps it to false unparks it.
    parked: AtomicBool,
    /// The worker is out of work: parked, or waiting for events in a driver or the hub. A poll
    /// hands a connection back to its last worker only while that one is awake (ADR-230).
    idle: AtomicBool,
    thread: OnceLock<Thread>,
}

impl Shard {
    fn push(&self, c: Job) {
        let mut q = self.q.lock().unwrap_or_else(|p| p.into_inner());
        q.push_back(c);
        self.len.store(q.len(), Ordering::SeqCst);
    }

    fn pop(&self) -> Option<Job> {
        if self.len.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut q = self.q.lock().unwrap_or_else(|p| p.into_inner());
        let c = q.pop_front();
        self.len.store(q.len(), Ordering::SeqCst);
        c
    }

    /// Takes half of the queue (at least one): the first to run now, the rest into `into`,
    /// reusing `scratch` so stealing allocates nothing on the heap.
    fn steal_half(&self, into: &Shard, scratch: &mut Vec<Job>) -> Option<Job> {
        if self.len.load(Ordering::Relaxed) == 0 {
            return None;
        }
        scratch.clear();
        {
            let mut q = self.q.lock().unwrap_or_else(|p| p.into_inner());
            let n = q.len().div_ceil(2);
            if n == 0 {
                return None;
            }
            scratch.extend(q.drain(..n));
            self.len.store(q.len(), Ordering::SeqCst);
        }
        super::trace::count(&super::trace::C.steals);
        super::trace::add(&super::trace::C.stolen_jobs, scratch.len() as u64);
        let mut it = scratch.drain(..);
        let first = it.next();
        if it.len() > 0 {
            let mut q = into.q.lock().unwrap_or_else(|p| p.into_inner());
            q.extend(it);
            into.len.store(q.len(), Ordering::SeqCst);
        }
        first
    }

    fn wake(&self) -> bool {
        if self.parked.swap(false, Ordering::SeqCst) {
            if let Some(t) = self.thread.get() {
                super::trace::count(&super::trace::C.unparks);
                t.unpark();
            }
            return true;
        }
        false
    }
}

/// A poller driven by the workers (driver mode).
#[repr(align(128))]
pub(crate) struct Driver {
    /// `None` once the pool stopped: dropping the loop releases its sockets, its poller and
    /// the `Arc`s it holds back to this pool.
    pub(crate) lp: Mutex<Option<RLoop>>,
    pub(crate) shared: Arc<PollerShared>,
    /// Its loop finished (shut down and drained): nobody polls it any more.
    pub(crate) done: AtomicBool,
    /// A worker is blocked in its `epoll_wait` (the one to interrupt for queued work).
    pub(crate) blocked: AtomicBool,
    /// Its poller's descriptor (registered in the hub, ADR-226).
    pub(crate) fd: std::os::fd::RawFd,
    /// Hub mode: a worker the hub woke for this driver found it held by another; the holder
    /// polls it again once it lets go (the events that woke the first could be newer than the
    /// holder's poll).
    pub(crate) pending: AtomicBool,
}

/// Driver mode with a hub (ADR-226): one more poller in which every driver's descriptor is
/// registered edge-triggered. Idle workers wait in the hub rather than in one driver, so a
/// driver that gets events wakes one idle worker, whichever driver that worker polled last.
struct Hub {
    /// Each worker waits through its own handle ([`Poller::share`]).
    poller: Mutex<Poller>,
    /// Interrupts one waiter (a job was queued while every idle worker waits in the hub).
    waker: Waker,
    /// Count of workers currently waiting in the hub (atomic fast path; `until_lock` is only
    /// taken on `0 <-> 1` transitions or when lowering `until`).
    waiters: CachePadded<AtomicUsize>,
    until_lock: Mutex<()>,
    /// The tick the waiters wait until (`u64::MAX`: no limit, 0: nobody waits); the drivers
    /// wake themselves (and so a waiter) for a timer due earlier.
    until: Arc<AtomicU64>,
}

const HUB_WAKER: u64 = u64::MAX;

/// The pool. Built by the group, started with [`Workers::start`].
pub(crate) struct Workers {
    uid: usize,
    shards: Box<[Shard]>,
    rr: CachePadded<AtomicUsize>,
    spinning: CachePadded<AtomicUsize>,
    sleeping: CachePadded<AtomicUsize>,
    /// Workers blocked in a driver's `epoll_wait`.
    in_poll: CachePadded<AtomicUsize>,
    /// Driver mode: a parked worker keeps watch (parks with a timeout).
    watch: CachePadded<AtomicBool>,
    stop: CachePadded<AtomicBool>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    stats: Vec<Arc<LoopStats>>,
    spin: usize,
    /// Maximum workers allowed to spin concurrently (prevents 64-core spin storms).
    max_spinners: usize,
    interval: u32,
    /// Driver mode: the pollers the workers drive (empty with dedicated pollers). Set once
    /// before the workers start, cleared when they stop (it holds `Arc`s back to this pool).
    drivers: Mutex<Vec<Arc<Driver>>>,
    driven: OnceLock<Vec<Arc<Driver>>>,
    hub: OnceLock<Hub>,
}

impl std::fmt::Debug for Workers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Workers")
            .field("n", &self.shards.len())
            .finish_non_exhaustive()
    }
}

/// What a round needs from the worker running it.
pub(crate) struct WorkerCtx {
    /// This worker's index in the pool.
    pub(crate) me: usize,
    pub(crate) scratch: Vec<u8>,
    pub(crate) stats: Arc<LoopStats>,
    pub(crate) workers: Arc<Workers>,
}

impl Workers {
    /// `n` workers (at least 1), counted in `cfg`'s telemetry as threads of `listener`.
    pub(crate) fn new(
        n: usize,
        cfg: &Config,
        listener: Option<std::net::SocketAddr>,
    ) -> Arc<Workers> {
        let n = n.max(1);
        let stats: Vec<Arc<LoopStats>> = (0..n)
            .map(|i| {
                let st = Arc::new(LoopStats::new(LoopMeta::new(super::BACKEND, listener, i)));
                // Workers own no connections: telemetry commands (connection table, reload)
                // are answered by the pollers, so a worker drops them (answering "nothing").
                cfg.telemetry.register_loop(st.clone(), Box::new(drop));
                st
            })
            .collect();
        Arc::new(Workers {
            uid: NEXT_POOL_UID.fetch_add(1, Ordering::Relaxed),
            shards: (0..n)
                .map(|_| Shard {
                    q: Mutex::new(VecDeque::new()),
                    len: AtomicUsize::new(0),
                    parked: AtomicBool::new(false),
                    idle: AtomicBool::new(false),
                    thread: OnceLock::new(),
                })
                .collect(),
            rr: CachePadded(AtomicUsize::new(0)),
            spinning: CachePadded(AtomicUsize::new(0)),
            sleeping: CachePadded(AtomicUsize::new(0)),
            in_poll: CachePadded(AtomicUsize::new(0)),
            watch: CachePadded(AtomicBool::new(false)),
            stop: CachePadded(AtomicBool::new(false)),
            handles: Mutex::new(Vec::new()),
            stats,
            spin: {
                let _ = super::trace::on();
                spin_override().unwrap_or_else(|| (SPIN / n).clamp(2, 16))
            },
            max_spinners: (n / 2).clamp(1, 4),
            interval: poll_interval(),
            drivers: Mutex::new(Vec::new()),
            driven: OnceLock::new(),
            hub: OnceLock::new(),
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.shards.len()
    }

    /// The workers' counters (to unregister them from telemetry).
    pub(crate) fn stats(&self) -> &[Arc<LoopStats>] {
        &self.stats
    }

    /// Driver mode: the workers poll `drivers` themselves. Call before [`start`](Self::start).
    pub(crate) fn set_drivers(&self, drivers: Vec<Arc<Driver>>) -> std::io::Result<()> {
        if drivers.len() > 1 {
            let poller = Poller::new()?;
            for (i, d) in drivers.iter().enumerate() {
                poller.add_edge_read(d.fd, i as u64)?;
            }
            let waker = Waker::new_edge(&poller, HUB_WAKER)?;
            let until = Arc::new(AtomicU64::new(0));
            for d in &drivers {
                d.shared.set_hub_until(until.clone());
            }
            let _ = self.hub.set(Hub {
                poller: Mutex::new(poller),
                waker,
                waiters: CachePadded(AtomicUsize::new(0)),
                until_lock: Mutex::new(()),
                until,
            });
        }
        *self.drivers.lock().unwrap_or_else(|p| p.into_inner()) = drivers.clone();
        let _ = self.driven.set(drivers);
        Ok(())
    }

    fn drivers(&self) -> &[Arc<Driver>] {
        self.driven.get().map_or(&[], Vec::as_slice)
    }

    /// Driver mode: every driver finished.
    pub(crate) fn drivers_done(&self) -> bool {
        self.drivers()
            .iter()
            .all(|d| d.done.load(Ordering::Acquire))
    }

    /// Spawns the threads (idempotent), worker `i` confined to `pins[i]` (none when empty or
    /// past the end).
    pub(crate) fn start(self: &Arc<Self>, pins: &[Vec<usize>]) -> std::io::Result<()> {
        let mut hs = self.handles.lock().unwrap_or_else(|p| p.into_inner());
        if !hs.is_empty() {
            return Ok(());
        }
        for i in 0..self.shards.len() {
            let me = self.clone();
            let pin = pins.get(i).cloned().unwrap_or_default();
            self.stats[i].set_running(true);
            let h = std::thread::Builder::new()
                .name(format!("akio-io-w{i}"))
                .spawn(move || {
                    if !pin.is_empty() {
                        akio_sys::process::pin_current_thread(&pin).ok();
                    }
                    me.run(i);
                })?;
            hs.push(h);
        }
        Ok(())
    }

    /// Stops the threads once their queues are empty and joins them.
    pub(crate) fn stop_and_join(&self) {
        self.stop.store(true, Ordering::SeqCst);
        for s in &self.shards {
            s.wake();
        }
        for d in self.drivers() {
            d.shared.wake();
        }
        if let Some(hub) = self.hub.get() {
            hub.waker.wake();
        }
        let hs = std::mem::take(&mut *self.handles.lock().unwrap_or_else(|p| p.into_inner()));
        for h in hs {
            let _ = h.join();
        }
        for st in &self.stats {
            st.set_running(false);
        }
        // Connections still queued hold this pool (cycle pool -> queue -> connection -> pool).
        for sh in &self.shards {
            let q = std::mem::take(&mut *sh.q.lock().unwrap_or_else(|p| p.into_inner()));
            sh.len.store(0, Ordering::SeqCst);
            drop(q);
        }
        // Break the cycle drivers -> loops -> this pool: drop the loops (their sockets close).
        for d in self.drivers() {
            let lp = d.lp.lock().unwrap_or_else(|p| p.into_inner()).take();
            drop(lp);
        }
        self.drivers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Queues `job`: on the calling worker's own queue, else on the next in turn.
    pub(crate) fn submit(&self, job: Job) {
        if let Job::Round(c) = &job {
            c.queued_ns.store(super::trace::now_ns(), Ordering::Relaxed);
            #[cfg(test)]
            if c.in_queue.fetch_add(1, Ordering::SeqCst) != 0 {
                super::poller::tests::DOUBLE_QUEUED.fetch_add(1, Ordering::SeqCst);
            }
        }
        let (uid, me) = CURRENT.with(Cell::get);
        let own = uid == self.uid;
        let i = if own {
            me
        } else {
            self.rr.fetch_add(1, Ordering::Relaxed) % self.shards.len()
        };
        if own && POLLING.with(Cell::get) {
            // Collected by this worker's poll. A connection goes back to the worker that ran
            // its last round while that one is awake: its socket and state are in that CPU's
            // caches, and a poll is done by whichever worker's turn it is (ADR-230). Else it
            // stays here, and this worker decides once the poll is over.
            if let Job::Round(c) = &job {
                let h = c.worker.load(Ordering::Relaxed);
                if h != i && h < self.shards.len() && !self.shards[h].idle.load(Ordering::SeqCst) {
                    let home = &self.shards[h];
                    home.push(job);
                    // It went idle meanwhile (and may have looked at the queues before this
                    // push): get a worker for the job. Either this load sees `idle`, or that
                    // worker's look after setting `idle` sees the job.
                    if home.idle.load(Ordering::SeqCst) && !home.wake() {
                        self.kick(h, false);
                    }
                    return;
                }
            }
            self.shards[i].push(job);
            return;
        }
        let shard = &self.shards[i];
        shard.push(job);
        if !own && shard.wake() {
            return;
        }
        self.kick(i, own);
    }

    /// Work was queued on `i`, whose owner is busy (or is us): get an idle worker to steal it,
    /// unless one is already spinning and will find it. True if one was woken.
    fn kick(&self, i: usize, own: bool) -> bool {
        if self.spinning.load(Ordering::SeqCst) != 0 {
            return false;
        }
        if self.sleeping.load(Ordering::SeqCst) > 0 && self.wake_one(i) {
            return true;
        }
        if !own && self.in_poll.load(Ordering::SeqCst) > 0 {
            if let Some(hub) = self.hub.get() {
                hub.waker.wake();
                return false;
            }
            // Driver mode with every idle worker in `epoll_wait`: interrupt one, in the driver
            // it is blocked in (waking another would wake nobody).
            if let Some(d) = self
                .drivers()
                .iter()
                .find(|d| d.blocked.load(Ordering::SeqCst))
            {
                d.shared.wake();
            }
        }
        false
    }

    /// Wakes one parked worker, starting the search after `from`.
    fn wake_one(&self, from: usize) -> bool {
        let n = self.shards.len();
        for k in 1..=n {
            if self.shards[(from + k) % n].wake() {
                return true;
            }
        }
        false
    }

    /// The next job: from the own queue, else stolen (with half of the victim's queue). The
    /// flag says it was stolen.
    fn find(&self, me: usize, steal_buf: &mut Vec<Job>) -> Option<(Job, bool)> {
        if let Some(c) = self.shards[me].pop() {
            return Some((c, false));
        }
        let n = self.shards.len();
        for k in 1..n {
            if let Some(c) = self.shards[(me + k) % n].steal_half(&self.shards[me], steal_buf) {
                return Some((c, true));
            }
        }
        None
    }

    /// A worker that had to look for work found some: if more is queued, it wakes a parked
    /// worker for it (who does the same), so a burst spreads over the pool in a chain of
    /// wake-ups instead of waiting for the workers that hold it (Tokio's rule for searching
    /// workers).
    fn found_by_search(&self, me: usize) {
        if self.sleeping.load(Ordering::SeqCst) > 0 && self.any_queued() {
            self.kick(me, true);
        }
    }

    /// Every worker but the caller is parked or blocked in a driver's `epoll_wait`.
    fn others_idle(&self) -> bool {
        self.sleeping.load(Ordering::SeqCst) + self.in_poll.load(Ordering::SeqCst) + 1
            >= self.shards.len()
    }

    fn any_queued(&self) -> bool {
        self.shards
            .iter()
            .any(|s| s.len.load(Ordering::SeqCst) != 0)
    }

    /// Driver mode: polls a free driver, trying them in turn from `*next` (which then points
    /// past the one polled, so that every driver gets its turn). `block`: wait for events (an
    /// idle worker), else just collect what is ready. True if a driver was polled.
    ///
    /// A blocking wait is cut to [`WATCH`] while another live driver has no worker blocked in
    /// it (fewer idle workers than drivers): its events would otherwise wait for this one's.
    fn poll_drivers(&self, me: usize, block: bool, next: &mut usize) -> bool {
        let drivers = self.drivers();
        let n = drivers.len();
        if !block && self.hub.get().is_some() {
            for k in 0..n {
                let i = (*next + k) % n;
                if self.poll_driver_now(me, i) {
                    *next = i + 1;
                    self.after_poll(me);
                    return true;
                }
            }
            return false;
        }
        for k in 0..n {
            let i = (*next + k) % n;
            let d = &drivers[i];
            if d.done.load(Ordering::Acquire) {
                continue;
            }
            // A poisoned lock means a callback panicked inside a poll (a dial's `on_error`,
            // say); the loop's state is still consistent, so keep polling it.
            let mut g = match d.lp.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    super::trace::count(&super::trace::C.lock_busy);
                    continue;
                }
            };
            let Some(lp) = g.as_mut() else {
                continue;
            };
            *next = i + 1;
            // The loop adds its own deadlines in `poll_once`; this bounds the wait by the
            // worker's loop timers (ADR-103).
            let mut timeout = if block {
                akio_core::timer::poll_timeout(None)
            } else {
                Some(Duration::ZERO)
            };
            if block {
                d.blocked.store(true, Ordering::SeqCst);
                self.shards[me].idle.store(true, Ordering::SeqCst);
                let blocked = self.in_poll.fetch_add(1, Ordering::SeqCst) + 1;
                if self.any_queued() {
                    // Queued after this worker last looked, by a poster that saw nobody in
                    // `epoll_wait` (so woke nobody): run it instead of waiting.
                    timeout = Some(Duration::ZERO);
                } else if blocked < n
                    && drivers
                        .iter()
                        .filter(|d| !d.done.load(Ordering::Acquire))
                        .count()
                        > blocked
                {
                    timeout = Some(timeout.map_or(WATCH, |t| t.min(WATCH)));
                }
            }
            let own_before = self.shards[me].len.load(Ordering::Relaxed);
            if super::trace::enabled() {
                let (mut sum, mut mx, mut mn) = (0u64, 0u64, u64::MAX);
                for sh in &self.shards {
                    let l = sh.len.load(Ordering::Relaxed) as u64;
                    sum += l;
                    mx = mx.max(l);
                    mn = mn.min(l);
                }
                use super::trace::{C, add, count};
                count(&C.bl_samples);
                add(&C.bl_sum, sum);
                add(&C.bl_max_sum, mx);
                add(&C.bl_min_sum, mn);
                add(&C.bl_own_sum, own_before as u64);
            }
            let t_idle = (block && super::trace::enabled()).then(std::time::Instant::now);
            POLLING.with(|p| p.set(true));
            let r =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| lp.poll_once(timeout)));
            POLLING.with(|p| p.set(false));
            if let Some(t) = t_idle {
                super::trace::add(
                    &super::trace::C.idle_poll_us,
                    t.elapsed().as_micros() as u64,
                );
            }
            super::trace::add(
                &super::trace::C.poll_jobs,
                (self.shards[me].len.load(Ordering::Relaxed)).saturating_sub(own_before) as u64,
            );
            if block {
                self.in_poll.fetch_sub(1, Ordering::SeqCst);
                self.shards[me].idle.store(false, Ordering::SeqCst);
                d.blocked.store(false, Ordering::SeqCst);
            }
            drop(g);
            self.after_poll(me);
            let finished = r.unwrap_or_else(|_| {
                akio_core::telemetry::log_or_stderr(
                    akio_log::Level::Error,
                    format_args!("a callback panicked while a worker polled; polling goes on"),
                );
                false
            });
            if finished {
                d.done.store(true, Ordering::Release);
                d.shared.stats.set_running(false);
            }
            return true;
        }
        false
    }

    /// Polls driver `i` without blocking, if no other worker holds it (hub mode: else marks
    /// it for the holder to poll again). True if it was polled.
    fn poll_driver_now(&self, me: usize, i: usize) -> bool {
        let d = &self.drivers()[i];
        let mut polled = false;
        loop {
            if d.done.load(Ordering::Acquire) {
                return polled;
            }
            let mut g = match d.lp.try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    super::trace::count(&super::trace::C.lock_busy);
                    if polled || self.hub.get().is_none() {
                        return polled;
                    }
                    // Mark, then look once more: the holder either sees the mark after it
                    // lets go, or let go before this second try.
                    d.pending.store(true, Ordering::SeqCst);
                    match d.lp.try_lock() {
                        Ok(g) => g,
                        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                        Err(std::sync::TryLockError::WouldBlock) => return false,
                    }
                }
            };
            d.pending.store(false, Ordering::SeqCst);
            let Some(lp) = g.as_mut() else {
                return polled;
            };
            let own_before = self.shards[me].len.load(Ordering::Relaxed);
            POLLING.with(|p| p.set(true));
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                lp.poll_once(Some(Duration::ZERO))
            }));
            POLLING.with(|p| p.set(false));
            super::trace::count(&super::trace::C.bl_samples);
            super::trace::add(
                &super::trace::C.poll_jobs,
                (self.shards[me].len.load(Ordering::Relaxed)).saturating_sub(own_before) as u64,
            );
            drop(g);
            polled = true;
            let finished = r.unwrap_or_else(|_| {
                akio_core::telemetry::log_or_stderr(
                    akio_log::Level::Error,
                    format_args!("a callback panicked while a worker polled; polling goes on"),
                );
                false
            });
            if finished {
                d.done.store(true, Ordering::Release);
                d.shared.stats.set_running(false);
                return true;
            }
            if !d.pending.load(Ordering::SeqCst) {
                return true;
            }
        }
    }

    /// With several drivers (ADR-226): an idle worker waits in the hub until a driver has
    /// events, a job is queued for it (the hub's waker), or the earliest timer of the drivers
    /// is due; then it polls the drivers the hub reported (or whose timers are due) without
    /// blocking. Any number of idle workers can wait: each event wakes one. False without a
    /// hub or with every driver finished.
    fn hub_wait(&self, me: usize, h: &mut (Poller, Vec<Event>)) -> bool {
        let Some(hub) = self.hub.get() else {
            return false;
        };
        let drivers = self.drivers();
        let live = drivers
            .iter()
            .filter(|d| !d.done.load(Ordering::Acquire))
            .count();
        if live == 0 {
            return false;
        }
        if hub.waiters.fetch_add(1, Ordering::SeqCst) == 0 {
            // Announce before reading the deadlines: a timer armed meanwhile either is
            // seen below or sees this and wakes its driver.
            let _g = hub.until_lock.lock().unwrap_or_else(|p| p.into_inner());
            hub.until.store(u64::MAX, Ordering::SeqCst);
        }
        self.shards[me].idle.store(true, Ordering::SeqCst);
        self.in_poll.fetch_add(1, Ordering::SeqCst);
        let deadline = drivers
            .iter()
            .filter(|d| !d.done.load(Ordering::Acquire))
            .map(|d| d.shared.poll_deadline())
            .min()
            .unwrap_or(u64::MAX);
        let target = deadline.max(1);
        let cur = hub.until.load(Ordering::SeqCst);
        if cur == 0 || target < cur {
            let _g = hub.until_lock.lock().unwrap_or_else(|p| p.into_inner());
            let cur = hub.until.load(Ordering::SeqCst);
            let next = if cur == 0 { target } else { cur.min(target) };
            hub.until.store(next, Ordering::SeqCst);
        }
        let now = drivers[0].shared.tick();
        let mut timeout = akio_core::timer::poll_timeout(None);
        if deadline != u64::MAX {
            let t = Duration::from_millis(deadline.saturating_sub(now));
            timeout = Some(timeout.map_or(t, |w| w.min(t)));
        }
        if self.any_queued() || self.stop.load(Ordering::SeqCst) {
            timeout = Some(Duration::ZERO);
        }
        let (poller, evs) = h;
        evs.clear();
        let t_idle = super::trace::enabled().then(std::time::Instant::now);
        let _ = poller.wait(evs, timeout);
        if let Some(t) = t_idle {
            super::trace::add(
                &super::trace::C.idle_poll_us,
                t.elapsed().as_micros() as u64,
            );
            super::trace::count(&super::trace::C.blocking_polls);
        }
        self.in_poll.fetch_sub(1, Ordering::SeqCst);
        self.shards[me].idle.store(false, Ordering::SeqCst);
        if hub.waiters.fetch_sub(1, Ordering::SeqCst) == 1 {
            let _g = hub.until_lock.lock().unwrap_or_else(|p| p.into_inner());
            if hub.waiters.load(Ordering::SeqCst) == 0 {
                hub.until.store(0, Ordering::SeqCst);
            }
        }
        let mut polled = false;
        for ev in evs.iter() {
            let tok = ev.token;
            if tok == HUB_WAKER {
                hub.waker.drain();
                continue;
            }
            let i = tok as usize;
            if i < drivers.len() {
                polled |= self.poll_driver_now(me, i);
            }
        }
        if evs.is_empty() {
            // Timed out: poll the drivers whose timers are due.
            let now = drivers[0].shared.tick();
            for (i, d) in drivers.iter().enumerate() {
                if !d.done.load(Ordering::Acquire) && d.shared.poll_deadline() <= now {
                    polled |= self.poll_driver_now(me, i);
                }
            }
        }
        if polled {
            self.after_poll(me);
        }
        true
    }

    /// After a poll: wake parked workers for what it queued. When every other worker is
    /// parked (light load), the first job is this worker's to run next and wakes no one, so a
    /// poll that finds one connection costs no wake-up of another thread; it wakes one parked
    /// worker for each job after that (Tokio's rule). When other workers are busy, it wakes one
    /// for the first job too, so that a worker comes back to the driver while this one runs
    /// the round (closed-loop clients wait for exactly that).
    fn after_poll(&self, me: usize) {
        let queued = self.shards[me].len.load(Ordering::SeqCst);
        if queued == 0 {
            return;
        }
        let n = self.shards.len();
        // Idle: parked, or waiting for events (in a driver or the hub, ADR-226).
        let idle = self.sleeping.load(Ordering::SeqCst) + self.in_poll.load(Ordering::SeqCst);
        // With a hub, its waiters come back to the drivers by themselves (a driver's events
        // wake one), so only the jobs past the first need a worker woken for them.
        let wakes = if idle + 1 < n && self.hub.get().is_none() {
            queued
        } else {
            queued - 1
        };
        for _ in 0..wakes.min(idle) {
            if self.sleeping.load(Ordering::SeqCst) > 0 {
                if !self.kick(me, true) {
                    break;
                }
            } else if let Some(hub) = self.hub.get() {
                // With a hub the idle workers wait in it rather than park: wake one there
                // (each wake of its waker wakes one waiter) to steal from this queue.
                if self.spinning.load(Ordering::SeqCst) != 0
                    || self.in_poll.load(Ordering::SeqCst) == 0
                {
                    break;
                }
                hub.waker.wake();
            } else {
                break;
            }
        }
    }

    fn run(self: Arc<Self>, me: usize) {
        CURRENT.with(|c| c.set((self.uid, me)));
        // Loop timers (ADR-103): a timer set from a round runs later on the same worker.
        akio_core::timer::install();
        let shard = &self.shards[me];
        let _ = shard.thread.set(std::thread::current());
        // The read buffer is allocated by the worker's first read (`RConn::read` sizes it to the
        // live `read_buffer`), not here: a worker that never reads (an idle listener's, a pool
        // larger than the load) keeps no 64 KiB buffer, and under an allocator that backs its
        // heap with transparent huge pages no huge page either (ADR-210).
        let mut ctx = WorkerCtx {
            me,
            scratch: Vec::new(),
            stats: self.stats[me].clone(),
            workers: self.clone(),
        };
        let driving = !self.drivers().is_empty();
        let mut hub = self.hub.get().map(|h| {
            let p = h.poller.lock().unwrap_or_else(|p| p.into_inner()).share();
            (p, Vec::with_capacity(16))
        });
        let mut since_poll = 0u32;
        // With a hub, a busy worker polls one driver at a time in turn: every driver is then
        // polled as often as a single one would be (ADR-226).
        let interval = match self.hub.get() {
            Some(_) => (self.interval / self.drivers().len().max(1) as u32).max(1),
            None => self.interval,
        };
        // The driver this worker tries first next time (workers start spread over them).
        let mut next_driver = me;
        let mut steal_buf: Vec<Job> = Vec::new();
        loop {
            akio_core::timer::fire_budget(64);
            if let Some((job, stolen)) = self.find(me, &mut steal_buf) {
                if stolen {
                    self.found_by_search(me);
                }
                ctx.stats.iterations.add_local(1);
                job.run(&mut ctx);
                if driving {
                    since_poll += 1;
                    if since_poll >= interval {
                        since_poll = 0;
                        self.poll_drivers(me, false, &mut next_driver);
                    }
                }
                continue;
            }
            // Out of work: under load more events are likely ready, and a non-blocking poll
            // collects them without spinning first (and without counting as spinning, which
            // holds back other workers' wake-ups). Skipping it after a single round saved 0.6 µs
            // per request at 10k requests/s but cost 7% on echo with 64 connections (ADR-104).
            since_poll = 0;
            // The last one awake (every other worker parked or blocked in a driver): nobody
            // else can queue a round, so the non-blocking poll and the spin below would only
            // delay the blocking wait, which returns at once if events are ready (ADR-205).
            if driving && self.others_idle() {
                if self.any_queued() {
                    continue;
                }
                if !self.drivers_done() {
                    if let Some(h) = hub.as_mut() {
                        if self.hub_wait(me, h) {
                            continue;
                        }
                    } else if self.poll_drivers(me, true, &mut next_driver) {
                        continue;
                    }
                }
            }
            if driving
                && self.poll_drivers(me, false, &mut next_driver)
                && self.shards[me].len.load(Ordering::SeqCst) != 0
            {
                continue;
            }
            // Spin a little: under load, more work arrives within microseconds, and a park /
            // unpark pair costs more than that. Cap concurrent spinners to `max_spinners` so
            // high-core hosts do not burn dozens of cores spinning under moderate load.
            let mut found = None;
            if self.spin > 0 && self.spinning.load(Ordering::Relaxed) < self.max_spinners {
                let prev = self.spinning.fetch_add(1, Ordering::SeqCst);
                if prev < self.max_spinners {
                    let t_spin = super::trace::enabled().then(std::time::Instant::now);
                    for _ in 0..self.spin {
                        if let Some((c, _)) = self.find(me, &mut steal_buf) {
                            found = Some(c);
                            break;
                        }
                        std::hint::spin_loop();
                    }
                    if let Some(t) = t_spin {
                        super::trace::add(
                            &super::trace::C.idle_spin_us,
                            t.elapsed().as_micros() as u64,
                        );
                    }
                }
                self.spinning.fetch_sub(1, Ordering::SeqCst);
            }
            if let Some(job) = found {
                self.found_by_search(me);
                ctx.stats.iterations.add_local(1);
                job.run(&mut ctx);
                since_poll += 1;
                continue;
            }
            // Work queued while we spun was not kicked (we counted as spinning): run it rather
            // than block in a driver.
            if self.any_queued() {
                continue;
            }
            // Nothing to run: wait for events in a free driver, if there is one.
            if driving && !self.drivers_done() {
                if let Some(h) = hub.as_mut() {
                    if self.hub_wait(me, h) {
                        continue;
                    }
                } else if self.poll_drivers(me, true, &mut next_driver) {
                    continue;
                }
            }
            if self.stop.load(Ordering::SeqCst) {
                // Pass the stop on: a wake of the hub wakes one of its waiters (epoll wakes
                // waiting threads exclusively), so each worker that leaves wakes the next.
                if let Some(h) = self.hub.get() {
                    h.waker.wake();
                }
                break;
            }
            // Park. Announce it first, then look once more: a poster either sees `parked` (and
            // wakes us) or pushed before our last look (and we see the job).
            shard.idle.store(true, Ordering::SeqCst);
            self.sleeping.fetch_add(1, Ordering::SeqCst);
            shard.parked.store(true, Ordering::SeqCst);
            if self.any_queued() || self.stop.load(Ordering::SeqCst) {
                shard.parked.store(false, Ordering::SeqCst);
            }
            if driving {
                // Polls that find more than their worker runs wake parked workers, and an idle
                // worker takes a free driver before it parks, so a driver is not normally left
                // unpolled. One parked worker, the watch, wakes every 10 ms for the case where
                // the last poller went into a long round meanwhile; the others sleep until woken
                // (or until a loop timer of theirs is due), so an idle pool costs 100 wake-ups a
                // second, not 100 per worker.
                if shard.parked.load(Ordering::SeqCst) {
                    let watch = !self.watch.swap(true, Ordering::SeqCst);
                    let mut t = akio_core::timer::next_wait();
                    if watch {
                        t = Some(t.map_or(WATCH, |w| w.min(WATCH)));
                    }
                    super::trace::count(&super::trace::C.parks);
                    let t_park = super::trace::enabled().then(std::time::Instant::now);
                    match t {
                        Some(t) => std::thread::park_timeout(t),
                        None => std::thread::park(),
                    }
                    if let Some(t) = t_park {
                        super::trace::add(
                            &super::trace::C.idle_park_us,
                            t.elapsed().as_micros() as u64,
                        );
                    }
                    // Woken for work (a waker cleared `parked`), not by the timeout.
                    let woken = !shard.parked.load(Ordering::SeqCst);
                    if watch {
                        self.watch.store(false, Ordering::SeqCst);
                        if woken {
                            // Hand the watch on: the others sleep without a timeout, and with
                            // this worker gone to a long round nobody would poll the drivers.
                            self.wake_one(me);
                        }
                    }
                    shard.parked.store(false, Ordering::SeqCst);
                }
            } else {
                while shard.parked.load(Ordering::SeqCst) {
                    match akio_core::timer::next_wait() {
                        // A timer of this worker is due: wake for it.
                        Some(w) => {
                            std::thread::park_timeout(w);
                            if akio_core::timer::next_wait().is_some_and(|w| w.is_zero()) {
                                shard.parked.store(false, Ordering::SeqCst);
                            }
                        }
                        None => std::thread::park(),
                    }
                }
            }
            self.sleeping.fetch_sub(1, Ordering::SeqCst);
            shard.idle.store(false, Ordering::SeqCst);
        }
        akio_core::timer::uninstall();
        CURRENT.with(|c| c.set((0, 0)));
    }
}
