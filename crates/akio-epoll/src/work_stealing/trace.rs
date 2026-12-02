//! Diagnostics of work-stealing scheduling (ADR-104), on with `AKIO_WORK_STEALING_TRACE=1`:
//! once a second, stderr gets how long connections waited in the worker queues and how long
//! pollers took to hand out a batch of events. Off, it costs one relaxed load per round.

use std::{
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

static ON: AtomicBool = AtomicBool::new(false);
static INIT: OnceLock<Instant> = OnceLock::new();

pub(crate) struct Counters {
    pub(crate) rounds: AtomicU64,
    pub(crate) queue_gt100us: AtomicU64,
    pub(crate) queue_gt1ms: AtomicU64,
    pub(crate) queue_gt3ms: AtomicU64,
    pub(crate) queue_max_us: AtomicU64,
    pub(crate) polls: AtomicU64,
    pub(crate) poll_gt1ms: AtomicU64,
    pub(crate) poll_max_us: AtomicU64,
    pub(crate) wait_gt3ms_with_events: AtomicU64,
    /// Parked workers woken (`unpark`).
    pub(crate) unparks: AtomicU64,
    /// Blocking polls interrupted through the eventfd / kqueue user event.
    pub(crate) driver_wakes: AtomicU64,
    /// Workers that parked.
    pub(crate) parks: AtomicU64,
    pub(crate) queue_sum_us: AtomicU64,
    pub(crate) events: AtomicU64,
    pub(crate) blocking_polls: AtomicU64,
    pub(crate) blocking_events: AtomicU64,
    pub(crate) gap_gt200us: AtomicU64,
    pub(crate) gap_gt1ms: AtomicU64,
    pub(crate) gap_max_us: AtomicU64,
    pub(crate) gap_sum_us: AtomicU64,
    pub(crate) lock_busy: AtomicU64,
    /// At each poll of a driver: jobs queued over all workers, the longest and shortest queue,
    /// the poller's own queue, and how many such samples.
    pub(crate) bl_samples: AtomicU64,
    pub(crate) bl_sum: AtomicU64,
    pub(crate) bl_max_sum: AtomicU64,
    pub(crate) bl_min_sum: AtomicU64,
    pub(crate) bl_own_sum: AtomicU64,
    /// Jobs a poll queued (on the poller's own queue).
    pub(crate) poll_jobs: AtomicU64,
    /// Steals and the jobs they moved.
    pub(crate) steals: AtomicU64,
    pub(crate) stolen_jobs: AtomicU64,
    /// Worker time without a job (µs, all workers): in the spin, parked, blocked in a driver.
    pub(crate) idle_spin_us: AtomicU64,
    pub(crate) idle_park_us: AtomicU64,
    pub(crate) idle_poll_us: AtomicU64,
}

/// End of the last poll's wait (ns since init), for the gap between polls.
pub(crate) static LAST_POLL_END: AtomicU64 = AtomicU64::new(0);

/// A poll's wait starts now: the gap since the last one ended.
pub(crate) fn poll_start() {
    if !ON.load(Ordering::Relaxed) {
        return;
    }
    let now = now_ns();
    let last = LAST_POLL_END.load(Ordering::Relaxed);
    if last != 0 && now > last {
        let us = (now - last) / 1000;
        C.gap_sum_us.fetch_add(us, Ordering::Relaxed);
        if us > 200 {
            C.gap_gt200us.fetch_add(1, Ordering::Relaxed);
        }
        if us > 1000 {
            C.gap_gt1ms.fetch_add(1, Ordering::Relaxed);
        }
        C.gap_max_us.fetch_max(us, Ordering::Relaxed);
    }
}

/// A poll's wait ended now with `events` events.
pub(crate) fn poll_end(blocking: bool, events: usize) {
    if !ON.load(Ordering::Relaxed) {
        return;
    }
    LAST_POLL_END.store(now_ns(), Ordering::Relaxed);
    C.events.fetch_add(events as u64, Ordering::Relaxed);
    if blocking {
        C.blocking_polls.fetch_add(1, Ordering::Relaxed);
        C.blocking_events
            .fetch_add(events as u64, Ordering::Relaxed);
    }
}

pub(crate) static C: Counters = Counters {
    rounds: AtomicU64::new(0),
    queue_gt100us: AtomicU64::new(0),
    queue_gt1ms: AtomicU64::new(0),
    queue_gt3ms: AtomicU64::new(0),
    queue_max_us: AtomicU64::new(0),
    polls: AtomicU64::new(0),
    poll_gt1ms: AtomicU64::new(0),
    poll_max_us: AtomicU64::new(0),
    wait_gt3ms_with_events: AtomicU64::new(0),
    unparks: AtomicU64::new(0),
    driver_wakes: AtomicU64::new(0),
    parks: AtomicU64::new(0),
    queue_sum_us: AtomicU64::new(0),
    events: AtomicU64::new(0),
    blocking_polls: AtomicU64::new(0),
    blocking_events: AtomicU64::new(0),
    gap_gt200us: AtomicU64::new(0),
    gap_gt1ms: AtomicU64::new(0),
    gap_max_us: AtomicU64::new(0),
    gap_sum_us: AtomicU64::new(0),
    lock_busy: AtomicU64::new(0),
    bl_samples: AtomicU64::new(0),
    bl_sum: AtomicU64::new(0),
    bl_max_sum: AtomicU64::new(0),
    bl_min_sum: AtomicU64::new(0),
    bl_own_sum: AtomicU64::new(0),
    poll_jobs: AtomicU64::new(0),
    steals: AtomicU64::new(0),
    stolen_jobs: AtomicU64::new(0),
    idle_spin_us: AtomicU64::new(0),
    idle_park_us: AtomicU64::new(0),
    idle_poll_us: AtomicU64::new(0),
};

/// Adds `v` to `c` when tracing is on.
#[inline]
pub(crate) fn add(c: &AtomicU64, v: u64) {
    if ON.load(Ordering::Relaxed) {
        c.fetch_add(v, Ordering::Relaxed);
    }
}

/// Whether tracing is on (after [`on`] decided it).
#[inline]
pub(crate) fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

/// Counts one event in `c` when tracing is on.
#[inline]
pub(crate) fn count(c: &AtomicU64) {
    if ON.load(Ordering::Relaxed) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether tracing is on (decided once; starts the reporter thread).
pub(crate) fn on() -> bool {
    INIT.get_or_init(|| {
        if std::env::var("AKIO_WORK_STEALING_TRACE").as_deref() == Ok("1") {
            ON.store(true, Ordering::Relaxed);
            let _ = std::thread::Builder::new()
                .name("akio-stealtrace".into())
                .spawn(report);
        }
        Instant::now()
    });
    ON.load(Ordering::Relaxed)
}

/// Nanoseconds since tracing was set up (0 when off).
#[inline]
pub(crate) fn now_ns() -> u64 {
    if !ON.load(Ordering::Relaxed) {
        return 0;
    }
    INIT.get().map_or(0, |t| t.elapsed().as_nanos() as u64)
}

pub(crate) fn queued(ns: u64) {
    let us = ns / 1000;
    C.rounds.fetch_add(1, Ordering::Relaxed);
    C.queue_sum_us.fetch_add(us, Ordering::Relaxed);
    if us > 100 {
        C.queue_gt100us.fetch_add(1, Ordering::Relaxed);
    }
    if us > 1000 {
        C.queue_gt1ms.fetch_add(1, Ordering::Relaxed);
    }
    if us > 3000 {
        C.queue_gt3ms.fetch_add(1, Ordering::Relaxed);
    }
    C.queue_max_us.fetch_max(us, Ordering::Relaxed);
}

pub(crate) fn polled(busy: Duration, waited: Duration, events: usize) {
    let us = busy.as_micros() as u64;
    C.polls.fetch_add(1, Ordering::Relaxed);
    if us > 1000 {
        C.poll_gt1ms.fetch_add(1, Ordering::Relaxed);
    }
    C.poll_max_us.fetch_max(us, Ordering::Relaxed);
    if waited > Duration::from_millis(3) && events > 1 {
        C.wait_gt3ms_with_events.fetch_add(1, Ordering::Relaxed);
    }
}

fn report() {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let t = |a: &AtomicU64| a.swap(0, Ordering::Relaxed);
        eprintln!(
            "work-stealing-trace rounds={} q>100us={} q>1ms={} q>3ms={} qmax={}us polls={} poll>1ms={} pollmax={}us longwait+events={} unparks={} driver_wakes={} parks={}",
            t(&C.rounds),
            t(&C.queue_gt100us),
            t(&C.queue_gt1ms),
            t(&C.queue_gt3ms),
            t(&C.queue_max_us),
            t(&C.polls),
            t(&C.poll_gt1ms),
            t(&C.poll_max_us),
            t(&C.wait_gt3ms_with_events),
            t(&C.unparks),
            t(&C.driver_wakes),
            t(&C.parks),
        );
        eprintln!(
            "work-stealing-trace2 qsum_us={} events={} bpolls={} bevents={} gap>200us={} gap>1ms={} gapmax={}us gapsum_us={} lock_busy={}",
            t(&C.queue_sum_us),
            t(&C.events),
            t(&C.blocking_polls),
            t(&C.blocking_events),
            t(&C.gap_gt200us),
            t(&C.gap_gt1ms),
            t(&C.gap_max_us),
            t(&C.gap_sum_us),
            t(&C.lock_busy),
        );
        eprintln!(
            "work-stealing-trace3 bl_samples={} bl_sum={} bl_max_sum={} bl_min_sum={} bl_own_sum={} poll_jobs={} steals={} stolen_jobs={} idle_spin_us={} idle_park_us={} idle_poll_us={}",
            t(&C.bl_samples),
            t(&C.bl_sum),
            t(&C.bl_max_sum),
            t(&C.bl_min_sum),
            t(&C.bl_own_sum),
            t(&C.poll_jobs),
            t(&C.steals),
            t(&C.stolen_jobs),
            t(&C.idle_spin_us),
            t(&C.idle_park_us),
            t(&C.idle_poll_us),
        );
    }
}
