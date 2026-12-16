//! M15-T50 (ADR-218, akit A327): one job of an instance pool stopped alone, and the per-job
//! interrupt/Weak memory — the new-API half of the harness (feat/cur only: `JobHandle`,
//! `JobError::Interrupted` and `PoolStats::withdrawn` do not exist at base).
//!
//! ```text
//! cargo run --release -p akio-wasm --example wasm-pool-job-bench -- [queue-hold|stop-run|stop-queue]
//!     [--secs S] [--jobs N] [--queue N] [--interrupt M]
//! ```
//!
//! - `queue-hold`: one instance held busy by a waiting job, then `--jobs` trivial jobs submitted
//!   and their `JobHandle`s held: live bytes and new blocks per accepted job (the queue entry's
//!   interrupt plus the handle's `Weak`), with the queued jobs never run.
//! - `stop-run`: two instances; one holds a waiting witness job, the other runs the `spin` guest
//!   (a loop with the meter's unchanged per-slice interrupt check). Each cycle the guest calls
//!   the `bench.signal` host function, wakes the main thread, and is interrupted through its
//!   `JobHandle`; the stop latency is measured from the interrupt to the completion
//!   (`Trap::Interrupted`), while the witness is not interrupted. 2 s window after warm-up.
//! - `stop-queue`: one instance held by a waiting witness; `--queue` trivial jobs wait in the
//!   queue; `--interrupt` of them are withdrawn through their `JobHandle`s (the completion gets
//!   `JobError::Interrupted` on this thread); the queue scan's stop latency/rate/CPU are
//!   measured and the remaining jobs run after the witness is released. Count row.
//!
//! Each row prints one line:
//! `wasm-pool-job-bench mode=<m> units=<n> seconds=<s> rate=<n/s> cpu-us=<x> errors=<e> [extras]`.
//! `units` are stops (running or queued withdrawals); `cpu-us` is this process's CPU per stop
//! (all its threads, `/proc/self/task`); the witness is blocked, so it adds no CPU.

#[path = "../tests/common/mod.rs"]
mod test_common;
#[path = "wasm_pool_common/mod.rs"]
mod common;

use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use akio_wasm::{InstancePool, JobError, JobHandle, Linker, PoolConfig, Pooled, Trap};
use common::*;

#[global_allocator]
static ALLOC: Counting = Counting;

const LONG: Duration = Duration::from_secs(20);

/// A job that holds one instance: it stores `started`, then waits on the channel until the
/// benchmark releases it. It is never interrupted by the per-job stops.
struct Witness {
    handle: JobHandle,
    done_rx: mpsc::Receiver<Result<(), JobError>>,
    go_tx: mpsc::Sender<()>,
}

fn start_witness(pool: &InstancePool<()>) -> Witness {
    let started = Arc::new(AtomicBool::new(false));
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (tx, rx) = mpsc::channel::<Result<(), JobError>>();
    let ws = Arc::clone(&started);
    let job = move |_p: &mut Pooled<()>| {
        ws.store(true, Ordering::SeqCst);
        let _ = go_rx.recv();
    };
    let done = move |r: Result<(), JobError>| {
        let _ = tx.send(r);
    };
    let handle = pool.submit(job, done).expect("the witness is accepted");
    while !started.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    Witness {
        handle,
        done_rx: rx,
        go_tx,
    }
}

impl Witness {
    fn release(self, errors: &mut usize) {
        let _ = self.go_tx.send(());
        match self.done_rx.recv_timeout(LONG) {
            Ok(Ok(())) => {}
            _ => *errors += 1,
        }
    }
}

fn plain_pool(instances: usize, queue: usize) -> InstancePool<()> {
    let mut config = PoolConfig::default();
    config.instances = instances;
    config.queue = queue;
    config.wait_timeout = LONG;
    config.call_timeout = LONG;
    config.init_timeout = LONG;
    InstancePool::builder(spin_module(), Linker::new(), |_| ())
        .config(config)
        .build()
        .unwrap()
}

fn pct(lats: &mut [Duration], p: f64) -> f64 {
    if lats.is_empty() {
        return 0.0;
    }
    lats.sort();
    let i = ((lats.len() - 1) as f64 * p).round() as usize;
    lats[i].as_secs_f64() * 1e6
}

/// Submit `jobs` trivial jobs while the witness holds the instance; hold their handles.
fn queue_hold(jobs: u64) {
    let pool = plain_pool(1, jobs as usize + 16);
    let w = start_witness(&pool);
    let ran = Arc::new(Counter::new());
    let mut handles: Vec<JobHandle> = Vec::with_capacity(jobs as usize);
    let mut errors = 0usize;
    let live0 = live();
    let allocs0 = allocs();
    let tick0 = self_ticks();
    let start = Instant::now();
    for _ in 0..jobs {
        let ran = Arc::clone(&ran);
        let job = move |_p: &mut Pooled<()>| {
            ran.add(1);
        };
        let done = |_: Result<(), JobError>| {};
        match pool.submit(job, done) {
            Ok(h) => handles.push(h),
            Err(_) => errors += 1,
        }
    }
    let elapsed = start.elapsed();
    let ticks = self_ticks().saturating_sub(tick0);
    let live1 = live();
    let allocs1 = allocs();
    let ran_before = ran.get();
    let witness_ok = !w.handle.is_interrupted() && w.done_rx.try_recv().is_err();
    if ran_before != 0 {
        errors += 1;
    }
    if !witness_ok {
        errors += 1;
    }
    let bytes_per_job = (live1 - live0) as f64 / jobs as f64;
    let allocs_per_job = (allocs1 - allocs0) as f64 / jobs as f64;
    let handle_size = std::mem::size_of::<JobHandle>();
    w.release(&mut errors);
    drop(handles);
    drop(pool);
    let ran_after = ran.get();
    print_line(
        "wasm-pool-job-bench",
        "queue-hold",
        jobs,
        elapsed.as_secs_f64(),
        ticks,
        errors,
        &format!(
            "guest=spin bytes-per-job={bytes_per_job:.1} allocs-per-job={allocs_per_job:.2} handle-size={handle_size} ran-before={ran_before} ran-after-teardown={ran_after} witness-ok={} queue={jobs}",
            witness_ok as u8
        ),
    );
}

/// A pool whose guest calls the `bench.signal` host function once before its spin loop.
fn signal_pool(instances: usize) -> (InstancePool<()>, Arc<(Mutex<u64>, Condvar)>) {
    let state = Arc::new((Mutex::new(0u64), Condvar::new()));
    let mut config = PoolConfig::default();
    config.instances = instances;
    config.queue = 64;
    config.wait_timeout = LONG;
    config.call_timeout = LONG;
    config.init_timeout = LONG;
    let pool = InstancePool::builder(
        spin_signal_module(),
        spin_signal_linker(Arc::clone(&state)),
        |_| (),
    )
    .config(config)
    .build()
    .unwrap();
    (pool, state)
}

fn stop_run(secs: f64) {
    let (pool, signal) = signal_pool(2);
    let w = start_witness(&pool);
    let mut errors = 0usize;
    // One stop: submit a spin job, wait for its host signal (the guest is inside the call),
    // interrupt it, and measure from the interrupt to its completion. Also verifies the trap.
    let one = |errors: &mut usize| -> Option<Duration> {
        let (tx, rx) = mpsc::channel::<Result<Result<(), Trap>, JobError>>();
        let job = move |p: &mut Pooled<()>| {
            let f = p.typed_func::<(), ()>("spin")?;
            p.call_typed(f, ())
        };
        let done = move |r: Result<Result<(), Trap>, JobError>| {
            let _ = tx.send(r);
        };
        let before = {
            let (lock, _) = &*signal;
            *lock.lock().unwrap()
        };
        let handle = match pool.submit(job, done) {
            Ok(h) => h,
            Err(_) => {
                *errors += 1;
                return None;
            }
        };
        // The main thread sleeps in the condition variable until the guest's host call.
        {
            let (lock, cv) = &*signal;
            let mut g = lock.lock().unwrap();
            let deadline = Instant::now() + LONG;
            while *g <= before {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (g2, _) = cv.wait_timeout(g, deadline - now).unwrap();
                g = g2;
            }
            if *g <= before {
                *errors += 1;
            }
        }
        let t0 = Instant::now();
        handle.interrupt();
        let r = rx.recv_timeout(LONG);
        let lat = t0.elapsed();
        match r {
            Ok(Ok(Err(Trap::Interrupted))) => {}
            _ => *errors += 1,
        }
        if !handle.is_interrupted() {
            *errors += 1;
        }
        Some(lat)
    };
    // Warm-up (unmeasured).
    let warm = Instant::now() + Duration::from_secs_f64(secs / 10.0);
    while Instant::now() < warm {
        if one(&mut errors).is_none() {
            break;
        }
    }
    let stats0 = pool.stats();
    let tick0 = self_ticks();
    let start = Instant::now();
    let mut lats: Vec<Duration> = Vec::new();
    while start.elapsed().as_secs_f64() < secs {
        if let Some(l) = one(&mut errors) {
            lats.push(l);
        }
    }
    let elapsed = start.elapsed();
    let ticks = self_ticks().saturating_sub(tick0);
    let stats1 = pool.stats();
    let stops = lats.len() as u64;
    let traps = stats1.traps.interrupted - stats0.traps.interrupted;
    let remade = stats1.remade - stats0.remade;
    let withdrawn = stats1.withdrawn - stats0.withdrawn;
    if traps != stops || remade < stops || withdrawn != 0 {
        errors += 1;
    }
    let witness_ok = !w.handle.is_interrupted() && w.done_rx.try_recv().is_err();
    if !witness_ok {
        errors += 1;
    }
    let p50 = pct(&mut lats, 0.50);
    let p99 = pct(&mut lats, 0.99);
    let max = pct(&mut lats, 1.0);
    w.release(&mut errors);
    drop(pool);
    print_line(
        "wasm-pool-job-bench",
        "stop-run",
        stops,
        elapsed.as_secs_f64(),
        ticks,
        errors,
        &format!(
            "guest=spin stop-p50-us={p50:.2} stop-p99-us={p99:.2} stop-max-us={max:.2} traps={traps} remade={remade} withdrawn={withdrawn} witness-ok={}",
            witness_ok as u8
        ),
    );
}

fn stop_queue(queue: u64, interrupt: u64) {
    let pool = plain_pool(1, queue as usize + 16);
    let w = start_witness(&pool);
    let n = queue as usize;
    let m = interrupt.min(queue) as usize;
    let ran = Arc::new(Counter::new());
    let done_interrupted = Arc::new(Counter::new());
    let done_ok = Arc::new(Counter::new());
    let done_other = Arc::new(Counter::new());
    let mut handles: Vec<JobHandle> = Vec::with_capacity(n);
    let mut errors = 0usize;
    for _ in 0..n {
        let ran = Arc::clone(&ran);
        let di = Arc::clone(&done_interrupted);
        let dok = Arc::clone(&done_ok);
        let dother = Arc::clone(&done_other);
        let job = move |_p: &mut Pooled<()>| {
            ran.add(1);
        };
        let done = move |r: Result<(), JobError>| match r {
            Ok(()) => dok.add(1),
            Err(JobError::Interrupted) => di.add(1),
            Err(_) => dother.add(1),
        };
        match pool.submit(job, done) {
            Ok(h) => handles.push(h),
            Err(_) => errors += 1,
        }
    }
    let witness_ok = !w.handle.is_interrupted() && w.done_rx.try_recv().is_err();
    if !witness_ok || ran.get() != 0 {
        errors += 1;
    }
    // Measure the withdrawals of the last `m` queued jobs: each interrupt scans from the front
    // to the job's place, so the withdrawal cost is the queue scan (the ADR's scanning queues).
    let tick0 = self_ticks();
    let start = Instant::now();
    let mut lats: Vec<Duration> = Vec::with_capacity(m);
    for h in handles.iter().rev().take(m) {
        let t0 = Instant::now();
        h.interrupt();
        lats.push(t0.elapsed());
    }
    let elapsed = start.elapsed();
    let ticks = self_ticks().saturating_sub(tick0);
    let stats = pool.stats();
    let withdrawn = stats.withdrawn;
    let stopped = done_interrupted.get();
    let ran_before = ran.get();
    if withdrawn != m as u64 || stopped != m as u64 || ran_before != 0 {
        errors += 1;
    }
    let p50 = pct(&mut lats, 0.50);
    let p99 = pct(&mut lats, 0.99);
    let max = pct(&mut lats, 1.0);
    // Release the witness; the remaining queued jobs run; the interrupted ones never do.
    w.release(&mut errors);
    let remaining = (n - m) as u64;
    let deadline = Instant::now() + LONG;
    while done_ok.get() < remaining && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    if done_ok.get() != remaining
        || ran.get() != remaining
        || done_other.get() != 0
        || done_interrupted.get() != m as u64
    {
        errors += 1;
    }
    let ran_after = ran.get();
    drop(handles);
    drop(pool);
    print_line(
        "wasm-pool-job-bench",
        "stop-queue",
        m as u64,
        elapsed.as_secs_f64(),
        ticks,
        errors,
        &format!(
            "guest=spin queue={queue} interrupted={m} withdrawn={withdrawn} ran={ran_after} done-interrupted={} done-ok={} stop-p50-us={p50:.2} stop-p99-us={p99:.2} stop-max-us={max:.2} witness-ok={}",
            done_interrupted.get(),
            done_ok.get(),
            witness_ok as u8
        ),
    );
}

fn main() {
    let mut secs = 2.0;
    let mut jobs = 524_288u64;
    let mut queue = 4096u64;
    let mut interrupt = 2048u64;
    let mut which = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--secs" => secs = args.next().and_then(|s| s.parse().ok()).expect("--secs S"),
            "--jobs" => jobs = args.next().and_then(|s| s.parse().ok()).expect("--jobs N"),
            "--queue" => queue = args.next().and_then(|s| s.parse().ok()).expect("--queue N"),
            "--interrupt" => {
                interrupt = args.next().and_then(|s| s.parse().ok()).expect("--interrupt M")
            }
            _ => which.push(a),
        }
    }
    let all = which.is_empty();
    let want = |n: &str| all || which.iter().any(|w| w == n);
    if want("queue-hold") {
        queue_hold(jobs);
    }
    if want("stop-run") {
        stop_run(secs);
    }
    if want("stop-queue") {
        stop_queue(queue, interrupt);
    }
}
