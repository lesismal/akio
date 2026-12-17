//! M15-T50 (ADR-218, akit A327): the instance pool's per-accepted-job cost and memory, and
//! the wasm scenario's pool hand-off, on the base-compatible API.
//!
//! ```text
//! cargo run --release -p akio-wasm --example wasm-pool-bench -- [pool|pool-busy|accept]...
//!     [--secs S] [--jobs N]
//! ```
//!
//! - `pool`: fit's `headers` plugin through an [`InstancePool`] of one instance, one job at a
//!   time, from `submit` to its completion: the wasm scenario's idle hand-off.
//! - `pool-busy`: the same with 8 jobs kept in flight, so the worker pulls the next job without
//!   sleeping: the wasm scenario's saturated hand-off.
//! - `accept`: the pool's acceptance path alone: one instance held busy by a job that waits,
//!   then `--jobs` trivial jobs submitted (all queued, the returned handles dropped — base has
//!   no handle): accepts per second, CPU per accept, live bytes and new blocks per accepted
//!   job (the counting allocator), with the queued jobs never run.
//!
//! Each row prints one line:
//! `wasm-pool-bench mode=<m> units=<n> seconds=<s> rate=<n/s> cpu-us=<x> errors=<e> [extras]`.
//! `units` are calls for `pool`/`pool-busy` and accepted jobs for `accept`; `cpu-us` is this
//! process's CPU per unit (all its threads, `/proc/self/task`), read after a warm-up (the
//! count rows' warm-up is the pool and the held job; the accepts themselves are measured).
//! The counting allocator is installed in every mode.

#[path = "../tests/common/mod.rs"]
mod test_common;
#[path = "wasm_pool_common/mod.rs"]
mod common;

use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use akio_wasm::{InstancePool, JobError, PoolConfig, Pooled, TypedFunc};
use common::*;

#[global_allocator]
static ALLOC: Counting = Counting;

const LONG: Duration = Duration::from_secs(20);

fn fit_pool(queue: usize) -> InstancePool<Host> {
    let m = headers_module();
    let mut config = PoolConfig::default();
    config.instances = 1;
    config.queue = queue;
    InstancePool::builder(m, linker(), |_| new_host())
        .config(config)
        .build()
        .unwrap()
}

/// fit's `headers` through a 1-instance pool, one job at a time.
fn pool(secs: f64) {
    let pool = fit_pool(1024);
    let (tx, rx) = mpsc::channel::<Result<i32, JobError>>();
    let f = Arc::new(OnceLock::<TypedFunc<(), i32>>::new());
    let errors = Arc::new(Counter::new());
    let (runs, elapsed, ticks) = measure(secs, || {
        let tx = tx.clone();
        let f = Arc::clone(&f);
        let job = move |p: &mut Pooled<Host>| {
            let f = *f.get_or_init(|| p.typed_func("fit_on_request").unwrap());
            p.state_mut().reset();
            p.call_typed(f, ()).unwrap()
        };
        let done = move |r: Result<i32, JobError>| {
            let _ = tx.send(r);
        };
        assert!(pool.submit(job, done).is_ok());
        match rx.recv_timeout(LONG) {
            Ok(Ok(0)) => {}
            _ => errors.add(1),
        }
    });
    print_line(
        "wasm-pool-bench",
        "pool",
        runs,
        elapsed.as_secs_f64(),
        ticks,
        errors.get() as usize,
        "guest=headers instances=1 in-flight=1",
    );
}

/// The same with 8 jobs kept in flight: the saturated hand-off (the per-job acceptance path).
fn pool_busy(secs: f64) {
    const IN_FLIGHT: usize = 8;
    let pool = fit_pool(64);
    let (tx, rx) = mpsc::channel::<Result<i32, JobError>>();
    let f = Arc::new(OnceLock::<TypedFunc<(), i32>>::new());
    let errors = Arc::new(Counter::new());
    let submit_one = || {
        let tx = tx.clone();
        let f = Arc::clone(&f);
        let errors = Arc::clone(&errors);
        let job = move |p: &mut Pooled<Host>| {
            let f = *f.get_or_init(|| p.typed_func("fit_on_request").unwrap());
            p.state_mut().reset();
            p.call_typed(f, ()).unwrap()
        };
        let done = move |r: Result<i32, JobError>| {
            let _ = tx.send(r);
        };
        if pool.submit(job, done).is_err() {
            errors.add(1);
        }
    };
    for _ in 0..IN_FLIGHT {
        submit_one();
    }
    let (runs, elapsed, ticks) = measure(secs, || {
        match rx.recv_timeout(LONG) {
            Ok(Ok(0)) => {}
            _ => errors.add(1),
        }
        submit_one();
    });
    for _ in 0..IN_FLIGHT {
        match rx.recv_timeout(LONG) {
            Ok(Ok(0)) => {}
            _ => errors.add(1),
        }
    }
    print_line(
        "wasm-pool-bench",
        "pool-busy",
        runs,
        elapsed.as_secs_f64(),
        ticks,
        errors.get() as usize,
        "guest=headers instances=1 in-flight=8",
    );
}

/// The pool's acceptance path alone (the per-accepted-job interrupt/Weak cost, base/feat/cur).
fn accept(jobs: u64) {
    let mut config = PoolConfig::default();
    config.instances = 1;
    config.queue = jobs as usize + 16;
    config.wait_timeout = LONG;
    config.call_timeout = LONG;
    config.init_timeout = LONG;
    let pool = InstancePool::builder(spin_module(), akio_wasm::Linker::new(), |_| ())
        .config(config)
        .build()
        .unwrap();
    // A job that holds the instance while the accepts are measured.
    let witness_started = Arc::new(AtomicBool::new(false));
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (w_done_tx, w_done_rx) = mpsc::channel::<Result<(), JobError>>();
    let ws = Arc::clone(&witness_started);
    let job = move |_p: &mut Pooled<()>| {
        ws.store(true, Ordering::SeqCst);
        let _ = go_rx.recv();
    };
    let done = move |r: Result<(), JobError>| {
        let _ = w_done_tx.send(r);
    };
    assert!(pool.submit(job, done).is_ok());
    while !witness_started.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    let ran = Arc::new(Counter::new());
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
        if pool.submit(job, done).is_err() {
            errors += 1;
        }
    }
    let elapsed = start.elapsed();
    let ticks = self_ticks().saturating_sub(tick0);
    let live1 = live();
    let allocs1 = allocs();
    let ran_before = ran.get();
    let witness_completed = w_done_rx.try_recv().is_ok();
    if ran_before != 0 {
        errors += 1;
    }
    if witness_completed {
        errors += 1;
    }
    // Release the witness, let it finish, then close the pool (the queued jobs are handed
    // back unrun; their completion is a no-op).
    let _ = go_tx.send(());
    match w_done_rx.recv_timeout(LONG) {
        Ok(Ok(())) => {}
        _ => errors += 1,
    }
    drop(pool);
    let ran_after = ran.get();
    let bytes_per_job = (live1 - live0) as f64 / jobs as f64;
    let allocs_per_job = (allocs1 - allocs0) as f64 / jobs as f64;
    print_line(
        "wasm-pool-bench",
        "accept",
        jobs,
        elapsed.as_secs_f64(),
        ticks,
        errors,
        &format!(
            "guest=spin bytes-per-job={bytes_per_job:.1} allocs-per-job={allocs_per_job:.2} ran-before={ran_before} ran-after-teardown={ran_after} witness-ok={} queue={jobs}",
            u8::from(!witness_completed)
        ),
    );
}

fn main() {
    let mut secs = 2.0;
    let mut jobs = 524_288u64;
    let mut which = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--secs" => secs = args.next().and_then(|s| s.parse().ok()).expect("--secs S"),
            "--jobs" => jobs = args.next().and_then(|s| s.parse().ok()).expect("--jobs N"),
            _ => which.push(a),
        }
    }
    let all = which.is_empty();
    let want = |n: &str| all || which.iter().any(|w| w == n);
    if want("pool") {
        pool(secs);
    }
    if want("pool-busy") {
        pool_busy(secs);
    }
    if want("accept") {
        accept(jobs);
    }
}
