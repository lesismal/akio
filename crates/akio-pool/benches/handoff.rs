//! What one task costs the logical pool: handing it in, and having it run.
//!
//! `cargo bench -p akio-pool --bench handoff -- [options]`
//!
//! The pool's own path is small: a submission takes the one `Mutex` that guards the queue,
//! pushes the job and works out whether a thread has to be woken; a thread takes the lock to
//! pop, runs the job outside it, takes it again. Whether that is a cost, and how much of it is
//! the shared lock, is what this benchmark answers per task, without any I/O or handler in the
//! way. Each scenario isolates one part:
//!
//! - `submit`: producers push empty jobs into a pool whose threads are all busy, so the row is
//!   admission alone (lock, push, wake-up decision) and nothing of running the job. Run with
//!   1, 2, 4 and 8 producers: the difference between 1 and N is the shared lock's contention,
//!   the number a per-thread hand-off would cut.
//! - `batch`: the same, through [`Pool::try_execute_batch`] with 1, 8 and 64 jobs per call:
//!   per-job admission cost when the hand-offs are batched (ADR-176's not-done follow-up).
//! - `resume`: the same, through the resumed-work lane ([`Pool::resume`], taken first): what a
//!   second lane costs on the way in.
//! - `drain`: the other half. A full queue of empty jobs and all threads released onto it: the
//!   completion cost per job (pop, run, look again), with no submission in it.
//! - `roundtrip`: one producer, one thread, submit and wait for one empty job. Back to back the
//!   thread is spinning (`spin`); after an idle gap it has gone to sleep (`sleep`), so the row
//!   is what a `spawn_blocking` round trip costs with and without the futex wake-ups.
//! - `flow`: producers and threads both busy: the steady-state cost of a hand-off when the pool
//!   is doing work, wake-ups included, which is what a server's CPU per request through the
//!   pool is made of.
//!
//! Rows are tab-separated on stdout, one per scenario and producer count, so a driver script
//! can pair two builds of the same binary and report same-run ratios:
//!
//! ```text
//! scenario  variant  round  threads  producers  jobs  wall_ns  ns_per_job  jobs_per_s
//! ```
//!
//! Options (all optional; `--help` lists them):
//!
//! | flag | default | meaning |
//! |---|---|---|
//! | `--iters N` | 100000 | jobs per producer per scenario |
//! | `--threads W` | 4 | pool threads |
//! | `--producers P,P,...` | 1,2,4,8 | producer counts to run |
//! | `--rounds R` | 1 | repetitions (each row carries its round) |
//! | `--gap-us US` | 1000 | idle before a `roundtrip sleep` job |
//! | `--only A,B` | all | scenarios to run |
//!
//! Run it on the quiet Linux benchmark host under `quiet.sh`, never on a loaded or non-Linux
//! host (`docs/rules.md` rule 17); the driver in `bench/results/pool-2026-12-10/tools/` does
//! that and pairs two builds of it.
#![allow(missing_docs)]

use std::{
    hint::spin_loop,
    sync::{
        Arc, Barrier, Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio_pool::{Pool, PoolConfig};

/// The scenarios, in the order they run.
const SCENARIOS: [&str; 6] = ["submit", "batch", "resume", "drain", "roundtrip", "flow"];

/// Jobs completed by the scenarios that watch completion. A job reads it as a static, so the
/// job itself stays zero-sized: the row is the pool's cost, not the box's allocation (a real
/// `spawn_blocking` job that captures data does allocate; that is the caller's cost).
static DONE: AtomicU64 = AtomicU64::new(0);

struct Opts {
    iters: usize,
    threads: usize,
    producers: Vec<usize>,
    rounds: usize,
    gap: Duration,
    only: Vec<&'static str>,
}

impl Opts {
    fn parse() -> Opts {
        let mut o = Opts {
            iters: 100_000,
            threads: 4,
            producers: vec![1, 2, 4, 8],
            rounds: 1,
            gap: Duration::from_micros(1_000),
            only: SCENARIOS.to_vec(),
        };
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let mut value = || {
                args.next()
                    .unwrap_or_else(|| usage(&format!("{arg} needs a value")))
            };
            match arg.as_str() {
                "--iters" => o.iters = parse(&value()),
                "--threads" => o.threads = parse(&value()),
                "--rounds" => o.rounds = parse(&value()),
                "--gap-us" => o.gap = Duration::from_micros(parse(&value())),
                "--producers" => {
                    o.producers = value().split(',').map(parse).collect();
                }
                "--only" => {
                    let list = value();
                    let wanted: Vec<&str> = list.split(',').collect();
                    for w in &wanted {
                        if !SCENARIOS.contains(w) {
                            usage(&format!("unknown scenario {w}"));
                        }
                    }
                    o.only = SCENARIOS
                        .into_iter()
                        .filter(|s| wanted.contains(s))
                        .collect();
                }
                // Cargo passes these to the target; they mean nothing here.
                "--bench" | "--test" => {}
                "-h" | "--help" => usage(""),
                other => usage(&format!("unknown option {other}")),
            }
        }
        if o.iters == 0 || o.threads == 0 || o.rounds == 0 {
            usage("--iters, --threads and --rounds must be positive");
        }
        o
    }

    fn wants(&self, scenario: &str) -> bool {
        self.only.contains(&scenario)
    }
}

fn parse<T: std::str::FromStr>(s: &str) -> T {
    s.parse()
        .unwrap_or_else(|_| usage(&format!("not a number: {s}")))
}

fn usage(problem: &str) -> ! {
    if !problem.is_empty() {
        eprintln!("handoff: {problem}");
    }
    eprintln!(
        "usage: handoff [--iters N] [--threads W] [--producers P,...] [--rounds R]
               [--gap-us US] [--only {}]",
        SCENARIOS.join(",")
    );
    std::process::exit(if problem.is_empty() { 0 } else { 2 });
}

fn main() {
    let opts = Opts::parse();
    println!(
        "# akio-pool hand-off bench: threads={} iters={} producers={:?} rounds={} gap_us={}",
        opts.threads,
        opts.iters,
        opts.producers,
        opts.rounds,
        opts.gap.as_micros()
    );
    println!(
        "# scenario\tvariant\tround\tthreads\tproducers\tjobs\twall_ns\tns_per_job\tjobs_per_s"
    );
    for round in 1..=opts.rounds {
        if opts.wants("submit") {
            for &p in &opts.producers {
                submit(&opts, round, p, Lane::New);
            }
        }
        if opts.wants("batch") {
            for &p in &opts.producers {
                for n in [1, 8, 64] {
                    submit(&opts, round, p, Lane::Batch(n));
                }
            }
        }
        if opts.wants("resume") {
            for &p in &opts.producers {
                submit(&opts, round, p, Lane::Resume);
            }
        }
        if opts.wants("drain") {
            drain(&opts, round);
        }
        if opts.wants("roundtrip") {
            roundtrip(&opts, round);
        }
        if opts.wants("flow") {
            for &p in &opts.producers {
                flow(&opts, round, p);
            }
        }
    }
}

fn row(
    scenario: &str,
    variant: &str,
    round: usize,
    threads: usize,
    producers: usize,
    jobs: usize,
    wall: Duration,
) {
    let ns = wall.as_nanos() as f64;
    let per_job = ns / jobs as f64;
    let rate = jobs as f64 / wall.as_secs_f64();
    println!(
        "{scenario}\t{variant}\t{round}\t{threads}\t{producers}\t{jobs}\t{}\t{per_job:.2}\t{rate:.0}",
        wall.as_nanos()
    );
}

/// A pool whose threads are all inside a job, kept there until [`Gate::open`].
struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
    parked: AtomicUsize,
}

impl Gate {
    fn new() -> Arc<Gate> {
        Arc::new(Gate {
            open: Mutex::new(false),
            cv: Condvar::new(),
            parked: AtomicUsize::new(0),
        })
    }

    /// Runs on a pool thread: waits until the gate is opened.
    fn wait(&self) {
        self.parked.fetch_add(1, Ordering::AcqRel);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        while !*open {
            open = self.cv.wait(open).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// Waits until `n` threads are inside [`Gate::wait`].
    fn wait_parked(&self, n: usize) {
        while self.parked.load(Ordering::Acquire) < n {
            spin_loop();
        }
    }

    fn open(&self) {
        *self.open.lock().unwrap_or_else(|p| p.into_inner()) = true;
        self.cv.notify_all();
    }
}

fn pool_config(threads: usize, capacity: usize) -> PoolConfig {
    let mut cfg = PoolConfig::default();
    cfg.min_threads = threads;
    cfg.max_threads = threads;
    cfg.max_blocked_threads = 0;
    cfg.queue_capacity = capacity;
    cfg
}

/// A pool with every thread parked in a job, and the gate that releases them.
fn busy_pool(threads: usize, capacity: usize) -> (Arc<Pool>, Arc<Gate>) {
    let pool = Pool::new(pool_config(threads, capacity));
    let gate = Gate::new();
    for _ in 0..threads {
        let g = gate.clone();
        pool.try_execute(Box::new(move || g.wait()))
            .unwrap_or_else(|_| unreachable!("parking jobs are admitted"));
    }
    gate.wait_parked(threads);
    (pool, gate)
}

/// How a producer hands a job in.
#[derive(Clone, Copy)]
enum Lane {
    New,
    Batch(usize),
    Resume,
}

impl Lane {
    fn name(self) -> String {
        match self {
            Lane::New => "new".into(),
            Lane::Batch(n) => format!("batch{n}"),
            Lane::Resume => "resume".into(),
        }
    }
}

/// Admission cost: every producer pushes `iters` empty jobs into a pool whose threads are all
/// parked, so nothing runs during the measurement and the row is the queue's own cost.
fn submit(opts: &Opts, round: usize, producers: usize, lane: Lane) {
    let iters = opts.iters;
    let jobs = producers * iters;
    let (pool, gate) = busy_pool(opts.threads, jobs + opts.threads + 1024);
    let start = Arc::new(Barrier::new(producers + 1));
    let mut handles = Vec::with_capacity(producers);
    for _ in 0..producers {
        let pool = pool.clone();
        let start = start.clone();
        handles.push(thread::spawn(move || {
            let empty = || {};
            start.wait();
            let t = Instant::now();
            match lane {
                Lane::New => {
                    for _ in 0..iters {
                        pool.try_execute(Box::new(empty))
                            .unwrap_or_else(|_| unreachable!("queue has room"));
                    }
                }
                Lane::Resume => {
                    for _ in 0..iters {
                        pool.resume(Box::new(empty))
                            .unwrap_or_else(|_| unreachable!("pool is open"));
                    }
                }
                Lane::Batch(n) => {
                    let mut batch: Vec<akio_pool::Job> = Vec::with_capacity(n);
                    let batches = iters / n;
                    for _ in 0..batches {
                        batch.clear();
                        batch.extend((0..n).map(|_| Box::new(empty) as akio_pool::Job));
                        pool.try_execute_batch(&mut batch);
                        assert!(batch.is_empty(), "queue has room for the batch");
                    }
                    // `iters` may not divide by `n`: the remainder goes in singly.
                    for _ in 0..(iters - batches * n) {
                        pool.try_execute(Box::new(empty))
                            .unwrap_or_else(|_| unreachable!("queue has room"));
                    }
                }
            }
            t.elapsed()
        }));
    }
    start.wait();
    // The wall of the phase is its last producer; the per-producer times show the skew.
    let mut wall = Duration::ZERO;
    for h in handles {
        let took = h
            .join()
            .unwrap_or_else(|_| unreachable!("producer panicked"));
        wall = wall.max(took);
    }
    row(
        "submit",
        &lane.name(),
        round,
        opts.threads,
        producers,
        jobs,
        wall,
    );
    gate.open();
    pool.shutdown();
    pool.join();
}

/// Completion cost: `threads` parked threads released onto a queue already full of empty jobs.
fn drain(opts: &Opts, round: usize) {
    let jobs = opts.iters * opts.threads;
    let (pool, gate) = busy_pool(opts.threads, jobs + 1024);
    DONE.store(0, Ordering::SeqCst);
    for _ in 0..jobs {
        pool.try_execute(Box::new(|| {
            DONE.fetch_add(1, Ordering::Relaxed);
        }))
        .unwrap_or_else(|_| unreachable!("queue has room"));
    }
    let t = Instant::now();
    gate.open();
    while DONE.load(Ordering::Acquire) < jobs as u64 {
        spin_loop();
    }
    let wall = t.elapsed();
    row(
        "drain",
        "release",
        round,
        opts.threads,
        opts.threads,
        jobs,
        wall,
    );
    pool.shutdown();
    pool.join();
}

/// One producer, one thread: submit one empty job and wait for it, `iters` times. Back to back
/// the thread is spinning; with `gap` of idle before each job it has gone to sleep.
fn roundtrip(opts: &Opts, round: usize) {
    let pool = Pool::new(pool_config(1, opts.iters + 1024));
    DONE.store(0, Ordering::SeqCst);
    let mut submitted = 0u64;
    let mut spinning = 0usize;
    let mut sleeping = 0usize;
    let mut spin = Duration::ZERO;
    let mut sleep = Duration::ZERO;
    for i in 0..opts.iters {
        let back_to_back = i % 2 == 0;
        if !back_to_back {
            thread::sleep(opts.gap);
        }
        let t = Instant::now();
        pool.try_execute(Box::new(|| {
            DONE.fetch_add(1, Ordering::Release);
        }))
        .unwrap_or_else(|_| unreachable!("queue has room"));
        submitted += 1;
        while DONE.load(Ordering::Acquire) < submitted {
            spin_loop();
        }
        let took = t.elapsed();
        if back_to_back {
            spinning += 1;
            spin += took;
        } else {
            sleeping += 1;
            sleep += took;
        }
    }
    row("roundtrip", "spin", round, 1, 1, spinning, spin);
    row("roundtrip", "sleep", round, 1, 1, sleeping, sleep);
    pool.shutdown();
    pool.join();
}

/// Steady state: producers push empty jobs while the threads drain them, so each task pays the
/// hand-off (lock, push, pop, run) and any wake-up the pool decides on.
fn flow(opts: &Opts, round: usize, producers: usize) {
    let iters = opts.iters;
    let pool = Pool::new(pool_config(opts.threads, iters * producers + 1024));
    let start = Arc::new(Barrier::new(producers + 1));
    DONE.store(0, Ordering::SeqCst);
    let mut handles = Vec::with_capacity(producers);
    for _ in 0..producers {
        let pool = pool.clone();
        let start = start.clone();
        handles.push(thread::spawn(move || {
            start.wait();
            for _ in 0..iters {
                pool.try_execute(Box::new(|| {
                    DONE.fetch_add(1, Ordering::Relaxed);
                }))
                .unwrap_or_else(|_| unreachable!("queue has room"));
            }
        }));
    }
    let t = Instant::now();
    start.wait();
    for h in handles {
        h.join()
            .unwrap_or_else(|_| unreachable!("producer panicked"));
    }
    // The producers are done handing in; the threads may still be finishing the last jobs.
    let total = (iters * producers) as u64;
    while DONE.load(Ordering::Acquire) < total {
        spin_loop();
    }
    let wall = t.elapsed();
    row(
        "flow",
        "steady",
        round,
        opts.threads,
        producers,
        iters * producers,
        wall,
    );
    pool.shutdown();
    pool.join();
}
