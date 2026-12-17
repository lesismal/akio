//! Shared pieces of the M15-T50 wasm-pool `JobHandle` harness (ADR-218, akit A327).
//!
//! Base-compatible: everything here (the fit ABI host, the tiny spin guest, the counting
//! allocator, the CPU ticks and the output line) uses only API that predates ADR-218, so the
//! same source is built in base, feat and cur. The new-API harness is in
//! `wasm-pool-job-bench.rs` (feat/cur only): `JobHandle`, `JobError::Interrupted` and
//! `PoolStats::withdrawn` do not exist at base.
//!
//! The counting allocator is installed in every row (`#[global_allocator]` in the examples):
//! it counts allocated live bytes and new blocks, so the accept/queue rows can report the
//! per-job bytes and allocations (base vs feat: the per-job `Arc<AtomicBool>` interrupt and
//! the larger queue entry; feat's queue-hold adds the `JobHandle`'s `Weak`). The rates include
//! the two atomics per allocation; all trees share the harness.
#![allow(dead_code)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use akio_wasm::{Caller, Linker, Module, ModuleLimits, Trap, WasiConfig};
use crate::test_common::{Builder, Code, I32};

// ---------------------------------------------------------------------------------------------
// A counting allocator (live bytes and new blocks).

pub(crate) struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static DEALLOCATED: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Every GlobalAlloc method delegates directly to `std::alloc::System` with the same
// pointers, layouts, and sizes, updating only relaxed atomic counters.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Caller upholds GlobalAlloc::alloc preconditions; delegates directly to System.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Caller upholds GlobalAlloc::dealloc preconditions for pointers from System.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= layout.size() {
            ALLOCATED.fetch_add(new_size - layout.size(), Ordering::Relaxed);
        } else {
            DEALLOCATED.fetch_add(layout.size() - new_size, Ordering::Relaxed);
        }
        // SAFETY: Caller upholds GlobalAlloc::realloc preconditions for pointers from System.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: Caller upholds GlobalAlloc::alloc_zeroed preconditions; delegates to System.
        unsafe { System.alloc_zeroed(layout) }
    }
}

/// The live bytes allocated through the counting allocator.
pub(crate) fn live() -> i64 {
    ALLOCATED.load(Ordering::Relaxed) as i64 - DEALLOCATED.load(Ordering::Relaxed) as i64
}

/// New blocks allocated through the counting allocator.
pub(crate) fn allocs() -> u64 {
    ALLOCS.load(Ordering::Relaxed) as u64
}

// ---------------------------------------------------------------------------------------------
// CPU ticks of every thread of this process (USER_HZ = 100), as T41/T44's harnesses use.

pub(crate) fn self_ticks() -> u64 {
    let mut sum = 0u64;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for t in tasks.flatten() {
            let s = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
            sum += ticks_of(&s);
        }
    }
    sum
}

fn ticks_of(stat: &str) -> u64 {
    let after = stat.rsplit_once(')').map_or("", |(_, r)| r);
    let f: Vec<u64> = after.split_whitespace().map(|x| x.parse().unwrap_or(0)).collect();
    f.get(11).copied().unwrap_or(0) + f.get(12).copied().unwrap_or(0)
}

/// Microseconds of CPU per unit (USER_HZ = 100).
pub(crate) fn us_per(units: u64, ticks: u64) -> f64 {
    if units == 0 {
        0.0
    } else {
        ticks as f64 * 10_000.0 / units as f64
    }
}

// ---------------------------------------------------------------------------------------------
// The benchmark's timing and output line.

/// Runs `f` for `secs` after a warm-up of a tenth of it; returns (runs, wall, CPU ticks) over
/// the measured part. The warm-up is the rows' "warm-up unmeasured".
pub(crate) fn measure(secs: f64, mut f: impl FnMut()) -> (u64, Duration, u64) {
    let warm = Instant::now();
    while warm.elapsed().as_secs_f64() < secs / 10.0 {
        f();
    }
    let tick0 = self_ticks();
    let start = Instant::now();
    let mut n = 0u64;
    let mut batch = 1u64;
    loop {
        for _ in 0..batch {
            f();
        }
        n += batch;
        let e = start.elapsed();
        if e.as_secs_f64() >= secs {
            return (n, e, self_ticks().saturating_sub(tick0));
        }
        batch = (batch * 2).min(1 << 14);
    }
}

/// Prints the one line the runner parses:
/// `<prefix> mode=<m> units=<n> seconds=<s> rate=<n/s> cpu-us=<x> errors=<e> [extras]`.
pub(crate) fn print_line(
    prefix: &str,
    mode: &str,
    units: u64,
    seconds: f64,
    ticks: u64,
    errors: usize,
    extras: &str,
) {
    let rate = if seconds > 0.0 {
        units as f64 / seconds
    } else {
        0.0
    };
    println!(
        "{prefix} mode={mode} units={units} seconds={seconds:.3} rate={rate:.1} cpu-us={:.3} errors={errors} {extras}",
        us_per(units, ticks)
    );
}

// ---------------------------------------------------------------------------------------------
// fit's ABI host and the `headers` guest (tests/guests/headers-go.wasm.gz), as the base and
// current wasm-bench examples have them.

/// One request, as fit's ABI sees it.
#[derive(Default)]
pub(crate) struct Host {
    method: String,
    path: String,
    config: Vec<u8>,
    request: Vec<(String, String)>,
    /// (op, name, value): op 0 set, 1 add, 2 del.
    response: Vec<(u32, String, String)>,
    status: u32,
    body: Vec<u8>,
}

impl Host {
    pub(crate) fn reset(&mut self) {
        self.request.clear();
        self.request.push(("X-Secret".into(), "s3cret".into()));
        self.request.push(("User-Agent".into(), "bench".into()));
        self.response.clear();
        self.status = 0;
        self.body.clear();
    }
}

pub(crate) fn new_host() -> Host {
    let mut h = Host {
        method: "GET".into(),
        path: "/a".into(),
        config: b"c".to_vec(),
        ..Host::default()
    };
    h.reset();
    h
}

fn field(c: &Caller<'_, Host>, ptr: u32, len: u32) -> Result<String, Trap> {
    Ok(String::from_utf8_lossy(c.read(ptr, len)?).into_owned())
}

fn give(c: &mut Caller<'_, Host>, buf: u32, cap: u32, v: &[u8]) -> Result<i32, Trap> {
    let n = v.len().min(cap as usize);
    c.write(buf, &v[..n])?;
    Ok(v.len() as i32)
}

/// WASI, and fit's ABI as the tests' linker has it (`tests/guests.rs`).
pub(crate) fn linker() -> Linker<Host> {
    type C<'a, 'b> = &'a mut Caller<'b, Host>;
    let mut l = Linker::new();
    l.wasi_preview1(WasiConfig::new().output(|_, _| {}))
        .unwrap()
        .trap_unresolved(true);
    l.func_wrap(
        "fit",
        "header_get",
        |c: C<'_, '_>, (kind, np, nl, buf, cap): (u32, u32, u32, u32, u32)| {
            let name = field(c, np, nl)?;
            let v = if kind == 0 {
                c.state()
                    .request
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    .map(|(_, v)| v.clone())
            } else {
                None
            };
            match v {
                Some(v) => give(c, buf, cap, v.as_bytes()),
                None => Ok(-1),
            }
        },
    )
    .unwrap();
    for (name, op) in [("header_set", 0), ("header_add", 1)] {
        l.func_wrap(
            "fit",
            name,
            move |c: C<'_, '_>, (kind, np, nl, vp, vl): (u32, u32, u32, u32, u32)| {
                let (n, v) = (field(c, np, nl)?, field(c, vp, vl)?);
                let h = c.state_mut();
                if kind == 0 {
                    if op == 0 {
                        h.request.retain(|(x, _)| !x.eq_ignore_ascii_case(&n));
                    }
                    h.request.push((n, v));
                } else {
                    h.response.push((op, n, v));
                }
                Ok(())
            },
        )
        .unwrap();
    }
    l.func_wrap(
        "fit",
        "header_del",
        |c: C<'_, '_>, (kind, np, nl): (u32, u32, u32)| {
            let n = field(c, np, nl)?;
            let h = c.state_mut();
            if kind == 0 {
                h.request.retain(|(x, _)| !x.eq_ignore_ascii_case(&n));
            } else {
                h.response.push((2, n, String::new()));
            }
            Ok(())
        },
    )
    .unwrap();
    l.func_wrap(
        "fit",
        "request_get",
        |c: C<'_, '_>, (f, buf, cap): (u32, u32, u32)| {
            let h = c.state();
            let v: &[u8] = match f {
                0 => h.method.as_bytes(),
                1 => h.path.as_bytes(),
                5 => &h.config,
                2..=4 => &[],
                _ => return Ok(-1),
            };
            let v = v.to_vec();
            give(c, buf, cap, &v)
        },
    )
    .unwrap();
    l.func_wrap(
        "fit",
        "respond",
        |c: C<'_, '_>, (status, p, n): (u32, u32, u32)| {
            let body = c.read(p, n)?.to_vec();
            let h = c.state_mut();
            h.status = status;
            h.body = body;
            Ok(())
        },
    )
    .unwrap();
    l.func_wrap(
        "fit",
        "log",
        |c: C<'_, '_>, (_level, p, n): (i32, u32, u32)| {
            c.read(p, n)?;
            Ok(())
        },
    )
    .unwrap();
    l
}

pub(crate) fn headers_module() -> Arc<Module> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guests/headers-go.wasm.gz");
    let gz = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let bytes = akio_deflate::decompress(akio_deflate::Format::Gzip, &gz, 64 << 20).unwrap();
    Arc::new(Module::new(&bytes, &ModuleLimits::default()).unwrap())
}

// ---------------------------------------------------------------------------------------------
// The tiny spin guest (the pool's test guest): `bump` and `spin` (a loop that never ends),
// built with the tests' module builder.

/// A module with one page of memory, `bump` (i32 at 0 + 1) and `spin` (loop br 0).
pub(crate) fn spin_module() -> Arc<Module> {
    let mut b = Builder::default();
    let unit = b.ty(&[], &[]);
    let ret = b.ty(&[], &[I32]);
    let bump = Code::default()
        .i32c(0)
        .i32c(0)
        .op(&[0x28, 0x02, 0x00])
        .i32c(1)
        .op(&[0x6a])
        .op(&[0x36, 0x02, 0x00])
        .i32c(0)
        .op(&[0x28, 0x02, 0x00])
        .end();
    let f = b.func(ret, &[], bump);
    b.export("bump", f);
    let f = b.func(
        unit,
        &[],
        Code::default().op(&[0x03, 0x40, 0x0c, 0x00, 0x0b]).end(),
    );
    b.export("spin", f);
    b.memory(1, None);
    b.load()
}

/// A module whose `spin` calls the imported `bench.signal` host function once, then loops: the
/// host call wakes the main thread while the guest is inside the call, and the interrupt then
/// stops it at the next instruction slice's meter check (the check ADR-218 leaves unchanged).
pub(crate) fn spin_signal_module() -> Arc<Module> {
    let mut b = Builder::default();
    let unit = b.ty(&[], &[]);
    let signal = b.import_func("bench", "signal", unit);
    let f = b.func(
        unit,
        &[],
        Code::default()
            .call(signal)
            .op(&[0x03, 0x40, 0x0c, 0x00, 0x0b])
            .end(),
    );
    b.export("spin", f);
    b.memory(1, None);
    b.load()
}

/// The linker for `spin_signal_module`: `bench.signal` bumps the shared count and notifies the
/// main thread's condition variable. The main thread sleeps in the condition variable until the
/// guest is inside the call; the stop latency is then measured from the interrupt.
pub(crate) fn spin_signal_linker(state: Arc<(Mutex<u64>, Condvar)>) -> Linker<()> {
    let mut l: Linker<()> = Linker::new();
    l.func_wrap(
        "bench",
        "signal",
        move |_: &mut Caller<'_, ()>, (): ()| {
            let (lock, cv) = &*state;
            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
            *g += 1;
            cv.notify_all();
            Ok(())
        },
    )
    .unwrap();
    l
}

/// A thread-safe counter for errors and events (the harness's `errors`).
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn new() -> Counter {
        Counter(AtomicU64::new(0))
    }

    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}
