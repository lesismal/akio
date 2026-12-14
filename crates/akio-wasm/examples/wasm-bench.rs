//! What a guest call and module load cost (ADR-125, W5; M15-T11): warm calls of fit's Go
//! `headers` plugin and the Proxy-Wasm `http_routing` guest, the interpreter's parts, the pool's
//! hand-off (idle and saturated), and module load + instantiation of fit's committed guests.
//!
//! ```text
//! cargo run --release -p akio-wasm --example wasm-bench -- [scenario ...] [--secs S]
//! ```
//!
//! Scenarios (all by default):
//!
//! - `headers`: fit's `headers` plugin (Go `wasip1`, `tests/guests/headers-go.wasm.gz`, 4.56 MB)
//!   called on one warm instance with fit's ABI, `fit_on_request` for `/a`.
//! - `entry`: an export that returns a constant: entering and leaving the guest.
//! - `loop`: a guest loop of 1,000 iterations of six instructions: dispatch per instruction.
//! - `host`: a guest loop calling an imported `(i32, i32) -> i32` host function 1,000 times a
//!   call: a host call's cost, its loop subtracted (`loop`).
//! - `pool`: `headers` through an [`InstancePool`] of one instance, one job at a time, from
//!   `submit` to its completion (idle-thread wake-up).
//! - `pool-busy`: `headers` through an [`InstancePool`] of one instance with 8 jobs kept in
//!   flight so the worker pulls the next job without sleeping.
//! - `http_routing` (`pw-route`, `pw-pass`): Proxy-Wasm Go SDK `http_routing` guest
//!   (`tests/guests/http_routing-go.wasm.gz`, 2.90 MB) full request lifecycle
//!   (`proxy_on_context_create`, `proxy_on_request_headers`, `proxy_on_done`, `proxy_on_log`,
//!   `proxy_on_delete`), both routing to canary (`pw-route`, exercises `proxy_on_memory_allocate`
//!   re-entry) and pass-through (`pw-pass`, matching fit's `BenchmarkProxyWasm`).
//! - `load`: `Module::new` (decode + validate + translate) and `instantiate` + `initialize_reactor`
//!   on the committed guests (`headers-go.wasm` 4.56 MB, `http_routing-go.wasm` 2.90 MB,
//!   `sync-rust.wasm` 0.17 MB), inflated in RAM beforehand.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{
    hint::black_box,
    path::Path,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use akio_wasm::{
    Budget, Caller, InstanceLimits, InstancePool, InterruptHandle, Linker, Module, ModuleLimits,
    PoolConfig, Store, Trap, TypedFunc, Value, WasiConfig,
};
use common::{Builder, Code, I32};

/// One request, as fit's ABI and Proxy-Wasm's ABI see it.
#[derive(Default)]
struct Host {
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
    fn reset_fit(&mut self) {
        self.request.clear();
        self.request.push(("X-Secret".into(), "s3cret".into()));
        self.request.push(("User-Agent".into(), "bench".into()));
        self.response.clear();
        self.status = 0;
        self.body.clear();
    }

    fn reset_pw(&mut self) {
        self.request.clear();
        self.request
            .push((":authority".into(), "example.com".into()));
        self.request.push((":path".into(), "/a".into()));
        self.request.push((":method".into(), "GET".into()));
        self.request.push((":scheme".into(), "http".into()));
    }
}

fn new_fit_host() -> Host {
    let mut h = Host {
        method: "GET".into(),
        path: "/a".into(),
        config: b"c".to_vec(),
        ..Host::default()
    };
    h.reset_fit();
    h
}

fn new_pw_host(config: &[u8]) -> Host {
    let mut h = Host {
        config: config.to_vec(),
        ..Host::default()
    };
    h.reset_pw();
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

const PW_OK: i32 = 0;
const PW_NOT_FOUND: i32 = 1;

fn pw_give(c: &mut Caller<'_, Host>, data: &[u8], ptr_at: u32, size_at: u32) -> Result<i32, Trap> {
    let mut p = 0;
    if !data.is_empty() {
        let alloc = c
            .export("proxy_on_memory_allocate")
            .and_then(|e| e.func())
            .ok_or_else(|| Trap::Host("no proxy_on_memory_allocate".into()))?;
        let mut out = [Value::I32(0)];
        c.call(alloc, &[Value::I32(data.len() as i32)], &mut out)?;
        p = out[0].i32().unwrap_or(0) as u32;
        c.write(p, data)?;
    }
    c.write_u32(ptr_at, p)?;
    c.write_u32(size_at, data.len() as u32)?;
    Ok(PW_OK)
}

/// WASI, fit's ABI, and Proxy-Wasm's ABI (`tests/guests.rs`).
fn linker() -> Linker<Host> {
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
    // Proxy-Wasm ABI (`http_routing`).
    l.func_wrap(
        "env",
        "proxy_log",
        |c: C<'_, '_>, (_level, p, n): (i32, u32, u32)| {
            c.read(p, n)?;
            Ok(PW_OK)
        },
    )
    .unwrap();
    l.func_wrap(
        "env",
        "proxy_set_effective_context",
        |_: C<'_, '_>, _: i32| Ok(PW_OK),
    )
    .unwrap();
    l.func_wrap(
        "env",
        "proxy_get_buffer_bytes",
        |c: C<'_, '_>, (kind, start, size, ptr_at, size_at): (u32, u32, u32, u32, u32)| {
            if kind != 7 {
                return Ok(PW_NOT_FOUND);
            }
            let cfg = c.state().config.clone();
            let s = (start as usize).min(cfg.len());
            let e = s.saturating_add(size as usize).min(cfg.len());
            pw_give(c, &cfg[s..e], ptr_at, size_at)
        },
    )
    .unwrap();
    l.func_wrap(
        "env",
        "proxy_get_header_map_value",
        |c: C<'_, '_>, (map, kp, kn, ptr_at, size_at): (u32, u32, u32, u32, u32)| {
            let k = field(c, kp, kn)?;
            let v = c
                .state()
                .request
                .iter()
                .find(|(n, _)| map == 0 && n.eq_ignore_ascii_case(&k))
                .map(|(_, v)| v.clone());
            match v {
                Some(v) => pw_give(c, v.as_bytes(), ptr_at, size_at),
                None => Ok(PW_NOT_FOUND),
            }
        },
    )
    .unwrap();
    l.func_wrap(
        "env",
        "proxy_replace_header_map_value",
        |c: C<'_, '_>, (map, kp, kn, vp, vn): (u32, u32, u32, u32, u32)| {
            let (k, v) = (field(c, kp, kn)?, field(c, vp, vn)?);
            if map != 0 {
                return Ok(PW_NOT_FOUND);
            }
            let h = c.state_mut();
            h.request.retain(|(n, _)| !n.eq_ignore_ascii_case(&k));
            h.request.push((k, v));
            Ok(PW_OK)
        },
    )
    .unwrap();
    l
}

fn guest_bytes(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/guests")
        .join(format!("{name}.wasm.gz"));
    let gz = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    akio_deflate::decompress(akio_deflate::Format::Gzip, &gz, 64 << 20).unwrap()
}

fn guest_module(name: &str) -> Arc<Module> {
    let bytes = guest_bytes(name);
    Arc::new(Module::new(&bytes, &ModuleLimits::default()).unwrap())
}

/// The pool's budget for one job: a deadline and an interrupt.
fn job_budget(stop: &InterruptHandle) -> Budget {
    Budget::deadline(Instant::now() + Duration::from_millis(100)).with_interrupt(stop)
}

/// Runs `f` for `secs` after a warm-up of a tenth of it; the mean time a run, and the runs.
fn time(secs: f64, mut f: impl FnMut()) -> (Duration, u64) {
    let warm = Instant::now();
    while warm.elapsed().as_secs_f64() < secs / 10.0 {
        f();
    }
    let mut n = 0u64;
    let start = Instant::now();
    let mut batch = 1u64;
    loop {
        for _ in 0..batch {
            f();
        }
        n += batch;
        let e = start.elapsed();
        if e.as_secs_f64() >= secs {
            return (e / u32::try_from(n).unwrap_or(u32::MAX), n);
        }
        batch = (batch * 2).min(1 << 14);
    }
}

/// Runs slower operations (`Module::new`, instantiation) one at a time without batch overshoot.
fn time_slow(secs: f64, mut f: impl FnMut()) -> (Duration, u64) {
    // At least one warm-up iteration.
    f();
    let mut n = 0u64;
    let start = Instant::now();
    loop {
        f();
        n += 1;
        let e = start.elapsed();
        if e.as_secs_f64() >= secs && n >= 3 {
            return (e / u32::try_from(n).unwrap_or(u32::MAX), n);
        }
    }
}

fn report(name: &str, per: Duration, runs: u64, extra: &str) {
    println!(
        "{name:<20} {:>12.1} ns a call  ({runs} calls){extra}",
        per.as_nanos() as f64
    );
}

fn headers(secs: f64) {
    let m = guest_module("headers-go");
    let mut s = Store::new(new_fit_host(), InstanceLimits::default());
    let inst = linker()
        .instantiate(&mut s, &m, &Budget::unlimited())
        .unwrap();
    s.initialize_reactor(inst, &Budget::unlimited()).unwrap();
    let f: TypedFunc<(), i32> = s
        .typed_func(s.export_func(inst, "fit_on_request").unwrap())
        .unwrap();
    let stop = InterruptHandle::new();
    let (per, runs) = time(secs, || {
        s.state_mut().reset_fit();
        assert_eq!(f.call(&mut s, (), &job_budget(&stop)), Ok(0));
    });
    assert_eq!(s.state().response.len(), 3);
    let fuel = s.fuel_used();
    report(
        "headers",
        per,
        runs,
        &format!(
            ", {fuel} instructions, {:.2} ns an instruction",
            per.as_nanos() as f64 / fuel as f64
        ),
    );
}

fn http_routing_case(name: &str, config: &[u8], want_authority: &str, secs: f64) {
    let m = guest_module("http_routing-go");
    let mut s = Store::new(new_pw_host(config), InstanceLimits::default());
    let inst = linker()
        .instantiate(&mut s, &m, &Budget::unlimited())
        .unwrap();
    s.initialize_reactor(inst, &Budget::unlimited()).unwrap();
    let create: TypedFunc<(i32, i32), ()> = s
        .typed_func(s.export_func(inst, "proxy_on_context_create").unwrap())
        .unwrap();
    let vm_start: TypedFunc<(i32, i32), i32> = s
        .typed_func(s.export_func(inst, "proxy_on_vm_start").unwrap())
        .unwrap();
    let configure: TypedFunc<(i32, i32), i32> = s
        .typed_func(s.export_func(inst, "proxy_on_configure").unwrap())
        .unwrap();
    let req_headers: TypedFunc<(i32, i32, i32), i32> = s
        .typed_func(s.export_func(inst, "proxy_on_request_headers").unwrap())
        .unwrap();
    let done: TypedFunc<i32, i32> = s
        .typed_func(s.export_func(inst, "proxy_on_done").unwrap())
        .unwrap();
    let log_fn: TypedFunc<i32, ()> = s
        .typed_func(s.export_func(inst, "proxy_on_log").unwrap())
        .unwrap();
    let delete: TypedFunc<i32, ()> = s
        .typed_func(s.export_func(inst, "proxy_on_delete").unwrap())
        .unwrap();

    create.call(&mut s, (1, 0), &Budget::unlimited()).unwrap();
    assert_ne!(vm_start.call(&mut s, (1, 0), &Budget::unlimited()), Ok(0));
    assert_ne!(
        configure.call(&mut s, (1, config.len() as i32), &Budget::unlimited()),
        Ok(0)
    );

    let stop = InterruptHandle::new();
    let mut next_id = 2i32;
    let mut run_req = |s: &mut Store<Host>| -> u64 {
        let id = next_id;
        next_id = next_id.wrapping_add(1);
        if next_id <= 1 {
            next_id = 2;
        }
        s.state_mut().reset_pw();
        let b = job_budget(&stop);
        let mut fuel = 0u64;
        create.call(s, (id, 1), &b).unwrap();
        fuel += s.fuel_used();
        assert_eq!(req_headers.call(s, (id, 4, 1), &b), Ok(0));
        fuel += s.fuel_used();
        done.call(s, id, &b).unwrap();
        fuel += s.fuel_used();
        log_fn.call(s, id, &b).unwrap();
        fuel += s.fuel_used();
        delete.call(s, id, &b).unwrap();
        fuel += s.fuel_used();
        fuel
    };

    let (per, runs) = time(secs, || {
        run_req(&mut s);
    });
    let fuel = run_req(&mut s);
    let authority = s
        .state()
        .request
        .iter()
        .find(|(n, _)| n == ":authority")
        .map_or("", |(_, v)| v.as_str());
    assert_eq!(authority, want_authority);
    report(
        name,
        per,
        runs,
        &format!(
            ", {fuel} instructions, {:.2} ns an instruction",
            per.as_nanos() as f64 / fuel as f64
        ),
    );
}

fn tiny(secs: f64) {
    // entry: () -> i32 { 7 }
    // loop: (n) -> i32 { i = n; acc = 0; do { acc += i; i -= 1 } while i != 0; acc }
    // host: (n) -> i32 { i = n; do { acc = h(acc, i); i -= 1 } while i != 0; acc }
    let mut b = Builder::default();
    let t2 = b.ty(&[I32, I32], &[I32]);
    let h = b.import_func("bench", "h", t2);
    let t0 = b.ty(&[], &[I32]);
    let t1 = b.ty(&[I32], &[I32]);
    let entry = b.func(t0, &[], Code::default().i32c(7).end());
    b.export("entry", entry);
    let body = |host: bool| {
        let c = Code::default().op(&[0x03, 0x40]); // loop
        let c = if host {
            c.get(1).get(0).call(h).set(1)
        } else {
            c.get(1).get(0).op(&[0x6a]).set(1) // acc = acc + i
        };
        c.get(0)
            .i32c(1)
            .op(&[0x6b]) // i - 1
            .tee(0)
            .op(&[0x0d, 0x00]) // br_if 0
            .op(&[0x0b]) // end loop
            .get(1)
            .end()
    };
    let lp = b.func(t1, &[(1, I32)], body(false));
    b.export("loop", lp);
    let hp = b.func(t1, &[(1, I32)], body(true));
    b.export("host", hp);
    let m = b.load();

    let mut l: Linker<()> = Linker::new();
    l.func_wrap(
        "bench",
        "h",
        |_: &mut Caller<'_, ()>, (a, b): (i32, i32)| Ok(a.wrapping_add(b)),
    )
    .unwrap();
    let mut s = Store::new((), InstanceLimits::default());
    let inst = l.instantiate(&mut s, &m, &Budget::unlimited()).unwrap();
    let stop = InterruptHandle::new();
    let entry: TypedFunc<(), i32> = s.typed_func(s.export_func(inst, "entry").unwrap()).unwrap();
    let (per, runs) = time(secs, || {
        assert_eq!(entry.call(&mut s, (), &job_budget(&stop)), Ok(7));
    });
    report("entry", per, runs, "");

    const N: i32 = 1000;
    let lp: TypedFunc<i32, i32> = s.typed_func(s.export_func(inst, "loop").unwrap()).unwrap();
    let (loop_per, runs) = time(secs, || {
        lp.call(&mut s, N, &job_budget(&stop)).unwrap();
    });
    let fuel = s.fuel_used();
    report(
        "loop",
        loop_per,
        runs,
        &format!(
            ", {fuel} instructions, {:.2} ns an instruction",
            loop_per.saturating_sub(per).as_nanos() as f64 / fuel as f64
        ),
    );

    let hp: TypedFunc<i32, i32> = s.typed_func(s.export_func(inst, "host").unwrap()).unwrap();
    let (host_per, runs) = time(secs, || {
        hp.call(&mut s, N, &job_budget(&stop)).unwrap();
    });
    report(
        "host",
        host_per,
        runs,
        &format!(
            ", {:.1} ns a host call (the loop's cost taken off)",
            host_per.saturating_sub(loop_per).as_nanos() as f64 / f64::from(N)
        ),
    );
}

fn pool_idle(secs: f64) {
    let m = guest_module("headers-go");
    let mut config = PoolConfig::default();
    config.instances = 1;
    let pool = InstancePool::builder(m, linker(), |_| new_fit_host())
        .config(config)
        .build()
        .unwrap();
    let (tx, rx) = mpsc::channel::<i32>();
    let f = Arc::new(std::sync::OnceLock::<TypedFunc<(), i32>>::new());
    let (per, runs) = time(secs, || {
        let tx = tx.clone();
        let f = Arc::clone(&f);
        let job = move |p: &mut akio_wasm::Pooled<Host>| {
            let f = *f.get_or_init(|| p.typed_func("fit_on_request").unwrap());
            p.state_mut().reset_fit();
            p.call_typed(f, ()).unwrap()
        };
        let done = move |r: Result<i32, akio_wasm::JobError>| {
            tx.send(r.unwrap()).unwrap();
        };
        assert!(pool.submit(job, done).is_ok());
        assert_eq!(rx.recv().unwrap(), 0);
    });
    report("pool", per, runs, ", submit to completion, one at a time");
}

fn pool_busy(secs: f64) {
    const IN_FLIGHT: usize = 8;
    let m = guest_module("headers-go");
    let mut config = PoolConfig::default();
    config.instances = 1;
    config.queue = 64;
    let pool = InstancePool::builder(m, linker(), |_| new_fit_host())
        .config(config)
        .build()
        .unwrap();
    let (tx, rx) = mpsc::channel::<i32>();
    let f = Arc::new(std::sync::OnceLock::<TypedFunc<(), i32>>::new());
    let submit_one = || {
        let tx = tx.clone();
        let f = Arc::clone(&f);
        let job = move |p: &mut akio_wasm::Pooled<Host>| {
            let f = *f.get_or_init(|| p.typed_func("fit_on_request").unwrap());
            p.state_mut().reset_fit();
            p.call_typed(f, ()).unwrap()
        };
        let done = move |r: Result<i32, akio_wasm::JobError>| {
            tx.send(r.unwrap()).unwrap();
        };
        assert!(pool.submit(job, done).is_ok());
    };
    // Prime the pipeline so the worker always finds a queued job without sleeping.
    for _ in 0..IN_FLIGHT {
        submit_one();
    }
    let (per, runs) = time(secs, || {
        assert_eq!(rx.recv().unwrap(), 0);
        submit_one();
    });
    for _ in 0..IN_FLIGHT {
        assert_eq!(rx.recv().unwrap(), 0);
    }
    report(
        "pool-busy",
        per,
        runs,
        ", 1 instance, 8 in flight (no idle wake-up)",
    );
}

fn load_guests(secs: f64) {
    let link = linker();
    for (file, short, is_pw) in [
        ("headers-go", "headers", false),
        ("http_routing-go", "routing", true),
        ("sync-rust", "sync", false),
    ] {
        let bytes = guest_bytes(file);
        let mb = bytes.len() as f64 / (1024.0 * 1024.0);
        let (per, runs) = time_slow(secs, || {
            let m = Module::new(black_box(&bytes), &ModuleLimits::default()).unwrap();
            black_box(m);
        });
        let ms = per.as_secs_f64() * 1e3;
        let mibs = mb / per.as_secs_f64();
        report(
            &format!("load-mod-{short}"),
            per,
            runs,
            &format!(", {mb:.2} MiB ({ms:.2} ms, {mibs:.1} MiB/s)"),
        );

        let m = Arc::new(Module::new(&bytes, &ModuleLimits::default()).unwrap());
        let (per, runs) = time_slow(secs, || {
            let host = if is_pw {
                new_pw_host(&[2])
            } else {
                new_fit_host()
            };
            let mut s = Store::new(host, InstanceLimits::default());
            let inst = link.instantiate(&mut s, &m, &Budget::unlimited()).unwrap();
            s.initialize_reactor(inst, &Budget::unlimited()).unwrap();
            if is_pw {
                let create: TypedFunc<(i32, i32), ()> = s
                    .typed_func(s.export_func(inst, "proxy_on_context_create").unwrap())
                    .unwrap();
                let vm_start: TypedFunc<(i32, i32), i32> = s
                    .typed_func(s.export_func(inst, "proxy_on_vm_start").unwrap())
                    .unwrap();
                let configure: TypedFunc<(i32, i32), i32> = s
                    .typed_func(s.export_func(inst, "proxy_on_configure").unwrap())
                    .unwrap();
                create.call(&mut s, (1, 0), &Budget::unlimited()).unwrap();
                assert_ne!(vm_start.call(&mut s, (1, 0), &Budget::unlimited()), Ok(0));
                assert_ne!(configure.call(&mut s, (1, 1), &Budget::unlimited()), Ok(0));
            }
            black_box(s);
        });
        let ms = per.as_secs_f64() * 1e3;
        report(
            &format!("load-inst-{short}"),
            per,
            runs,
            &format!(", instantiate + init ({ms:.2} ms)"),
        );
    }
}

fn main() {
    let mut secs = 1.0;
    let mut which = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--secs" {
            secs = args.next().and_then(|s| s.parse().ok()).expect("--secs S");
        } else {
            which.push(a);
        }
    }
    let all = which.is_empty();
    let want = |n: &str| all || which.iter().any(|w| w == n);
    if want("headers") {
        headers(secs);
    }
    if want("http_routing") || want("pw-route") {
        http_routing_case("pw-route", &[2], "example.com-canary", secs);
    }
    if want("http_routing") || want("pw-pass") {
        http_routing_case("pw-pass", &[1], "example.com", secs);
    }
    if want("entry") || want("loop") || want("host") {
        tiny(secs);
    }
    if want("pool") {
        pool_idle(secs);
    }
    if want("pool-busy") {
        pool_busy(secs);
    }
    if want("load") {
        load_guests(secs);
    }
}
