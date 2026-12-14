//! arpc RPC benchmark: server, external client, and legacy in-process loopback modes.
//!
//! Server mode (matches `http-bench` / `grpc-bench` CLI conventions, serving `/echo`):
//!
//!   `arpc-bench server <addr> <threads> <epoll|uring|work-stealing>`
//!
//! External client mode (drives `akio-arpc` or Go `arpc-go-ref` over the exact same wire format;
//! when `server_pid` is given on Linux, samples `/proc/<pid>/stat` over the measured window for
//! server CPU ns/call):
//!
//!   `arpc-bench client <addr> <conns> <depth> <secs> <bytes> <threads> [server_pid] [clk_tck]`
//!
//! Legacy in-process loopback mode (preserved for older A/B scripts):
//!
//!   `arpc-bench [conns] [depth] [secs] [payload] [timeout_ms] [middleware]`
//!   (defaults 8 64 5 64 0 0; `timeout_ms` 0 calls with `timeout: None`; `middleware` wraps
//!   `/echo` in that many pass-through middleware).

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener, Scheduling, WorkStealingConfig};
use akio_arpc::{CallError, METHOD_NOT_FOUND, Peer, Routes, Server, dial_blocking};

/// Reads user + system CPU ticks of `pid` from `/proc/<pid>/stat` (Linux).
fn server_cpu_ticks(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after = text.rsplit_once(')')?.1;
    let mut fields = after.split_whitespace();
    let utime: u64 = fields.nth(11)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime + stime)
}

fn run_server(args: &[String]) -> std::io::Result<()> {
    if args.len() < 3 {
        eprintln!("usage: arpc-bench server <addr> <threads> <epoll|uring|work-stealing>");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("server address");
    let threads: usize = args[1].parse().expect("threads");
    let backend = match args[2].as_str() {
        "uring" => Backend::IoUring(Default::default()),
        _ => Backend::Epoll,
    };
    let work_stealing = args[2] == "work-stealing";

    let routes = Routes::new().handle("/echo", |ctx| {
        let b = ctx.body().to_vec();
        ctx.write(&b);
    });

    let mut listener = Listener::tcp(addr).backend(backend);
    listener = if work_stealing {
        listener.scheduling(Scheduling::WorkStealing(WorkStealingConfig::new(
            1, threads,
        )))
    } else {
        listener.scheduling(Scheduling::EventLoops).threads(threads)
    };
    let engine = Engine::builder()
        .listen(listener.serve(Server::new(Arc::new(routes))))
        .build()?;
    println!("listening on {:?}", engine.local_addrs());
    engine.run()
}

struct ClientDriver {
    peer: Peer,
    payload: Vec<u8>,
    expected_len: usize,
    expected_first: u8,
    expected_last: u8,
    done: AtomicU64,
    failed: AtomicU64,
    stop: Arc<AtomicBool>,
}

fn issue_client(d: &Arc<ClientDriver>) {
    if d.stop.load(Ordering::Relaxed) {
        return;
    }
    let d2 = d.clone();
    let expected_len = d.expected_len;
    let expected_first = d.expected_first;
    let expected_last = d.expected_last;
    d.peer.call_async("/echo", &d.payload, None, move |r| {
        let valid = match r {
            Ok(reply) => {
                reply.len() == expected_len
                    && (expected_len == 0
                        || (reply[0] == expected_first
                            && reply[expected_len - 1] == expected_last))
            }
            Err(_) => false,
        };
        if valid {
            d2.done.fetch_add(1, Ordering::Relaxed);
        } else if !d2.stop.load(Ordering::Relaxed) {
            d2.failed.fetch_add(1, Ordering::Relaxed);
        }
        issue_client(&d2);
    });
}

fn run_client(args: &[String]) -> std::io::Result<()> {
    if args.len() < 6 {
        eprintln!(
            "usage: arpc-bench client <addr> <conns> <depth> <secs> <bytes> <threads> [server_pid] [clk_tck]"
        );
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("server address");
    let conns: usize = args[1].parse().expect("conns");
    let depth: usize = args[2].parse().expect("depth");
    let secs: u64 = args[3].parse().expect("secs");
    let bytes: usize = args[4].parse().expect("bytes");
    let client_threads: usize = args[5].parse().expect("client threads");
    let server_pid: u32 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);
    let clk_tck: u64 = args
        .get(7)
        .and_then(|s| s.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(100);

    let payload: Vec<u8> = (0..bytes)
        .map(|i| i.wrapping_mul(31).wrapping_add(7) as u8)
        .collect();
    let expected_first = payload.first().copied().unwrap_or(0);
    let expected_last = payload.last().copied().unwrap_or(0);

    let engine = Arc::new(
        Engine::builder()
            .client_threads(client_threads)
            .build()?,
    );
    engine.start()?;

    // Disable per-call default timers on the load generator so the client does not arm/cancel a
    // deadline timer per request; warm-up checks below use an explicit 5 s timeout.
    let client_routes = Arc::new(Routes::new().call_timeout(None));
    let stop = Arc::new(AtomicBool::new(false));
    let mut drivers = Vec::with_capacity(conns);

    for i in 0..conns {
        let peer = dial_blocking(&engine, addr, client_routes.clone())?;
        // Verify full wire interop on connection 0 before timed load starts.
        if i == 0 {
            let check_timeout = Some(Duration::from_secs(5));
            let reply = peer
                .call("/echo", &payload, check_timeout)
                .wait()
                .map_err(|e| std::io::Error::other(format!("warm-up /echo failed: {e}")))?;
            if reply != payload {
                return Err(std::io::Error::other(format!(
                    "warm-up /echo mismatch: got {} bytes, want {}",
                    reply.len(),
                    payload.len()
                )));
            }
            let probe = b"arpc-interop-check";
            let probe_reply = peer
                .call("/echo", probe, check_timeout)
                .wait()
                .map_err(|e| std::io::Error::other(format!("warm-up probe failed: {e}")))?;
            if probe_reply.as_slice() != probe {
                return Err(std::io::Error::other(
                    "warm-up probe mismatch: server did not echo dynamic payload",
                ));
            }
            match peer.call("/missing", b"", check_timeout).wait() {
                Err(CallError::Remote(msg)) if msg == METHOD_NOT_FOUND => {}
                other => {
                    return Err(std::io::Error::other(format!(
                        "warm-up /missing mismatch: got {other:?}, want Remote({METHOD_NOT_FOUND:?})"
                    )));
                }
            }
        }
        drivers.push(Arc::new(ClientDriver {
            peer,
            payload: payload.clone(),
            expected_len: payload.len(),
            expected_first,
            expected_last,
            done: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            stop: stop.clone(),
        }));
    }

    for d in &drivers {
        for _ in 0..depth {
            issue_client(d);
        }
    }

    // 1 s warm-up under full concurrency.
    std::thread::sleep(Duration::from_secs(1));

    let totals = || {
        let mut ok = 0u64;
        let mut fail = 0u64;
        for d in &drivers {
            ok += d.done.load(Ordering::Relaxed);
            fail += d.failed.load(Ordering::Relaxed);
        }
        (ok, fail)
    };

    let (c0, f0) = totals();
    let s0 = server_cpu_ticks(server_pid);
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(secs));
    let el = t0.elapsed();
    let s1 = server_cpu_ticks(server_pid);
    let (c1, f1) = totals();
    stop.store(true, Ordering::Relaxed);

    let calls = c1.saturating_sub(c0);
    let fails = f1;
    let rate = calls as f64 / el.as_secs_f64();
    let srv_cpu_secs = match (s0, s1) {
        (Some(a), Some(b)) => b.saturating_sub(a) as f64 / clk_tck as f64,
        _ => 0.0,
    };
    let srv_ns = if calls > 0 && srv_cpu_secs > 0.0 {
        srv_cpu_secs * 1e9 / calls as f64
    } else {
        0.0
    };
    println!(
        "arpc-bench client conns={conns} depth={depth} bytes={bytes} threads={client_threads}: \
         {rate:.0} calls/s ({calls} in {:.2} s, srv_cpu {srv_cpu_secs:.3} s, {srv_ns:.0} ns/call, \
         {fails} failed)",
        el.as_secs_f64(),
    );

    std::thread::sleep(Duration::from_millis(100));
    for d in &drivers {
        d.peer.close();
    }
    engine.shutdown();
    engine.wait();

    if fails > 0 || calls == 0 || f0 > 0 {
        std::process::exit(1);
    }
    Ok(())
}

// ---- legacy in-process loopback mode ---------------------------------------------------------

fn arg(i: usize, default: u64) -> u64 {
    std::env::args()
        .nth(i)
        .and_then(|a| a.parse().ok())
        .unwrap_or(default)
}

struct Driver {
    peer: Peer,
    payload: Vec<u8>,
    timeout: Option<Duration>,
    done: AtomicU64,
    stop: Arc<AtomicBool>,
}

fn issue(d: &Arc<Driver>) {
    if d.stop.load(Ordering::Relaxed) {
        return;
    }
    let d2 = d.clone();
    d.peer.call_async("/echo", &d.payload, d.timeout, move |r| {
        if r.is_ok() {
            d2.done.fetch_add(1, Ordering::Relaxed);
        }
        issue(&d2);
    });
}

fn run_legacy() -> std::io::Result<()> {
    let conns = arg(1, 8) as usize;
    let depth = arg(2, 64) as usize;
    let secs = arg(3, 5);
    let payload = vec![b'x'; arg(4, 64) as usize];
    let timeout = match arg(5, 0) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    };
    let mut routes = Routes::new().handle("/echo", |ctx| {
        let b = ctx.body().to_vec();
        ctx.write(&b);
    });
    let middleware = arg(6, 0);
    for _ in 0..middleware {
        routes = routes.middleware(|ctx, next| next.run(ctx));
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                    .threads((threads / 2).max(1))
                    .serve(Server::new(Arc::new(routes))),
            )
            .client_threads((threads / 2).max(1))
            .build()?,
    );
    e.start()?;
    let addr = e.local_addrs()[0];
    let stop = Arc::new(AtomicBool::new(false));
    let drivers: Vec<_> = (0..conns)
        .map(|_| {
            Ok(Arc::new(Driver {
                peer: dial_blocking(&e, addr, Arc::new(Routes::new()))?,
                payload: payload.clone(),
                timeout,
                done: AtomicU64::new(0),
                stop: stop.clone(),
            }))
        })
        .collect::<std::io::Result<_>>()?;
    for d in &drivers {
        for _ in 0..depth {
            issue(d);
        }
    }
    std::thread::sleep(Duration::from_secs(1)); // warm-up
    let count = || {
        drivers
            .iter()
            .map(|d| d.done.load(Ordering::Relaxed))
            .sum::<u64>()
    };
    let (c0, t0) = (count(), Instant::now());
    std::thread::sleep(Duration::from_secs(secs));
    let (c1, el) = (count(), t0.elapsed());
    stop.store(true, Ordering::Relaxed);
    println!(
        "arpc conns={conns} depth={depth} payload={} timeout={timeout:?} middleware={middleware}: {:.0} calls/s",
        payload.len(),
        (c1 - c0) as f64 / el.as_secs_f64()
    );
    std::thread::sleep(Duration::from_millis(200));
    for d in &drivers {
        d.peer.close();
    }
    e.shutdown();
    e.wait();
    Ok(())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("server") => run_server(&args[1..]),
        Some("client") => run_client(&args[1..]),
        _ => run_legacy(),
    }
}
