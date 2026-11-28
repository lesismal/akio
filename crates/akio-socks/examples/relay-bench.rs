//! The SOCKS relay's benchmark workloads (ADR-191, docs/BENCHMARKS.md). Linux (CPU and memory
//! come from `/proc`). A SOCKS5 proxy with `threads` I/O threads on `backend` (`epoll`, or
//! `uring`; epoll schedules as `AKIO_DEFAULT_SCHEDULING` says: work stealing by default,
//! `event-loops` for per-thread loops) relays to an upstream on the same host.
//!
//! * `bulk <seconds> <conns> <backend> <threads>`: `conns` clients upload 256 KiB writes through
//!   the proxy to a sink as fast as they can. Prints the throughput and the CPU time the whole
//!   machine spent per GB moved.
//! * `echo <seconds> <conns> <backend> <threads>`: `conns` clients each send 64 bytes and wait
//!   for them back, through the proxy, from an echo upstream (an akio engine of its own). Prints
//!   round trips per second and the machine's CPU time per round trip.
//! * `mem <conns> <backend> <threads>`: opens `conns` idle tunnels to the echo upstream and
//!   prints the process's resident memory per tunnel (both of its connections, the client's
//!   socket and the upstream's included).
//!
//! Uses only API that existed before ADR-191, so the same file builds against older trees for
//! A/B runs.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, EngineRef, Handler, Listener, fn_acceptor};
use akio_socks::{Destinations, ProxyConfig, Socks};

/// Busy and total jiffies of the whole machine (`/proc/stat`, first line).
fn cpu_jiffies() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().sum();
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total - idle, total)
}

/// The process's resident bytes.
fn resident() -> usize {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<usize>().ok())
        .map_or(0, |p| p * 4096)
}

fn backend(name: &str) -> Backend {
    if name == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn proxy(be: &str, threads: usize) -> (Arc<Engine>, SocketAddr) {
    let mut cfg = ProxyConfig::default();
    cfg.destinations = Destinations::Any;
    cfg.idle_timeout = None;
    let er = EngineRef::new();
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .backend(backend(be))
                    .threads(threads)
                    .serve(Socks::new(er.clone()).config(cfg)),
            )
            .build()
            .unwrap(),
    );
    er.set(&e);
    e.start().unwrap();
    let a = e.local_addrs()[0];
    (e, a)
}

/// A tunnel to `target` through the SOCKS5 proxy at `proxy`.
fn tunnel(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let SocketAddr::V4(t) = target else {
        unreachable!()
    };
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut b = [0u8; 10];
    s.read_exact(&mut b[..2]).unwrap();
    let mut req = vec![5, 1, 0, 1];
    req.extend(t.ip().octets());
    req.extend(t.port().to_be_bytes());
    s.write_all(&req).unwrap();
    s.read_exact(&mut b).unwrap();
    assert_eq!(b[1], 0, "SOCKS reply");
    s
}

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

/// An echo server on its own engine (2 epoll threads).
fn echo_upstream() -> (Engine, SocketAddr) {
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .threads(2)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let a = e.local_addrs()[0];
    (e, a)
}

/// Measures `secs` seconds of `count`: (units per second, machine CPU-s per unit, CPUs busy).
fn measure(secs: u64, count: &AtomicU64) -> (f64, f64, f64) {
    thread::sleep(Duration::from_secs(1)); // warm-up
    let (b0, c0, w0) = (
        cpu_jiffies().0,
        count.load(Ordering::Relaxed),
        Instant::now(),
    );
    thread::sleep(Duration::from_secs(secs));
    let b1 = cpu_jiffies().0;
    let n = (count.load(Ordering::Relaxed) - c0) as f64;
    let wall = w0.elapsed().as_secs_f64();
    let busy = (b1 - b0) as f64 / 100.0; // USER_HZ
    (n / wall, busy / n, busy / wall)
}

fn bulk(secs: u64, conns: usize, be: &str, threads: usize) {
    let received = Arc::new(AtomicU64::new(0));
    let sink = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = sink.local_addr().unwrap();
    let r2 = received.clone();
    thread::spawn(move || {
        for s in sink.incoming().flatten() {
            let r = r2.clone();
            thread::spawn(move || {
                let mut s = s;
                let mut b = vec![0u8; 256 << 10];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 {
                        return;
                    }
                    r.fetch_add(n as u64, Ordering::Relaxed);
                }
            });
        }
    });
    let (_e, proxy) = proxy(be, threads);
    let stop = Arc::new(AtomicBool::new(false));
    for _ in 0..conns {
        let mut s = tunnel(proxy, target);
        let stop = stop.clone();
        thread::spawn(move || {
            let chunk = vec![7u8; 256 << 10];
            while !stop.load(Ordering::Relaxed) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
    }
    let (bps, cpu_per_byte, cpus) = measure(secs, &received);
    stop.store(true, Ordering::Relaxed);
    println!(
        "bulk {be} t={threads} c={conns}: {:.2} Gbit/s, {:.3} CPU-s per GB, {cpus:.1} CPUs busy",
        bps * 8.0 / 1e9,
        cpu_per_byte * 1e9,
    );
    std::process::exit(0);
}

fn echo(secs: u64, conns: usize, be: &str, threads: usize) {
    let (_up, target) = echo_upstream();
    let (_e, proxy) = proxy(be, threads);
    let trips = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    for _ in 0..conns {
        let mut s = tunnel(proxy, target);
        let (stop, trips) = (stop.clone(), trips.clone());
        thread::spawn(move || {
            let msg = [9u8; 64];
            let mut b = [0u8; 64];
            while !stop.load(Ordering::Relaxed) {
                if s.write_all(&msg).is_err() || s.read_exact(&mut b).is_err() {
                    return;
                }
                trips.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    let (rps, cpu, cpus) = measure(secs, &trips);
    stop.store(true, Ordering::Relaxed);
    println!(
        "echo {be} t={threads} c={conns}: {rps:.0} round trips/s, {:.2} CPU-us per round trip, {cpus:.1} CPUs busy",
        cpu * 1e6,
    );
    std::process::exit(0);
}

fn mem(conns: usize, be: &str, threads: usize) {
    let (_up, target) = echo_upstream();
    let (_e, proxy) = proxy(be, threads);
    // One tunnel first, so that the pools and the threads are up before the baseline.
    let mut warm = tunnel(proxy, target);
    let mut b = [0u8; 4];
    warm.write_all(b"ping").unwrap();
    warm.read_exact(&mut b).unwrap();
    thread::sleep(Duration::from_millis(200));
    let base = resident();
    let mut held = Vec::with_capacity(conns);
    for _ in 0..conns {
        let mut s = tunnel(proxy, target);
        s.write_all(b"ping").unwrap();
        s.read_exact(&mut b).unwrap();
        held.push(s);
    }
    thread::sleep(Duration::from_millis(500));
    let top = resident();
    println!(
        "mem {be} t={threads} c={}: {:.0} bytes resident per tunnel",
        held.len(),
        top.saturating_sub(base) as f64 / conns as f64
    );
    std::process::exit(0);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let num = |i: usize, d: &str| arg(i, d).parse::<usize>().expect("a number");
    match arg(1, "bulk").as_str() {
        "bulk" => bulk(
            num(2, "5") as u64,
            num(3, "8"),
            &arg(4, "epoll"),
            num(5, "2"),
        ),
        "echo" => echo(
            num(2, "5") as u64,
            num(3, "32"),
            &arg(4, "epoll"),
            num(5, "2"),
        ),
        "mem" => mem(num(2, "2000"), &arg(3, "epoll"), num(4, "2")),
        m => panic!("unknown mode {m}"),
    }
}
