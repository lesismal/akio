//! End-of-stream workloads (ADR-191 phase 3, docs/BENCHMARKS.md). Linux (CPU comes from
//! `/proc`). An akio echo server with `threads` I/O threads on `backend` (`epoll`, or `uring`;
//! epoll schedules as `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops`
//! for per-thread loops), whose handler has no `on_eof` (the default: close at the end of
//! stream once what is owed is written).
//!
//! * `churn <seconds> <conns> <backend> <threads>`: `conns` clients each connect, send 64 bytes,
//!   shut their send direction and read the echo until the server's close, over and over: every
//!   connection ends at an end of stream. Prints connections per second and the machine's CPU
//!   time per connection.
//! * `echo <seconds> <conns> <backend> <threads>`: `conns` clients each send 64 bytes and wait
//!   for them back on one connection. Prints round trips per second and CPU time per round trip.
//!
//! Uses only API that existed before `Handler::on_eof`, so the same file builds against older
//! trees for A/B runs.

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, Handler, Listener, fn_acceptor};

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

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn server(be: &str, threads: usize) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .backend(backend)
                .threads(threads)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

/// Runs `conns` client threads doing `one` (which returns how many units it completed) for
/// `secs` seconds; returns units per second and busy CPU seconds.
fn drive(
    secs: u64,
    conns: usize,
    at: SocketAddr,
    one: fn(SocketAddr, &AtomicBool, &AtomicU64),
) -> (f64, f64) {
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            thread::spawn(move || one(at, &stop, &done))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up
    let (b0, _) = cpu_jiffies();
    let n0 = done.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let (b1, _) = cpu_jiffies();
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let hz = 100.0; // USER_HZ
    ((n1 - n0) as f64 / el, (b1 - b0) as f64 / hz)
}

fn churn_one(at: SocketAddr, stop: &AtomicBool, done: &AtomicU64) {
    let msg = [7u8; 64];
    let mut buf = [0u8; 256];
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = TcpStream::connect(at) else {
            continue;
        };
        let _ = s.set_nodelay(true);
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&msg).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut got = 0;
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("read: {e}"),
            }
        }
        assert_eq!(got, 64);
        done.fetch_add(1, Ordering::Relaxed);
    }
}

fn echo_one(at: SocketAddr, stop: &AtomicBool, done: &AtomicU64) {
    let mut s = TcpStream::connect(at).unwrap();
    s.set_nodelay(true).unwrap();
    let msg = [7u8; 64];
    let mut buf = [0u8; 64];
    while !stop.load(Ordering::Relaxed) {
        s.write_all(&msg).unwrap();
        s.read_exact(&mut buf).unwrap();
        done.fetch_add(1, Ordering::Relaxed);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let mode = arg(0, "churn");
    let secs: u64 = arg(1, "5").parse().unwrap();
    let conns: usize = arg(2, "16").parse().unwrap();
    let be = arg(3, "epoll");
    let threads: usize = arg(4, "2").parse().unwrap();
    let (_e, at) = server(&be, threads);
    match mode.as_str() {
        "churn" => {
            let (rate, cpu) = drive(secs, conns, at, churn_one);
            let per = cpu / (rate * secs as f64) * 1e6;
            println!("churn conns/s {rate:.0} cpu-us/conn {per:.2}");
        }
        "echo" => {
            let (rate, cpu) = drive(secs, conns, at, echo_one);
            let per = cpu / (rate * secs as f64) * 1e6;
            println!("echo rt/s {rate:.0} cpu-us/rt {per:.2}");
        }
        m => panic!("unknown mode {m}"),
    }
}
