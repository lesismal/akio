//! Large queued sends behind a slower reader, for ADR-190's A/B runs (akio-buf's thread caches
//! keep 16, 4 and 1 buffers of the 16 KiB, 64 KiB and 256 KiB classes instead of 64; see
//! docs/DEV-PLAN.md). Linux (CPU and peak RSS come from `/proc`; 0 elsewhere).
//!
//! `run <seconds> <conns> <piece-KiB> <backend> <threads> [queue-KiB] [pause-us-per-MiB]`: an
//! akio server with `threads` I/O threads on `backend` (`epoll`, or `uring`; epoll schedules as
//! `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops` for per-thread loops).
//! Once a client connects, its connection sends `piece`-KiB buffers taken from akio-buf's pool
//! (`akio_buf::get`, exactly a size class for 16, 64 and 256) with `send_owned` until
//! `queued_bytes` reaches `queue-KiB` (default 2048), and refills from `on_drain`: the queue
//! holds up to `queue-KiB` most of the time, and each piece goes back to the pool of whichever
//! thread writes the last of it. `conns` blocking std clients in the same process read 64 KiB at
//! a time, sleeping `pause-us-per-MiB` microseconds (default 0) after each MiB. Prints the
//! clients' total throughput, the machine's CPU seconds per GB, and the process's peak resident
//! memory (`VmHWM`).
//!
//! `cargo run --release -p akio-rs --example bigsend-bench -- run 5 16 64 epoll 4`
//! `AKIO_DEFAULT_SCHEDULING=event-loops cargo run --release -p akio-rs --example bigsend-bench -- run 5 16 64 epoll 4`
//!
//! Uses only API that exists both before and after ADR-190, so the same file builds against
//! either tree.

use std::{
    io::Read,
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, Handler, Listener, fn_acceptor};

/// Busy jiffies of the whole machine (`/proc/stat`, first line); 0 where there is no `/proc`.
fn busy_jiffies() -> u64 {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    v.iter().sum::<u64>() - v.get(3).copied().unwrap_or(0) - v.get(4).copied().unwrap_or(0)
}

/// The process's peak resident memory in KiB (`VmHWM` in `/proc/self/status`); 0 elsewhere.
fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// The server's side: reads nothing of interest; its sends are driven by `fill`.
struct Sink;

impl Handler for Sink {
    fn on_data(&mut self, _c: &Conn<Self>, _data: &[u8]) {}
}

/// Queues pieces until `queue` bytes wait (or `queue` bytes were handed over in this call: a
/// fast reader keeps the queue short, and the callback must not loop for as long as the kernel
/// takes them), then refills once the queue is written.
fn fill(c: Conn<Sink>, piece: usize, queue: usize) {
    let mut sent = 0;
    while c.queued_bytes() < queue && sent < queue {
        sent += piece;
        let mut v = akio_buf::get(piece);
        v.resize(piece, 7);
        if c.send_owned(v).is_err() {
            return; // closed
        }
    }
    if c.queued_bytes() == 0 {
        // Everything went straight into the kernel: go on after this batch of events instead
        // of from `on_drain`, which would call back at once and never leave this callback.
        let _ = c.run_on_loop(move |_, c| fill(c.clone(), piece, queue));
    } else {
        let c2 = c.clone();
        c.on_drain(move || fill(c2, piece, queue));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let num = |i: usize, d: &str| -> u64 { arg(i, d).parse().expect("a number") };
    let mode = arg(0, "run");
    assert_eq!(mode, "run", "unknown mode {mode} (run)");
    let secs = num(1, "5");
    let conns = num(2, "16") as usize;
    let piece = (num(3, "64") as usize) << 10;
    let be = arg(4, "epoll");
    let threads = num(5, "4") as usize;
    let queue = (num(6, "2048") as usize) << 10;
    let pause = Duration::from_micros(num(7, "0"));

    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(backend)
                .threads(threads)
                .serve(fn_acceptor(move |c: &Conn<Sink>| {
                    fill(c.clone(), piece, queue);
                    Sink
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];

    let stop = Arc::new(AtomicBool::new(false));
    let got = Arc::new(AtomicU64::new(0));
    let mut socks = Vec::new();
    let clients: Vec<_> = (0..conns)
        .map(|_| {
            let mut s = TcpStream::connect(at).unwrap();
            socks.push(s.try_clone().unwrap());
            let (stop, got) = (stop.clone(), got.clone());
            thread::spawn(move || {
                let mut buf = vec![0u8; 64 << 10];
                let mut since = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    let n = match s.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    };
                    got.fetch_add(n as u64, Ordering::Relaxed);
                    since += n;
                    if since >= 1 << 20 {
                        since -= 1 << 20;
                        if !pause.is_zero() {
                            thread::sleep(pause); // the load's shape: a reader in bursts
                        }
                    }
                }
            })
        })
        .collect();

    thread::sleep(Duration::from_millis(500)); // warm up
    let (b0, n0, t0) = (busy_jiffies(), got.load(Ordering::Relaxed), Instant::now());
    thread::sleep(Duration::from_secs(secs));
    let n1 = got.load(Ordering::Relaxed);
    let wall = t0.elapsed().as_secs_f64();
    let busy = (busy_jiffies() - b0) as f64 / 100.0; // USER_HZ
    stop.store(true, Ordering::Relaxed);
    for s in &socks {
        let _ = s.shutdown(Shutdown::Both);
    }
    for c in clients {
        c.join().unwrap();
    }
    let gb = (n1 - n0) as f64 / 1e9;
    let cpu_per_gb = if gb > 0.0 { busy / gb } else { 0.0 };
    println!(
        "bigsend piece-KiB {} queue-KiB {} gbit/s {:.2} cpu-s/GB {:.3} peak-rss-MiB {:.1}",
        piece >> 10,
        queue >> 10,
        gb * 8.0 / wall,
        cpu_per_gb,
        peak_rss_kib() as f64 / 1024.0
    );
}
