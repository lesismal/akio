//! M15-T47 throughput and half-close/early-data benchmark for `akio-socks` and `akio-http`
//! `CONNECT` tunnels (ADR-191 phase 3, akit A312).
//!
//! Uses only API that existed before `ddeac74cd`, so the exact same source builds on `base`
//! (`575ab8fe0`), `feat` (`ddeac74cd`), and `cur`. Default system allocator (zero allocator
//! instrumentation overhead); see `socks-halfclose-mem` for per-tunnel RSS and counting-allocator
//! heap memory.
//!
//! Modes:
//! * `bulk <socks|connect> <secs> <conns> <epoll|uring> <threads>`: `conns` clients upload 256 KiB
//!   writes to a sink; prints Gbit/s and process CPU-s per GB (`/proc/self/task`).
//! * `echo <socks|connect> <secs> <conns> <epoll|uring> <threads>`: `conns` clients do 64-byte
//!   round trips through the proxy to a 2-thread epoll echo upstream; prints round trips/s and
//!   process CPU-us per round trip.
//! * `halfclose <socks|connect> <conns> <epoll|uring> <threads>`: 16 client threads complete
//!   `conns` tunnels where each client sends its pipelined handshake + 64 bytes of early payload +
//!   `shutdown(Write)` before reading the proxy reply, and reads the exact 64-byte reply from an
//!   upstream that responds only in `on_eof`; prints tunnels/s and process CPU-us per tunnel.
//!   Run on `feat` and `cur` only (`base` closes on client EOF before forwarding the reply).

use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, EngineRef, Handler, Listener, fn_acceptor};
use akio_socks::{Destinations, ProxyConfig, Socks, connect_proxy_with};

/// CPU ticks across all threads of this process (`/proc/self/task/*/stat`, `USER_HZ = 100`).
fn self_ticks() -> u64 {
    let mut sum = 0u64;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for entry in tasks.flatten() {
            let s = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
            sum += ticks_of(&s);
        }
    }
    sum
}

fn ticks_of(stat: &str) -> u64 {
    let after = stat.rsplit_once(')').map_or("", |(_, r)| r);
    let f: Vec<u64> = after
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    f.get(11).copied().unwrap_or(0) + f.get(12).copied().unwrap_or(0)
}

fn backend(name: &str) -> Backend {
    if name == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn start_proxy(proto: &str, be: &str, threads: usize) -> (Arc<Engine>, SocketAddr) {
    let mut cfg = ProxyConfig::default();
    cfg.destinations = Destinations::Any;
    cfg.idle_timeout = None;
    let er = EngineRef::new();
    let listener = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend(be))
        .threads(threads);
    let e = Arc::new(
        match proto {
            "socks" => Engine::builder()
                .listen(listener.serve(Socks::new(er.clone()).config(cfg)))
                .build()
                .unwrap(),
            "connect" => Engine::builder()
                .listen(listener.serve(akio_http::serve(connect_proxy_with(er.clone(), cfg))))
                .build()
                .unwrap(),
            other => panic!("unknown proto {other}"),
        },
    );
    er.set(&e);
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    (e, addr)
}

fn read_http_head(s: &mut TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte)?;
        buf.push(byte[0]);
        if buf.len() > 4096 {
            return Err(std::io::Error::other("HTTP CONNECT reply too large"));
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn open_tunnel(proto: &str, proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(proxy).unwrap();
    s.set_nodelay(true).unwrap();
    match proto {
        "socks" => {
            let SocketAddr::V4(t) = target else {
                unreachable!()
            };
            s.write_all(&[5, 1, 0]).unwrap();
            let mut b = [0u8; 10];
            s.read_exact(&mut b[..2]).unwrap();
            assert_eq!(b[..2], [5, 0], "SOCKS5 greeting");
            let mut req = vec![5, 1, 0, 1];
            req.extend(t.ip().octets());
            req.extend(t.port().to_be_bytes());
            s.write_all(&req).unwrap();
            s.read_exact(&mut b).unwrap();
            assert_eq!(b[1], 0, "SOCKS5 reply");
        }
        "connect" => {
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let head = read_http_head(&mut s).unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "CONNECT reply: {head:?}");
        }
        other => panic!("unknown proto {other}"),
    }
    s
}

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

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
    let addr = e.local_addrs()[0];
    (e, addr)
}

/// Echoes everything received only after the peer half-closes (`on_eof`), then closes.
struct AnswerAfterEof(Vec<u8>);

impl Handler for AnswerAfterEof {
    fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
        self.0.extend_from_slice(data);
    }

    fn on_eof(&mut self, c: &Conn<Self>) {
        if !self.0.is_empty() {
            let _ = c.send(&self.0);
        }
        c.close_after_send();
    }
}

fn eof_upstream() -> (Engine, SocketAddr) {
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .threads(2)
                .serve(fn_acceptor(|_c: &Conn<AnswerAfterEof>| {
                    AnswerAfterEof(Vec::with_capacity(64))
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    (e, addr)
}

fn bulk(proto: &str, secs: f64, conns: usize, be: &str, threads: usize) {
    let received = Arc::new(AtomicU64::new(0));
    let sink = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = sink.local_addr().unwrap();
    let r2 = Arc::clone(&received);
    thread::spawn(move || {
        for s in sink.incoming().flatten() {
            let r = Arc::clone(&r2);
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
    let (_e, proxy) = start_proxy(proto, be, threads);
    let stop = Arc::new(AtomicBool::new(false));
    for _ in 0..conns {
        let mut s = open_tunnel(proto, proxy, target);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let chunk = vec![7u8; 256 << 10];
            while !stop.load(Ordering::Relaxed) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
    }
    thread::sleep(Duration::from_millis(500));
    let tick0 = self_ticks();
    let c0 = received.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs_f64(secs));
    let elapsed = t0.elapsed().as_secs_f64();
    let bytes = received.load(Ordering::Relaxed).saturating_sub(c0);
    let ticks = self_ticks().saturating_sub(tick0);
    stop.store(true, Ordering::Relaxed);

    let gbit_s = (bytes as f64) * 8.0 / 1e9 / elapsed;
    let cpu_s = (ticks as f64) / 100.0;
    let gb = (bytes as f64) / 1e9;
    let cpu_s_per_gb = if gb > 0.0 { cpu_s / gb } else { 0.0 };
    println!(
        "socks-halfclose-bench mode={proto}-bulk units={bytes} seconds={elapsed:.3} rate={gbit_s:.3} cpu-us={cpu_s_per_gb:.4} errors=0 proto={proto} backend={be} threads={threads} conns={conns} gbit-s={gbit_s:.3} cpu-s-per-gb={cpu_s_per_gb:.4}"
    );
    std::process::exit(0);
}

fn echo(proto: &str, secs: f64, conns: usize, be: &str, threads: usize) {
    let (_up, target) = echo_upstream();
    let (_e, proxy) = start_proxy(proto, be, threads);
    let trips = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    for _ in 0..conns {
        let mut s = open_tunnel(proto, proxy, target);
        let stop = Arc::clone(&stop);
        let trips = Arc::clone(&trips);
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
    thread::sleep(Duration::from_millis(500));
    let tick0 = self_ticks();
    let c0 = trips.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs_f64(secs));
    let elapsed = t0.elapsed().as_secs_f64();
    let units = trips.load(Ordering::Relaxed).saturating_sub(c0);
    let ticks = self_ticks().saturating_sub(tick0);
    stop.store(true, Ordering::Relaxed);

    let rps = (units as f64) / elapsed;
    let cpu_us = if units > 0 {
        (ticks as f64) * 10_000.0 / (units as f64)
    } else {
        0.0
    };
    println!(
        "socks-halfclose-bench mode={proto}-echo units={units} seconds={elapsed:.3} rate={rps:.1} cpu-us={cpu_us:.3} errors=0 proto={proto} backend={be} threads={threads} conns={conns}"
    );
    std::process::exit(0);
}

fn halfclose_one(proto: &str, proxy: SocketAddr, target: SocketAddr, payload: &[u8]) -> bool {
    let Ok(mut s) = TcpStream::connect(proxy) else {
        return false;
    };
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let mut req = match proto {
        "socks" => {
            let SocketAddr::V4(t) = target else {
                unreachable!()
            };
            let mut r = vec![5, 1, 0, 5, 1, 0, 1];
            r.extend(t.ip().octets());
            r.extend(t.port().to_be_bytes());
            r
        }
        "connect" => format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes(),
        other => panic!("unknown proto {other}"),
    };
    req.extend_from_slice(payload);
    if s.write_all(&req).is_err() || s.shutdown(Shutdown::Write).is_err() {
        return false;
    }
    match proto {
        "socks" => {
            let mut g = [0u8; 2];
            let mut r = [0u8; 10];
            if s.read_exact(&mut g).is_err()
                || g != [5, 0]
                || s.read_exact(&mut r).is_err()
                || r[1] != 0
            {
                return false;
            }
        }
        "connect" => {
            let Ok(head) = read_http_head(&mut s) else {
                return false;
            };
            if !head.starts_with("HTTP/1.1 200") {
                return false;
            }
        }
        _ => unreachable!(),
    }
    let mut reply = Vec::with_capacity(payload.len());
    if s.read_to_end(&mut reply).is_err() {
        return false;
    }
    reply == payload
}

fn halfclose(proto: &str, conns: usize, be: &str, threads: usize) {
    let (_up, target) = eof_upstream();
    let (_e, proxy) = start_proxy(proto, be, threads);
    let payload = [0x5Au8; 64];
    // Warm up with 32 sequential tunnels.
    let mut warm_errs = 0usize;
    for _ in 0..32 {
        if !halfclose_one(proto, proxy, target, &payload) {
            warm_errs += 1;
        }
    }
    let workers = 16usize;
    let next = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicUsize::new(warm_errs));

    let tick0 = self_ticks();
    let t0 = Instant::now();
    let mut joins = Vec::with_capacity(workers);
    for _ in 0..workers {
        let proto = proto.to_owned();
        let next = Arc::clone(&next);
        let completed = Arc::clone(&completed);
        let errors = Arc::clone(&errors);
        joins.push(thread::spawn(move || {
            loop {
                if next.fetch_add(1, Ordering::Relaxed) >= conns {
                    return;
                }
                if halfclose_one(&proto, proxy, target, &payload) {
                    completed.fetch_add(1, Ordering::Relaxed);
                } else {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for j in joins {
        j.join().unwrap();
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let ticks = self_ticks().saturating_sub(tick0);
    let units = completed.load(Ordering::Relaxed);
    let errs = errors.load(Ordering::Relaxed);
    let rate = (units as f64) / elapsed;
    let cpu_us = if units > 0 {
        (ticks as f64) * 10_000.0 / (units as f64)
    } else {
        0.0
    };
    println!(
        "socks-halfclose-bench mode={proto}-halfclose units={units} seconds={elapsed:.3} rate={rate:.1} cpu-us={cpu_us:.3} errors={errs} proto={proto} backend={be} threads={threads} conns={conns} workers={workers}"
    );
    std::process::exit(0);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let num = |i: usize, d: &str| arg(i, d).parse::<usize>().expect("a number");
    let flt = |i: usize, d: &str| arg(i, d).parse::<f64>().expect("a float");
    match arg(1, "bulk").as_str() {
        "bulk" => bulk(
            &arg(2, "socks"),
            flt(3, "2"),
            num(4, "8"),
            &arg(5, "epoll"),
            num(6, "2"),
        ),
        "echo" => echo(
            &arg(2, "socks"),
            flt(3, "2"),
            num(4, "32"),
            &arg(5, "epoll"),
            num(6, "2"),
        ),
        "halfclose" => halfclose(
            &arg(2, "socks"),
            num(3, "2000"),
            &arg(4, "epoll"),
            num(5, "2"),
        ),
        other => panic!("unknown mode {other}"),
    }
}
