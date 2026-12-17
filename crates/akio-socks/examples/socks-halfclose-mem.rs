//! M15-T47 per-tunnel memory benchmark for `akio-socks` and `akio-http` `CONNECT` tunnels
//! (ADR-191 phase 3, akit A312).
//!
//! Separate binary from `socks-halfclose-bench` so the counting global allocator never touches the
//! throughput/latency rows. Uses only API that existed before `ddeac74cd`, so the exact same
//! source builds on `base` (`575ab8fe0`), `feat` (`ddeac74cd`), and `cur`.
//!
//! Usage:
//!   `socks-halfclose-mem <socks|connect> <conns> <epoll|uring> <threads>`

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, EngineRef, Handler, Listener, fn_acceptor};
use akio_socks::{Destinations, ProxyConfig, Socks, connect_proxy_with};

struct Counting;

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

#[global_allocator]
static ALLOC: Counting = Counting;

fn live_bytes() -> i64 {
    ALLOCATED.load(Ordering::Relaxed) as i64 - DEALLOCATED.load(Ordering::Relaxed) as i64
}

fn alloc_count() -> u64 {
    ALLOCS.load(Ordering::Relaxed) as u64
}

/// Process resident bytes (`/proc/self/statm`, Linux; 0 elsewhere).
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
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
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

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let num = |i: usize, d: &str| arg(i, d).parse::<usize>().expect("a number");
    let proto = arg(1, "socks");
    let conns = num(2, "2000");
    let be = arg(3, "epoll");
    let threads = num(4, "2");

    let (_up, target) = echo_upstream();
    let (_e, proxy) = start_proxy(&proto, &be, threads);

    // Warm up one tunnel so thread pools and buffers are live before the baseline.
    let mut warm = open_tunnel(&proto, proxy, target);
    let mut b = [0u8; 4];
    warm.write_all(b"ping").unwrap();
    warm.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
    thread::sleep(Duration::from_millis(200));

    let mut held = Vec::with_capacity(conns);
    let rss0 = resident();
    let live0 = live_bytes();
    let allocs0 = alloc_count();
    let t0 = Instant::now();
    let mut errors = 0usize;
    for _ in 0..conns {
        let mut s = open_tunnel(&proto, proxy, target);
        if s.write_all(b"ping").is_err() || s.read_exact(&mut b).is_err() || &b != b"ping" {
            errors += 1;
        }
        held.push(s);
    }
    thread::sleep(Duration::from_millis(300));
    let elapsed = t0.elapsed().as_secs_f64();
    let rss1 = resident();
    let live1 = live_bytes();
    let allocs1 = alloc_count();

    let n = held.len() as f64;
    let rss_per = rss1.saturating_sub(rss0) as f64 / n;
    let heap_per = (live1 - live0) as f64 / n;
    let allocs_per = allocs1.saturating_sub(allocs0) as f64 / n;
    println!(
        "socks-halfclose-mem mode={proto}-mem units={} seconds={elapsed:.3} rate={rss_per:.1} cpu-us=0.000 errors={errors} proto={proto} backend={be} threads={threads} conns={conns} rss-per-tunnel={rss_per:.1} heap-per-tunnel={heap_per:.1} allocs-per-tunnel={allocs_per:.2}",
        held.len()
    );
    std::process::exit(0);
}
