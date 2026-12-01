//! Pipelined HTTP/1.1 requests (HttpArena's `pipelined` profile: 16 requests per write) cost no
//! allocation in the steady state, under either scheduling (ADR-211), with responses encoded
//! into the send queue or not (ADR-223). A binary of its own: the
//! allocator counts every thread of the process.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io::{Read, Write},
    net::TcpStream,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use akio::{Backend, Config, Engine, Listener, Scheduling, UringConfig};
use akio_http::{Context, HttpConfig, Router, serve_with};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);

// SAFETY: forwards to the system allocator; only counts.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller's contract is the system allocator's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: as above.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn backend() -> Backend {
    match std::env::var("AKIO_TEST_BACKEND").as_deref() {
        Ok("uring") => Backend::IoUring({
            let mut v = UringConfig::default();
            v.strict = true;
            v
        }),
        _ => Backend::Epoll,
    }
}

const DEPTH: usize = 16;
const REQ: &[u8] = b"GET /pipeline HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: bench\r\n\r\n";
const BODY: &[u8] = b"\r\n\r\nok";

/// Serves the `pipelined` handler, sends `rounds` writes of [`DEPTH`] requests on one
/// keep-alive connection after a warm-up, and returns the allocations per request (the whole
/// process's, client included, which reads and writes with fixed buffers).
fn allocs_per_request(scheduling: Option<Scheduling>, into_queue: bool, rounds: u64) -> f64 {
    let app = Router::new().get("/pipeline", |ctx: &mut Context| ctx.text(200, "ok"));
    let mut l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend())
        .threads(1);
    if let Some(s) = scheduling {
        l = l.scheduling(s);
    }
    let e = Engine::builder()
        .config({
            let mut v = Config::default();
            v.shutdown_timeout = Duration::from_millis(500);
            v
        })
        .listen(l.serve(serve_with(
            {
                let mut c = HttpConfig::default();
                c.encode_into_send_queue = into_queue;
                c
            },
            app,
        )))
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_nodelay(true).unwrap();
    let batch = REQ.repeat(DEPTH);
    let mut buf = vec![0u8; 64 << 10];
    let mut round = |s: &mut TcpStream| {
        s.write_all(&batch).unwrap();
        // Every response ends with its two-byte body; count them as they arrive.
        let (mut have, mut seen, mut from) = (0, 0, 0);
        while seen < DEPTH {
            let k = s.read(&mut buf[have..]).unwrap();
            assert!(k > 0, "closed");
            have += k;
            while let Some(i) = buf[from..have].windows(BODY.len()).position(|w| w == BODY) {
                from += i + BODY.len();
                seen += 1;
            }
        }
        assert_eq!(from, have, "nothing past the last response");
    };
    for _ in 0..200 {
        round(&mut s);
    }
    let before = ALLOCS.load(Ordering::Relaxed);
    for _ in 0..rounds {
        round(&mut s);
    }
    let used = ALLOCS.load(Ordering::Relaxed) - before;
    drop(s);
    e.shutdown();
    e.wait();
    used as f64 / (rounds * DEPTH as u64) as f64
}

#[test]
fn pipelined_requests_allocate_nothing() {
    for (name, s, q) in [
        ("default", None, false),
        ("event loops", Some(Scheduling::EventLoops), false),
        ("default, encoded into the queue", None, true),
        (
            "event loops, encoded into the queue",
            Some(Scheduling::EventLoops),
            true,
        ),
    ] {
        let per = allocs_per_request(s, q, 1000);
        eprintln!("{name}: {per} allocations per pipelined request");
        // Background threads (the deadline sweeper, the engine's, the workers) allocate now
        // and then; a request that allocates shows as 1 or more.
        assert!(
            per < 0.05,
            "{name}: {per} allocations per pipelined request"
        );
    }
}
