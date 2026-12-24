//! M15-T54 base-compatible benchmark for HTTP/1 response encoding into the send queue
//! (`HttpConfig::encode_into_send_queue`, ADR-223).
//!
//! Uses only API that existed at `c2e27e561` (`main`), so the exact same source compiles in
//! `base` (`c2e27e561`) and `cur`.
//!
//! Modes:
//! * `inproc <off|on> <rounds> [plain|hdr]`: runs the `h1_user_path` 16-request pipelined
//!   virtual-connection loop (parse, route, handler, encode, queue; no engine or syscalls).
//! * `server <addr> <threads> <epoll|ws|uring> <off|on>`: starts an HTTP/1 server serving
//!   `/plaintext` (`Context::text`, ADR-242 fast path) and `/hdr` (`Context::respond(Response)`
//!   with one extra header, ADR-223 `Response::encode` path).

use std::{io::Write, net::SocketAddr, sync::Arc, time::Instant};

use akio::{Backend, Engine, Listener};
use akio_core::{Acceptor, Config, Conn, ConnInner, Handler, LoopLink, Task};
use akio_http::{Context, HttpConfig, Response, Router, serve_with};

const DEPTH: usize = 16;
const REQ_PLAIN: &[u8] =
    b"GET /pipeline HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: bench\r\n\r\n";
const REQ_HDR: &[u8] = b"GET /hdr HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: bench\r\n\r\n";

struct NullLink;

impl LoopLink for NullLink {
    fn wake_conn(&self, _id: u64) {}
    fn close_conn(&self, _id: u64, _err: Option<std::io::Error>) {}
    fn post_task(&self, _id: u64, _task: Task) {}
}

/// Process CPU time in nanoseconds across all threads of `/proc/self/task` (`schedstat`),
/// falling back to `/proc/self/stat` ticks if `schedstat` is absent, or `None` off Linux.
fn self_cpu_ns() -> Option<u64> {
    let entries = std::fs::read_dir("/proc/self/task").ok()?;
    let mut sum_ns = 0u64;
    let mut found_sched = false;
    for entry in entries.flatten() {
        if let Ok(s) = std::fs::read_to_string(entry.path().join("schedstat")) {
            if let Some(first) = s.split_whitespace().next() {
                if let Ok(ns) = first.parse::<u64>() {
                    sum_ns += ns;
                    found_sched = true;
                }
            }
        }
    }
    if found_sched && sum_ns > 0 {
        return Some(sum_ns);
    }
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after = stat.rsplit_once(')')?.1;
    let f: Vec<u64> = after
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    let ticks = f.get(11).copied().unwrap_or(0) + f.get(12).copied().unwrap_or(0);
    Some(ticks.saturating_mul(10_000_000))
}

fn router() -> Router {
    Router::new()
        .get("/json/:count", |ctx: &mut Context| ctx.text(200, "j"))
        .get("/baseline11", |ctx: &mut Context| ctx.text(200, "b"))
        .get("/pipeline", |ctx: &mut Context| ctx.text(200, "ok"))
        .get("/plaintext", |ctx: &mut Context| {
            ctx.text(200, "Hello, World!");
        })
        .get("/hdr", |ctx: &mut Context| {
            ctx.respond(Response::text(200, "Hello, World!").header("x-b", "1"));
        })
        .get("/static/*path", |ctx: &mut Context| ctx.text(200, "s"))
}

fn run_inproc(into_queue: bool, rounds: u32, variant: &str) {
    let mut cfg = HttpConfig::default();
    cfg.encode_into_send_queue = into_queue;
    let acceptor = serve_with(cfg, router());
    let addr: SocketAddr = "127.0.0.1:8080".parse().expect("addr");
    let inner = ConnInner::new_virtual(
        1,
        false,
        addr,
        addr,
        Arc::new(NullLink),
        Arc::new(Config::default()),
    );
    let c: Conn<_> = akio_core::fuzzing::wrap(inner);
    let mut s = acceptor.on_open(&c);
    let req_bytes = match variant {
        "plain" => REQ_PLAIN,
        "hdr" => REQ_HDR,
        other => panic!("unknown inproc variant: {other}"),
    };
    let read: Vec<u8> = req_bytes.repeat(DEPTH);
    let mut once = || -> usize {
        let i = c.inner();
        i.set_corked(true);
        s.on_data(&c, &read);
        i.set_corked(false);
        let mut n = 0usize;
        i.drain_output(&mut |d| {
            n += d.len();
            d.len()
        })
        .expect("drain");
        n
    };
    for _ in 0..(rounds / 10).max(1) {
        std::hint::black_box(once());
    }
    let mut total_bytes = 0usize;
    let cpu0 = self_cpu_ns();
    let t0 = Instant::now();
    for _ in 0..rounds {
        total_bytes += once();
    }
    let elapsed = t0.elapsed();
    let cpu1 = self_cpu_ns();
    assert!(c.inner().is_open(), "connection stayed open");
    std::hint::black_box(total_bytes);

    let reqs = u64::from(rounds) * (DEPTH as u64);
    let secs = elapsed.as_secs_f64();
    let rate = (reqs as f64) / secs;
    let ns = (elapsed.as_nanos() as f64) / (reqs as f64);
    let cpu_us = match (cpu0, cpu1) {
        (Some(a), Some(b)) if b >= a && reqs > 0 => ((b - a) as f64) / 1000.0 / (reqs as f64),
        _ => 0.0,
    };
    let mode = if into_queue { "on" } else { "off" };
    println!(
        "encode-sendq-bench mode=inproc-{variant}-{mode} reqs={reqs} seconds={secs:.6} rate={rate:.1} ns={ns:.2} cpu-us={cpu_us:.4} bytes={total_bytes} errors=0"
    );
}

fn run_server(
    addr: SocketAddr,
    threads: usize,
    mode: &str,
    into_queue: bool,
) -> std::io::Result<()> {
    let mut cfg = HttpConfig::default();
    cfg.encode_into_send_queue = into_queue;
    let app = router();
    let l = Listener::tcp(addr);
    let b = match mode {
        "ws" => Engine::builder()
            .io_threads(threads)
            .listen(l.backend(Backend::Epoll).serve(serve_with(cfg, app))),
        "epoll" => Engine::builder().listen(
            l.backend(Backend::Epoll)
                .threads(threads)
                .serve(serve_with(cfg, app)),
        ),
        "uring" => Engine::builder().listen(
            l.backend(Backend::IoUring(Default::default()))
                .threads(threads)
                .serve(serve_with(cfg, app)),
        ),
        other => panic!("unknown server mode: {other}"),
    };
    let e = b.build()?;
    println!("listening on {:?}", e.local_addrs());
    let _ = std::io::stdout().flush();
    e.run()
}

fn parse_toggle(s: &str) -> bool {
    match s {
        "on" => true,
        "off" => false,
        other => panic!("expected off|on, got {other}"),
    }
}

fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("inproc") => {
            let on = parse_toggle(a.get(1).map_or("off", String::as_str));
            let rounds = a
                .get(2)
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(200_000);
            let variant = a.get(3).map_or("plain", String::as_str);
            run_inproc(on, rounds, variant);
            Ok(())
        }
        Some("server") => {
            let addr: SocketAddr = a
                .get(1)
                .map_or("127.0.0.1:8080", String::as_str)
                .parse()
                .expect("addr");
            let threads: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(4);
            let mode = a.get(3).map_or("epoll", String::as_str);
            let on = parse_toggle(a.get(4).map_or("off", String::as_str));
            run_server(addr, threads, mode, on)
        }
        other => panic!("usage: encode-sendq-bench <inproc|server> ... (got {other:?})"),
    }
}
