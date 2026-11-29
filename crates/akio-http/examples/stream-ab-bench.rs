//! Streamed-response A/B for body taps (ADR-116, docs/DEV-PLAN.md "Body taps, outer response
//! filters"). Linux (CPU comes from `/proc`; elsewhere it prints 0). An akio-http server with
//! `threads` I/O threads on `backend` (`epoll`, or `uring`; epoll schedules as
//! `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops` for per-thread loops)
//! and blocking HTTP/1.1 keep-alive clients in the same process.
//!
//! * `tap <secs> <conns> <writes> <size> <epoll|uring> <threads> [tapped]`: `GET /t` answers a
//!   streamed response (`Context::stream_response`, chunked) of `writes` writes of `size` bytes
//!   each, written from the handler; `conns` clients each send it over and over on one
//!   connection and read every response whole. With `tapped` (only in a tree built with
//!   `--cfg akio_new`, which has `Response::tap_body`) a response filter sets a body tap on the
//!   head that counts the bytes it sees: a lock per write. Without it the A/B compares the
//!   plain streamed path, one more `None` word in `Response` and `BodyStream`. Prints responses
//!   per second, body MB/s and the machine's CPU time per response.
//!
//! `cargo run --release -p akio-http --example stream-ab-bench -- tap 5 16 16 4096 epoll 4`
//! (new tree: `RUSTFLAGS="--cfg akio_new"`, and `tapped` as the last argument). Keep
//! `writes * size` under the connection's queue cap (64 MiB): the handler writes the whole body
//! at once.
//!
//! Uses only API that existed before ADR-116 outside `#[cfg(akio_new)]`, so the same file builds
//! against `0e36f8d6^` and `0e36f8d6`.
#![allow(unexpected_cfgs)]

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener};
use akio_http::{Context, Headers, Router, serve};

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

/// Body bytes the taps saw (finished bodies).
static TAPPED: AtomicU64 = AtomicU64::new(0);

#[cfg(akio_new)]
struct CountTap(u64);

#[cfg(akio_new)]
impl akio_http::BodyTap for CountTap {
    fn data(&mut self, data: &[u8]) {
        self.0 += data.len() as u64;
    }
    fn end(&mut self, _end: akio_http::TapEnd) {
        TAPPED.fetch_add(self.0, Ordering::Relaxed);
    }
}

fn server(
    be: &str,
    threads: usize,
    writes: usize,
    size: usize,
    tapped: bool,
) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    assert!(
        !(tapped && cfg!(not(akio_new))),
        "`tapped` needs a tree built with --cfg akio_new"
    );
    let chunk: Arc<Vec<u8>> = Arc::new(vec![b'x'; size]);
    let app = Router::new().get("/t", move |ctx: &mut Context| {
        #[cfg(akio_new)]
        if tapped {
            ctx.add_response_filter(|resp, _req| resp.tap_body(CountTap(0)));
        }
        let mut h = Headers::new();
        h.set("Content-Type", "application/octet-stream");
        let Some(s) = ctx.stream_response(200, h) else {
            return;
        };
        for _ in 0..writes {
            if s.write(&chunk).is_err() {
                return;
            }
        }
        s.finish();
    });
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .backend(backend)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

fn bad(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string())
}

/// Skips exactly `n` bytes of `r`.
fn skip(r: &mut BufReader<TcpStream>, n: u64) -> std::io::Result<()> {
    let got = std::io::copy(&mut r.by_ref().take(n), &mut std::io::sink())?;
    if got != n {
        return Err(bad("short body"));
    }
    Ok(())
}

/// Reads one HTTP/1.1 response (Content-Length or chunked); returns its body length.
fn read_response(r: &mut BufReader<TcpStream>, line: &mut String) -> std::io::Result<u64> {
    let mut len = None;
    let mut chunked = false;
    let mut first = true;
    loop {
        line.clear();
        if r.read_line(line)? == 0 {
            return Err(bad("closed"));
        }
        let l = line.trim_end();
        if first {
            if !l.starts_with("HTTP/1.1 200") {
                return Err(bad("status"));
            }
            first = false;
            continue;
        }
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':').ok_or_else(|| bad("field"))?;
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse::<u64>().map_err(|_| bad("length"))?);
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.trim() == "chunked" {
            chunked = true;
        }
    }
    if !chunked {
        let n = len.ok_or_else(|| bad("no framing"))?;
        skip(r, n)?;
        return Ok(n);
    }
    let mut total = 0;
    loop {
        line.clear();
        r.read_line(line)?;
        let hex = line.trim_end().split(';').next().unwrap_or("");
        let n = u64::from_str_radix(hex, 16).map_err(|_| bad("chunk size"))?;
        if n == 0 {
            // Trailer section, up to the empty line.
            loop {
                line.clear();
                r.read_line(line)?;
                if line.trim_end().is_empty() {
                    return Ok(total);
                }
            }
        }
        skip(r, n + 2)?;
        total += n;
    }
}

fn client(at: SocketAddr, stop: &AtomicBool, done: &AtomicU64, bytes: &AtomicU64) {
    let s = TcpStream::connect(at).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::with_capacity(256 << 10, s);
    let mut line = String::new();
    while !stop.load(Ordering::Relaxed) {
        w.write_all(b"GET /t HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        let n = read_response(&mut r, &mut line).expect("response");
        done.fetch_add(1, Ordering::Relaxed);
        bytes.fetch_add(n, Ordering::Relaxed);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let mode = arg(0, "tap");
    assert_eq!(
        mode, "tap",
        "usage: stream-ab-bench tap <secs> <conns> <writes> <size> <epoll|uring> <threads> [tapped]"
    );
    let secs: u64 = arg(1, "5").parse().unwrap();
    let conns: usize = arg(2, "16").parse().unwrap();
    let writes: usize = arg(3, "16").parse().unwrap();
    let size: usize = arg(4, "4096").parse().unwrap();
    let be = arg(5, "epoll");
    let threads: usize = arg(6, "2").parse().unwrap();
    let tapped = arg(7, "") == "tapped";
    let (_e, at) = server(&be, threads, writes, size, tapped);

    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done, bytes) = (stop.clone(), done.clone(), bytes.clone());
            thread::spawn(move || client(at, &stop, &done, &bytes))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up
    let (c0, _) = cpu_jiffies();
    let (n0, b0) = (done.load(Ordering::Relaxed), bytes.load(Ordering::Relaxed));
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let (n1, b1) = (done.load(Ordering::Relaxed), bytes.load(Ordering::Relaxed));
    let el = t0.elapsed().as_secs_f64();
    let (c1, _) = cpu_jiffies();
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let cpu = (c1 - c0) as f64 / 100.0; // USER_HZ
    let n = (n1 - n0) as f64;
    let label = if tapped { "tap-tapped" } else { "tap-plain" };
    println!(
        "{label} resp/s {:.0} MB/s {:.1} cpu-us/resp {:.2} tapped-bytes {}",
        n / el,
        (b1 - b0) as f64 / el / 1e6,
        if n > 0.0 { cpu / n * 1e6 } else { 0.0 },
        TAPPED.load(Ordering::Relaxed)
    );
}
