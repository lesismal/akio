//! HTTP/1.1 requests to a fallback service, for the M15-T42 benchmark (ADR-177, akit A200).
//! Linux (CPU comes from `/proc/self/stat`; 0 elsewhere).
//!
//! An in-process akio-http server (epoll, `threads` I/O threads) whose router has no routes and
//! a fallback that answers every request 200 `Hello, World!`: the handler and the response are
//! the same whatever target the request carried, so base (A200 before: a target in absolute
//! form kept as it was) and feat (A200: the target split into its path and Host) do the same
//! work after the parse, and the difference measured is the parse path.
//!
//! `abs-form-bench <origin|absolute> <seconds> <conns> <backend> <threads>`: `conns` blocking
//! clients, each on its own thread, keep one TCP connection and send one request at a time:
//! `origin` sends `GET /plaintext HTTP/1.1` and `absolute` sends `GET http://a.example/plaintext
//! HTTP/1.1` with `Host: a.example`; each reads the response (Content-Length) before the next.
//! 500 ms warm-up then `seconds`; prints requests per second, the process's (both ends) CPU per
//! request, the requests in the window and the errors.
//!
//! Uses only API that existed before A200, so the same file builds on base, feat and cur.
#![allow(missing_docs)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use akio::{Backend, Engine, Listener};
use akio_http::{Context, Router, serve};

/// utime + stime of every thread of this process (both ends of the benchmark), in clock ticks:
/// summed over `/proc/self/task/*/stat` (the process's `/proc/self/stat` reports the main
/// thread's own time here, which sleeps through the window).
fn cpu_jiffies() -> u64 {
    let mut sum = 0u64;
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for t in tasks.flatten() {
            let s = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
            let after = s.rsplit_once(')').map(|(_, r)| r).unwrap_or("");
            // Keep every field (a non-number becomes 0): after the `)` they start at state
            // (field 3), so utime (14) and stime (15) are indexes 11 and 12.
            let f: Vec<u64> = after
                .split_whitespace()
                .map(|x| x.parse().unwrap_or(0))
                .collect();
            sum += f.get(11).copied().unwrap_or(0) + f.get(12).copied().unwrap_or(0);
        }
    }
    sum
}

fn dial(at: SocketAddr) -> Option<TcpStream> {
    let s = TcpStream::connect(at).ok()?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    Some(s)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Reads one response (head and Content-Length body) into `buf` and drops it from `buf`; an
/// answer that is not 200 is an error.
fn read_response(s: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = find(buf, b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 1 << 20 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "head too long",
            ));
        }
        let n = s.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let ok = buf[..head_end].starts_with(b"HTTP/1.1 200");
    let mut len = 0usize;
    for line in buf[..head_end].split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(i) = line.iter().position(|&b| b == b':') {
            let (k, v) = (&line[..i], &line[i + 1..]);
            if k.eq_ignore_ascii_case(b"content-length") {
                len = std::str::from_utf8(v)
                    .ok()
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
            }
        }
    }
    let total = head_end + len;
    while buf.len() < total {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf.drain(..total);
    if !ok {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "answer",
        ));
    }
    Ok(())
}

fn client(at: SocketAddr, absolute: bool, stop: &AtomicBool, done: &AtomicU64, errs: &AtomicU64) {
    let req: &[u8] = if absolute {
        b"GET http://a.example/plaintext HTTP/1.1\r\nHost: a.example\r\n\r\n"
    } else {
        b"GET /plaintext HTTP/1.1\r\nHost: a.example\r\n\r\n"
    };
    let mut conn = dial(at);
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    while !stop.load(Ordering::Relaxed) {
        let Some(s) = conn.as_mut() else {
            errs.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(1));
            conn = dial(at);
            continue;
        };
        let r = s
            .write_all(req)
            .and_then(|_| read_response(s, &mut buf));
        match r {
            Ok(()) => {
                done.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                errs.fetch_add(1, Ordering::Relaxed);
                conn = None;
                buf.clear();
            }
        }
    }
}

fn server(be: &str, threads: usize) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    let app = Router::new().fallback(|ctx: &mut Context| {
        ctx.text(200, "Hello, World!");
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

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let mode = arg(0, "origin");
    let absolute = match mode.as_str() {
        "origin" => false,
        "absolute" => true,
        m => panic!("mode {m}: origin, absolute"),
    };
    let secs: u64 = arg(1, "5").parse().unwrap();
    let conns: usize = arg(2, "16").parse().unwrap();
    let be = arg(3, "epoll");
    let threads: usize = arg(4, "2").parse().unwrap();
    let (_e, at) = server(&be, threads);
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let errs = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done, errs) = (stop.clone(), done.clone(), errs.clone());
            thread::spawn(move || client(at, absolute, &stop, &done, &errs))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up, unmeasured
    let c0 = cpu_jiffies();
    let n0 = done.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let c1 = cpu_jiffies();
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let units = n1 - n0;
    let cpu_us = if units > 0 {
        (c1 - c0) as f64 * 10000.0 / units as f64 // USER_HZ = 100
    } else {
        0.0
    };
    println!(
        "abs-form-bench mode={} conns={} done={} rate={:.0} cpu-us={:.2} errors={}",
        mode,
        conns,
        units,
        units as f64 / el,
        cpu_us,
        errs.load(Ordering::Relaxed)
    );
}
