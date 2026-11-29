//! Streamed upload and download A/B for `limit_body` and sized streamed responses (ADR-157,
//! docs/DEV-PLAN.md "HTTP/1 `Connection: close` honoured, `limit_body`, sized streamed
//! responses, `Request::local`"). Linux (CPU comes from `/proc`; elsewhere it prints 0). An
//! akio-http server with `threads` I/O threads on `backend` (`epoll`, or `uring`; epoll schedules
//! as `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops` for per-thread
//! loops) and blocking HTTP/1.1 keep-alive clients in the same process.
//!
//! * `upload <secs> <conns> <MB> <chunk-KiB> <epoll|uring> <threads> [limit]`: `conns` clients
//!   each POST `MB` megabytes (`Content-Length`, written `chunk-KiB` at a time) to a handler that
//!   takes the body as a stream (`Streaming`, `Context::on_body`), counts it and answers the
//!   count, over and over on one connection. With `limit` (only in a tree built with
//!   `--cfg akio_new`) the handler first calls `Context::limit_body` with a bound one byte above
//!   the body: an add and a compare per delivered chunk, never refused. Prints request bodies
//!   per second, MB/s and the machine's CPU time per MB.
//! * `download <secs> <conns> <MB> <chunk-KiB> <epoll|uring> <threads> [sized]`: `GET /d`
//!   answers a streamed response of `MB` megabytes, written `chunk-KiB` at a time by a producer
//!   thread that waits (`BodyStream::on_drain`) while more than 512 KiB is queued; the clients
//!   read every response whole. Plain, the body is chunked; with `sized` (only with
//!   `--cfg akio_new`) the head gives `Content-Length` and the body goes framed by it (akit A35:
//!   an atomic per write). Prints responses per second, MB/s and CPU time per MB.
//!
//! `cargo run --release -p akio-http --example body-ab-bench -- upload 5 16 4 64 epoll 4`
//! (new tree: `RUSTFLAGS="--cfg akio_new"`, and `limit` / `sized` as the last argument).
//!
//! Uses only API that existed before ADR-157 outside `#[cfg(akio_new)]`, so the same file builds
//! against `2551cb84^` and `2551cb84`. (ADR-116's taps are in `stream-ab-bench.rs`: one file
//! cannot span both pairs, as `--cfg akio_new` at `0e36f8d6` has no `limit_body`.)
#![allow(unexpected_cfgs)]

use std::{
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener};
use akio_http::{BodyEvent, Context, Headers, Router, Streaming, serve};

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

/// What the run is: the mode, the body size, the write size and the new-tree variant.
#[derive(Clone, Copy)]
struct Setup {
    upload: bool,
    len: u64,
    chunk: usize,
    variant: bool,
}

/// Streams `len` bytes of `chunk` to `s`, waiting while more than 512 KiB is queued.
fn produce(s: akio_http::BodyStream, len: u64, chunk: Arc<Vec<u8>>) {
    let (tx, rx) = mpsc::channel::<()>();
    let mut left = len;
    while left > 0 {
        while s.queued_bytes() > 512 << 10 {
            let tx = tx.clone();
            s.on_drain(move || {
                let _ = tx.send(());
            });
            if rx.recv().is_err() {
                return;
            }
        }
        let n = left.min(chunk.len() as u64) as usize;
        if s.write(&chunk[..n]).is_err() {
            return;
        }
        left -= n as u64;
    }
    s.finish();
}

fn server(be: &str, threads: usize, st: Setup) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    assert!(
        !(st.variant && cfg!(not(akio_new))),
        "`limit` and `sized` need a tree built with --cfg akio_new"
    );
    let chunk: Arc<Vec<u8>> = Arc::new(vec![b'x'; st.chunk]);
    let app = Router::new()
        .post(
            "/u",
            Streaming(move |ctx: &mut Context| {
                #[cfg(akio_new)]
                if st.variant && !ctx.limit_body(st.len + 1) {
                    return;
                }
                let mut got = 0u64;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => got += b.len() as u64,
                    BodyEvent::End(_) => ctx.text(200, got.to_string()),
                    // `TooLarge` (ADR-157) where the tree has it; never sent here.
                    #[allow(unreachable_patterns)]
                    _ => {}
                });
            }),
        )
        .get("/d", move |ctx: &mut Context| {
            let mut h = Headers::new();
            h.set("Content-Type", "application/octet-stream");
            if st.variant {
                h.set("Content-Length", st.len.to_string());
            }
            let Some(s) = ctx.stream_response(200, h) else {
                return;
            };
            let chunk = chunk.clone();
            thread::spawn(move || produce(s, st.len, chunk));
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
fn skip(r: &mut BufReader<TcpStream>, mut n: u64) -> std::io::Result<()> {
    // Through the reader's own buffer: `io::copy` from a `Take` reads into an 8 KiB buffer of
    // its own past it, and a body framed by its length would be read 8 KiB at a time.
    while n > 0 {
        let got = r.fill_buf()?.len();
        if got == 0 {
            return Err(bad("short body"));
        }
        let k = (got as u64).min(n);
        r.consume(k as usize);
        n -= k;
    }
    Ok(())
}

/// Reads one `200` HTTP/1.1 response (Content-Length or chunked); returns its body length.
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
                return Err(bad(l));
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

fn client(at: SocketAddr, st: Setup, stop: &AtomicBool, done: &AtomicU64) {
    let s = TcpStream::connect(at).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::with_capacity(256 << 10, s);
    let mut line = String::new();
    let chunk = vec![b'y'; st.chunk];
    let head = format!(
        "POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
        st.len
    );
    while !stop.load(Ordering::Relaxed) {
        if st.upload {
            w.write_all(head.as_bytes()).unwrap();
            let mut left = st.len;
            while left > 0 {
                let n = left.min(chunk.len() as u64) as usize;
                w.write_all(&chunk[..n]).unwrap();
                left -= n as u64;
            }
            read_response(&mut r, &mut line).expect("response");
        } else {
            w.write_all(b"GET /d HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            let n = read_response(&mut r, &mut line).expect("response");
            assert_eq!(n, st.len, "body length");
        }
        done.fetch_add(1, Ordering::Relaxed);
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let mode = arg(0, "upload");
    let upload = match mode.as_str() {
        "upload" => true,
        "download" => false,
        _ => panic!(
            "usage: body-ab-bench upload|download <secs> <conns> <MB> <chunk-KiB> <epoll|uring> <threads> [limit|sized]"
        ),
    };
    let secs: u64 = arg(1, "5").parse().unwrap();
    let conns: usize = arg(2, "16").parse().unwrap();
    let mb: f64 = arg(3, "4").parse().unwrap();
    let kib: usize = arg(4, "64").parse().unwrap();
    let be = arg(5, "epoll");
    let threads: usize = arg(6, "2").parse().unwrap();
    let flag = arg(7, "");
    let variant = match (upload, flag.as_str()) {
        (_, "") => false,
        (true, "limit") | (false, "sized") => true,
        (_, f) => panic!("unknown variant {f} for {mode}"),
    };
    let st = Setup {
        upload,
        len: (mb * 1e6) as u64,
        chunk: kib.max(1) << 10,
        variant,
    };
    let (_e, at) = server(&be, threads, st);

    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            thread::spawn(move || client(at, st, &stop, &done))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up
    let (c0, _) = cpu_jiffies();
    let n0 = done.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let (c1, _) = cpu_jiffies();
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let cpu = (c1 - c0) as f64 / 100.0; // USER_HZ
    let n = (n1 - n0) as f64;
    let mbytes = n * st.len as f64 / 1e6;
    let label = match (upload, variant) {
        (true, false) => "upload-plain",
        (true, true) => "upload-limit",
        (false, false) => "download-chunked",
        (false, true) => "download-sized",
    };
    println!(
        "{label} req/s {:.1} MB/s {:.1} cpu-us/MB {:.2}",
        n / el,
        mbytes / el,
        if mbytes > 0.0 {
            cpu / mbytes * 1e6
        } else {
            0.0
        }
    );
}
