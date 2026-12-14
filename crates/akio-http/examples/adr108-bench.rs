//! ADR-108 A/B benchmark (M15-T09): HTTP/1 pipelined serving (`on_gone` and live write
//! timeout), HTTP/1 streamed-body serving (`on_peer_gone` registration per streamed request), and
//! HTTP/2 (`h2c`, `on_gone`).
//!
//! ```text
//! adr108-bench h1-pipeline <secs> <conns> <depth> <epoll|uring> <threads> <plain|on-gone|write-timeout>
//! adr108-bench h1-stream   <secs> <conns> <body-bytes> <chunk-bytes> <epoll|uring> <threads> <buffered|streamed|streamed-on-gone>
//! adr108-bench h2c         <secs> <conc> <epoll|uring> <threads> <plain|on-gone>
//! ```
//!
//! Every mode starts an in-process server and client, runs one warm-up request, measures for
//! `<secs>` seconds, and prints requests/s, process user+system CPU time (`getrusage`), CPU ns
//! per request, and failures.

use std::{
    hint::black_box,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener, Scheduling};
use akio_http::{
    BodyEvent, Context, Router, Streaming,
    client::ClientRequest,
    h2client::{H2Client, H2Options},
    serve,
};

#[cfg(unix)]
fn cpu_time() -> Duration {
    // SAFETY: `ru` is plain old data, fully written by `getrusage`.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `RUSAGE_SELF` with a valid, writable `rusage`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut ru) };
    assert_eq!(rc, 0, "getrusage failed");
    let secs = u64::try_from(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec).expect("cpu seconds");
    let usecs = u64::try_from(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec).expect("cpu microseconds");
    Duration::new(secs, 0) + Duration::from_micros(usecs)
}

#[cfg(not(unix))]
fn cpu_time() -> Duration {
    Duration::ZERO
}

fn make_backend(be: &str) -> Backend {
    if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn bad(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

fn skip_bytes(r: &mut BufReader<TcpStream>, mut n: u64) -> std::io::Result<()> {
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

/// Reads one HTTP/1.1 `200` response framed by `Content-Length`, reusing `line`.
fn read_response(r: &mut BufReader<TcpStream>, line: &mut String) -> std::io::Result<()> {
    line.clear();
    if r.read_line(line)? == 0 {
        return Err(bad("eof"));
    }
    if !line.contains(" 200 ") {
        return Err(bad("non-200 status"));
    }
    let mut len = 0u64;
    loop {
        line.clear();
        if r.read_line(line)? == 0 {
            return Err(bad("eof in headers"));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().map_err(|_| bad("bad content-length"))?;
            }
        }
    }
    skip_bytes(r, len)
}

fn connect_client(addr: SocketAddr) -> std::io::Result<(TcpStream, BufReader<TcpStream>)> {
    let tx = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    tx.set_nodelay(true)?;
    tx.set_read_timeout(Some(Duration::from_secs(10)))?;
    tx.set_write_timeout(Some(Duration::from_secs(10)))?;
    let rx = tx.try_clone()?;
    Ok((tx, BufReader::with_capacity(64 << 10, rx)))
}

fn h1_pipeline(secs: u64, conns: usize, depth: usize, be: &str, threads: usize, variant: &str) {
    let on_gone = variant == "on-gone";
    let write_timeout = variant == "write-timeout";
    assert!(
        matches!(variant, "plain" | "on-gone" | "write-timeout"),
        "unknown h1-pipeline variant: {variant}"
    );
    let app = Router::new().get("/plaintext", move |ctx: &mut Context| {
        if on_gone {
            ctx.on_gone(|| {});
        }
        ctx.text(200, "Hello, World!");
    });
    let engine = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                .backend(make_backend(be))
                .scheduling(Scheduling::EventLoops)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .expect("engine");
    engine.start().expect("start");
    if write_timeout {
        engine
            .telemetry()
            .live()
            .set_write_timeout(Some(Duration::from_secs(10)));
    }
    let addr = engine.local_addrs()[0];

    let mut req_batch = Vec::with_capacity(depth * 40);
    for _ in 0..depth {
        req_batch.extend_from_slice(b"GET /plaintext HTTP/1.1\r\nHost: x\r\n\r\n");
    }
    let req_batch = Arc::new(req_batch);

    // Warm up one request.
    {
        let (mut tx, mut rx) = connect_client(addr).expect("warm-up connect");
        tx.write_all(b"GET /plaintext HTTP/1.1\r\nHost: x\r\n\r\n")
            .expect("warm-up write");
        let mut line = String::new();
        read_response(&mut rx, &mut line).expect("warm-up read");
    }

    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let start_cpu = cpu_time();

    let mut handles = Vec::with_capacity(conns);
    for _ in 0..conns {
        let req_batch = req_batch.clone();
        let done = done.clone();
        let failed = failed.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            let Ok((mut tx, mut rx)) = connect_client(addr) else {
                failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let mut line = String::with_capacity(128);
            while !stop.load(Ordering::Relaxed) {
                if tx.write_all(&req_batch).is_err() {
                    failed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                for _ in 0..depth {
                    if read_response(&mut rx, &mut line).is_err() {
                        failed.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                }
                done.fetch_add(depth as u64, Ordering::Relaxed);
            }
        }));
    }

    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let n = done.load(Ordering::Relaxed);
    let fails = failed.load(Ordering::Relaxed);
    let took = start.elapsed().as_secs_f64();
    let cpu = cpu_time().saturating_sub(start_cpu);
    let ns = cpu.as_secs_f64() * 1e9 / n.max(1) as f64;
    println!(
        "adr108-bench h1-pipeline {variant}: {:.0} req/s ({n} in {took:.2} s, {conns}x{depth}, \
         {be}, cpu {:.3} s, {ns:.0} ns/req, {fails} failed)",
        n as f64 / took,
        cpu.as_secs_f64(),
    );
    drop(engine);
    std::process::exit(0);
}

fn h1_stream(
    secs: u64,
    conns: usize,
    body_bytes: usize,
    chunk_bytes: usize,
    be: &str,
    threads: usize,
    variant: &str,
) {
    assert!(
        matches!(variant, "buffered" | "streamed" | "streamed-on-gone"),
        "unknown h1-stream variant: {variant}"
    );
    let app = match variant {
        "buffered" => Router::new().post("/u", |ctx: &mut Context| {
            black_box(ctx.body().len());
            ctx.text(200, "ok");
        }),
        "streamed" => Router::new().post(
            "/u",
            Streaming(|ctx: &mut Context| {
                let mut got = 0usize;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => got += b.len(),
                    BodyEvent::End(_) => {
                        black_box(got);
                        ctx.text(200, "ok");
                    }
                    _ => {}
                });
            }),
        ),
        _ => Router::new().post(
            "/u",
            Streaming(|ctx: &mut Context| {
                ctx.on_gone(|| {});
                let mut got = 0usize;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => got += b.len(),
                    BodyEvent::End(_) => {
                        black_box(got);
                        ctx.text(200, "ok");
                    }
                    _ => {}
                });
            }),
        ),
    };
    let engine = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                .backend(make_backend(be))
                .scheduling(Scheduling::EventLoops)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .expect("engine");
    engine.start().expect("start");
    let addr = engine.local_addrs()[0];

    let head = Arc::new(
        format!("POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: {body_bytes}\r\n\r\n").into_bytes(),
    );
    let chunk_len = chunk_bytes.max(1).min(body_bytes.max(1));
    let payload = Arc::new(vec![b'x'; body_bytes]);

    // Warm up one request.
    {
        let (mut tx, mut rx) = connect_client(addr).expect("warm-up connect");
        tx.write_all(&head).expect("warm-up head");
        tx.write_all(&payload).expect("warm-up body");
        let mut line = String::new();
        read_response(&mut rx, &mut line).expect("warm-up read");
    }

    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let start_cpu = cpu_time();

    let mut handles = Vec::with_capacity(conns);
    for _ in 0..conns {
        let head = head.clone();
        let payload = payload.clone();
        let done = done.clone();
        let failed = failed.clone();
        let stop = stop.clone();
        handles.push(thread::spawn(move || {
            let Ok((mut tx, mut rx)) = connect_client(addr) else {
                failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let mut line = String::with_capacity(128);
            while !stop.load(Ordering::Relaxed) {
                if tx.write_all(&head).is_err() {
                    failed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let mut off = 0;
                while off < payload.len() {
                    let end = (off + chunk_len).min(payload.len());
                    if tx.write_all(&payload[off..end]).is_err() {
                        failed.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    off = end;
                }
                if read_response(&mut rx, &mut line).is_err() {
                    failed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                done.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let n = done.load(Ordering::Relaxed);
    let fails = failed.load(Ordering::Relaxed);
    let took = start.elapsed().as_secs_f64();
    let cpu = cpu_time().saturating_sub(start_cpu);
    let ns = cpu.as_secs_f64() * 1e9 / n.max(1) as f64;
    println!(
        "adr108-bench h1-stream {variant}: {:.0} req/s ({n} in {took:.2} s, {body_bytes}B/{chunk_len}B, \
         {conns} conns, {be}, cpu {:.3} s, {ns:.0} ns/req, {fails} failed)",
        n as f64 / took,
        cpu.as_secs_f64(),
    );
    drop(engine);
    std::process::exit(0);
}

struct H2Loop {
    conns: Arc<Vec<H2Client>>,
    next: Arc<AtomicUsize>,
    url: Arc<str>,
    done: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn run_h2(l: Arc<H2Loop>) {
    let i = l.next.fetch_add(1, Ordering::Relaxed) % l.conns.len();
    let l2 = l.clone();
    l.conns[i].request(ClientRequest::get(&l.url), move |r| {
        if r.is_ok_and(|r| r.status == 200) {
            l2.done.fetch_add(1, Ordering::Relaxed);
        } else {
            l2.failed.fetch_add(1, Ordering::Relaxed);
        }
        if !l2.stop.load(Ordering::Relaxed) {
            run_h2(l2);
        }
    });
}

fn h2c(secs: u64, conc: usize, be: &str, threads: usize, variant: &str) {
    let on_gone = variant == "on-gone";
    assert!(
        matches!(variant, "plain" | "on-gone"),
        "unknown h2c variant: {variant}"
    );
    let uring = be == "uring";
    let app = Router::new().get("/plaintext", move |ctx: &mut Context| {
        if on_gone {
            ctx.on_gone(|| {});
        }
        ctx.text(200, "Hello, World!");
    });
    let server = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                .backend(make_backend(be))
                .scheduling(Scheduling::EventLoops)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .expect("server");
    server.start().expect("start");
    let addr = server.local_addrs()[0];

    let ce = if uring {
        Engine::builder().listen(
            Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                .backend(make_backend(be))
                .scheduling(Scheduling::EventLoops)
                .threads(threads)
                .serve(serve(Router::new())),
        )
    } else {
        Engine::builder().client_threads(threads)
    };
    let ce = Arc::new(ce.build().expect("client engine"));
    ce.start().expect("start");

    let conns = Arc::new(
        (0..threads)
            .map(|_| H2Client::dial_blocking(&ce, addr, None, H2Options::default()))
            .collect::<std::io::Result<Vec<_>>>()
            .expect("h2 connect"),
    );
    let url: Arc<str> = format!("http://{addr}/plaintext").into();

    // Warm up one request.
    let (tx, rx) = std::sync::mpsc::channel();
    conns[0].request(ClientRequest::get(&url), move |r| {
        let _ = tx.send(r.map(|r| r.status));
    });
    let warm = rx.recv_timeout(Duration::from_secs(10)).expect("warm-up");
    assert_eq!(warm.expect("warm-up"), 200);

    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let next = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let start_cpu = cpu_time();

    for _ in 0..conc {
        run_h2(Arc::new(H2Loop {
            conns: conns.clone(),
            next: next.clone(),
            url: url.clone(),
            done: done.clone(),
            failed: failed.clone(),
            stop: stop.clone(),
        }));
    }
    thread::sleep(Duration::from_secs(secs));
    let n = done.load(Ordering::Relaxed);
    let fails = failed.load(Ordering::Relaxed);
    let took = start.elapsed().as_secs_f64();
    let cpu = cpu_time().saturating_sub(start_cpu);
    let ns = cpu.as_secs_f64() * 1e9 / n.max(1) as f64;
    stop.store(true, Ordering::Relaxed);
    println!(
        "adr108-bench h2c {variant}: {:.0} req/s ({n} in {took:.2} s, {conc} loops, \
         {be}, cpu {:.3} s, {ns:.0} ns/req, {fails} failed)",
        n as f64 / took,
        cpu.as_secs_f64(),
    );
    thread::sleep(Duration::from_millis(100));
    std::process::exit(0);
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg_u64 = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let arg_usize = |i: usize, d: usize| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let arg_str = |i: usize, d: &'static str| a.get(i).map_or(d, String::as_str);
    match a.first().map(String::as_str) {
        Some("h1-pipeline") => h1_pipeline(
            arg_u64(1, 5),
            arg_usize(2, 16),
            arg_usize(3, 16),
            arg_str(4, "epoll"),
            arg_usize(5, 2),
            arg_str(6, "plain"),
        ),
        Some("h1-stream") => h1_stream(
            arg_u64(1, 5),
            arg_usize(2, 16),
            arg_usize(3, 64),
            arg_usize(4, 64),
            arg_str(5, "epoll"),
            arg_usize(6, 2),
            arg_str(7, "streamed"),
        ),
        Some("h2c") => h2c(
            arg_u64(1, 5),
            arg_usize(2, 64),
            arg_str(3, "epoll"),
            arg_usize(4, 2),
            arg_str(5, "plain"),
        ),
        _ => {
            eprintln!(
                "usage:\n  adr108-bench h1-pipeline <secs> <conns> <depth> <epoll|uring> <threads> <plain|on-gone|write-timeout>\n  adr108-bench h1-stream   <secs> <conns> <body-bytes> <chunk-bytes> <epoll|uring> <threads> <buffered|streamed|streamed-on-gone>\n  adr108-bench h2c         <secs> <conc> <epoll|uring> <threads> <plain|on-gone>"
            );
            std::process::exit(2);
        }
    }
}
