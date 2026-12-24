//! Proxy-style HTTP/1.1 body relay benchmark (M15-T08, ADR-101):
//! compares streamed bodies with linked backpressure (`Streaming`, `BodyReads`,
//! `Client::request_with`, `RequestBody::on_drain`, `ResponseBody::hold_reads`,
//! `BodyStream::on_drain`) against whole-body buffering (`BodyMode::Buffer`, `Client::request`,
//! `Context::respond`) for throughput, proxy CPU per MB, and proxy peak RSS.
//!
//! Subcommands:
//!   `stream-relay-bench upstream <addr> <threads> <epoll|uring>`
//!   `stream-relay-bench proxy <listen_addr> <upstream_addr> <threads> <epoll|uring> <whole|stream-len|stream-chunked>`
//!   `stream-relay-bench client <proxy_addr> <upload|download> <secs> <conc> <body_kib> <chunk_kib> [pace_kib_s]`
//!
//! The proxy exposes `GET /stats` returning `cpu_ns=<ns> rss_kib=<kib> hwm_kib=<kib>` so a
//! harness can read exact proxy CPU time and peak RSS (`VmHWM` on Linux) before and after a run.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Config, Engine, Listener};
use akio_http::{
    BodyEvent, BodyReads, BodyStream, Context, Detached, Headers, HttpConfig, Response, Router,
    Streaming,
    client::{
        Client, ClientError, ClientOptions, ClientRequest, RequestBody, ResponseBody,
        ResponseHandler, ResponseHead,
    },
    serve_with,
};

/// Backpressure high watermark on the proxy's outbound queues (256 KiB).
const WATERMARK: usize = 256 << 10;

/// Maximum body size accepted by the whole-body proxy (64 MiB).
const MAX_WHOLE_BODY: usize = 64 << 20;

fn parse_backend(s: &str) -> Backend {
    if s == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

#[cfg(unix)]
fn cpu_time_ns() -> u64 {
    // SAFETY: `ru` is plain old data, fully written by `getrusage`.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `RUSAGE_SELF` with a valid writable pointer.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut ru) };
    assert_eq!(rc, 0, "getrusage failed");
    let secs = u64::try_from(ru.ru_utime.tv_sec + ru.ru_stime.tv_sec).unwrap_or(0);
    let usecs = u64::try_from(ru.ru_utime.tv_usec + ru.ru_stime.tv_usec).unwrap_or(0);
    secs * 1_000_000_000 + usecs * 1_000
}

#[cfg(not(unix))]
fn cpu_time_ns() -> u64 {
    0
}

/// Returns `(VmRSS_kib, VmHWM_kib)` from `/proc/self/status` on Linux, or `(0, maxrss_kib)` on
/// macOS.
fn mem_kib() -> (u64, u64) {
    if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
        let mut rss = 0u64;
        let mut hwm = 0u64;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            }
        }
        return (rss, hwm);
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `ru` is plain old data, fully written by `getrusage`.
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `RUSAGE_SELF` with a valid writable pointer.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut ru) } == 0 {
            let kib = (ru.ru_maxrss as u64) / 1024;
            return (kib, kib);
        }
    }
    (0, 0)
}

// ---------------------------------------------------------------------------
// Upstream server
// ---------------------------------------------------------------------------

struct DownloadProd {
    inner: Mutex<(Option<BodyStream>, u64)>,
    chunk: Arc<Vec<u8>>,
    driving: AtomicBool,
    need_more: AtomicBool,
}

fn drive_download(st: Arc<DownloadProd>) {
    loop {
        if st.driving.swap(true, Ordering::AcqRel) {
            st.need_more.store(true, Ordering::Release);
            return;
        }
        st.need_more.store(false, Ordering::Release);
        let mut finished = false;
        {
            let mut g = st.inner.lock().unwrap();
            loop {
                let Some(s) = g.0.as_ref() else {
                    finished = true;
                    break;
                };
                if g.1 == 0 {
                    let s = g.0.take().unwrap();
                    drop(g);
                    s.finish();
                    st.driving.store(false, Ordering::Release);
                    return;
                }
                if s.queued_bytes() > WATERMARK {
                    let st2 = st.clone();
                    // `st.driving` is true, so a synchronous `on_drain` callback only sets
                    // `st.need_more` and returns without locking `st.inner`.
                    s.on_drain(move || drive_download(st2));
                    break;
                }
                let n = g.1.min(st.chunk.len() as u64) as usize;
                match s.write(&st.chunk[..n]) {
                    Ok(()) => {
                        g.1 -= n as u64;
                    }
                    Err(akio::Error::Overloaded) => {
                        let st2 = st.clone();
                        s.on_drain(move || drive_download(st2));
                        break;
                    }
                    Err(_) => {
                        g.0.take();
                        finished = true;
                        break;
                    }
                }
            }
        }
        st.driving.store(false, Ordering::Release);
        if finished || !st.need_more.swap(false, Ordering::AcqRel) {
            return;
        }
    }
}

fn run_upstream(args: &[String]) {
    let addr: SocketAddr = args[0].parse().expect("upstream addr");
    let threads: usize = args[1].parse().expect("threads");
    let backend = parse_backend(&args[2]);

    type ChunkSlot = Option<(usize, Arc<Vec<u8>>)>;
    let chunk_pool: Arc<Mutex<ChunkSlot>> = Arc::new(Mutex::new(None));
    let get_chunk = move |sz: usize| -> Arc<Vec<u8>> {
        let mut g = chunk_pool.lock().unwrap();
        if let Some((n, ref buf)) = *g {
            if n == sz {
                return buf.clone();
            }
        }
        let buf = Arc::new(vec![b'a'; sz]);
        *g = Some((sz, buf.clone()));
        buf
    };

    let router = Router::new()
        .post(
            "/upload",
            Streaming(|ctx: &mut Context| {
                let mut total = 0u64;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => total += b.len() as u64,
                    BodyEvent::End(_) => ctx.text(200, total.to_string()),
                    BodyEvent::TooLarge => ctx.text(413, "too large"),
                });
            }),
        )
        .get("/download", move |ctx: &mut Context| {
            let bytes: u64 = ctx
                .req()
                .query_param("bytes")
                .and_then(|v| v.parse().ok())
                .unwrap_or(8 << 20);
            let chunk_sz: usize = ctx
                .req()
                .query_param("chunk")
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 << 10);
            let sized = ctx.req().query_param("sized") == Some("1");
            let mut h = Headers::new();
            h.set("Content-Type", "application/octet-stream");
            if sized {
                h.set("Content-Length", bytes.to_string());
            }
            let Some(stream) = ctx.stream_response(200, h) else {
                return;
            };
            let st = Arc::new(DownloadProd {
                inner: Mutex::new((Some(stream), bytes)),
                chunk: get_chunk(chunk_sz),
                driving: AtomicBool::new(false),
                need_more: AtomicBool::new(false),
            });
            drive_download(st);
        });

    let mut cfg = Config::default();
    cfg.max_queued_bytes = 4 << 20;
    let engine = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(addr)
                .backend(backend)
                .threads(threads)
                .serve(serve_with(HttpConfig::default(), router)),
        )
        .build()
        .expect("upstream engine");
    engine.start().expect("upstream start");
    println!("upstream ready {}", engine.local_addrs()[0]);
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

// ---------------------------------------------------------------------------
// Proxy server (whole vs streamed with linked backpressure)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyMode {
    Whole,
    StreamLen,
    StreamChunked,
}

struct UploadRelayState {
    reads: BodyReads,
    held: Arc<AtomicBool>,
    rb: Option<RequestBody>,
    pending: Vec<Vec<u8>>,
    ended: bool,
    failed: bool,
}

fn arm_upload_drain(reads: &BodyReads, held: &Arc<AtomicBool>, rb: &RequestBody) {
    let reads = reads.clone();
    let held = held.clone();
    rb.on_drain(move || {
        held.store(false, Ordering::Release);
        reads.hold(false);
    });
}

struct UploadRespHandler {
    st: Arc<Mutex<UploadRelayState>>,
    ctx: Option<Detached>,
    status: u16,
    body: Vec<u8>,
}

impl ResponseHandler for UploadRespHandler {
    fn on_request_body(&mut self, rb: RequestBody) {
        let mut g = self.st.lock().unwrap();
        if g.failed {
            drop(rb);
            return;
        }
        let pending = std::mem::take(&mut g.pending);
        for chunk in pending {
            if rb.write(&chunk).is_err() {
                g.failed = true;
                g.reads.hold(false);
                return;
            }
        }
        if g.ended {
            let _ = rb.finish();
            g.reads.hold(false);
            return;
        }
        if rb.queued_bytes() > WATERMARK {
            g.held.store(true, Ordering::Release);
            g.reads.hold(true);
            arm_upload_drain(&g.reads, &g.held, &rb);
        } else {
            g.held.store(false, Ordering::Release);
            g.reads.hold(false);
        }
        g.rb = Some(rb);
    }

    fn on_head(&mut self, head: ResponseHead, _body: ResponseBody) {
        self.status = head.status;
    }

    fn on_data(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    fn on_end(&mut self, _trailers: &Headers) {
        if let Some(ctx) = self.ctx.take() {
            let mut resp = Response::new(self.status);
            resp.body = std::mem::take(&mut self.body);
            ctx.respond(resp);
        }
    }

    fn on_error(&mut self, _err: ClientError) {
        {
            let mut g = self.st.lock().unwrap();
            g.failed = true;
            g.rb.take();
            g.reads.hold(false);
        }
        if let Some(ctx) = self.ctx.take() {
            ctx.respond(Response::text(502, "upstream error"));
        }
    }
}

struct DownloadRespHandler {
    ctx: Option<Detached>,
    stream: Option<BodyStream>,
    upstream: Option<ResponseBody>,
    held: Arc<AtomicBool>,
    sized: bool,
}

impl ResponseHandler for DownloadRespHandler {
    fn on_head(&mut self, head: ResponseHead, body: ResponseBody) {
        let Some(ctx) = self.ctx.take() else {
            body.cancel();
            return;
        };
        let mut h = Headers::new();
        if let Some(ct) = head.headers.get("content-type") {
            h.set("Content-Type", ct);
        }
        if self.sized {
            if let Some(cl) = head.headers.get("content-length") {
                h.set("Content-Length", cl);
            }
        }
        let Some(bs) = ctx.stream_response(head.status, h) else {
            body.cancel();
            return;
        };
        self.stream = Some(bs);
        self.upstream = Some(body);
    }

    fn on_data(&mut self, data: &[u8]) {
        let Some(bs) = self.stream.as_ref() else {
            return;
        };
        if bs.write(data).is_err() {
            self.stream.take();
            if let Some(up) = self.upstream.take() {
                up.cancel();
            }
            return;
        }
        if bs.queued_bytes() > WATERMARK && !self.held.swap(true, Ordering::AcqRel) {
            if let Some(up) = self.upstream.clone() {
                up.hold_reads(true);
                let held = self.held.clone();
                bs.on_drain(move || {
                    held.store(false, Ordering::Release);
                    up.hold_reads(false);
                });
            }
        }
    }

    fn on_end(&mut self, _trailers: &Headers) {
        self.upstream.take();
        if let Some(bs) = self.stream.take() {
            bs.finish();
        }
    }

    fn on_error(&mut self, _err: ClientError) {
        self.upstream.take();
        self.stream.take();
        if let Some(ctx) = self.ctx.take() {
            ctx.respond(Response::text(502, "upstream error"));
        }
    }
}

fn run_proxy(args: &[String]) {
    let listen_addr: SocketAddr = args[0].parse().expect("listen addr");
    let upstream_addr: SocketAddr = args[1].parse().expect("upstream addr");
    let threads: usize = args[2].parse().expect("threads");
    let backend = parse_backend(&args[3]);
    let mode = match args[4].as_str() {
        "whole" => ProxyMode::Whole,
        "stream-len" => ProxyMode::StreamLen,
        "stream-chunked" => ProxyMode::StreamChunked,
        other => panic!("unknown proxy mode: {other}"),
    };

    let mut cfg = Config::default();
    cfg.max_queued_bytes = 16 << 20;
    let client_engine = if matches!(backend, Backend::IoUring(_)) {
        Engine::builder().config(cfg.clone()).listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .backend(backend.clone())
                .threads(threads)
                .serve(serve_with(HttpConfig::default(), Router::new())),
        )
    } else {
        Engine::builder()
            .config(cfg.clone())
            .client_threads(threads)
    };
    let client_engine = Arc::new(client_engine.build().expect("client engine"));
    client_engine.start().expect("client engine start");

    let mut copts = ClientOptions::default();
    copts.max_body_bytes = MAX_WHOLE_BODY;
    copts.max_idle_per_host = 256;
    let client = Client::new(client_engine).with_options(copts);

    let up_upload: Arc<str> = format!("http://{upstream_addr}/upload").into();
    let up_download_base: Arc<str> = format!("http://{upstream_addr}/download").into();

    let mut router = Router::new().get("/stats", |ctx: &mut Context| {
        let cpu = cpu_time_ns();
        let (rss, hwm) = mem_kib();
        ctx.text(200, format!("cpu_ns={cpu} rss_kib={rss} hwm_kib={hwm}"));
    });

    match mode {
        ProxyMode::Whole => {
            let c1 = client.clone();
            let u1 = up_upload;
            router = router.post("/upload", move |ctx: &mut Context| {
                let body = ctx.req().body.clone();
                let Some(detached) = ctx.detach() else {
                    return;
                };
                let req = ClientRequest::post(&u1, body);
                c1.request(req, move |res| match res {
                    Ok(r) => {
                        let mut out = Response::new(r.status);
                        out.body = r.body;
                        detached.respond(out);
                    }
                    Err(_) => detached.respond(Response::text(502, "upstream error")),
                });
            });

            let c2 = client;
            let u2 = up_download_base;
            router = router.get("/download", move |ctx: &mut Context| {
                let url = match ctx.req().query() {
                    Some(q) => format!("{u2}?{q}"),
                    None => u2.to_string(),
                };
                let Some(detached) = ctx.detach() else {
                    return;
                };
                c2.request(ClientRequest::get(&url), move |res| match res {
                    Ok(r) => {
                        let mut out = Response::new(r.status);
                        out.headers.set("Content-Type", "application/octet-stream");
                        out.body = r.body;
                        detached.respond(out);
                    }
                    Err(_) => detached.respond(Response::text(502, "upstream error")),
                });
            });
        }
        ProxyMode::StreamLen | ProxyMode::StreamChunked => {
            let use_len = mode == ProxyMode::StreamLen;
            let c1 = client.clone();
            let u1 = up_upload;
            router = router.post(
                "/upload",
                Streaming(move |ctx: &mut Context| {
                    let reads = ctx.body_reads().expect("streamed body_reads");
                    let cl = ctx
                        .req()
                        .headers
                        .get("content-length")
                        .and_then(|v| v.parse::<u64>().ok());
                    let framing = if use_len { cl } else { None };
                    // Hold client reads until the upstream RequestBody is ready (prevents
                    // unbounded buffering while connecting/checking out).
                    reads.hold(true);
                    let st = Arc::new(Mutex::new(UploadRelayState {
                        reads,
                        held: Arc::new(AtomicBool::new(true)),
                        rb: None,
                        pending: Vec::new(),
                        ended: false,
                        failed: false,
                    }));
                    let st_body = st.clone();
                    ctx.on_body(move |_ctx, ev| match ev {
                        BodyEvent::Chunk(b) => {
                            let mut g = st_body.lock().unwrap();
                            if g.failed {
                                return;
                            }
                            if let Some(rb) = g.rb.as_ref() {
                                if rb.write(b).is_err() {
                                    g.failed = true;
                                    g.reads.hold(false);
                                    return;
                                }
                                if rb.queued_bytes() > WATERMARK
                                    && !g.held.swap(true, Ordering::AcqRel)
                                {
                                    g.reads.hold(true);
                                    arm_upload_drain(&g.reads, &g.held, rb);
                                }
                            } else {
                                g.pending.push(b.to_vec());
                            }
                        }
                        BodyEvent::End(_) => {
                            let mut g = st_body.lock().unwrap();
                            g.ended = true;
                            if let Some(rb) = g.rb.take() {
                                let _ = rb.finish();
                            }
                        }
                        BodyEvent::TooLarge => {
                            let mut g = st_body.lock().unwrap();
                            g.failed = true;
                            g.rb.take();
                            g.reads.hold(false);
                        }
                    });
                    let Some(detached) = ctx.detach() else {
                        return;
                    };
                    let req = ClientRequest::post(&u1, Vec::new()).streamed(framing);
                    c1.request_with(
                        req,
                        UploadRespHandler {
                            st,
                            ctx: Some(detached),
                            status: 502,
                            body: Vec::new(),
                        },
                    );
                }),
            );

            let c2 = client;
            let u2 = up_download_base;
            router = router.get("/download", move |ctx: &mut Context| {
                let url = match ctx.req().query() {
                    Some(q) => format!("{u2}?{q}"),
                    None => u2.to_string(),
                };
                let Some(detached) = ctx.detach() else {
                    return;
                };
                c2.request_with(
                    ClientRequest::get(&url),
                    DownloadRespHandler {
                        ctx: Some(detached),
                        stream: None,
                        upstream: None,
                        held: Arc::new(AtomicBool::new(false)),
                        sized: use_len,
                    },
                );
            });
        }
    }

    let mut hcfg = HttpConfig::default();
    hcfg.max_body_bytes = MAX_WHOLE_BODY;
    let engine = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(listen_addr)
                .backend(backend)
                .threads(threads)
                .serve(serve_with(hcfg, router)),
        )
        .build()
        .expect("proxy engine");
    engine.start().expect("proxy start");
    println!("proxy ready {}", engine.local_addrs()[0]);
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

// ---------------------------------------------------------------------------
// Load generator client
// ---------------------------------------------------------------------------

fn read_response_body<R: BufRead>(
    r: &mut R,
    pace_kib_s: u64,
    scratch: &mut [u8],
) -> std::io::Result<(u16, u64, Vec<u8>)> {
    let mut line = String::new();
    let n = r.read_line(&mut line)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof on status line",
        ));
    }
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    loop {
        line.clear();
        let n = r.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let mut total = 0u64;
    let mut small = Vec::new();
    let started = Instant::now();
    if chunked {
        loop {
            line.clear();
            r.read_line(&mut line)?;
            let sz_str = line.trim().split(';').next().unwrap_or("");
            let mut left = usize::from_str_radix(sz_str, 16)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            if left == 0 {
                // Consume trailing CRLF (and any trailers).
                loop {
                    line.clear();
                    let n = r.read_line(&mut line)?;
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                break;
            }
            while left > 0 {
                let want = left.min(scratch.len());
                let got = r.read(&mut scratch[..want])?;
                if got == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "eof in chunk",
                    ));
                }
                if total + got as u64 <= 64 {
                    small.extend_from_slice(&scratch[..got]);
                }
                total += got as u64;
                left -= got;
                if pace_kib_s > 0 {
                    let expected =
                        Duration::from_secs_f64((total as f64) / (pace_kib_s as f64 * 1024.0));
                    if let Some(wait) = expected.checked_sub(started.elapsed()) {
                        if wait >= Duration::from_millis(1) {
                            thread::sleep(wait);
                        }
                    }
                }
            }
            // Trailing CRLF of the chunk.
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf)?;
        }
    } else if let Some(mut left) = content_length {
        while left > 0 {
            let want = (left as usize).min(scratch.len());
            let got = r.read(&mut scratch[..want])?;
            if got == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in body",
                ));
            }
            if total + got as u64 <= 64 {
                small.extend_from_slice(&scratch[..got]);
            }
            total += got as u64;
            left -= got as u64;
            if pace_kib_s > 0 {
                let expected =
                    Duration::from_secs_f64((total as f64) / (pace_kib_s as f64 * 1024.0));
                if let Some(wait) = expected.checked_sub(started.elapsed()) {
                    if wait >= Duration::from_millis(1) {
                        thread::sleep(wait);
                    }
                }
            }
        }
    }
    Ok((status, total, small))
}

fn fetch_stats(addr: SocketAddr) -> (u64, u64, u64) {
    let mut s = TcpStream::connect(addr).expect("connect stats");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("write stats");
    let mut resp = String::new();
    s.read_to_string(&mut resp).expect("read stats");
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let mut cpu = 0u64;
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for tok in body.split_whitespace() {
        if let Some(v) = tok.strip_prefix("cpu_ns=") {
            cpu = v.parse().unwrap_or(0);
        } else if let Some(v) = tok.strip_prefix("rss_kib=") {
            rss = v.parse().unwrap_or(0);
        } else if let Some(v) = tok.strip_prefix("hwm_kib=") {
            hwm = v.parse().unwrap_or(0);
        }
    }
    (cpu, rss, hwm)
}

fn run_client(args: &[String]) {
    let proxy_addr: SocketAddr = args[0].parse().expect("proxy addr");
    let kind = args[1].as_str(); // "upload" | "download" | "download-sized"
    let secs: u64 = args[2].parse().expect("secs");
    let conc: usize = args[3].parse().expect("conc");
    let body_kib: u64 = args[4].parse().expect("body_kib");
    let chunk_kib: usize = args[5].parse().expect("chunk_kib");
    let pace_kib_s: u64 = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);

    let body_bytes = body_kib * 1024;
    let chunk_bytes = chunk_kib * 1024;
    let payload = Arc::new(vec![b'x'; chunk_bytes]);

    // Warm-up one request.
    {
        let mut s = TcpStream::connect(proxy_addr).expect("warmup connect");
        let _ = s.set_nodelay(true);
        let mut scratch = vec![0u8; 64 << 10];
        if kind == "upload" {
            let head = format!(
                "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body_bytes}\r\nConnection: keep-alive\r\n\r\n"
            );
            s.write_all(head.as_bytes()).expect("warmup write head");
            let mut left = body_bytes;
            while left > 0 {
                let n = (left as usize).min(payload.len());
                s.write_all(&payload[..n]).expect("warmup write body");
                left -= n as u64;
            }
            let mut r = BufReader::new(s);
            let (st, _, small) = read_response_body(&mut r, 0, &mut scratch).expect("warmup resp");
            assert_eq!(st, 200);
            assert_eq!(
                String::from_utf8_lossy(&small).trim(),
                body_bytes.to_string()
            );
        } else {
            let sized = i32::from(kind == "download-sized");
            let head = format!(
                "GET /download?bytes={body_bytes}&chunk={chunk_bytes}&sized={sized} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
            );
            s.write_all(head.as_bytes()).expect("warmup write head");
            let mut r = BufReader::new(s);
            let (st, got, _) = read_response_body(&mut r, 0, &mut scratch).expect("warmup resp");
            assert_eq!(st, 200);
            assert_eq!(got, body_bytes);
        }
    }

    let (cpu0, _, _) = fetch_stats(proxy_addr);
    let stop = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(AtomicU64::new(0));
    let bytes_done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(conc);
    for _ in 0..conc {
        let stop = stop.clone();
        let reqs = reqs.clone();
        let bytes_done = bytes_done.clone();
        let failed = failed.clone();
        let payload = payload.clone();
        let kind = kind.to_string();
        handles.push(thread::spawn(move || {
            let Ok(s) = TcpStream::connect(proxy_addr) else {
                failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
            let mut r = BufReader::with_capacity(64 << 10, s);
            let mut scratch = vec![0u8; 64 << 10];
            while !stop.load(Ordering::Relaxed) {
                let ok = if kind == "upload" {
                    let head = format!(
                        "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Length: {body_bytes}\r\nConnection: keep-alive\r\n\r\n"
                    );
                    let res = (|| -> std::io::Result<bool> {
                        r.get_mut().write_all(head.as_bytes())?;
                        let mut left = body_bytes;
                        while left > 0 {
                            let n = (left as usize).min(payload.len());
                            r.get_mut().write_all(&payload[..n])?;
                            left -= n as u64;
                        }
                        let (st, _, small) = read_response_body(&mut r, 0, &mut scratch)?;
                        Ok(st == 200
                            && String::from_utf8_lossy(&small).trim() == body_bytes.to_string())
                    })();
                    res.unwrap_or(false)
                } else {
                    let sized = i32::from(kind == "download-sized");
                    let head = format!(
                        "GET /download?bytes={body_bytes}&chunk={chunk_bytes}&sized={sized} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
                    );
                    let res = (|| -> std::io::Result<bool> {
                        r.get_mut().write_all(head.as_bytes())?;
                        let (st, got, _) = read_response_body(&mut r, pace_kib_s, &mut scratch)?;
                        Ok(st == 200 && got == body_bytes)
                    })();
                    res.unwrap_or(false)
                };
                if ok {
                    reqs.fetch_add(1, Ordering::Relaxed);
                    bytes_done.fetch_add(body_bytes, Ordering::Relaxed);
                } else {
                    failed.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }));
    }

    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let took = start.elapsed().as_secs_f64();
    let (cpu1, rss_kib, hwm_kib) = fetch_stats(proxy_addr);
    let total_reqs = reqs.load(Ordering::Relaxed);
    let total_bytes = bytes_done.load(Ordering::Relaxed);
    let fails = failed.load(Ordering::Relaxed);
    let total_mb = total_bytes as f64 / (1024.0 * 1024.0);
    let mb_s = total_mb / took;
    let cpu_us_per_mb = if total_mb > 0.0 {
        (cpu1.saturating_sub(cpu0) as f64 / 1_000.0) / total_mb
    } else {
        0.0
    };
    println!(
        "relay-bench: {mb_s:.1} MiB/s ({total_reqs} reqs, {total_mb:.1} MiB in {took:.2} s, \
         {conc} conns, proxy_cpu {cpu_us_per_mb:.1} us/MiB, rss {:.1} MiB, hwm {:.1} MiB, \
         {fails} failed)",
        rss_kib as f64 / 1024.0,
        hwm_kib as f64 / 1024.0,
    );
    if fails > 0 || total_reqs == 0 {
        std::process::exit(1);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("upstream") => run_upstream(&args[1..]),
        Some("proxy") => run_proxy(&args[1..]),
        Some("client") => run_client(&args[1..]),
        _ => {
            eprintln!("usage: stream-relay-bench <upstream|proxy|client> ...");
            std::process::exit(2);
        }
    }
}
