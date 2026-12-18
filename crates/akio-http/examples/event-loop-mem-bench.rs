//! M15-T55: Event-loop memory and throughput A/B harness (follow-up of ADR-233).
//!
//! Runs as separate server and client processes so server `RssAnon` / `VmRSS` / `VmHWM`
//! (`/proc/<pid>/status`) and server CPU (`/proc/<pid>/stat`) are isolated from the load
//! generator. The exact same source compiles in both `base` (`c2e27e561`) and `opt`.
//!
//! Subcommands:
//!   server <epoll|uring> <threads> <port>
//!   client <idle|async|baseline|pipelined|params|bulk> <addr> <conns> <secs> <threads>

use std::{
    io::{self, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Acceptor, Backend, Config, Conn, Engine, Error, Handler, Listener, Scheduling};
use akio_http::{Context, HttpConfig, Response, Router, serve_with};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => run_server(&args[2..]),
        Some("client") => run_client(&args[2..]),
        _ => {
            eprintln!(
                "usage:\n  {} server <epoll|uring> <threads> <port>\n  {} client <idle|async|baseline|pipelined|params|bulk> <addr> <conns> <secs> <threads>",
                args[0], args[0]
            );
            std::process::exit(2);
        }
    }
}

fn run_server(args: &[String]) {
    let backend_name = args.first().map_or("epoll", String::as_str);
    let threads: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(8);
    let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    let backend = match backend_name {
        "epoll" => Backend::Epoll,
        "uring" => Backend::IoUring(Default::default()),
        other => {
            eprintln!("unknown backend {other}");
            std::process::exit(2);
        }
    };

    let router = Router::new()
        .get("/plaintext", |ctx: &mut Context| {
            ctx.text(200, "Hello, World!");
        })
        .get("/users/:uid/posts/:pid", |ctx: &mut Context| {
            let uid = ctx.param("uid").unwrap_or("");
            let pid = ctx.param("pid").unwrap_or("");
            if !uid.is_empty() && !pid.is_empty() {
                ctx.text(200, "ok");
            } else {
                ctx.text(400, "bad");
            }
        })
        .get("/delay/:ms", |ctx: &mut Context| {
            let ms: u64 = ctx
                .param("ms")
                .and_then(|s| s.parse().ok())
                .unwrap_or(10)
                .min(1000);
            ctx.after(Duration::from_millis(ms), |d| {
                d.respond(Response::text(200, "ok"));
            });
        })
        .post("/echo", |ctx: &mut Context| {
            let n = ctx.body().len();
            ctx.text(200, n.to_string());
        });

    let mut cfg = Config::default();
    cfg.max_connections = 65_536;
    cfg.idle_timeout = Some(Duration::from_secs(120));

    let mut http = HttpConfig::default();
    http.max_body_bytes = 256 * 1024;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    let listener = Listener::tcp(addr)
        .backend(backend)
        .scheduling(Scheduling::EventLoops)
        .threads(threads)
        .serve(serve_with(http, router));

    let engine = Engine::builder()
        .config(cfg)
        .listen(listener)
        .build()
        .expect("build server");
    let bound = engine.local_addrs()[0];
    engine.start().expect("start server");
    println!("READY {bound} {}", std::process::id());
    let _ = io::stdout().flush();

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Idle,
    Async,
    Baseline,
    Pipelined,
    Params,
    Bulk,
}

struct Shared {
    mode: Mode,
    req_bytes: Arc<[u8]>,
    batch: usize,
    measure: AtomicBool,
    stop: AtomicBool,
    connected: AtomicUsize,
    warmed: AtomicUsize,
    units: AtomicU64,
    errors: AtomicU64,
}

struct ClientAcceptor {
    shared: Arc<Shared>,
}

impl Acceptor for ClientAcceptor {
    type Handler = ClientConn;

    fn on_open(&self, conn: &Conn<ClientConn>) -> ClientConn {
        self.shared.connected.fetch_add(1, Ordering::Relaxed);
        let _ = conn.send(self.shared.req_bytes.as_ref());
        ClientConn {
            shared: self.shared.clone(),
            buf: Vec::with_capacity(256),
            warmed: false,
            in_flight: self.shared.batch,
        }
    }
}

struct ClientConn {
    shared: Arc<Shared>,
    buf: Vec<u8>,
    warmed: bool,
    in_flight: usize,
}

impl Handler for ClientConn {
    fn on_data(&mut self, conn: &Conn<Self>, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let mut completed = 0usize;
        while let Some(consumed) = parse_one_response(&self.buf) {
            self.buf.drain(..consumed);
            completed += 1;
        }
        if completed == 0 {
            return;
        }
        self.in_flight = self.in_flight.saturating_sub(completed);
        if self.shared.mode == Mode::Idle {
            if !self.warmed {
                self.warmed = true;
                self.shared.warmed.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if self.shared.measure.load(Ordering::Relaxed) {
            self.shared
                .units
                .fetch_add(completed as u64, Ordering::Relaxed);
        }
        if !self.shared.stop.load(Ordering::Relaxed) && self.in_flight == 0 {
            if conn.send(self.shared.req_bytes.as_ref()).is_err() {
                self.shared.errors.fetch_add(1, Ordering::Relaxed);
            } else {
                self.in_flight = self.shared.batch;
            }
        }
    }

    fn on_close(&mut self, _conn: &Conn<Self>, err: Option<Error>) {
        if err.is_some() && !self.shared.stop.load(Ordering::Relaxed) {
            self.shared.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Parses one HTTP/1.1 `Content-Length` response from `buf`, returning bytes consumed.
fn parse_one_response(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 3 < buf.len() {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            let head_end = i + 4;
            let head = std::str::from_utf8(&buf[..i]).ok()?;
            let mut cl = 0usize;
            for line in head.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().ok()?;
                        break;
                    }
                }
            }
            if buf.len() >= head_end + cl {
                return Some(head_end + cl);
            }
            return None;
        }
        i += 1;
    }
    None
}

fn build_request(mode: Mode) -> (Vec<u8>, usize) {
    match mode {
        Mode::Idle | Mode::Baseline => (
            b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
                .to_vec(),
            1,
        ),
        Mode::Pipelined => {
            let one = b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n";
            let mut out = Vec::with_capacity(one.len() * 16);
            for _ in 0..16 {
                out.extend_from_slice(one);
            }
            (out, 16)
        }
        Mode::Params => (
            b"GET /users/42/posts/99 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
                .to_vec(),
            1,
        ),
        Mode::Async => (
            b"GET /delay/10 HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"
                .to_vec(),
            1,
        ),
        Mode::Bulk => {
            let body = vec![b'a'; 65_536];
            let head = format!(
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            let mut out = Vec::with_capacity(head.len() + body.len());
            out.extend_from_slice(head.as_bytes());
            out.extend_from_slice(&body);
            (out, 1)
        }
    }
}

fn run_client(args: &[String]) {
    let mode_name = args.first().map_or("baseline", String::as_str);
    let mode = match mode_name {
        "idle" => Mode::Idle,
        "async" => Mode::Async,
        "baseline" => Mode::Baseline,
        "pipelined" => Mode::Pipelined,
        "params" => Mode::Params,
        "bulk" => Mode::Bulk,
        other => {
            eprintln!("unknown mode {other}");
            std::process::exit(2);
        }
    };
    let addr: SocketAddr = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .expect("server addr");
    let conns: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(256);
    let secs: f64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(2.0);
    let threads: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(4);

    let (req_bytes, batch) = build_request(mode);
    let shared = Arc::new(Shared {
        mode,
        req_bytes: req_bytes.into(),
        batch,
        measure: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        connected: AtomicUsize::new(0),
        warmed: AtomicUsize::new(0),
        units: AtomicU64::new(0),
        errors: AtomicU64::new(0),
    });

    let probe_deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_err() {
        if Instant::now() >= probe_deadline {
            eprintln!("server {addr} not reachable");
            std::process::exit(1);
        }
        thread::sleep(Duration::from_millis(20));
    }

    let mut cfg = Config::default();
    cfg.max_connections = conns.max(1024) + 1024;
    let engine = Engine::builder()
        .config(cfg)
        .client_threads(threads)
        .build()
        .expect("build client engine");
    engine.start().expect("start client engine");

    for i in 0..conns {
        let errs = shared.clone();
        engine.dial(
            addr,
            ClientAcceptor {
                shared: shared.clone(),
            },
            move |_e| {
                errs.errors.fetch_add(1, Ordering::Relaxed);
            },
        );
        if conns >= 2000 && (i + 1) % 256 == 0 {
            thread::sleep(Duration::from_millis(2));
        }
    }

    let connect_deadline = Instant::now() + Duration::from_secs(20);
    while shared.connected.load(Ordering::Relaxed) < conns {
        if Instant::now() >= connect_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    if mode == Mode::Idle {
        let warm_deadline = Instant::now() + Duration::from_secs(20);
        while shared.warmed.load(Ordering::Relaxed) < conns {
            if Instant::now() >= warm_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        println!(
            "IDLE_READY conns={} warmed={} errors={}",
            shared.connected.load(Ordering::Relaxed),
            shared.warmed.load(Ordering::Relaxed),
            shared.errors.load(Ordering::Relaxed)
        );
        let _ = io::stdout().flush();
        thread::sleep(Duration::from_secs_f64(secs));
        shared.stop.store(true, Ordering::Relaxed);
        engine.shutdown();
        return;
    }

    thread::sleep(Duration::from_millis(400));
    shared.units.store(0, Ordering::Relaxed);
    let t0 = Instant::now();
    shared.measure.store(true, Ordering::Relaxed);
    thread::sleep(Duration::from_secs_f64(secs));
    shared.measure.store(false, Ordering::Relaxed);
    let dt = t0.elapsed().as_secs_f64();
    let units = shared.units.load(Ordering::Relaxed);
    let errors = shared.errors.load(Ordering::Relaxed);
    let rate = units as f64 / dt;
    println!(
        "RESULT mode={mode_name} units={units} secs={dt:.4} rate={rate:.1} conns={} errors={errors}",
        shared.connected.load(Ordering::Relaxed)
    );
    let _ = io::stdout().flush();

    thread::sleep(Duration::from_millis(100));
    shared.stop.store(true, Ordering::Relaxed);
    engine.shutdown();
}
