//! M15-T49 base-compatible HTTP/1 `Expect: 100-continue` benchmark (ADR-209, akit A332).
//!
//! Uses only API that existed before `915182c53`, so the exact same source compiles in `base`
//! (`54b9c44ff`), `feat` (`6c62a3566`), and `cur`.
//!
//! Modes:
//! * `client-get <secs> <conc> <threads>`: `Client` `GET /plaintext` (non-Expect fast path).
//! * `client-post <secs> <conc> <threads>`: `Client` `POST /echo` with a 1 KiB whole body, no
//!   `Expect` header and no wait set (exercises the client's whole-body non-empty branch checking
//!   `expect_continue_timeout` = `None`).
//! * `client-post-stream <secs> <conc> <threads>`: `Client` `POST /stream` with a 1 KiB body, no
//!   `Expect` header, against a `Streaming` handler (exercises the server's streaming path with
//!   `continue_slot = None`).
//! * `server-expect-buf <secs> <conc> <threads>`: `conc` raw keep-alive TCP clients sending
//!   `POST /echo` with `Expect: 100-continue` and a 1 KiB body, waiting for `100 Continue` before
//!   writing the body (direct `base`/`feat`/`cur` A/B of raw `Conn::send` vs response-slot
//!   `100 Continue`).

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

use akio::{Config, Engine, Listener};
use akio_http::{
    BodyEvent, Context, HttpConfig, Router, Streaming,
    client::{Client, ClientRequest},
    serve_with,
};

const BODY_LEN: usize = 1024;
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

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

fn app() -> Router {
    Router::new()
        .get("/plaintext", |ctx: &mut Context| {
            ctx.text(200, "Hello, World!");
        })
        .post("/echo", |ctx: &mut Context| {
            let n = ctx.body().len();
            ctx.text(200, n.to_string());
        })
        .post(
            "/stream",
            Streaming(|ctx: &mut Context| {
                let mut n = 0usize;
                ctx.on_body(move |ctx, ev| match ev {
                    BodyEvent::Chunk(b) => n += b.len(),
                    BodyEvent::End(_) => ctx.text(200, n.to_string()),
                    BodyEvent::TooLarge => {}
                });
            }),
        )
}

fn start_server(threads: usize) -> (Arc<Engine>, SocketAddr) {
    let mut cfg = Config::default();
    cfg.shutdown_timeout = Duration::from_millis(200);
    let e = Arc::new(
        Engine::builder()
            .config(cfg)
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(threads)
                    .serve(serve_with(HttpConfig::default(), app())),
            )
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    (e, addr)
}

fn start_client(threads: usize) -> (Arc<Engine>, Client) {
    let mut cfg = Config::default();
    cfg.shutdown_timeout = Duration::from_millis(200);
    let e = Arc::new(
        Engine::builder()
            .config(cfg)
            .client_threads(threads)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let client = Client::new(Arc::clone(&e));
    (e, client)
}

struct ClientLoop {
    client: Client,
    url: Arc<str>,
    body: Option<Arc<Vec<u8>>>,
    done: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn step(l: Arc<ClientLoop>) {
    let req = match &l.body {
        Some(b) => ClientRequest::post(&l.url, b.as_ref().clone()),
        None => ClientRequest::get(&l.url),
    };
    let l2 = Arc::clone(&l);
    l.client.request(req, move |r| {
        if r.is_ok_and(|res| res.status == 200) {
            l2.done.fetch_add(1, Ordering::Relaxed);
        } else {
            l2.failed.fetch_add(1, Ordering::Relaxed);
        }
        if !l2.stop.load(Ordering::Relaxed) {
            step(l2);
        }
    });
}

fn run_client_mode(
    mode: &str,
    path: &str,
    with_body: bool,
    secs: f64,
    conc: usize,
    threads: usize,
) {
    let (_srv, addr) = start_server(threads);
    let (_cli_e, client) = start_client(threads);
    let url: Arc<str> = format!("http://{addr}{path}").into();
    let body = with_body.then(|| Arc::new(vec![b'x'; BODY_LEN]));
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(ClientLoop {
        client,
        url,
        body,
        done: Arc::clone(&done),
        failed: Arc::clone(&failed),
        stop: Arc::clone(&stop),
    });
    for _ in 0..conc {
        step(Arc::clone(&shared));
    }
    thread::sleep(Duration::from_millis(300));
    let tick0 = self_ticks();
    let c0 = done.load(Ordering::Relaxed);
    let f0 = failed.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs_f64(secs));
    let elapsed = t0.elapsed().as_secs_f64();
    let units = done.load(Ordering::Relaxed).saturating_sub(c0);
    let errs = failed.load(Ordering::Relaxed).saturating_sub(f0);
    let ticks = self_ticks().saturating_sub(tick0);
    stop.store(true, Ordering::Relaxed);

    let rate = (units as f64) / elapsed;
    let cpu_us = if units > 0 {
        (ticks as f64) * 10_000.0 / (units as f64)
    } else {
        0.0
    };
    println!(
        "expect-continue-bench mode={mode} units={units} seconds={elapsed:.3} rate={rate:.1} cpu-us={cpu_us:.3} errors={errs} conc={conc} threads={threads} body-bytes={}",
        if with_body { BODY_LEN } else { 0 }
    );
    std::process::exit(0);
}

fn read_response_200(r: &mut BufReader<TcpStream>, line: &mut String) -> bool {
    line.clear();
    if r.read_line(line).is_err() || !line.starts_with("HTTP/1.1 200") {
        return false;
    }
    let mut len = 0usize;
    loop {
        line.clear();
        let Ok(n) = r.read_line(line) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        if line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = v.trim().parse::<usize>()
        {
            len = parsed;
        }
    }
    let mut body = [0u8; 64];
    if len > body.len() {
        return false;
    }
    r.read_exact(&mut body[..len]).is_ok()
}

fn run_server_expect_buf(secs: f64, conc: usize, threads: usize) {
    let (_srv, addr) = start_server(threads);
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let head = format!(
        "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: {BODY_LEN}\r\nExpect: 100-continue\r\n\r\n"
    )
    .into_bytes();
    let head = Arc::new(head);
    let body = Arc::new(vec![b'x'; BODY_LEN]);

    for _ in 0..conc {
        let done = Arc::clone(&done);
        let failed = Arc::clone(&failed);
        let stop = Arc::clone(&stop);
        let head = Arc::clone(&head);
        let body = Arc::clone(&body);
        thread::spawn(move || {
            let Ok(s) = TcpStream::connect(addr) else {
                failed.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
            let mut r = BufReader::with_capacity(4096, s);
            let mut cont = [0u8; 25];
            let mut line = String::with_capacity(128);
            while !stop.load(Ordering::Relaxed) {
                if r.get_mut().write_all(&head).is_err()
                    || r.read_exact(&mut cont).is_err()
                    || cont != CONTINUE
                    || r.get_mut().write_all(&body).is_err()
                    || !read_response_200(&mut r, &mut line)
                {
                    failed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                done.fetch_add(1, Ordering::Relaxed);
            }
        });
    }
    thread::sleep(Duration::from_millis(300));
    let tick0 = self_ticks();
    let c0 = done.load(Ordering::Relaxed);
    let f0 = failed.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs_f64(secs));
    let elapsed = t0.elapsed().as_secs_f64();
    let units = done.load(Ordering::Relaxed).saturating_sub(c0);
    let errs = failed.load(Ordering::Relaxed).saturating_sub(f0);
    let ticks = self_ticks().saturating_sub(tick0);
    stop.store(true, Ordering::Relaxed);

    let rate = (units as f64) / elapsed;
    let cpu_us = if units > 0 {
        (ticks as f64) * 10_000.0 / (units as f64)
    } else {
        0.0
    };
    println!(
        "expect-continue-bench mode=server-expect-buf units={units} seconds={elapsed:.3} rate={rate:.1} cpu-us={cpu_us:.3} errors={errs} conc={conc} threads={threads} body-bytes={BODY_LEN}"
    );
    std::process::exit(0);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let num = |i: usize, d: &str| arg(i, d).parse::<usize>().expect("a number");
    let flt = |i: usize, d: &str| arg(i, d).parse::<f64>().expect("a float");
    match arg(1, "client-get").as_str() {
        "client-get" => run_client_mode(
            "client-get",
            "/plaintext",
            false,
            flt(2, "2"),
            num(3, "64"),
            num(4, "2"),
        ),
        "client-post" => run_client_mode(
            "client-post",
            "/echo",
            true,
            flt(2, "2"),
            num(3, "64"),
            num(4, "2"),
        ),
        "client-post-stream" => run_client_mode(
            "client-post-stream",
            "/stream",
            true,
            flt(2, "2"),
            num(3, "64"),
            num(4, "2"),
        ),
        "server-expect-buf" => run_server_expect_buf(flt(2, "2"), num(3, "32"), num(4, "2")),
        other => panic!("unknown mode {other}"),
    }
}
