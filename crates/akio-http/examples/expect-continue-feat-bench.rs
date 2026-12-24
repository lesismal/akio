//! M15-T49 new-API HTTP/1 `Expect: 100-continue` benchmark (ADR-209, akit A332).
//!
//! Built on `feat` (`6c62a3566`, ADR-209 tip) and `cur` only — `base` (`54b9c44ff`) lacks
//! `ClientOptions::expect_continue_timeout` / `ClientRequest::expect_continue_timeout` and
//! streaming/detached `100 Continue` handling (the one harness difference).
//!
//! Modes:
//! * `expect-buf <secs> <conc> <threads>`: `Client` with `expect_continue_timeout` sending
//!   `POST /echo` with `Expect: 100-continue` and a 1 KiB body to buffered server.
//! * `expect-stream <secs> <conc> <threads>`: same against a `Streaming` handler that reads the
//!   body and responds on `BodyEvent::End`.
//! * `expect-detached <secs> <conc> <threads>`: same against a `Streaming` handler that calls
//!   `ctx.detach()` and responds on `BodyEvent::End` (the `6c62a3566` fix / akit proxy pattern).
//! * `expect-reject <count> <conc> <threads>`: `Client` sending `POST /reject` with
//!   `Expect: 100-continue` and a 64 KiB body to a `Streaming` handler answering `417` from the
//!   head alone (no `100 Continue` sent; verifies 0 body bytes received by the server).

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Config, Engine, Listener};
use akio_http::{
    BodyEvent, Context, HttpConfig, Response, Router, Streaming,
    client::{Client, ClientOptions, ClientRequest},
    serve_with,
};

const BODY_LEN: usize = 1024;
const REJECT_BODY_LEN: usize = 64 * 1024;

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

fn app(reject_body_bytes: Arc<AtomicU64>) -> Router {
    Router::new()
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
        .post(
            "/detached",
            Streaming(|ctx: &mut Context| {
                let mut d = ctx.detach();
                let mut n = 0usize;
                ctx.on_body(move |_ctx, ev| match ev {
                    BodyEvent::Chunk(b) => n += b.len(),
                    BodyEvent::End(_) => {
                        if let Some(d) = d.take() {
                            d.respond(Response::text(200, n.to_string()));
                        }
                    }
                    BodyEvent::TooLarge => {}
                });
            }),
        )
        .post(
            "/reject",
            Streaming(move |ctx: &mut Context| {
                let bytes = Arc::clone(&reject_body_bytes);
                ctx.text(417, "nope");
                ctx.on_body(move |_ctx, ev| {
                    if let BodyEvent::Chunk(b) = ev {
                        bytes.fetch_add(b.len() as u64, Ordering::Relaxed);
                    }
                });
            }),
        )
}

fn start_server(threads: usize, reject_body_bytes: Arc<AtomicU64>) -> (Arc<Engine>, SocketAddr) {
    let mut cfg = Config::default();
    cfg.shutdown_timeout = Duration::from_millis(200);
    let e = Arc::new(
        Engine::builder()
            .config(cfg)
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(threads)
                    .serve(serve_with(HttpConfig::default(), app(reject_body_bytes))),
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
    let mut opts = ClientOptions::default();
    opts.expect_continue_timeout = Some(Duration::from_secs(5));
    let client = Client::new(Arc::clone(&e)).with_options(opts);
    (e, client)
}

struct ExpectLoop {
    client: Client,
    url: Arc<str>,
    body: Arc<Vec<u8>>,
    expected_reply: Arc<[u8]>,
    done: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn step_timed(l: Arc<ExpectLoop>) {
    let req = ClientRequest::post(&l.url, l.body.as_ref().clone())
        .header("Expect", "100-continue")
        .timeout(Duration::from_secs(10));
    let l2 = Arc::clone(&l);
    l.client.request(req, move |r| {
        if r.is_ok_and(|res| res.status == 200 && res.body.as_slice() == l2.expected_reply.as_ref())
        {
            l2.done.fetch_add(1, Ordering::Relaxed);
        } else {
            l2.failed.fetch_add(1, Ordering::Relaxed);
        }
        if !l2.stop.load(Ordering::Relaxed) {
            step_timed(l2);
        }
    });
}

fn run_expect_timed(mode: &str, path: &str, secs: f64, conc: usize, threads: usize) {
    let reject_bytes = Arc::new(AtomicU64::new(0));
    let (_srv, addr) = start_server(threads, reject_bytes);
    let (_cli_e, client) = start_client(threads);
    let url: Arc<str> = format!("http://{addr}{path}").into();
    let body = Arc::new(vec![b'x'; BODY_LEN]);
    let expected_reply: Arc<[u8]> = BODY_LEN.to_string().into_bytes().into();
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(ExpectLoop {
        client,
        url,
        body,
        expected_reply,
        done: Arc::clone(&done),
        failed: Arc::clone(&failed),
        stop: Arc::clone(&stop),
    });
    for _ in 0..conc {
        step_timed(Arc::clone(&shared));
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
        "expect-continue-feat-bench mode={mode} units={units} seconds={elapsed:.3} rate={rate:.1} cpu-us={cpu_us:.3} errors={errs} conc={conc} threads={threads} body-bytes={BODY_LEN}"
    );
    std::process::exit(0);
}

struct RejectLoop {
    client: Client,
    url: Arc<str>,
    body: Arc<Vec<u8>>,
    next: Arc<AtomicUsize>,
    total: usize,
    done: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    active: Arc<AtomicUsize>,
    finished_tx: mpsc::Sender<()>,
}

fn step_reject(l: Arc<RejectLoop>) {
    if l.next.fetch_add(1, Ordering::Relaxed) >= l.total {
        if l.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _ = l.finished_tx.send(());
        }
        return;
    }
    let req = ClientRequest::post(&l.url, l.body.as_ref().clone())
        .header("Expect", "100-continue")
        .timeout(Duration::from_secs(10));
    let l2 = Arc::clone(&l);
    l.client.request(req, move |r| {
        if r.is_ok_and(|res| res.status == 417) {
            l2.done.fetch_add(1, Ordering::Relaxed);
        } else {
            l2.failed.fetch_add(1, Ordering::Relaxed);
        }
        step_reject(l2);
    });
}

fn run_expect_reject(count: usize, conc: usize, threads: usize) {
    let reject_bytes = Arc::new(AtomicU64::new(0));
    let (_srv, addr) = start_server(threads, Arc::clone(&reject_bytes));
    let (_cli_e, client) = start_client(threads);
    let url: Arc<str> = format!("http://{addr}/reject").into();
    let body = Arc::new(vec![b'y'; REJECT_BODY_LEN]);

    // Warm up 16 requests.
    let mut warm_errs = 0u64;
    for _ in 0..16 {
        let req = ClientRequest::post(&url, body.as_ref().clone())
            .header("Expect", "100-continue")
            .timeout(Duration::from_secs(10));
        if !client.send(req).wait().is_ok_and(|r| r.status == 417) {
            warm_errs += 1;
        }
    }

    let (tx, rx) = mpsc::channel();
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(warm_errs));
    let shared = Arc::new(RejectLoop {
        client,
        url,
        body,
        next: Arc::new(AtomicUsize::new(0)),
        total: count,
        done: Arc::clone(&done),
        failed: Arc::clone(&failed),
        active: Arc::new(AtomicUsize::new(conc)),
        finished_tx: tx,
    });
    let tick0 = self_ticks();
    let t0 = Instant::now();
    for _ in 0..conc {
        step_reject(Arc::clone(&shared));
    }
    rx.recv_timeout(Duration::from_secs(30))
        .expect("expect-reject timed out");
    let elapsed = t0.elapsed().as_secs_f64();
    let ticks = self_ticks().saturating_sub(tick0);
    let units = done.load(Ordering::Relaxed);
    let body_rx = reject_bytes.load(Ordering::Relaxed);
    let errs = failed.load(Ordering::Relaxed) + u64::from(body_rx != 0);

    let rate = (units as f64) / elapsed;
    let cpu_us = if units > 0 {
        (ticks as f64) * 10_000.0 / (units as f64)
    } else {
        0.0
    };
    println!(
        "expect-continue-feat-bench mode=expect-reject units={units} seconds={elapsed:.3} rate={rate:.1} cpu-us={cpu_us:.3} errors={errs} conc={conc} threads={threads} body-bytes={REJECT_BODY_LEN} server-body-bytes={body_rx}"
    );
    std::process::exit(0);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_owned());
    let num = |i: usize, d: &str| arg(i, d).parse::<usize>().expect("a number");
    let flt = |i: usize, d: &str| arg(i, d).parse::<f64>().expect("a float");
    match arg(1, "expect-buf").as_str() {
        "expect-buf" => run_expect_timed(
            "expect-buf",
            "/echo",
            flt(2, "2"),
            num(3, "32"),
            num(4, "2"),
        ),
        "expect-stream" => {
            run_expect_timed(
                "expect-stream",
                "/stream",
                flt(2, "2"),
                num(3, "32"),
                num(4, "2"),
            );
        }
        "expect-detached" => run_expect_timed(
            "expect-detached",
            "/detached",
            flt(2, "2"),
            num(3, "32"),
            num(4, "2"),
        ),
        "expect-reject" => run_expect_reject(num(2, "2000"), num(3, "16"), num(4, "2")),
        other => panic!("unknown mode {other}"),
    }
}
