//! Reference HTTP/1 clients for the akio client benchmark (M15-T12):
//! `http-client-ref <hyper|reqwest> <url> [seconds] [concurrency] [threads]`.
//!
//! Drives one URL with HTTP/1.1 keep-alive the way
//! `crates/akio-http/examples/client-bench.rs` drives it through akio's `Client`: `concurrency`
//! request loops, each sending its next request once the previous response's body has been read
//! (one request in flight per loop), on `threads` runtime workers, for `seconds`. It prints
//! requests per second, the process's user + system CPU time and the CPU per request in the same
//! shape as `client-bench`, so `tools/bench/client-ref.sh` can compare the three clients against
//! one server.
//!
//! hyper uses its pooled `hyper_util::client::legacy::Client` (`TokioExecutor`); reqwest its
//! default `Client` (its own connection pool; no redirects). Neither is tuned beyond its
//! defaults, and both read the response body to the end so the connection goes back to the pool.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client as HyperClient},
    rt::TokioExecutor,
};

#[derive(Clone, Copy, Debug)]
enum Driver {
    Hyper,
    Reqwest,
}

impl Driver {
    fn name(self) -> &'static str {
        match self {
            Driver::Hyper => "hyper",
            Driver::Reqwest => "reqwest",
        }
    }
}

#[derive(Clone)]
enum RefClient {
    Hyper(HyperClient<HttpConnector, Empty<Bytes>>),
    Reqwest(reqwest::Client),
}

impl RefClient {
    /// One `GET <url>`, awaitable to the response's body having been read; `Err` on any failure.
    async fn get(&self, url: &str) -> Result<(), ()> {
        match self {
            RefClient::Hyper(c) => {
                let req = hyper::Request::builder()
                    .uri(url)
                    .body(Empty::new())
                    .map_err(|_| ())?;
                let resp = c.request(req).await.map_err(|_| ())?;
                if !resp.status().is_success() {
                    return Err(());
                }
                resp.into_body().collect().await.map_err(|_| ())?;
                Ok(())
            }
            RefClient::Reqwest(c) => {
                let resp = c.get(url).send().await.map_err(|_| ())?;
                if !resp.status().is_success() {
                    return Err(());
                }
                resp.bytes().await.map_err(|_| ())?;
                Ok(())
            }
        }
    }
}

struct Stats {
    done: u64,
    failed: u64,
    took: Duration,
    cpu: Duration,
}

/// User + system CPU time of the process so far: the client's own cost when the server runs in
/// another process (see `tools/bench/client-ref.sh`). Zero where `getrusage` does not exist.
#[cfg(unix)]
fn cpu_time() -> Duration {
    // SAFETY: `ru` is plain old data, fully written by getrusage.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_SELF with a valid, writable `rusage`.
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

async fn run(driver: Driver, url: &str, secs: u64, conc: usize) -> Stats {
    let client = match driver {
        Driver::Hyper => RefClient::Hyper(
            HyperClient::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>(),
        ),
        Driver::Reqwest => RefClient::Reqwest(reqwest::Client::builder().build().expect("client")),
    };
    // Warm up the keep-alive pool before the timer starts.
    if client.get(url).await.is_err() {
        panic!("warm-up request to {url} failed");
    }
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let start_cpu = cpu_time();
    let mut tasks = Vec::with_capacity(conc);
    for _ in 0..conc {
        let client = client.clone();
        let url = url.to_owned();
        let done = done.clone();
        let failed = failed.clone();
        let stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                match client.get(&url).await {
                    Ok(()) => {
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(()) => {
                        if !stop.load(Ordering::Relaxed) {
                            failed.fetch_add(1, Ordering::Relaxed);
                            // Do not spin hot if the server went away mid-run.
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let took = start.elapsed();
    let cpu = cpu_time().saturating_sub(start_cpu);
    let stats = Stats {
        done: done.load(Ordering::Relaxed),
        failed: failed.load(Ordering::Relaxed),
        took,
        cpu,
    };
    stop.store(true, Ordering::Relaxed);
    for t in tasks {
        t.abort();
    }
    stats
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let driver = match args.first().map(String::as_str) {
        Some("hyper") => Driver::Hyper,
        Some("reqwest") => Driver::Reqwest,
        _ => {
            eprintln!(
                "usage: http-client-ref <hyper|reqwest> <url> [seconds] [concurrency] [threads]"
            );
            std::process::exit(2);
        }
    };
    let url = args.get(1).cloned().unwrap_or_default();
    if url.is_empty() {
        eprintln!("http-client-ref: a URL is required");
        std::process::exit(2);
    }
    let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
    let conc: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);
    let threads: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(2);
    if secs == 0 || conc == 0 || threads == 0 {
        eprintln!("http-client-ref: seconds, concurrency and threads must be above 0");
        std::process::exit(2);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .expect("runtime");
    let stats = rt.block_on(run(driver, &url, secs, conc));
    let rate = stats.done as f64 / stats.took.as_secs_f64();
    let ns = stats.cpu.as_secs_f64() * 1e9 / stats.done.max(1) as f64;
    println!(
        "http-client-ref {}: {rate:.0} req/s ({} in {:.2} s, {conc} loops, {threads} threads, \
         cpu {:.3} s, {ns:.0} ns/req, {} failed)",
        driver.name(),
        stats.done,
        stats.took.as_secs_f64(),
        stats.cpu.as_secs_f64(),
        stats.failed,
    );
    if stats.failed > 0 {
        std::process::exit(1);
    }
}
