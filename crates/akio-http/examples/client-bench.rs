//! HTTP client throughput (ADR-059 A/B, A171 A/B, M15-T12 reference comparison):
//! `client-bench [seconds] [concurrency] [threads] [epoll|uring] [h1|h2] [timeout-ms] [url]`.
//!
//! Serves `GET /plaintext` on loopback and drives it with [`Client`] (`h1`) or with one
//! [`H2Client`] connection per client thread (`h2`, prior knowledge): `concurrency` request
//! loops, each sending the next request from the previous one's callback, for `seconds`; prints
//! requests per second, the process's user + system CPU time and the CPU per request. A
//! `timeout-ms` above 0 sets [`ClientRequest::timeout`] on every request. Defaults: 5 s, 64
//! loops, 2 client and 2 server threads, epoll, `h1`, no timeout.
//! With `uring` both the server and the client connections run on io_uring (the client engine
//! dials from the threads of an io_uring listener of its own, since `client_threads` are
//! epoll).
//!
//! A `url` drives that URL instead and serves nothing: this is how `tools/bench/client-ref.sh`
//! puts akio's client, hyper's and reqwest's against one server (HTTP/1.1 only, so `url` with
//! `h2` is refused).
//!
//! Optional ADR-108 A/B environment variables (all off by default):
//! * `AKIO_CLIENT_HEADER_TIMEOUT_MS`: sets [`ClientRequest::response_header_timeout`].
//! * `AKIO_CLIENT_IDLE_TIMEOUT_MS`: sets [`ClientRequest::response_idle_timeout`].
//! * `AKIO_CLIENT_CANCEL=1`: attaches a fresh [`CancelToken`] to every request (`cancel_with`).
//! * `AKIO_CLIENT_BODY_BYTES`: if > 0, the in-process server serves a body of that many bytes
//!   instead of `"Hello, World!"`, exercising multiple body reads per response.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use akio::tls::{
    Certificate, ClientConfig as TlsClientConfig, PrivateKey, RootCerts,
    ServerConfig as TlsServerConfig, Tls,
};
use akio::{Backend, Engine, Listener};
use akio_http::{
    Context, Router,
    client::{CancelToken, Client, ClientError, ClientRequest, ClientResponse},
    h2client::{H2Client, H2Options},
    serve,
};

#[derive(Clone)]
enum Driver {
    H1(Client),
    H2(Arc<Vec<H2Client>>, Arc<AtomicUsize>),
}

impl Driver {
    fn send(
        &self,
        req: ClientRequest,
        done: impl FnOnce(Result<ClientResponse, ClientError>) + Send + 'static,
    ) {
        match self {
            Driver::H1(c) => c.request(req, done),
            Driver::H2(cs, next) => {
                let i = next.fetch_add(1, Ordering::Relaxed) % cs.len();
                cs[i].request(req, done);
            }
        }
    }
}

struct Loop {
    driver: Driver,
    url: Arc<str>,
    timeout: Option<Duration>,
    header_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    cancel: bool,
    done: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn run(l: Arc<Loop>) {
    let mut req = ClientRequest::get(&l.url);
    if let Some(t) = l.timeout {
        req = req.timeout(t);
    }
    if let Some(t) = l.header_timeout {
        req = req.response_header_timeout(t);
    }
    if let Some(t) = l.idle_timeout {
        req = req.response_idle_timeout(t);
    }
    if l.cancel {
        let tok = CancelToken::new();
        req = req.cancel_with(&tok);
    }
    let l2 = l.clone();
    l.driver.send(req, move |r| {
        if r.is_ok_and(|r| r.status == 200) {
            l2.done.fetch_add(1, Ordering::Relaxed);
        } else {
            l2.failed.fetch_add(1, Ordering::Relaxed);
        }
        if !l2.stop.load(Ordering::Relaxed) {
            run(l2);
        }
    });
}

/// User + system CPU time of the process so far; the server runs in another process when `url`
/// is given, so this is the client's own cost. Zero where `getrusage` does not exist (the
/// benchmark host runs Linux).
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

fn main() {
    let mut args = std::env::args().skip(1);
    let secs: u64 = args.next().and_then(|a| a.parse().ok()).unwrap_or(5);
    let conc: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(64);
    let threads: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    let uring = args.next().as_deref() == Some("uring");
    let h2 = args.next().as_deref() == Some("h2");
    let timeout = match args.next().and_then(|a| a.parse::<u64>().ok()).unwrap_or(0) {
        0 => None,
        ms => Some(Duration::from_millis(ms)),
    };
    let env_ms = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
    };
    let header_timeout = env_ms("AKIO_CLIENT_HEADER_TIMEOUT_MS");
    let idle_timeout = env_ms("AKIO_CLIENT_IDLE_TIMEOUT_MS");
    let cancel = std::env::var("AKIO_CLIENT_CANCEL").as_deref() == Ok("1");
    let body_bytes: usize = std::env::var("AKIO_CLIENT_BODY_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let external = args.next();
    // M15-T43: a TLS run — the server's certificate chain is carried on each response
    // (Option<Arc<..>>, cloned once per response when there is one), the path the plaintext A/B
    // of ADR-193 could not exercise.
    let tls = std::env::var_os("AKIO_CLIENT_TLS").is_some_and(|v| v != "0");
    if h2 && external.is_some() {
        eprintln!("client-bench: an external url drives h1 only");
        std::process::exit(2);
    }
    let backend = || {
        if uring {
            Backend::IoUring(Default::default())
        } else {
            Backend::Epoll
        }
    };
    let mut tls_server: Option<TlsServerConfig> = None;
    let mut tls_client: Option<TlsClientConfig> = None;
    let server = if external.is_none() {
        let router = if body_bytes > 0 {
            let payload: Arc<Vec<u8>> = Arc::new(vec![b'a'; body_bytes]);
            Router::new().get("/plaintext", move |ctx: &mut Context| {
                ctx.bytes(200, "application/octet-stream", (*payload).clone());
            })
        } else {
            Router::new().get("/plaintext", |ctx: &mut Context| {
                ctx.text(200, "Hello, World!");
            })
        };
        let listener = Listener::tcp("127.0.0.1:0".parse().expect("addr"))
            .backend(backend())
            .threads(threads);
        let server = if tls {
            let ck = akio_x509::generate_simple_self_signed(["localhost"]).expect("certificate");
            let cert = Certificate::from_der(ck.0.as_der().to_vec());
            let sb = TlsServerConfig::builder(
                vec![cert.clone()],
                PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
            );
            let sb = if h2 { sb.alpn(["h2", "http/1.1"]) } else { sb };
            tls_server = Some(sb.build().expect("server cfg"));
            let mut roots = RootCerts::empty();
            roots.add(&cert).expect("root");
            let cb = TlsClientConfig::builder().roots(roots);
            let cb = if h2 { cb.alpn(["h2"]) } else { cb };
            tls_client = Some(cb.build().expect("client cfg"));
            Engine::builder().listen(listener.serve(Tls::server(
                tls_server.clone().expect("server cfg"),
                serve(router),
            )))
        } else {
            Engine::builder().listen(listener.serve(serve(router)))
        }
        .build()
        .expect("server");
        server.start().expect("start");
        Some(server)
    } else {
        None
    };
    let addr = server.as_ref().map(|s| s.local_addrs()[0]);
    let ce = if uring {
        // Dials go to the last TCP listener's threads: an io_uring one that serves nothing.
        Engine::builder().listen(
            Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                .backend(backend())
                .threads(threads)
                .serve(serve(Router::new())),
        )
    } else {
        Engine::builder().client_threads(threads)
    };
    let ce = Arc::new(ce.build().expect("client engine"));
    ce.start().expect("start");
    let url: Arc<str> = match external {
        Some(url) => url.into(),
        None => {
            let a = addr.expect("in-process server");
            if tls {
                format!("https://localhost:{}/plaintext", a.port()).into()
            } else {
                format!("http://{a}/plaintext").into()
            }
        }
    };
    let driver = if h2 {
        let tls_cfg = if tls {
            tls_client.take().map(|c| (c, "localhost"))
        } else {
            None
        };
        let conns = (0..threads)
            .map(|_| {
                H2Client::dial_blocking(
                    &ce,
                    addr.expect("in-process server"),
                    tls_cfg.clone(),
                    H2Options::default(),
                )
            })
            .collect::<std::io::Result<Vec<_>>>()
            .expect("h2 connect");
        Driver::H2(Arc::new(conns), Arc::new(AtomicUsize::new(0)))
    } else if tls {
        Driver::H1(Client::new(ce).with_tls(tls_client.take().expect("client cfg")))
    } else {
        Driver::H1(Client::new(ce))
    };
    // Warm up the keep-alive pool (or the HTTP/2 connections).
    let (tx, rx) = std::sync::mpsc::channel();
    driver.send(ClientRequest::get(&url), move |r| {
        let _ = tx.send(r.map(|r| r.status));
    });
    let warm = rx.recv_timeout(Duration::from_secs(10)).expect("warm-up");
    assert_eq!(warm.expect("warm-up"), 200);
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    let start_cpu = cpu_time();
    for _ in 0..conc {
        run(Arc::new(Loop {
            driver: driver.clone(),
            url: url.clone(),
            timeout,
            header_timeout,
            idle_timeout,
            cancel,
            done: done.clone(),
            failed: failed.clone(),
            stop: stop.clone(),
        }));
    }
    std::thread::sleep(Duration::from_secs(secs));
    let n = done.load(Ordering::Relaxed);
    let fails = failed.load(Ordering::Relaxed);
    let took = start.elapsed().as_secs_f64();
    let cpu = cpu_time().saturating_sub(start_cpu);
    let ns = cpu.as_secs_f64() * 1e9 / n.max(1) as f64;
    stop.store(true, Ordering::Relaxed);
    println!(
        "client-bench: {:.0} req/s ({n} in {took:.2} s, {conc} loops, {}, {}, timeout {:?}, \
         cpu {:.3} s, {ns:.0} ns/req, {fails} failed)",
        n as f64 / took,
        if uring { "uring" } else { "epoll" },
        if h2 { "h2" } else { "h1" },
        timeout,
        cpu.as_secs_f64(),
    );
    std::thread::sleep(Duration::from_millis(200));
    std::process::exit(0);
}
