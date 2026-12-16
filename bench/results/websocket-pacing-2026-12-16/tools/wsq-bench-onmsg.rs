//! WebSocket echo, QUIC echo and a QUIC Initial flood, for same-run A/B runs of ADR-184 (a
//! WebSocket ended at once: one more flag read per read and per message, and per delivering
//! round in akio-quic) and ADR-185 (the QUIC server's handshake bounds). Uses only API that
//! exists before both, so the same file builds against either tree. CPU is the whole
//! machine's busy time from `/proc/stat` over the measured window (Linux; 0 elsewhere), after
//! a 500 ms warm-up. Server and clients share the process.
//!
//! * `ws <h1|h2|h3> <secs> <conns> <size> <epoll|uring> <threads>`: an akio-http server
//!   (HTTP/1.1 upgrade, h2c extended CONNECT, or HTTP/3 extended CONNECT) echoing every
//!   message; `conns` client WebSockets (akio's own clients, one TCP or QUIC connection each,
//!   on a client engine with `threads` I/O threads) each keep one `size`-byte binary message in
//!   flight, sending it again from the callback as its echo arrives. permessage-deflate off.
//!   Prints `ws-<proto> msgs/s N cpu-us/msg X` (one message = one round trip). The server
//!   listener has `threads` I/O threads on `backend`; epoll schedules as
//!   `AKIO_DEFAULT_SCHEDULING` says (work stealing by default). HTTP/3 rides a UDP listener,
//!   which the epoll/kqueue UDP loop serves whatever the backend argument says.
//! * `ws-pipe <h1|h2|h3> <secs> <conns> <size> <epoll|uring> <threads>`: the same with 16
//!   messages in flight per WebSocket. Prints `ws-pipe-<proto> msgs/s N cpu-us/msg X`.
//! * `quic-echo <secs> <conns> <size> <epoll|uring> [threads]`: a raw `akio_quic::QuicServer`
//!   (default `threads` 2) echoing what arrives on a stream; `conns` client connections each
//!   send `size` bytes on one bidirectional stream and wait for all of them back, over and over.
//!   Prints `quic-echo round-trips/s N cpu-us/rt X`.
//! * `flood <secs> <addrs> <rate> [legit] [threads]`: a `QuicServer` with the default handshake
//!   bounds, while QUIC Initials that never complete arrive at `rate` per second from `addrs`
//!   source addresses (127.1.x.y on Linux, distinct ports of 127.0.0.1 elsewhere), and `legit`
//!   (default 4) threads dial real clients one after the other, each closed once its handshake
//!   completes. The Initials are real: akio-quic clients are dialed at a plain UDP socket first
//!   and their first datagrams kept (one per new destination connection ID, `rate * secs` of
//!   them, so none is sent twice), then replayed from the flood sockets. Prints the server's
//!   resident memory (`VmRSS`) before the flood, its peak and its end, legit handshakes per
//!   second (and those not done within 5 s), the most connections the server held, its
//!   `refused_connections()`, and what the flood sockets got back: Retry packets and other
//!   datagrams (the server's Initial / Handshake flights).
//!   Default bounds: on the base tree, a Retry for clients without a token from 4096 handshakes
//!   in progress, no cap, and a stalled handshake held until the 30 s idle timeout; with
//!   ADR-185, `max_handshakes` 8192 (Retry from 4096, Initials dropped unanswered at 8192) and
//!   `handshake_timeout` 10 s. `WSQ_MAX_HANDSHAKES=n` sets another `max_handshakes` on the
//!   ADR-185 tree only (ignored on the base tree). Note that with the Retry from half of the
//!   bound, Initials without a token never fill the second half: the drop at the bound is
//!   reached only by clients that answered a Retry. Keep `secs` above 10 to see the
//!   handshake timeout (base: 30 s idle) at work, and `rate * 10` below 4096 to see it shrink
//!   the state held. The Initials are kept in memory (about 1.3 KB each) before `rss-before`.
//!
//! The QUIC bulk transfer and handshake rate are `quic-bench bulk MB` and
//! `quic-bench handshakes SECS PAR` (same directory).

#![allow(unexpected_cfgs)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use akio::{Backend, Engine, Listener};
use akio_h3::{H3Client, H3ClientOptions, H3Config, H3WsOptions};
use akio_http::h2client::{H2Client, H2Options, H2WsOptions};
use akio_http::ws::client::DialOptions;
use akio_http::ws::{Message, MessageRef, WsHandler, WsSender};
use akio_http::{Context, H2Config, HttpConfig, Router, WsOptions, serve_with};
use akio_quic::{Connection, ConnectionError, QuicHandler, QuicServer, StreamId};

type B = akio_quic::Bytes;

/// Busy jiffies of the whole machine (`/proc/stat`, first line; 0 where there is none).
fn cpu_busy() -> u64 {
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
    total - idle
}

/// Microseconds of CPU per jiffy (USER_HZ 100).
const US_PER_JIFFY: f64 = 10_000.0;

/// This process's resident memory in KiB (`VmRSS`; 0 where there is no `/proc`).
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

fn backend(be: &str) -> Backend {
    if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn certs() -> (Vec<akio::tls::Certificate>, akio::tls::PrivateKey) {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).expect("cert");
    (
        vec![akio::tls::Certificate::from_der(ck.0.as_der().to_vec())],
        akio::tls::PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
}

/// Sends refused (any side): a healthy run has none.
static SEND_ERRORS: AtomicU64 = AtomicU64::new(0);

fn count_err<E>(r: Result<(), E>) {
    if r.is_err() {
        SEND_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Counts what `counts` did over the window after a warm-up; returns (per second, busy
/// jiffies, how many of them did nothing in the window).
fn measure(secs: u64, counts: &[Arc<AtomicU64>]) -> (f64, u64, usize) {
    let snap = || -> Vec<u64> { counts.iter().map(|n| n.load(Ordering::Relaxed)).collect() };
    thread::sleep(Duration::from_millis(500)); // warm up
    let (c0, n0, t0) = (cpu_busy(), snap(), Instant::now());
    thread::sleep(Duration::from_secs(secs));
    let (n1, el, c1) = (snap(), t0.elapsed().as_secs_f64(), cpu_busy());
    let done: u64 = n1.iter().zip(&n0).map(|(a, b)| a - b).sum();
    let stalled = n1.iter().zip(&n0).filter(|(a, b)| a == b).count();
    (done as f64 / el, c1.saturating_sub(c0), stalled)
}

// ---- WebSocket echo ----

/// The server's end: echoes every message.
struct WsEcho;
impl WsHandler for WsEcho {
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        count_err(ws.send_binary(msg.as_bytes()));
    }
}

/// A client's end: counts the echoes and sends each one back while the run lasts.
struct WsClient {
    n: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}
impl WsHandler for WsClient {
    // The owned `on_message` path: forwarded by the `dial_blocking` wrapper on the tree before
    // A236 (which did not forward `on_message_ref`) and by the default `on_message_ref` on the
    // trees after it — the same path and the same copy on all three.
    fn on_message(&mut self, ws: &WsSender, msg: Message) {
        self.n.fetch_add(1, Ordering::Relaxed);
        if !self.stop.load(Ordering::Relaxed) {
            let bytes = match &msg {
                Message::Text(t) => t.as_bytes(),
                Message::Binary(b) => b.as_slice(),
            };
            count_err(ws.send_binary(bytes));
        }
    }
}

fn ws_app() -> Router {
    Router::new().get("/ws", |ctx: &mut Context| {
        let mut o = WsOptions::default();
        o.config.permessage_deflate = false;
        ctx.upgrade_websocket(WsEcho, &o);
    })
}

#[allow(clippy::too_many_arguments)]
fn ws(proto: &str, secs: u64, conns: usize, size: usize, be: &str, threads: usize, depth: usize) {
    let server = if proto == "h3" {
        let (certs, key) = certs();
        let quic = akio_h3::server_config(certs, key).expect("config");
        Engine::builder()
            .listen(
                Listener::udp("127.0.0.1:0".parse().expect("addr"))
                    .backend(backend(be))
                    .threads(threads)
                    .serve(akio_h3::serve_with(quic, H3Config::default(), ws_app())),
            )
            .build()
            .expect("engine")
    } else {
        let mut cfg = HttpConfig::default();
        cfg.h2 = Some(H2Config::default());
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                    .backend(backend(be))
                    .threads(threads)
                    .serve(serve_with(cfg, ws_app())),
            )
            .build()
            .expect("engine")
    };
    server.start().expect("start");
    let addr = server.local_addrs()[0];
    let client = Arc::new(
        Engine::builder()
            .client_threads(threads)
            .udp_client_threads(threads)
            .build()
            .expect("engine"),
    );
    client.start().expect("start");
    let stop = Arc::new(AtomicBool::new(false));
    let mut counts = Vec::with_capacity(conns);
    let mut socks = Vec::with_capacity(conns);
    // Kept alive while their WebSockets run.
    let mut h2s = Vec::new();
    let mut h3s = Vec::new();
    for _ in 0..conns {
        let n = Arc::new(AtomicU64::new(0));
        let h = WsClient {
            n: n.clone(),
            stop: stop.clone(),
        };
        let ws = match proto {
            "h1" => {
                let mut o = DialOptions::default();
                o.config.permessage_deflate = false;
                akio_http::ws::client::dial_blocking(&client, &format!("ws://{addr}/ws"), &o, h)
                    .expect("h1 websocket")
            }
            "h2" => {
                let c = H2Client::dial_blocking(&client, addr, None, H2Options::default())
                    .expect("h2 dial");
                let mut o = H2WsOptions::default();
                o.config.permessage_deflate = false;
                let ws = c
                    .websocket_blocking(&format!("ws://{addr}/ws"), &o, h)
                    .expect("h2 websocket");
                h2s.push(c);
                ws
            }
            _ => {
                let cc = akio_quic::client_config_insecure(&[b"h3"]).expect("config");
                let c =
                    H3Client::dial_with(&client, addr, "localhost", cc, H3ClientOptions::default())
                        .expect("h3 dial");
                let mut o = H3WsOptions::default();
                o.config.permessage_deflate = false;
                let ws = c
                    .websocket_blocking("/ws", &o, h, Duration::from_secs(10))
                    .expect("h3 websocket");
                h3s.push(c);
                ws
            }
        };
        counts.push(n);
        socks.push(ws);
    }
    let msg = vec![0x5a_u8; size];
    for ws in &socks {
        for _ in 0..depth {
            ws.send_binary(&msg).expect("first send");
        }
    }
    let (rate, busy, stalled) = measure(secs, &counts);
    stop.store(true, Ordering::Relaxed);
    let name = if depth > 1 { "ws-pipe" } else { "ws" };
    println!(
        "{name}-{proto} msgs/s {rate:.0} cpu-us/msg {:.2} conns {conns} size {size} backend {be} threads {threads} stalled {stalled} send-errors {}",
        busy as f64 * US_PER_JIFFY / (rate * secs as f64).max(1.0),
        SEND_ERRORS.load(Ordering::Relaxed)
    );
    for ws in &socks {
        ws.close(1000, "");
    }
    drop((socks, h2s, h3s));
    client.shutdown();
    server.shutdown();
}

// ---- QUIC echo ----

/// The server's end: echoes what arrives on a stream.
struct QuicEcho;
impl QuicHandler for QuicEcho {
    fn on_stream_data(&mut self, c: &Connection, id: StreamId, data: B, fin: bool) {
        if !data.is_empty() {
            count_err(c.send(id, data));
        }
        if fin {
            let _ = c.finish(id);
        }
    }
}

/// A client's end: one stream, `msg` sent again each time all of it has come back.
struct QuicPing {
    msg: B,
    got: usize,
    id: Option<StreamId>,
    n: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    up: mpsc::Sender<()>,
}
impl QuicHandler for QuicPing {
    fn on_connected(&mut self, c: &Connection) {
        let id = c.open_bi().expect("stream");
        self.id = Some(id);
        let _ = c.send(id, self.msg.clone());
        let _ = self.up.send(());
    }
    fn on_stream_data(&mut self, c: &Connection, id: StreamId, data: B, _fin: bool) {
        self.got += data.len();
        while self.got >= self.msg.len() {
            self.got -= self.msg.len();
            self.n.fetch_add(1, Ordering::Relaxed);
            if !self.stop.load(Ordering::Relaxed) {
                count_err(c.send(id, self.msg.clone()));
            }
        }
    }
}

fn quic_echo(secs: u64, conns: usize, size: usize, be: &str, threads: usize) {
    let (certs, key) = certs();
    let cfg = akio_quic::server_config(certs, key, &[b"bench"]).expect("config");
    let server = Engine::builder()
        .listen(
            Listener::udp("127.0.0.1:0".parse().expect("addr"))
                .backend(backend(be))
                .threads(threads)
                .serve(QuicServer::new(cfg, |_c: &Connection| QuicEcho)),
        )
        .build()
        .expect("engine");
    server.start().expect("start");
    let addr = server.local_addrs()[0];
    let client = Engine::builder()
        .udp_client_threads(threads)
        .build()
        .expect("engine");
    client.start().expect("start");
    let cc = akio_quic::client_config_insecure(&[b"bench"]).expect("config");
    let stop = Arc::new(AtomicBool::new(false));
    let msg = B::from(vec![0x5a_u8; size.max(1)]);
    let (tx, rx) = mpsc::channel();
    let mut counts = Vec::with_capacity(conns);
    let mut cs = Vec::with_capacity(conns);
    for _ in 0..conns {
        let n = Arc::new(AtomicU64::new(0));
        let h = QuicPing {
            msg: msg.clone(),
            got: 0,
            id: None,
            n: n.clone(),
            stop: stop.clone(),
            up: tx.clone(),
        };
        cs.push(akio_quic::dial(&client, addr, "localhost", cc.clone(), h).expect("dial"));
        counts.push(n);
    }
    for _ in 0..conns {
        rx.recv_timeout(Duration::from_secs(10)).expect("handshake");
    }
    let (rate, busy, stalled) = measure(secs, &counts);
    stop.store(true, Ordering::Relaxed);
    println!(
        "quic-echo round-trips/s {rate:.0} cpu-us/rt {:.2} conns {conns} size {size} backend {be} threads {threads} stalled {stalled} send-errors {}",
        busy as f64 * US_PER_JIFFY / (rate * secs as f64).max(1.0),
        SEND_ERRORS.load(Ordering::Relaxed)
    );
    for c in &cs {
        c.close(0, b"");
    }
    client.shutdown();
    server.shutdown();
}

// ---- Initial flood ----

/// A dialed client that does nothing: only its first flight is wanted.
struct Mute;
impl QuicHandler for Mute {
    fn on_stream_data(&mut self, _c: &Connection, _id: StreamId, _d: B, _fin: bool) {}
}

/// Once its handshake completes, sends one byte on a stream and closes when the echo is in
/// (or tells of a failure). Closing right in `on_connected` would leave the server's end
/// unconfirmed, held as a handshake until a timeout.
struct Hs(mpsc::Sender<bool>);
impl QuicHandler for Hs {
    fn on_connected(&mut self, c: &Connection) {
        let Some(id) = c.open_bi() else {
            let _ = self.0.send(false);
            return;
        };
        let _ = c.send(id, b"x".to_vec());
        let _ = c.finish(id);
    }
    fn on_stream_data(&mut self, c: &Connection, _id: StreamId, _d: B, fin: bool) {
        if fin {
            let _ = self.0.send(true);
            c.close(0, b"");
        }
    }
    fn on_close(&mut self, _c: &Connection, r: ConnectionError) {
        if r != ConnectionError::LocallyClosed {
            let _ = self.0.send(false);
        }
    }
}

/// The destination connection ID of a QUIC version 1 Initial, if `d` is one.
fn initial_dcid(d: &[u8]) -> Option<&[u8]> {
    let first = *d.first()?;
    if first & 0x80 == 0 || first & 0x30 != 0 || d.len() < 1200 {
        return None;
    }
    let n = *d.get(5)? as usize;
    d.get(6..6 + n)
}

/// `n` client Initials with distinct destination connection IDs, from clients dialed at a
/// socket of ours.
fn capture_initials(n: usize) -> Vec<Vec<u8>> {
    let sink = UdpSocket::bind("127.0.0.1:0").expect("bind");
    sink.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let at = sink.local_addr().expect("addr");
    let e = Engine::builder()
        .udp_client_threads(2)
        .build()
        .expect("engine");
    e.start().expect("start");
    let cc = akio_quic::client_config_insecure(&[b"bench"]).expect("config");
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(n);
    let mut buf = vec![0u8; 65536];
    while out.len() < n {
        let batch = (n - out.len()).min(128);
        let want = out.len() + batch;
        let cs: Vec<Connection> = (0..batch)
            .map(|_| akio_quic::dial(&e, at, "localhost", cc.clone(), Mute).expect("dial"))
            .collect();
        while out.len() < want {
            let len = match sink.recv_from(&mut buf) {
                Ok((len, _)) => len,
                Err(err) => panic!("capturing Initials: {err}"),
            };
            if let Some(id) = initial_dcid(&buf[..len]) {
                if seen.insert(id.to_vec()) {
                    out.push(buf[..len].to_vec());
                }
            }
        }
        for c in &cs {
            c.close(0, b"");
        }
    }
    e.shutdown();
    out
}

/// The `i`th flood source address.
fn flood_addr(i: usize) -> SocketAddr {
    if cfg!(target_os = "linux") {
        let (a, b, c) = (1 + i / (254 * 254), 1 + (i / 254) % 254, 1 + i % 254);
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, a as u8, b as u8, c as u8)), 0)
    } else {
        "127.0.0.1:0".parse().expect("addr")
    }
}

fn flood(secs: u64, addrs: usize, rate: u64, legit: usize, threads: usize) {
    let total = (rate * secs).max(1) as usize;
    let t = Instant::now();
    let pool = capture_initials(total);
    println!(
        "flood-captured {} initials in {:.1}s",
        pool.len(),
        t.elapsed().as_secs_f64()
    );
    let socks: Vec<UdpSocket> = (0..addrs.max(1))
        .map(|i| {
            let s = UdpSocket::bind(flood_addr(i)).expect("bind a flood source");
            s.set_nonblocking(true).expect("nonblocking");
            s
        })
        .collect();

    let (certs, key) = certs();
    let cfg = akio_quic::server_config(certs, key, &[b"bench"]).expect("config");
    #[cfg(akio_new)]
    let cfg = {
        // `WSQ_MAX_HANDSHAKES=n` (ADR-185 tree only): another bound, e.g. fit's 64.
        let max = std::env::var("WSQ_MAX_HANDSHAKES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(akio_quic::DEFAULT_MAX_HANDSHAKES);
        println!(
            "flood-bounds max_handshakes {max} retry_from {} handshake_timeout {:?}",
            max / 2,
            akio_quic::DEFAULT_HANDSHAKE_TIMEOUT
        );
        cfg.max_handshakes(max)
    };
    #[cfg(not(akio_new))]
    println!("flood-bounds retry_from 4096 handshake_timeout idle(30s)");
    let qs = QuicServer::new(cfg, |_c: &Connection| QuicEcho);
    let server = Engine::builder()
        .listen(
            Listener::udp("127.0.0.1:0".parse().expect("addr"))
                .threads(threads)
                .serve(qs.clone()),
        )
        .build()
        .expect("engine");
    server.start().expect("start");
    let addr = server.local_addrs()[0];
    let client = Arc::new(
        Engine::builder()
            .udp_client_threads(2)
            .build()
            .expect("engine"),
    );
    client.start().expect("start");

    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let legit_threads: Vec<_> = (0..legit)
        .map(|_| {
            let (e, stop, done, failed) =
                (client.clone(), stop.clone(), done.clone(), failed.clone());
            let cc = akio_quic::client_config_insecure(&[b"bench"]).expect("config");
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let (tx, rx) = mpsc::channel();
                    let _c =
                        akio_quic::dial(&e, addr, "localhost", cc.clone(), Hs(tx)).expect("dial");
                    match rx.recv_timeout(Duration::from_secs(5)) {
                        Ok(true) => done.fetch_add(1, Ordering::Relaxed),
                        _ => failed.fetch_add(1, Ordering::Relaxed),
                    };
                }
            })
        })
        .collect();

    let retries = Arc::new(AtomicU64::new(0));
    let answers = Arc::new(AtomicU64::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    // Warm-up for the legitimate clients, then the flood and the window start together.
    thread::sleep(Duration::from_millis(500));
    let rss0 = rss_kib();
    let (c0, d0, f0, r0) = (
        cpu_busy(),
        done.load(Ordering::Relaxed),
        failed.load(Ordering::Relaxed),
        qs.refused_connections(),
    );
    let t0 = Instant::now();
    let end = t0 + Duration::from_secs(secs);
    let flooder = {
        let (retries, answers, sent) = (retries.clone(), answers.clone(), sent.clone());
        thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut i = 0usize;
            let mut swept = Instant::now();
            let mut sweep = |socks: &[UdpSocket]| {
                for s in socks {
                    while let Ok(len) = s.recv(&mut buf) {
                        let first = buf[..len].first().copied().unwrap_or(0);
                        if first & 0xb0 == 0xb0 {
                            retries.fetch_add(1, Ordering::Relaxed);
                        } else {
                            answers.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            };
            loop {
                let now = Instant::now();
                if now >= end {
                    break;
                }
                // Paced by the clock: what is due by now goes out.
                let due = ((now - t0).as_secs_f64() * rate as f64) as usize;
                while i < due.min(pool.len()) {
                    let _ = socks[i % socks.len()].send_to(&pool[i], addr);
                    i += 1;
                }
                if swept.elapsed() >= Duration::from_millis(100) {
                    sweep(&socks);
                    swept = Instant::now();
                }
                thread::sleep(Duration::from_millis(1));
            }
            sweep(&socks);
            sent.store(i, Ordering::Relaxed);
        })
    };
    let (mut peak, mut most) = (rss0, 0usize);
    while Instant::now() < end {
        peak = peak.max(rss_kib());
        most = most.max(qs.connections());
        thread::sleep(Duration::from_millis(50));
    }
    let el = t0.elapsed().as_secs_f64();
    let (c1, d1, f1, r1) = (
        cpu_busy(),
        done.load(Ordering::Relaxed),
        failed.load(Ordering::Relaxed),
        qs.refused_connections(),
    );
    let rss1 = rss_kib();
    let _ = flooder.join();
    stop.store(true, Ordering::Relaxed);
    for t in legit_threads {
        let _ = t.join();
    }
    println!(
        "flood rate {rate} addrs {addrs} sent {} rss-before-kib {rss0} rss-peak-kib {peak} rss-end-kib {rss1} rss-delta-kib {} legit-hs/s {:.0} legit-failed {} server-conns-max {most} refused {} retries-seen {} answers-seen {} cpu-busy-s {:.2}",
        sent.load(Ordering::Relaxed),
        peak.saturating_sub(rss0),
        (d1 - d0) as f64 / el,
        f1 - f0,
        r1 - r0,
        retries.load(Ordering::Relaxed),
        answers.load(Ordering::Relaxed),
        c1.saturating_sub(c0) as f64 / 100.0,
    );
    client.shutdown();
    server.shutdown();
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let s = |i: usize| a.get(i).map_or("", String::as_str);
    let n = |i: usize, d: u64| a.get(i).and_then(|v| v.parse().ok()).unwrap_or(d);
    match s(1) {
        "ws" | "ws-pipe" if matches!(s(2), "h1" | "h2" | "h3") => {
            let be = if s(6).is_empty() { "epoll" } else { s(6) };
            let depth = if s(1) == "ws-pipe" { 16 } else { 1 };
            ws(
                s(2),
                n(3, 5),
                n(4, 16) as usize,
                n(5, 64) as usize,
                be,
                n(7, 2) as usize,
                depth,
            );
        }
        "quic-echo" => {
            let be = if s(5).is_empty() { "epoll" } else { s(5) };
            quic_echo(
                n(2, 5),
                n(3, 16) as usize,
                n(4, 64) as usize,
                be,
                n(6, 2) as usize,
            );
        }
        "flood" => flood(
            n(2, 10),
            n(3, 256) as usize,
            n(4, 1000),
            n(5, 4) as usize,
            n(6, 2) as usize,
        ),
        _ => {
            eprintln!(
                "usage: wsq-bench ws|ws-pipe <h1|h2|h3> <secs> <conns> <size> <epoll|uring> <threads>\n       \
                 wsq-bench quic-echo <secs> <conns> <size> <epoll|uring> [threads]\n       \
                 wsq-bench flood <secs> <addrs> <rate> [legit] [threads]"
            );
            std::process::exit(2);
        }
    }
    // Engines' threads may still be winding down; the result is printed.
    std::process::exit(0);
}
