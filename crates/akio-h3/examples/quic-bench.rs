//! QUIC and HTTP/3 loopback benchmarks (public API only, so the same program measures any
//! version of the stack):
//!
//! ```text
//! quic-bench handshakes SECS PAR   full handshakes per second, PAR dials in flight
//! quic-bench bulk MB               one stream of MB megabytes to a discarding server
//! quic-bench h3 SECS CONC          HTTP/3 GET requests per second, CONC in flight on one connection
//! quic-bench resume N               N sequential resumed connections, each one request: time from
//!                                   dial to answer, with 1-RTT and with 0-RTT
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use akio::{Engine, Listener};
use akio_h3::H3Client;
use akio_http::{Context, Router};
use akio_quic::{Connection, ConnectionError, QuicHandler, QuicServer, StreamId};

/// The stream payload type of the measured version.
type B = akio_quic::Bytes;

fn certs() -> (Vec<akio::tls::Certificate>, akio::tls::PrivateKey) {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).expect("cert");
    (
        vec![akio::tls::Certificate::from_der(ck.0.as_der().to_vec())],
        akio::tls::PrivateKey::from_pkcs8_der(ck.1.to_pkcs8_der()),
    )
}

/// Counts what arrives; answers "ok" when a stream ends.
struct Sink {
    got: HashMap<StreamId, u64>,
}
impl QuicHandler for Sink {
    fn on_stream_data(&mut self, c: &Connection, id: StreamId, data: B, fin: bool) {
        *self.got.entry(id).or_default() += data.len() as u64;
        if fin {
            self.got.remove(&id);
            let _ = c.send(id, b"ok".to_vec());
            let _ = c.finish(id);
        }
    }
}

fn quic_server(threads: usize) -> (Engine, SocketAddr) {
    let (certs, key) = certs();
    let cfg = akio_quic::server_config(certs, key, &[b"bench"]).expect("config");
    let server = QuicServer::new(cfg, |_c: &Connection| Sink {
        got: HashMap::new(),
    });
    let e = Engine::builder()
        .listen(
            Listener::udp("127.0.0.1:0".parse().expect("addr"))
                .threads(threads)
                .serve(server),
        )
        .build()
        .expect("engine");
    e.start().expect("start");
    let addr = e.local_addrs()[0];
    (e, addr)
}

fn client_engine(threads: usize) -> Engine {
    let e = Engine::builder()
        .udp_client_threads(threads)
        .build()
        .expect("engine");
    e.start().expect("start");
    e
}

/// One handshake: once connected, a one-byte request and the server's answer, then the close.
/// The answer comes after the server confirmed the handshake, so the connection ends as an
/// established one; a client that closed inside `on_connected` would end it while the server
/// still counted it as a handshake (draining for three PTOs at the initial RTT, about 3 s), and
/// the run would measure how fast the server's tables fill rather than handshakes.
struct Hs(mpsc::Sender<bool>);
impl QuicHandler for Hs {
    fn on_connected(&mut self, c: &Connection) {
        match c.open_bi() {
            Some(id) => {
                let _ = c.send(id, b"h".to_vec());
                let _ = c.finish(id);
            }
            None => {
                let _ = self.0.send(false);
                c.close(0, b"");
            }
        }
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

fn handshakes(secs: u64, par: usize) {
    let (_s, addr) = quic_server(2);
    let e = Arc::new(client_engine(2));
    let cfg = akio_quic::client_config_insecure(&[b"bench"]).expect("config");
    let done = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + Duration::from_secs(secs);
    let mut ts = Vec::new();
    for _ in 0..par {
        let (e, cfg, done, failed) = (e.clone(), cfg.clone(), done.clone(), failed.clone());
        ts.push(std::thread::spawn(move || {
            while Instant::now() < end {
                let (tx, rx) = mpsc::channel();
                let _c = akio_quic::dial(&e, addr, "localhost", cfg.clone(), Hs(tx)).expect("dial");
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(true) => done.fetch_add(1, Ordering::Relaxed),
                    _ => failed.fetch_add(1, Ordering::Relaxed),
                };
            }
        }));
    }
    let start = Instant::now();
    for t in ts {
        let _ = t.join();
    }
    let el = start.elapsed().as_secs_f64();
    let n = done.load(Ordering::Relaxed);
    println!(
        "handshakes: {n} in {el:.1}s = {:.0}/s ({} failed, {par} in flight)",
        n as f64 / el,
        failed.load(Ordering::Relaxed)
    );
}

struct Up(mpsc::Sender<()>);
impl QuicHandler for Up {
    fn on_connected(&mut self, _c: &Connection) {
        let _ = self.0.send(());
    }
    fn on_stream_data(&mut self, _c: &Connection, _id: StreamId, _d: B, fin: bool) {
        if fin {
            let _ = self.0.send(());
        }
    }
}

fn bulk(mb: usize) {
    let (_s, addr) = quic_server(1);
    let e = client_engine(1);
    let cfg = akio_quic::client_config_insecure(&[b"bench"]).expect("config");
    let (tx, rx) = mpsc::channel();
    let c = akio_quic::dial(&e, addr, "localhost", cfg, Up(tx)).expect("dial");
    rx.recv_timeout(Duration::from_secs(5)).expect("handshake");
    let chunk = B::from(vec![0x5au8; 1 << 20]);
    let start = Instant::now();
    let id = c.open_bi().expect("stream");
    for _ in 0..mb {
        // Keep a bounded amount queued, as a real producer would.
        while c.queued_bytes(id) > 8 << 20 {
            std::thread::sleep(Duration::from_micros(200));
        }
        // A send buffer that is full refuses the write (`Overloaded`, in versions that bound
        // it): try again shortly.
        while c.send(id, chunk.clone()).is_err() {
            assert!(!c.is_closed(), "connection closed");
            std::thread::sleep(Duration::from_micros(100));
        }
    }
    c.finish(id).expect("finish");
    rx.recv_timeout(Duration::from_secs(600)).expect("ack");
    let el = start.elapsed().as_secs_f64();
    let st = c.stats();
    println!(
        "bulk: {mb} MB in {el:.2}s = {:.0} Mbit/s (rtt {:?}, cwnd {}, lost {} of {} packets, {} datagrams in {} sends)",
        (mb * 8) as f64 / el,
        st.rtt,
        st.cwnd,
        st.lost_packets,
        st.sent_packets,
        st.udp_tx.datagrams,
        st.udp_tx.ios
    );
}

/// `QB_H3_QPACK=N` (versions with a QPACK dynamic table): both encoders use an N-byte table;
/// `QB_H3_DTABLE=N`: both decoders allow an N-byte table (4096 by default).
/// `QB_H3_ON_GONE=1`: register a no-op `Context::on_gone` callback on every request (ADR-108 A/B).
fn h3(secs: u64, conc: usize) {
    let (certs, key) = certs();
    let on_gone = std::env::var("QB_H3_ON_GONE").as_deref() == Ok("1");
    let app = Router::new().get("/", move |ctx: &mut Context| {
        if on_gone {
            ctx.on_gone(|| {});
        }
        ctx.text(200, "hello h3");
    });
    let quic = akio_h3::server_config(certs, key).expect("config");
    let mut h3cfg = akio_h3::H3Config::default();
    if let Some(n) = std::env::var("QB_H3_QPACK")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        h3cfg.qpack_encoder_capacity = n;
    }
    if let Some(n) = std::env::var("QB_H3_DTABLE")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        h3cfg.qpack_max_table_capacity = n;
    }
    let s = Engine::builder()
        .listen(
            Listener::udp("127.0.0.1:0".parse().expect("addr")).serve(akio_h3::serve_with(
                quic,
                h3cfg.clone(),
                app,
            )),
        )
        .build()
        .expect("engine");
    s.start().expect("start");
    let addr = s.local_addrs()[0];
    let e = client_engine(1);
    let cfg = akio_quic::client_config_insecure(&[b"h3"]).expect("config");
    let mut opts = akio_h3::H3ClientOptions::default();
    opts.qpack_encoder_capacity = h3cfg.qpack_encoder_capacity;
    opts.qpack_max_table_capacity = h3cfg.qpack_max_table_capacity;
    let c = Arc::new(H3Client::dial_with(&e, addr, "localhost", cfg, opts).expect("dial"));
    c.get("/", Duration::from_secs(5)).expect("first request");
    let done = Arc::new(AtomicUsize::new(0));
    let errors = Arc::new(AtomicUsize::new(0));
    let end = Instant::now() + Duration::from_secs(secs);
    let (tx, rx) = mpsc::channel::<()>();
    let tx = Arc::new(Mutex::new(tx));
    fn fire(
        c: Arc<H3Client>,
        done: Arc<AtomicUsize>,
        errors: Arc<AtomicUsize>,
        end: Instant,
        tx: Arc<Mutex<mpsc::Sender<()>>>,
    ) {
        let c2 = c.clone();
        c.request(
            akio_http::message::Method::Get,
            "/",
            &akio_http::message::Headers::new(),
            Vec::new(),
            move |r| {
                match r {
                    Ok(resp) if resp.status == 200 => done.fetch_add(1, Ordering::Relaxed),
                    _ => errors.fetch_add(1, Ordering::Relaxed),
                };
                if Instant::now() < end {
                    fire(c2, done, errors, end, tx);
                } else {
                    let _ = tx.lock().map(|t| t.send(()));
                }
            },
        );
    }
    let start = Instant::now();
    for _ in 0..conc {
        fire(c.clone(), done.clone(), errors.clone(), end, tx.clone());
    }
    for _ in 0..conc {
        let _ = rx.recv_timeout(Duration::from_secs(secs + 30));
    }
    let el = start.elapsed().as_secs_f64();
    let n = done.load(Ordering::Relaxed);
    let st = c.connection().stats();
    println!(
        "h3: {n} requests in {el:.1}s = {:.0} req/s ({} errors, {conc} in flight; per request {:.2} datagrams out, {:.2} in)",
        n as f64 / el,
        errors.load(Ordering::Relaxed),
        st.udp_tx.datagrams as f64 / n.max(1) as f64,
        st.udp_rx.datagrams as f64 / n.max(1) as f64
    );
}

/// One request per connection: tells when the handshake completes and when the answer is in.
struct Once(mpsc::Sender<bool>);
impl QuicHandler for Once {
    fn on_connected(&mut self, _c: &Connection) {
        let _ = self.0.send(false);
    }
    fn on_stream_data(&mut self, _c: &Connection, _id: StreamId, _d: B, fin: bool) {
        if fin {
            let _ = self.0.send(true);
        }
    }
}

fn resume(n: usize) {
    let (certs, key) = certs();
    let cfg = akio_quic::server_config(certs, key, &[b"bench"])
        .expect("config")
        .zero_rtt(true);
    let server = QuicServer::new(cfg, |_c: &Connection| Sink {
        got: HashMap::new(),
    });
    let s = Engine::builder()
        .listen(Listener::udp("127.0.0.1:0".parse().expect("addr")).serve(server))
        .build()
        .expect("engine");
    s.start().expect("start");
    let addr = s.local_addrs()[0];
    let e = client_engine(1);
    for zero in [false, true] {
        let cfg = akio_quic::client_config_insecure(&[b"bench"])
            .expect("config")
            .zero_rtt(zero);
        let mut times = Vec::with_capacity(n);
        let mut early = 0;
        for i in 0..=n {
            let (tx, rx) = mpsc::channel();
            let start = Instant::now();
            let c = akio_quic::dial(&e, addr, "localhost", cfg.clone(), Once(tx)).expect("dial");
            let id = match c.open_bi() {
                Some(id) => id,
                None => {
                    // No 0-RTT: the stream waits for the handshake.
                    rx.recv_timeout(Duration::from_secs(5)).expect("handshake");
                    c.open_bi().expect("stream")
                }
            };
            c.send(id, b"GET".to_vec()).expect("send");
            c.finish(id).expect("finish");
            while !rx.recv_timeout(Duration::from_secs(5)).expect("answer") {}
            // The first connection only fetches tickets.
            if i > 0 {
                times.push(start.elapsed());
                early += usize::from(c.early_data() == akio::tls::EarlyData::Accepted);
            }
            std::thread::sleep(Duration::from_millis(2));
            c.close(0, b"");
        }
        times.sort();
        let mean = times.iter().sum::<Duration>() / n.max(1) as u32;
        println!(
            "resume {}: {n} connections, dial to answer mean {mean:?}, median {:?}, p90 {:?} ({early} with 0-RTT accepted)",
            if zero { "0-RTT" } else { "1-RTT" },
            times[n / 2],
            times[n * 9 / 10],
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    match a.get(1).map(String::as_str) {
        Some("handshakes") => handshakes(arg(2, 5), arg(3, 8) as usize),
        Some("bulk") => bulk(arg(2, 1024) as usize),
        Some("h3") => h3(arg(2, 5), arg(3, 64) as usize),
        Some("resume") => resume(arg(2, 1000).max(1) as usize),
        _ => {
            println!("usage: quic-bench handshakes SECS PAR | bulk MB | h3 SECS CONC | resume N");
            std::process::exit(2);
        }
    }
}
