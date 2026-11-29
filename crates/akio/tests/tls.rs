//! TLS end to end: a rustls client talks to `akio` servers, and `akio` dials `akio`.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use akio::{
    Config, Conn, Engine, Error, Handler, Listener, fn_acceptor,
    tls::{self as ftls, Tls, tls_info},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, ServerName},
};

struct Pki {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

fn pki() -> Pki {
    let ck = akio_x509::generate_simple_self_signed(["localhost"]).unwrap();
    Pki {
        cert: CertificateDer::from(ck.0.as_der().to_vec()),
        key: ck.1.to_pkcs8_der(),
    }
}

fn server_cfg(p: &Pki, alpn: &[&[u8]]) -> ftls::ServerConfig {
    ftls::ServerConfig::builder(
        vec![ftls::Certificate::from_der(p.cert.to_vec())],
        ftls::PrivateKey::from_pkcs8_der(p.key.clone()),
    )
    .alpn(alpn)
    .build()
    .unwrap()
}

/// The configuration of a `akio` TLS client trusting `trust`.
fn akio_client_cfg(trust: &CertificateDer<'static>, alpn: &[&[u8]]) -> ftls::ClientConfig {
    let mut roots = ftls::RootCerts::empty();
    roots
        .add(&ftls::Certificate::from_der(trust.to_vec()))
        .unwrap();
    ftls::ClientConfig::builder()
        .roots(roots)
        .alpn(alpn)
        .build()
        .unwrap()
}

fn client_cfg(trust: &CertificateDer<'static>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let mut c = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(c)
}

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn quick() -> Config {
    {
        let mut v = Config::default();
        v.shutdown_timeout = Duration::from_millis(300);
        v
    }
}

fn tls_client(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
) -> StreamOwned<ClientConnection, TcpStream> {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let conn = ClientConnection::new(cfg, ServerName::try_from("localhost").unwrap()).unwrap();
    StreamOwned::new(conn, tcp)
}

fn stop(e: &Engine) {
    e.shutdown();
    e.wait();
}

struct Echo;
impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn echo_engine(p: &Pki, alpn: &[&[u8]]) -> Engine {
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(Tls::server(
                    server_cfg(p, alpn),
                    fn_acceptor(|_c: &Conn<Echo>| Echo),
                )),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e
}

#[test]
fn echo_over_tls_small_and_large() {
    let p = pki();
    let e = echo_engine(&p, &[]);
    let mut c = tls_client(e.local_addrs()[0], client_cfg(&p.cert, &[]));
    c.write_all(b"hello tls").unwrap();
    let mut b = [0u8; 9];
    c.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hello tls");

    // 3 MiB: many records, backpressure, partial writes. Writer and reader run concurrently.
    let data: Vec<u8> = (0..3 << 20).map(|i| (i * 31 % 251) as u8).collect();
    // One stream cannot be split, so interleave: write in chunks, and read back once a fair
    // amount is outstanding, so neither side stalls on full buffers.
    let mut got = Vec::with_capacity(data.len());
    let mut sent = 0;
    let mut buf = vec![0u8; 64 << 10];
    while got.len() < data.len() {
        if sent < data.len() {
            let n = (data.len() - sent).min(32 << 10);
            c.write_all(&data[sent..sent + n]).unwrap();
            sent += n;
        }
        // Read back until at most 64 KiB is outstanding. One `read` returns at most one TLS
        // record, which can be less than was just written, so this must be a loop: otherwise the
        // outstanding amount grows, the client's write blocks on full socket buffers, and the
        // server (reads paused by backpressure) waits for the client to read: a deadlock.
        while sent - got.len() >= 64 << 10 || (sent == data.len() && got.len() < data.len()) {
            let n = c.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
        }
    }
    assert_eq!(got.len(), data.len());
    assert!(got == data, "payload corrupted");
    stop(&e);
}

#[test]
fn alpn_and_sni_are_visible_to_the_handler() {
    struct Who;
    impl Handler for Who {
        fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
            let i = tls_info(c).expect("tls connection");
            let msg = format!(
                "alpn={} sni={} hs={} v={}",
                String::from_utf8_lossy(&i.alpn.clone().unwrap_or_default()),
                i.server_name.unwrap_or_default(),
                i.handshaking,
                i.version.unwrap_or_default()
            );
            let _ = c.send(msg.as_bytes());
        }
    }
    let p = pki();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(Tls::server(
                    server_cfg(&p, &[b"h2", b"http/1.1"]),
                    fn_acceptor(|_c: &Conn<Who>| Who),
                )),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut c = tls_client(e.local_addrs()[0], client_cfg(&p.cert, &[b"h2"]));
    c.write_all(b"?").unwrap();
    let mut b = vec![0u8; 64];
    let n = c.read(&mut b).unwrap();
    let s = String::from_utf8_lossy(&b[..n]).to_string();
    assert_eq!(s, "alpn=h2 sni=localhost hs=false v=TLSv1_3");
    stop(&e);
}

#[test]
fn plaintext_garbage_and_untrusted_servers_are_rejected() {
    let p = pki();
    let e = echo_engine(&p, &[]);
    let addr = e.local_addrs()[0];

    // A plaintext client gets dropped, not echoed.
    let mut raw = TcpStream::connect(addr).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    raw.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = [0u8; 256];
    let mut total = 0;
    loop {
        match raw.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => total += n, // at most a TLS alert record
        }
    }
    assert!(total < 32, "server answered garbage with {total} bytes");

    // A client that does not trust the certificate refuses to talk.
    let other = pki();
    let mut c = tls_client(addr, client_cfg(&other.cert, &[]));
    assert!(c.write_all(b"x").is_err() || c.read(&mut [0u8; 1]).is_err());
    stop(&e);
}

#[test]
fn spawn_blocking_and_ordered_slots_work_over_tls() {
    struct H;
    impl Handler for H {
        fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
            for &b in data {
                let slot = c.reserve_response().unwrap();
                let delay = (10 - u64::from(b)) * 5;
                c.spawn_blocking(
                    move || {
                        thread::sleep(Duration::from_millis(delay));
                        slot.fill(vec![b'a' + b]);
                    },
                    |_, _, ()| {},
                )
                .unwrap();
            }
        }
    }
    let p = pki();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(Tls::server(
                    server_cfg(&p, &[]),
                    fn_acceptor(|_c: &Conn<H>| H),
                )),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut c = tls_client(e.local_addrs()[0], client_cfg(&p.cert, &[]));
    c.write_all(&(0..10).collect::<Vec<u8>>()).unwrap();
    let mut got = vec![0u8; 10];
    c.read_exact(&mut got).unwrap();
    assert_eq!(got, b"abcdefghij");
    stop(&e);
}

#[test]
fn akio_dials_only_over_tls() {
    let p = pki();
    let server = echo_engine(&p, &[]);
    let addr = server.local_addrs()[0];

    struct Client(Arc<Mutex<Vec<u8>>>);
    impl Handler for Client {
        fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
            self.0.lock().unwrap().extend_from_slice(data);
        }
    }
    struct ClientAcceptor(Arc<Mutex<Vec<u8>>>);
    impl akio::Acceptor for ClientAcceptor {
        type Handler = Client;
        fn on_open(&self, c: &Conn<Client>) -> Client {
            // Sent before the handshake finished: must be held back, then delivered.
            c.send(b"ping over tls").unwrap();
            Client(self.0.clone())
        }
    }
    let got = Arc::new(Mutex::new(Vec::new()));
    let client = Engine::builder()
        .config(quick())
        .client_threads(1)
        .build()
        .unwrap();
    client.start().unwrap();
    let acceptor = Tls::client(
        akio_client_cfg(&p.cert, &[]),
        "localhost",
        ClientAcceptor(got.clone()),
    )
    .unwrap();
    client.dial(addr, acceptor, |e| panic!("dial failed: {e}"));
    let t = std::time::Instant::now();
    while got.lock().unwrap().len() < 13 {
        assert!(t.elapsed() < Duration::from_secs(10), "no echo through TLS");
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(&*got.lock().unwrap(), b"ping over tls");
    stop(&client);
    stop(&server);
}

/// akit's A235: a client pinned to the server's certificate by its SHA-256 dials without roots
/// and with a name the certificate does not carry; pinned to another, the handshake fails and
/// nothing it sent reaches the server.
#[test]
fn a_pinned_certificate_replaces_roots_and_name() {
    let p = pki();
    let other = pki();
    let server = echo_engine(&p, &[]);
    let addr = server.local_addrs()[0];

    #[derive(Default)]
    struct Seen {
        data: Vec<u8>,
        closed: Option<String>,
        refused: Option<ftls::RefusedCertificate>,
    }
    struct Client(Arc<Mutex<Seen>>);
    impl Handler for Client {
        fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
            self.0.lock().unwrap().data.extend_from_slice(data);
        }
        fn on_close(&mut self, c: &Conn<Self>, err: Option<Error>) {
            let mut s = self.0.lock().unwrap();
            // A277: the refused chain stays readable once the handshake failed.
            s.refused = ftls::refused_certificate(c.inner());
            s.closed = Some(format!("{err:?}"));
        }
    }
    struct ClientAcceptor(Arc<Mutex<Seen>>);
    impl akio::Acceptor for ClientAcceptor {
        type Handler = Client;
        fn on_open(&self, c: &Conn<Client>) -> Client {
            c.send(b"pinned").unwrap();
            Client(self.0.clone())
        }
    }
    let client = Engine::builder()
        .config(quick())
        .client_threads(1)
        .build()
        .unwrap();
    client.start().unwrap();
    let dial = |pin: &CertificateDer<'static>| {
        let seen = Arc::new(Mutex::new(Seen::default()));
        let cfg = ftls::ClientConfig::builder()
            .pin_sha256(vec![akio_crypto::hash::Sha256::digest(pin)])
            .build()
            .unwrap();
        let acceptor = Tls::client(cfg, "not-the-name.test", ClientAcceptor(seen.clone())).unwrap();
        client.dial(addr, acceptor, |e| panic!("dial failed: {e}"));
        seen
    };
    let wait = |what: &str, f: &dyn Fn() -> bool| {
        let t = std::time::Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(10), "{what}");
            thread::sleep(Duration::from_millis(10));
        }
    };

    let ok = dial(&p.cert);
    wait("no echo through the pinned connection", &|| {
        ok.lock().unwrap().data.len() >= 6
    });
    assert_eq!(ok.lock().unwrap().data, b"pinned");
    assert_eq!(ok.lock().unwrap().refused, None);

    let bad = dial(&other.cert);
    wait("the mismatched pin did not fail the handshake", &|| {
        bad.lock().unwrap().closed.is_some()
    });
    // Nothing came back: what it sent never reached the echo server.
    assert!(bad.lock().unwrap().data.is_empty());
    // A277: the chain the server sent, refused for its pin, is kept for the caller.
    let refused = bad
        .lock()
        .unwrap()
        .refused
        .clone()
        .expect("a refused chain");
    assert_eq!(refused.reason, ftls::Refusal::PinMismatch);
    assert_eq!(refused.chain[0], p.cert.to_vec());
    assert!(!refused.message.is_empty());
    stop(&client);
    stop(&server);
}

#[test]
fn local_close_after_send_ends_with_close_notify() {
    struct Bye;
    impl Handler for Bye {
        fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
            let _ = c.send(b"bye");
            c.close_after_send();
        }
        fn on_close(&mut self, _c: &Conn<Self>, err: Option<Error>) {
            assert!(err.is_none());
        }
    }
    let p = pki();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(Tls::server(
                    server_cfg(&p, &[]),
                    fn_acceptor(|_c: &Conn<Bye>| Bye),
                )),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut c = tls_client(e.local_addrs()[0], client_cfg(&p.cert, &[]));
    c.write_all(b"x").unwrap();
    let mut all = Vec::new();
    // A clean close_notify makes read_to_end succeed; a bare FIN would be an UnexpectedEof error.
    c.read_to_end(&mut all).expect("close_notify before FIN");
    assert_eq!(all, b"bye");
    stop(&e);
}

/// One `send` bigger than rustls's 64 KiB pending-record limit used to fail with WriteZero.
#[test]
fn a_single_large_send_over_tls() {
    struct Big;
    impl Handler for Big {
        fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
            let data: Vec<u8> = (0..700_000).map(|i| (i % 251) as u8).collect();
            assert!(c.send(&data).is_ok());
            c.close_after_send();
        }
    }
    let p = pki();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(Tls::server(
                    server_cfg(&p, &[]),
                    fn_acceptor(|_c: &Conn<Big>| Big),
                )),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut c = tls_client(e.local_addrs()[0], client_cfg(&p.cert, &[]));
    c.write_all(b"go").unwrap();
    let mut all = Vec::new();
    c.read_to_end(&mut all).unwrap();
    assert_eq!(all.len(), 700_000);
    assert!(all.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
    stop(&e);
}

#[test]
fn failed_handshakes_are_counted_and_tls_shows_in_the_connection_table() {
    let p = pki();
    let e = echo_engine(&p, &[]);
    let addr = e.local_addrs()[0];
    // A good client: its row says "tls".
    let mut good = tls_client(addr, client_cfg(&p.cert, &[]));
    good.write_all(b"ok").unwrap();
    let mut b = [0u8; 2];
    good.read_exact(&mut b).unwrap();
    let rows = e.connections(Duration::from_secs(5));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].transport, Some("tls"));
    // Plain HTTP to a TLS port: the handshake fails.
    let mut bad = TcpStream::connect(addr).unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    bad.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut sink = Vec::new();
    let _ = bad.read_to_end(&mut sink); // the alert, then EOF
    let m = e.metrics();
    assert_eq!(m.total.handshake_failures, 1);
    assert_eq!(m.total.transport_errors, 0);
    drop(good);
    stop(&e);
}

/// ADR-015: `Tls::stats` counts completed handshakes and exports them as a collector.
#[test]
fn tls_stats_count_completed_handshakes() {
    let p = pki();
    let tls = Tls::server(server_cfg(&p, &[]), fn_acceptor(|_c: &Conn<Echo>| Echo));
    let stats = tls.stats();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(tls),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e.telemetry()
        .register_collector(Arc::new(stats.clone()), &[]);
    let addr = e.local_addrs()[0];
    let cfg = client_cfg(&p.cert, &[]);
    for _ in 0..2 {
        let mut c = tls_client(addr, cfg.clone());
        c.write_all(b"hi").unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).unwrap();
    }
    // A failed handshake is the engine's counter, not this one.
    let mut bad = TcpStream::connect(addr).unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    bad.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut sink = Vec::new();
    let _ = bad.read_to_end(&mut sink);

    let n = stats.counts();
    assert_eq!(n.tls13, 2, "{n:?}");
    assert_eq!(n.tls12, 0);
    assert!(n.resumed <= 1);
    let text = e.telemetry().render_prometheus();
    assert!(
        text.contains("akio_tls_handshakes_total{side=\"server\",version=\"1.3\"} 2\n"),
        "{text}"
    );
    assert!(text.contains(&format!(
        "akio_tls_resumed_total{{side=\"server\"}} {}\n",
        n.resumed
    )));
    assert_eq!(e.metrics().total.handshake_failures, 1);
    stop(&e);
}

/// ADR-098: a certificate resolver answering from another thread. The rustls clients trust
/// only the resolver's certificate, not the configuration's default one.
struct LaterResolver {
    key: ftls::CertifiedKey,
    delay: Duration,
    /// Keep the answers instead (the test answers them).
    hold: bool,
    held: Mutex<Vec<ftls::CertDone>>,
}

impl ftls::CertResolver for LaterResolver {
    fn resolve(&self, hello: &ftls::ClientHelloInfo<'_>, done: ftls::CertDone) {
        assert_eq!(hello.server_name(), Some("localhost"));
        if self.hold {
            self.held.lock().unwrap().push(done);
            return;
        }
        let (key, delay) = (self.key.clone(), self.delay);
        thread::spawn(move || {
            thread::sleep(delay);
            done.complete(key);
        });
    }
}

fn rustls_client(trust: &CertificateDer<'static>, tls12: bool) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12 {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let c = ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(c)
}

fn resolver_engine(r: Arc<LaterResolver>, max_pending: usize) -> Engine {
    let default = pki();
    let cfg = ftls::ServerConfig::builder(
        vec![ftls::Certificate::from_der(default.cert.to_vec())],
        ftls::PrivateKey::from_pkcs8_der(default.key.clone()),
    )
    .cert_resolver(r)
    .max_pending_cert_resolutions(max_pending)
    .build()
    .unwrap();
    let e = Engine::builder()
        .config(quick())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(Tls::server(cfg, fn_acceptor(|_c: &Conn<Echo>| Echo))),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e
}

#[test]
fn cert_resolver_answers_from_another_thread() {
    let p = pki();
    let key = ftls::CertifiedKey::new(
        vec![ftls::Certificate::from_der(p.cert.to_vec())],
        ftls::PrivateKey::from_pkcs8_der(p.key.clone()),
    )
    .unwrap();
    let r = Arc::new(LaterResolver {
        key,
        delay: Duration::from_millis(20),
        hold: false,
        held: Mutex::new(Vec::new()),
    });
    let e = resolver_engine(r, 64);
    let addr = e.local_addrs()[0];
    // Several handshakes waiting at once, both versions, on the engine's I/O threads.
    let clients: Vec<_> = (0..8)
        .map(|i| {
            let cfg = rustls_client(&p.cert, i % 2 == 1);
            thread::spawn(move || {
                let mut c = tls_client(addr, cfg);
                c.write_all(b"resolved").unwrap();
                let mut b = [0u8; 8];
                c.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"resolved");
                c.conn.protocol_version()
            })
        })
        .collect();
    let mut versions: Vec<_> = clients
        .into_iter()
        .map(|t| format!("{:?}", t.join().unwrap()))
        .collect();
    versions.sort();
    versions.dedup();
    assert_eq!(versions.len(), 2, "{versions:?}");
    assert_eq!(e.metrics().total.handshake_failures, 0);
    stop(&e);
}

#[test]
fn cert_resolver_connection_closed_while_waiting() {
    let p = pki();
    let key = ftls::CertifiedKey::new(
        vec![ftls::Certificate::from_der(p.cert.to_vec())],
        ftls::PrivateKey::from_pkcs8_der(p.key.clone()),
    )
    .unwrap();
    let r = Arc::new(LaterResolver {
        key: key.clone(),
        delay: Duration::ZERO,
        hold: true,
        held: Mutex::new(Vec::new()),
    });
    // One handshake may wait at a time.
    let e = resolver_engine(r.clone(), 1);
    let addr = e.local_addrs()[0];
    let wait_held = |n: usize| {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while r.held.lock().unwrap().len() < n {
            assert!(
                std::time::Instant::now() < until,
                "the resolver was not asked"
            );
            thread::sleep(Duration::from_millis(2));
        }
    };
    // The client sends its ClientHello and goes away while the resolver has not answered.
    {
        let mut c = ClientConnection::new(
            rustls_client(&p.cert, false),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut hello = Vec::new();
        c.write_tls(&mut hello).unwrap();
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.write_all(&hello).unwrap();
        wait_held(1);
    }
    wait_held(1);
    // The engine drops the connection: its answer is abandoned, and the waiting slot freed.
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while !r.held.lock().unwrap()[0].is_abandoned() {
        assert!(std::time::Instant::now() < until, "not abandoned");
        thread::sleep(Duration::from_millis(2));
    }
    let late = r.held.lock().unwrap().remove(0);
    late.complete(key.clone());
    // The next handshake waits in the freed place and completes when answered.
    let cfg = rustls_client(&p.cert, true);
    let t = thread::spawn(move || {
        let mut c = tls_client(addr, cfg);
        c.write_all(b"after").unwrap();
        let mut b = [0u8; 5];
        c.read_exact(&mut b).unwrap();
        b
    });
    wait_held(1);
    let d = r.held.lock().unwrap().remove(0);
    thread::spawn(move || d.complete(key)).join().unwrap();
    assert_eq!(&t.join().unwrap(), b"after");
    stop(&e);
}
