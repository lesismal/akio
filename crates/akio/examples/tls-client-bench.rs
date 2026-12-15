//! A TLS client's handshake and record throughput over loopback TCP: `Tls` (the handshake and
//! the records on an akio engine's I/O thread, non-blocking) against `BlockingTls` (the same
//! protocol on the caller's blocking `TcpStream`, on the caller's thread), M15-T31 (ADR-201,
//! akit A328). Both connect to the same echo server in this process: an akio engine listener
//! serving `Tls::server`.
//!
//! ```text
//! tls-client-bench [async|blocking] [handshakes|records|all]
//! ```
//!
//! `handshakes`: 1,000 full TLS 1.3 handshakes one after another (X25519, an ECDSA P-256
//! certificate, no tickets), each followed by one byte echoed back and a close; prints
//! `handshakes/s`. `records`: 512 MiB of plaintext echoed back in writes of 1 KiB, 16 KiB and
//! 64 KiB, 8 writes in flight, each echoed as it arrives; prints `records <bytes> <MB/s>`. The
//! client's phase is timed from its first write (or, on the async path, from the first echo) to
//! the last echo; the server's work is in the time too.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use akio::tls::{BlockingTls, Certificate, ClientConfig, PrivateKey, RootCerts, ServerConfig, Tls};
use akio::{Acceptor, Conn, Engine, Handler, Listener, fn_acceptor};

const TOTAL: usize = 512 << 20;
const WINDOW: usize = 8;
const SIZES: [usize; 3] = [1 << 10, 16 << 10, 64 << 10];
const HANDSHAKES: usize = 1000;

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

/// The async handshake client: one byte is sent at open (held until the handshake completes),
/// its echo completes the handshake, then the connection closes.
struct HandshakeHello(mpsc::Sender<()>);

struct HandshakeEcho(mpsc::Sender<()>);

impl Handler for HandshakeEcho {
    fn on_data(&mut self, c: &Conn<Self>, _data: &[u8]) {
        let _ = self.0.send(());
        c.close();
    }
}

impl Acceptor for HandshakeHello {
    type Handler = HandshakeEcho;
    fn on_open(&self, c: &Conn<HandshakeEcho>) -> HandshakeEcho {
        let _ = c.send(b"x");
        HandshakeEcho(self.0.clone())
    }
}

/// The async records client: sends `TOTAL` bytes in writes of `size`, 8 writes in flight, and
/// counts the plaintext echoed back.
struct RecordsHello {
    chunk: Arc<Vec<u8>>,
    size: usize,
    tx: mpsc::Sender<Duration>,
}

struct Records {
    chunk: Arc<Vec<u8>>,
    size: usize,
    sent: usize,
    got: usize,
    tx: mpsc::Sender<Duration>,
    start: Option<Instant>,
}

impl Records {
    fn fill(&mut self, c: &Conn<Self>) {
        while self.sent < TOTAL && self.sent - self.got < WINDOW * self.size {
            let n = self.size.min(TOTAL - self.sent);
            if c.send(&self.chunk[..n]).is_err() {
                break;
            }
            self.sent += n;
        }
    }
}

impl Handler for Records {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if self.start.is_none() {
            self.start = Some(Instant::now());
        }
        self.got += data.len();
        if self.got >= TOTAL {
            let el = self.start.map_or(Duration::ZERO, |s| s.elapsed());
            let _ = self.tx.send(el);
            c.close();
            return;
        }
        self.fill(c);
    }
}

impl Acceptor for RecordsHello {
    type Handler = Records;
    fn on_open(&self, c: &Conn<Records>) -> Records {
        let mut r = Records {
            chunk: self.chunk.clone(),
            size: self.size,
            sent: 0,
            got: 0,
            tx: self.tx.clone(),
            start: None,
        };
        r.fill(c);
        r
    }
}

fn configs() -> (ClientConfig, ServerConfig, Vec<u8>) {
    let (cert, key) = akio_x509::generate_simple_self_signed(["localhost"]).expect("certificate");
    let cert = Certificate::from_der(cert.as_der().to_vec());
    let key = PrivateKey::from_pkcs8_der(key.to_pkcs8_der());
    let mut roots = RootCerts::empty();
    roots.add(&cert).expect("root");
    let client = ClientConfig::builder()
        .roots(roots)
        .build()
        .expect("client cfg");
    let server = ServerConfig::builder(vec![cert], key)
        .build()
        .expect("server cfg");
    (client, server, vec![0x5au8; 64 << 10])
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("all");
    let what = args.get(1).map(String::as_str).unwrap_or("all");
    let (client_cfg, server_cfg, payload) = configs();
    let payload = Arc::new(payload);

    let engine = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                    .threads(1)
                    .serve(Tls::server(server_cfg, fn_acceptor(|_c: &Conn<Echo>| Echo))),
            )
            .client_threads(1)
            .build()
            .expect("engine"),
    );
    engine.start().expect("start");
    let addr = engine.local_addrs()[0];

    if mode == "async" || mode == "all" {
        if what == "handshakes" || what == "all" {
            async_handshakes(&engine, &client_cfg, addr);
        }
        if what == "records" || what == "all" {
            async_records(&engine, &client_cfg, addr, &payload);
        }
    }
    if mode == "blocking" || mode == "all" {
        if what == "handshakes" || what == "all" {
            blocking_handshakes(&client_cfg, addr);
        }
        if what == "records" || what == "all" {
            blocking_records(&client_cfg, addr, &payload);
        }
    }
    engine.shutdown();
    let _ = engine.wait();
}

fn async_handshakes(engine: &Engine, cfg: &ClientConfig, addr: std::net::SocketAddr) {
    let (tx, rx) = mpsc::channel();
    let start = Instant::now();
    for _ in 0..HANDSHAKES {
        let acc = match Tls::client(cfg.clone(), "localhost", HandshakeHello(tx.clone())) {
            Ok(a) => a,
            Err(e) => panic!("Tls::client: {e}"),
        };
        engine.dial(addr, acc, |e| panic!("dial: {e}"));
        rx.recv_timeout(Duration::from_secs(5)).expect("handshake");
    }
    let el = start.elapsed().as_secs_f64();
    println!(
        "handshakes {} {:.1} /s ({} in {:.3} s)",
        "async",
        HANDSHAKES as f64 / el,
        HANDSHAKES,
        el
    );
}

fn async_records(
    engine: &Engine,
    cfg: &ClientConfig,
    addr: std::net::SocketAddr,
    payload: &Arc<Vec<u8>>,
) {
    for size in SIZES {
        let (tx, rx) = mpsc::channel();
        let acc = match Tls::client(
            cfg.clone(),
            "localhost",
            RecordsHello {
                chunk: payload.clone(),
                size,
                tx,
            },
        ) {
            Ok(a) => a,
            Err(e) => panic!("Tls::client: {e}"),
        };
        engine.dial(addr, acc, |e| panic!("dial: {e}"));
        let el = rx.recv_timeout(Duration::from_secs(120)).expect("records");
        let mbps = TOTAL as f64 / el.as_secs_f64() / 1e6;
        println!("records async {size} {mbps:.1} MB/s");
    }
}

fn blocking_handshakes(cfg: &ClientConfig, addr: std::net::SocketAddr) {
    let start = Instant::now();
    for _ in 0..HANDSHAKES {
        let tcp = TcpStream::connect(addr).expect("connect");
        let mut t = BlockingTls::client(cfg, "localhost", tcp).expect("client");
        t.handshake().expect("handshake");
        t.write_all(b"x").expect("write");
        let mut b = [0u8; 1];
        t.read_exact(&mut b).expect("read");
        t.close().expect("close");
    }
    let el = start.elapsed().as_secs_f64();
    println!(
        "handshakes {} {:.1} /s ({} in {:.3} s)",
        "blocking",
        HANDSHAKES as f64 / el,
        HANDSHAKES,
        el
    );
}

fn blocking_records(cfg: &ClientConfig, addr: std::net::SocketAddr, payload: &Arc<Vec<u8>>) {
    for size in SIZES {
        let tcp = TcpStream::connect(addr).expect("connect");
        let mut t = BlockingTls::client(cfg, "localhost", tcp).expect("client");
        t.handshake().expect("handshake");
        let start = Instant::now();
        let (mut sent, mut got) = (0usize, 0usize);
        let mut rbuf = vec![0u8; 256 << 10];
        while got < TOTAL {
            while sent < TOTAL && sent - got < WINDOW * size {
                let n = size.min(TOTAL - sent);
                t.write_all(&payload[..n]).expect("write");
                sent += n;
            }
            let n = t.read(&mut rbuf).expect("read");
            if n == 0 {
                break;
            }
            got += n;
        }
        let el = start.elapsed().as_secs_f64();
        let mbps = got as f64 / el / 1e6;
        println!("records blocking {size} {mbps:.1} MB/s");
        t.close().expect("close");
    }
}
