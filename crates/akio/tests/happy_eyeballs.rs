//! Happy Eyeballs v2 (RFC 8305, ADR-059): racing addresses on the engine, with an IPv6
//! "black hole" (a listener whose accept queue is full drops SYNs: the connect hangs).
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use akio::{Conn, Engine, Handler, dns::HappyEyeballs, fn_acceptor};

struct Nop;
impl Handler for Nop {
    fn on_data(&mut self, _c: &Conn<Self>, _d: &[u8]) {}
}

fn engine() -> Arc<Engine> {
    let e = Arc::new(Engine::builder().client_threads(1).build().unwrap());
    e.start().unwrap();
    e
}

/// A listening socket nobody accepts from, with its queue full, so that further connects
/// hang. `None` when the system answers them anyway (or `addr` is not available).
fn black_hole(addr: &str) -> Option<(TcpListener, Vec<TcpStream>, SocketAddr)> {
    let l = akio_sys::listen(addr.parse().ok()?, false, 1).ok()?;
    let at = l.local_addr().ok()?;
    let mut held = Vec::new();
    for _ in 0..16 {
        if let Ok(s) = akio_sys::connect_nonblocking(at) {
            held.push(s);
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    match TcpStream::connect_timeout(&at, Duration::from_millis(400)) {
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => Some((l, held, at)),
        _ => None,
    }
}

type Seen = mpsc::Receiver<Result<SocketAddr, std::io::Error>>;

fn race(engine: &Arc<Engine>, he: HappyEyeballs, addrs: Vec<SocketAddr>) -> (Seen, Instant) {
    let (tx, rx) = mpsc::channel();
    let tx = Arc::new(Mutex::new(tx));
    let t2 = tx.clone();
    let start = Instant::now();
    he.dial(
        engine,
        addrs,
        fn_acceptor(move |c: &Conn<Nop>| {
            let _ = tx.lock().unwrap().send(Ok(c.peer_addr()));
            c.close();
            Nop
        }),
        move |e| {
            let _ = t2.lock().unwrap().send(Err(e));
        },
    );
    (rx, start)
}

/// A real black hole where the system makes one (Linux), else the racer's simulated one
/// (macOS answers a full accept queue).
fn ipv6_black_hole() -> (Option<(TcpListener, Vec<TcpStream>)>, SocketAddr) {
    if let Some((l, held, at)) = black_hole("[::1]:0") {
        return (Some((l, held)), at);
    }
    let at: SocketAddr = "[::1]:9".parse().unwrap();
    akio::dns::black_hole(at);
    (None, at)
}

#[test]
fn falls_back_from_an_ipv6_black_hole() {
    let (real, hole) = ipv6_black_hole();
    eprintln!("black hole at {hole} (real: {})", real.is_some());
    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_addr = good.local_addr().unwrap();
    let e = engine();
    let (rx, start) = race(&e, HappyEyeballs::default(), vec![hole, good_addr]);
    let got = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    let took = start.elapsed();
    assert_eq!(got, good_addr);
    assert!(
        took >= Duration::from_millis(200) && took < Duration::from_millis(1500),
        "IPv4 went after the attempt delay: {took:?}"
    );
    // Only the winner reached the server.
    let (_s, from) = good.accept().unwrap();
    assert!(from.is_ipv4());
    // A shorter delay goes sooner.
    let mut he = HappyEyeballs::default();
    he.attempt_delay = Duration::from_millis(50);
    let (rx, start) = race(&e, he, vec![hole, good_addr]);
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(),
        good_addr
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "{:?}",
        start.elapsed()
    );
    // Every address a black hole: each attempt times out, then the error.
    let mut he = HappyEyeballs::default();
    he.attempt_delay = Duration::from_millis(20);
    he.connect_timeout = Duration::from_millis(300);
    let (rx, start) = race(&e, he, vec![hole, hole]);
    let err = rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(300));
}

#[test]
fn a_refused_address_moves_on_at_once() {
    // A port nobody listens on (held: the local end of a connection, on ::1 where there is one).
    let closed = refusing_addr_on(Ipv6Addr::LOCALHOST.into()).unwrap_or_else(refusing_addr);
    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_addr = good.local_addr().unwrap();
    let e = engine();
    let (rx, start) = race(&e, HappyEyeballs::default(), vec![closed, good_addr]);
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap(),
        good_addr
    );
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "no attempt delay after a refusal: {:?}",
        start.elapsed()
    );
    // All refused: the last error.
    let (rx, _) = race(&e, HappyEyeballs::default(), vec![closed, closed]);
    let err = rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
    // None at all.
    let (rx, _) = race(&e, HappyEyeballs::default(), Vec::new());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn many_races_at_once() {
    // The races are spread over several listeners, each taking fewer connections than an
    // accept queue holds (macOS caps it at `kern.ipc.somaxconn`, 128): with all of them on one,
    // a burst could overflow its queue while the accepting thread is slow (a loaded host), and
    // BSD resets a connection it completed but cannot queue, which fails that race correctly.
    const LISTENERS: usize = 4;
    let goods: Vec<SocketAddr> = (0..LISTENERS)
        .map(|_| {
            let good = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = good.local_addr().unwrap();
            std::thread::spawn(move || {
                for s in good.incoming() {
                    drop(s);
                }
            });
            at
        })
        .collect();
    let closed = refusing_addr();
    let e = engine();
    // More than the racer takes at once: the rest are dialed in turn by the engine.
    let n = akio::dns::MAX_RACES + 64;
    assert!(n / LISTENERS < 128);
    let rxs: Vec<_> = (0..n)
        .map(|i| {
            let good = goods[i % LISTENERS];
            (
                race(&e, HappyEyeballs::default(), vec![closed, good]).0,
                good,
            )
        })
        .collect();
    for (rx, good) in rxs {
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap(),
            good
        );
    }
}

#[test]
fn connect_resolves_then_races() {
    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = good.local_addr().unwrap().port();
    let e = engine();
    let (tx, rx) = mpsc::channel();
    let tx = Arc::new(Mutex::new(tx));
    let t2 = tx.clone();
    HappyEyeballs::default().connect(
        &e,
        "localhost",
        port,
        fn_acceptor(move |c: &Conn<Nop>| {
            let _ = tx.lock().unwrap().send(Ok(c.peer_addr()));
            Nop
        }),
        move |err| {
            let _ = t2.lock().unwrap().send(Err(err));
        },
    );
    let got = rx.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
    assert_eq!(got, SocketAddr::new([127, 0, 0, 1].into(), port));
}

/// A lone address is dialed within `connect_timeout` too (ADR-154, akit A12/A79), not the
/// engine's `Config::connect_timeout`: here 300 ms against the engine's 30 s, on the backend
/// under test.
#[test]
fn a_lone_address_gets_the_connect_timeout() {
    let Some(hole) = common::black_hole() else {
        return;
    };
    let mut cfg = akio::Config::default();
    cfg.connect_timeout = Some(Duration::from_secs(30));
    cfg.shutdown_timeout = Duration::from_millis(300);
    let e = Arc::new(
        Engine::builder()
            .config(cfg)
            .listen(
                akio::Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .backend(common::backend())
                    .threads(1)
                    .serve(fn_acceptor(|_c: &Conn<Nop>| Nop)),
            )
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let mut he = HappyEyeballs::default();
    he.connect_timeout = Duration::from_millis(300);
    let (rx, start) = race(&e, he, vec![hole.addr]);
    let err = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("no outcome")
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(290) && took < Duration::from_secs(5),
        "{took:?}"
    );
    e.shutdown();
    e.wait();
}

/// A loopback address that refuses connections: port 1, which nothing on these hosts listens
/// on, which binding port 0 never hands out (it is below every ephemeral range) and which no
/// dial takes as its own. (A listener's port, bound and dropped, is free again, and under load
/// another test's socket took one; the local end of a held connection is no better: a dial to
/// it can take that very port as its own and connect to itself.)
fn refusing_addr() -> SocketAddr {
    refusing_addr_on(Ipv4Addr::LOCALHOST.into()).expect("127.0.0.1:1 refuses connections")
}

/// [`refusing_addr`] on `ip`, if the host has that address.
fn refusing_addr_on(ip: IpAddr) -> Option<SocketAddr> {
    let a = SocketAddr::new(ip, 1);
    let r = TcpStream::connect(a).map(drop);
    matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused).then_some(a)
}
