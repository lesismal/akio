//! Clients on the caller's engine (ADR-196, akit's A283): they add their listener and UDP
//! socket to it, and closing one leaves the engine and the other running.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use akio::{Engine, Listener};
use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, RateLimits, Torrent,
};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;
use akio_core::{Acceptor, Conn, Handler};

fn data(n: usize, seed: u32) -> Vec<u8> {
    let mut x = seed | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

struct Echo;
struct EchoConn;

impl Acceptor for Echo {
    type Handler = EchoConn;
    fn on_open(&self, _c: &Conn<EchoConn>) -> EchoConn {
        EchoConn
    }
}

impl Handler for EchoConn {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

/// The caller's engine: a listener of its own, and UDP threads for the clients' sockets.
fn engine() -> Arc<Engine> {
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(1)
                    .serve(Echo),
            )
            .client_threads(2)
            .udp_client_threads(1)
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    e
}

fn echo_works(addr: SocketAddr) -> bool {
    use std::io::{Read, Write};
    let Ok(mut s) = std::net::TcpStream::connect(addr) else {
        return false;
    };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).is_ok() && &b == b"ping"
}

fn cfg(engine: &Arc<Engine>, utp: bool) -> ClientConfig {
    let mut c = ClientConfig::default();
    // The tests run over loopback: opt in to local-network peers explicitly.
    c.filter = Some(Arc::new(|_: &SocketAddr| true));
    c.listen = "127.0.0.1:0".parse().unwrap();
    c.engine = Some(engine.clone());
    c.utp = utp;
    c.encryption = Policy::Prefer;
    c.dht = false;
    c.lsd = false;
    c.trackers = false;
    c
}

fn torrent(seed: u32) -> (MetaInfo, Vec<u8>) {
    let payload = data(1 << 20, seed);
    let mi = Builder::new("engine.bin")
        .piece_length(64 * 1024)
        .build_bytes(&payload)
        .unwrap();
    (MetaInfo::parse(&mi.to_bytes()).unwrap(), payload)
}

fn seed(client: &Client, mi: &MetaInfo, payload: &[u8]) {
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.to_vec())));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)));
}

fn leech(client: &Client, mi: &MetaInfo, from: SocketAddr) -> (Torrent, Arc<MemoryStorage>) {
    let store = Arc::new(MemoryStorage::new(mi.info.total_length));
    let mut o = AddOptions::default();
    o.storage = Some(store.clone());
    o.peers = vec![from];
    (client.add_torrent(mi.clone(), o).unwrap(), store)
}

#[test]
fn clients_share_the_callers_engine() {
    let e = engine();
    let echo = e.local_addrs()[0];
    let before = e.listeners().len();
    let a = Client::new(cfg(&e, false)).unwrap();
    let b = Client::new(cfg(&e, true)).unwrap();
    assert!(Arc::ptr_eq(a.engine(), &e));
    assert_ne!(a.listen_addr().port(), 0);
    assert_eq!(e.listeners().len(), before + 2);
    // Over TCP, then over uTP through the bound UDP socket.
    let (mi, payload) = torrent(10);
    seed(&a, &mi, &payload);
    let (t, store) = leech(&b, &mi, a.listen_addr());
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    let (mi2, payload2) = torrent(20);
    seed(&b, &mi2, &payload2);
    let mut c = cfg(&e, true);
    c.encryption = Policy::Disabled;
    let c = Client::new(c).unwrap();
    // Paced while the connection is looked at: it is uTP.
    b.set_rate_limits(RateLimits::new(Some(128 * 1024), None));
    let (t2, store2) = leech(&c, &mi2, b.listen_addr());
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while t2.peers().is_empty() {
        assert!(std::time::Instant::now() < deadline, "{:?}", t2.stats());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(t2.peers()[0].utp, "{:?}", t2.peers());
    b.set_rate_limits(RateLimits::default());
    assert!(
        t2.wait_complete(Duration::from_secs(30)),
        "{:?}",
        t2.stats()
    );
    assert!(store2.snapshot() == payload2);
    // Closing one leaves the engine and the others running.
    let a_addr = a.listen_addr();
    a.close();
    assert_eq!(e.listeners().len(), before + 2);
    assert!(echo_works(echo));
    assert!(
        std::net::TcpStream::connect(a_addr).is_err(),
        "a's listener is gone"
    );
    let (mi3, payload3) = torrent(30);
    seed(&b, &mi3, &payload3);
    let (t3, store3) = leech(&c, &mi3, b.listen_addr());
    assert!(
        t3.wait_complete(Duration::from_secs(30)),
        "{:?}",
        t3.stats()
    );
    assert!(store3.snapshot() == payload3);
    b.close();
    c.close();
    assert_eq!(e.listeners().len(), before);
    assert!(echo_works(echo));
    e.shutdown();
    e.wait();
}

#[test]
fn an_engine_without_udp_threads_is_refused() {
    let e = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(1)
                    .serve(Echo),
            )
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let before = e.listeners().len();
    let err = Client::new(cfg(&e, false)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert_eq!(
        e.listeners().len(),
        before,
        "its TCP listener was taken back"
    );
    e.shutdown();
    e.wait();
}
