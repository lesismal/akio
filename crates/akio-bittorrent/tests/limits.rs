//! The client's peer filter, its bounds of connections, dials and bytes waiting for the disk,
//! and limits changed at run time (ADR-196, akit's A284).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, PeerFilter, RateLimits, Storage, Torrent,
    TorrentLimits,
};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;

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

fn cfg() -> ClientConfig {
    let mut c = ClientConfig::default();
    // The tests run over loopback: opt in to local-network peers explicitly.
    c.filter = Some(Arc::new(|_: &SocketAddr| true));
    c.listen = "127.0.0.1:0".parse().unwrap();
    c.utp = false;
    c.encryption = Policy::Disabled;
    c.dht = false;
    c.lsd = false;
    c.trackers = false;
    c
}

fn torrent(len: usize, seed: u32) -> (MetaInfo, Vec<u8>) {
    let payload = data(len, seed);
    let mi = Builder::new("limits.bin")
        .piece_length(64 * 1024)
        .build_bytes(&payload)
        .unwrap();
    (MetaInfo::parse(&mi.to_bytes()).unwrap(), payload)
}

fn seeder(mi: &MetaInfo, payload: &[u8], c: ClientConfig) -> (Client, Torrent) {
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.to_vec())));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)), "seeder check");
    (client, t)
}

fn leech(mi: &MetaInfo, c: ClientConfig, peers: Vec<SocketAddr>) -> (Client, Torrent) {
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    o.peers = peers;
    let t = client.add_torrent(mi.clone(), o).unwrap();
    (client, t)
}

/// Waits up to 20 s for `f`.
fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn refuse_all() -> PeerFilter {
    Arc::new(|_: &SocketAddr| false)
}

#[test]
fn a_refused_peer_is_never_dialed_until_the_filter_allows_it() {
    let (mi, payload) = torrent(512 * 1024, 1);
    let (seed, _st) = seeder(&mi, &payload, cfg());
    let mut c = cfg();
    let seed_addr = seed.listen_addr();
    c.filter = Some(Arc::new(move |a: &SocketAddr| *a != seed_addr));
    let (client, t) = leech(&mi, c, vec![seed.listen_addr()]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(t.stats().peers, 0);
    assert_eq!(seed.connections(), 0, "the seeder was dialed");
    // With an allow-all filter the address is allowed again, added back and dialed.
    client.set_filter(Some(Arc::new(|_: &SocketAddr| true)));
    t.add_peers(&[seed.listen_addr()]);
    assert!(t.wait_complete(Duration::from_secs(20)), "{:?}", t.stats());
    client.close();
    seed.close();
}

#[test]
fn an_incoming_peer_refused_by_address_is_closed() {
    let (mi, payload) = torrent(512 * 1024, 2);
    let mut sc = cfg();
    sc.filter = Some(refuse_all());
    let (seed, st) = seeder(&mi, &payload, sc);
    let (client, t) = leech(&mi, cfg(), vec![seed.listen_addr()]);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(t.stats().peers, 0);
    assert_eq!(st.stats().peers, 0);
    assert_eq!(seed.connections(), 0);
    client.close();
    seed.close();
}

#[test]
fn refilter_closes_the_connected_peers_now_refused() {
    let (mi, payload) = torrent(4 << 20, 3);
    let (seed, _st) = seeder(&mi, &payload, cfg());
    let mut c = cfg();
    c.rate_limits = RateLimits::new(None, Some(64 * 1024));
    let (client, t) = leech(&mi, c, vec![seed.listen_addr()]);
    until("a peer", || t.stats().peers == 1);
    assert_eq!(client.connections(), 1);
    let refused = Arc::new(AtomicBool::new(false));
    let r = refused.clone();
    client.set_filter(Some(Arc::new(move |_: &SocketAddr| {
        !r.load(Ordering::Relaxed)
    })));
    assert_eq!(t.stats().peers, 1, "allowed peers stay");
    refused.store(true, Ordering::Relaxed);
    client.refilter();
    assert_eq!(t.stats().peers, 0);
    until("the slot given back", || client.connections() == 0);
    client.close();
    seed.close();
}

#[test]
fn connections_are_bounded_and_the_bound_moves_at_run_time() {
    let (mi, payload) = torrent(4 << 20, 4);
    let seeds: Vec<(Client, Torrent)> = (0..3).map(|_| seeder(&mi, &payload, cfg())).collect();
    let mut c = cfg();
    c.max_conns = 1;
    c.rate_limits = RateLimits::new(None, Some(64 * 1024));
    let addrs: Vec<SocketAddr> = seeds.iter().map(|(s, _)| s.listen_addr()).collect();
    let (client, t) = leech(&mi, c, addrs);
    until("a peer", || t.stats().peers == 1);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(t.stats().peers, 1, "past max_conns");
    assert_eq!(client.connections(), 1);
    // Raised in place: the other seeders are dialed, the first one kept.
    let mut l = client.limits();
    assert_eq!(l.max_conns, 1);
    l.max_conns = 3;
    client.set_limits(l);
    until("three peers", || t.stats().peers == 3);
    // A torrent's own bound below the client's: the excess goes at once.
    t.set_limits({
        let mut tl = TorrentLimits::default();
        tl.max_peers = Some(2);
        tl.rate_limits = t.rate_limits();
        tl
    });
    assert_eq!(t.stats().peers, 2);
    assert_eq!(t.limits().max_peers, Some(2));
    // The client's bound below what is connected.
    let mut l = client.limits();
    l.max_conns = 1;
    client.set_limits(l);
    assert_eq!(t.stats().peers, 1);
    until("the slots given back", || client.connections() == 1);
    client.close();
    for (s, _) in seeds {
        s.close();
    }
}

/// Memory storage whose writes wait while `held`.
struct SlowStorage {
    inner: MemoryStorage,
    held: Mutex<bool>,
    cv: Condvar,
}

impl SlowStorage {
    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.cv.notify_all();
    }
}

impl Storage for SlowStorage {
    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.inner.read(offset, len)
    }
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut h = self.held.lock().unwrap();
        while *h {
            h = self.cv.wait(h).unwrap();
        }
        drop(h);
        self.inner.write(offset, data)
    }
    fn may_have_data(&self) -> bool {
        false
    }
}

#[test]
fn pieces_waiting_for_the_disk_are_bounded() {
    let (mi, payload) = torrent(16 << 20, 5);
    let (seed, _st) = seeder(&mi, &payload, cfg());
    let mut c = cfg();
    c.disk_queue_bytes = 256 * 1024;
    let client = Client::new(c).unwrap();
    let store = Arc::new(SlowStorage {
        inner: MemoryStorage::new(mi.info.total_length),
        held: Mutex::new(true),
        cv: Condvar::new(),
    });
    let mut o = AddOptions::default();
    o.storage = Some(store.clone());
    o.peers = vec![seed.listen_addr()];
    let t = client.add_torrent(mi, o).unwrap();
    until("the disk queue to fill", || {
        client.disk_queued() >= 256 * 1024
    });
    std::thread::sleep(Duration::from_millis(500));
    let queued = client.disk_queued();
    // The bound, plus the blocks asked for before it was reached (one pipeline of 64 blocks).
    assert!(queued <= (256 << 10) + (1 << 20), "{queued} bytes queued");
    assert!(t.stats().downloaded < 4 << 20, "{:?}", t.stats());
    store.release();
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    until("the queue to empty", || client.disk_queued() == 0);
    client.close();
    seed.close();
}

#[test]
fn dials_are_bounded_and_give_their_place_back() {
    let (mi, _payload) = torrent(256 * 1024, 6);
    // Listeners that never accept: the connections complete in their backlogs and the
    // handshakes never come back, so the dials stay half open.
    let mute: Vec<std::net::TcpListener> = (0..4)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<SocketAddr> = mute.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut c = cfg();
    c.max_half_open = 2;
    let (client, _t) = leech(&mi, c, addrs);
    until("two dials", || client.half_open() == 2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(client.half_open(), 2, "past max_half_open");
    // Gone: the connections are reset, the other dials refused; every place comes back.
    drop(mute);
    until("every dial over", || client.half_open() == 0);
    assert_eq!(client.connections(), 0);
    client.close();
}

/// Without an explicit filter, dials go only to globally routable addresses; a filter is the
/// opt-in for a loopback peer.
#[test]
fn default_dial_policy_refuses_loopback_until_a_filter_allows_it() {
    let (mi, payload) = torrent(512 * 1024, 7);
    let (seed, _st) = seeder(&mi, &payload, cfg());
    let mut c = cfg();
    c.filter = None;
    let addr = seed.listen_addr();
    let (client, t) = leech(&mi, c, vec![addr]);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(t.stats().peers, 0, "loopback was dialed without a filter");
    assert_eq!(seed.connections(), 0);
    client.set_filter(Some(Arc::new(|_: &SocketAddr| true)));
    t.add_peers(&[addr]);
    assert!(t.wait_complete(Duration::from_secs(20)), "{:?}", t.stats());
    client.close();
    seed.close();
}

/// A TCP connection reserves its `max_conns` slot before the peer handshake, so silent
/// connections cannot exceed the bound and are released when closed.
#[test]
fn pre_handshake_connections_take_a_slot() {
    use std::io::Read;
    let mut c = cfg();
    c.max_conns = 2;
    let client = Client::new(c).unwrap();
    let addr = client.listen_addr();
    let raw1 = std::net::TcpStream::connect(addr).unwrap();
    until("first pre-handshake slot", || client.connections() == 1);
    let raw2 = std::net::TcpStream::connect(addr).unwrap();
    until("second pre-handshake slot", || client.connections() == 2);
    let mut raw3 = std::net::TcpStream::connect(addr).unwrap();
    raw3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut b = [0u8; 1];
    match raw3.read(&mut b) {
        Ok(0) => {}
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ) => {}
        other => panic!("third connection was not refused: {other:?}"),
    }
    assert_eq!(client.connections(), 2, "over max_conns");
    drop(raw1);
    drop(raw2);
    until("slots released on close", || client.connections() == 0);
    client.close();
}
