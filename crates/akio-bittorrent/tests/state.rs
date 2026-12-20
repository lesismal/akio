//! A torrent's trackers, peer sources and web seeds as the caller sees them, a recheck in place,
//! and a build of chosen files that stops (ADR-196, akit's A288).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use akio::{Engine, Listener};
use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, PeerSource, RateLimits, Storage, TorrentStatus,
};
use akio_bittorrent::metainfo::{Builder, MetaError, MetaInfo};
use akio_bittorrent::mse::Policy;
use akio_bittorrent::tracker::{TrackerConfig, TrackerServer};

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
    c.tracker_timeout = Duration::from_millis(300);
    c
}

fn tracker() -> (TrackerServer, Arc<Engine>, SocketAddr) {
    let t = TrackerServer::new(TrackerConfig::default());
    let engine = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp("127.0.0.1:0".parse().unwrap())
                    .threads(1)
                    .serve(akio_http::serve(t.http())),
            )
            .build()
            .unwrap(),
    );
    engine.start().unwrap();
    let addr = engine.local_addrs()[0];
    (t, engine, addr)
}

/// A loopback address that refuses connections: port 1, which nothing on these hosts listens
/// on, which binding port 0 never hands out (it is below every ephemeral range) and which no
/// dial takes as its own. (A listener's port, bound and dropped, is free again, and under load
/// another test's socket took one; the local end of a held connection is no better: a dial to
/// it can take that very port as its own and connect to itself.)
fn dead_port() -> u16 {
    let a = SocketAddr::from(([127, 0, 0, 1], 1));
    let r = std::net::TcpStream::connect(a).map(drop);
    assert!(
        matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
        "{a} does not refuse connections: {r:?}"
    );
    a.port()
}

fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn trackers_peer_sources_and_web_seeds() {
    let (_tr, _te, taddr) = tracker();
    let dead = dead_port();
    let dead = format!("http://127.0.0.1:{dead}/announce");
    let dead_seed = dead_port();
    let payload = data(256 * 1024, 31);
    let mi = Builder::new("state.bin")
        .piece_length(32 * 1024)
        .tracker(format!("http://{taddr}/announce"))
        .tracker(&dead)
        .web_seed(format!("http://127.0.0.1:{dead_seed}/"))
        .build_bytes(&payload)
        .unwrap();
    let mi = MetaInfo::parse(&mi.to_bytes()).unwrap();
    // Paced, so that the leecher is still connected when it is looked at.
    let mut sc = cfg();
    sc.rate_limits = RateLimits::new(Some(64 * 1024), None);
    let seed = Client::new(sc).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload)));
    let st = seed.add_torrent(mi.clone(), o).unwrap();
    assert!(st.wait_complete(Duration::from_secs(10)));
    until("the seeder's announce", || {
        st.trackers().iter().any(|t| t.announces > 0)
    });
    let leech = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    let t = leech.add_torrent(mi, o).unwrap();
    until("a peer from the tracker", || !t.peers().is_empty());
    assert_eq!(t.peers()[0].source, PeerSource::Tracker);
    until("the seeder's peer", || !st.peers().is_empty());
    assert_eq!(st.peers()[0].source, PeerSource::Incoming);
    let trackers = t.trackers();
    assert_eq!(trackers.len(), 2);
    let good = trackers
        .iter()
        .find(|s| s.url.contains(&taddr.to_string()))
        .unwrap();
    assert!(good.announces >= 1 && good.last.is_some() && good.last_error.is_none());
    assert!(good.peers >= 1, "{good:?}");
    until("the dead tracker's failure", || {
        t.trackers()
            .iter()
            .any(|s| s.url == dead && s.fails >= 1 && s.last_error.is_some())
    });
    let ws = t.web_seeds();
    assert_eq!(ws.len(), 1);
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    leech.close();
    seed.close();
}

#[test]
fn a_dead_web_seed_backs_off() {
    let payload = data(64 * 1024, 32);
    let dead = dead_port();
    let url = format!("http://127.0.0.1:{dead}/");
    let mi = Builder::new("ws.bin")
        .piece_length(32 * 1024)
        .web_seed(&url)
        .build_bytes(&payload)
        .unwrap();
    let mut c = cfg();
    c.trackers = false;
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    let t = client.add_torrent(mi, o).unwrap();
    until("the web seed's failure", || {
        t.web_seeds()
            .first()
            .is_some_and(|w| w.fails >= 1 && w.last_error.is_some())
    });
    let w = &t.web_seeds()[0];
    assert_eq!(w.url, url);
    assert!(w.retry_in.is_some(), "{w:?}");
    assert_eq!(w.downloaded, 0);
    client.close();
}

#[test]
fn recheck_finds_a_damaged_piece_and_downloads_it_again() {
    let payload = data(512 * 1024, 33);
    let mi = Builder::new("re.bin")
        .piece_length(32 * 1024)
        .build_bytes(&payload)
        .unwrap();
    let mut c = cfg();
    c.trackers = false;
    let seed = Client::new(c.clone()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.clone())));
    let st = seed.add_torrent(mi.clone(), o).unwrap();
    assert!(st.wait_complete(Duration::from_secs(10)));
    // A second complete copy, which knows the seeder.
    let client = Client::new(c).unwrap();
    let store = Arc::new(MemoryStorage::with_data(payload.clone()));
    let mut o = AddOptions::default();
    o.storage = Some(store.clone());
    o.peers = vec![seed.listen_addr()];
    let t = client.add_torrent(mi, o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)));
    // Damage piece 5 behind its back.
    store.write(5 * 32 * 1024 + 7, &[0xAA; 3]).unwrap();
    assert!(t.recheck());
    until("the recheck", || t.stats().pieces_checked >= 32);
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload, "downloaded again");
    assert_eq!(t.stats().status, TorrentStatus::Seeding);
    assert!(t.stats().pieces_checked >= 32);
    client.close();
    seed.close();
}

#[test]
fn a_build_of_chosen_files_and_one_stopped() {
    let dir = std::env::temp_dir().join(format!("akio-bt-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.bin"), data(70_000, 1)).unwrap();
    std::fs::write(dir.join(".hidden"), b"x").unwrap();
    std::fs::write(dir.join("sub/b.bin"), data(5_000, 2)).unwrap();
    let files = vec![
        vec!["sub".to_owned(), "b.bin".to_owned()],
        vec!["a.bin".to_owned()],
    ];
    let mi = Builder::new("pub")
        .piece_length(16 * 1024)
        .build_path_files(&dir, &files)
        .unwrap();
    let paths: Vec<Vec<String>> = mi.info.files.iter().map(|f| f.path.clone()).collect();
    assert_eq!(
        paths,
        vec![files[1].clone(), files[0].clone()],
        "sorted, .hidden left out"
    );
    assert_eq!(mi.info.total_length, 75_000);
    // Unsafe and missing paths are refused.
    let bad = vec![vec!["..".to_owned(), "x".to_owned()]];
    assert!(matches!(
        Builder::new("x").build_path_files(&dir, &bad),
        Err(MetaError::UnsafePath(_))
    ));
    assert!(
        Builder::new("x")
            .build_path_files(&dir, &[vec!["nope".to_owned()]])
            .is_err()
    );
    // A stop flag set: the build ends with `Stopped`.
    let stop = Arc::new(AtomicBool::new(true));
    assert!(matches!(
        Builder::new("pub")
            .stop_flag(stop)
            .build_path_files(&dir, &files),
        Err(MetaError::Stopped)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
