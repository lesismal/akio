//! The client's later features on loopback: v2 and hybrid torrents (BEP 52; piece layers
//! fetched with hash requests for v2 magnet links, a hybrid torrent reached under either hash),
//! web seeds (BEP 19) from an akio-http file server, Local Service Discovery (BEP 14), IPv6
//! (a dual-stack client, the DHT over IPv6), rate limits and seed limits.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use akio::{Engine, Listener};
use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, RateLimits, SeedLimits, Torrent, TorrentEvent,
    TorrentStatus,
};
use akio_bittorrent::metainfo::{Builder, Info, MetaInfo, TorrentVersion};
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
    c.encryption = Policy::Prefer;
    c.dht = false;
    c.lsd = false;
    c.tracker_timeout = Duration::from_millis(500);
    c
}

fn files() -> Vec<(Vec<String>, Vec<u8>)> {
    vec![
        (vec!["big.bin".to_owned()], data(1_300_000, 3)),
        (vec!["empty".to_owned()], Vec::new()),
        (
            vec!["sub".to_owned(), "small.txt".to_owned()],
            data(9_000, 5),
        ),
        (
            vec!["sub".to_owned(), "mid.bin".to_owned()],
            data(200_000, 9),
        ),
    ]
}

/// The piece-space bytes of `info` (files, with zeros for padding).
fn piece_space(info: &Info, files: &[(Vec<String>, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0u8; info.total_length as usize];
    for f in info.files.iter().filter(|f| !f.padding) {
        let path = if info.single_file {
            &files[0].0
        } else {
            &f.path
        };
        let (_, d) = files.iter().find(|(p, _)| p == path).unwrap();
        out[f.offset as usize..f.offset as usize + d.len()].copy_from_slice(d);
    }
    out
}

fn seed(mi: &MetaInfo, payload: &[u8], c: ClientConfig) -> (Client, Torrent) {
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.to_vec())));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)), "seeder check");
    (client, t)
}

fn leech_opts(mi: &MetaInfo, peers: Vec<SocketAddr>) -> (AddOptions, Arc<MemoryStorage>) {
    let store = Arc::new(MemoryStorage::new(mi.info.total_length));
    let mut o = AddOptions::default();
    o.storage = Some(store.clone());
    o.peers = peers;
    (o, store)
}

fn v2_torrent(v: TorrentVersion) -> (MetaInfo, Vec<u8>) {
    let f = files();
    let mi = Builder::new("v2t")
        .piece_length(32 * 1024)
        .version(v)
        .build_files(&f)
        .unwrap();
    let payload = piece_space(&mi.info, &f);
    (mi, payload)
}

#[test]
fn v2_and_hybrid_torrents_by_metainfo() {
    for v in [TorrentVersion::V2, TorrentVersion::Hybrid] {
        let (mi, payload) = v2_torrent(v);
        let (s, _) = seed(&mi, &payload, cfg());
        let c = Client::new(cfg()).unwrap();
        let (o, store) = leech_opts(&mi, vec![s.listen_addr()]);
        let t = c.add_torrent(mi, o).unwrap();
        assert!(
            t.wait_complete(Duration::from_secs(30)),
            "{v:?} {:?}",
            t.stats()
        );
        assert!(store.snapshot() == payload, "{v:?}");
        assert_eq!(t.stats().hash_fails, 0);
        c.close();
        s.close();
    }
}

#[test]
fn v2_magnet_fetches_piece_layers() {
    let (mi, payload) = v2_torrent(TorrentVersion::V2);
    let (s, _) = seed(&mi, &payload, cfg());
    let c = Client::new(cfg()).unwrap();
    let mut m = mi.magnet();
    m.peers.push(s.listen_addr());
    assert!(m.is_v2_only());
    let (o, store) = leech_opts(&mi, Vec::new());
    let t = c.add_magnet(&m.to_string(), o).unwrap();
    assert!(t.wait_metadata(Duration::from_secs(20)), "{:?}", t.stats());
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    // The layers came from the seeder's hash answers.
    assert_eq!(t.piece_layers(), mi.piece_layers);
    assert_eq!(t.metainfo().unwrap().to_bytes(), {
        let mut m2 = MetaInfo::from_info(mi.info.clone());
        m2.piece_layers = mi.piece_layers;
        m2.to_bytes()
    });
    c.close();
    s.close();
}

#[test]
fn hybrid_reached_under_either_hash() {
    let (mi, payload) = v2_torrent(TorrentVersion::Hybrid);
    let (s, _) = seed(&mi, &payload, cfg());
    let v2 = mi.info_hash_v2.unwrap();
    assert!(s.torrent(&v2.truncated()).is_some());
    // A v2-only link of a hybrid torrent: handshakes with the truncated v2 hash.
    let mut m = mi.magnet();
    m.info_hash = v2.truncated();
    m.peers.push(s.listen_addr());
    assert!(m.is_v2_only());
    let c = Client::new(cfg()).unwrap();
    let (o, store) = leech_opts(&mi, Vec::new());
    let t = c.add_magnet(&m.to_string(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    // Once the dictionary is known the v1 hash names the torrent too.
    assert!(c.torrent(&mi.info_hash).is_some());
    c.close();
    s.close();
}

/// An akio-http file server for `dir` on loopback.
fn file_server(dir: &std::path::Path) -> (Arc<Engine>, SocketAddr) {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let engine = Arc::new(
        Engine::builder()
            .listen(
                Listener::tcp(addr)
                    .threads(1)
                    .serve(akio_http::serve(akio_http::files::Files::new(dir))),
            )
            .build()
            .unwrap(),
    );
    engine.start().unwrap();
    (engine, addr)
}

#[test]
fn web_seed_alone() {
    let dir = std::env::temp_dir().join(format!("akio-bt-ws-{}", std::process::id()));
    let f = files();
    for (path, d) in &f {
        let mut p = dir.join("www").join("wst");
        p.extend(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, d).unwrap();
    }
    let (_e, addr) = file_server(&dir.join("www"));
    for v in [
        TorrentVersion::V1,
        TorrentVersion::Hybrid,
        TorrentVersion::V2,
    ] {
        let mi = Builder::new("wst")
            .piece_length(32 * 1024)
            .version(v)
            .web_seed(format!("http://{addr}/"))
            .build_files(&f)
            .unwrap();
        let payload = piece_space(&mi.info, &f);
        let c = Client::new(cfg()).unwrap();
        let (o, store) = leech_opts(&mi, Vec::new());
        let t = c.add_torrent(mi, o).unwrap();
        assert!(
            t.wait_complete(Duration::from_secs(30)),
            "{v:?} {:?}",
            t.stats()
        );
        assert!(store.snapshot() == payload, "{v:?}");
        c.close();
    }
    // A web seed that does not answer is retried with a backoff and reported.
    let mi = Builder::new("wst")
        .piece_length(32 * 1024)
        .web_seed("http://127.0.0.1:9/")
        .build_files(&f)
        .unwrap();
    let errors = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut c2 = cfg();
    let e2 = errors.clone();
    c2.on_event = Some(Arc::new(move |_, e| {
        if matches!(e, TorrentEvent::WebSeedError { .. }) {
            e2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }));
    let c = Client::new(c2).unwrap();
    let (o, _) = leech_opts(&mi, Vec::new());
    let t = c.add_torrent(mi, o).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    let n = errors.load(std::sync::atomic::Ordering::Relaxed);
    assert!((1..=3).contains(&n), "{n} errors in 2 s");
    assert_eq!(t.stats().pieces_have, 0);
    c.close();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rate_limits_hold() {
    let payload = data(1 << 20, 13);
    let mi = Builder::new("rl.bin")
        .piece_length(64 * 1024)
        .build_bytes(&payload)
        .unwrap();
    // Upload limited at the seeder (client-wide), download at the leecher (per torrent).
    for upload_side in [true, false] {
        let mut sc = cfg();
        if upload_side {
            sc.rate_limits = RateLimits::new(Some(256 * 1024), None);
        }
        let (s, _) = seed(&mi, &payload, sc);
        let c = Client::new(cfg()).unwrap();
        let (mut o, store) = leech_opts(&mi, vec![s.listen_addr()]);
        if !upload_side {
            o.rate_limits = RateLimits::new(None, Some(256 * 1024));
        }
        let start = Instant::now();
        let t = c.add_torrent(mi.clone(), o).unwrap();
        assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
        let took = start.elapsed();
        assert!(store.snapshot() == payload);
        // 1 MiB at 256 KiB/s: about 4 s (the first fifth of a second is a burst).
        assert!(
            took >= Duration::from_millis(3000),
            "upload_side={upload_side}: {took:?}"
        );
        assert!(
            took < Duration::from_secs(12),
            "upload_side={upload_side}: {took:?}"
        );
        c.close();
        s.close();
    }
}

/// Signals each `SeedLimitReached` of a client built from `c`.
fn on_limit(c: &mut ClientConfig) -> std::sync::mpsc::Receiver<()> {
    let (tx, rx) = std::sync::mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    c.on_event = Some(Arc::new(move |_, e: &TorrentEvent| {
        if matches!(e, TorrentEvent::SeedLimitReached) {
            let _ = tx.lock().unwrap().send(());
        }
    }));
    rx
}

#[test]
fn seed_limits_pause() {
    let payload = data(512 * 1024, 17);
    let mi = Builder::new("sl.bin")
        .piece_length(64 * 1024)
        .build_bytes(&payload)
        .unwrap();
    // Ratio 1: a seeder that started complete stops once it uploaded the torrent's size.
    let mut sc = cfg();
    sc.seed_limits = SeedLimits::new(Some(1.0), None);
    let reached = on_limit(&mut sc);
    let (s, st) = seed(&mi, &payload, sc);
    let c = Client::new(cfg()).unwrap();
    let (o, _) = leech_opts(&mi, vec![s.listen_addr()]);
    let t = c.add_torrent(mi.clone(), o).unwrap();
    assert!(
        t.wait_complete(Duration::from_secs(30)),
        "leech {:?}\nseed {:?}",
        t.stats(),
        st.stats()
    );
    reached
        .recv_timeout(Duration::from_secs(10))
        .expect("the seed limit");
    assert_eq!(st.stats().status, TorrentStatus::Paused);
    // One leecher, so every block once: the ratio counts every byte sent, and a block sent
    // twice (the endgame asked the same peer again) paused the seeder with the leecher short.
    assert_eq!(st.stats().uploaded, payload.len() as u64);
    c.close();
    s.close();
    // Time: a second of seeding (checked on the client's 100 ms tick, which a loaded host can
    // run late: the test waits for the event, not a fixed sleep).
    let mut sc = cfg();
    sc.seed_limits = SeedLimits::new(None, Some(Duration::from_secs(1)));
    let reached = on_limit(&mut sc);
    let (s, st) = seed(&mi, &payload, sc);
    reached
        .recv_timeout(Duration::from_secs(10))
        .expect("the seed limit");
    assert_eq!(st.stats().status, TorrentStatus::Paused);
    assert!(st.stats().seeding_time >= Duration::from_secs(1));
    st.set_seed_limits(SeedLimits::default());
    st.resume();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(st.stats().status, TorrentStatus::Seeding);
    s.close();
}

fn ipv6_loopback() -> bool {
    std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

#[test]
fn dual_stack_peers_and_dht6() {
    if !ipv6_loopback() {
        eprintln!("no IPv6 loopback: skipped");
        return;
    }
    let payload = data(600_000, 21);
    let mi = Builder::new("v6.bin")
        .piece_length(32 * 1024)
        .build_bytes(&payload)
        .unwrap();
    let mut sc = cfg();
    sc.listen = "[::]:0".parse().unwrap();
    sc.dht = true;
    let (s, _) = seed(&mi, &payload, sc);
    let port = s.listen_addr().port();
    // An IPv6 leecher and an IPv4 one reach the dual-stack seeder.
    for (ip, utp) in [
        ("::1", false),
        ("::1", true),
        ("127.0.0.1", false),
        ("127.0.0.1", true),
    ] {
        let mut lc = cfg();
        lc.listen = if ip == "::1" {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        }
        .parse()
        .unwrap();
        lc.utp = utp;
        let c = Client::new(lc).unwrap();
        let addr = SocketAddr::new(ip.parse().unwrap(), port);
        let (o, store) = leech_opts(&mi, vec![addr]);
        let t = c.add_torrent(mi.clone(), o).unwrap();
        assert!(
            t.wait_complete(Duration::from_secs(30)),
            "{ip} utp={utp} {:?}",
            t.stats()
        );
        assert!(store.snapshot() == payload);
        // The seeder sees the IPv4 peer as IPv4, not as ::ffff:127.0.0.1.
        let peers = s.torrent(&mi.info_hash).unwrap().peers();
        assert!(
            peers
                .iter()
                .all(|p| p.addr.ip().to_canonical() == p.addr.ip()),
            "{peers:?}"
        );
        c.close();
    }
    s.close();
    // The DHT over IPv6 alone: dual-stack nodes that only know each other at [::1]; the seeder
    // announces, the leecher finds it by magnet.
    let mut c0 = cfg();
    c0.listen = "[::]:0".parse().unwrap();
    c0.dht = true;
    // The bootstrap router is on the IPv6 loopback, which the DHT only treats as a local
    // network when the listener itself is loopback.
    let mut rc = c0.clone();
    rc.listen = "[::1]:0".parse().unwrap();
    let router = Client::new(rc).unwrap();
    let mut cs = c0;
    cs.dht_bootstrap = vec![SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        router.listen_addr().port(),
    )];
    let extra: Vec<Client> = (0..3).map(|_| Client::new(cs.clone()).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(500));
    let (s, _) = seed(&mi, &payload, cs.clone());
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        s.dht_nodes6() >= 2,
        "seeder knows {} IPv6 nodes",
        s.dht_nodes6()
    );
    let c = Client::new(cs).unwrap();
    let (o, store) = leech_opts(&mi, Vec::new());
    let t = c.add_magnet(&mi.magnet().to_string(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(60)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    assert!(
        t.peers().iter().all(|p| p.addr.is_ipv6()),
        "{:?}",
        t.peers()
    );
    c.close();
    s.close();
    for e in extra {
        e.close();
    }
    router.close();
}

#[test]
fn lsd_finds_the_seeder() {
    let payload = data(300_000, 23);
    let mi = Builder::new("lsd.bin")
        .piece_length(32 * 1024)
        .build_bytes(&payload)
        .unwrap();
    // Announcements come from the host's LAN address: listen on every address.
    let mut sc = cfg();
    sc.lsd = true;
    sc.listen = "0.0.0.0:0".parse().unwrap();
    let (s, _) = seed(&mi, &payload, sc);
    let mut lc = cfg();
    lc.lsd = true;
    lc.listen = "0.0.0.0:0".parse().unwrap();
    let c = Client::new(lc).unwrap();
    let (o, store) = leech_opts(&mi, Vec::new());
    let t = c.add_torrent(mi, o).unwrap();
    if !t.wait_complete(Duration::from_secs(20)) {
        // Hosts without a multicast route (some containers) cannot run LSD.
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        if probe
            .send_to(b"x", akio_bittorrent::lsd::MULTICAST_V4)
            .is_err()
        {
            eprintln!("no multicast route: skipped");
            return;
        }
        panic!("LSD did not find the seeder: {:?}", t.stats());
    }
    assert!(store.snapshot() == payload);
    c.close();
    s.close();
}

#[test]
fn web_seed_refuses_cross_origin_redirect_and_follows_same_origin() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let payload = data(64 * 1024, 91);
    let internal_hits = Arc::new(AtomicUsize::new(0));
    let ih = internal_hits.clone();
    let internal_engine = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .threads(1)
                .serve(akio_http::serve(move |ctx: &mut akio_http::Context| {
                    ih.fetch_add(1, Ordering::Relaxed);
                    ctx.respond(akio_http::Response::with_body(
                        200,
                        "text/plain",
                        b"internal-secret".to_vec(),
                    ));
                })),
        )
        .build()
        .unwrap();
    internal_engine.start().unwrap();
    let internal_addr = internal_engine.local_addrs()[0];

    let payload_for_srv = payload.clone();
    let origin_engine = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .threads(1)
                .serve(akio_http::serve(move |ctx: &mut akio_http::Context| {
                    let resp = if ctx.path() == "/cross.bin" {
                        akio_http::Response::new(302)
                            .header("Location", format!("http://{internal_addr}/secret"))
                    } else if ctx.path() == "/same.bin" {
                        akio_http::Response::new(302).header("Location", "/real.bin")
                    } else if ctx.path() == "/real.bin" {
                        if let Some(r) = ctx.header("range").and_then(|v| v.strip_prefix("bytes="))
                        {
                            if let Some((a, b)) = r.split_once('-') {
                                let start: usize = a.parse().unwrap_or(0);
                                let end: usize = b.parse().unwrap_or(payload_for_srv.len() - 1);
                                let slice = payload_for_srv
                                    [start..=end.min(payload_for_srv.len() - 1)]
                                    .to_vec();
                                akio_http::Response::with_body(
                                    206,
                                    "application/octet-stream",
                                    slice,
                                )
                            } else {
                                akio_http::Response::with_body(
                                    200,
                                    "application/octet-stream",
                                    payload_for_srv.clone(),
                                )
                            }
                        } else {
                            akio_http::Response::with_body(
                                200,
                                "application/octet-stream",
                                payload_for_srv.clone(),
                            )
                        }
                    } else {
                        akio_http::Response::new(404)
                    };
                    ctx.respond(resp);
                })),
        )
        .build()
        .unwrap();
    origin_engine.start().unwrap();
    let origin_addr = origin_engine.local_addrs()[0];

    // 1. Cross-origin redirect must be refused without contacting internal_addr.
    let mi_cross = Builder::new("cross.bin")
        .piece_length(32 * 1024)
        .web_seed(format!("http://{origin_addr}/cross.bin"))
        .build_bytes(&payload)
        .unwrap();
    let refused = Arc::new(AtomicUsize::new(0));
    let r2 = refused.clone();
    let mut c_cfg = cfg();
    c_cfg.on_event = Some(Arc::new(move |_, e| {
        if let TorrentEvent::WebSeedError { error, .. } = e {
            if error.contains("cross-origin redirect") {
                r2.fetch_add(1, Ordering::Relaxed);
            }
        }
    }));
    let c = Client::new(c_cfg).unwrap();
    let (o, _) = leech_opts(&mi_cross, Vec::new());
    let t = c.add_torrent(mi_cross, o).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while refused.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        refused.load(Ordering::Relaxed) >= 1,
        "expected cross-origin redirect error, web_seeds={:?}",
        t.web_seeds()
    );
    assert_eq!(
        internal_hits.load(Ordering::Relaxed),
        0,
        "cross-origin redirect target must never be contacted"
    );
    c.close();

    // 2. Same-origin redirect succeeds and downloads the torrent.
    let mi_same = Builder::new("same.bin")
        .piece_length(32 * 1024)
        .web_seed(format!("http://{origin_addr}/same.bin"))
        .build_bytes(&payload)
        .unwrap();
    let c = Client::new(cfg()).unwrap();
    let (o, store) = leech_opts(&mi_same, Vec::new());
    let t = c.add_torrent(mi_same, o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(15)), "{:?}", t.stats());
    assert_eq!(store.snapshot(), payload);
    c.close();
}

#[test]
fn block_layer_hash_request_respects_choke_and_upload_budget() {
    use akio_bittorrent::wire::{
        HANDSHAKE_LEN, Handshake, HashRequest, Message, Parser, allowed_fast_set,
    };
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpStream};

    // 16 pieces so some pieces are outside the 10-piece BEP 6 allowed-fast set.
    let payload = data(512 * 1024, 77);
    let mi = Builder::new("v2.bin")
        .piece_length(32 * 1024)
        .version(TorrentVersion::V2)
        .build_bytes(&payload)
        .unwrap();
    let pieces_root = mi.info.files[0].pieces_root.unwrap();
    let fast_set = allowed_fast_set(
        &mi.info_hash,
        Ipv4Addr::LOCALHOST,
        mi.info.num_pieces() as u32,
        10,
    );
    let non_fast_piece = (0..mi.info.num_pieces() as u32)
        .find(|i| !fast_set.contains(i))
        .expect("at least one piece outside allowed-fast");

    let mut sc = cfg();
    sc.encryption = Policy::Disabled;
    sc.utp = false;
    let (s, st) = seed(&mi, &payload, sc);

    let mut sock = TcpStream::connect(s.listen_addr()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let peer_id = [b'T'; 20];
    let hs = Handshake::new(mi.info_hash, peer_id).with_v2(true).encode();
    sock.write_all(&hs).unwrap();

    // Read handshake reply.
    let mut hs_buf = [0u8; HANDSHAKE_LEN];
    sock.read_exact(&mut hs_buf).unwrap();

    let mut parser = Parser::default();
    let mut read_until = |sock: &mut TcpStream, pred: &dyn Fn(&Message) -> bool| -> Message {
        let mut buf = [0u8; 4096];
        loop {
            while let Some(m) = parser.next_message().unwrap() {
                if pred(&m) {
                    return m;
                }
            }
            let n = sock.read(&mut buf).unwrap();
            assert!(n > 0, "peer closed unexpectedly");
            parser.feed(&buf[..n]);
        }
    };

    // 1. While choked (not interested), block-layer HashRequest for a non-allowed-fast piece
    // must be rejected.
    let req = HashRequest::new(pieces_root, 0, non_fast_piece * 2, 2, 0);
    sock.write_all(&Message::HashRequest(req).encode()).unwrap();
    let m = read_until(&mut sock, &|m| {
        matches!(m, Message::HashReject(_) | Message::Hashes { .. })
    });
    assert!(
        matches!(m, Message::HashReject(r) if r == req),
        "choked peer must receive HashReject, got {m:?}"
    );
    assert_eq!(st.stats().uploaded, 0);

    // 2. Express interest -> seeder unchokes -> block-layer HashRequest succeeds and counts uploaded.
    sock.write_all(&Message::Interested.encode()).unwrap();
    read_until(&mut sock, &|m| matches!(m, Message::Unchoke));
    sock.write_all(&Message::HashRequest(req).encode()).unwrap();
    let m = read_until(&mut sock, &|m| {
        matches!(m, Message::HashReject(_) | Message::Hashes { .. })
    });
    assert!(
        matches!(m, Message::Hashes { req: r, ref hashes } if r == req && hashes.len() == 2),
        "unchoked peer should receive Hashes, got {m:?}"
    );
    assert_eq!(st.stats().uploaded, 64);

    // 3. With a 1 byte/sec upload cap, once the 16 KiB initial burst is spent by one block,
    // a follow-up block-layer HashRequest must be rejected.
    st.set_rate_limits(RateLimits::new(Some(1), None));
    sock.write_all(
        &Message::Request {
            index: non_fast_piece,
            begin: 0,
            length: 16 * 1024,
        }
        .encode(),
    )
    .unwrap();
    read_until(&mut sock, &|m| matches!(m, Message::Piece { .. }));
    sock.write_all(&Message::HashRequest(req).encode()).unwrap();
    let m = read_until(&mut sock, &|m| {
        matches!(m, Message::HashReject(_) | Message::Hashes { .. })
    });
    assert!(
        matches!(m, Message::HashReject(r) if r == req),
        "rate-limited block-layer HashRequest must be rejected, got {m:?}"
    );
    drop(sock);
    s.close();
}

#[test]
fn torrent_state_caps_retained_web_seed_urls() {
    let mi = Builder::new("ws.bin")
        .piece_length(16 * 1024)
        .build_bytes(&data(32 * 1024, 9))
        .unwrap();
    let c = Client::new(cfg()).unwrap();
    let mut opts = AddOptions::default();
    opts.paused = true;
    opts.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    // Supply many duplicate + distinct web seeds via AddOptions to verify TorrentState.url_list
    // is bounded and deduplicated to the active slot cap (16).
    opts.web_seeds.push("http://seed.example/0".into());
    for i in 0..40 {
        opts.web_seeds.push(format!("http://seed.example/{i}"));
    }
    let t = c.add_torrent(mi, opts).unwrap();
    assert_eq!(t.web_seeds().len(), 16);
    let exported = t.metainfo().unwrap();
    assert_eq!(exported.url_list.len(), 16);
    assert_eq!(exported.url_list[0], "http://seed.example/0");
    assert_eq!(exported.url_list[1], "http://seed.example/1");
    let resume = t.resume_data().unwrap();
    let d = akio_bittorrent::bencode::decode(&resume).unwrap();
    let list = d
        .get("url-list")
        .and_then(akio_bittorrent::bencode::Value::as_list)
        .unwrap();
    assert_eq!(list.len(), 16);
    c.close();
}
