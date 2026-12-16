//! A torrent's trackers, peer sources, web seeds, recheck in place, and a build of chosen files
//! (M15-T35; ADR-196, akit A288): the costs the row says need none measured.
//!
//! ```text
//! bt-state-bench [state|build|recheck] [args]
//! ```
//!
//! `state`: the per-call cost of `Torrent::trackers()`, `web_seeds()` and `peers()` (state read
//! on demand) on a paused torrent with 8 trackers, 8 web seeds and 512 peers, the median of
//! 10,001 calls; the sizes of the records the caller gets (`PeerInfo`, `PeerSource`).
//! `build <dir>`: `metainfo::Builder` builds of 8 files of 32 MiB in `<dir>` (they must exist):
//! `build_path` over the directory, `build_path_files` with all 8 chosen, with 2 chosen, and with a
//! stop flag never set against no flag (same data, same run); then a build stopped 20 ms in: the
//! time from setting the flag to `MetaError::Stopped`.
//! `recheck`: `Torrent::recheck()` in place (all pieces read back) against removing the torrent
//! and adding it again (the check of a fresh add), 64 MiB in memory, piece 64 KiB, the median of
//! 5.

use std::mem::size_of;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, PeerInfo, PeerSource, TrackerState,
    WebSeedState,
};
use akio_bittorrent::metainfo::{Builder, MetaError, MetaInfo};
use akio_bittorrent::mse::Policy;

const PIECE: usize = 64 * 1024;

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
    c.listen = "127.0.0.1:0".parse().unwrap();
    c.utp = false;
    c.encryption = Policy::Disabled;
    c.dht = false;
    c.lsd = false;
    c.trackers = false;
    c.threads = 2;
    c.disk_threads = 2;
    c
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("state");
    match mode {
        "build" => build(
            args.get(1)
                .map(String::as_str)
                .unwrap_or("/tmp/bt-state-bench"),
        ),
        "recheck" => recheck(),
        _ => state(),
    }
}

/// The state reads: `trackers()`, `web_seeds()`, `peers()` per call, and the record sizes.
fn state() {
    let payload = data(1 << 20, 7);
    let mut b = Builder::new("state.bin").piece_length(PIECE as u32);
    for i in 0..8 {
        let dead = SocketAddr::from(([127, 0, 0, 1], 1));
        b = b.tracker(format!("http://{dead}/announce?t={i}"));
    }
    for i in 0..8 {
        let dead = SocketAddr::from(([127, 0, 0, 1], 1));
        b = b.web_seed(format!("http://{dead}/w{i}/"));
    }
    let mi: MetaInfo = b.build_bytes(&payload).expect("torrent");
    let client = Client::new(cfg()).expect("client");
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload)));
    o.paused = true;
    let peers: Vec<SocketAddr> = (0..512u16)
        .map(|i| SocketAddr::from(([127, 0, 0, 1], 2 + i)))
        .collect();
    let t = client.add_torrent(mi, o).expect("torrent");
    t.add_peers(&peers);
    // Let anything the paused torrent still queued (nothing should) settle.
    std::thread::sleep(Duration::from_millis(50));
    let n_trackers = t.trackers().len();
    let n_web_seeds = t.web_seeds().len();
    let n_peers = t.peers().len();

    let time = |what: &str, n: usize, f: &dyn Fn() -> usize| {
        for _ in 0..100 {
            std::hint::black_box(f());
        }
        let calls = 10_001;
        let mut v = Vec::with_capacity(calls);
        for _ in 0..calls {
            let s = Instant::now();
            std::hint::black_box(f());
            v.push(s.elapsed().as_nanos() as f64 / 1e3);
        }
        let m = median(v);
        println!("state {what} n={n} med_us={m:.3}");
    };
    time("trackers", n_trackers, &|| t.trackers().len());
    time("web_seeds", n_web_seeds, &|| t.web_seeds().len());
    time("peers", n_peers, &|| t.peers().len());
    // `peers()` is the connected peers: a seeder with 8 leechers connected.
    let payload = data(1 << 20, 8);
    let _ = &payload;
    let mi = Builder::new("p.bin")
        .piece_length(PIECE as u32)
        .build_bytes(&payload)
        .expect("torrent");
    // Nothing to download either way, so the connections stay: 8 leechers connected to one
    // holder of the torrent with no data.
    let seed = Client::new(cfg()).expect("seeder");
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    let st = seed.add_torrent(mi.clone(), o).expect("seed torrent");
    let addr = seed.listen_addr();
    let mut leeches = Vec::new();
    for _ in 0..8 {
        let c = Client::new(cfg()).expect("leecher");
        let mut o = AddOptions::default();
        o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
        o.peers = vec![addr];
        o.paused = true;
        let t = c.add_torrent(mi.clone(), o).expect("leech torrent");
        t.resume();
        leeches.push(c);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while st.peers().len() < 8 {
        assert!(Instant::now() < deadline, "leechers did not connect");
        std::thread::sleep(Duration::from_millis(20));
    }
    let n = st.peers().len();
    time("peers_connected", n, &|| st.peers().len());
    println!(
        "state sizes peer_info={} peer_source={} tracker_state={} web_seed_state={}",
        size_of::<PeerInfo>(),
        size_of::<PeerSource>(),
        size_of::<TrackerState>(),
        size_of::<WebSeedState>(),
    );
    for c in leeches {
        c.close();
    }
    seed.close();
    client.close();
}

/// The builds: `build_path`, `build_path_files` (all, chosen), and the stop flag.
fn build(dir: &str) {
    let dir = std::path::Path::new(dir);
    let files: Vec<Vec<String>> = (0..8).map(|i| vec![format!("f{i}.bin")]).collect();
    let chosen: Vec<Vec<String>> = vec![vec!["f0.bin".to_owned()], vec!["f1.bin".to_owned()]];
    let mib: u64 = (0..8)
        .map(|i| {
            dir.join(format!("f{i}.bin"))
                .metadata()
                .expect("file")
                .len()
        })
        .sum::<u64>()
        >> 20;

    let run = |what: &str, bytes: u64, f: &dyn Fn() -> Result<MetaInfo, MetaError>| {
        let s = Instant::now();
        let mi = f().expect("build");
        let ms = s.elapsed().as_secs_f64() * 1e3;
        let mibps = bytes as f64 / (ms / 1e3) / (1024.0 * 1024.0);
        println!(
            "build {what} mib={} ms={ms:.1} mibps={mibps:.0} files={}",
            bytes >> 20,
            mi.info.files.len()
        );
    };
    let total = mib << 20;
    // Warm the page cache, and the builder's own first call, before the measured builds.
    Builder::new("w")
        .piece_length(PIECE as u32)
        .build_path(dir)
        .expect("warm-up");
    let chosen_bytes = 2u64 * (total / 8);
    run("path_all", total, &|| {
        Builder::new("b").piece_length(PIECE as u32).build_path(dir)
    });
    run("files_all", total, &|| {
        Builder::new("b")
            .piece_length(PIECE as u32)
            .build_path_files(dir, &files)
    });
    run("files_chosen2", chosen_bytes, &|| {
        Builder::new("b")
            .piece_length(PIECE as u32)
            .build_path_files(dir, &chosen)
    });
    let flag = Arc::new(AtomicBool::new(false));
    run("files_all_stopflag", total, &|| {
        Builder::new("b")
            .piece_length(PIECE as u32)
            .stop_flag(flag.clone())
            .build_path_files(dir, &files)
    });
    // A build stopped part way: the time from setting the flag to `Stopped`.
    let flag = Arc::new(AtomicBool::new(false));
    let (d, f, fl) = (dir.to_path_buf(), files.clone(), flag.clone());
    let h = std::thread::spawn(move || {
        Builder::new("b")
            .piece_length(PIECE as u32)
            .stop_flag(fl)
            .build_path_files(&d, &f)
    });
    std::thread::sleep(Duration::from_millis(20));
    let s = Instant::now();
    flag.store(true, Ordering::Relaxed);
    let r = h.join().expect("build thread");
    let us = s.elapsed().as_nanos() as f64 / 1e3;
    assert!(matches!(r, Err(MetaError::Stopped)), "stopped: {r:?}");
    println!("build stopped_after_us={us:.1}");
}

/// The recheck in place against a remove and add again.
fn recheck() {
    let payload = data(64 << 20, 9);
    let mi = Builder::new("re.bin")
        .piece_length(PIECE as u32)
        .build_bytes(&payload)
        .expect("torrent");
    let pieces = mi.info.total_length.div_ceil(PIECE as u64);
    let mut inplace = Vec::new();
    let mut readd = Vec::new();
    for _ in 0..5 {
        let client = Client::new(cfg()).expect("client");
        let store = Arc::new(MemoryStorage::with_data(payload.clone()));
        let mut o = AddOptions::default();
        o.storage = Some(store.clone());
        let t = client.add_torrent(mi.clone(), o).expect("torrent");
        assert!(t.wait_complete(Duration::from_secs(30)), "complete");
        let before = t.stats().pieces_checked;
        let s = Instant::now();
        assert!(t.recheck());
        let deadline = Instant::now() + Duration::from_secs(60);
        while t.stats().pieces_checked < before + pieces as u64 {
            assert!(Instant::now() < deadline, "recheck timed out");
            std::thread::sleep(Duration::from_micros(100));
        }
        inplace.push(s.elapsed().as_secs_f64() * 1e3);
        // The check of a fresh add: removed, added again, the check to its end.
        client.remove(&t.info_hash());
        let s = Instant::now();
        let mut o = AddOptions::default();
        o.storage = Some(store);
        let t2 = client.add_torrent(mi.clone(), o).expect("torrent");
        assert!(t2.wait_complete(Duration::from_secs(30)), "complete");
        readd.push(s.elapsed().as_secs_f64() * 1e3);
        client.close();
    }
    let mibps = |ms: f64| (64.0 * 1024.0) / (ms / 1e3) / 1024.0;
    let m = median(inplace.clone());
    println!(
        "recheck inplace ms={m:.1} mibps={:.0} pieces={pieces}",
        mibps(m)
    );
    let m = median(readd);
    println!(
        "recheck readd ms={m:.1} mibps={:.0} pieces={pieces}",
        mibps(m)
    );
}
