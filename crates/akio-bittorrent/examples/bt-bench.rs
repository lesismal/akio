//! Loopback swarm throughput: one seeder and one leecher in this process, the torrent in memory
//! (`MemoryStorage`), so the peer wire path (requests, pieces, choking, hashing on the pool) is
//! what is measured, not the disk.
//!
//! ```text
//! bt-bench [MiB=256] [rounds=5] [tcp|utp] [plain|rc4]
//! ```
//! Prints MiB/s per round and the median.
//!
//! The client's peer filter, its connection and dial bounds, the disk queue bound and limits
//! changed in place (ADR-196, akit A284) are switched on by the environment, so the same harness
//! measures them:
//! `BT_BENCH_FILTER=1` an accept-all [`PeerFilter`](akio_bittorrent::client::PeerFilter) in the
//! client configuration; `BT_BENCH_BOUNDS=1` `max_conns=2`, `max_half_open=1`,
//! `max_peers_per_torrent=2` (enough for this one-peer swarm, so every check runs);
//! `BT_BENCH_DISK_QUEUE=<bytes>` the disk queue bound; `BT_BENCH_INPLACE=1` the leecher's limits
//! and filter are replaced every 10 ms while the round's transfer runs (`Client::set_limits`,
//! `Client::set_filter`).
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{AddOptions, Client, ClientConfig, MemoryStorage, PeerFilter};
use akio_bittorrent::metainfo::Builder;
use akio_bittorrent::mse::Policy;

/// An accept-all filter that counts its calls: one per connection or dial.
fn accept_all(calls: Arc<AtomicU64>) -> PeerFilter {
    Arc::new(move |_: &SocketAddr| {
        calls.fetch_add(1, Ordering::Relaxed);
        true
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mib: usize = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(256);
    let rounds: usize = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(5);
    let utp = args.get(3).is_some_and(|a| a == "utp");
    let rc4 = args.get(4).is_some_and(|a| a == "rc4");
    let mut x = 0x9e37_79b9u32;
    let payload: Vec<u8> = (0..mib << 20)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    let env_on = |k: &str| std::env::var(k).is_ok_and(|v| v != "0" && !v.is_empty());
    let filter_on = env_on("BT_BENCH_FILTER");
    let bounds_on = env_on("BT_BENCH_BOUNDS");
    let inplace = env_on("BT_BENCH_INPLACE");
    let disk_queue: Option<u64> = std::env::var("BT_BENCH_DISK_QUEUE")
        .ok()
        .and_then(|v| v.parse().ok());
    println!("filter={filter_on} bounds={bounds_on} inplace={inplace} disk_queue={disk_queue:?}");
    let filter_calls = Arc::new(AtomicU64::new(0));
    let mi = Builder::new("bench.bin")
        .piece_length(256 * 1024)
        .build_bytes(&payload)
        .expect("torrent");
    let cfg = || {
        let mut c = ClientConfig::default();
        c.listen = "127.0.0.1:0".parse().expect("addr");
        c.dht = false;
        c.utp = utp;
        c.encryption = if rc4 {
            Policy::Require
        } else {
            Policy::Disabled
        };
        c.threads = 2;
        if filter_on {
            c.filter = Some(accept_all(filter_calls.clone()));
        }
        if bounds_on {
            c.max_conns = 2;
            c.max_half_open = 1;
            c.max_peers_per_torrent = 2;
        }
        if let Some(n) = disk_queue {
            c.disk_queue_bytes = n;
        }
        c
    };
    let seed = Client::new(cfg()).expect("seeder");
    {
        let l = seed.limits();
        println!(
            "limits max_conns={} max_half_open={} max_peers_per_torrent={} disk_queue_bytes={}",
            l.max_conns, l.max_half_open, l.max_peers_per_torrent, l.disk_queue_bytes
        );
    }
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.clone())));
    o.seed = true;
    seed.add_torrent(mi.clone(), o).expect("seed torrent");
    let mut speeds = Vec::new();
    for r in 0..rounds {
        let c = Client::new(cfg()).expect("leecher");
        let store = Arc::new(MemoryStorage::new(mi.info.total_length));
        let mut o = AddOptions::default();
        o.storage = Some(store.clone());
        o.peers = vec![seed.listen_addr()];
        let start = Instant::now();
        let t = c.add_torrent(mi.clone(), o).expect("leech torrent");
        let calls_before = filter_calls.load(Ordering::Relaxed);
        // In place: replace the limits and the filter while the transfer runs.
        let stop = Arc::new(AtomicBool::new(false));
        let changes = if inplace {
            let c2 = c.clone();
            let stop2 = stop.clone();
            let calls = filter_calls.clone();
            let h = thread::spawn(move || {
                let mut n = 0u64;
                while !stop2.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(10));
                    let mut l = c2.limits();
                    l.max_conns = if n % 2 == 0 { 3 } else { 2 };
                    l.max_half_open = if n % 2 == 0 { 2 } else { 1 };
                    l.disk_queue_bytes = if n % 2 == 0 { 64 << 20 } else { 96 << 20 };
                    c2.set_limits(l);
                    c2.set_filter(Some(accept_all(calls.clone())));
                    n += 1;
                }
                n
            });
            Some(h)
        } else {
            None
        };
        assert!(t.wait_complete(Duration::from_secs(600)), "{:?}", t.stats());
        let secs = start.elapsed().as_secs_f64();
        stop.store(true, Ordering::Relaxed);
        let changes = changes.map_or(0, |h| h.join().unwrap_or(0));
        assert!(store.snapshot() == payload);
        let calls = filter_calls.load(Ordering::Relaxed) - calls_before;
        let s = mib as f64 / secs;
        println!(
            "round {r}: {s:.1} MiB/s ({secs:.2} s, in-place changes {changes}, filter calls {calls})"
        );
        speeds.push(s);
        c.close();
    }
    speeds.sort_by(f64::total_cmp);
    println!(
        "median {:.1} MiB/s (filter calls total {})",
        speeds[speeds.len() / 2],
        filter_calls.load(Ordering::Relaxed)
    );
    seed.close();
}
