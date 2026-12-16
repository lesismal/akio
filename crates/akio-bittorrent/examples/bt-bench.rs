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
//!
//! The client on the caller's engine (ADR-196, akit A283) is `BT_BENCH_ENGINE=1`: one started engine
//! (two UDP client threads and two client threads, as a client's own engine) for the seeder and the
//! leechers; with it uTP's first datagram to a peer goes through `UdpBinding::send_to`.
//!
//! The sequential download (ADR-199, akit A320) is measured the same way: `BT_BENCH_SEQUENTIAL=1`
//! adds the leecher with `AddOptions::sequential` (in-order pick) instead of rarest first, and
//! `BT_BENCH_FILES=<n>` makes the torrent `n` equal files (each file's bytes had are then
//! reported: the round line adds how many files completed in index order, when the first one
//! did, and what `Torrent::file_progress()` returns for the completed torrent and costs per
//! call).
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use akio::Engine;

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, EventFn, MemoryStorage, PeerFilter, TorrentEvent,
};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;

/// An accept-all filter that counts its calls: one per connection or dial.
fn accept_all(calls: Arc<AtomicU64>) -> PeerFilter {
    Arc::new(move |_: &SocketAddr| {
        calls.fetch_add(1, Ordering::Relaxed);
        true
    })
}

/// When each file's bytes are all had (`BT_BENCH_FILES`): the pieces a file with data spans,
/// how many of them are still unverified, the time its last one was verified and the
/// transfer's start. Empty and padding files have no pieces and are not tracked here.
struct Files {
    ranges: Vec<(u32, u32)>,
    remaining: Vec<u32>,
    done: Vec<Option<Duration>>,
    start: Instant,
}

/// The inclusive piece range of every file with data, in `Info::files` order.
fn piece_ranges(mi: &MetaInfo) -> Vec<(u32, u32)> {
    let pl = u64::from(mi.info.piece_length);
    mi.info
        .files
        .iter()
        .filter(|f| f.length > 0)
        .map(|f| {
            (
                (f.offset / pl) as u32,
                ((f.offset + f.length - 1) / pl) as u32,
            )
        })
        .collect()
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
    let seq = env_on("BT_BENCH_SEQUENTIAL");
    // The client on a caller's engine (ADR-196, akit A283): one started engine for the seeder and
    // the leechers, instead of each client's own; `udp_client_threads` so the client's
    // `Engine::bind_udp` (its uTP socket) works, `client_threads` for its dials, as the client's
    // own engine has.
    let caller_engine = env_on("BT_BENCH_ENGINE");
    let engine: Option<Arc<Engine>> = if caller_engine {
        let e = Engine::builder()
            .udp_client_threads(2)
            .client_threads(2)
            .build()
            .expect("caller engine");
        e.start().expect("start caller engine");
        Some(Arc::new(e))
    } else {
        None
    };
    let files: usize = std::env::var("BT_BENCH_FILES")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 1)
        .unwrap_or(1);
    println!(
        "filter={filter_on} bounds={bounds_on} inplace={inplace} disk_queue={disk_queue:?} sequential={seq} files={files} engine={caller_engine}"
    );
    let filter_calls = Arc::new(AtomicU64::new(0));
    let mi = if files > 1 {
        let per = mib / files;
        let mut v = Vec::with_capacity(files);
        let mut off = 0usize;
        for i in 0..files {
            let n = if i + 1 == files {
                (mib << 20) - off
            } else {
                per << 20
            };
            v.push((vec![format!("f{i}")], payload[off..off + n].to_vec()));
            off += n;
        }
        Builder::new("bench")
            .piece_length(256 * 1024)
            .build_files(&v)
            .expect("torrent")
    } else {
        Builder::new("bench.bin")
            .piece_length(256 * 1024)
            .build_bytes(&payload)
            .expect("torrent")
    };
    let cfg = |events: Option<EventFn>| {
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
        c.on_event = events;
        if let Some(e) = &engine {
            c.engine = Some(e.clone());
        }
        c
    };
    let seed = Client::new(cfg(None)).expect("seeder");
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
        let files_state = if files > 1 {
            let ranges = piece_ranges(&mi);
            Some(Arc::new(Mutex::new(Files {
                remaining: ranges
                    .iter()
                    .map(|&(lo, hi)| hi - lo + 1)
                    .collect::<Vec<u32>>(),
                done: vec![None; ranges.len()],
                ranges,
                start: Instant::now(),
            })))
        } else {
            None
        };
        let ev: Option<EventFn> = files_state.as_ref().map(|fs| {
            let fs = fs.clone();
            Arc::new(move |_, e: &TorrentEvent| {
                if let TorrentEvent::PieceVerified(p) = e {
                    let p = *p;
                    let mut f = fs.lock().unwrap();
                    for i in 0..f.ranges.len() {
                        if p >= f.ranges[i].0 && p <= f.ranges[i].1 && f.remaining[i] > 0 {
                            f.remaining[i] -= 1;
                            if f.remaining[i] == 0 {
                                f.done[i] = Some(f.start.elapsed());
                            }
                        }
                    }
                }
            }) as EventFn
        });
        let c = Client::new(cfg(ev)).expect("leecher");
        let store = Arc::new(MemoryStorage::new(mi.info.total_length));
        let mut o = AddOptions::default();
        o.storage = Some(store.clone());
        o.peers = vec![seed.listen_addr()];
        o.sequential = seq;
        if let Some(fs) = &files_state {
            fs.lock().unwrap().start = Instant::now();
        }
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
        let extra = files_state.as_ref().map_or_else(String::new, |fs| {
            let f = fs.lock().unwrap();
            let pct: Vec<f64> = f
                .done
                .iter()
                .map(|d| d.map_or(100.0, |t| 100.0 * t.as_secs_f64() / secs))
                .collect();
            let in_order = if pct.is_empty() {
                0
            } else {
                1 + pct[1..].iter().zip(pct.iter()).filter(|(a, b)| a > b).count()
            };
            let first = pct.first().copied().unwrap_or(0.0);
            let lens: Vec<u64> = mi.info.files.iter().map(|x| x.length).collect();
            let ok = t.file_progress() == lens;
            let t0 = Instant::now();
            for _ in 0..500 {
                black_box(t.file_progress());
            }
            let us = t0.elapsed().as_secs_f64() * 1e6 / 500.0;
            format!(
                ", files in order {in_order}/{files}, first file at {first:.0}% of the time, file_progress {} {us:.1} us",
                if ok { "ok" } else { "BAD" }
            )
        });
        let calls = filter_calls.load(Ordering::Relaxed) - calls_before;
        let s = mib as f64 / secs;
        println!(
            "round {r}: {s:.1} MiB/s ({secs:.2} s, in-place changes {changes}, filter calls {calls}{extra})"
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
