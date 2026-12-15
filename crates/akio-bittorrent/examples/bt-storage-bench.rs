//! A torrent's own storage directory or opener (ADR-196, akit A286), for a same-run A/B:
//! `AddOptions::dir` (a `FileStorage` below the directory) against
//! `AddOptions::storage_opener` (the caller's `StorageOpener`, which makes the storage once
//! the info dictionary is known). Both feed the same storage factory and make a `FileStorage`
//! here; the opener's closure counts its calls, one per torrent.
//!
//! ```text
//! bt-storage-bench [round=1] [adds=2000] [mib=256]
//! ```
//!
//! One round in one process, the two paths alternating order with the round number (odd
//! rounds: dir first). The files go below `BT_STORAGE_DIR` if set, else `/dev/shm` when it
//! exists (tmpfs: the storage plumbing, not the disk, is measured), else the temp directory.
//! Prints:
//!
//! ```text
//! BENCH add <dir|opener> <round> <us per add>   `adds` small torrents, each into a fresh dir
//! BENCH rate <dir|opener> <round> <MiB/s>       one `mib` MiB download into a FileStorage
//! BENCH opener-calls <round> <calls>            the opener path: `adds` + 1 (once per torrent)
//! ```
//!
//! The dir path's storage factory runs once per torrent too (it makes the `FileStorage`), so
//! the two differ only in where the storage comes from.
#![allow(missing_docs)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, FileStorage, MemoryStorage, Storage, StorageOpener,
};
use akio_bittorrent::metainfo::{Builder, Info};
use akio_bittorrent::mse::Policy;

fn cfg() -> ClientConfig {
    let mut c = ClientConfig::default();
    c.listen = "127.0.0.1:0".parse().unwrap();
    c.utp = false;
    c.encryption = Policy::Disabled;
    c.dht = false;
    c.lsd = false;
    c.trackers = false;
    c
}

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

fn base(round: u32) -> PathBuf {
    let root = std::env::var("BT_STORAGE_DIR").map_or_else(
        |_| {
            let shm = PathBuf::from("/dev/shm");
            if shm.is_dir() {
                shm.join("bt-storage-bench")
            } else {
                std::env::temp_dir().join("bt-storage-bench")
            }
        },
        PathBuf::from,
    );
    let dir = root.join(format!("r{round}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let round: u32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    let adds: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
    let mib: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(256);
    let base = base(round);
    let order = if round % 2 == 0 {
        ["opener", "dir"]
    } else {
        ["dir", "opener"]
    };

    // The download's torrent, and the small torrents of the add part (each its own info hash).
    let payload = data(mib << 20, 0x9e37_79b9);
    let mi = Builder::new("bench.bin")
        .piece_length(256 * 1024)
        .build_bytes(&payload)
        .expect("torrent");
    let small: Vec<_> = (0..adds)
        .map(|i| {
            Builder::new(format!("a{i}.bin"))
                .piece_length(16 * 1024)
                .build_bytes(&data(64 * 1024, i as u32 + 1))
                .expect("small torrent")
        })
        .collect();
    let seed = Client::new(cfg()).expect("seeder");
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.clone())));
    o.seed = true;
    seed.add_torrent(mi.clone(), o).expect("seed torrent");

    // The opener path's closure counts its calls: one per torrent.
    let calls = Arc::new(AtomicU64::new(0));
    let opener = |dir: PathBuf| -> StorageOpener {
        let calls = calls.clone();
        Arc::new(move |info: &Info| {
            calls.fetch_add(1, Ordering::Relaxed);
            Arc::new(FileStorage::new(&dir, info)) as Arc<dyn Storage>
        })
    };

    // The add part: `adds` torrents, each into a fresh directory.
    for path in order {
        let c = Client::new(cfg()).expect("client");
        let t0 = Instant::now();
        for (i, mi) in small.iter().enumerate() {
            let dir = base.join(format!("{path}-add-{i}"));
            let mut o = AddOptions::default();
            if path == "opener" {
                o.storage_opener = Some(opener(dir));
            } else {
                o.dir = Some(dir);
            }
            let _t = c.add_torrent(mi.clone(), o).expect("add torrent");
        }
        let us = t0.elapsed().as_secs_f64() * 1e6 / adds as f64;
        println!("BENCH add {path} {round} {us:.1}");
        c.close();
    }

    // The download part: one transfer per path into its own directory.
    for path in order {
        let c = Client::new(cfg()).expect("leecher");
        let dir = base.join(format!("{path}-dl"));
        let mut o = AddOptions::default();
        o.peers = vec![seed.listen_addr()];
        if path == "opener" {
            o.storage_opener = Some(opener(dir.clone()));
        } else {
            o.dir = Some(dir.clone());
        }
        let t0 = Instant::now();
        let t = c.add_torrent(mi.clone(), o).expect("leech torrent");
        assert!(
            t.wait_complete(Duration::from_secs(300)),
            "{path}: {:?}",
            t.stats()
        );
        let secs = t0.elapsed().as_secs_f64();
        let got = std::fs::read(dir.join("bench.bin")).expect("the FileStorage wrote the file");
        assert!(got == payload, "{path}: the file is not the payload");
        println!("BENCH rate {path} {round} {:.1}", mib as f64 / secs);
        c.close();
    }

    println!(
        "BENCH opener-calls {round} {}",
        calls.load(Ordering::Relaxed)
    );
    seed.close();
    let _ = std::fs::remove_dir_all(&base);
}
