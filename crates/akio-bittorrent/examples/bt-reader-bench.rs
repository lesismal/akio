//! Streaming one torrent's file through `Reader` (`Torrent::reader`, ADR-196, akit A287) while it
//! downloads, at a paced seeder (M15-T33): one file, one torrent, an in-memory seeder whose
//! upload is rate-limited, a leecher reading the file in order. Prints the time to the first byte
//! and to each range (ms from the start of the download), or with `plain` the time to the whole
//! file without a reader (for comparison).
//!
//! ```text
//! bt-reader-bench [reader|plain] [MiB=32] [range-KiB=4096] [rate-KiB/s=16384]
//! ```
//!
//! `reader`: a 1-byte read first (its piece must be had), then the ranges of `range-KiB` in
//! order, each read issued after the previous one answered; `plain`: `wait_complete` with no
//! reader. The torrent is in memory (`MemoryStorage`) both ends; the seeder's rate limit is
//! `RateLimits::new(Some(rate * 1024), None)`. The leecher is added paused, so the reader is in
//! place before anything is asked for; the clock starts at `resume()`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{AddOptions, Client, ClientConfig, MemoryStorage, RateLimits};
use akio_bittorrent::metainfo::Builder;
use akio_bittorrent::mse::Policy;

const PIECE: usize = 64 * 1024;

fn data(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9u32;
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
    c
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("reader");
    let mib: usize = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(32);
    let range: usize = args
        .get(2)
        .and_then(|a| a.parse::<usize>().ok())
        .map(|k| k << 10)
        .unwrap_or(4 << 20);
    let rate: u64 = args.get(3).and_then(|a| a.parse().ok()).unwrap_or(16384);

    let payload = data(mib << 20);
    // One file, "bench.bin" (no directory: build_bytes gives a single-file torrent).
    let mi = Builder::new("bench.bin")
        .piece_length(PIECE as u32)
        .build_bytes(&payload)
        .expect("torrent");

    // The seeder: all of the data in memory, its upload rate limited (the pace).
    let mut sc = cfg();
    sc.rate_limits = RateLimits::new(Some(rate * 1024), None);
    let seed = Client::new(sc).expect("seeder");
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.clone())));
    let st = seed.add_torrent(mi.clone(), o).expect("seed torrent");
    assert!(st.wait_complete(Duration::from_secs(10)), "seeder check");
    let addr: SocketAddr = seed.listen_addr();

    // The leecher: added paused so the reader exists before it asks for anything.
    let leech = Client::new(cfg()).expect("leecher");
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    o.peers = vec![addr];
    o.paused = true;
    let t = leech.add_torrent(mi.clone(), o).expect("leech torrent");

    if mode == "plain" {
        let start = Instant::now();
        t.resume();
        assert!(t.wait_complete(Duration::from_secs(600)), "{:?}", t.stats());
        let ms = start.elapsed().as_secs_f64() * 1e3;
        println!("plain complete_ms {ms:.1}");
        leech.close();
        seed.close();
        return;
    }

    let r = t.reader(0).expect("reader");
    let total = mi.info.total_length as usize;
    let ranges = total.div_ceil(range);
    let (tx, rx) = mpsc::channel::<(usize, f64)>();
    let start = Instant::now();
    t.resume();

    // The first byte: a 1-byte read at offset 0 (its piece must be downloaded).
    {
        let tx2 = tx.clone();
        r.read_at(0, 1, move |res| {
            res.expect("first byte");
            let _ = tx2.send((usize::MAX, start.elapsed().as_secs_f64() * 1e3));
        });
    }
    let mut first_byte_ms = f64::NAN;
    while first_byte_ms.is_nan() {
        let (k, ms) = rx
            .recv_timeout(Duration::from_secs(60))
            .expect("first byte");
        if k == usize::MAX {
            first_byte_ms = ms;
        }
    }
    // The ranges, in order, each issued after the one before has answered.
    let mut each = Vec::with_capacity(ranges);
    for k in 0..ranges {
        let off = (k * range) as u64;
        let len = range.min(total - k * range);
        let (txk, rxk) = mpsc::channel::<f64>();
        r.read_at(off, len, move |res| {
            let got = res.expect("range");
            assert_eq!(got.len(), len, "range length");
            let _ = txk.send(start.elapsed().as_secs_f64() * 1e3);
        });
        let ms = rxk.recv_timeout(Duration::from_secs(600)).expect("range");
        each.push(ms);
    }
    let list: Vec<String> = each.iter().map(|x| format!("{x:.1}")).collect();
    println!(
        "reader first_byte_ms {first_byte_ms:.1} each_ms {} total_ms {:.1} ranges {ranges}",
        list.join(","),
        each.last().copied().unwrap_or(f64::NAN)
    );
    drop(r);
    leech.close();
    seed.close();
}
