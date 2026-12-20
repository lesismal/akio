//! A torrent's bytes read while it downloads, and file priorities (ADR-196, akit's A287).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, FilePriority, MemoryStorage, RateLimits, Torrent,
};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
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

/// Three files of `per_file` bytes each (a multiple of the piece length: no piece is shared).
fn torrent(per_file: usize) -> (MetaInfo, Vec<u8>) {
    let dir =
        std::env::temp_dir().join(format!("akio-bt-reader-{}-{per_file}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut payload = Vec::new();
    for (i, name) in ["a.bin", "b.bin", "c.bin"].iter().enumerate() {
        let d = data(per_file, i as u32 + 11);
        std::fs::write(dir.join(name), &d).unwrap();
        payload.extend(d);
    }
    let mi = Builder::new("reader")
        .piece_length(PIECE as u32)
        .build_path(&dir)
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (MetaInfo::parse(&mi.to_bytes()).unwrap(), payload)
}

fn seeder(mi: &MetaInfo, payload: &[u8], c: ClientConfig) -> Client {
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.to_vec())));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)), "seeder check");
    client
}

/// A leecher added paused, so that its priorities are in place before it asks for anything.
fn leech(mi: &MetaInfo, c: ClientConfig, peers: Vec<SocketAddr>) -> (Client, Torrent) {
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    o.peers = peers;
    o.paused = true;
    let t = client.add_torrent(mi.clone(), o).unwrap();
    (client, t)
}

fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn file_of(mi: &MetaInfo, name: &str) -> usize {
    mi.info
        .files
        .iter()
        .position(|f| f.path.last().is_some_and(|p| p == name))
        .unwrap()
}

type Read = (io::Result<Vec<u8>>, String);

fn read(r: &akio_bittorrent::client::Reader, off: u64, len: usize) -> mpsc::Receiver<Read> {
    let (tx, rx) = mpsc::channel();
    r.read_at(off, len, move |res| {
        let name = std::thread::current().name().unwrap_or("").to_owned();
        let _ = tx.send((res, name));
    });
    rx
}

#[test]
fn skipped_files_are_not_downloaded() {
    let (mi, payload) = torrent(8 * PIECE);
    let seed = seeder(&mi, &payload, cfg());
    let (client, t) = leech(&mi, cfg(), vec![seed.listen_addr()]);
    let b = file_of(&mi, "b.bin");
    let mut prio = vec![FilePriority::Skip; 3];
    prio[b] = FilePriority::High;
    t.set_file_priorities(&prio);
    assert_eq!(t.file_priorities(), prio);
    t.resume();
    until("the wanted file", || t.is_wanted_complete());
    std::thread::sleep(Duration::from_millis(300));
    let st = t.stats();
    assert_eq!(st.pieces_have, 8, "{st:?}");
    assert!(!t.is_complete());
    // Wanted again: the rest comes.
    t.set_file_priorities(&[FilePriority::Normal; 3]);
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    client.close();
    seed.close();
}

#[test]
fn a_read_asks_for_its_pieces_first_and_waits_for_them() {
    let (mi, payload) = torrent(16 * PIECE);
    // Paced, so the order the pieces come in shows.
    let mut sc = cfg();
    sc.rate_limits = RateLimits::new(Some(512 * 1024), None);
    let seed = seeder(&mi, &payload, sc);
    let (client, t) = leech(&mi, cfg(), vec![seed.listen_addr()]);
    // Nothing wanted but what is read (a temporary torrent streaming one file).
    t.set_file_priorities(&[FilePriority::Skip; 3]);
    let c = file_of(&mi, "c.bin");
    let mut r = t.reader(c).unwrap();
    assert_eq!(r.len(), 16 * PIECE as u64);
    r.set_readahead(2 * PIECE as u64);
    t.resume();
    let off = 10 * PIECE as u64 + 100;
    let (res, thread) = read(&r, off, 3000)
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    let got = res.unwrap();
    let at = mi.info.files[c].offset as usize + off as usize;
    assert_eq!(got, payload[at..at + 3000]);
    assert!(
        thread.starts_with("akio-pool"),
        "a pool thread, not {thread}"
    );
    // Its piece and the two read ahead, nothing else.
    until("the readahead", || t.stats().pieces_have == 3);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(t.stats().pieces_have, 3, "{:?}", t.stats());
    // A read of pieces had completes at once; past the end it is empty.
    let (res, _) = read(&r, off, 10)
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert_eq!(res.unwrap(), payload[at..at + 10]);
    let (res, _) = read(&r, r.len() + 5, 10)
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    assert!(res.unwrap().is_empty());
    // The file's last bytes: fewer than asked.
    let (res, _) = read(&r, r.len() - 7, 100)
        .recv_timeout(Duration::from_secs(30))
        .unwrap();
    let end = mi.info.files[c].offset as usize + r.len() as usize;
    assert_eq!(res.unwrap(), payload[end - 7..end]);
    drop(r);
    client.close();
    seed.close();
}

#[test]
fn a_waiting_read_fails_when_its_torrent_is_removed() {
    let (mi, _payload) = torrent(4 * PIECE);
    let (client, t) = leech(&mi, cfg(), Vec::new());
    t.resume();
    let r = t.reader(0).unwrap();
    let rx = read(&r, 0, 100);
    assert!(
        rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "no peer: it waits"
    );
    client.remove(&t.info_hash());
    let (res, _) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(t.reader(9).is_none());
    client.close();
}
