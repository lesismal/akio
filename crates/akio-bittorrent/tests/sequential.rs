//! A torrent's sequential download and the bytes of each file it has (ADR-199, akit's A320).

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, FilePriority, MemoryStorage, Torrent, TorrentEvent,
};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;
use akio_bittorrent::wire::allowed_fast_set;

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
    // One disk thread: the seeder reads the blocks asked for, and the leecher checks the pieces
    // it gets, one at a time in the order they come. With several, the pieces finish in the
    // order their jobs do: one held up a few milliseconds (preempted, or waiting for the
    // torrent's lock) is overtaken by every piece that comes meanwhile, and a 100-piece
    // download over loopback takes some 20 ms, so dozens of them. That is the order the disk
    // threads run in, not the order the picker asks in, which these tests check.
    c.disk_threads = 1;
    c
}

/// Files of the given sizes, built from a directory (sorted by name: `f0`, `f1`, ...).
fn torrent(sizes: &[usize], tag: &str) -> (MetaInfo, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!("akio-bt-seq-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut payload = Vec::new();
    for (i, &n) in sizes.iter().enumerate() {
        let d = data(n, i as u32 + 7);
        std::fs::write(dir.join(format!("f{i}")), &d).unwrap();
        payload.extend(d);
    }
    let mi = Builder::new("seq")
        .piece_length(PIECE as u32)
        .build_path(&dir)
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (MetaInfo::parse(&mi.to_bytes()).unwrap(), payload)
}

fn seeder(mi: &MetaInfo, payload: &[u8]) -> Client {
    let client = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.to_vec())));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)), "seeder check");
    client
}

/// A leecher that records the pieces it verifies, in order.
fn leecher(
    mi: &MetaInfo,
    from: SocketAddr,
    sequential: bool,
) -> (Client, Torrent, Arc<MemoryStorage>, Arc<Mutex<Vec<u32>>>) {
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut c = cfg();
    let o2 = order.clone();
    c.on_event = Some(Arc::new(move |_, e: &TorrentEvent| {
        if let TorrentEvent::PieceVerified(i) = e {
            o2.lock().unwrap().push(*i);
        }
    }));
    let client = Client::new(c).unwrap();
    let store = Arc::new(MemoryStorage::new(mi.info.total_length));
    let mut o = AddOptions::default();
    o.storage = Some(store.clone());
    o.peers = vec![from];
    o.sequential = sequential;
    o.paused = !sequential;
    let t = client.add_torrent(mi.clone(), o).unwrap();
    (client, t, store, order)
}

fn wait_events(order: &Mutex<Vec<u32>>, n: usize) -> Vec<u32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let v = order.lock().unwrap().clone();
        if v.len() >= n || Instant::now() >= deadline {
            return v;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The verified pieces less those the seeder let the leecher take while choked (BEP 6's
/// allowed-fast set, taken before the unchoke whatever the order).
fn unfast(mi: &MetaInfo, order: &[u32]) -> Vec<u32> {
    let fast = allowed_fast_set(
        &mi.info_hash,
        "127.0.0.1".parse().unwrap(),
        mi.info.num_pieces() as u32,
        10,
    );
    order
        .iter()
        .copied()
        .filter(|i| !fast.contains(i))
        .collect()
}

/// `pieces` less those of the fast set, in the order given.
fn expected(mi: &MetaInfo, pieces: impl Iterator<Item = u32>) -> Vec<u32> {
    let all: Vec<u32> = pieces.collect();
    unfast(mi, &all)
}

#[test]
fn a_sequential_download_takes_the_pieces_in_order() {
    let (mi, payload) = torrent(&[100 * PIECE + 1234], "order");
    let n = mi.info.num_pieces();
    let seed = seeder(&mi, &payload);
    let (client, t, store, order) = leecher(&mi, seed.listen_addr(), true);
    assert!(t.is_sequential());
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    let order = wait_events(&order, n);
    assert_eq!(order.len(), n);
    let rest = unfast(&mi, &order);
    assert!(rest.len() >= n - 10);
    // One peer and one disk thread on each side: the pieces finish in the order they are asked
    // for, so in order but for the pieces of the fast set, which leave gaps.
    assert_eq!(rest, expected(&mi, 0..n as u32), "{order:?}");
    assert!(t.pieces().iter().all(|&h| h));
    assert_eq!(t.file_progress(), vec![mi.info.total_length]);
    client.close();
    seed.close();
}

#[test]
fn a_high_priority_file_first_then_the_rest_in_order() {
    // Three files of 40 pieces; the last is high: its pieces come first, in order.
    let (mi, payload) = torrent(&[40 * PIECE, 40 * PIECE, 40 * PIECE], "prio");
    let n = mi.info.num_pieces();
    let seed = seeder(&mi, &payload);
    let (client, t, store, order) = leecher(&mi, seed.listen_addr(), false);
    // Added paused and not in order: set both before it asks for anything.
    assert!(!t.is_sequential());
    t.set_sequential(true);
    t.set_file_priorities(&[
        FilePriority::Normal,
        FilePriority::Normal,
        FilePriority::High,
    ]);
    t.resume();
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert!(store.snapshot() == payload);
    let order = wait_events(&order, n);
    assert_eq!(order.len(), n);
    let rest = unfast(&mi, &order);
    // The high file's pieces in order, then the rest in order (the fast set aside).
    assert_eq!(
        rest,
        expected(&mi, (80..n as u32).chain(0..80)),
        "{order:?}"
    );
    // Off again: still true until set.
    t.set_sequential(false);
    assert!(!t.is_sequential());
    client.close();
    seed.close();
}

#[test]
fn file_progress_counts_the_bytes_of_pieces_had() {
    // Files across piece bounds: f0 ends inside piece 2, f1 is inside piece 2, f2 starts there.
    let sizes = [2 * PIECE + 100, 1000, 3 * PIECE];
    let (mi, payload) = torrent(&sizes, "progress");
    let lens: Vec<u64> = mi.info.files.iter().map(|f| f.length).collect();
    assert_eq!(lens, sizes.iter().map(|&n| n as u64).collect::<Vec<_>>());
    // Before anything is had: zero for every file.
    let seed = seeder(&mi, &payload);
    let (client, t, _store, _order) = leecher(&mi, seed.listen_addr(), false);
    assert_eq!(t.file_progress(), vec![0, 0, 0]);
    assert_eq!(t.pieces(), vec![false; mi.info.num_pieces()]);
    // Skip f2: f0 and f1 are had (pieces 0..=2), and of f2 only what piece 2 holds of it.
    t.set_file_priorities(&[
        FilePriority::Normal,
        FilePriority::Normal,
        FilePriority::Skip,
    ]);
    t.resume();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !t.is_wanted_complete() {
        assert!(Instant::now() < deadline, "{:?}", t.stats());
        std::thread::sleep(Duration::from_millis(20));
    }
    let pieces = t.pieces();
    assert!(pieces[..3].iter().all(|&h| h), "{pieces:?}");
    let in_piece_2 = 3 * PIECE as u64 - (2 * PIECE as u64 + 100 + 1000);
    let p = t.file_progress();
    assert_eq!(p[0], lens[0]);
    assert_eq!(p[1], lens[1]);
    let had_of_f2 = pieces[3..].iter().filter(|&&h| h).count() as u64 * PIECE as u64;
    assert_eq!(p[2], in_piece_2 + had_of_f2, "{pieces:?}");
    // All of it.
    t.set_file_priorities(&[]);
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert_eq!(t.file_progress(), lens);
    client.close();
    seed.close();
}

#[test]
fn a_magnet_has_no_progress_before_its_info() {
    let client = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.sequential = true;
    let t = client
        .add_magnet(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
            o,
        )
        .unwrap();
    assert!(t.is_sequential());
    assert!(t.file_progress().is_empty());
    assert!(t.pieces().is_empty());
    client.close();
}
