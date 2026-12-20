//! A magnet link's own storage directory, or storage made by an opener, once its info
//! dictionary arrives (ADR-196, akit's A286).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use akio_bittorrent::client::{
    AddOptions, Client, ClientConfig, MemoryStorage, Storage, StorageOpener,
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
    c.filter = Some(Arc::new(|_: &std::net::SocketAddr| true));
    c.listen = "127.0.0.1:0".parse().unwrap();
    c.utp = false;
    c.encryption = Policy::Disabled;
    c.dht = false;
    c.lsd = false;
    c.trackers = false;
    c
}

fn swarm() -> (MetaInfo, Vec<u8>, Client) {
    let payload = data(300_000, 21);
    let files = vec![
        (vec!["a.txt".to_owned()], payload[..100_000].to_vec()),
        (
            vec!["dir".to_owned(), "b.bin".to_owned()],
            payload[100_000..].to_vec(),
        ),
    ];
    let mi = Builder::new("multi")
        .piece_length(16 * 1024)
        .build_files(&files)
        .unwrap();
    let seed = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload.clone())));
    let t = seed.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)));
    (mi, payload, seed)
}

#[test]
fn a_magnet_link_downloads_into_its_own_directory() {
    let (mi, payload, seed) = swarm();
    let base = std::env::temp_dir().join(format!("akio-bt-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let mut c = cfg();
    c.data_dir = base.join("default");
    let client = Client::new(c).unwrap();
    let mut o = AddOptions::default();
    o.dir = Some(base.join("category"));
    let magnet = format!("{}&x.pe={}", mi.magnet(), seed.listen_addr());
    let t = client.add_magnet(&magnet, o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    let a = std::fs::read(base.join("category/multi/a.txt")).unwrap();
    let b = std::fs::read(base.join("category/multi/dir/b.bin")).unwrap();
    assert_eq!(a, payload[..100_000]);
    assert_eq!(b, payload[100_000..]);
    assert!(!base.join("default").exists(), "written below data_dir");
    client.close();
    seed.close();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_storage_opener_is_called_with_the_info() {
    let (mi, payload, seed) = swarm();
    let calls = Arc::new(AtomicUsize::new(0));
    let made: Arc<Mutex<Option<Arc<MemoryStorage>>>> = Arc::default();
    let (c2, m2) = (calls.clone(), made.clone());
    let opener: StorageOpener = Arc::new(move |info| {
        c2.fetch_add(1, Ordering::Relaxed);
        assert_eq!(info.name, "multi");
        let s = Arc::new(MemoryStorage::new(info.total_length));
        *m2.lock().unwrap() = Some(s.clone());
        s as Arc<dyn Storage>
    });
    let client = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage_opener = Some(opener);
    let magnet = format!("{}&x.pe={}", mi.magnet(), seed.listen_addr());
    let t = client.add_magnet(&magnet, o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(30)), "{:?}", t.stats());
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let store = made.lock().unwrap().clone().unwrap();
    assert!(store.snapshot() == payload);
    client.close();
    seed.close();
}
