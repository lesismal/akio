//! A peer that comes back with a second connection the same way, from the same host, before the
//! seeder saw its first close (it removed the torrent and added it again): the new connection
//! replaces the old rather than being refused, which left the peer waiting out its 30 s dial
//! backoff (found by akit's `bt_stream` test of a temporary torrent asked for again at once).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{AddOptions, Client, ClientConfig, MemoryStorage, Torrent};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;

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

fn seeder() -> (Client, Torrent, MetaInfo) {
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mi = Builder::new("reconnect.bin")
        .piece_length(32 * 1024)
        .build_bytes(&payload)
        .unwrap();
    let mi = MetaInfo::parse(&mi.to_bytes()).unwrap();
    let client = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::with_data(payload)));
    let t = client.add_torrent(mi.clone(), o).unwrap();
    assert!(t.wait_complete(Duration::from_secs(10)), "seeder check");
    (client, t, mi)
}

/// A plain BitTorrent handshake for `mi` from `peer_id`, and the seeder's answer read: `true`
/// when the seeder answered its handshake, `false` when it closed the connection instead.
fn handshake(addr: SocketAddr, mi: &MetaInfo, peer_id: [u8; 20]) -> (TcpStream, bool) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut h = Vec::with_capacity(68);
    h.push(19);
    h.extend_from_slice(b"BitTorrent protocol");
    h.extend_from_slice(&[0u8; 8]);
    h.extend_from_slice(&mi.info_hash.0);
    h.extend_from_slice(&peer_id);
    s.write_all(&h).unwrap();
    let mut back = [0u8; 68];
    let answered = s.read_exact(&mut back).is_ok() && back[28..48] == mi.info_hash.0;
    (s, answered)
}

fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether the seeder has closed `s`: a read that ends (EOF or reset) rather than timing out.
fn closed(s: &mut TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return false,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return false,
            Err(_) => return true,
        }
    }
}

#[test]
fn a_peer_that_comes_back_replaces_its_old_connection() {
    let (client, t, mi) = seeder();
    let addr = client.listen_addr();
    let id = *b"-XX0001-reconnect-01";
    let (mut first, ok) = handshake(addr, &mi, id);
    assert!(ok, "the first connection is answered");
    until("the first peer", || t.peers().len() == 1);
    // The peer comes back, its first connection still open on the seeder's side.
    let (_second, ok) = handshake(addr, &mi, id);
    assert!(ok, "the second connection is answered, not refused");
    assert!(
        closed(&mut first),
        "the first connection is the one dropped"
    );
    until("one peer", || t.peers().len() == 1);
    client.close();
}
