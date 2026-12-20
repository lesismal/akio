//! The endgame asks a block of a second peer, never of the same peer twice.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use akio_bittorrent::client::{AddOptions, Client, ClientConfig, MemoryStorage};
use akio_bittorrent::metainfo::{Builder, MetaInfo};
use akio_bittorrent::mse::Policy;
use akio_bittorrent::wire::{HANDSHAKE_LEN, Handshake, Message, Parser, new_peer_id};

const BLOCK: usize = 16 * 1024;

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

fn send(s: &mut TcpStream, m: &Message) {
    s.write_all(&m.encode()).unwrap();
}

/// The next message from `s`, or `None` at its end.
fn next(s: &mut TcpStream, parser: &mut Parser) -> Option<Message> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if let Some(m) = parser.next_message().unwrap() {
            return Some(m);
        }
        match s.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => parser.feed(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::ConnectionReset => return None,
            Err(e) => panic!("{e}"),
        }
    }
}

/// One piece of four blocks and one peer: the first batch of requests takes every block, and
/// the endgame then has nothing to ask of this peer. It used to ask the same four blocks again
/// in the same batch, as the blocks picked were not yet among the peer's requests.
#[test]
fn the_endgame_does_not_ask_a_peer_twice_for_a_block() {
    let payload: Vec<u8> = (0..4 * BLOCK).map(|i| (i * 7 + i / 251) as u8).collect();
    let mi = Builder::new("endgame.bin")
        .piece_length(4 * BLOCK as u32)
        .build_bytes(&payload)
        .unwrap();
    let mi = MetaInfo::parse(&mi.to_bytes()).unwrap();
    assert_eq!(mi.info.num_pieces(), 1);

    let peer = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = Client::new(cfg()).unwrap();
    let mut o = AddOptions::default();
    o.storage = Some(Arc::new(MemoryStorage::new(mi.info.total_length)));
    o.peers = vec![peer.local_addr().unwrap()];
    let t = client.add_torrent(mi.clone(), o).unwrap();

    let (mut s, _) = peer.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut hs = [0u8; HANDSHAKE_LEN];
    s.read_exact(&mut hs).unwrap();
    assert_eq!(Handshake::parse(&hs).unwrap().info_hash, mi.info_hash);
    s.write_all(&Handshake::new(mi.info_hash, new_peer_id()).encode())
        .unwrap();
    send(&mut s, &Message::Bitfield(vec![0x80]));
    send(&mut s, &Message::Unchoke);

    // Every block asked for once; then each answered.
    let mut parser = Parser::new(1 << 20);
    let mut asked: HashMap<(u32, u32), usize> = HashMap::new();
    while asked.len() < 4 {
        let m = next(&mut s, &mut parser).expect("the connection ended before the requests");
        if let Message::Request { index, begin, .. } = m {
            *asked.entry((index, begin)).or_default() += 1;
        }
    }
    for b in 0..4u32 {
        let begin = b * BLOCK as u32;
        send(
            &mut s,
            &Message::Piece {
                index: 0,
                begin,
                data: payload[begin as usize..begin as usize + BLOCK].to_vec(),
            },
        );
    }
    // Up to the client's last word (not interested once complete, or the end of the
    // connection): any request asked twice was sent before it.
    loop {
        match next(&mut s, &mut parser) {
            None | Some(Message::NotInterested) => break,
            Some(Message::Request { index, begin, .. }) => {
                *asked.entry((index, begin)).or_default() += 1;
            }
            Some(_) => {}
        }
    }
    assert!(t.wait_complete(Duration::from_secs(10)), "{:?}", t.stats());
    assert!(asked.values().all(|&n| n == 1), "{asked:?}");
    client.close();
}
