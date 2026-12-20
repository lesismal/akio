//! A peer cannot place blocks it was not asked for, and one whose data fails the hash check is
//! dropped and banned.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use akio_bittorrent::client::{AddOptions, Client, ClientConfig, MemoryStorage, Torrent};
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

/// A torrent of one piece of four blocks, its payload, and the client's connection to a
/// peer that has it all, past the handshake, unchoked, with the four requests read.
fn setup() -> (Client, Torrent, MetaInfo, Vec<u8>, TcpStream, Parser) {
    let payload: Vec<u8> = (0..4 * BLOCK).map(|i| (i * 13 + i / 97) as u8).collect();
    let mi = Builder::new("bad.bin")
        .piece_length(4 * BLOCK as u32)
        .build_bytes(&payload)
        .unwrap();
    let mi = MetaInfo::parse(&mi.to_bytes()).unwrap();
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
    s.write_all(&Handshake::new(mi.info_hash, new_peer_id()).encode())
        .unwrap();
    send(&mut s, &Message::Bitfield(vec![0x80]));
    send(&mut s, &Message::Unchoke);
    let mut parser = Parser::new(1 << 20);
    let mut asked = 0;
    while asked < 4 {
        let m = next(&mut s, &mut parser).expect("the connection ended before the requests");
        if matches!(m, Message::Request { .. }) {
            asked += 1;
        }
    }
    (client, t, mi, payload, s, parser)
}

#[test]
fn blocks_not_asked_for_are_ignored() {
    let (client, t, _, payload, mut s, mut parser) = setup();
    // Half a block at block 0's offset (asked for whole), and a block at an offset never
    // asked for: neither may take block 0's place.
    let junk = vec![0xAAu8; BLOCK / 2];
    send(
        &mut s,
        &Message::Piece {
            index: 0,
            begin: 0,
            data: junk.clone(),
        },
    );
    send(
        &mut s,
        &Message::Piece {
            index: 0,
            begin: 100,
            data: junk,
        },
    );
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
    assert!(t.wait_complete(Duration::from_secs(10)), "{:?}", t.stats());
    assert_eq!(t.stats().hash_fails, 0);
    while let Some(m) = next(&mut s, &mut parser) {
        if matches!(m, Message::NotInterested) {
            break;
        }
    }
    client.close();
}

#[test]
fn a_peer_that_sends_a_bad_piece_alone_is_banned() {
    let (client, t, mi, _, mut s, mut parser) = setup();
    for b in 0..4u32 {
        send(
            &mut s,
            &Message::Piece {
                index: 0,
                begin: b * BLOCK as u32,
                data: vec![0x55; BLOCK],
            },
        );
    }
    // The piece fails, and the client drops the peer.
    let deadline = Instant::now() + Duration::from_secs(10);
    while next(&mut s, &mut parser).is_some() {
        assert!(Instant::now() < deadline, "the bad peer was not dropped");
    }
    assert_eq!(t.stats().hash_fails, 1);
    // Coming back from the same address is refused.
    let mut again = TcpStream::connect(client.listen_addr()).unwrap();
    again
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    again
        .write_all(&Handshake::new(mi.info_hash, new_peer_id()).encode())
        .unwrap();
    let mut parser = Parser::new(1 << 20);
    let mut hs = [0u8; HANDSHAKE_LEN];
    let refused = match again.read_exact(&mut hs) {
        Err(_) => true,
        Ok(()) => loop {
            match next(&mut again, &mut parser) {
                None => break true,
                Some(Message::Request { .. } | Message::Interested) => break false,
                Some(_) => {}
            }
        },
    };
    assert!(refused, "a banned address was let back in");
    client.close();
}
