//! `ConnInner::send_admitted_last` (ADR-207): the last output of a loop callback is written at
//! once when nothing is queued, even under the loop's cork; queued bytes, an application cork
//! and ring mode keep it in the queue, in order.
#![allow(missing_docs)]

use std::{
    io::{self, Read},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use akio_core::{Config, ConnInner, LoopLink, Task};

#[derive(Default)]
struct Link {
    wakes: AtomicUsize,
}

impl LoopLink for Link {
    fn wake_conn(&self, _id: u64) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
    fn close_conn(&self, _id: u64, _err: Option<io::Error>) {}
    fn post_task(&self, _id: u64, _task: Task) {}
}

fn conn() -> (Arc<ConnInner>, Arc<Link>, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (s, _) = l.accept().unwrap();
    s.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let a = s.local_addr().unwrap();
    let link = Arc::new(Link::default());
    let c = ConnInner::new(1, s, a, a, link.clone(), Arc::new(Config::default()));
    (c, link, peer)
}

/// Reads until `n` bytes arrived (they were written to a local socket already).
fn read_n(peer: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while out.len() < n {
        match peer.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => out.extend_from_slice(&buf[..k]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => panic!("read: {e}"),
        }
    }
    out
}

#[test]
fn written_at_once_under_the_loops_cork() {
    let (c, link, mut peer) = conn();
    c.set_corked(true);
    c.send_admitted_last(b"batch").unwrap();
    assert_eq!(c.queued_bytes(), 0, "nothing queued: written at once");
    assert_eq!(c.uncork_flush().unwrap(), 0);
    assert_eq!(read_n(&mut peer, 5), b"batch");
    assert_eq!(link.wakes.load(Ordering::SeqCst), 0);
}

#[test]
fn queued_behind_what_the_callback_queued() {
    let (c, link, mut peer) = conn();
    c.set_corked(true);
    c.send(b"first ").unwrap();
    assert_eq!(c.queued_bytes(), 6);
    c.send_admitted_last(b"second").unwrap();
    assert_eq!(c.queued_bytes(), 12, "behind queued bytes: queued");
    assert_eq!(c.uncork_flush().unwrap(), 0);
    assert_eq!(read_n(&mut peer, 12), b"first second");
    assert_eq!(link.wakes.load(Ordering::SeqCst), 0);
}

#[test]
fn an_application_cork_is_kept() {
    let (c, _link, mut peer) = conn();
    c.cork();
    c.set_corked(true);
    c.send_admitted_last(b"held").unwrap();
    assert_eq!(c.queued_bytes(), 4, "the application's cork holds it");
    c.flush().unwrap();
    assert_eq!(read_n(&mut peer, 4), b"held");
}

#[test]
fn ring_mode_leaves_it_to_the_ring() {
    let (c, _link, _peer) = conn();
    c.set_ring_sends(true);
    c.set_corked(true);
    c.send_admitted_last(b"ring").unwrap();
    assert_eq!(
        c.queued_bytes(),
        4,
        "ring sends write through the ring only"
    );
}

#[test]
fn refused_once_closing() {
    let (c, _link, _peer) = conn();
    c.close_after_send();
    assert!(c.send_admitted_last(b"late").is_err());
}
