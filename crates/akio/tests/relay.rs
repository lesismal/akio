//! The relay helper and its primitives (ADR-191): `Relay` / `Pending` / `relay::dial`, queue
//! thresholds (`on_queued_below`) and read holds by reason (`hold_reads_for`). On the backend
//! under test (epoll/kqueue, io_uring with `AKIO_TEST_BACKEND=uring`; event loops with
//! `AKIO_DEFAULT_SCHEDULING=event-loops`).
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    io::{ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use akio::relay::{self, End, Pending, RelayConfig};
use akio::{Config, Conn, DialOptions, Engine, Handler, HoldBy, Listener, fn_acceptor};

const T: Duration = Duration::from_secs(20);

/// The body: a cycle of a prime length, so that a byte lost, repeated or moved shows.
fn byte(i: usize) -> u8 {
    (i % 251) as u8
}

/// The client side of a relay: its first read is `HEAD` (a request) and what follows; the rest
/// goes to the upstream through `Pending`.
struct Client {
    pending: Option<Arc<Pending>>,
    cfg: RelayConfig,
    tx: Arc<Mutex<mpsc::Sender<Opening>>>,
    /// The most bytes seen queued for the upstream after a forward.
    peak: Arc<AtomicUsize>,
}

impl Handler for Client {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let p = match &self.pending {
            Some(p) => p.clone(),
            None => {
                let rest = data.strip_prefix(b"HEAD").expect("a request first");
                let p = Pending::of(c, self.cfg.clone());
                p.forward(rest);
                self.pending = Some(p.clone());
                let _ = self.tx.lock().unwrap().send((c.clone(), p));
                return;
            }
        };
        p.forward(data);
        if let Some(r) = p.relay() {
            self.peak
                .fetch_max(r.conn(End::B).queued_bytes(), Ordering::Relaxed);
        }
    }

    fn on_eof(&mut self, c: &Conn<Self>) {
        match &self.pending {
            Some(p) => p.eof(),
            None => c.close_after_send(),
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        if let Some(p) = &self.pending {
            p.closed();
        }
    }
}

/// A client connection that sent its request, and its side of the relay.
type Opening = (Conn<Client>, Arc<Pending>);
type Opened = mpsc::Receiver<Opening>;

fn engine(cfg: RelayConfig, peak: Arc<AtomicUsize>) -> (Engine, Opened) {
    let (tx, rx) = mpsc::channel();
    let tx = Arc::new(Mutex::new(tx));
    let e = Engine::builder()
        .config({
            let mut v = Config::default();
            v.shutdown_timeout = Duration::from_millis(300);
            v
        })
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(common::backend())
                .threads(4)
                .serve(fn_acceptor(move |_c: &Conn<Client>| Client {
                    pending: None,
                    cfg: cfg.clone(),
                    tx: tx.clone(),
                    peak: peak.clone(),
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    (e, rx)
}

fn connect(e: &Engine) -> TcpStream {
    let s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s.set_write_timeout(Some(T)).unwrap();
    s
}

fn wait(mut f: impl FnMut() -> bool, what: &str) {
    let end = Instant::now() + T;
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// An upstream that reads only once its writes went through (an echo server writing back each
/// read with a blocking `write_all`): without the relay marking both sides relayed, the engine's
/// write backpressure would stop reading its replies while it waits for us.
#[test]
fn relay_through_an_echo_upstream_does_not_deadlock() {
    const SIZE: usize = 16 << 20;
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let echo = thread::spawn(move || {
        let (mut s, _) = up.accept().unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = common::read_retry(&mut s, &mut buf).unwrap();
            if n == 0 {
                break;
            }
            s.write_all(&buf[..n]).unwrap();
        }
    });
    let (e, opened) = engine(RelayConfig::default().watermark(64 << 10), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEAD").unwrap();
    let (_, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(&e, up_addr, DialOptions::default(), pending, |err| {
        panic!("dial: {err}")
    });
    let mut w = client.try_clone().unwrap();
    let writer = thread::spawn(move || {
        let mut buf = vec![0u8; 256 << 10];
        let mut off = 0;
        while off < SIZE {
            let n = buf.len().min(SIZE - off);
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = byte(off + i);
            }
            w.write_all(&buf[..n]).unwrap();
            off += n;
        }
    });
    let mut buf = vec![0u8; 64 << 10];
    let mut got = 0;
    while got < SIZE {
        let n = common::read_retry(&mut client, &mut buf).unwrap();
        assert!(n > 0, "closed after {got} bytes");
        for (i, b) in buf[..n].iter().enumerate() {
            assert_eq!(*b, byte(got + i), "byte {} differs", got + i);
        }
        got += n;
    }
    writer.join().unwrap();
    // The client's FIN goes on to the upstream after what was relayed; the echo ends and
    // closes, and that closes the client.
    client.shutdown(Shutdown::Write).unwrap();
    echo.join().unwrap();
    assert_eq!(common::read_retry(&mut client, &mut buf).unwrap(), 0);
}

/// An upstream that never reads: the bytes queued for it stay within the high watermark plus
/// one round of reads, and the relay holds the client. Its release then leaves an application
/// hold standing.
#[test]
fn a_peer_that_never_reads_bounds_the_backlog_and_holds_stack() {
    const HIGH: usize = 64 << 10;
    // Small socket buffers at the test's ends: what the kernel takes stays small whatever the
    // host's TCP autotuning allows (Linux grows a loopback send buffer up to tcp_wmem's max).
    let up = common::small_buffer_listener();
    let up_addr = up.local_addr().unwrap();
    let peak = Arc::new(AtomicUsize::new(0));
    let (e, opened) = engine(RelayConfig::default().watermark(HIGH), peak.clone());
    let mut client = connect(&e);
    common::small_buffers(&client);
    client.write_all(b"HEAD").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(
        &e,
        up_addr,
        DialOptions::default(),
        pending.clone(),
        |err| panic!("dial: {err}"),
    );
    let (mut upstream, _) = up.accept().unwrap();
    upstream.set_read_timeout(Some(T)).unwrap();
    wait(|| pending.relay().is_some(), "the relay");
    let relay = pending.relay().unwrap();

    // Push until the kernel buffers are full too: writes then stall.
    client
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let chunk = vec![7u8; 64 << 10];
    let mut sent = 0usize;
    loop {
        match client.write(&chunk) {
            Ok(n) => sent += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => panic!("write: {e}"),
        }
        assert!(sent < 256 << 20, "the relay never held the client");
    }
    assert!(relay.holding(End::A), "the relay holds the client");
    assert!(c.inner().reads_held_by(HoldBy::Relay));
    let read = Config::default().read_buffer;
    let peak_now = peak.load(Ordering::Relaxed);
    assert!(
        peak_now <= HIGH + 16 * read,
        "{peak_now} bytes queued for the upstream (bound {})",
        HIGH + 16 * read
    );
    let queued = relay.conn(End::B).queued_bytes();
    assert!(queued <= HIGH + 16 * read, "{queued} bytes queued");

    // The application holds the client too; the upstream starts reading: the relay lets go,
    // the application's hold stands.
    c.hold_reads(true);
    let mut buf = vec![0u8; 256 << 10];
    let mut got = 0usize;
    wait(
        || {
            if !relay.holding(End::A) {
                return true;
            }
            got += common::read_retry(&mut upstream, &mut buf).unwrap();
            false
        },
        "the relay's release",
    );
    assert!(c.inner().reads_held_by(HoldBy::User));
    assert!(!c.inner().reads_held_by(HoldBy::Relay));
    assert!(c.inner().read_held(), "the application's hold stands");
    // Nothing more is read from the client while the application holds it: the upstream gets
    // what was queued, then nothing.
    upstream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    loop {
        match upstream.read(&mut buf) {
            Ok(0) => panic!("upstream closed"),
            Ok(n) => got += n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => panic!("read: {e}"),
        }
    }
    assert!(got < sent, "reads stayed held ({got} of {sent})");
    // Released: the rest arrives.
    c.hold_reads(false);
    upstream.set_read_timeout(Some(T)).unwrap();
    while got < sent {
        let n = common::read_retry(&mut upstream, &mut buf).unwrap();
        assert!(n > 0);
        got += n;
    }
    assert_eq!(got, sent);
    // The relay counts a chunk after its send returns, on the client's I/O thread: on io_uring
    // the upstream can have the bytes before the count is added.
    wait(
        || relay.bytes(End::A) == sent as u64,
        "the relayed byte count",
    );
    assert_eq!(relay.bytes(End::A), sent as u64);
}

/// Bytes read before the upstream opened go first, in order, then what the client sent while
/// it waited (held in the kernel meanwhile).
#[test]
fn pending_sends_early_data_first_in_order() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let (e, opened) = engine(RelayConfig::default(), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEADearly-").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    assert!(c.inner().reads_held_by(HoldBy::Relay), "held while dialing");
    client.write_all(b"while-waiting-").unwrap();
    thread::sleep(Duration::from_millis(100));
    relay::dial(
        &e,
        up_addr,
        DialOptions::default(),
        pending.clone(),
        |err| panic!("dial: {err}"),
    );
    let (mut upstream, _) = up.accept().unwrap();
    upstream.set_read_timeout(Some(T)).unwrap();
    wait(|| pending.relay().is_some(), "the relay");
    client.write_all(b"after").unwrap();
    let want = b"early-while-waiting-after";
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while got.len() < want.len() {
        let n = common::read_retry(&mut upstream, &mut buf).unwrap();
        assert!(
            n > 0,
            "upstream closed after {:?}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, want);
    assert!(!c.inner().reads_held_by(HoldBy::Relay));
    // The reply way: the upstream's bytes reach the client.
    upstream.write_all(b"reply").unwrap();
    let mut r = [0u8; 5];
    client.read_exact(&mut r).unwrap();
    assert_eq!(&r, b"reply");
    // The upstream's close closes the client once that is written.
    drop(upstream);
    assert_eq!(common::read_retry(&mut client, &mut buf).unwrap(), 0);
}

/// A failed dial: `on_error` queues a reply, then the client closes once it is written.
#[test]
fn pending_failure_closes_the_client_after_its_reply() {
    let gone_addr = refusing_addr();
    let (e, opened) = engine(RelayConfig::default(), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEAD").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(
        &e,
        gone_addr,
        DialOptions::default(),
        pending,
        move |_err| {
            let _ = c.send(b"refused");
        },
    );
    let mut got = Vec::new();
    client.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"refused");
}

/// A server connection whose client does not read yet, and the means to fill its queue.
struct Filled {
    _e: Engine,
    conn: Conn<Quiet>,
    client: TcpStream,
}

struct Quiet;

impl Handler for Quiet {
    fn on_data(&mut self, _c: &Conn<Self>, _data: &[u8]) {}
}

fn filled(bytes: usize) -> Filled {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let e = Engine::builder()
        .listen(
            // Small socket buffers: the kernel takes little of `bytes`, whatever the host's
            // TCP autotuning would give a client that does not read.
            Listener::tcp_from_std(common::small_buffer_listener())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |c: &Conn<Quiet>| {
                    let _ = tx.lock().unwrap().send(c.clone());
                    Quiet
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let client = TcpStream::connect(e.local_addrs()[0]).unwrap();
    common::small_buffers(&client);
    client.set_read_timeout(Some(T)).unwrap();
    let conn = rx.recv_timeout(T).unwrap();
    let piece = vec![1u8; 64 << 10];
    let mut n = 0;
    while n < bytes {
        conn.send(&piece).unwrap();
        n += piece.len();
    }
    // Some of it went to the kernel; the rest is queued.
    assert!(conn.queued_bytes() > 1 << 20, "the queue filled");
    Filled {
        _e: e,
        conn,
        client,
    }
}

#[test]
fn on_queued_below_runs_every_waiter_and_leaves_on_drain() {
    let mut f = filled(16 << 20);
    let q = f.conn.queued_bytes();
    // At most `low` already: not kept, not called.
    let never = Arc::new(AtomicUsize::new(0));
    let n2 = never.clone();
    assert!(!f.conn.on_queued_below(q + (1 << 20), move || {
        n2.fetch_add(1, Ordering::SeqCst);
    }));
    let ran = Arc::new(Mutex::new(Vec::new()));
    for (i, low) in [0usize, 1 << 20, 4 << 20, 4 << 20].into_iter().enumerate() {
        let r = ran.clone();
        let c = f.conn.clone();
        assert!(f.conn.on_queued_below(low, move || {
            // Run when the queue fell to the waiter's threshold (or below: one write may
            // take a lot), outside the write lock (a lock here would deadlock otherwise).
            let at = c.queued_bytes();
            r.lock().unwrap().push((i, low, at));
        }));
    }
    let drained = Arc::new(AtomicUsize::new(0));
    let d = drained.clone();
    f.conn.on_drain(move || {
        d.fetch_add(1, Ordering::SeqCst);
    });
    let mut buf = vec![0u8; 1 << 20];
    let mut got = 0;
    while got < 16 << 20 {
        got += common::read_retry(&mut f.client, &mut buf).unwrap();
    }
    wait(|| drained.load(Ordering::SeqCst) == 1, "on_drain");
    let ran = ran.lock().unwrap().clone();
    assert_eq!(ran.len(), 4, "every waiter ran once: {ran:?}");
    for (_, low, at) in &ran {
        assert!(at <= low, "a waiter of {low} ran at {at}");
    }
    assert_eq!(never.load(Ordering::SeqCst), 0);
}

#[test]
fn on_queued_below_runs_on_close() {
    let f = filled(16 << 20);
    let ran = Arc::new(AtomicUsize::new(0));
    let r = ran.clone();
    assert!(f.conn.on_queued_below(0, move || {
        r.fetch_add(1, Ordering::SeqCst);
    }));
    f.conn.close();
    wait(|| ran.load(Ordering::SeqCst) == 1, "the waiter at close");
    // Closed: at most anything, nothing kept.
    assert!(!f.conn.on_queued_below(0, || panic!("kept after close")));
    drop(f.client);
}

/// Holds of different reasons stack: the relay's release does not lift the application's.
#[test]
fn read_holds_stack_by_reason() {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let (dtx, drx) = mpsc::channel::<Vec<u8>>();
    let dtx = Mutex::new(dtx);
    struct Sink(mpsc::Sender<Vec<u8>>);
    impl Handler for Sink {
        fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
            let _ = self.0.send(data.to_vec());
        }
    }
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |c: &Conn<Sink>| {
                    let _ = tx.lock().unwrap().send(c.clone());
                    Sink(dtx.lock().unwrap().clone())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut client = TcpStream::connect(e.local_addrs()[0]).unwrap();
    let c = rx.recv_timeout(T).unwrap();
    c.hold_reads(true);
    c.hold_reads_for(HoldBy::Relay, true);
    c.hold_reads_for(HoldBy::Relay, false);
    assert!(c.inner().read_held());
    client.write_all(b"x").unwrap();
    assert!(
        drx.recv_timeout(Duration::from_millis(300)).is_err(),
        "read while the application held it"
    );
    c.hold_reads_for(HoldBy::Relay, true);
    c.hold_reads(false);
    assert!(
        drx.recv_timeout(Duration::from_millis(300)).is_err(),
        "read while the relay held it"
    );
    c.hold_reads_for(HoldBy::Relay, false);
    assert_eq!(drx.recv_timeout(T).unwrap(), b"x");
}

/// A hold taken from another thread is in force once `hold_reads` returns, even if the loop
/// learns of it only after its next poll, in the same batch as the data that arrives after the
/// hold. The loop is kept busy in another connection's `on_close` (its idle timeout, run after
/// the loop's commands) while the hold is taken and the data is written, so both are pending
/// when it polls again: before the fix the epoll loop read on the readiness event, its read
/// interest still armed, ahead of the wake that would have dropped it.
#[test]
fn a_hold_from_another_thread_is_in_force_when_it_returns() {
    enum Side {
        Blocker(mpsc::Sender<()>, Arc<Mutex<mpsc::Receiver<()>>>),
        Sink(mpsc::Sender<Vec<u8>>),
    }
    impl Handler for Side {
        fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
            if let Side::Sink(tx) = self {
                let _ = tx.send(data.to_vec());
            }
        }
        fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
            if let Side::Blocker(entered, gate) = self {
                let _ = entered.send(());
                let _ = gate.lock().unwrap().recv_timeout(T);
            }
        }
    }
    let (ctx, crx) = mpsc::channel();
    let ctx = Mutex::new(ctx);
    let (dtx, drx) = mpsc::channel::<Vec<u8>>();
    let (etx, erx) = mpsc::channel();
    let (gtx, grx) = mpsc::channel();
    let grx = Arc::new(Mutex::new(grx));
    let first = Mutex::new(Some((etx, grx)));
    let dtx = Mutex::new(dtx);
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |c: &Conn<Side>| {
                    let _ = ctx.lock().unwrap().send(c.clone());
                    let first = first.lock().unwrap().take();
                    match first {
                        Some((entered, gate)) => Side::Blocker(entered, gate),
                        None => Side::Sink(dtx.lock().unwrap().clone()),
                    }
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let _blocker_client = TcpStream::connect(addr).unwrap();
    let blocker = crx.recv_timeout(T).unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    let c = crx.recv_timeout(T).unwrap();
    blocker
        .set_idle_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    erx.recv_timeout(T).expect("the blocker's on_close");
    // The loop is inside the blocker's `on_close`: the hold's wake and the data both wait.
    c.hold_reads(true);
    client.write_all(b"x").unwrap();
    gtx.send(()).unwrap();
    assert!(
        drx.recv_timeout(Duration::from_millis(300)).is_err(),
        "read after hold_reads(true) returned"
    );
    c.hold_reads(false);
    assert_eq!(drx.recv_timeout(T).unwrap(), b"x");
}

/// Reads until end of stream (`T` at most).
fn read_all(s: &mut TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = common::read_retry(s, &mut buf).unwrap();
        if n == 0 {
            return got;
        }
        got.extend_from_slice(&buf[..n]);
    }
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(byte).collect()
}

/// Phase 3: the client shuts its send direction and waits for the reply (`nc -N`, an HTTP/1.0
/// client, a CONNECT tunnel). The FIN goes on to the upstream after the request; the
/// upstream's reply, larger than the watermarks (so it is paced while half-closed), arrives
/// whole; the upstream's own FIN then closes both sides.
#[test]
fn a_half_close_lets_the_reply_through_whole_then_both_close() {
    const REQ: usize = 1 << 20;
    const REPLY: usize = 8 << 20;
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let upstream = thread::spawn(move || {
        let (mut s, _) = up.accept().unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        let req = read_all(&mut s);
        s.write_all(&body(REPLY)).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        // Both ends of stream came: the relay closes this side too.
        let mut b = [0u8; 16];
        assert_eq!(common::read_retry(&mut s, &mut b).unwrap(), 0);
        req
    });
    let (e, opened) = engine(RelayConfig::default().watermark(64 << 10), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEAD").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(
        &e,
        up_addr,
        DialOptions::default(),
        pending.clone(),
        |err| panic!("dial: {err}"),
    );
    client.write_all(&body(REQ)).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let reply = read_all(&mut client);
    assert_eq!(reply.len(), REPLY, "the whole reply");
    assert!(reply == body(REPLY), "the reply's bytes, in order");
    let req = upstream.join().unwrap();
    assert!(req == body(REQ), "the request, then its end");
    let relay = pending.relay().unwrap();
    wait(
        || !c.is_open() && !relay.conn(End::B).is_open(),
        "both sides closed",
    );
    assert_eq!(relay.bytes(End::A), REQ as u64);
    assert_eq!(relay.bytes(End::B), REPLY as u64);
}

/// The upstream half-closes first (it answered and has nothing more to say): the client still
/// gets the reply and may go on sending; its own FIN then ends both.
#[test]
fn the_upstream_half_closes_first() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let upstream = thread::spawn(move || {
        let (mut s, _) = up.accept().unwrap();
        s.set_read_timeout(Some(T)).unwrap();
        s.write_all(b"banner").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        read_all(&mut s) // what the client sent after the banner, until its FIN
    });
    let (e, opened) = engine(RelayConfig::default(), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEAD").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(
        &e,
        up_addr,
        DialOptions::default(),
        pending.clone(),
        |err| panic!("dial: {err}"),
    );
    assert_eq!(read_all(&mut client), b"banner", "the reply, then its end");
    assert!(c.is_open(), "the client stays open to send");
    client.write_all(b"after-the-banner").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(upstream.join().unwrap(), b"after-the-banner");
    let relay = pending.relay().unwrap();
    wait(
        || !c.is_open() && !relay.conn(End::B).is_open(),
        "both sides closed",
    );
}

/// The client's FIN came while the upstream was being dialed: it goes on once the relay
/// opens, after the early data.
#[test]
fn an_end_of_stream_while_dialing_follows_the_early_data() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let (e, opened) = engine(RelayConfig::default(), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEADearly").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let (_c, pending) = opened.recv_timeout(T).unwrap();
    thread::sleep(Duration::from_millis(100));
    relay::dial(&e, up_addr, DialOptions::default(), pending, |err| {
        panic!("dial: {err}")
    });
    let (mut upstream, _) = up.accept().unwrap();
    upstream.set_read_timeout(Some(T)).unwrap();
    assert_eq!(read_all(&mut upstream), b"early");
    upstream.write_all(b"reply").unwrap();
    drop(upstream);
    assert_eq!(read_all(&mut client), b"reply");
}

/// With `half_close` off, an end of stream closes that side, and its close the other: the
/// upstream sees the request and its end, and the client gets no reply.
#[test]
fn without_half_close_an_end_of_stream_closes_both() {
    let up = TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    let (e, opened) = engine(RelayConfig::default().half_close(false), Arc::default());
    let mut client = connect(&e);
    client.write_all(b"HEAD").unwrap();
    let (c, pending) = opened.recv_timeout(T).unwrap();
    relay::dial(
        &e,
        up_addr,
        DialOptions::default(),
        pending.clone(),
        |err| panic!("dial: {err}"),
    );
    let (mut upstream, _) = up.accept().unwrap();
    upstream.set_read_timeout(Some(T)).unwrap();
    wait(|| pending.relay().is_some(), "the relay");
    client.write_all(b"request").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut upstream), b"request");
    wait(|| !c.is_open(), "the client closed");
    // Not kept: on macOS the client's FIN goes out only once its socket is dropped (its
    // `shutdown(Both)` fails after the peer's FIN).
    drop((c, pending));
    assert_eq!(read_all(&mut client), b"", "closed, no reply");
}

/// A loopback address that refuses connections: port 1, which nothing on these hosts listens
/// on, which binding port 0 never hands out (it is below every ephemeral range) and which no
/// dial takes as its own. (A listener's port, bound and dropped, is free again, and under load
/// another test's socket took one; the local end of a held connection is no better: a dial to
/// it can take that very port as its own and connect to itself.)
fn refusing_addr() -> SocketAddr {
    let a = SocketAddr::from(([127, 0, 0, 1], 1));
    let r = TcpStream::connect(a).map(drop);
    assert!(
        matches!(&r, Err(e) if e.kind() == ErrorKind::ConnectionRefused),
        "{a} does not refuse connections: {r:?}"
    );
    a
}
