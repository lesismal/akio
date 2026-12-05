//! End-to-end tests of the engine on the platform's native backend (epoll / kqueue).
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use akio::{Config, Conn, Engine, Error, Handler, Listener, fn_acceptor};

/// Tests keep client sockets open while stopping; don't wait the default 10 s for them.
fn cfg() -> Config {
    {
        let mut v = Config::default();
        v.shutdown_timeout = Duration::from_millis(300);
        v
    }
}

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn stop(e: &Engine) {
    e.shutdown();
    e.wait();
}

struct Echo;
impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn echo_engine(threads: usize) -> Engine {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(threads)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e
}

#[test]
fn echo_many_connections_and_messages() {
    let e = echo_engine(2);
    let addr = e.local_addrs()[0];
    let clients: Vec<_> = (0..16)
        .map(|i| {
            thread::spawn(move || {
                let mut s = connect(addr);
                for j in 0..200u32 {
                    let msg = format!("client {i} message {j}");
                    s.write_all(msg.as_bytes()).unwrap();
                    let mut buf = vec![0; msg.len()];
                    s.read_exact(&mut buf).unwrap();
                    assert_eq!(buf, msg.as_bytes());
                }
            })
        })
        .collect();
    for c in clients {
        c.join().unwrap();
    }
    stop(&e);
}

#[test]
fn large_payload_survives_backpressure() {
    // 8 MiB through a server whose write watermark is tiny: reads pause and resume repeatedly.
    let mut cfg = cfg();
    cfg.write_high_watermark = 16 << 10;
    cfg.read_buffer = 8 << 10;
    let e = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let data: Vec<u8> = (0..8 << 20).map(|i: usize| (i * 31 % 251) as u8).collect();

    let mut w = connect(addr);
    let mut r = w.try_clone().unwrap();
    let send = data.clone();
    let writer = thread::spawn(move || w.write_all(&send).unwrap());
    let mut got = vec![0u8; data.len()];
    r.read_exact(&mut got).unwrap();
    writer.join().unwrap();
    assert!(got == data, "echoed bytes differ");
    stop(&e);
}

/// Echo that records the longest output queue and every refused send.
struct QueueWatch(Arc<(AtomicUsize, Mutex<Vec<String>>)>);
impl Handler for QueueWatch {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if let Err(e) = c.send(data) {
            self.0.1.lock().unwrap().push(e.to_string());
        }
        self.0.0.fetch_max(c.queued_bytes(), Ordering::Relaxed);
    }
}

#[test]
fn reads_stop_at_the_write_watermark() {
    // A peer that floods and does not read: `on_data` must stop once the output queue reaches
    // the watermark (it may overshoot by one read), never run it up to `max_queued_bytes`. With
    // io_uring the multishot recv keeps completing until its cancel lands, so input that
    // arrives meanwhile has to wait, and the peer's EOF behind it too.
    const HIGH: usize = 64 << 10;
    const READ: usize = 16 << 10;
    let mut cfg = cfg();
    cfg.write_high_watermark = HIGH;
    cfg.read_buffer = READ;
    cfg.max_queued_bytes = 256 << 10;
    let seen: Arc<(AtomicUsize, Mutex<Vec<String>>)> = Arc::default();
    let s2 = seen.clone();
    let e = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |_c: &Conn<QueueWatch>| {
                    QueueWatch(s2.clone())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let data: Vec<u8> = (0..16 << 20).map(|i: usize| (i * 7 % 253) as u8).collect();
    let mut w = connect(e.local_addrs()[0]);
    w.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut r = w.try_clone().unwrap();
    let send = data.clone();
    let writer = thread::spawn(move || {
        w.write_all(&send).unwrap();
        w.shutdown(std::net::Shutdown::Write).unwrap();
    });
    // Let the writer fill every buffer on the way before reading anything.
    thread::sleep(Duration::from_millis(300));
    let mut got = Vec::with_capacity(data.len());
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match common::read_retry(&mut r, &mut buf).unwrap() {
            0 => break,
            n => got.extend_from_slice(&buf[..n]),
        }
    }
    writer.join().unwrap();
    assert!(
        got == data,
        "echoed bytes differ ({} of {})",
        got.len(),
        data.len()
    );
    assert!(
        seen.1.lock().unwrap().is_empty(),
        "sends refused: {:?}",
        seen.1.lock().unwrap()
    );
    let maxq = seen.0.load(Ordering::Relaxed);
    assert!(maxq <= HIGH + READ, "output queue reached {maxq} bytes");
    stop(&e);
}

#[test]
fn relayed_connection_keeps_reading_past_the_watermark() {
    // `set_relayed(true)` opts out of the write-watermark read pause: with the same flooding
    // peer as above, `on_data` keeps running and the output queue grows past the watermark
    // (bounded here by `max_queued_bytes`), and everything still arrives intact.
    const HIGH: usize = 64 << 10;
    const READ: usize = 16 << 10;
    let mut cfg = cfg();
    cfg.write_high_watermark = HIGH;
    cfg.read_buffer = READ;
    cfg.max_queued_bytes = 64 << 20;
    let seen: Arc<(AtomicUsize, Mutex<Vec<String>>)> = Arc::default();
    let s2 = seen.clone();
    let e = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp_from_std(common::small_buffer_listener())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |c: &Conn<QueueWatch>| {
                    c.set_relayed(true);
                    QueueWatch(s2.clone())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let data: Vec<u8> = (0..16 << 20).map(|i: usize| (i * 7 % 253) as u8).collect();
    // A small send buffer and receive window: while the client does not read, the echo must
    // queue in the engine, not in a kernel buffer the host's TCP autotuning grew to megabytes.
    // Not a locked receive buffer: this client writes while its reader waits.
    let mut w = connect(e.local_addrs()[0]);
    common::small_send_buffer_and_window(&w);
    w.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let mut r = w.try_clone().unwrap();
    let send = data.clone();
    let writer = thread::spawn(move || {
        w.write_all(&send).unwrap();
        w.shutdown(std::net::Shutdown::Write).unwrap();
    });
    thread::sleep(Duration::from_millis(300));
    let mut got = Vec::with_capacity(data.len());
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match common::read_retry(&mut r, &mut buf).unwrap() {
            0 => break,
            n => got.extend_from_slice(&buf[..n]),
        }
    }
    writer.join().unwrap();
    assert!(
        got == data,
        "echoed bytes differ ({} of {})",
        got.len(),
        data.len()
    );
    assert!(
        seen.1.lock().unwrap().is_empty(),
        "sends refused: {:?}",
        seen.1.lock().unwrap()
    );
    let maxq = seen.0.load(Ordering::Relaxed);
    assert!(
        maxq > HIGH + READ,
        "reads paused: the queue only reached {maxq} bytes"
    );
    stop(&e);
}

/// Records every connection so another thread can use the handles.
struct Collect;
impl Handler for Collect {
    fn on_data(&mut self, _c: &Conn<Self>, _d: &[u8]) {}
}

#[test]
fn send_from_other_threads_arrives_in_order() {
    let conns: Arc<Mutex<Vec<Conn<Collect>>>> = Arc::default();
    let reg = conns.clone();
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |c: &Conn<Collect>| {
                    reg.lock().unwrap().push(c.clone());
                    Collect
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut client = connect(e.local_addrs()[0]);
    while conns.lock().unwrap().is_empty() {
        thread::sleep(Duration::from_millis(5));
    }
    let conn = conns.lock().unwrap()[0].clone();

    // 4 threads each send 1000 numbered 8-byte records; per-thread order must be preserved.
    let senders: Vec<_> = (0..4u32)
        .map(|t| {
            let c = conn.clone();
            thread::spawn(move || {
                for i in 0..1000u32 {
                    let mut rec = [0u8; 8];
                    rec[..4].copy_from_slice(&t.to_be_bytes());
                    rec[4..].copy_from_slice(&i.to_be_bytes());
                    c.send(&rec).unwrap();
                }
            })
        })
        .collect();
    let mut buf = vec![0u8; 4 * 1000 * 8];
    client.read_exact(&mut buf).unwrap();
    for s in senders {
        s.join().unwrap();
    }
    let mut next = [0u32; 4];
    for rec in buf.chunks(8) {
        let t = u32::from_be_bytes(rec[..4].try_into().unwrap()) as usize;
        let i = u32::from_be_bytes(rec[4..].try_into().unwrap());
        assert_eq!(i, next[t], "thread {t} records out of order");
        next[t] += 1;
    }
    assert_eq!(next, [1000; 4]);
    stop(&e);
}

struct Bye;
impl Handler for Bye {
    fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
        let _ = c.send(&vec![7u8; 1 << 20]); // bigger than the socket buffer: must be queued
        c.close_after_send();
        assert!(
            matches!(c.send(b"x"), Err(Error::Closed)),
            "send after close_after_send must fail"
        );
    }
}

#[test]
fn close_after_send_flushes_everything_then_eof() {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Bye>| Bye)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(b"go").unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap(); // EOF arrives only after the whole megabyte
    assert_eq!(all.len(), 1 << 20);
    assert!(all.iter().all(|&b| b == 7));
    stop(&e);
}

struct Counting {
    closed: Arc<AtomicUsize>,
}
impl Handler for Counting {
    fn on_data(&mut self, _c: &Conn<Self>, _d: &[u8]) {}
    fn on_close(&mut self, c: &Conn<Self>, _err: Option<Error>) {
        assert!(matches!(c.send(b"x"), Err(Error::Closed)));
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn on_close_runs_exactly_once_per_connection() {
    let (opened, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (o2, c2) = (opened.clone(), closed.clone());
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |_c: &Conn<Counting>| {
                    o2.fetch_add(1, Ordering::SeqCst);
                    Counting { closed: c2.clone() }
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    for _ in 0..50 {
        let mut s = connect(addr);
        s.write_all(b"hello").unwrap();
        drop(s);
    }
    for _ in 0..200 {
        if closed.load(Ordering::SeqCst) == 50 {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(opened.load(Ordering::SeqCst), 50);
    assert_eq!(closed.load(Ordering::SeqCst), 50);
    stop(&e);
    assert_eq!(
        closed.load(Ordering::SeqCst),
        50,
        "no double close during shutdown"
    );
}

struct Panicky;
impl Handler for Panicky {
    fn on_data(&mut self, c: &Conn<Self>, d: &[u8]) {
        assert!(d != b"boom", "boom");
        let _ = c.send(d);
    }
}

#[test]
fn handler_panic_closes_only_that_connection() {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Panicky>| Panicky)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let mut good = connect(addr);
    let mut bad = connect(addr);
    bad.write_all(b"boom").unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(
        bad.read(&mut buf).unwrap_or(0),
        0,
        "panicking connection is closed"
    );
    good.write_all(b"still alive").unwrap();
    let mut out = [0u8; 11];
    good.read_exact(&mut out).unwrap();
    assert_eq!(&out, b"still alive");
    stop(&e);
}

struct Holder;
impl Handler for Holder {
    fn on_data(&mut self, c: &Conn<Self>, d: &[u8]) {
        let _ = c.send(d);
        c.hold_reads(true);
        let c2 = c.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            c2.hold_reads(false);
        });
    }
}

#[test]
fn hold_reads_pauses_until_resumed() {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Holder>| Holder)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(b"a").unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).unwrap();
    // Reads are now held: the second message is only processed after the resume.
    let t = std::time::Instant::now();
    s.write_all(b"b").unwrap();
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"b");
    assert!(
        t.elapsed() >= Duration::from_millis(150),
        "reply came while reads were held"
    );
    stop(&e);
}

struct Polite;
impl Handler for Polite {
    fn on_data(&mut self, _c: &Conn<Self>, _d: &[u8]) {}
}
struct PoliteAcceptor;
impl akio::Acceptor for PoliteAcceptor {
    type Handler = Polite;
    fn on_open(&self, _c: &Conn<Polite>) -> Polite {
        Polite
    }
    fn on_shutdown(&self, c: &Conn<Polite>) {
        let _ = c.send(b"bye");
        c.close_after_send();
    }
}

#[test]
fn graceful_shutdown_notifies_and_waits_for_close() {
    let e = Arc::new(
        Engine::builder()
            .config(cfg())
            .listen(
                Listener::tcp(localhost())
                    .backend(common::backend())
                    .threads(2)
                    .serve(PoliteAcceptor),
            )
            .build()
            .unwrap(),
    );
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let mut clients: Vec<_> = (0..8).map(|_| connect(addr)).collect();
    thread::sleep(Duration::from_millis(100)); // let every connection be accepted
    let waiter = {
        let e = e.clone();
        thread::spawn(move || e.wait())
    };
    e.shutdown();
    for c in &mut clients {
        let mut all = Vec::new();
        c.read_to_end(&mut all).unwrap();
        assert_eq!(all, b"bye");
    }
    waiter.join().unwrap(); // wait() returns once every connection closed
    assert!(
        TcpStream::connect(addr).is_err(),
        "listener is closed after shutdown"
    );
}

struct Greeter {
    got: Arc<Mutex<Vec<u8>>>,
}
impl Handler for Greeter {
    fn on_data(&mut self, _c: &Conn<Self>, d: &[u8]) {
        self.got.lock().unwrap().extend_from_slice(d);
    }
}

#[test]
fn dial_connects_and_runs_handler() {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .client_threads(1)
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let got: Arc<Mutex<Vec<u8>>> = Arc::default();
    let g = got.clone();
    e.dial(
        addr,
        fn_acceptor(move |c: &Conn<Greeter>| {
            c.send(b"hello over dial").unwrap();
            Greeter { got: g.clone() }
        }),
        |err| panic!("dial failed: {err}"),
    );
    for _ in 0..200 {
        if got.lock().unwrap().len() == 15 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(&*got.lock().unwrap(), b"hello over dial");

    // A refused connection reports through on_error.
    let dead = refusing_addr();
    let (tx, rx) = std::sync::mpsc::channel();
    e.dial(dead, fn_acceptor(|_c: &Conn<Echo>| Echo), move |err| {
        tx.send(err.kind()).unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "on_error not called for a refused dial"
    );
    stop(&e);
}

/// A dial to an address that never answers its SYN is abandoned after `connect_timeout`.
/// Linux only: macOS sometimes resets connections past a full accept queue instead of dropping
/// the SYN, so it cannot simulate an unanswered SYN reliably.
#[cfg(target_os = "linux")]
#[test]
fn dial_gives_up_after_connect_timeout() {
    // A listener whose accept queue is full drops further SYNs: fill it with
    // blocking connects until one of them hangs.
    let full = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = full.local_addr().unwrap();
    let mut held = Vec::new();
    let mut hangs = false;
    for _ in 0..1024 {
        match TcpStream::connect_timeout(&addr, Duration::from_millis(200)) {
            Ok(s) => held.push(s),
            Err(_) => {
                hangs = true;
                break;
            }
        }
    }
    if !hangs {
        eprintln!("skipped: this host answers SYNs past a full accept queue");
        return;
    }
    let mut c = cfg();
    c.connect_timeout = Some(Duration::from_millis(300));
    let e = Engine::builder()
        .config(c)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .client_threads(1)
        .build()
        .unwrap();
    e.start().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let t0 = std::time::Instant::now();
    e.dial(addr, fn_acceptor(|_c: &Conn<Echo>| Echo), move |err| {
        tx.send(err.kind()).unwrap();
    });
    let kind = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("on_error not called after connect_timeout");
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(
        t0.elapsed() >= Duration::from_millis(250),
        "{:?}",
        t0.elapsed()
    );
    drop(held);
    stop(&e);
}

#[test]
fn default_config_is_bounded() {
    let c = Config::default();
    assert_eq!(c.write_timeout, Some(Duration::from_secs(60)));
    assert_eq!(c.connect_timeout, Some(Duration::from_secs(10)));
    assert_eq!(c.udp_max_peers, Some(65536));
}

/// `adopt_tcp`: a stream accepted outside the engine (here a std listener) is served like a
/// dialed connection, on the listener's own I/O threads (so on io_uring too).
#[test]
fn adopt_tcp_serves_an_accepted_stream() {
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let outside = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = connect(outside.local_addr().unwrap());
    let (accepted, _) = outside.accept().unwrap();
    let opened: Arc<AtomicUsize> = Arc::default();
    let o = opened.clone();
    e.adopt_tcp(
        accepted,
        fn_acceptor(move |c: &Conn<Echo>| {
            o.fetch_add(1, Ordering::SeqCst);
            c.send(b"hi ").unwrap();
            Echo
        }),
        |err| panic!("adopt failed: {err}"),
    );
    client.write_all(b"adopted").unwrap();
    let mut b = [0u8; 10];
    client.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hi adopted");
    assert_eq!(opened.load(Ordering::SeqCst), 1);
    stop(&e);
}

#[test]
fn send_reports_overload_beyond_queue_limit() {
    struct Flood {
        outcome: Arc<Mutex<Option<Error>>>,
    }
    impl Handler for Flood {
        fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
            let chunk = vec![1u8; 64 << 10];
            for _ in 0..4096 {
                if let Err(e) = c.send(&chunk) {
                    *self.outcome.lock().unwrap() = Some(e);
                    return;
                }
            }
        }
    }
    let outcome: Arc<Mutex<Option<Error>>> = Arc::default();
    let o = outcome.clone();
    let mut cfg = cfg();
    cfg.max_queued_bytes = 1 << 20;
    let e = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |_c: &Conn<Flood>| Flood {
                    outcome: o.clone(),
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(b"go").unwrap(); // and never read: the queue must hit the limit
    for _ in 0..200 {
        if outcome.lock().unwrap().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(*outcome.lock().unwrap(), Some(Error::Overloaded)));
    drop(s);
    stop(&e);
}

#[test]
fn ebpf_acceleration_degrades_or_attaches_and_strict_fails_where_unavailable() {
    let build = |strict: bool| {
        Engine::builder()
            .config(cfg())
            .listen(
                Listener::tcp(localhost())
                    .backend(common::backend())
                    .threads(2)
                    .accel(akio::Accel::Ebpf({
                        let mut v = akio::EbpfConfig::default();
                        v.strict = strict;
                        v
                    }))
                    .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
            )
            .build()
    };
    let e = build(false).unwrap();
    let st = e.accel_status().to_vec();
    if cfg!(target_os = "linux") {
        assert!(matches!(st[0], akio::AccelStatus::Steering(_)), "{st:?}");
    } else {
        assert!(matches!(st[0], akio::AccelStatus::Degraded(_)), "{st:?}");
        assert_eq!(
            build(true).err().map(|e| e.kind()),
            Some(std::io::ErrorKind::Unsupported)
        );
    }
    // Still serves.
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(b"hi").unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"hi");
    drop(s);
    stop(&e);
}

#[test]
fn idle_timeout_closes_silent_connections_only() {
    struct H(Arc<Mutex<Vec<std::io::ErrorKind>>>);
    impl Handler for H {
        fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
            let _ = c.send(data);
        }
        fn on_close(&mut self, _c: &Conn<Self>, err: Option<Error>) {
            if let Some(Error::Io(e)) = err {
                self.0.lock().unwrap().push(e.kind());
            }
        }
    }
    let kinds = Arc::new(Mutex::new(Vec::new()));
    let k = kinds.clone();
    let e = Engine::builder()
        .config({
            let mut v = cfg();
            v.idle_timeout = Some(Duration::from_millis(300));
            v
        })
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |_c: &Conn<H>| H(k.clone()))),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    let mut silent = connect(addr);
    let mut chatty = connect(addr);
    // `chatty` keeps talking past several timeout periods; `silent` never does.
    let t0 = std::time::Instant::now();
    while t0.elapsed() < Duration::from_millis(1000) {
        chatty.write_all(b"x").unwrap();
        let mut b = [0u8; 1];
        chatty.read_exact(&mut b).unwrap();
        thread::sleep(Duration::from_millis(50));
    }
    // The silent connection was closed by the server (EOF), after roughly the timeout.
    let mut b = [0u8; 1];
    assert_eq!(
        silent.read(&mut b).unwrap(),
        0,
        "idle connection should be closed"
    );
    assert_eq!(*kinds.lock().unwrap(), vec![std::io::ErrorKind::TimedOut]);
    // The chatty one is still alive.
    chatty.write_all(b"y").unwrap();
    let mut b = [0u8; 1];
    chatty.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"y");
    stop(&e);
}

#[test]
fn write_timeout_closes_connections_that_stop_reading() {
    const BIG: usize = 8 << 20;
    struct H(Arc<Mutex<Vec<std::io::ErrorKind>>>);
    impl Handler for H {
        fn on_data(&mut self, c: &Conn<Self>, _data: &[u8]) {
            let _ = c.send(&vec![7u8; BIG]);
        }
        fn on_close(&mut self, _c: &Conn<Self>, err: Option<Error>) {
            if let Some(Error::Io(e)) = err {
                self.0.lock().unwrap().push(e.kind());
            }
        }
    }
    let kinds = Arc::new(Mutex::new(Vec::new()));
    let k = kinds.clone();
    let e = Engine::builder()
        .config({
            let mut v = cfg();
            v.write_timeout = Some(Duration::from_millis(500));
            v
        })
        .listen(
            Listener::tcp_from_std(common::small_buffer_listener())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |_c: &Conn<H>| H(k.clone()))),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    // `stalled` asks for 8 MiB and never reads; `reader` reads it all, which takes longer than
    // the timeout in total but makes progress all along.
    let mut stalled = connect(addr);
    common::small_buffers(&stalled);
    stalled.write_all(b"go").unwrap();
    let mut reader = connect(addr);
    reader.write_all(b"go").unwrap();
    let mut got = 0;
    let mut b = vec![0u8; 64 << 10];
    while got < BIG {
        let n = match reader.read(&mut b) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue, // io_uring in-process
            r => r.unwrap(),
        };
        assert!(n > 0, "reader closed after {got} bytes");
        got += n;
        if got % (1 << 20) < n {
            thread::sleep(Duration::from_millis(150)); // 8 x 150 ms in all: past the timeout
        }
    }
    let t0 = std::time::Instant::now();
    while kinds.lock().unwrap().is_empty() && t0.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(*kinds.lock().unwrap(), vec![std::io::ErrorKind::TimedOut]);
    drop(stalled);
    stop(&e);
}

/// Two listeners of one engine, each on its own backend, serving independently.
#[cfg(target_os = "linux")]
#[test]
fn listeners_can_use_different_backends_in_one_engine() {
    use akio::{Backend, UringConfig};
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(Backend::Epoll)
                .threads(2)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .listen(
            Listener::tcp(localhost())
                .backend(Backend::IoUring({
                    let mut v = UringConfig::default();
                    v.strict = true;
                    v
                }))
                .threads(2)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    for addr in e.local_addrs() {
        let mut c = connect(addr);
        c.write_all(b"hello").unwrap();
        let mut b = [0u8; 5];
        c.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello");
    }
    stop(&e);
}

/// Building an io_uring engine leaves the building thread alone: when the engine's rings (or the
/// backend probe's) are torn down, the kernel signals the threads attached to them, which made a
/// blocking call that cannot be restarted (a socket read with a timeout) fail with `EINTR` on
/// the thread that had built the engine.
#[cfg(target_os = "linux")]
#[test]
fn uring_engine_teardown_does_not_interrupt_the_building_thread() {
    use akio::{Backend, UringConfig};
    // A thread of its own: nothing else of this process is attached to its rings.
    thread::spawn(|| {
        let sock = std::net::UdpSocket::bind(localhost()).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut b = [0u8; 16];
        for _ in 0..5 {
            let e = Engine::builder()
                .config(cfg())
                .listen(
                    Listener::tcp(localhost())
                        .backend(Backend::IoUring(UringConfig::default()))
                        .threads(2)
                        .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
                )
                .build()
                .unwrap();
            e.start().unwrap();
            stop(&e);
            drop(e);
            // The rings' exit work runs now, asynchronously: block across it.
            let err = sock.recv_from(&mut b).unwrap_err();
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "{err:?}"
            );
        }
    })
    .join()
    .unwrap();
}

#[test]
fn serves_an_inherited_listener_and_keeps_it_listening_after_shutdown() {
    // A socket bound elsewhere (a supervisor, systemd): the engine serves a clone of it.
    let std_l = std::net::TcpListener::bind(localhost()).unwrap();
    let addr = std_l.local_addr().unwrap();
    let keep = std_l.try_clone().unwrap();
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp_from_std(std_l)
                .backend(common::backend())
                .threads(3)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    assert_eq!(e.local_addrs(), vec![addr]);
    for i in 0..12u8 {
        let mut s = connect(addr);
        s.write_all(&[i; 5]).unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [i; 5]);
    }
    stop(&e);
    // The engine closed its copies only: the socket still listens and queues connections.
    let _queued = connect(addr);
    keep.set_nonblocking(false).unwrap();
    assert!(keep.accept().is_ok());
}

/// Answers every request with a mix of buffer kinds in one callback: on io_uring with ring
/// sends (ADR-106) they leave as one multi-buffer `SENDMSG`, larger than the socket buffer, so
/// they also complete in parts.
struct Mixed(akio::SharedBuf);
impl Handler for Mixed {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        for _ in data {
            c.send(b"head:").unwrap();
            c.send_shared(self.0.clone()).unwrap();
            c.send(b":mid:").unwrap();
            c.send_owned(vec![b'o'; 100_000]).unwrap();
            c.send(b":tail").unwrap();
        }
    }
}

#[test]
fn mixed_buffers_in_one_callback_arrive_whole_and_in_order() {
    let body: Vec<u8> = (0..3 << 20).map(|i: usize| (i * 7 % 253) as u8).collect();
    let shared = akio::SharedBuf::from(body.clone());
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |_c: &Conn<Mixed>| Mixed(shared.clone()))),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    let mut one = Vec::new();
    one.extend_from_slice(b"head:");
    one.extend_from_slice(&body);
    one.extend_from_slice(b":mid:");
    one.extend_from_slice(&vec![b'o'; 100_000]);
    one.extend_from_slice(b":tail");
    for round in 0..4 {
        s.write_all(b"ab").unwrap(); // two answers queued back to back
        let mut got = vec![0u8; 2 * one.len()];
        s.read_exact(&mut got).unwrap();
        assert!(
            got[..one.len()] == one[..],
            "round {round}: first answer differs"
        );
        assert!(
            got[one.len()..] == one[..],
            "round {round}: second answer differs"
        );
    }
    stop(&e);
}

/// Echoes every 8-byte record from the loop and hands it to `Relay`'s thread, which sends it
/// again from there: output of the loop and of another thread interleaves on one connection.
/// A read may end inside a record; its start waits for the next read.
struct Relay(std::sync::mpsc::Sender<(Conn<Relay>, Vec<u8>)>, Vec<u8>);
impl Handler for Relay {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        self.1.extend_from_slice(data);
        let whole = self.1.len() / 8 * 8;
        let recs: Vec<u8> = self.1.drain(..whole).collect();
        for rec in recs.chunks(8) {
            let mut out = rec.to_vec();
            out[0] = 1; // from the loop
            c.send(&out).unwrap();
            let mut other = rec.to_vec();
            other[0] = 2; // from the relay thread
            let _ = self.0.send((c.clone(), other));
        }
    }
}

#[test]
fn loop_and_other_thread_sends_keep_their_order() {
    let (tx, rx) = std::sync::mpsc::channel::<(Conn<Relay>, Vec<u8>)>();
    let relay = thread::spawn(move || {
        for (c, rec) in rx {
            let _ = c.send(&rec);
        }
    });
    let e = Engine::builder()
        .config(cfg())
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |_c: &Conn<Relay>| {
                    Relay(tx.clone(), Vec::new())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let mut w = connect(e.local_addrs()[0]);
    let mut r = w.try_clone().unwrap();
    const N: u32 = 20_000;
    let writer = thread::spawn(move || {
        for i in 0..N {
            let mut rec = [0u8; 8];
            rec[4..].copy_from_slice(&i.to_be_bytes());
            w.write_all(&rec).unwrap();
        }
        w
    });
    let mut buf = vec![0u8; 2 * N as usize * 8];
    r.read_exact(&mut buf).unwrap();
    let mut next = [0u32; 3];
    for rec in buf.chunks(8) {
        let src = rec[0] as usize;
        let i = u32::from_be_bytes(rec[4..].try_into().unwrap());
        assert!(src == 1 || src == 2, "unknown source {src}");
        assert_eq!(i, next[src], "records of source {src} out of order");
        next[src] += 1;
    }
    assert_eq!(next[1..], [N, N]);
    drop(writer.join().unwrap());
    stop(&e);
    drop(e);
    relay.join().unwrap();
}

/// Queues far more than the socket takes, then closes from another thread while the output is
/// still being sent (on io_uring: with a ring send in flight).
struct Flood;
impl Handler for Flood {
    fn on_data(&mut self, c: &Conn<Self>, _d: &[u8]) {
        let _ = c.send_owned(vec![9u8; 16 << 20]);
        let c = c.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            c.close();
        });
    }
}

#[test]
fn close_with_output_in_flight_keeps_the_loop_serving() {
    let mut cfg = cfg();
    cfg.max_queued_bytes = 64 << 20;
    let e = Engine::builder()
        .config(cfg)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Flood>| Flood)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    for _ in 0..10 {
        let mut s = connect(addr);
        s.write_all(b"go").unwrap();
        // Read a little (the send makes progress), then stop reading until the close.
        let mut buf = vec![0u8; 64 << 10];
        s.read_exact(&mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 9));
        thread::sleep(Duration::from_millis(60));
        let mut total = buf.len();
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    assert!(buf[..n].iter().all(|&b| b == 9));
                    total += n;
                }
            }
        }
        assert!(total <= 16 << 20);
    }
    stop(&e);
}

/// Server side of `a_close_posted_from_a_timer_callback_is_not_lost`: `w` fills the output
/// queue (the peer never reads); the write timeout then closes the connection, and its
/// `on_close` closes every other connection of the listener.
struct Stalled(Arc<Mutex<Vec<Conn<Stalled>>>>);
impl Handler for Stalled {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if data.contains(&b'w') {
            let _ = c.send(&vec![7u8; 32 << 20]);
        }
    }
    fn on_close(&mut self, c: &Conn<Self>, err: Option<Error>) {
        if err.is_some() {
            for o in self.0.lock().unwrap().iter() {
                if o.id() != c.id() {
                    o.close();
                }
            }
        }
    }
}

/// A close posted by a callback the loop runs from its timers (here `on_close` after a write
/// timeout) for another connection of the same loop is handled at once, not when something
/// else next wakes the loop: on an idle loop with no timer left that would be never.
#[test]
fn a_close_posted_from_a_timer_callback_is_not_lost() {
    let conns: Arc<Mutex<Vec<Conn<Stalled>>>> = Arc::default();
    let reg = conns.clone();
    let e = Engine::builder()
        .config({
            let mut v = cfg();
            v.write_timeout = Some(Duration::from_millis(200));
            v
        })
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(move |c: &Conn<Stalled>| {
                    reg.lock().unwrap().push(c.clone());
                    Stalled(reg.clone())
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let addr = e.local_addrs()[0];
    // The connection to be closed by the other one's `on_close`: idle, nothing queued.
    let mut idle = connect(addr);
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let t0 = std::time::Instant::now();
    while conns.lock().unwrap().is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(5), "not accepted");
        thread::sleep(Duration::from_millis(5));
    }
    // The stalled one: never read, so its write timeout fires.
    let mut stalled = connect(addr);
    stalled.write_all(b"w").unwrap();
    let mut b = [0u8; 1];
    match common::read_retry(&mut idle, &mut b) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        r => panic!("the idle connection was not closed: {r:?}"),
    }
    drop(stalled);
    stop(&e);
}

/// An engine with one TCP listener on the backend under test (so dials run on it) and `ct` as
/// its `connect_timeout`.
fn dial_engine(ct: Duration) -> Engine {
    let mut c = cfg();
    c.connect_timeout = Some(ct);
    let e = Engine::builder()
        .config(c)
        .listen(
            Listener::tcp(localhost())
                .backend(common::backend())
                .threads(1)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    e
}

/// `dial_with` and how long its error took to come.
fn dial_with_error(
    e: &Engine,
    addr: SocketAddr,
    opts: akio::DialOptions,
) -> (std::io::ErrorKind, Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let t0 = std::time::Instant::now();
    e.dial_with(
        addr,
        opts,
        fn_acceptor(|_c: &Conn<Echo>| Echo),
        move |err| {
            let _ = tx.send((err.kind(), t0.elapsed()));
        },
    );
    rx.recv_timeout(Duration::from_secs(10))
        .expect("on_error not called")
}

/// `DialOptions::connect_timeout` (ADR-154, akit A12/A79): a dial into a black hole fails with
/// `TimedOut` at its own timeout, long before the engine's, and at a longer one past it.
#[test]
fn dial_with_its_own_connect_timeout() {
    let Some(hole) = common::black_hole() else {
        return;
    };
    let e = dial_engine(Duration::from_secs(30));
    let opts = akio::DialOptions::new().connect_timeout(Duration::from_millis(300));
    let (kind, took) = dial_with_error(&e, hole.addr, opts);
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(
        took >= Duration::from_millis(290) && took < Duration::from_secs(5),
        "{took:?}"
    );
    stop(&e);

    // Longer than the engine's: the dial's own wins.
    let e = dial_engine(Duration::from_millis(100));
    let opts = akio::DialOptions::new().connect_timeout(Duration::from_millis(1200));
    let (kind, took) = dial_with_error(&e, hole.addr, opts);
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(took >= Duration::from_millis(1150), "{took:?}");
    // Without one, the engine's.
    let (kind, took) = dial_with_error(&e, hole.addr, akio::DialOptions::new());
    assert_eq!(kind, std::io::ErrorKind::TimedOut);
    assert!(took < Duration::from_millis(1000), "{took:?}");
    stop(&e);
}

/// `dial_with` connects as `dial` does when the peer answers.
#[test]
fn dial_with_connects() {
    let e = dial_engine(Duration::from_secs(10));
    let outside = std::net::TcpListener::bind(localhost()).unwrap();
    let opts = akio::DialOptions::new().connect_timeout(Duration::from_secs(2));
    let (tx, rx) = std::sync::mpsc::channel();
    e.dial_with(
        outside.local_addr().unwrap(),
        opts,
        fn_acceptor(move |c: &Conn<Echo>| {
            let _ = tx.send(c.peer_addr());
            Echo
        }),
        |err| panic!("dial failed: {err}"),
    );
    let (mut far, _) = outside.accept().unwrap();
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        outside.local_addr().unwrap()
    );
    far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    far.write_all(b"ping").unwrap();
    let mut b = [0u8; 4];
    far.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
    stop(&e);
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
        matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused),
        "{a} does not refuse connections: {r:?}"
    );
    a
}
