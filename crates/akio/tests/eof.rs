//! `Handler::on_eof` (ADR-191 phase 3) on the backend under test (epoll/kqueue work stealing
//! by default, event loops with `AKIO_DEFAULT_SCHEDULING=event-loops`, io_uring with
//! `AKIO_TEST_BACKEND=uring`): the default closes at the peer's end of stream once what is owed
//! is written; a handler that overrides it keeps the connection half-open and may still reply;
//! once both directions ended the connection closes by itself.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use std::{
    io::Write,
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{Mutex, mpsc},
    thread,
    time::Duration,
};

use akio::{Conn, Engine, Handler, Listener, fn_acceptor};

const T: Duration = Duration::from_secs(20);

/// What a test's handler reports.
enum Ev {
    Open(Conn<H>),
    Eof,
    Closed(bool),
}

impl std::fmt::Debug for Ev {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ev::Open(_) => f.write_str("Open"),
            Ev::Eof => f.write_str("Eof"),
            Ev::Closed(e) => write!(f, "Closed({e})"),
        }
    }
}

/// The next event, which must be `want` (`Open` is not compared).
#[track_caller]
fn expect(rx: &mpsc::Receiver<Ev>, want: Ev) {
    let got = rx.recv_timeout(T).unwrap();
    assert_eq!(format!("{got:?}"), format!("{want:?}"));
}

#[derive(Clone, Copy)]
enum Mode {
    /// No `on_eof`: the default.
    Default,
    /// Replies with the byte count read, then shuts its send direction.
    Reply,
    /// Keeps the connection half-open; the test sends later from its own thread.
    Keep,
    /// Panics in `on_eof`.
    Panic,
}

struct H {
    mode: Mode,
    read: usize,
    tx: mpsc::Sender<Ev>,
}

impl Handler for H {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        self.read += data.len();
        if data.starts_with(b"big") {
            // Owed when the end of stream comes: still written before the default closes.
            c.send(&vec![b'x'; 4 << 20]).unwrap();
        }
    }

    fn on_eof(&mut self, c: &Conn<Self>) {
        let _ = self.tx.send(Ev::Eof);
        match self.mode {
            Mode::Default => c.inner().close_after_responses(),
            Mode::Reply => {
                c.send(format!("read {}", self.read).as_bytes()).unwrap();
                c.shutdown_write_after_send();
            }
            Mode::Keep => {}
            Mode::Panic => panic!("on_eof"),
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<akio::Error>) {
        let _ = self.tx.send(Ev::Closed(err.is_some()));
    }
}

/// A handler without `on_eof`: the default.
struct Plain {
    tx: mpsc::Sender<Ev>,
}

impl Handler for Plain {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if data.starts_with(b"big") {
            c.send(&vec![b'x'; 4 << 20]).unwrap();
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<akio::Error>) {
        let _ = self.tx.send(Ev::Closed(err.is_some()));
    }
}

fn serve<A: Handler>(
    f: impl Fn(&Conn<A>, mpsc::Sender<Ev>) -> A + Send + Sync + 'static,
) -> (Engine, mpsc::Receiver<Ev>) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .backend(common::backend())
                .threads(2)
                .serve(fn_acceptor(move |c: &Conn<A>| {
                    let tx = tx.lock().unwrap().clone();
                    f(c, tx)
                })),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    (e, rx)
}

fn handler(mode: Mode) -> (Engine, mpsc::Receiver<Ev>) {
    serve(move |c: &Conn<H>, tx: mpsc::Sender<Ev>| {
        let _ = tx.send(Ev::Open(c.clone()));
        H { mode, read: 0, tx }
    })
}

fn connect(e: &Engine) -> TcpStream {
    let s = TcpStream::connect(e.local_addrs()[0]).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    s
}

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

fn opened(rx: &mpsc::Receiver<Ev>) -> Conn<H> {
    match rx.recv_timeout(T).unwrap() {
        Ev::Open(c) => c,
        other => panic!("{other:?}"),
    }
}

/// A handler without `on_eof` closes at the end of stream, after what it queued.
#[test]
fn the_default_closes_after_what_is_queued() {
    let (e, rx) = serve(|_c: &Conn<Plain>, tx| Plain { tx });
    let mut s = connect(&e);
    s.write_all(b"big").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut s).len(), 4 << 20);
    expect(&rx, Ev::Closed(false));
}

/// The same through an `on_eof` that calls what the default does.
#[test]
fn on_eof_runs_once_at_the_end_of_stream() {
    let (e, rx) = handler(Mode::Default);
    let mut s = connect(&e);
    // Not kept: on macOS the closing FIN goes out only once the socket is dropped (its
    // `shutdown(Both)` fails after the peer's FIN).
    drop(opened(&rx));
    s.write_all(b"big").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut s).len(), 4 << 20);
    expect(&rx, Ev::Eof);
    expect(&rx, Ev::Closed(false));
}

/// A half-open connection replies, shuts its send direction, and is closed once both
/// directions ended, with no close of its own.
#[test]
fn a_half_open_connection_replies_then_closes_by_itself() {
    let (e, rx) = handler(Mode::Reply);
    let mut s = connect(&e);
    let _c = opened(&rx);
    s.write_all(b"0123456789").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_all(&mut s), b"read 10");
    expect(&rx, Ev::Eof);
    expect(&rx, Ev::Closed(false));
}

/// Kept half-open past `on_eof`: a send from another thread still reaches the peer, and a
/// shutdown from there closes the connection once it is written (the loop is woken for it).
#[test]
fn a_half_open_connection_sends_from_another_thread() {
    let (e, rx) = handler(Mode::Keep);
    let mut s = connect(&e);
    let c = opened(&rx);
    s.write_all(b"ask").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    expect(&rx, Ev::Eof);
    thread::sleep(Duration::from_millis(50));
    assert!(c.is_open(), "still open after the end of stream");
    let big = vec![b'y'; 2 << 20];
    c.send(&big).unwrap();
    c.shutdown_write_after_send();
    assert_eq!(read_all(&mut s), big);
    expect(&rx, Ev::Closed(false));
    assert!(!c.is_open());
}

/// A panic in `on_eof` closes the connection, with an error.
#[test]
fn a_panic_in_on_eof_closes_the_connection() {
    let (e, rx) = handler(Mode::Panic);
    let mut s = connect(&e);
    drop(opened(&rx)); // as above
    s.shutdown(Shutdown::Write).unwrap();
    expect(&rx, Ev::Eof);
    expect(&rx, Ev::Closed(true));
    assert_eq!(read_all(&mut s), b"");
}

/// A peer that resets a half-open connection with nothing queued: the epoll loops close it
/// (level-triggered, the hang-up would otherwise come back on every wait). io_uring arms no
/// receive after the end of stream and kqueue no filter with nothing to write, so there the
/// connection notices on its next send or idles out: not tested.
#[test]
fn a_reset_closes_a_half_open_connection() {
    if !cfg!(target_os = "linux") || std::env::var("AKIO_TEST_BACKEND").as_deref() == Ok("uring") {
        return;
    }
    let (e, rx) = handler(Mode::Keep);
    let s = connect(&e);
    let c = opened(&rx);
    // Bytes the client never reads: closing with them unread sends a reset.
    c.send(b"unread").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    expect(&rx, Ev::Eof);
    let mut one = [0u8; 1];
    s.peek(&mut one).unwrap();
    drop(s);
    expect(&rx, Ev::Closed(true));
}
