//! WebSocket and short-connection loads for ADR-188 and ADR-189's A/B runs (docs/DEV-PLAN.md).
//! Linux (CPU comes from `/proc/stat`; 0 elsewhere). An in-process akio-http server (HTTP/1.1)
//! with `threads` I/O threads on `backend` (`epoll`, or `uring`; epoll schedules as
//! `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops` for per-thread loops),
//! driven by blocking std clients on threads of the same process (WebSocket frames written by
//! hand, masked with a zero key). CPU is the whole machine's busy time over the window, so it
//! includes the clients.
//!
//! * `echo <seconds> <conns> <size> <inflight> <backend> <threads>`: `conns` WebSocket clients
//!   each keep `inflight` binary messages of `size` bytes in flight against an echo handler
//!   (`on_message_ref` + `send_binary`, sent from inside the read: the batch path). `inflight` 1
//!   is the `ws` load, 16 the `ws-pipelined` one. Prints messages echoed per second and CPU per
//!   message.
//! * `broadcast <seconds> <conns> <senders> <size> <backend> <threads>`: `conns` server sessions
//!   kept busy reading (each client streams `size`-byte messages to the server without pause;
//!   the handler drops them) while `senders` threads that are not I/O threads send `size`-byte
//!   messages into every session's `WsSender`: whatever arrives while the session's I/O thread
//!   is inside its read goes to the late queue (ADR-189). Each session has a window of messages
//!   sent but not yet received by its client (64, at most 1 MiB in all), so the queues stay
//!   bounded the same way at both commits; senders that find every window more than half full
//!   wait for a client to drain one. Prints broadcast messages delivered per second, CPU per
//!   message, and how many sends were refused (`Overloaded`; expected 0).
//! * `close <seconds> <conns> <backend> <threads>`: `conns` clients each connect, send one
//!   `GET /plaintext` with `Connection: close` and read the answer until the server's close,
//!   over and over (HTTP/1.1 short connections: ADR-188's close path on io_uring). Prints
//!   connections per second and CPU per connection.
//!
//! `cargo run --release -p akio-http --example ws-late-bench -- echo 5 64 128 16 uring 4`
//!
//! Uses only API that exists both before and after ADR-188/189, so the same file builds against
//! either tree.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Engine, Listener};
use akio_http::{
    Context, Router, WsOptions, serve,
    ws::{MessageRef, WsHandler, WsSender},
};

/// Busy jiffies of the whole machine (`/proc/stat`, first line); 0 where there is no `/proc`.
fn busy_jiffies() -> u64 {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    v.iter().sum::<u64>() - v.get(3).copied().unwrap_or(0) - v.get(4).copied().unwrap_or(0)
}

/// Messages a broadcast session may have sent but not yet received by its client.
fn window(size: usize) -> usize {
    (1usize << 20).div_ceil(size.max(1)).clamp(1, 64)
}

struct Echo;

impl WsHandler for Echo {
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        let _ = match msg {
            MessageRef::Text(t) => ws.send_text(t),
            MessageRef::Binary(b) => ws.send_binary(b),
        };
    }
}

/// One broadcast session, as the senders see it.
struct Slot {
    tx: OnceLock<WsSender>,
    /// Messages sent to it and not yet received by its client.
    out: AtomicUsize,
}

struct Board {
    slots: Vec<Slot>,
    registered: AtomicUsize,
    win: usize,
    /// Senders wait here while every window is more than half full.
    gate: Mutex<()>,
    room: Condvar,
}

impl Board {
    fn any_room(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.out.load(Ordering::Acquire) <= self.win / 2)
    }
}

/// A broadcast session's server side: its first message names its slot; the rest is dropped.
struct Sink {
    board: Arc<Board>,
    named: bool,
}

impl WsHandler for Sink {
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        if self.named {
            return;
        }
        self.named = true;
        let b = match msg {
            MessageRef::Binary(b) => b,
            MessageRef::Text(t) => t.as_bytes(),
        };
        let id = u64::from_le_bytes(b[..8].try_into().unwrap()) as usize;
        if self.board.slots[id].tx.set(ws.clone()).is_ok() {
            self.board.registered.fetch_add(1, Ordering::AcqRel);
        }
    }
}

fn server(be: &str, threads: usize, board: Arc<Board>) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    let opts = WsOptions::default();
    let opts2 = opts.clone();
    let app = Router::new()
        .get("/plaintext", |ctx: &mut Context| {
            ctx.text(200, "Hello, World!");
        })
        .get("/ws", move |ctx: &mut Context| {
            ctx.upgrade_websocket(Echo, &opts);
        })
        .get("/sink", move |ctx: &mut Context| {
            ctx.upgrade_websocket(
                Sink {
                    board: board.clone(),
                    named: false,
                },
                &opts2,
            );
        });
    let e = Engine::builder()
        .listen(
            Listener::tcp("127.0.0.1:0".parse().unwrap())
                .backend(backend)
                .threads(threads)
                .serve(serve(app)),
        )
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

/// A client frame: binary, final, masked with a zero key (the payload goes as is).
fn client_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0x82u8];
    let n = payload.len();
    if n < 126 {
        f.push(0x80 | n as u8);
    } else if n < 65536 {
        f.push(0x80 | 126);
        f.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        f.push(0x80 | 127);
        f.extend_from_slice(&(n as u64).to_be_bytes());
    }
    f.extend_from_slice(&[0, 0, 0, 0]);
    f.extend_from_slice(payload);
    f
}

/// Reads one server frame (unmasked), returning its payload length; `None` at the end.
fn read_frame(r: &mut BufReader<TcpStream>, buf: &mut Vec<u8>) -> Option<usize> {
    let mut h = [0u8; 2];
    r.read_exact(&mut h).ok()?;
    let n = match h[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b).ok()?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b).ok()?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    if buf.len() < n {
        buf.resize(n, 0);
    }
    r.read_exact(&mut buf[..n]).ok()?;
    assert_eq!(h[0] & 0x0f, 2, "a binary frame");
    Some(n)
}

/// Opens a WebSocket on `path`; returns the reader (whose inner stream also writes).
fn ws_connect(at: SocketAddr, path: &str) -> BufReader<TcpStream> {
    let s = TcpStream::connect(at).unwrap();
    s.set_nodelay(true).unwrap();
    let mut r = BufReader::with_capacity(64 << 10, s);
    write!(
        r.get_mut(),
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    .unwrap();
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 101"), "upgrade refused: {line}");
    loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    r
}

/// Waits a warm-up, then measures `done` over `secs`; returns (units per second, units, busy CPU
/// seconds).
fn window_of(secs: u64, done: &AtomicU64) -> (f64, u64, f64) {
    thread::sleep(Duration::from_millis(500)); // warm up
    let (b0, n0, t0) = (busy_jiffies(), done.load(Ordering::Relaxed), Instant::now());
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let busy = (busy_jiffies() - b0) as f64 / 100.0; // USER_HZ
    ((n1 - n0) as f64 / el, n1 - n0, busy)
}

fn per_us(busy: f64, units: u64) -> f64 {
    if units == 0 {
        0.0
    } else {
        busy / units as f64 * 1e6
    }
}

fn echo(secs: u64, conns: usize, size: usize, inflight: usize, at: SocketAddr) {
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let frame = Arc::new(client_frame(&vec![7u8; size]));
    let mut socks = Vec::new();
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let mut r = ws_connect(at, "/ws");
            socks.push(r.get_ref().try_clone().unwrap());
            let (stop, done, frame) = (stop.clone(), done.clone(), frame.clone());
            thread::spawn(move || {
                let mut buf = vec![0u8; size];
                for _ in 0..inflight {
                    r.get_mut().write_all(&frame).unwrap();
                }
                while !stop.load(Ordering::Relaxed) {
                    match read_frame(&mut r, &mut buf) {
                        Some(n) => assert_eq!(n, size),
                        None => return,
                    }
                    done.fetch_add(1, Ordering::Relaxed);
                    if r.get_mut().write_all(&frame).is_err() {
                        return;
                    }
                }
            })
        })
        .collect();
    let (rate, n, busy) = window_of(secs, &done);
    stop.store(true, Ordering::Relaxed);
    for s in &socks {
        let _ = s.shutdown(Shutdown::Both);
    }
    for w in workers {
        w.join().unwrap();
    }
    println!(
        "ws-echo size {size} inflight {inflight} msgs/s {rate:.0} cpu-us/msg {:.3}",
        per_us(busy, n)
    );
}

fn broadcast(
    secs: u64,
    conns: usize,
    senders: usize,
    size: usize,
    at: SocketAddr,
    board: Arc<Board>,
) {
    let stop = Arc::new(AtomicBool::new(false));
    let delivered = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let frame = Arc::new(client_frame(&vec![7u8; size]));
    let mut socks = Vec::new();
    let mut threads = Vec::new();
    for id in 0..conns {
        let mut r = ws_connect(at, "/sink");
        r.get_mut()
            .write_all(&client_frame(&(id as u64).to_le_bytes()))
            .unwrap();
        let mut w = r.get_ref().try_clone().unwrap();
        socks.push(r.get_ref().try_clone().unwrap());
        // The writer: streams to the server without pause, keeping its session busy reading.
        let (stop2, frame2) = (stop.clone(), frame.clone());
        threads.push(thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                if w.write_all(&frame2).is_err() {
                    return;
                }
            }
        }));
        // The reader: drains the broadcast, giving its session's window back.
        let (board2, delivered2) = (board.clone(), delivered.clone());
        threads.push(thread::spawn(move || {
            let mut buf = vec![0u8; size];
            let half = board2.win / 2;
            while let Some(n) = read_frame(&mut r, &mut buf) {
                assert_eq!(n, size);
                delivered2.fetch_add(1, Ordering::Relaxed);
                let prev = board2.slots[id].out.fetch_sub(1, Ordering::AcqRel);
                if prev == half + 1 {
                    let _g = board2.gate.lock().unwrap();
                    board2.room.notify_all();
                }
            }
        }));
    }
    while board.registered.load(Ordering::Acquire) < conns {
        thread::yield_now();
    }
    let senders: Vec<_> = (0..senders)
        .map(|_| {
            let (board, stop, refused) = (board.clone(), stop.clone(), refused.clone());
            thread::spawn(move || {
                let msg = vec![9u8; size];
                while !stop.load(Ordering::Relaxed) {
                    let mut sent = 0;
                    for s in &board.slots {
                        // Take a place in the window first; give it back if it was full.
                        if s.out.fetch_add(1, Ordering::AcqRel) >= board.win {
                            s.out.fetch_sub(1, Ordering::AcqRel);
                            continue;
                        }
                        match s.tx.get().unwrap().send_binary(&msg) {
                            Ok(()) => sent += 1,
                            Err(_) => {
                                s.out.fetch_sub(1, Ordering::AcqRel);
                                refused.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    if sent == 0 {
                        let mut g = board.gate.lock().unwrap();
                        while !board.any_room() && !stop.load(Ordering::Relaxed) {
                            g = board.room.wait(g).unwrap();
                        }
                    }
                }
            })
        })
        .collect();
    let (rate, n, busy) = window_of(secs, &delivered);
    stop.store(true, Ordering::Relaxed);
    {
        let _g = board.gate.lock().unwrap();
        board.room.notify_all();
    }
    for s in senders {
        s.join().unwrap();
    }
    for s in &socks {
        let _ = s.shutdown(Shutdown::Both);
    }
    for t in threads {
        t.join().unwrap();
    }
    println!(
        "ws-broadcast size {size} msgs/s {rate:.0} cpu-us/msg {:.3} refused {}",
        per_us(busy, n),
        refused.load(Ordering::Relaxed)
    );
}

fn close(secs: u64, conns: usize, at: SocketAddr) {
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            thread::spawn(move || {
                let req =
                    b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
                let mut buf = Vec::with_capacity(512);
                while !stop.load(Ordering::Relaxed) {
                    let Ok(mut s) = TcpStream::connect(at) else {
                        continue;
                    };
                    let _ = s.set_nodelay(true);
                    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    s.write_all(req).unwrap();
                    buf.clear();
                    s.read_to_end(&mut buf).unwrap();
                    assert!(buf.starts_with(b"HTTP/1.1 200"), "answer");
                    assert!(buf.ends_with(b"Hello, World!"), "body");
                    done.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    let (rate, n, busy) = window_of(secs, &done);
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    println!(
        "http-close conns/s {rate:.0} cpu-us/conn {:.2}",
        per_us(busy, n)
    );
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let num = |i: usize, d: &str| -> usize { arg(i, d).parse().expect("a number") };
    let mode = arg(0, "echo");
    let secs = num(1, "5") as u64;
    let conns = num(2, "64");
    let (be, threads, size, senders, inflight) = match mode.as_str() {
        "echo" => (arg(5, "epoll"), num(6, "4"), num(3, "128"), 0, num(4, "1")),
        "broadcast" => (arg(5, "epoll"), num(6, "4"), num(4, "128"), num(3, "2"), 0),
        "close" => (arg(3, "epoll"), num(4, "4"), 0, 0, 0),
        m => panic!("unknown mode {m} (echo, broadcast, close)"),
    };
    let win = window(size);
    let board = Arc::new(Board {
        slots: (0..conns)
            .map(|_| Slot {
                tx: OnceLock::new(),
                out: AtomicUsize::new(0),
            })
            .collect(),
        registered: AtomicUsize::new(0),
        win,
        gate: Mutex::new(()),
        room: Condvar::new(),
    });
    let (_e, at) = server(&be, threads, board.clone());
    match mode.as_str() {
        "echo" => echo(secs, conns, size, inflight.max(1), at),
        "broadcast" => broadcast(secs, conns, senders.max(1), size, at, board),
        _ => close(secs, conns, at),
    }
}
