//! Connection handles, close deadlines, accept and close hooks (ADR-180, akit A232), for the
//! M15-T40 benchmark. Linux (CPU comes from `/proc/stat`; 0 elsewhere).
//!
//! Needs the A232 API (`Listener::on_accept` / `on_close`, `ConnHandle::close_after`), so it is
//! built on the trees with the change (feat and cur) only. The no-hooks A/B against the tree
//! before A232 is `conn-plain-bench` (bench/results/conn-hooks-2026-12-16/tools), the same
//! server and client code with the hook modes removed, built on base, feat and cur from one
//! source.
//!
//! An in-process akio / akio-http server with `threads` I/O threads on `backend` (`epoll`, or
//! `uring`) and blocking std clients on threads of the same process over loopback. Every
//! connection's client socket binds its source address from `CONN_SRC_IPS` loopback addresses
//! (default 256, 127.0.0.1 and up), so the client's ephemeral ports are not exhausted by
//! TIME_WAIT while the other scenarios run and the memory measurement's 100k sockets fit.
//! `CONN_SRC_IPS=0` dials unbound (127.0.0.1), for a host whose loopback has only that address.
//!
//! * `churn <plain|hooks|deadline> <seconds> <conns> <backend> <threads>`: TCP echo server; each
//!   client connects, sends 64 bytes, shuts its send direction and reads the echo until the
//!   server's close, over and over. Prints connections per second and CPU per connection.
//! * `http <plain|hooks|deadline> <seconds> <conns> <backend> <threads>`: HTTP/1.1 server
//!   (`GET /plaintext`); each client connects, sends one request with `Connection: close` and
//!   reads the answer until the server's close, over and over. Prints connections per second
//!   and CPU per connection.
//! * `mem-server <plain|hooks|deadline>`: the TCP echo server for the memory measurement; prints
//!   `READY <addr>` and runs until killed. `deadline` gives each connection `close_after(1 h)`
//!   in `on_accept` (a posted task and a wheel timer per connection, none firing during the
//!   hold). The orchestrator reads the server's VmRSS before and after the client's connections.
//! * `mem-client <addr> <conns>`: dials `conns` connections and holds them idle; prints
//!   `CONNECTED <conns>` once they are all dialled, and holds until killed.
//!
//! Modes: `plain` no hooks; `hooks` `on_accept` + `on_close` (one boxed wrapper per connection);
//! `deadline` the same hooks with `on_accept` calling `close_after(60 s)` (churn / http).
//!
//! `accepted` / `closed` count the listener's `on_accept` / `on_close` calls (0 in plain); after
//! the clients stop the program waits up to 2 s for `closed` to catch `accepted` and prints the
//! number still open, so `on_close` once per connection shows in the row.
#![allow(missing_docs)]

use std::io::{Read, Write};
use std::mem::size_of;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use akio::{Backend, Conn, Engine, Handler, Listener, fn_acceptor};
use akio_http::{Context, Router, serve};

use akio::ConnHandle;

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

/// The number of loopback source addresses the clients bind (`CONN_SRC_IPS`, default 256; 0
/// dials unbound).
fn src_ips() -> usize {
    static SRC_IPS: OnceLock<usize> = OnceLock::new();
    *SRC_IPS.get_or_init(|| {
        std::env::var("CONN_SRC_IPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(256)
    })
}

/// A client socket bound to the `n`-th source address (127.0.0.1 and up), then connected: each
/// source address has its own ephemeral port range, so TIME_WAIT on one does not starve another.
/// `std::net` has no bound-then-connect socket here, so this is a few libc calls; the fd is
/// owned by a `TcpStream` from the moment it exists.
fn connect_from(at: SocketAddr, n: u64) -> std::io::Result<TcpStream> {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(dst) = at else {
        return TcpStream::connect(at);
    };
    let slots = src_ips();
    if slots == 0 {
        return TcpStream::connect(at);
    }
    let idx = (n as usize % slots) + 1;
    let src = Ipv4Addr::new(127, 0, (idx / 256) as u8, (idx % 256) as u8);
    let sock_addr = |ip: Ipv4Addr, port: u16| libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        // SAFETY: `sockaddr_in` is a plain C struct with no validity invariants; zeroing it
        // and then assigning the fields above leaves a well-formed address.
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: `socket(AF_INET, SOCK_STREAM, 0)` creates a TCP socket; the returned fd is
    // checked for `< 0` before use and is not owned by anyone else.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a valid, open, unowned socket fd from the call above; `from_raw_fd`
    // takes its ownership exactly once.
    let s = unsafe { TcpStream::from_raw_fd(fd) };
    let local = sock_addr(src, 0);
    // SAFETY: `fd` is the valid socket fd owned by `s` above; `local` is a well-formed
    // `sockaddr_in` of the size passed.
    let rc = unsafe {
        libc::bind(
            fd,
            &local as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let remote = sock_addr(*dst.ip(), dst.port());
    // SAFETY: `fd` is the valid socket fd owned by `s` above; `remote` is a well-formed
    // `sockaddr_in` of the size passed.
    let rc = unsafe {
        libc::connect(
            fd,
            &remote as *const libc::sockaddr_in as *const libc::sockaddr,
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(s)
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Plain,
    Hooks,
    Deadline,
}

impl Mode {
    fn parse(s: &str) -> Mode {
        match s {
            "plain" => Mode::Plain,
            "hooks" => Mode::Hooks,
            "deadline" => Mode::Deadline,
            _ => panic!("mode: plain, hooks, deadline"),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Mode::Plain => "plain",
            Mode::Hooks => "hooks",
            Mode::Deadline => "deadline",
        }
    }
}

static ACCEPTED: AtomicU64 = AtomicU64::new(0);
static CLOSED: AtomicU64 = AtomicU64::new(0);
static CONNERR: AtomicU64 = AtomicU64::new(0);

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

/// Attaches the listener's hooks for `mode`: `hooks` counts `on_accept` / `on_close` (with
/// `on_close`, every connection gets one boxed handler wrapper); `deadline` also gives each
/// connection `close_after(deadline)` in `on_accept`.
fn hooked(l: Listener, mode: Mode, deadline: Duration) -> Listener {
    match mode {
        Mode::Plain => l,
        Mode::Hooks => l
            .on_accept(|_h: &ConnHandle| {
                ACCEPTED.fetch_add(1, Ordering::Relaxed);
            })
            .on_close(|_h: &ConnHandle| {
                CLOSED.fetch_add(1, Ordering::Relaxed);
            }),
        Mode::Deadline => l
            .on_accept(move |h: &ConnHandle| {
                ACCEPTED.fetch_add(1, Ordering::Relaxed);
                let _ = h.close_after(deadline);
            })
            .on_close(|_h: &ConnHandle| {
                CLOSED.fetch_add(1, Ordering::Relaxed);
            }),
    }
}

fn backend(be: &str) -> Backend {
    if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn tcp_server(mode: Mode, be: &str, threads: usize, deadline: Duration) -> (Engine, SocketAddr) {
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend(be))
        .threads(threads);
    let l = hooked(l, mode, deadline);
    let e = Engine::builder()
        .listen(l.serve(fn_acceptor(|_c: &Conn<Echo>| Echo)))
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

fn http_server(mode: Mode, be: &str, threads: usize, deadline: Duration) -> (Engine, SocketAddr) {
    let app = Router::new().get("/plaintext", |ctx: &mut Context| {
        ctx.text(200, "Hello, World!");
    });
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend(be))
        .threads(threads);
    let l = hooked(l, mode, deadline);
    let e = Engine::builder()
        .listen(l.serve(serve(app)))
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

/// Runs `conns` client threads doing `one` for `secs` seconds after an unmeasured 500 ms warm-up;
/// returns (units per second, units in the window, the whole machine's busy CPU seconds).
fn run_window(
    secs: u64,
    conns: usize,
    at: SocketAddr,
    one: fn(SocketAddr, &AtomicBool, &AtomicU64),
) -> (f64, u64, f64) {
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            thread::spawn(move || one(at, &stop, &done))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up, unmeasured
    let b0 = busy_jiffies();
    let n0 = done.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let busy = (busy_jiffies() - b0) as f64 / 100.0; // USER_HZ
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let units = n1 - n0;
    (units as f64 / el, units, busy)
}

/// Waits (up to 2 s) for `closed` to catch `accepted` after the clients have stopped; returns how
/// many connections are still open. `on_close` runs once for every connection `on_accept` saw, so
/// the row's `accepted` and `closed` must match.
fn settle() -> u64 {
    for _ in 0..200 {
        let a = ACCEPTED.load(Ordering::Relaxed);
        if CLOSED.load(Ordering::Relaxed) >= a {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(50));
    let a = ACCEPTED.load(Ordering::Relaxed);
    let c = CLOSED.load(Ordering::Relaxed);
    a.saturating_sub(c)
}

/// One TCP connection: connect, send 64 bytes, shut the send side, read the echo until the
/// server's close (the server closes first, as in eof-bench's churn, so the client's ephemeral
/// ports are not left in TIME_WAIT).
fn churn_one(at: SocketAddr, stop: &AtomicBool, done: &AtomicU64) {
    let msg = [7u8; 64];
    let mut buf = [0u8; 256];
    let mut n = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = connect_from(at, n) else {
            CONNERR.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(1));
            continue;
        };
        n += 1;
        let _ = s.set_nodelay(true);
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&msg).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut got = 0;
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("read: {e}"),
            }
        }
        assert_eq!(got, 64);
        done.fetch_add(1, Ordering::Relaxed);
    }
}

/// One HTTP/1.1 short connection: connect, send one `GET /plaintext` with `Connection: close`,
/// read the answer until the server's close.
fn http_one(at: SocketAddr, stop: &AtomicBool, done: &AtomicU64) {
    let req = b"GET /plaintext HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut buf = Vec::with_capacity(512);
    let mut n = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = connect_from(at, n) else {
            CONNERR.fetch_add(1, Ordering::Relaxed);
            thread::sleep(Duration::from_millis(1));
            continue;
        };
        n += 1;
        let _ = s.set_nodelay(true);
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req).unwrap();
        buf.clear();
        s.read_to_end(&mut buf).unwrap();
        assert!(buf.starts_with(b"HTTP/1.1 200"), "answer");
        assert!(buf.ends_with(b"Hello, World!"), "body");
        done.fetch_add(1, Ordering::Relaxed);
    }
}

fn mem_server(mode: Mode) {
    // 1 h: a deadline is set on every connection and none fires during the hold.
    let (_e, at) = tcp_server(mode, "epoll", 2, Duration::from_secs(3600));
    println!("READY {at}");
    let _ = std::io::stdout().flush();
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

fn mem_client(at: SocketAddr, conns: usize) {
    let workers = 4usize;
    let mut threads = Vec::new();
    for t in 0..workers {
        let n = conns / workers + usize::from(t < conns % workers);
        threads.push(thread::spawn(move || {
            let mut held = Vec::with_capacity(n);
            for i in 0..n {
                let s = loop {
                    match connect_from(at, (i * workers + t) as u64) {
                        Ok(s) => break s,
                        Err(_) => thread::sleep(Duration::from_millis(1)),
                    }
                };
                let _ = s.set_nodelay(true);
                held.push(s);
            }
            held
        }));
    }
    let held: Vec<Vec<TcpStream>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    println!("CONNECTED {conns}");
    let _ = std::io::stdout().flush();
    thread::sleep(Duration::from_secs(3600));
    drop(held);
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    match arg(0, "churn").as_str() {
        "churn" => {
            let mode = Mode::parse(&arg(1, "plain"));
            let secs: u64 = arg(2, "5").parse().unwrap();
            let conns: usize = arg(3, "16").parse().unwrap();
            let be = arg(4, "epoll");
            let threads: usize = arg(5, "2").parse().unwrap();
            let (_e, at) = tcp_server(mode, &be, threads, Duration::from_secs(60));
            let (rate, units, busy) = run_window(secs, conns, at, churn_one);
            let per = if units > 0 {
                busy / units as f64 * 1e6
            } else {
                0.0
            };
            let still = settle();
            println!(
                "churn mode={} done={} rate={:.0} cpu-us={:.2} accepted={} closed={} still-open={} connect-errors={} src-ips={}",
                mode.name(),
                units,
                rate,
                per,
                ACCEPTED.load(Ordering::Relaxed),
                CLOSED.load(Ordering::Relaxed),
                still,
                CONNERR.load(Ordering::Relaxed),
                src_ips()
            );
        }
        "http" => {
            let mode = Mode::parse(&arg(1, "plain"));
            let secs: u64 = arg(2, "5").parse().unwrap();
            let conns: usize = arg(3, "16").parse().unwrap();
            let be = arg(4, "epoll");
            let threads: usize = arg(5, "2").parse().unwrap();
            let (_e, at) = http_server(mode, &be, threads, Duration::from_secs(60));
            let (rate, units, busy) = run_window(secs, conns, at, http_one);
            let per = if units > 0 {
                busy / units as f64 * 1e6
            } else {
                0.0
            };
            let still = settle();
            println!(
                "http mode={} done={} rate={:.0} cpu-us={:.2} accepted={} closed={} still-open={} connect-errors={} src-ips={}",
                mode.name(),
                units,
                rate,
                per,
                ACCEPTED.load(Ordering::Relaxed),
                CLOSED.load(Ordering::Relaxed),
                still,
                CONNERR.load(Ordering::Relaxed),
                src_ips()
            );
        }
        "mem-server" => mem_server(Mode::parse(&arg(1, "plain"))),
        "mem-client" => {
            let at: SocketAddr = arg(1, "127.0.0.1:9000").parse().unwrap();
            let conns: usize = arg(2, "100000").parse().unwrap();
            mem_client(at, conns);
        }
        m => panic!("mode {m}: churn, http, mem-server, mem-client"),
    }
}
