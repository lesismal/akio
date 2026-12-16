//! Connection handles, close deadlines, accept and close hooks (ADR-180, akit A232), for the
//! M15-T40 benchmark: the plain harness. Linux (CPU comes from `/proc/stat`; 0 elsewhere).
//!
//! The same source is built against base = the tree before A232 (f1f7aa619), feat = the A232
//! commit (7fc1db893) and cur = the branch tree: it uses only API that existed before A232 (no
//! `Listener::on_accept` / `on_close`, no `ConnHandle`), so the no-hooks A/B runs the same code
//! on every tree. `conn-hook-bench` (crates/akio-http/examples) is the same server and client
//! code with the `hooks` and `deadline` modes added, built on feat and cur.
//!
//! An in-process akio / akio-http server with `threads` I/O threads on `backend` (`epoll`, or
//! `uring`) and blocking std clients on threads of the same process over loopback. Every
//! connection's client socket binds its source address from `CONN_SRC_IPS` loopback addresses
//! (default 256, 127.0.0.1 and up), so the client's ephemeral ports are not exhausted by
//! TIME_WAIT while the other scenarios run and the memory measurement's 100k sockets fit.
//! `CONN_SRC_IPS=0` dials unbound (127.0.0.1), for a host whose loopback has only that address.
//!
//! * `churn plain <seconds> <conns> <backend> <threads>`: TCP echo server; each client connects, sends
//!   64 bytes, shuts its send direction and reads the echo until the server's close, over and
//!   over. Prints connections per second and CPU per connection.
//! * `http plain <seconds> <conns> <backend> <threads>`: HTTP/1.1 server (`GET /plaintext`); each
//!   client connects, sends one request with `Connection: close` and reads the answer until the
//!   server's close, over and over. Prints connections per second and CPU per connection.
//! * `mem-server plain`: the TCP echo server for the memory measurement; prints `READY <addr>` and
//!   runs until killed. The orchestrator reads the server's VmRSS before and after the
//!   client's connections.
//! * `mem-client <addr> <conns>`: dials `conns` connections and holds them idle; prints
//!   `CONNECTED <conns>` once they are all dialled, and holds until killed.
//!
//! The only mode is `plain` (no hooks; `accepted` / `closed` / `still-open` are 0 in its row).
//! `plain` is still the first argument, as in conn-hook-bench, so one command runs either binary
//! for the plain scenarios; `hooks` and `deadline` are refused here.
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
        ..unsafe { std::mem::zeroed() }
    };
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let s = unsafe { TcpStream::from_raw_fd(fd) };
    let local = sock_addr(src, 0);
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

static CONNERR: AtomicU64 = AtomicU64::new(0);

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn backend(be: &str) -> Backend {
    if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn tcp_server(be: &str, threads: usize) -> (Engine, SocketAddr) {
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend(be))
        .threads(threads);
    let e = Engine::builder()
        .listen(l.serve(fn_acceptor(|_c: &Conn<Echo>| Echo)))
        .build()
        .unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

fn http_server(be: &str, threads: usize) -> (Engine, SocketAddr) {
    let app = Router::new().get("/plaintext", |ctx: &mut Context| {
        ctx.text(200, "Hello, World!");
    });
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend(be))
        .threads(threads);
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

fn mem_server() {
    let (_e, at) = tcp_server("epoll", 2);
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

fn plain_only(mode: &str) {
    assert!(
        mode == "plain",
        "conn-plain-bench does only the plain mode (got {mode}); hooks and deadline are conn-hook-bench"
    );
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    match arg(0, "churn").as_str() {
        "churn" => {
            plain_only(&arg(1, "plain"));
            let secs: u64 = arg(2, "5").parse().unwrap();
            let conns: usize = arg(3, "16").parse().unwrap();
            let be = arg(4, "epoll");
            let threads: usize = arg(5, "2").parse().unwrap();
            let (_e, at) = tcp_server(&be, threads);
            let (rate, units, busy) = run_window(secs, conns, at, churn_one);
            let per = if units > 0 {
                busy / units as f64 * 1e6
            } else {
                0.0
            };
            println!(
                "churn mode=plain done={} rate={:.0} cpu-us={:.2} accepted=0 closed=0 still-open=0 connect-errors={} src-ips={}",
                units,
                rate,
                per,
                CONNERR.load(Ordering::Relaxed),
                src_ips()
            );
        }
        "http" => {
            plain_only(&arg(1, "plain"));
            let secs: u64 = arg(2, "5").parse().unwrap();
            let conns: usize = arg(3, "16").parse().unwrap();
            let be = arg(4, "epoll");
            let threads: usize = arg(5, "2").parse().unwrap();
            let (_e, at) = http_server(&be, threads);
            let (rate, units, busy) = run_window(secs, conns, at, http_one);
            let per = if units > 0 {
                busy / units as f64 * 1e6
            } else {
                0.0
            };
            println!(
                "http mode=plain done={} rate={:.0} cpu-us={:.2} accepted=0 closed=0 still-open=0 connect-errors={} src-ips={}",
                units,
                rate,
                per,
                CONNERR.load(Ordering::Relaxed),
                src_ips()
            );
        }
        "mem-server" => {
            plain_only(&arg(1, "plain"));
            mem_server();
        }
        "mem-client" => {
            let at: SocketAddr = arg(1, "127.0.0.1:9000").parse().unwrap();
            let conns: usize = arg(2, "100000").parse().unwrap();
            mem_client(at, conns);
        }
        m => panic!("mode {m}: churn, http, mem-server, mem-client"),
    }
}
