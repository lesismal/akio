//! Protocol sniffing costs (docs/DEV-PLAN.md "Protocol sniffing": a micro-bench of the sniff and
//! the accept hand-over).
//!
//! * `sniff <iters>`: the first bytes of each protocol akio-mux recognises (a TLS ClientHello
//!   with a server name and ALPN, an HTTP/1.1 request, the HTTP/2 preface and SETTINGS, SOCKS5,
//!   SOCKS4, a `Rule::Prefix` protocol, and bytes nothing matches), each looked at `iters` times
//!   by (a) its own rule's `Rule::decide` alone and (b) a whole route table in the order a mux
//!   tries it (`TlsSni`, `Tls`, `Http`, `Socks5`, `Socks4`, `Prefix`; the same walk as
//!   `Mux::pick`, which is private), and the PROXY protocol v1 and v2 headers by
//!   `ProxyHeader::parse`. Prints nanoseconds per sniff, one line per buffer.
//! * `accept <secs> <conns> <epoll|uring> <threads> <raw|http> <plain|mux>`: `conns` clients
//!   each connect, send a 64-byte request and read the whole answer up to the server's close
//!   (the server closes first, so TIME_WAIT stays on its side), over and over. `raw`: an akio
//!   handler answers 64 bytes to the 64 bytes `PING..` and closes (routed by
//!   `Rule::Prefix(b"PING")`); `http`: akio-http answers `GET /` with `ok` (routed by
//!   `Rule::Http`; the request says `Connection: close`). `plain` serves the handler on the
//!   listener; `mux` serves a `Mux` with a `Rule::Tls` route first and the handler's route
//!   second, so every connection is sniffed and handed over. Prints connections per second and the machine's CPU time per connection
//!   (Linux: `/proc/stat`; 0 elsewhere). Epoll schedules as `AKIO_DEFAULT_SCHEDULING` says.
//!
//! `cargo run --release -p akio-mux --example sniff-bench -- sniff 10000000`
//! `cargo run --release -p akio-mux --example sniff-bench -- accept 5 16 epoll 4 raw mux`

use std::{
    hint::black_box,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, Handler, Listener, fn_acceptor};
use akio_http::{Context, Router, serve};
use akio_mux::{
    Decision, Mux, Rule, SniMatcher,
    proxy::{ProxyHeader, Version},
};

/// Busy and total jiffies of the whole machine (`/proc/stat`, first line).
fn cpu_jiffies() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = s
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = v.iter().sum();
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total - idle, total)
}

/// A ClientHello record: server name, ALPN `h2` and `http/1.1`, one cipher suite.
fn client_hello(sni: &str) -> Vec<u8> {
    let mut exts = Vec::new();
    let l = sni.len() as u16;
    exts.extend_from_slice(&[0, 0]);
    exts.extend_from_slice(&(l + 5).to_be_bytes());
    exts.extend_from_slice(&(l + 3).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&l.to_be_bytes());
    exts.extend_from_slice(sni.as_bytes());
    let mut list = Vec::new();
    for p in [&b"h2"[..], b"http/1.1"] {
        list.push(p.len() as u8);
        list.extend_from_slice(p);
    }
    exts.extend_from_slice(&[0, 16]);
    exts.extend_from_slice(&((list.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
    exts.extend_from_slice(&list);
    let mut body = vec![3, 3];
    body.extend_from_slice(&[1u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut msg = vec![1];
    msg.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    rec.extend_from_slice(&msg);
    rec
}

/// The route table walk of `Mux::pick`: the first `Yes` not behind an undecided rule; `None`
/// to wait for more bytes; `Some(usize::MAX)` for the fallback.
fn pick(table: &[Rule], b: &[u8], max_sniff: usize) -> Option<usize> {
    let mut undecided = false;
    let mut matched = None;
    for (i, rule) in table.iter().enumerate() {
        match rule.decide(b) {
            Decision::Yes if !undecided => return Some(i),
            Decision::Yes => {
                matched = Some(i);
                break;
            }
            Decision::NeedMore => undecided = true,
            Decision::No => {}
        }
    }
    if undecided && b.len() < max_sniff {
        return None;
    }
    Some(matched.unwrap_or(usize::MAX))
}

/// Nanoseconds per call of `f` over `iters` calls.
fn time(iters: u64, mut f: impl FnMut() -> usize) -> f64 {
    let mut acc = 0usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        acc = acc.wrapping_add(f());
    }
    let el = t0.elapsed();
    black_box(acc);
    el.as_nanos() as f64 / iters as f64
}

fn decision(d: Decision) -> usize {
    d as usize
}

fn sniff_main(iters: u64) {
    let mut h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    h2.extend_from_slice(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 100]);
    let cases: Vec<(&str, Vec<u8>, Rule)> = vec![
        ("tls", client_hello("other.example"), Rule::Tls),
        (
            "tls-sni",
            client_hello("example.com"),
            Rule::TlsSni(SniMatcher::new(["example.com"])),
        ),
        (
            "http1",
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n".to_vec(),
            Rule::Http,
        ),
        ("http2", h2, Rule::Http),
        ("socks5", vec![5, 1, 0], Rule::Socks5),
        (
            "socks4",
            vec![4, 1, 0, 80, 127, 0, 0, 1, b'u', 0],
            Rule::Socks4,
        ),
        (
            "prefix",
            b"PING 1234567890\r\n".to_vec(),
            Rule::Prefix(b"PING".to_vec()),
        ),
        (
            "none",
            b"hello there, nothing matches this\r\n".to_vec(),
            Rule::Http,
        ),
    ];
    let table = [
        Rule::TlsSni(SniMatcher::new(["example.com"])),
        Rule::Tls,
        Rule::Http,
        Rule::Socks5,
        Rule::Socks4,
        Rule::Prefix(b"PING".to_vec()),
    ];
    // A table with an SNI rule sniffs up to TLS_SNIFF_BYTES, as the mux does.
    let max_sniff = akio_mux::TLS_SNIFF_BYTES;
    for (name, buf, rule) in &cases {
        let rule_ns = time(iters, || decision(rule.decide(black_box(buf))));
        let table_ns = time(iters, || {
            pick(black_box(&table), black_box(buf), max_sniff).unwrap_or(usize::MAX - 1)
        });
        let got = pick(&table, buf, max_sniff);
        println!(
            "sniff {name} bytes {} rule-ns {rule_ns:.1} table-ns {table_ns:.1} route {}",
            buf.len(),
            match got {
                Some(usize::MAX) => "fallback".to_string(),
                Some(i) => i.to_string(),
                None => "wait".to_string(),
            }
        );
    }
    let src: SocketAddr = "192.0.2.1:56324".parse().unwrap();
    let dst: SocketAddr = "198.51.100.2:443".parse().unwrap();
    let h = ProxyHeader::proxy(src, dst);
    for (name, v) in [("proxy-v1", Version::V1), ("proxy-v2", Version::V2)] {
        let mut buf = h.encode(v).expect("encodes");
        let n = buf.len();
        buf.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let ns = time(iters, || {
            ProxyHeader::parse(black_box(&buf)).map_or(0, |(_, n)| n)
        });
        println!("sniff {name} bytes {n} parse-ns {ns:.1}");
    }
}

/// The raw protocol: 64 bytes in, 64 bytes back, then the close.
struct Pong(usize);

impl Handler for Pong {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        self.0 += data.len();
        if self.0 >= 64 {
            self.0 -= 64;
            let _ = c.send(&[b'p'; 64]);
            c.close_after_send();
        }
    }
}

fn server(be: &str, threads: usize, http: bool, mux: bool) -> (Engine, SocketAddr) {
    let backend = if be == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    };
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend)
        .threads(threads);
    let pong = || fn_acceptor(|_c: &Conn<Pong>| Pong(0));
    let app = || serve(Router::new().get("/", |ctx: &mut Context| ctx.text(200, "ok")));
    let l = match (http, mux) {
        (false, false) => l.serve(pong()),
        (true, false) => l.serve(app()),
        (false, true) => l.serve_any(
            Mux::new()
                .route(Rule::Tls, pong())
                .route(Rule::Prefix(b"PING".to_vec()), pong()),
        ),
        (true, true) => l.serve_any(Mux::new().route(Rule::Tls, pong()).route(Rule::Http, app())),
    };
    let e = Engine::builder().listen(l).build().unwrap();
    e.start().unwrap();
    let at = e.local_addrs()[0];
    (e, at)
}

/// A 64-byte request of the protocol.
fn request(http: bool) -> Vec<u8> {
    let mut r = if http {
        let head = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX-Pad: ";
        let mut r = head.to_vec();
        r.resize(64 - 4, b'a');
        r.extend_from_slice(b"\r\n\r\n");
        r
    } else {
        let mut r = b"PING".to_vec();
        r.resize(64, b'.');
        r
    };
    r.truncate(64);
    assert_eq!(r.len(), 64);
    r
}

/// Whether `got` holds a whole answer: 64 bytes (raw), or an HTTP head and its body.
fn complete(http: bool, got: &[u8]) -> bool {
    if !http {
        return got.len() >= 64;
    }
    let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&got[..end]);
    let len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .expect("content-length");
    got.len() >= end + 4 + len
}

fn client(at: SocketAddr, http: bool, stop: &AtomicBool, done: &AtomicU64) {
    let req = request(http);
    let mut buf = [0u8; 1024];
    let mut got = Vec::with_capacity(1024);
    while !stop.load(Ordering::Relaxed) {
        let Ok(mut s) = TcpStream::connect(at) else {
            continue;
        };
        let _ = s.set_nodelay(true);
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(&req).unwrap();
        // The server closes first, once it answered, so the closed connections wait in
        // TIME_WAIT on its side and the clients' ports stay free.
        got.clear();
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => panic!("read: {e}"),
            }
        }
        assert!(complete(http, &got), "a whole answer");
        done.fetch_add(1, Ordering::Relaxed);
    }
}

fn accept_main(a: &[String]) {
    let arg = |i: usize, d: &str| a.get(i).cloned().unwrap_or_else(|| d.to_string());
    let secs: u64 = arg(0, "5").parse().unwrap();
    let conns: usize = arg(1, "16").parse().unwrap();
    let be = arg(2, "epoll");
    let threads: usize = arg(3, "2").parse().unwrap();
    let http = match arg(4, "raw").as_str() {
        "raw" => false,
        "http" => true,
        p => panic!("unknown protocol {p}"),
    };
    let mux = match arg(5, "mux").as_str() {
        "plain" => false,
        "mux" => true,
        m => panic!("unknown listener {m}"),
    };
    let (_e, at) = server(&be, threads, http, mux);
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..conns)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            thread::spawn(move || client(at, http, &stop, &done))
        })
        .collect();
    thread::sleep(Duration::from_millis(500)); // warm up
    let (c0, _) = cpu_jiffies();
    let n0 = done.load(Ordering::Relaxed);
    let t0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let n1 = done.load(Ordering::Relaxed);
    let el = t0.elapsed().as_secs_f64();
    let (c1, _) = cpu_jiffies();
    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    let cpu = (c1 - c0) as f64 / 100.0; // USER_HZ
    let n = (n1 - n0) as f64;
    println!(
        "accept-{}-{} conns/s {:.0} cpu-us/conn {:.2}",
        if http { "http" } else { "raw" },
        if mux { "mux" } else { "plain" },
        n / el,
        if n > 0.0 { cpu / n * 1e6 } else { 0.0 }
    );
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("sniff") => sniff_main(a.get(1).map_or(1_000_000, |s| s.parse().unwrap())),
        Some("accept") => accept_main(&a[1..]),
        _ => {
            eprintln!(
                "usage: sniff-bench sniff <iters>\n       sniff-bench accept <secs> <conns> <epoll|uring> <threads> <raw|http> <plain|mux>"
            );
            std::process::exit(2);
        }
    }
}
