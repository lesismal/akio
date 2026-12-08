//! M15-T03: the UDP accept filter (ADR-178) under load. Copied into `crates/akio/examples/` for
//! the build on the benchmark host (not part of the tree).
//!
//! ```text
//! udp-filter-bench serve <kind> <addr> <threads> <epoll|uring> <filter>
//!   kind   dgram   serve_datagrams echo (ADR-065); the filter is asked per datagram
//!          peer    per-peer UDP listener: echo, then close the peer, so every exchange of a
//!                  client makes a new peer (the server keeps nothing between them)
//!          refuse  per-peer UDP listener whose acceptor closes every peer in on_open and
//!                  drops its data: main's way of refusing a peer without a filter
//!          sink    serve_datagrams that only counts what it receives (no reply): with a flood,
//!                  the receive path and the filter alone; the count goes in the peers column
//!          bound   Engine::bind_udp (filter none) / bind_udp_filtered, the `peer` acceptor
//!   filter none | allow (|_| true) | lookup (HashSet<IpAddr> of 1,024 addresses holding
//!          127.0.0.1: allowed) | deny (the same set without it: refused)
//!   Prints once a second: seconds, peers opened, datagrams filtered (cumulative).
//! udp-filter-bench newpeer <addr> <threads> <secs>
//!   each thread: a fresh socket (new port), 64 B out, wait for the echo (200 ms), close
//! udp-filter-bench flood <addr> <threads> <sockets> <secs>
//!   64 B datagrams as fast as the threads send them, round robin over the sockets; no reply
//! ```

use std::{
    collections::HashSet,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{
    Acceptor, Backend, Conn, DatagramSender, Datagrams, DatagramsHandler, Engine, Handler,
    Listener, Replies,
};

struct DgramEcho;
impl DatagramsHandler for DgramEcho {
    fn on_datagrams(&mut self, batch: &Datagrams<'_>, out: &mut Replies) {
        for (peer, data) in batch {
            let _ = out.send_to(data, peer);
        }
    }
}

/// Counts the datagrams of each batch (one counter per I/O thread).
struct Sink(Arc<AtomicU64>);
impl DatagramsHandler for Sink {
    fn on_datagrams(&mut self, batch: &Datagrams<'_>, _out: &mut Replies) {
        self.0.fetch_add(batch.len() as u64, Ordering::Relaxed);
    }
}

/// Echo, then close: the peer's next datagram makes a new peer.
struct EchoClose;
impl Handler for EchoClose {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
        c.close();
    }
}

/// Drops what arrives (the peer is closed in on_open).
struct Drop_;
impl Handler for Drop_ {
    fn on_data(&mut self, _c: &Conn<Self>, _data: &[u8]) {}
}

#[derive(Clone)]
struct Opens(Arc<AtomicU64>);
impl Acceptor for Opens {
    type Handler = EchoClose;
    fn on_open(&self, _c: &Conn<EchoClose>) -> EchoClose {
        self.0.fetch_add(1, Ordering::Relaxed);
        EchoClose
    }
}

#[derive(Clone)]
struct Refuse(Arc<AtomicU64>);
impl Acceptor for Refuse {
    type Handler = Drop_;
    fn on_open(&self, c: &Conn<Drop_>) -> Drop_ {
        self.0.fetch_add(1, Ordering::Relaxed);
        c.close();
        Drop_
    }
}

type Filter = Arc<dyn Fn(&SocketAddr) -> bool + Send + Sync>;

/// 1,024 addresses (10.0.x.y), plus 127.0.0.1 when `allow_local`.
fn lookup(allow_local: bool) -> Filter {
    let mut set: HashSet<IpAddr> = (0..1024u32)
        .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)))
        .collect();
    if allow_local {
        set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    } else {
        set.insert(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)));
    }
    Arc::new(move |p: &SocketAddr| set.contains(&p.ip()))
}

fn filter(name: &str) -> Option<Filter> {
    match name {
        "none" => None,
        "allow" => Some(Arc::new(|_: &SocketAddr| true)),
        "lookup" => Some(lookup(true)),
        "deny" => Some(lookup(false)),
        other => panic!("unknown filter {other}"),
    }
}

fn serve(a: &[String]) -> std::io::Result<()> {
    let (kind, addr): (&str, SocketAddr) = (&a[0], a[1].parse().expect("address"));
    let threads: usize = a[2].parse().expect("threads");
    let backend = match a[3].as_str() {
        "uring" => Backend::IoUring(Default::default()),
        _ => Backend::Epoll,
    };
    let f = filter(&a[4]);
    let opened = Arc::new(AtomicU64::new(0));
    let sinks: Arc<std::sync::Mutex<Vec<Arc<AtomicU64>>>> = Arc::default();
    let with = |l: Listener| match f.clone() {
        Some(f) => l.filter(move |p| f(p)),
        None => l,
    };
    let mut cfg = akio::Config::default();
    cfg.udp_max_peers = Some(1 << 20);
    let mut b = Engine::builder().config(cfg);
    let mut bound = None;
    match kind {
        "dgram" => {
            let l = with(Listener::udp(addr).backend(backend).threads(threads));
            b = b.listen(l.serve_datagrams(|_: &DatagramSender| DgramEcho));
        }
        "sink" => {
            let l = with(Listener::udp(addr).backend(backend).threads(threads));
            let sinks = sinks.clone();
            b = b.listen(l.serve_datagrams(move |_: &DatagramSender| {
                let c = Arc::new(AtomicU64::new(0));
                sinks.lock().unwrap().push(c.clone());
                Sink(c)
            }));
        }
        "peer" => {
            let l = with(Listener::udp(addr).threads(threads));
            b = b.listen(l.serve(Opens(opened.clone())));
        }
        "refuse" => {
            let l = with(Listener::udp(addr).threads(threads));
            b = b.listen(l.serve(Refuse(opened.clone())));
        }
        "bound" => b = b.udp_client_threads(1),
        other => panic!("unknown kind {other}"),
    }
    let e = b.build()?;
    e.start()?;
    if kind == "bound" {
        let acc = Opens(opened.clone());
        bound = Some(match f.clone() {
            Some(f) => e.bind_udp_filtered(addr, acc, move |p| f(p))?,
            None => e.bind_udp(addr, acc)?,
        });
    }
    let _keep = bound;
    let t0 = Instant::now();
    loop {
        thread::sleep(Duration::from_secs(1));
        println!(
            "{:.1} {} {}",
            t0.elapsed().as_secs_f64(),
            opened.load(Ordering::Relaxed)
                + sinks
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|c| c.load(Ordering::Relaxed))
                    .sum::<u64>(),
            e.metrics().total.filtered
        );
    }
}

fn newpeer(a: &[String]) {
    let addr: SocketAddr = a[0].parse().expect("address");
    let (threads, secs): (usize, u64) = (a[1].parse().unwrap(), a[2].parse().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let (ok, lost) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (stop, ok, lost) = (stop.clone(), ok.clone(), lost.clone());
            thread::spawn(move || {
                let msg = [b'x'; 64];
                let mut buf = [0u8; 128];
                while !stop.load(Ordering::Relaxed) {
                    let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
                    s.connect(addr).expect("connect");
                    s.set_read_timeout(Some(Duration::from_millis(200))).ok();
                    let _ = s.send(&msg);
                    match s.recv(&mut buf) {
                        Ok(64) => ok.fetch_add(1, Ordering::Relaxed),
                        _ => lost.fetch_add(1, Ordering::Relaxed),
                    };
                }
            })
        })
        .collect();
    let t = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    let el = t.elapsed().as_secs_f64();
    let n = ok.load(Ordering::Relaxed);
    for h in hs {
        let _ = h.join();
    }
    println!(
        "newpeer {:.0} peers/s lost={}",
        n as f64 / el,
        lost.load(Ordering::Relaxed)
    );
}

fn flood(a: &[String]) {
    let addr: SocketAddr = a[0].parse().expect("address");
    let (threads, socks, secs): (usize, usize, u64) =
        (a[1].parse().unwrap(), a[2].parse().unwrap(), a[3].parse().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let per = socks.div_ceil(threads).max(1);
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (stop, sent) = (stop.clone(), sent.clone());
            thread::spawn(move || {
                let ss: Vec<UdpSocket> = (0..per)
                    .map(|_| {
                        let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
                        s.connect(addr).expect("connect");
                        s
                    })
                    .collect();
                let msg = [b'x'; 64];
                let mut n = 0u64;
                let mut i = 0;
                while !stop.load(Ordering::Relaxed) {
                    for _ in 0..64 {
                        match ss[i].send(&msg) {
                            Ok(_) => n += 1,
                            Err(e) if e.kind() == ErrorKind::Interrupted => {}
                            Err(_) => {}
                        }
                        i = (i + 1) % ss.len();
                    }
                }
                sent.fetch_add(n, Ordering::Relaxed);
            })
        })
        .collect();
    let t = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    let el = t.elapsed().as_secs_f64();
    for h in hs {
        let _ = h.join();
    }
    println!("flood {:.0} sent/s", sent.load(Ordering::Relaxed) as f64 / el);
}

fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("serve") => serve(&a[1..]),
        Some("newpeer") => {
            newpeer(&a[1..]);
            Ok(())
        }
        Some("flood") => {
            flood(&a[1..]);
            Ok(())
        }
        _ => {
            eprintln!("usage: see the module documentation");
            std::process::exit(2)
        }
    }
}
