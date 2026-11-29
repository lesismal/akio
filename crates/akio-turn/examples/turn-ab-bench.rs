//! Same-run A/B workloads for akio-turn's ADR-186 (akit A256, A257, A258: a relay port range,
//! hooks for an embedding server, settings changed on a running server and a drain). Built
//! against the tree before ADR-186 and the tree with it (`RUSTFLAGS="--cfg akio_new"`): what
//! only the new tree has is under `cfg(akio_new)`. CPU is the whole machine's busy time from
//! `/proc/stat` over the measured window (Linux; 0 elsewhere). `backend` is `epoll` (default; it
//! schedules as `AKIO_DEFAULT_SCHEDULING` says: work stealing by default, `event-loops` for
//! per-thread loops) or `uring`. Server and clients share the process; clients are blocking std
//! sockets on threads.
//!
//! ```text
//! cargo run --release -p akio-turn --example turn-ab-bench -- <mode> ...
//! ```
//!
//! * `relay <pairs> <secs> <threads> [backend]`: `turn-relay-bench`'s load: `pairs`
//!   client/peer pairs, each with an allocation and a channel, blast 100-byte datagrams both
//!   ways. Prints datagrams relayed per second (each way and in all) and CPU per datagram.
//!   `TURN_AB_HOOKS=none|relay|event` (new tree only; the base tree always runs `none`)
//!   installs no hook, an `on_relay` that returns true, or an `on_event` that counts events.
//! * `alloc <secs> <clients> <threads> [backend]`: `clients` UDP clients each loop an
//!   authenticated Allocate and a Refresh with lifetime 0 (freeing it): allocations per second.
//!   Then each holds one allocation and loops Refresh with lifetime 600: refreshes per second.
//!   Each printed with CPU per request pair / request. `TURN_AB_HOOKS` applies here too.
//! * `alloc-range <secs> <clients> <threads> [backend]` (new tree only): the allocation loop of
//!   `alloc` with no relay port range, with a range of `TURN_AB_RANGE` ports (default 2000,
//!   from port `TURN_AB_RANGE_BASE`, default 20000) left free, and with that range nearly used
//!   up: every port but `TURN_AB_RANGE_LEFT` (default
//!   `4 * clients`) held by plain `UdpSocket`s of this process (`ulimit -n`
//!   must allow them).
//! * `stats <allocs>`: the time of one `stats()` call on a `TurnCore` holding `allocs`
//!   allocations (`TurnServer::stats` sums its shards' `TurnCore::stats`, which is what
//!   changed). The core is driven directly with fake client addresses and relays, so 100k
//!   allocations need no sockets.
//! * `stream <secs> <clients> <threads> [backend]`: `clients` TURN-over-TCP clients, each with
//!   a UDP allocation and a channel to a UDP peer, send ChannelData of `TURN_AB_PAYLOAD` bytes
//!   (default 1000) over TCP while the peer sends datagrams back; prints relayed MB/s each way
//!   and CPU per MB. The new tree sets `max_stream_message` to `TURN_AB_STREAM_MAX` (default
//!   2048).
//!
//! Result lines are `key value` pairs, e.g. `relay-none dgrams/s 123456 cpu-us/dgram 8.21`.
#![allow(unexpected_cfgs)]

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use akio::{Backend, Engine, Listener};
use akio_turn::framing::FrameReader;
use akio_turn::stun::{
    Class, Message, MessageBuilder, Method, attr, long_term_key, transaction_id,
};
use akio_turn::{TurnConfig, TurnCore, TurnEnv, TurnServer, static_auth};

/// Busy jiffies of the whole machine (`/proc/stat`, first line); 0 where it is absent.
fn cpu_jiffies() -> u64 {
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
    total - idle
}

/// Measures `secs` seconds (after a second of warm-up) of `counters`: each one's units per
/// second, and the machine's CPU microseconds per unit of their sum.
fn measure(secs: u64, counters: &[&AtomicU64]) -> (Vec<f64>, f64) {
    let read = || -> Vec<u64> { counters.iter().map(|c| c.load(Ordering::Relaxed)).collect() };
    thread::sleep(Duration::from_secs(1)); // warm-up
    let (b0, c0, t0) = (cpu_jiffies(), read(), Instant::now());
    thread::sleep(Duration::from_secs(secs));
    let (b1, c1) = (cpu_jiffies(), read());
    let wall = t0.elapsed().as_secs_f64();
    let d: Vec<f64> = c0.iter().zip(&c1).map(|(a, b)| (b - a) as f64).collect();
    let n: f64 = d.iter().sum();
    let busy_us = (b1 - b0) as f64 * 10_000.0; // USER_HZ = 100
    (
        d.iter().map(|x| x / wall).collect(),
        if n > 0.0 { busy_us / n } else { 0.0 },
    )
}

fn backend(name: &str) -> Backend {
    if name == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

/// The hooks `TURN_AB_HOOKS` asks for (new tree only), and the label printed for them.
fn hooks(cfg: TurnConfig, events: &Arc<AtomicU64>) -> (TurnConfig, &'static str) {
    #[cfg(akio_new)]
    {
        match std::env::var("TURN_AB_HOOKS").as_deref() {
            Ok("relay") => return (cfg.on_relay(|_, _, _| true), "relay"),
            Ok("event") => {
                let ev = events.clone();
                return (
                    cfg.on_event(move |_| {
                        ev.fetch_add(1, Ordering::Relaxed);
                    }),
                    "event",
                );
            }
            _ => {}
        }
    }
    let _ = events;
    (cfg, "none")
}

fn config() -> TurnConfig {
    let auth = static_auth("akio", [("bench", "secret")]);
    let mut cfg =
        TurnConfig::new("akio", auth, "127.0.0.1".parse().expect("ip")).allow_private_peers(true);
    cfg.max_allocations = 10_000_000;
    cfg.max_allocations_per_user = 10_000_000;
    cfg
}

/// A TURN server on a UDP (or, with `tcp`, a TCP) listener.
fn server(cfg: TurnConfig, tcp: bool, be: &str, threads: usize) -> (TurnServer, Arc<Engine>) {
    let turn = TurnServer::new(cfg);
    let addr = "127.0.0.1:0".parse().expect("addr");
    let l = if tcp {
        Listener::tcp(addr).serve(turn.stream())
    } else {
        Listener::udp(addr).serve(turn.clone())
    };
    let mut b = Engine::builder().listen(l.backend(backend(be)).threads(threads));
    if tcp {
        // The relays are UDP sockets: they need UDP I/O threads of their own.
        b = b.udp_client_threads(threads);
    }
    let engine = Arc::new(b.build().expect("engine"));
    turn.set_engine(&engine);
    engine.start().expect("start");
    (turn, engine)
}

/// A client's socket to the server: UDP (requests retransmitted on a timeout) or TCP.
enum Wire {
    Udp(UdpSocket, SocketAddr),
    Tcp(TcpStream, FrameReader, Vec<Vec<u8>>),
}

struct Client {
    w: Wire,
    nonce: String,
    key: [u8; 16],
}

impl Client {
    fn new(w: Wire) -> Client {
        Client {
            w,
            nonce: String::new(),
            key: long_term_key("bench", "akio", "secret"),
        }
    }

    /// Sends `req` and returns the answer with transaction id `tid`.
    fn exchange(&mut self, req: &[u8], tid: [u8; 12]) -> Vec<u8> {
        let is_answer = |b: &[u8]| Message::parse(b).is_ok_and(|m| m.transaction_id() == tid);
        match &mut self.w {
            Wire::Udp(s, server) => {
                let mut buf = vec![0u8; 2048];
                for _ in 0..50 {
                    s.send_to(req, *server).expect("send");
                    loop {
                        match s.recv_from(&mut buf) {
                            Ok((n, _)) if is_answer(&buf[..n]) => return buf[..n].to_vec(),
                            Ok(_) => {}
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::WouldBlock | ErrorKind::TimedOut
                                ) =>
                            {
                                break; // retransmit
                            }
                            Err(e) => panic!("recv: {e}"),
                        }
                    }
                }
                panic!("no answer");
            }
            Wire::Tcp(s, reader, got) => {
                s.write_all(req).expect("write");
                let mut buf = vec![0u8; 4096];
                loop {
                    if let Some(i) = got.iter().position(|m| is_answer(m)) {
                        return got.swap_remove(i);
                    }
                    let n = s.read(&mut buf).expect("read");
                    assert!(n > 0, "server closed");
                    reader
                        .push(&buf[..n], |m| got.push(m.to_vec()))
                        .expect("frame");
                }
            }
        }
    }

    /// A request with credentials (fetching a nonce first): the answer.
    fn request(&mut self, m: Method, f: impl Fn(MessageBuilder) -> MessageBuilder) -> Vec<u8> {
        for _ in 0..3 {
            let tid = transaction_id();
            let mut b = f(MessageBuilder::new(m, Class::Request, tid));
            if !self.nonce.is_empty() {
                b = b
                    .attr(attr::USERNAME, b"bench")
                    .attr(attr::REALM, b"akio")
                    .attr(attr::NONCE, self.nonce.as_bytes())
                    .integrity(&self.key);
            }
            let buf = self.exchange(&b.build(), tid);
            let msg = Message::parse(&buf).expect("parse");
            match msg.error_code() {
                Some((401 | 438, _)) => {
                    self.nonce = msg.get_str(attr::NONCE).expect("nonce").to_owned();
                }
                _ => return buf,
            }
        }
        panic!("still challenged");
    }

    /// Allocates a UDP relay: its address, or the error code.
    fn allocate(&mut self) -> Result<SocketAddr, u16> {
        let r = self.request(Method::ALLOCATE, |b| {
            b.attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0])
        });
        let m = Message::parse(&r).expect("parse");
        match m.error_code() {
            Some((code, _)) => Err(code),
            None => Ok(m.get_xor_addr(attr::XOR_RELAYED_ADDRESS).expect("relay")),
        }
    }

    /// A Refresh for `secs` seconds: whether it succeeded.
    fn refresh(&mut self, secs: u32) -> bool {
        let r = self.request(Method::REFRESH, |b| {
            b.attr(attr::LIFETIME, &secs.to_be_bytes())
        });
        Message::parse(&r).expect("parse").error_code().is_none()
    }

    fn channel_bind(&mut self, ch: u16, peer: SocketAddr) {
        let r = self.request(Method::CHANNEL_BIND, |b| {
            b.attr(attr::CHANNEL_NUMBER, &[(ch >> 8) as u8, ch as u8, 0, 0])
                .xor_addr(attr::XOR_PEER_ADDRESS, peer)
        });
        assert!(Message::parse(&r).expect("parse").error_code().is_none());
    }
}

fn udp_client(server: SocketAddr, timeout: Duration) -> Client {
    let s = UdpSocket::bind("127.0.0.1:0").expect("client");
    s.set_read_timeout(Some(timeout)).expect("timeout");
    Client::new(Wire::Udp(s, server))
}

fn relay(pairs: usize, secs: u64, threads: usize, be: &str) {
    let events = Arc::new(AtomicU64::new(0));
    let (cfg, label) = hooks(config(), &events);
    let (_turn, engine) = server(cfg, false, be, threads);
    let server = engine.local_addrs()[0];

    let stop = Arc::new(AtomicBool::new(false));
    let to_peer = Arc::new(AtomicU64::new(0));
    let to_client = Arc::new(AtomicU64::new(0));
    let mut joins = Vec::new();
    let mut setups = Vec::new();
    for i in 0..pairs {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("peer");
        let paddr = peer.local_addr().expect("addr");
        let mut c = udp_client(server, Duration::from_millis(500));
        let relay = c.allocate().expect("allocate");
        let ch = 0x4000 + i as u16;
        c.channel_bind(ch, paddr);
        let Wire::Udp(s, _) = c.w else { unreachable!() };
        setups.push((peer, s, relay, ch));
    }
    // Traffic starts once every allocation exists.
    for (peer, cs_sock, relay, ch) in setups {
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        cs_sock
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        let cs = cs_sock.try_clone().expect("clone");
        let ps = peer.try_clone().expect("clone");
        let st = stop.clone();
        joins.push(thread::spawn(move || {
            let mut d = vec![0u8; 104];
            d[..2].copy_from_slice(&ch.to_be_bytes());
            d[2..4].copy_from_slice(&100u16.to_be_bytes());
            while !st.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    let _ = cs.send_to(&d, server);
                }
            }
        }));
        let st = stop.clone();
        joins.push(thread::spawn(move || {
            let d = [7u8; 100];
            while !st.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    let _ = ps.send_to(&d, relay);
                }
            }
        }));
        for (sock, ctr) in [(peer, to_peer.clone()), (cs_sock, to_client.clone())] {
            let st = stop.clone();
            joins.push(thread::spawn(move || {
                let mut b = [0u8; 2048];
                while !st.load(Ordering::Relaxed) {
                    if sock.recv_from(&mut b).is_ok() {
                        ctr.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
    }
    let (r, cpu) = measure(secs, &[&to_peer, &to_client]);
    stop.store(true, Ordering::Relaxed);
    for j in joins {
        let _ = j.join();
    }
    println!(
        "relay-{label} be {be} pairs {pairs} threads {threads} dgrams/s {:.0} to_peer/s {:.0} to_client/s {:.0} cpu-us/dgram {cpu:.3} events {}",
        r[0] + r[1],
        r[0],
        r[1],
        events.load(Ordering::Relaxed),
    );
    engine.shutdown();
    engine.wait();
}

/// `clients` threads looping Allocate then Refresh(0) for `secs` seconds on a server from
/// `cfg`: prints allocations per second.
fn alloc_loop(name: &str, cfg: TurnConfig, secs: u64, clients: usize, threads: usize, be: &str) {
    let (_turn, engine) = server(cfg, false, be, threads);
    let server = engine.local_addrs()[0];
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let mut joins = Vec::new();
    for _ in 0..clients {
        let (stop, done, errors) = (stop.clone(), done.clone(), errors.clone());
        joins.push(thread::spawn(move || {
            let mut c = udp_client(server, Duration::from_millis(1000));
            while !stop.load(Ordering::Relaxed) {
                match c.allocate() {
                    Ok(_) => {
                        c.refresh(0);
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(code) => {
                        if errors.fetch_add(1, Ordering::Relaxed) == 0 {
                            eprintln!("first refused Allocate: {code}");
                        }
                    }
                }
            }
        }));
    }
    let (r, cpu) = measure(secs, &[&done]);
    let rate = r[0];
    stop.store(true, Ordering::Relaxed);
    for j in joins {
        let _ = j.join();
    }
    println!(
        "{name} be {be} clients {clients} threads {threads} allocs/s {rate:.0} cpu-us/alloc {cpu:.2} errors {}",
        errors.load(Ordering::Relaxed)
    );
    engine.shutdown();
    engine.wait();
}

fn alloc(secs: u64, clients: usize, threads: usize, be: &str) {
    let events = Arc::new(AtomicU64::new(0));
    let (cfg, label) = hooks(config(), &events);
    alloc_loop(&format!("alloc-{label}"), cfg, secs, clients, threads, be);

    // Refreshes on held allocations.
    let (cfg, label) = hooks(config(), &events);
    let (_turn, engine) = server(cfg, false, be, threads);
    let server = engine.local_addrs()[0];
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicU64::new(0));
    let mut joins = Vec::new();
    for _ in 0..clients {
        let mut c = udp_client(server, Duration::from_millis(1000));
        c.allocate().expect("allocate");
        let (stop, done) = (stop.clone(), done.clone());
        joins.push(thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                assert!(c.refresh(600), "refresh refused");
                done.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    let (r, cpu) = measure(secs, &[&done]);
    let rate = r[0];
    stop.store(true, Ordering::Relaxed);
    for j in joins {
        let _ = j.join();
    }
    println!(
        "refresh-{label} be {be} clients {clients} threads {threads} refreshes/s {rate:.0} cpu-us/refresh {cpu:.2} events {}",
        events.load(Ordering::Relaxed)
    );
    engine.shutdown();
    engine.wait();
}

#[cfg(akio_new)]
fn alloc_range(secs: u64, clients: usize, threads: usize, be: &str) {
    let env = |k: &str, d: u16| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let min = env("TURN_AB_RANGE_BASE", 20_000);
    let n = env("TURN_AB_RANGE", 2_000);
    let max = min + (n - 1);
    alloc_loop("alloc-range-none", config(), secs, clients, threads, be);
    alloc_loop(
        "alloc-range-free",
        config().relay_ports(min, max),
        secs,
        clients,
        threads,
        be,
    );
    // Every port of the range but `TURN_AB_RANGE_LEFT` (default `4 * clients`; the last ones)
    // held by sockets of our own.
    let keep = usize::from(env("TURN_AB_RANGE_LEFT", (4 * clients).min(60_000) as u16))
        .min(usize::from(n) - 1);
    let mut held = Vec::new();
    let mut taken = 0usize;
    for p in min..=max - keep as u16 {
        match UdpSocket::bind(("127.0.0.1", p)) {
            Ok(s) => held.push(s),
            Err(e) if e.kind() == ErrorKind::AddrInUse => taken += 1, // another's: as used up
            Err(e) => panic!("bind {p}: {e} (raise `ulimit -n` above the range's size)"),
        }
    }
    // Of the ports left, those free now (a bind of our own, dropped at once).
    let free = (max - keep as u16 + 1..=max)
        .filter(|&p| UdpSocket::bind(("127.0.0.1", p)).is_ok())
        .count();
    println!(
        "alloc-range ports {min}-{max} held {} taken-by-others {taken} left {keep} left-free {free}",
        held.len()
    );
    alloc_loop(
        "alloc-range-full",
        config().relay_ports(min, max),
        secs,
        clients,
        threads,
        be,
    );
    drop(held);
}

/// A `TurnEnv` for a `TurnCore` driven directly: relays are made-up addresses, the last
/// answer to a client is kept.
struct FakeEnv {
    next: u32,
    last: Vec<u8>,
}

impl TurnEnv for FakeEnv {
    fn send_to_client(&mut self, _client: SocketAddr, data: &[u8]) {
        self.last.clear();
        self.last.extend_from_slice(data);
    }
    fn send_to_peer(&mut self, _relay: SocketAddr, _peer: SocketAddr, _data: &[u8]) {}
    fn open_relay(
        &mut self,
        _client: SocketAddr,
        _addr: SocketAddr,
    ) -> std::io::Result<SocketAddr> {
        self.next += 1;
        let n = self.next;
        let ip = std::net::Ipv4Addr::new(11, (n >> 16) as u8, (n >> 8) as u8, n as u8);
        Ok(SocketAddr::new(ip.into(), 3478))
    }
    fn close_relay(&mut self, _relay: SocketAddr) {}
}

fn stats(allocs: usize) {
    let mut core = TurnCore::new(config());
    let mut env = FakeEnv {
        next: 0,
        last: Vec::new(),
    };
    let key = long_term_key("bench", "akio", "secret");
    let now = Instant::now();
    let t0 = Instant::now();
    for i in 0..allocs {
        let n = i as u32;
        let ip = std::net::Ipv4Addr::new(10, (n >> 16) as u8, (n >> 8) as u8, n as u8);
        let client = SocketAddr::new(ip.into(), 40_000);
        let req = |nonce: Option<&str>| {
            let mut b = MessageBuilder::new(Method::ALLOCATE, Class::Request, transaction_id())
                .attr(attr::REQUESTED_TRANSPORT, &[17, 0, 0, 0]);
            if let Some(nonce) = nonce {
                b = b
                    .attr(attr::USERNAME, b"bench")
                    .attr(attr::REALM, b"akio")
                    .attr(attr::NONCE, nonce.as_bytes())
                    .integrity(&key);
            }
            b.build()
        };
        core.handle_client(now, client, &req(None), &mut env);
        let nonce = Message::parse(&env.last)
            .expect("parse")
            .get_str(attr::NONCE)
            .expect("nonce")
            .to_owned();
        core.handle_client(now, client, &req(Some(&nonce)), &mut env);
        assert!(
            Message::parse(&env.last)
                .expect("parse")
                .error_code()
                .is_none(),
            "allocate refused"
        );
    }
    let setup = t0.elapsed();
    let held = core.stats().allocations;
    assert_eq!(held, allocs);
    // Calls until a second has passed (at least 10).
    let t0 = Instant::now();
    let mut calls = 0u64;
    let mut sum = 0usize;
    while calls < 10 || t0.elapsed() < Duration::from_secs(1) {
        sum = sum.wrapping_add(std::hint::black_box(core.stats()).allocations);
        calls += 1;
    }
    let per = t0.elapsed().as_secs_f64() * 1e6 / calls as f64;
    std::hint::black_box(sum);
    println!(
        "stats allocs {allocs} us/call {per:.2} ns/alloc {:.2} calls {calls} setup-s {:.2}",
        per * 1000.0 / allocs.max(1) as f64,
        setup.as_secs_f64()
    );
}

fn stream(secs: u64, clients: usize, threads: usize, be: &str) {
    let payload: usize = std::env::var("TURN_AB_PAYLOAD")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
        & !3; // a multiple of 4: no padding on the stream
    #[allow(unused_mut)]
    let mut cfg = config();
    #[cfg(not(akio_new))]
    let bound = 0usize;
    #[cfg(akio_new)]
    let bound = std::env::var("TURN_AB_STREAM_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2048usize);
    #[cfg(akio_new)]
    {
        cfg = cfg.max_stream_message(bound);
    }
    let (_turn, engine) = server(cfg, true, be, threads);
    let server = engine.local_addrs()[0];
    let stop = Arc::new(AtomicBool::new(false));
    let to_peer = Arc::new(AtomicU64::new(0));
    let to_client = Arc::new(AtomicU64::new(0));
    let mut joins = Vec::new();
    for i in 0..clients {
        let peer = UdpSocket::bind("127.0.0.1:0").expect("peer");
        let paddr = peer.local_addr().expect("addr");
        let s = TcpStream::connect(server).expect("connect");
        s.set_nodelay(true).expect("nodelay");
        let mut c = Client::new(Wire::Tcp(s, FrameReader::new(), Vec::new()));
        let relay = c.allocate().expect("allocate");
        let ch = 0x4000 + i as u16;
        c.channel_bind(ch, paddr);
        let Wire::Tcp(s, mut reader, _) = c.w else {
            unreachable!()
        };
        s.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        peer.set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        // Client sender: ChannelData over TCP, 32 to a write.
        let mut ws = s.try_clone().expect("clone");
        let st = stop.clone();
        joins.push(thread::spawn(move || {
            let mut one = vec![0u8; 4 + payload];
            one[..2].copy_from_slice(&ch.to_be_bytes());
            one[2..4].copy_from_slice(&(payload as u16).to_be_bytes());
            let batch = one.repeat(32);
            while !st.load(Ordering::Relaxed) {
                if ws.write_all(&batch).is_err() {
                    return;
                }
            }
        }));
        // Client receiver: ChannelData from the peer, over TCP.
        let mut rs = s;
        let (st, ctr) = (stop.clone(), to_client.clone());
        joins.push(thread::spawn(move || {
            let mut b = vec![0u8; 64 << 10];
            while !st.load(Ordering::Relaxed) {
                match rs.read(&mut b) {
                    Ok(0) => return,
                    Ok(n) => {
                        let mut bytes = 0u64;
                        reader
                            .push(&b[..n], |m| {
                                if m[0] >> 6 == 1 {
                                    bytes += u64::from(u16::from_be_bytes([m[2], m[3]]));
                                }
                            })
                            .expect("frame");
                        ctr.fetch_add(bytes, Ordering::Relaxed);
                    }
                    Err(_) => {}
                }
            }
        }));
        // Peer sender and receiver.
        let ps = peer.try_clone().expect("clone");
        let st = stop.clone();
        joins.push(thread::spawn(move || {
            let d = vec![7u8; payload];
            while !st.load(Ordering::Relaxed) {
                for _ in 0..64 {
                    let _ = ps.send_to(&d, relay);
                }
            }
        }));
        let (st, ctr) = (stop.clone(), to_peer.clone());
        joins.push(thread::spawn(move || {
            let mut b = vec![0u8; 65536];
            while !st.load(Ordering::Relaxed) {
                if let Ok((n, _)) = peer.recv_from(&mut b) {
                    ctr.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }));
    }
    let (r, cpu) = measure(secs, &[&to_peer, &to_client]);
    stop.store(true, Ordering::Relaxed);
    engine.shutdown();
    engine.wait();
    for j in joins {
        let _ = j.join();
    }
    println!(
        "stream be {be} clients {clients} threads {threads} payload {payload} bound {bound} MB/s {:.1} to_peer-MB/s {:.1} to_client-MB/s {:.1} cpu-us/MB {:.1}",
        (r[0] + r[1]) / 1e6,
        r[0] / 1e6,
        r[1] / 1e6,
        cpu * 1e6,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let num = |i: usize, d: usize| args.get(i).and_then(|a| a.parse().ok()).unwrap_or(d);
    let be = |i: usize| args.get(i).map_or("epoll", String::as_str);
    match args.first().map_or("", String::as_str) {
        "relay" => relay(num(1, 8), num(2, 5) as u64, num(3, 4), be(4)),
        "alloc" => alloc(num(1, 5) as u64, num(2, 8), num(3, 4), be(4)),
        "alloc-range" => {
            #[cfg(akio_new)]
            alloc_range(num(1, 5) as u64, num(2, 8), num(3, 4), be(4));
            #[cfg(not(akio_new))]
            println!("alloc-range skipped: the base tree has no relay port range");
        }
        "stats" => stats(num(1, 100_000)),
        "stream" => stream(num(1, 5) as u64, num(2, 8), num(3, 4), be(4)),
        _ => {
            eprintln!(
                "usage: turn-ab-bench relay <pairs> <secs> <threads> [backend] | alloc <secs> <clients> <threads> [backend] | alloc-range <secs> <clients> <threads> [backend] | stats <allocs> | stream <secs> <clients> <threads> [backend]"
            );
            std::process::exit(2);
        }
    }
}
