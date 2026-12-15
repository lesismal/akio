//! Multi-process SOCKS5 relay benchmark harness (TCP bulk, TCP ping-pong / pipelined echo,
//! and UDP ASSOCIATE IPv4 / domain echo), measuring throughput and isolated proxy CPU time
//! via `/proc/<proxy_pid>/stat`.
//!
//! Uses only pre-existing public `akio` and `akio-socks` APIs so the exact same file compiles
//! cleanly against both `before` (`main`) and `after` (`HEAD`) trees for same-run A/B runs.
//!
//! Subcommands:
//! - `proxy <listen_addr> <epoll|uring> <tcp_threads> <udp_threads>`
//! - `upstream <tcp_sink_addr> <tcp_echo_addr> <udp_echo_addr> <threads>`
//! - `tcp-bulk <proxy_addr> <sink_addr> <secs> <conns> <chunk_bytes> [proxy_pid]`
//! - `tcp-echo <proxy_addr> <echo_addr> <secs> <conns> <msg_bytes> <pipeline> [proxy_pid]`
//! - `udp-echo <proxy_addr> <udp_echo_addr> <secs> <assocs> <msg_bytes> <pipeline> <ip|domain> [proxy_pid]`

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, UdpSocket},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use akio::{Backend, Conn, Engine, EngineRef, Handler, Listener, fn_acceptor};
use akio_socks::{Destinations, ProxyConfig, Socks};

/// Reads `utime + stime` ticks from `/proc/<pid>/stat` (Linux); returns 0 elsewhere or on error.
fn proc_cpu_ticks(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0;
    };
    let Some(pos) = s.rfind(") ") else {
        return 0;
    };
    let mut fields = s[pos + 2..].split_whitespace();
    // After ") ", field 0 is state (3), ..., field 11 is utime (14), field 12 is stime (15).
    let utime: u64 = fields.nth(11).and_then(|v| v.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    utime + stime
}

/// Kernel clock ticks per second (`CLK_TCK`, typically 100 on Linux).
fn clk_tck() -> f64 {
    #[cfg(unix)]
    {
        // Avoid adding unsafe in this example; Linux USER_HZ is 100, overridable via env.
        std::env::var("AKIO_BENCH_CLK_TCK")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&v| v > 0.0)
            .unwrap_or(100.0)
    }
    #[cfg(not(unix))]
    {
        100.0
    }
}

fn make_backend(name: &str) -> Backend {
    if name == "uring" {
        Backend::IoUring(Default::default())
    } else {
        Backend::Epoll
    }
}

fn run_proxy(listen: SocketAddr, be: &str, tcp_threads: usize, udp_threads: usize) {
    let mut cfg = ProxyConfig::default();
    cfg.destinations = Destinations::Any;
    cfg.idle_timeout = Some(Duration::from_secs(300));
    let er = EngineRef::new();
    let mut socks = Socks::new(er.clone()).config(cfg);
    if udp_threads > 0 {
        socks = socks.udp_associate(true);
    }
    let mut builder = Engine::builder().listen(
        Listener::tcp(listen)
            .backend(make_backend(be))
            .threads(tcp_threads.max(1))
            .serve(socks),
    );
    if udp_threads > 0 {
        builder = builder.udp_client_threads(udp_threads);
    }
    let e = Arc::new(builder.build().expect("build proxy engine"));
    er.set(&e);
    e.start().expect("start proxy engine");
    let bound = e.local_addrs()[0];
    println!("READY {bound}");
    let _ = io::stdout().flush();
    e.wait();
}

struct Sink;

impl Handler for Sink {
    fn on_data(&mut self, _c: &Conn<Self>, _data: &[u8]) {}
}

struct Echo;

impl Handler for Echo {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let _ = c.send(data);
    }
}

fn run_upstream(
    sink_addr: SocketAddr,
    echo_addr: SocketAddr,
    udp_echo_addr: SocketAddr,
    threads: usize,
) {
    let t = threads.max(1);
    let e = Engine::builder()
        .listen(
            Listener::tcp(sink_addr)
                .threads(t)
                .serve(fn_acceptor(|_c: &Conn<Sink>| Sink)),
        )
        .listen(
            Listener::tcp(echo_addr)
                .threads(t)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .listen(
            Listener::udp(udp_echo_addr)
                .threads(t)
                .serve(fn_acceptor(|_c: &Conn<Echo>| Echo)),
        )
        .build()
        .expect("build upstream engine");
    e.start().expect("start upstream engine");
    let addrs = e.local_addrs();
    println!("READY {} {} {}", addrs[0], addrs[1], addrs[2]);
    let _ = io::stdout().flush();
    e.wait();
}

fn socks5_connect(proxy: SocketAddr, target: SocketAddr) -> TcpStream {
    let SocketAddr::V4(t) = target else {
        panic!("expected IPv4 target");
    };
    let mut s = TcpStream::connect(proxy).expect("connect proxy");
    s.set_nodelay(true).expect("nodelay");
    s.write_all(&[5, 1, 0]).expect("greeting");
    let mut b = [0u8; 10];
    s.read_exact(&mut b[..2]).expect("method reply");
    assert_eq!(&b[..2], &[5, 0], "SOCKS5 method");
    let mut req = [0u8; 10];
    req[..4].copy_from_slice(&[5, 1, 0, 1]);
    req[4..8].copy_from_slice(&t.ip().octets());
    req[8..10].copy_from_slice(&t.port().to_be_bytes());
    s.write_all(&req).expect("connect req");
    s.read_exact(&mut b).expect("connect reply");
    assert_eq!(b[1], 0, "SOCKS5 CONNECT failed: {b:?}");
    s
}

fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind client udp");
    let local_port = udp.local_addr().expect("client udp local").port();
    let mut ctrl = TcpStream::connect(proxy).expect("connect proxy ctrl");
    ctrl.set_nodelay(true).expect("nodelay");
    ctrl.write_all(&[5, 1, 0]).expect("greeting");
    let mut b = [0u8; 10];
    ctrl.read_exact(&mut b[..2]).expect("method reply");
    assert_eq!(&b[..2], &[5, 0]);
    let mut req = [0u8; 10];
    req[..4].copy_from_slice(&[5, 3, 0, 1]);
    req[4..8].copy_from_slice(&[127, 0, 0, 1]);
    req[8..10].copy_from_slice(&local_port.to_be_bytes());
    ctrl.write_all(&req).expect("udp associate req");
    ctrl.read_exact(&mut b).expect("udp associate reply");
    assert_eq!(b[1], 0, "SOCKS5 UDP ASSOCIATE failed: {b:?}");
    assert_eq!(b[3], 1, "expected IPv4 relay addr");
    let ip = std::net::Ipv4Addr::new(b[4], b[5], b[6], b[7]);
    let port = u16::from_be_bytes([b[8], b[9]]);
    let relay = SocketAddr::from((ip, port));
    udp.connect(relay).expect("connect client udp to relay");
    (ctrl, udp, relay)
}

fn run_tcp_bulk(
    proxy: SocketAddr,
    sink: SocketAddr,
    secs: u64,
    conns: usize,
    chunk_bytes: usize,
    proxy_pid: u32,
) {
    let bytes = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(Barrier::new(conns + 1));

    for _ in 0..conns {
        let mut s = socks5_connect(proxy, sink);
        let (bytes, stop, ready) = (bytes.clone(), stop.clone(), ready.clone());
        thread::spawn(move || {
            let chunk = vec![0x5au8; chunk_bytes];
            ready.wait();
            while !stop.load(Ordering::Relaxed) {
                if s.write_all(&chunk).is_err() {
                    return;
                }
                bytes.fetch_add(chunk_bytes as u64, Ordering::Relaxed);
            }
        });
    }

    ready.wait();
    thread::sleep(Duration::from_millis(500));
    let b0 = bytes.load(Ordering::Relaxed);
    let t0 = proc_cpu_ticks(proxy_pid);
    let w0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let t1 = proc_cpu_ticks(proxy_pid);
    let b1 = bytes.load(Ordering::Relaxed);
    let wall = w0.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);

    let moved = b1.saturating_sub(b0) as f64;
    let mib = moved / (1024.0 * 1024.0);
    let mib_s = mib / wall;
    let cpu_s = t1.saturating_sub(t0) as f64 / clk_tck();
    let cpu_us_per_mib = if mib > 0.0 {
        (cpu_s * 1e6) / mib
    } else {
        0.0
    };
    let proxy_cpus = cpu_s / wall;
    println!("result\ttcp_bulk\t{mib_s:.2}\t{cpu_us_per_mib:.2}\t{proxy_cpus:.2}");
    let _ = io::stdout().flush();
    std::process::exit(0);
}

fn run_tcp_echo(
    proxy: SocketAddr,
    echo: SocketAddr,
    secs: u64,
    conns: usize,
    msg_bytes: usize,
    pipeline: usize,
    proxy_pid: u32,
) {
    let pipe = pipeline.max(1);
    let msgs = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(Barrier::new(conns + 1));

    for _ in 0..conns {
        let mut s = socks5_connect(proxy, echo);
        let (msgs, stop, ready) = (msgs.clone(), stop.clone(), ready.clone());
        thread::spawn(move || {
            let msg = vec![0x3cu8; msg_bytes];
            let mut rbuf = vec![0u8; msg_bytes * pipe];
            ready.wait();
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..pipe {
                    if s.write_all(&msg).is_err() {
                        return;
                    }
                }
                if s.read_exact(&mut rbuf).is_err() {
                    return;
                }
                msgs.fetch_add(pipe as u64, Ordering::Relaxed);
            }
        });
    }

    ready.wait();
    thread::sleep(Duration::from_millis(500));
    let m0 = msgs.load(Ordering::Relaxed);
    let t0 = proc_cpu_ticks(proxy_pid);
    let w0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let t1 = proc_cpu_ticks(proxy_pid);
    let m1 = msgs.load(Ordering::Relaxed);
    let wall = w0.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);

    let done = m1.saturating_sub(m0) as f64;
    let msgs_s = done / wall;
    let mib_s = (done * msg_bytes as f64) / (1024.0 * 1024.0) / wall;
    let cpu_s = t1.saturating_sub(t0) as f64 / clk_tck();
    let cpu_us_per_msg = if done > 0.0 {
        (cpu_s * 1e6) / done
    } else {
        0.0
    };
    let proxy_cpus = cpu_s / wall;
    println!("result\ttcp_echo\t{msgs_s:.1}\t{mib_s:.2}\t{cpu_us_per_msg:.4}\t{proxy_cpus:.2}");
    let _ = io::stdout().flush();
    std::process::exit(0);
}

fn build_udp_packet(target: SocketAddr, msg_bytes: usize, mode: &str) -> (Vec<u8>, usize) {
    let SocketAddr::V4(t) = target else {
        panic!("expected IPv4 UDP target");
    };
    let mut pkt = Vec::with_capacity(msg_bytes + 32);
    if mode == "domain" {
        let host = b"127.0.0.1";
        pkt.extend_from_slice(&[0, 0, 0, 3, host.len() as u8]);
        pkt.extend_from_slice(host);
        pkt.extend_from_slice(&t.port().to_be_bytes());
    } else {
        pkt.extend_from_slice(&[0, 0, 0, 1]);
        pkt.extend_from_slice(&t.ip().octets());
        pkt.extend_from_slice(&t.port().to_be_bytes());
    }
    let hdr_len = pkt.len();
    pkt.resize(hdr_len + msg_bytes, 0x77);
    (pkt, hdr_len)
}

#[allow(clippy::too_many_arguments)]
fn run_udp_echo(
    proxy: SocketAddr,
    udp_echo: SocketAddr,
    secs: u64,
    assocs: usize,
    msg_bytes: usize,
    pipeline: usize,
    mode: &str,
    proxy_pid: u32,
) {
    let pipe = pipeline.max(1);
    let trips = Arc::new(AtomicU64::new(0));
    let drops = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(Barrier::new(assocs + 1));
    let (pkt, _req_hdr_len) = build_udp_packet(udp_echo, msg_bytes, mode);
    let expected_reply_len = 10 + msg_bytes; // IPv4 reply header (10 B) + payload

    let mut controls = Vec::with_capacity(assocs);
    for _ in 0..assocs {
        let (ctrl, udp, _relay) = socks5_udp_associate(proxy);
        udp.set_read_timeout(Some(Duration::from_millis(25)))
            .expect("udp read timeout");
        controls.push(ctrl);
        let (pkt, trips, drops, stop, ready) = (
            pkt.clone(),
            trips.clone(),
            drops.clone(),
            stop.clone(),
            ready.clone(),
        );
        thread::spawn(move || {
            let mut rbuf = vec![0u8; expected_reply_len + 64];
            // Prime the association (and DNS cache for domain mode) before barrier.
            for _ in 0..5 {
                let _ = udp.send(&pkt);
                if let Ok(n) = udp.recv(&mut rbuf) {
                    if n == expected_reply_len {
                        break;
                    }
                }
            }
            ready.wait();
            while !stop.load(Ordering::Relaxed) {
                let mut sent = 0usize;
                for _ in 0..pipe {
                    if udp.send(&pkt).is_ok() {
                        sent += 1;
                    }
                }
                let mut got = 0usize;
                for _ in 0..sent {
                    match udp.recv(&mut rbuf) {
                        Ok(n) if n == expected_reply_len => got += 1,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                if got > 0 {
                    trips.fetch_add(got as u64, Ordering::Relaxed);
                }
                if sent > got {
                    drops.fetch_add((sent - got) as u64, Ordering::Relaxed);
                }
            }
        });
    }

    ready.wait();
    thread::sleep(Duration::from_millis(500));
    let r0 = trips.load(Ordering::Relaxed);
    let d0 = drops.load(Ordering::Relaxed);
    let t0 = proc_cpu_ticks(proxy_pid);
    let w0 = Instant::now();
    thread::sleep(Duration::from_secs(secs));
    let t1 = proc_cpu_ticks(proxy_pid);
    let r1 = trips.load(Ordering::Relaxed);
    let d1 = drops.load(Ordering::Relaxed);
    let wall = w0.elapsed().as_secs_f64();
    stop.store(true, Ordering::Relaxed);

    let done = r1.saturating_sub(r0) as f64;
    let dropped = d1.saturating_sub(d0);
    let rt_s = done / wall;
    let mib_s = (done * msg_bytes as f64) / (1024.0 * 1024.0) / wall;
    let cpu_s = t1.saturating_sub(t0) as f64 / clk_tck();
    let cpu_us_per_rt = if done > 0.0 {
        (cpu_s * 1e6) / done
    } else {
        0.0
    };
    let proxy_cpus = cpu_s / wall;
    println!(
        "result\tudp_echo\t{rt_s:.1}\t{mib_s:.2}\t{cpu_us_per_rt:.4}\t{proxy_cpus:.2}\t{dropped}"
    );
    let _ = io::stdout().flush();
    drop(controls);
    std::process::exit(0);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).unwrap_or_default();
    let num = |i: usize, d: usize| arg(i).parse::<usize>().unwrap_or(d);
    match arg(0) {
        "proxy" => run_proxy(
            arg(1).parse().expect("listen addr"),
            arg(2),
            num(3, 4),
            num(4, 0),
        ),
        "upstream" => run_upstream(
            arg(1).parse().expect("sink addr"),
            arg(2).parse().expect("echo addr"),
            arg(3).parse().expect("udp echo addr"),
            num(4, 4),
        ),
        "tcp-bulk" => run_tcp_bulk(
            arg(1).parse().expect("proxy addr"),
            arg(2).parse().expect("sink addr"),
            num(3, 3) as u64,
            num(4, 8),
            num(5, 65_536),
            num(6, 0) as u32,
        ),
        "tcp-echo" => run_tcp_echo(
            arg(1).parse().expect("proxy addr"),
            arg(2).parse().expect("echo addr"),
            num(3, 3) as u64,
            num(4, 32),
            num(5, 64),
            num(6, 1),
            num(7, 0) as u32,
        ),
        "udp-echo" => run_udp_echo(
            arg(1).parse().expect("proxy addr"),
            arg(2).parse().expect("udp echo addr"),
            num(3, 3) as u64,
            num(4, 16),
            num(5, 64),
            num(6, 1),
            arg(7),
            num(8, 0) as u32,
        ),
        _ => {
            eprintln!(
                "usage:\n  socks-bench proxy <listen> <epoll|uring> <tcp_threads> <udp_threads>\n  socks-bench upstream <sink> <echo> <udp_echo> <threads>\n  socks-bench tcp-bulk <proxy> <sink> <secs> <conns> <chunk_bytes> [proxy_pid]\n  socks-bench tcp-echo <proxy> <echo> <secs> <conns> <msg_bytes> <pipeline> [proxy_pid]\n  socks-bench udp-echo <proxy> <udp_echo> <secs> <assocs> <msg_bytes> <pipeline> <ip|domain> [proxy_pid]"
            );
            std::process::exit(2);
        }
    }
}
