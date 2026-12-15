//! SOCKS5/4/4a and HTTP CONNECT proxying to a plain echo server.
#![allow(missing_docs)]
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

use akio::{Backend, Config, Engine, EngineRef, Listener, UringConfig};
use akio_socks::{Command, Dest, Destinations, ProxyConfig, Socks, connect_proxy_with};

/// A thread-per-connection echo server (independent of `akio`).
fn echo_server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut b = vec![0u8; 64 << 10];
                loop {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&b[..n]).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    a
}

/// An upstream that first sends `n` bytes without reading anything, then echoes. Like many
/// real servers, it does not read while its own writes are blocked.
fn talk_first_server(n: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                if write_pattern(&mut s, n).is_err() {
                    return;
                }
                let mut b = vec![0u8; 64 << 10];
                loop {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(k) => {
                            if s.write_all(&b[..k]).is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    a
}

/// Byte `i` of the test stream.
fn pattern_byte(i: usize) -> u8 {
    (i % 251) as u8
}

/// Writes bytes `0..n` of the test stream, a chunk at a time.
fn write_pattern(s: &mut TcpStream, n: usize) -> std::io::Result<()> {
    let chunk: Vec<u8> = (0..251 * 1024).map(pattern_byte).collect(); // whole periods
    let mut left = n;
    while left > 0 {
        let k = left.min(chunk.len());
        s.write_all(&chunk[..k])?;
        left -= k;
    }
    Ok(())
}

/// Reads `n` bytes of the test stream and checks them.
fn read_pattern(s: &mut TcpStream, n: usize) {
    const B: usize = 64 << 10;
    let want: Vec<u8> = (0..B + 251).map(pattern_byte).collect();
    let mut b = vec![0u8; B];
    let mut at = 0;
    while at < n {
        let k = s.read(&mut b[..(n - at).min(B)]).unwrap();
        assert!(k > 0, "EOF after {at} of {n} bytes");
        let o = at % 251;
        assert!(b[..k] == want[o..o + k], "wrong bytes at {at}");
        at += k;
    }
}

/// `AKIO_TEST_BACKEND=uring` runs these on io_uring.
fn uring() -> bool {
    std::env::var("AKIO_TEST_BACKEND").as_deref() == Ok("uring")
}

fn backend() -> Backend {
    if uring() {
        let mut v = UringConfig::default();
        v.strict = true;
        Backend::IoUring(v)
    } else {
        Backend::Epoll
    }
}

/// A config that lets the tests reach their loopback servers.
fn loopback_ok() -> ProxyConfig {
    let mut c = ProxyConfig::default();
    c.destinations = Destinations::Any;
    c
}

/// Starts a proxy that may dial loopback (the default policy would deny the test servers).
fn start(socks: Option<Socks>, http: bool, er: &EngineRef) -> Arc<Engine> {
    let socks = socks.map(|s| s.destinations(Destinations::Any));
    start_with(socks, http.then(loopback_ok), er)
}

/// Starts a SOCKS server as given, or an HTTP CONNECT proxy with `http`.
fn start_with(socks: Option<Socks>, http: Option<ProxyConfig>, er: &EngineRef) -> Arc<Engine> {
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend())
        .threads(2);
    let l = match socks {
        Some(s) => l.serve(s),
        None => {
            let cfg = http.expect("socks or http");
            l.serve(akio_http::serve(connect_proxy_with(er.clone(), cfg)))
        }
    };
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(300);
                v
            })
            .listen(l)
            // Client threads are always epoll; on io_uring, upstreams share the listener's.
            .client_threads(if uring() { 0 } else { 2 })
            // UDP ASSOCIATE's relay sockets.
            .udp_client_threads(1)
            .build()
            .unwrap(),
    );
    er.set(&e);
    e.start().unwrap();
    e
}

fn connect(a: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(a).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s
}

fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    s.read_exact(&mut b).unwrap();
    b
}

/// Pushes `n` bytes through and reads them back concurrently.
fn roundtrip(mut s: TcpStream, n: usize) {
    let data: Vec<u8> = (0..n).map(pattern_byte).collect();
    let mut w = s.try_clone().unwrap();
    let d2 = data.clone();
    let t = thread::spawn(move || w.write_all(&d2).unwrap());
    let got = read_n(&mut s, n);
    t.join().unwrap();
    assert!(got == data, "relayed bytes differ");
}

fn socks5_connect(
    proxy: SocketAddr,
    target: &[u8],
    auth: Option<(&str, &str)>,
) -> (TcpStream, Vec<u8>) {
    let mut s = connect(proxy);
    match auth {
        None => {
            s.write_all(&[5, 1, 0]).unwrap();
            assert_eq!(read_n(&mut s, 2), [5, 0]);
        }
        Some((u, p)) => {
            s.write_all(&[5, 1, 2]).unwrap();
            assert_eq!(read_n(&mut s, 2), [5, 2]);
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u.as_bytes());
            m.push(p.len() as u8);
            m.extend_from_slice(p.as_bytes());
            s.write_all(&m).unwrap();
            let r = read_n(&mut s, 2);
            if r != [1, 0] {
                return (s, r);
            }
        }
    }
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(target);
    s.write_all(&req).unwrap();
    let head = read_n(&mut s, 4);
    let rest = match head[3] {
        1 => 6,
        4 => 18,
        _ => 0,
    };
    let mut r = head;
    r.extend(read_n(&mut s, rest));
    (s, r)
}

fn ipv4(a: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(v4) = a else {
        unreachable!()
    };
    let mut t = vec![1];
    t.extend_from_slice(&v4.ip().octets());
    t.extend_from_slice(&a.port().to_be_bytes());
    t
}

#[test]
fn socks5_ipv4_domain_and_backpressure() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone())), false, &er);
    let proxy = e.local_addrs()[0];
    let (s, r) = socks5_connect(proxy, &ipv4(echo), None);
    assert_eq!(r[1], 0, "succeeded");
    // 8 MiB each way through the relay (well above its 256 KiB pause threshold).
    roundtrip(s, 8 << 20);
    // A domain name, resolved on the pool.
    let mut t = vec![3, 9];
    t.extend_from_slice(b"localhost");
    t.extend_from_slice(&echo.port().to_be_bytes());
    let (mut s, r) = socks5_connect(proxy, &t, None);
    if r[1] == 0 {
        s.write_all(b"hello via name").unwrap();
        assert_eq!(read_n(&mut s, 14), b"hello via name");
    } else {
        // `localhost` may resolve to ::1 only on some hosts, where the echo server is not.
        assert_eq!(r[1], 5);
    }
    // Refused target and unsupported command.
    let dead = refusing_addr();
    let (_s, r) = socks5_connect(proxy, &ipv4(dead), None);
    assert_eq!(r[1], 5, "connection refused");
    let mut s = connect(proxy);
    s.write_all(&[5, 1, 0]).unwrap();
    read_n(&mut s, 2);
    let mut req = vec![5, 2, 0]; // BIND
    req.extend(ipv4(echo));
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 7]);
    e.shutdown();
    e.wait();
}

/// Regression: the engine's write backpressure paused reading the upstream while client data
/// was queued for it. An upstream that does not read while its own writes are blocked then
/// waited on the proxy while the proxy waited on it, and the tunnel hung. With a plain echo
/// server it took a slow client (a loaded machine, `socks5_ipv4_domain_and_backpressure` hung
/// about once in 20 runs); a server that talks first and a client whose data piles up before it
/// reads hang every time. The relay now paces both directions by itself.
#[test]
fn relay_upstream_that_talks_first() {
    // Well above what the kernel buffers in each direction (a few MiB on loopback).
    const N: usize = 32 << 20;
    let up = talk_first_server(N);
    let run = |mut s: TcpStream| {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut w = s.try_clone().unwrap();
        let t = thread::spawn(move || write_pattern(&mut w, N).unwrap());
        // Let our data pile up in the kernel first, so it rushes at the server's side as soon as
        // we read.
        thread::sleep(Duration::from_millis(200));
        read_pattern(&mut s, N); // what the server sent first
        read_pattern(&mut s, N); // the echo of ours
        t.join().unwrap();
    };
    // SOCKS5.
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone())), false, &er);
    let (s, r) = socks5_connect(e.local_addrs()[0], &ipv4(up), None);
    assert_eq!(r[1], 0);
    run(s);
    e.shutdown();
    e.wait();
    // HTTP CONNECT.
    let er = EngineRef::new();
    let e = start(None, true, &er);
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(format!("CONNECT {up} HTTP/1.1\r\nHost: {up}\r\n\r\n").as_bytes())
        .unwrap();
    let ok = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(read_n(&mut s, ok.len()), ok);
    run(s);
    e.shutdown();
    e.wait();
}

#[test]
fn socks5_username_password() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start(
        Some(Socks::new(er.clone()).auth(|u, p| u == "alice" && p == "s3cret")),
        false,
        &er,
    );
    let proxy = e.local_addrs()[0];
    let (_s, r) = socks5_connect(proxy, &ipv4(echo), Some(("alice", "wrong")));
    assert_eq!(r, [1, 1]);
    let (mut s, r) = socks5_connect(proxy, &ipv4(echo), Some(("alice", "s3cret")));
    assert_eq!(r[1], 0);
    s.write_all(b"authed").unwrap();
    assert_eq!(read_n(&mut s, 6), b"authed");
    // No-auth clients are turned away when auth is required.
    let mut s = connect(proxy);
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 0xff]);
    e.shutdown();
    e.wait();
}

#[test]
fn socks4_and_4a() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone())), false, &er);
    let proxy = e.local_addrs()[0];
    let SocketAddr::V4(v4) = echo else {
        unreachable!()
    };
    let mut s = connect(proxy);
    let mut req = vec![4, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(b"user\0");
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], 0x5a);
    s.write_all(b"four").unwrap();
    assert_eq!(read_n(&mut s, 4), b"four");
    // 4a: 0.0.0.1 and a host name.
    let mut s = connect(proxy);
    let mut req = vec![4, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1]);
    req.push(0); // empty user id
    req.extend_from_slice(b"127.0.0.1");
    req.push(0);
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], 0x5a);
    s.write_all(b"4a!").unwrap();
    assert_eq!(read_n(&mut s, 3), b"4a!");
    e.shutdown();
    e.wait();
}

#[test]
fn http_connect_tunnel() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start(None, true, &er);
    let proxy = e.local_addrs()[0];
    let mut s = connect(proxy);
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    roundtrip(s, 4 << 20);
    // A target nobody listens on: 502.
    let dead = refusing_addr();
    let mut s = connect(proxy);
    s.write_all(format!("CONNECT {dead} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    assert!(String::from_utf8_lossy(&all).starts_with("HTTP/1.1 502"));
    // Anything but CONNECT: 405.
    let mut s = connect(proxy);
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    assert!(String::from_utf8_lossy(&all).starts_with("HTTP/1.1 405"));
    e.shutdown();
    e.wait();
}

// ---- BIND, UDP ASSOCIATE, access control ----------------------------------------------------

/// Greeting without authentication, then `cmd` for `target`; returns the reply and the
/// address in it.
fn socks5_request(s: &mut TcpStream, cmd: u8, target: &[u8]) -> (u8, SocketAddr) {
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_n(s, 2), [5, 0]);
    let mut req = vec![5, cmd, 0];
    req.extend_from_slice(target);
    s.write_all(&req).unwrap();
    read_reply(s)
}

fn read_reply(s: &mut TcpStream) -> (u8, SocketAddr) {
    let head = read_n(s, 4);
    assert_eq!(head[0], 5);
    let addr = match head[3] {
        1 => {
            let b = read_n(s, 6);
            SocketAddr::from(([b[0], b[1], b[2], b[3]], u16::from_be_bytes([b[4], b[5]])))
        }
        4 => {
            let b = read_n(s, 18);
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            SocketAddr::from((o, u16::from_be_bytes([b[16], b[17]])))
        }
        t => panic!("address type {t}"),
    };
    (head[1], addr)
}

/// A UDP echo server (independent of `akio`).
fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let a = s.local_addr().unwrap();
    thread::spawn(move || {
        let mut b = vec![0u8; 65536];
        while let Ok((n, from)) = s.recv_from(&mut b) {
            let _ = s.send_to(&b[..n], from);
        }
    });
    a
}

/// A UDP request datagram: `RSV RSV FRAG` + `target` (ATYP ADDR PORT) + payload.
fn udp_datagram(frag: u8, target: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0, 0, frag];
    d.extend_from_slice(target);
    d.extend_from_slice(payload);
    d
}

fn client_udp() -> UdpSocket {
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    u.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    u
}

fn recv(u: &UdpSocket) -> Option<Vec<u8>> {
    let mut b = vec![0u8; 65536];
    u.recv(&mut b).ok().map(|n| b[..n].to_vec())
}

#[test]
fn socks5_udp_associate() {
    let echo = udp_echo();
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone()).udp_associate(true)), false, &er);
    let proxy = e.local_addrs()[0];
    let mut ctl = connect(proxy);
    let (rep, relay) = socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    assert_eq!(relay.ip(), proxy.ip());
    assert_ne!(relay.port(), 0);

    let u = client_udp();
    // Echoed back with the echo server's address in the header, up to the largest datagram
    // the host sends (macOS: 9216 bytes by default).
    let big = if cfg!(target_os = "linux") {
        60_000
    } else {
        9_000
    };
    for (i, size) in [0usize, 1, 1400, big].into_iter().enumerate() {
        let payload: Vec<u8> = (0..size).map(|j| (i + j) as u8).collect();
        u.send_to(&udp_datagram(0, &ipv4(echo), &payload), relay)
            .unwrap();
        let got = recv(&u).expect("echo through the relay");
        assert_eq!(got[..3], [0, 0, 0]);
        assert_eq!(got[3..10], ipv4(echo)[..]);
        assert!(got[10..] == payload[..], "payload of {size} bytes");
    }
    // A host name destination, resolved by the server.
    let mut named = vec![3, 9];
    named.extend_from_slice(b"localhost");
    named.extend_from_slice(&echo.port().to_be_bytes());
    u.send_to(&udp_datagram(0, &named, b"by name"), relay)
        .unwrap();
    if let Some(got) = recv(&u) {
        // `localhost` may resolve to ::1 first on some hosts, where nothing answers.
        assert!(got.ends_with(b"by name"));
    }
    // A fragment is dropped.
    u.send_to(&udp_datagram(1, &ipv4(echo), b"frag"), relay)
        .unwrap();
    assert!(recv(&u).is_none(), "fragment relayed");
    // A host the client never sent to is not relayed to it.
    let stranger = UdpSocket::bind("127.0.0.1:0").unwrap();
    stranger.send_to(b"unsolicited", relay).unwrap();
    assert!(recv(&u).is_none(), "unsolicited datagram relayed");
    // Another source port on the client's IP is not the client either: nothing comes back.
    let other = client_udp();
    other
        .send_to(&udp_datagram(0, &ipv4(echo), b"x"), relay)
        .unwrap();
    assert!(recv(&other).is_none() && recv(&u).is_none());
    // Still working, then closing the control connection ends the association.
    u.send_to(&udp_datagram(0, &ipv4(echo), b"again"), relay)
        .unwrap();
    assert!(recv(&u).unwrap().ends_with(b"again"));
    drop(ctl);
    thread::sleep(Duration::from_millis(200));
    u.send_to(&udp_datagram(0, &ipv4(echo), b"after"), relay)
        .unwrap();
    assert!(
        recv(&u).is_none(),
        "relayed after the control connection closed"
    );

    // The client's declared source port is enforced.
    let u2 = client_udp();
    let mut ctl = connect(proxy);
    let (rep, relay) = socks5_request(&mut ctl, 3, &ipv4(u2.local_addr().unwrap()));
    assert_eq!(rep, 0);
    let u3 = client_udp();
    u3.send_to(&udp_datagram(0, &ipv4(echo), b"wrong port"), relay)
        .unwrap();
    assert!(recv(&u3).is_none());
    u2.send_to(&udp_datagram(0, &ipv4(echo), b"right port"), relay)
        .unwrap();
    assert!(recv(&u2).unwrap().ends_with(b"right port"));
    e.shutdown();
    e.wait();
}

#[test]
fn socks5_udp_idle_timeout_and_disabled() {
    let echo = udp_echo();
    let er = EngineRef::new();
    let e = start(
        Some(
            Socks::new(er.clone())
                .udp_associate(true)
                .udp_idle_timeout(Duration::from_millis(600)),
        ),
        false,
        &er,
    );
    let mut ctl = connect(e.local_addrs()[0]);
    let (rep, relay) = socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    let u = client_udp();
    // Traffic keeps it alive past the timeout.
    let mut last = std::time::Instant::now();
    for _ in 0..4 {
        u.send_to(&udp_datagram(0, &ipv4(echo), b"keep"), relay)
            .unwrap();
        assert!(recv(&u).is_some());
        last = std::time::Instant::now();
        thread::sleep(Duration::from_millis(250));
    }
    // Silence ends it: the server closes the control connection, an idle timeout (600 ms)
    // after the last datagram (the echo's answer, just before `last`).
    let mut b = [0u8; 1];
    ctl.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(ctl.read(&mut b).unwrap(), 0);
    let idle = last.elapsed();
    assert!(idle >= Duration::from_millis(500), "{idle:?}");
    e.shutdown();
    e.wait();

    // Off by default: command not supported.
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone())), false, &er);
    let mut ctl = connect(e.local_addrs()[0]);
    assert_eq!(socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]).0, 7);
    e.shutdown();
    e.wait();
}

#[test]
fn socks5_bind() {
    let er = EngineRef::new();
    let e = start(
        Some(
            Socks::new(er.clone())
                .bind(true)
                .bind_timeout(Duration::from_millis(500)),
        ),
        false,
        &er,
    );
    let proxy = e.local_addrs()[0];
    let mut ctl = connect(proxy);
    let (rep, bound) = socks5_request(&mut ctl, 2, &[1, 127, 0, 0, 1, 0, 0]);
    assert_eq!(rep, 0);
    assert_eq!(bound.ip(), proxy.ip());
    // The "server" side of e.g. active FTP connects to the announced port.
    let peer = connect(bound);
    let (rep, from) = read_reply(&mut ctl);
    assert_eq!((rep, from), (0, peer.local_addr().unwrap()));
    // Relayed both ways, with backpressure.
    let mut p2 = peer.try_clone().unwrap();
    let t = thread::spawn(move || {
        let mut b = vec![0u8; 64 << 10];
        loop {
            match p2.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(n) => p2.write_all(&b[..n]).unwrap(),
            }
        }
    });
    roundtrip(ctl, 4 << 20);
    drop(peer);
    t.join().unwrap();

    // Nobody connects: failure reply after the timeout, then close.
    let mut ctl = connect(proxy);
    let (rep, _) = socks5_request(&mut ctl, 2, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    assert_eq!(read_reply(&mut ctl).0, 1);
    let mut rest = Vec::new();
    ctl.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());

    // A connection from another IP than the expected one is not taken.
    let mut ctl = connect(proxy);
    let (_, bound) = socks5_request(&mut ctl, 2, &[1, 10, 9, 8, 7, 0, 0]);
    let _stray = connect(bound);
    assert_eq!(read_reply(&mut ctl).0, 1, "timed out, stray refused");
    e.shutdown();
    e.wait();
}

#[test]
fn access_control_hook() {
    let echo = echo_server();
    let uecho = udp_echo();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    let blocked = echo.port();
    let er = EngineRef::new();
    let e = start(
        Some(
            Socks::new(er.clone())
                .bind(true)
                .udp_associate(true)
                .allow(move |r| {
                    seen2.lock().unwrap().push((
                        r.version(),
                        r.command(),
                        r.dest().clone(),
                        r.user().map(str::to_owned),
                    ));
                    assert!(r.client().ip().is_loopback());
                    match r.dest() {
                        Dest::Name(h, _) => h != "denied.example",
                        Dest::Addr(a) => r.command() != Command::Connect || a.port() != blocked,
                    }
                }),
        ),
        false,
        &er,
    );
    let proxy = e.local_addrs()[0];
    // CONNECT refused by the hook: reply 2.
    let (_s, r) = socks5_connect(proxy, &ipv4(echo), None);
    assert_eq!(r[1], 2);
    let mut t = vec![3, 14];
    t.extend_from_slice(b"denied.example");
    t.extend_from_slice(&[0, 80]);
    let (_s, r) = socks5_connect(proxy, &t, None);
    assert_eq!(r[1], 2);
    // SOCKS4 refused: 0x5b; its user id is passed on.
    let SocketAddr::V4(v4) = echo else {
        unreachable!()
    };
    let mut s = connect(proxy);
    let mut req = vec![4, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(b"bob\0");
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], 0x5b);
    // UDP: the association is allowed; a datagram to a denied name is dropped, others pass.
    let mut ctl = connect(proxy);
    let (rep, relay) = socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    let u = client_udp();
    u.send_to(&udp_datagram(0, &t, b"no"), relay).unwrap();
    assert!(recv(&u).is_none());
    for _ in 0..3 {
        u.send_to(&udp_datagram(0, &ipv4(uecho), b"yes"), relay)
            .unwrap();
        assert!(recv(&u).unwrap().ends_with(b"yes"));
    }
    drop(ctl);
    e.shutdown();
    e.wait();
    let seen = seen.lock().unwrap();
    let cmds: Vec<_> = seen.iter().map(|(v, c, _, _)| (*v, *c)).collect();
    assert_eq!(
        cmds,
        [
            (5, Command::Connect),
            (5, Command::Connect),
            (4, Command::Connect),
            (5, Command::UdpAssociate),
            (5, Command::UdpDatagram), // denied.example
            (5, Command::UdpDatagram), // the echo server, asked once for three datagrams
        ]
    );
    assert_eq!(seen[2].3.as_deref(), Some("bob"));
    assert_eq!(seen[5].2, Dest::Addr(uecho));
}

/// Reads until EOF or error; panics if neither comes within `within`.
fn expect_closed(s: &mut TcpStream, within: Duration) -> Vec<u8> {
    s.set_read_timeout(Some(within)).unwrap();
    let mut all = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        match s.read(&mut b) {
            Ok(0) => return all,
            Ok(n) => all.extend_from_slice(&b[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                panic!("still open after {within:?}")
            }
            Err(_) => return all,
        }
    }
}

fn http_connect(proxy: SocketAddr, target: &str) -> TcpStream {
    let mut s = connect(proxy);
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .unwrap();
    s
}

fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        head.push(b[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// The default policy turns away loopback targets, by address and by name, on every protocol.
#[test]
fn default_policy_denies_private_destinations() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start_with(Some(Socks::new(er.clone())), None, &er);
    let proxy = e.local_addrs()[0];
    let (mut s, r) = socks5_connect(proxy, &ipv4(echo), None);
    assert_eq!(r[1], 2, "not allowed by ruleset");
    expect_closed(&mut s, Duration::from_secs(5));
    let mut t = vec![3, 9];
    t.extend_from_slice(b"localhost");
    t.extend_from_slice(&echo.port().to_be_bytes());
    let (_s, r) = socks5_connect(proxy, &t, None);
    assert!(
        r[1] == 2 || r[1] == 4,
        "localhost resolves to loopback: {}",
        r[1]
    );
    // SOCKS4 to 127.0.0.1.
    let SocketAddr::V4(v4) = echo else {
        unreachable!()
    };
    let mut s = connect(proxy);
    let mut req = vec![4, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&v4.ip().octets());
    req.push(0);
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], 0x5b);
    // 169.254.169.254 (cloud metadata) never gets dialled.
    let (_s, r) = socks5_connect(proxy, &[1, 169, 254, 169, 254, 0, 80], None);
    assert_eq!(r[1], 2);
    e.shutdown();
    e.wait();

    let er = EngineRef::new();
    let e = start_with(None, Some(ProxyConfig::default()), &er);
    let proxy = e.local_addrs()[0];
    let mut s = http_connect(proxy, &echo.to_string());
    assert!(read_head(&mut s).starts_with("HTTP/1.1 403"));
    let mut s = http_connect(proxy, &format!("localhost:{}", echo.port()));
    let all = String::from_utf8_lossy(&expect_closed(&mut s, Duration::from_secs(5))).into_owned();
    assert!(
        all.starts_with("HTTP/1.1 403") || all.starts_with("HTTP/1.1 502"),
        "{all}"
    );
    e.shutdown();
    e.wait();
}

fn timeouts(handshake: Option<Duration>, idle: Option<Duration>) -> ProxyConfig {
    let mut c = loopback_ok();
    c.handshake_timeout = handshake;
    c.idle_timeout = idle;
    c
}

/// A client that never finishes its greeting, or trickles it a byte at a time, is cut off at the
/// handshake timeout; one that finishes in time keeps its tunnel past it.
#[test]
fn socks_handshake_timeout() {
    let echo = echo_server();
    let er = EngineRef::new();
    let cfg = timeouts(Some(Duration::from_millis(300)), None);
    let e = start_with(Some(Socks::new(er.clone()).config(cfg)), None, &er);
    let proxy = e.local_addrs()[0];
    // Silent client.
    let mut s = connect(proxy);
    let t0 = std::time::Instant::now();
    expect_closed(&mut s, Duration::from_secs(5));
    assert!(
        t0.elapsed() >= Duration::from_millis(250),
        "{:?}",
        t0.elapsed()
    );
    // Slowloris: a byte every 50 ms of a request that would complete after 600 ms.
    let mut s = connect(proxy);
    let mut msg = vec![5, 1, 0, 5, 1, 0];
    msg.extend(ipv4(echo));
    let mut cut = false;
    for b in msg {
        if s.write_all(&[b]).is_err() {
            cut = true;
            break;
        }
        thread::sleep(Duration::from_millis(60));
    }
    if !cut {
        let all = expect_closed(&mut s, Duration::from_secs(5));
        // It may have got the method reply, never the CONNECT reply.
        assert!(all.len() <= 2, "{all:?}");
    }
    // In time: the tunnel outlives the handshake timeout.
    let (mut s, r) = socks5_connect(proxy, &ipv4(echo), None);
    assert_eq!(r[1], 0);
    thread::sleep(Duration::from_millis(700));
    s.write_all(b"still here").unwrap();
    assert_eq!(read_n(&mut s, 10), b"still here");
    e.shutdown();
    e.wait();
}

/// A tunnel that moves data keeps going past the idle timeout; a quiet one is closed.
#[test]
fn tunnel_idle_timeout() {
    let echo = echo_server();
    let idle = Duration::from_millis(400);
    for http in [false, true] {
        let er = EngineRef::new();
        let cfg = timeouts(None, Some(idle));
        let e = if http {
            start_with(None, Some(cfg), &er)
        } else {
            start_with(Some(Socks::new(er.clone()).config(cfg)), None, &er)
        };
        let proxy = e.local_addrs()[0];
        let mut s = if http {
            let mut s = http_connect(proxy, &echo.to_string());
            assert!(read_head(&mut s).starts_with("HTTP/1.1 200"));
            s
        } else {
            let (s, r) = socks5_connect(proxy, &ipv4(echo), None);
            assert_eq!(r[1], 0);
            s
        };
        // Busy for well over the idle timeout.
        for _ in 0..8 {
            s.write_all(b"ping").unwrap();
            assert_eq!(read_n(&mut s, 4), b"ping");
            thread::sleep(Duration::from_millis(150));
        }
        // Then quiet.
        let t0 = std::time::Instant::now();
        expect_closed(&mut s, Duration::from_secs(5));
        assert!(
            t0.elapsed() >= Duration::from_millis(250),
            "{:?}",
            t0.elapsed()
        );
        e.shutdown();
        e.wait();
    }
}

/// HTTP CONNECT whose upstream never answers the SYN is cut off at the handshake timeout
/// (10.255.255.1 is unroutable on most hosts; if it is refused at once, a 502 comes first).
#[test]
fn connect_handshake_timeout() {
    let er = EngineRef::new();
    let cfg = timeouts(Some(Duration::from_millis(300)), None);
    let e = start_with(None, Some(cfg), &er);
    let mut s = http_connect(e.local_addrs()[0], "10.255.255.1:9");
    let all = expect_closed(&mut s, Duration::from_secs(5));
    let all = String::from_utf8_lossy(&all);
    assert!(all.is_empty() || all.starts_with("HTTP/1.1 502"), "{all}");
    e.shutdown();
    e.wait();
}

/// The default destination policy covers BIND and UDP ASSOCIATE too: a BIND for a private
/// peer is refused, a connection from a private address is never taken, and datagrams to
/// private addresses (given directly or by a name resolving to one) are dropped.
#[test]
fn default_policy_covers_bind_and_udp() {
    let uecho = udp_echo();
    let er = EngineRef::new();
    let e = start_with(
        Some(
            Socks::new(er.clone())
                .bind(true)
                .bind_timeout(Duration::from_millis(400))
                .udp_associate(true),
        ),
        None,
        &er,
    );
    let proxy = e.local_addrs()[0];
    // BIND expecting a loopback peer: not allowed.
    let mut ctl = connect(proxy);
    assert_eq!(socks5_request(&mut ctl, 2, &[1, 127, 0, 0, 1, 0, 0]).0, 2);
    // BIND for any peer: the loopback connection that comes is not taken; timeout reply.
    let mut ctl = connect(proxy);
    let (rep, bound) = socks5_request(&mut ctl, 2, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    let _private_peer = connect(bound);
    assert_eq!(
        read_reply(&mut ctl).0,
        1,
        "private peer refused, then timeout"
    );
    // UDP ASSOCIATE itself is fine (the declared address is the client's own), but datagrams
    // to loopback are dropped, by address and by name.
    let mut ctl = connect(proxy);
    let (rep, relay) = socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    let u = client_udp();
    u.send_to(&udp_datagram(0, &ipv4(uecho), b"no"), relay)
        .unwrap();
    assert!(recv(&u).is_none(), "relayed to loopback");
    let mut named = vec![3, 9];
    named.extend_from_slice(b"localhost");
    named.extend_from_slice(&uecho.port().to_be_bytes());
    u.send_to(&udp_datagram(0, &named, b"no"), relay).unwrap();
    assert!(
        recv(&u).is_none(),
        "relayed to a name resolving to loopback"
    );
    drop(ctl);
    e.shutdown();
    e.wait();
}

/// The session timeouts hand over to UDP ASSOCIATE's own idle timeout: an association whose
/// datagrams flow outlives the (shorter) tunnel idle timeout, since its traffic never touches
/// the control connection.
#[test]
fn udp_association_is_not_cut_by_session_timeouts() {
    let uecho = udp_echo();
    let er = EngineRef::new();
    let cfg = timeouts(
        Some(Duration::from_millis(300)),
        Some(Duration::from_millis(300)),
    );
    let e = start_with(
        Some(Socks::new(er.clone()).config(cfg).udp_associate(true)),
        None,
        &er,
    );
    let mut ctl = connect(e.local_addrs()[0]);
    let (rep, relay) = socks5_request(&mut ctl, 3, &[1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(rep, 0);
    let u = client_udp();
    for _ in 0..6 {
        u.send_to(&udp_datagram(0, &ipv4(uecho), b"alive"), relay)
            .unwrap();
        assert!(recv(&u).expect("association alive").ends_with(b"alive"));
        thread::sleep(Duration::from_millis(200));
    }
    e.shutdown();
    e.wait();
}

/// A132: `ProxyConfig::connected` decides each `CONNECT` upstream once it is open, seeing the
/// destination as asked (a name, or an address), the address connected to and the local one;
/// a refusal is SOCKS5 reply 2, SOCKS4 0x5b or HTTP 502, and nothing reaches the upstream.
#[test]
fn connected_check_sees_the_name_and_both_addresses() {
    let echo = echo_server();
    let seen: Arc<Mutex<Vec<(Dest, SocketAddr, SocketAddr)>>> = Arc::default();
    let s2 = seen.clone();
    let mut cfg = loopback_ok();
    // Addresses pass; names do not, whatever they resolve to.
    cfg.connected = Some(Arc::new(move |d: &Dest, peer, local| {
        s2.lock().unwrap().push((d.clone(), peer, local));
        matches!(d, Dest::Addr(_))
    }));
    let mut name = vec![3, 9];
    name.extend_from_slice(b"localhost");
    name.extend_from_slice(&echo.port().to_be_bytes());
    for http in [false, true] {
        seen.lock().unwrap().clear();
        let er = EngineRef::new();
        let e = if http {
            start_with(None, Some(cfg.clone()), &er)
        } else {
            start_with(Some(Socks::new(er.clone()).config(cfg.clone())), None, &er)
        };
        let proxy = e.local_addrs()[0];
        // By address: through, and the check saw the address, the echo server and loopback.
        let s = if http {
            let mut s = http_connect(proxy, &echo.to_string());
            assert!(read_head(&mut s).starts_with("HTTP/1.1 200"));
            s
        } else {
            let (s, r) = socks5_connect(proxy, &ipv4(echo), None);
            assert_eq!(r[1], 0);
            s
        };
        roundtrip(s, 100_000);
        {
            let seen = seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].0, Dest::Addr(echo));
            assert_eq!(seen[0].1, echo);
            assert!(seen[0].2.ip().is_loopback(), "{:?}", seen[0].2);
        }
        // By name: refused once connected, with the name asked for.
        let mut s = if http {
            let mut s = http_connect(proxy, &format!("localhost:{}", echo.port()));
            let all = expect_closed(&mut s, Duration::from_secs(5));
            assert!(
                String::from_utf8_lossy(&all).starts_with("HTTP/1.1 502"),
                "{}",
                String::from_utf8_lossy(&all)
            );
            s
        } else {
            let (mut s, r) = socks5_connect(proxy, &name, None);
            assert_eq!(r[1], 2, "not allowed by ruleset");
            expect_closed(&mut s, Duration::from_secs(5));
            s
        };
        let _ = s.write_all(b"x");
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[1].0, Dest::Name("localhost".into(), echo.port()));
        assert!(seen[1].1.ip().is_loopback());
        drop(seen);
        e.shutdown();
        e.wait();
    }
    // SOCKS4: 0x5b.
    let er = EngineRef::new();
    let mut deny = loopback_ok();
    deny.connected = Some(Arc::new(|_: &Dest, _, _| false));
    let e = start_with(Some(Socks::new(er.clone()).config(deny)), None, &er);
    let SocketAddr::V4(v4) = echo else {
        unreachable!()
    };
    let mut s = connect(e.local_addrs()[0]);
    let mut req = vec![4, 1];
    req.extend_from_slice(&echo.port().to_be_bytes());
    req.extend_from_slice(&v4.ip().octets());
    req.push(0);
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 8)[1], 0x5b);
    expect_closed(&mut s, Duration::from_secs(5));
    e.shutdown();
    e.wait();
}

/// A133: `ProxyConfig::connect_timeout` fails a `CONNECT` whose upstream does not connect in
/// time with its reply (SOCKS5 4, HTTP 504) while the handshake timeout is longer; one that
/// connects in time is not cut by it later. 10.255.255.1 is unroutable on most hosts: where it
/// is refused at once, the dial's own failure comes first.
#[test]
fn connect_timeout_replies() {
    let echo = echo_server();
    let mut cfg = timeouts(Some(Duration::from_secs(10)), None);
    cfg.connect_timeout = Some(Duration::from_millis(300));
    for http in [false, true] {
        let er = EngineRef::new();
        let e = if http {
            start_with(None, Some(cfg.clone()), &er)
        } else {
            start_with(Some(Socks::new(er.clone()).config(cfg.clone())), None, &er)
        };
        let proxy = e.local_addrs()[0];
        let t0 = std::time::Instant::now();
        if http {
            let mut s = http_connect(proxy, "10.255.255.1:9");
            let all = expect_closed(&mut s, Duration::from_secs(5));
            let all = String::from_utf8_lossy(&all);
            assert!(
                all.starts_with("HTTP/1.1 504") || all.starts_with("HTTP/1.1 502"),
                "{all}"
            );
            if all.starts_with("HTTP/1.1 504") {
                assert!(
                    t0.elapsed() >= Duration::from_millis(250),
                    "{:?}",
                    t0.elapsed()
                );
            }
        } else {
            let (mut s, r) = socks5_connect(proxy, &[1, 10, 255, 255, 1, 0, 9], None);
            assert!(r[1] == 4 || r[1] == 5, "{}", r[1]);
            if r[1] == 4 {
                assert!(
                    t0.elapsed() >= Duration::from_millis(250),
                    "{:?}",
                    t0.elapsed()
                );
            }
            expect_closed(&mut s, Duration::from_secs(5));
        }
        assert!(t0.elapsed() < Duration::from_secs(5));
        // Connected in time: the tunnel outlives the connect timeout.
        let mut s = if http {
            let mut s = http_connect(proxy, &echo.to_string());
            assert!(read_head(&mut s).starts_with("HTTP/1.1 200"));
            s
        } else {
            let (s, r) = socks5_connect(proxy, &ipv4(echo), None);
            assert_eq!(r[1], 0);
            s
        };
        thread::sleep(Duration::from_millis(600));
        s.write_all(b"still here").unwrap();
        assert_eq!(read_n(&mut s, 10), b"still here");
        e.shutdown();
        e.wait();
    }
}

/// ADR-119: behind akio-mux's PROXY protocol layer, the access hook sees the client the header
/// names, not the proxy in front.
#[test]
fn access_hook_sees_the_proxy_headers_client() {
    let echo = echo_server();
    let er = EngineRef::new();
    let seen: Arc<Mutex<Vec<SocketAddr>>> = Arc::default();
    let s2 = seen.clone();
    let socks = Socks::new(er.clone())
        .destinations(Destinations::Any)
        .allow(move |r| {
            s2.lock().unwrap().push(r.client());
            true
        });
    let l = Listener::tcp("127.0.0.1:0".parse().unwrap())
        .backend(backend())
        .serve_any(
            akio_mux::proxy::ProxyProtocol::new_any(akio::AnyAcceptor::new(socks))
                .trusted(|_| true),
        );
    let e = Arc::new(
        Engine::builder()
            .listen(l)
            .client_threads(if uring() { 0 } else { 2 })
            .build()
            .unwrap(),
    );
    er.set(&e);
    e.start().unwrap();
    let mut s = connect(e.local_addrs()[0]);
    s.write_all(b"PROXY TCP4 192.0.2.7 127.0.0.1 1111 1080\r\n")
        .unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    assert_eq!(read_n(&mut s, 2), [5, 0]);
    let mut req = vec![5, 1, 0];
    req.extend(ipv4(echo));
    s.write_all(&req).unwrap();
    assert_eq!(read_n(&mut s, 10)[1], 0);
    s.write_all(b"hi").unwrap();
    assert_eq!(read_n(&mut s, 2), b"hi");
    assert_eq!(
        *seen.lock().unwrap(),
        ["192.0.2.7:1111".parse::<SocketAddr>().unwrap()]
    );
    e.shutdown();
    e.wait();
}

// ---- Half-close (ADR-191 phase 3, akit A312) ------------------------------------------------

/// An upstream that reads the request until the client's end of stream, then answers with
/// `reply` bytes of the test stream and shuts its send direction. Its thread returns the
/// request once the proxy closed this side too (both directions ended).
fn answer_after_eof(reply: usize) -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut req = Vec::new();
        s.read_to_end(&mut req).unwrap();
        write_pattern(&mut s, reply).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut b = [0u8; 16];
        assert_eq!(s.read(&mut b).unwrap(), 0, "the proxy closed the upstream");
        req
    });
    (a, t)
}

/// Reads the test stream until the end of stream, which must come after exactly `n` bytes.
fn read_pattern_to_end(s: &mut TcpStream, n: usize) {
    read_pattern(s, n);
    let mut b = [0u8; 16];
    assert_eq!(
        s.read(&mut b).unwrap(),
        0,
        "the end of stream after the reply"
    );
}

/// A tunnel to `up` through the proxy at `proxy` (SOCKS5 with `socks`, else HTTP CONNECT),
/// with `early` sent in the same write as the request (before the reply, so it is held while
/// the upstream is dialed).
fn tunnel(proxy: SocketAddr, up: SocketAddr, socks: bool, early: &[u8]) -> TcpStream {
    let mut s = connect(proxy);
    let mut req = if socks {
        let mut r = vec![5, 1, 0, 5, 1, 0];
        r.extend(ipv4(up));
        r
    } else {
        format!("CONNECT {up} HTTP/1.1\r\nHost: {up}\r\n\r\n").into_bytes()
    };
    req.extend_from_slice(early);
    s.write_all(&req).unwrap();
    s
}

/// Reads the proxy's success reply.
fn tunnel_reply(s: &mut TcpStream, socks: bool) {
    if socks {
        assert_eq!(read_n(s, 2), [5, 0]);
        assert_eq!(read_n(s, 10)[1], 0, "SOCKS5 success");
    } else {
        assert!(read_head(s).starts_with("HTTP/1.1 200"));
    }
}

fn half_close_proxy(socks: bool, half_close: bool) -> (Arc<Engine>, SocketAddr) {
    let er = EngineRef::new();
    let e = if socks {
        let s = Socks::new(er.clone()).half_close(half_close);
        start(Some(s), false, &er)
    } else {
        let mut c = loopback_ok();
        c.half_close = half_close;
        start_with(None, Some(c), &er)
    };
    let a = e.local_addrs()[0];
    (e, a)
}

/// A client that sends its request and shuts its send direction (`nc -N`, an HTTP/1.0 client)
/// gets the upstream's whole reply (larger than the relay's watermark and the kernel's
/// buffers, so it is paced while half-closed), then the end of stream; the upstream sees the
/// request, its end, and the proxy's close. HTTP CONNECT and SOCKS5.
#[test]
fn a_half_closing_client_gets_the_whole_reply() {
    const REQ: usize = 1 << 20;
    const REPLY: usize = 4 << 20;
    for socks in [false, true] {
        let (e, proxy) = half_close_proxy(socks, true);
        let (up, upstream) = answer_after_eof(REPLY);
        let mut s = tunnel(proxy, up, socks, b"");
        tunnel_reply(&mut s, socks);
        write_pattern(&mut s, REQ).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        read_pattern_to_end(&mut s, REPLY);
        let req = upstream.join().unwrap();
        assert_eq!(req.len(), REQ, "socks {socks}: the whole request");
        assert!(req.iter().enumerate().all(|(i, &b)| b == pattern_byte(i)));
        e.shutdown();
        e.wait();
    }
}

/// The client's request and end of stream come before the upstream is connected (in the same
/// write as the CONNECT): both are kept and passed on once it opens, the request first, and
/// the reply comes back.
#[test]
fn early_data_and_end_of_stream_while_dialing() {
    for socks in [false, true] {
        let (e, proxy) = half_close_proxy(socks, true);
        let (up, upstream) = answer_after_eof(100 << 10);
        let mut s = tunnel(proxy, up, socks, b"early request");
        s.shutdown(std::net::Shutdown::Write).unwrap();
        tunnel_reply(&mut s, socks);
        read_pattern_to_end(&mut s, 100 << 10);
        assert_eq!(upstream.join().unwrap(), b"early request", "socks {socks}");
        e.shutdown();
        e.wait();
    }
}

/// The upstream half-closes first (it said what it had to): the client gets it and its end
/// of stream, may go on sending, and its own end of stream then closes the tunnel.
#[test]
fn the_upstream_half_closes_first() {
    for socks in [false, true] {
        let (e, proxy) = half_close_proxy(socks, true);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap();
        let upstream = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.write_all(b"banner").unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).unwrap(); // until the client's end of stream
            got
        });
        let mut s = tunnel(proxy, up, socks, b"");
        tunnel_reply(&mut s, socks);
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"banner", "socks {socks}");
        s.write_all(b"after the banner").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(upstream.join().unwrap(), b"after the banner");
        e.shutdown();
        e.wait();
    }
}

/// With `half_close` off, the client's end of stream closes the tunnel, as before: the
/// upstream sees the request and its end, and the client gets nothing back.
#[test]
fn without_half_close_an_end_of_stream_closes_the_tunnel() {
    for socks in [false, true] {
        let (e, proxy) = half_close_proxy(socks, false);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let up = l.local_addr().unwrap();
        let upstream = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
            got
        });
        let mut s = tunnel(proxy, up, socks, b"");
        tunnel_reply(&mut s, socks);
        s.write_all(b"request").unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(upstream.join().unwrap(), b"request", "socks {socks}");
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        assert!(got.is_empty(), "socks {socks}: no reply");
        e.shutdown();
        e.wait();
    }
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

/// Pipelined greeting+request+early data (fast zero-alloc handshake path) and byte-by-byte
/// split handshakes (buffered fallback), followed by multi-chunk relay over the cached `Relay`.
#[test]
fn pipelined_and_split_socks5_handshake_with_cached_relay() {
    let echo = echo_server();
    let er = EngineRef::new();
    let e = start(Some(Socks::new(er.clone())), false, &er);
    let proxy = e.local_addrs()[0];

    // 1. Pipelined greeting + CONNECT + early payload in one TCP write.
    {
        let mut s = connect(proxy);
        let mut wire = vec![5, 1, 0, 5, 1, 0];
        wire.extend_from_slice(&ipv4(echo));
        wire.extend_from_slice(b"early-bytes!");
        s.write_all(&wire).unwrap();
        assert_eq!(read_n(&mut s, 2), [5, 0]);
        let rep = read_n(&mut s, 10);
        assert_eq!(rep[1], 0);
        assert_eq!(read_n(&mut s, 12), b"early-bytes!");
        // Multiple subsequent chunks exercise the cached `self.relay` fast path.
        for i in 0u8..32 {
            let msg = [i; 256];
            s.write_all(&msg).unwrap();
            assert_eq!(read_n(&mut s, 256), msg);
        }
        roundtrip(s, 512 << 10);
    }

    // 2. Byte-by-byte split handshake (falls back to `self.buf`), then releases `self.buf`
    //    and transitions cleanly to the cached `self.relay`.
    {
        let mut s = connect(proxy);
        s.set_nodelay(true).unwrap();
        for &b in &[5u8, 1, 0] {
            s.write_all(&[b]).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(read_n(&mut s, 2), [5, 0]);
        let mut req = vec![5, 1, 0];
        req.extend_from_slice(&ipv4(echo));
        for &b in &req {
            s.write_all(&[b]).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        let rep = read_n(&mut s, 10);
        assert_eq!(rep[1], 0);
        for i in 0u8..16 {
            let msg = [i.wrapping_mul(7); 128];
            s.write_all(&msg).unwrap();
            assert_eq!(read_n(&mut s, 128), msg);
        }
    }

    e.shutdown();
    e.wait();
}

/// UDP ASSOCIATE hot-path caches: repeated IPv4, >8 distinct destinations (eviction),
/// cached domain (`localhost`), small -> fragmented -> small (`tx_buf` reuse & `FRAG` reset),
/// and stateful `Destinations::Custom` (must never be cached when it turns off).
#[test]
fn udp_associate_hot_path_caches_domain_frag_and_custom_policy() {
    let er = EngineRef::new();
    let e = start(
        Some(
            Socks::new(er.clone())
                .udp_associate(true)
                .udp_fragment_size(Some(516)),
        ),
        false,
        &er,
    );
    let proxy = e.local_addrs()[0];

    let mut ctrl = connect(proxy);
    let u = client_udp();
    let cport = u.local_addr().unwrap().port();
    let (code, relay) = socks5_request(&mut ctrl, 3, &ipv4(([0, 0, 0, 0], cport).into()));
    assert_eq!(code, 0);

    // 1. 12 distinct UDP echo servers (> OUT_CACHE_SIZE = 8) exercise fill, hits, and eviction.
    let targets: Vec<SocketAddr> = (0..12).map(|_| udp_echo()).collect();
    for round in 0..2 {
        for (idx, &t) in targets.iter().enumerate() {
            let payload = format!("r{round}-t{idx}");
            u.send_to(&udp_datagram(0, &ipv4(t), payload.as_bytes()), relay)
                .unwrap();
            let got = recv(&u).expect("udp echo reply");
            assert_eq!(&got[..4], [0, 0, 0, 1]);
            assert_eq!(&got[10..], payload.as_bytes());
        }
    }

    // 2. Domain (ATYP=3 "127.0.0.1") repeated datagrams hit zero-alloc ResolvedCache + out_cache.
    let dom_target = targets[0];
    let mut dom = vec![3, 9];
    dom.extend_from_slice(b"127.0.0.1");
    dom.extend_from_slice(&dom_target.port().to_be_bytes());
    for i in 0..5 {
        let p = format!("dom-{i}");
        u.send_to(&udp_datagram(0, &dom, p.as_bytes()), relay)
            .unwrap();
        let got = recv(&u).expect("domain udp reply");
        assert_eq!(&got[..4], [0, 0, 0, 1]);
        assert_eq!(&got[10..], p.as_bytes());
    }

    // 3. Varying payload sizes on the same remote peer: small -> fragmented -> small
    //    verifies `tx_buf` reuse and that `tx_buf[2]` (FRAG) resets to 0 after fragmentation.
    let t = targets[0];
    u.send_to(&udp_datagram(0, &ipv4(t), b"small-before"), relay)
        .unwrap();
    let g1 = recv(&u).expect("small before");
    assert_eq!(g1[2], 0);
    assert_eq!(&g1[10..], b"small-before");

    let big = vec![0xab; 1200];
    u.send_to(&udp_datagram(0, &ipv4(t), &big), relay).unwrap();
    let mut reassembled = Vec::new();
    let mut last_frag = false;
    while !last_frag {
        let f = recv(&u).expect("fragment");
        assert_ne!(f[2], 0, "expected fragmented reply");
        last_frag = (f[2] & 0x80) != 0;
        reassembled.extend_from_slice(&f[10..]);
    }
    assert_eq!(reassembled, big);

    u.send_to(&udp_datagram(0, &ipv4(t), b"small-after"), relay)
        .unwrap();
    let g2 = recv(&u).expect("small after");
    assert_eq!(g2[2], 0, "FRAG byte must reset to 0 after fragmentation");
    assert_eq!(&g2[10..], b"small-after");

    drop(ctrl);
    e.shutdown();
    e.wait();

    // 4. Stateful Destinations::Custom must NOT be cached in out_cache.
    let allow_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let allow_c = allow_flag.clone();
    let er2 = EngineRef::new();
    let mut cfg = ProxyConfig::default();
    cfg.destinations = Destinations::Custom(Arc::new(move |_| {
        allow_c.load(std::sync::atomic::Ordering::Acquire)
    }));
    let e2 = start_with(
        Some(Socks::new(er2.clone()).config(cfg).udp_associate(true)),
        None,
        &er2,
    );
    let proxy2 = e2.local_addrs()[0];
    let mut ctrl2 = connect(proxy2);
    let u2 = client_udp();
    let cport2 = u2.local_addr().unwrap().port();
    let (code2, relay2) = socks5_request(&mut ctrl2, 3, &ipv4(([0, 0, 0, 0], cport2).into()));
    assert_eq!(code2, 0);
    let t2 = udp_echo();
    u2.send_to(&udp_datagram(0, &ipv4(t2), b"allowed"), relay2)
        .unwrap();
    assert_eq!(&recv(&u2).expect("allowed")[10..], b"allowed");
    // Flip policy off: next datagram to the exact same destination MUST be dropped!
    allow_flag.store(false, std::sync::atomic::Ordering::Release);
    u2.send_to(&udp_datagram(0, &ipv4(t2), b"denied"), relay2)
        .unwrap();
    u2.set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(
        recv(&u2).is_none(),
        "stateful Custom destination must not be cached"
    );
    drop(ctrl2);
    e2.shutdown();
    e2.wait();
}

/// IPv6 `[::1]` UDP ASSOCIATE end-to-end (exercises 22-byte pre-encoded IPv6 header in `tx_buf`).
#[test]
fn udp_associate_ipv6_roundtrip() {
    let Ok(echo_sock) = UdpSocket::bind("[::1]:0") else {
        return; // host without IPv6 loopback
    };
    let echo_addr = echo_sock.local_addr().unwrap();
    thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok((n, peer)) = echo_sock.recv_from(&mut b) {
            let _ = echo_sock.send_to(&b[..n], peer);
        }
    });

    let er = EngineRef::new();
    let mut cfg = ProxyConfig::default();
    cfg.destinations = Destinations::Any;
    let l = Listener::tcp("[::1]:0".parse().unwrap())
        .backend(backend())
        .threads(1)
        .serve(Socks::new(er.clone()).config(cfg).udp_associate(true));
    let e = Arc::new(
        Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(300);
                v
            })
            .listen(l)
            .udp_client_threads(1)
            .build()
            .unwrap(),
    );
    er.set(&e);
    e.start().unwrap();
    let proxy = e.local_addrs()[0];

    let mut ctrl = connect(proxy);
    let u = UdpSocket::bind("[::1]:0").unwrap();
    u.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let cport = u.local_addr().unwrap().port();
    let mut decl = vec![4];
    decl.extend_from_slice(&[0u8; 16]);
    decl.extend_from_slice(&cport.to_be_bytes());
    let (code, relay) = socks5_request(&mut ctrl, 3, &decl);
    assert_eq!(code, 0);

    let SocketAddr::V6(v6) = echo_addr else {
        unreachable!()
    };
    let mut target = vec![4];
    target.extend_from_slice(&v6.ip().octets());
    target.extend_from_slice(&v6.port().to_be_bytes());

    for i in 0..5 {
        let msg = format!("v6-ping-{i}");
        u.send_to(&udp_datagram(0, &target, msg.as_bytes()), relay)
            .unwrap();
        let got = recv(&u).expect("v6 udp reply");
        assert_eq!(got[0..4], [0, 0, 0, 4]);
        assert_eq!(&got[22..], msg.as_bytes());
    }

    drop(ctrl);
    e.shutdown();
    e.wait();
}
