//! Fuzz entry points (feature `fuzzing`; not a public API). The `fuzz/` cargo-fuzz project
//! calls them; the unit tests below replay `fuzz/corpus/<target>` on stable.
//!
//! Datagram inputs are a sequence of packets, each prefixed by its length (`u16`, little
//! endian); see [`packets`].

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::core::{IpFields, TurnConfig, TurnCore, TurnEnv};
use crate::static_auth;
use crate::stun::{Message, attr};

/// Splits `data` into length-prefixed packets (a truncated last one is taken as it is).
pub fn packets(mut data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let n = usize::from(u16::from_le_bytes([data[0], data[1]])).min(data.len() - 2);
        out.push(&data[2..2 + n]);
        data = &data[2 + n..];
    }
    out
}

/// Prefixes each packet with its length (the inverse of [`packets`]).
pub fn join(pkts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in pkts {
        v.extend_from_slice(&(p.len() as u16).to_le_bytes());
        v.extend_from_slice(p);
    }
    v
}

/// `stun_message`: the STUN parser and every accessor, integrity and fingerprint check.
pub fn stun_message(data: &[u8]) {
    let Ok(m) = Message::parse(data) else {
        return;
    };
    let _ = (m.method(), m.class(), m.transaction_id());
    for t in m.attr_types().collect::<Vec<_>>() {
        let _ = m.get(t);
        let _ = m.get_str(t);
        let _ = m.get_u32(t);
        let _ = m.get_xor_addr(t);
        let _ = m.get_addr(t);
        let _ = m.get_xor_addrs(t);
    }
    let _ = m.error_code();
    let _ = m.check_integrity(b"key");
    let _ = m.check_fingerprint();
    let _ = crate::stun::binding_response(data, ([1, 2, 3, 4], 5).into(), Some("f"));
    let _ = crate::stun::parse_binding_response(data, &m.transaction_id());
}

/// The client the TURN fuzz target speaks as, its user and the realm.
pub const CLIENT: SocketAddr =
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)), 4000);
/// The user and password the fuzz server accepts.
pub const USER: (&str, &str) = ("u", "p");
/// The fuzz server's realm.
pub const REALM: &str = "r";

#[derive(Default)]
struct NullEnv {
    next_port: u16,
    /// Relays open (when tracked: not for stream clients, whose relays are never driven).
    open: Vec<SocketAddr>,
    /// The traffic class byte (DSCP and ECN) of the datagram being handled: relayed data must
    /// carry it.
    tos: u8,
    /// The TTL of the datagram being handled: relayed data goes with one less (0 stays 0, 1
    /// is never relayed).
    ttl: u8,
    /// The environment can set DF (`TurnEnv::sets_dont_fragment`).
    df: bool,
}

impl NullEnv {
    fn check_relayed(&self, ip: IpFields) {
        assert_eq!(ip.tos, self.tos);
        assert_ne!(self.ttl, 1, "a datagram with TTL 1 relayed");
        assert_eq!(ip.ttl, self.ttl.saturating_sub(1));
    }
}

impl TurnEnv for NullEnv {
    fn send_to_client(&mut self, _client: SocketAddr, data: &[u8]) {
        stun_message(data);
        // An ICMP Data indication carries no data (RFC 8656 section 11.5).
        if let Ok(m) = Message::parse(data) {
            if m.has(attr::ICMP) {
                assert!(!m.has(attr::DATA));
                assert!(m.get_xor_addr(attr::XOR_PEER_ADDRESS).is_some());
            }
        }
    }
    fn send_to_client_tos(&mut self, _client: SocketAddr, data: &[u8], tos: u8) {
        assert_eq!(tos, self.tos);
        stun_message(data);
    }
    fn send_to_client_ip(&mut self, client: SocketAddr, data: &[u8], ip: IpFields) {
        self.check_relayed(ip);
        assert!(!ip.dont_fragment);
        self.send_to_client_tos(client, data, ip.tos);
    }
    fn send_to_peer(&mut self, _relay: SocketAddr, _peer: SocketAddr, _data: &[u8]) {}
    fn send_to_peer_tos(&mut self, relay: SocketAddr, peer: SocketAddr, _data: &[u8], tos: u8) {
        assert_eq!(tos, self.tos);
        // From an open relay of the peer's family.
        assert_eq!(relay.is_ipv6(), peer.is_ipv6());
        assert!(self.open.contains(&relay));
    }
    fn send_to_peer_ip(&mut self, relay: SocketAddr, peer: SocketAddr, data: &[u8], ip: IpFields) {
        self.check_relayed(ip);
        // DF only when the environment can, IPv4 to IPv4 (the client is IPv4).
        assert!(!ip.dont_fragment || (self.df && relay.is_ipv4()));
        self.send_to_peer_tos(relay, peer, data, ip.tos);
    }
    fn sets_dont_fragment(&self) -> bool {
        self.df
    }
    fn open_relay(&mut self, _client: SocketAddr, addr: SocketAddr) -> io::Result<SocketAddr> {
        self.next_port = self.next_port.wrapping_add(1);
        if self.next_port % 7 == 0 {
            return Err(io::Error::other("no ports"));
        }
        let port = if addr.port() == 0 {
            50000 + self.next_port
        } else {
            addr.port()
        };
        let r = SocketAddr::new(addr.ip(), port);
        self.open.push(r);
        Ok(r)
    }
    fn close_relay(&mut self, relay: SocketAddr) {
        self.open.retain(|r| *r != relay);
    }
}

/// A deterministic server (fixed nonce key and clock), so seeds can carry valid nonces. It
/// relays IPv4 from 192.0.2.1 and IPv6 from 2001:db8::1 (dual allocations).
pub fn turn_core(start: Instant) -> TurnCore {
    let cfg = TurnConfig::new(
        REALM,
        static_auth(REALM, [USER]),
        "192.0.2.1".parse().expect("ip"),
    )
    .additional_relay_ip("2001:db8::1".parse().expect("ip"))
    .allow_private_peers(true);
    let mut c = TurnCore::new(cfg);
    c.fuzz_reset(start);
    c
}

/// The peer an odd selector byte `sel` names and the relay it talks to: below `0x80` peer
/// `10.0.0.(sel/8)` and the first IPv4 relay open, from `0x80` up peer `2001:db8:1::(sel/8)`
/// and the first IPv6 one.
fn peer_of(env: &NullEnv, sel: u8) -> (SocketAddr, SocketAddr) {
    let v6 = sel >= 0x80;
    let peer = if v6 {
        SocketAddr::new(
            IpAddr::V6([0x2001, 0xdb8, 1, 0, 0, 0, 0, u16::from(sel / 8)].into()),
            7000,
        )
    } else {
        SocketAddr::new(IpAddr::V4([10, 0, 0, sel / 8].into()), 7000)
    };
    let relay = env
        .open
        .iter()
        .copied()
        .find(|r| r.is_ipv6() == v6)
        .unwrap_or_else(|| SocketAddr::new(peer.ip(), 50001));
    (peer, relay)
}

/// `turn_server`: a TURN server fed datagrams. Each packet's first byte picks the source and
/// the datagram's traffic class, which relayed data must keep:
///
/// - `0xff` advances the clock by a minute (then sweeps);
/// - `0xfe`: an ICMP error, the next bytes the peer (as an odd selector), type, code and MTU
///   (two bytes);
/// - `0xfc`: from a peer, the next bytes the peer (as an odd selector) and the traffic class;
/// - `0xf8`: from a peer, the next bytes the peer (as an odd selector), the traffic class and
///   the TTL;
/// - `0xfa`: from the client, the next bytes the traffic class and the TTL;
/// - `0xf6`: the environment can set DF from now on (`DONT-FRAGMENT` accepted), or no longer;
/// - other even bytes: from the client, below `0x80` with ECN codepoint bits 1-2, from `0x80`
///   up with the next byte as the whole traffic class (DSCP and ECN);
/// - odd bytes: from a peer (`peer_of`), ECN codepoint bits 1-2.
///
/// At the end the server closes everything.
pub fn turn_server(data: &[u8]) {
    let start = Instant::now();
    let mut core = turn_core(start);
    let mut env = NullEnv::default();
    let mut now = start;
    for p in packets(data) {
        let Some((&sel, body)) = p.split_first() else {
            continue;
        };
        env.tos = (sel >> 1) & 3;
        env.ttl = 0;
        match sel {
            0xf6 => env.df = !env.df,
            0xf8 => {
                let [ps, tos, ttl, ref rest @ ..] = *body else {
                    continue;
                };
                let (peer, relay) = peer_of(&env, ps | 1);
                (env.tos, env.ttl) = (tos, ttl);
                let before = core.stats().ttl_expired;
                core.handle_peer_ip(now, relay, peer, rest, IpFields::new(tos, ttl), &mut env);
                assert!(core.stats().ttl_expired <= before + 1);
            }
            0xfa => {
                let [tos, ttl, ref rest @ ..] = *body else {
                    continue;
                };
                (env.tos, env.ttl) = (tos, ttl);
                let before = core.stats().icmp;
                core.handle_client_ip(now, CLIENT, rest, IpFields::new(tos, ttl), &mut env);
                // At most one "time exceeded" for a datagram dropped at TTL 1, none otherwise.
                assert!(core.stats().icmp <= before + u64::from(ttl == 1));
            }
            0xff => {
                now += Duration::from_secs(60);
                core.handle_timeout(now, &mut env);
            }
            0xfe => {
                let [ps, ty, code, m0, m1, ..] = *body else {
                    continue;
                };
                let (peer, relay) = peer_of(&env, ps | 1);
                // The port as the kernel reports it, or 0 when unknown.
                let peer = if code & 0x80 != 0 {
                    SocketAddr::new(peer.ip(), 0)
                } else {
                    peer
                };
                let mtu = u32::from(u16::from_be_bytes([m0, m1]));
                let before = core.stats().icmp;
                core.handle_icmp(now, relay, peer, ty, code, mtu, &mut env);
                assert!(core.stats().icmp <= before + 1);
            }
            0xfc => {
                let [ps, tos, ref rest @ ..] = *body else {
                    continue;
                };
                let (peer, relay) = peer_of(&env, ps | 1);
                env.tos = tos;
                core.handle_peer_tos(now, relay, peer, rest, tos, &mut env);
            }
            _ if sel % 2 == 0 && sel >= 0x80 => {
                let Some((&tos, rest)) = body.split_first() else {
                    continue;
                };
                env.tos = tos;
                core.handle_client_tos(now, CLIENT, rest, tos, &mut env);
            }
            _ if sel % 2 == 0 => core.handle_client_ecn(now, CLIENT, body, env.tos, &mut env),
            _ => {
                let (peer, relay) = peer_of(&env, sel);
                core.handle_peer_ecn(now, relay, peer, body, env.tos, &mut env);
            }
        }
        assert!(core.relays_of(CLIENT).len() <= 2);
    }
    core.close_all(&mut env);
    assert!(env.open.is_empty(), "{:?}", env.open);
    assert_eq!(core.stats().allocations, 0);
}

/// `turn_stream`: TURN over a byte stream. The first byte picks the side; the rest is a
/// sequence of length-prefixed reads ([`packets`]).
///
/// - even: the server reads them as one TCP stream ([`FrameReader`](crate::framing::FrameReader)
///   then [`TurnCore`]), as a stream client (ChannelData padded);
/// - odd: a [`Client`](crate::client::Client) over a stream reads them as the server's side
///   (responses, ChannelData, Data indications), sending to a peer and advancing its clock
///   between reads.
pub fn turn_stream(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let start = Instant::now();
    let mut reader = crate::framing::FrameReader::new();
    if mode % 2 == 0 {
        let mut core = turn_core(start);
        let mut env = NullEnv::default();
        for p in packets(rest) {
            let r = reader.push(p, |m| core.handle_client(start, CLIENT, m, &mut env));
            assert!(reader.buffered() < crate::framing::MAX_FRAME);
            if r.is_err() {
                return;
            }
        }
        core.remove_client(CLIENT, &mut env);
        assert_eq!(core.stats().allocations, 0);
    } else {
        let server: SocketAddr = "192.0.2.1:3478".parse().expect("addr");
        let cfg = crate::client::ClientConfig::new(server, USER.0, USER.1)
            .stream(true)
            .dual_allocation(mode & 2 != 0);
        let mut c = crate::client::Client::new(cfg, start);
        let mut now = start;
        let peer: SocketAddr = "203.0.113.1:9".parse().expect("addr");
        for p in packets(rest) {
            let r = reader.push(p, |m| {
                if let Some((from, d)) = c.handle_input(now, m) {
                    assert!(d.len() <= m.len());
                    let _ = c.relayed_addr_for(from);
                }
                assert!(c.relayed_addrs().len() <= 2);
                let _ = c.address_error();
            });
            if r.is_err() {
                return;
            }
            let _ = c.send_to(now, peer, p);
            now += Duration::from_secs(7);
            c.handle_timeout(now);
            while c.poll_transmit().is_some() {}
            while c.poll_event().is_some() {}
            assert!(c.pending_bytes() <= c.config().max_pending);
        }
    }
}

/// The environment of the `turn_tcp` server: TCP relays, dials and connections recorded.
#[derive(Default)]
struct TcpNullEnv {
    relays: Vec<SocketAddr>,
    /// Connections asked for and not yet reported on.
    dials: Vec<u32>,
    /// Connections the core told about (accepted or dialed), for closing.
    known: Vec<u32>,
}

impl TurnEnv for TcpNullEnv {
    fn send_to_client(&mut self, _client: SocketAddr, data: &[u8]) {
        stun_message(data);
    }
    fn send_to_peer(&mut self, _relay: SocketAddr, _peer: SocketAddr, _data: &[u8]) {}
    fn open_relay(&mut self, _client: SocketAddr, addr: SocketAddr) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(addr.ip(), 50000))
    }
    fn close_relay(&mut self, _relay: SocketAddr) {}
    fn pads_channel_data(&self, _client: SocketAddr) -> bool {
        true
    }
    fn open_tcp_relay(&mut self, _client: SocketAddr, addr: SocketAddr) -> io::Result<SocketAddr> {
        if self.relays.len() >= 8 {
            return Err(io::Error::other("no ports"));
        }
        let r = SocketAddr::new(addr.ip(), 40000 + self.relays.len() as u16);
        self.relays.push(r);
        Ok(r)
    }
    fn close_tcp_relay(&mut self, relay: SocketAddr) {
        self.relays.retain(|r| *r != relay);
    }
    fn connect_peer(&mut self, _c: SocketAddr, _r: SocketAddr, _p: SocketAddr, id: u32) {
        self.dials.push(id);
        self.known.push(id);
    }
    fn accept_peer(&mut self, _c: SocketAddr, _r: SocketAddr, _p: SocketAddr, id: u32) {
        self.known.push(id);
    }
    fn close_connection(&mut self, id: u32) {
        self.dials.retain(|d| *d != id);
    }
}

/// `turn_tcp`: TCP allocations (RFC 6062). The first byte picks the side.
///
/// - even: a [`TurnCore`] whose environment offers TCP relays. Each packet's first byte picks
///   the event: `0` a message on the control connection, `1` a message on a data connection
///   (`10.0.0.1:(5000 + second byte)`), `2` a peer `10.0.0.(second byte)` connecting to the
///   first relay, `3` / `4` the oldest Connect succeeds / fails, `5` a known connection closes,
///   `0xff` the clock moves 31 seconds (deadlines).
/// - odd: a [`DataConnection`](crate::client::DataConnection) fed the packets as reads of its
///   connection (responses, challenges, then the peer's bytes).
pub fn turn_tcp(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let start = Instant::now();
    if mode % 2 == 1 {
        let mut d = crate::client::DataConnection::for_fuzzing(start);
        for p in packets(rest) {
            let n = d.handle_input(p);
            assert!(n <= p.len());
            while d.poll_transmit().is_some() {}
            d.handle_timeout(start + Duration::from_secs(1));
        }
        return;
    }
    let mut core = turn_core(start);
    let mut env = TcpNullEnv::default();
    let mut now = start;
    for p in packets(rest) {
        let Some((&sel, body)) = p.split_first() else {
            continue;
        };
        let arg = body.first().copied().unwrap_or(0);
        match sel {
            0 => core.handle_client(now, CLIENT, body, &mut env),
            1 => {
                let from = SocketAddr::new(CLIENT.ip(), 5000 + u16::from(arg));
                core.handle_client(now, from, body.get(1..).unwrap_or(&[]), &mut env);
            }
            2 => {
                if let Some(&relay) = env.relays.first() {
                    let peer = SocketAddr::new(IpAddr::V4([10, 0, 0, arg].into()), 7000);
                    let _ = core.tcp_incoming(now, relay, peer, &mut env);
                }
            }
            3 | 4 => {
                if !env.dials.is_empty() {
                    let id = env.dials.remove(0);
                    let _ = core.tcp_connected(now, CLIENT, id, sel == 3, &mut env);
                }
            }
            5 => {
                if !env.known.is_empty() {
                    let id = env.known[usize::from(arg) % env.known.len()];
                    core.tcp_closed(CLIENT, id, &mut env);
                }
            }
            0xff => {
                now += Duration::from_secs(31);
                core.handle_timeout(now, &mut env);
            }
            _ => {}
        }
        assert!(core.stats().tcp_connections <= core.config().max_tcp_connections * 8);
    }
    core.remove_client(CLIENT, &mut env);
    assert_eq!(core.stats().allocations, 0);
    assert_eq!(core.stats().tcp_connections, 0);
    assert!(env.relays.is_empty());
}

/// The DTLS configuration of the `turn_dtls` server (a certificate made once per process).
fn dtls_config() -> std::sync::Arc<akio_dtls::Config> {
    static CFG: std::sync::OnceLock<std::sync::Arc<akio_dtls::Config>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let id = akio_dtls::Identity::generate_self_signed().expect("identity");
        std::sync::Arc::new(
            akio_dtls::Config::new(id)
                .with_versions(vec![akio_dtls::Version::Dtls13, akio_dtls::Version::Dtls12])
                .with_hello_verify(false)
                .with_require_client_certificate(false),
        )
    })
    .clone()
}

/// `turn_dtls`: TURN over DTLS on the server side: datagrams into a client's DTLS session
/// (cookies, handshake, records), whose application data goes to a [`TurnCore`]. The first
/// byte picks the start: even, ClientHellos must bring a valid cookie (as on the listener);
/// odd, a connection exists already (as if the cookie had been checked), so handshakes get
/// further. A packet `0xff` advances the clock by a second and runs the timers.
pub fn turn_dtls(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let start = Instant::now();
    let verifier = std::sync::Arc::new(akio_dtls::HelloVerifier::new(start).expect("verifier"));
    let mut s =
        crate::dtls::DtlsSession::new(dtls_config(), verifier, b"10.0.0.1:4000".to_vec(), 0);
    if mode % 2 == 1 {
        s.fuzz_accept(start);
    }
    let mut core = turn_core(start);
    let mut env = NullEnv::default();
    let mut now = start;
    for p in packets(rest) {
        let mut out = crate::dtls::DtlsOutput::default();
        if p == [0xff] {
            now += Duration::from_secs(1);
            s.handle_timeout(now, &mut out);
        } else {
            s.input(now, p, &mut out);
        }
        if out.restarted {
            core.remove_client(CLIENT, &mut env);
        }
        for m in &out.messages {
            core.handle_client(now, CLIENT, m, &mut env);
            let mut sealed = Vec::new();
            s.seal(m, &mut sealed);
        }
        if out.closed {
            core.remove_client(CLIENT, &mut env);
            assert!(!s.is_connected());
        }
    }
}

#[cfg(test)]
pub(crate) mod seeds {
    use super::*;
    use crate::stun::{Class, MessageBuilder, Method, attr, long_term_key, transaction_id};

    pub(crate) fn stun_message() -> Vec<Vec<u8>> {
        let tid = [7u8; 12];
        let key = long_term_key("u", "r", "p");
        vec![
            crate::stun::binding_request(tid),
            MessageBuilder::new(Method::ALLOCATE, Class::Request, tid)
                .u32(attr::REQUESTED_TRANSPORT, 17 << 24)
                .attr(attr::USERNAME, b"u")
                .attr(attr::REALM, b"r")
                .attr(attr::NONCE, b"n")
                .integrity(&key)
                .fingerprint()
                .build(),
            MessageBuilder::new(Method::CREATE_PERMISSION, Class::Error, tid)
                .error(401, "Unauthorized")
                .xor_addr(
                    attr::XOR_PEER_ADDRESS,
                    "[2001:db8::1]:9".parse().expect("addr"),
                )
                .addr(attr::MAPPED_ADDRESS, "1.2.3.4:5".parse().expect("addr"))
                .build(),
        ]
    }

    /// A full session: challenge, allocate, permission, channel, send, channel data, peer data.
    pub(crate) fn turn_server() -> Vec<Vec<u8>> {
        let start = Instant::now();
        let core = turn_core(start);
        let nonce = core.fuzz_nonce(start, CLIENT);
        let key = long_term_key(USER.0, REALM, USER.1);
        let auth = |b: MessageBuilder| {
            b.attr(attr::USERNAME, USER.0.as_bytes())
                .attr(attr::REALM, REALM.as_bytes())
                .attr(attr::NONCE, nonce.as_bytes())
                .integrity(&key)
                .fingerprint()
                .build()
        };
        let peer: SocketAddr = "10.0.0.1:7000".parse().expect("addr");
        let req = |m| MessageBuilder::new(m, Class::Request, transaction_id());
        let mut cd = vec![0x40, 0x00, 0x00, 0x03];
        cd.extend_from_slice(b"abc");
        let pkts = vec![
            [&[0u8][..], &crate::stun::binding_request(transaction_id())].concat(),
            [
                &[0u8][..],
                &req(Method::ALLOCATE)
                    .u32(attr::REQUESTED_TRANSPORT, 17 << 24)
                    .build(),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(req(Method::ALLOCATE).u32(attr::REQUESTED_TRANSPORT, 17 << 24)),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(req(Method::CREATE_PERMISSION).xor_addr(attr::XOR_PEER_ADDRESS, peer)),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::CHANNEL_BIND)
                        .u32(attr::CHANNEL_NUMBER, 0x4000 << 16)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &MessageBuilder::new(Method::SEND, Class::Indication, transaction_id())
                    .xor_addr(attr::XOR_PEER_ADDRESS, peer)
                    .attr(attr::DATA, b"hello")
                    .build(),
            ]
            .concat(),
            [&[0u8][..], &cd].concat(),
            [&[9u8][..], b"from peer"].concat(),
            [
                &[0u8][..],
                &auth(req(Method::REFRESH).u32(attr::LIFETIME, 0)),
            ]
            .concat(),
            vec![0xff],
        ];
        // A dual allocation: both families permitted, a channel to the IPv6 peer, ChannelData
        // and peer data with ECN codepoints, one family refreshed and the other deleted.
        let peer6: SocketAddr = "[2001:db8:1::1]:7000".parse().expect("addr");
        let mut cd6 = vec![0x40, 0x01, 0x00, 0x02];
        cd6.extend_from_slice(b"v6");
        let dual = vec![
            [
                &[0u8][..],
                &auth(
                    req(Method::ALLOCATE)
                        .u32(attr::REQUESTED_TRANSPORT, 17 << 24)
                        .attr(attr::ADDITIONAL_ADDRESS_FAMILY, &[2, 0, 0, 0]),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::CREATE_PERMISSION)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer6),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::CHANNEL_BIND)
                        .u32(attr::CHANNEL_NUMBER, 0x4001 << 16)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer6),
                ),
            ]
            .concat(),
            // ECT(0) from the client, ECT(1) and CE from the peers.
            [&[4u8][..], &cd6].concat(),
            [&[0x8bu8][..], b"v6 peer"].concat(),
            [&[0x0fu8][..], b"v4 peer"].concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::REFRESH)
                        .attr(attr::REQUESTED_ADDRESS_FAMILY, &[2, 0, 0, 0])
                        .u32(attr::LIFETIME, 3600),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::REFRESH)
                        .attr(attr::REQUESTED_ADDRESS_FAMILY, &[1, 0, 0, 0])
                        .u32(attr::LIFETIME, 0),
                ),
            ]
            .concat(),
            [&[2u8][..], &cd6].concat(),
            vec![0xff],
        ];
        // DSCP both ways and ICMP errors: a dual allocation with permissions for 10.0.0.1 and
        // 2001:db8:1::11 (selectors 0x0f and 0x8b), EF + ECT(1) from the client and AF41 +
        // ECT(0) from both peers, port unreachable, fragmentation needed and packet too big,
        // one with port 0, and a parameter problem (dropped).
        let peer6b: SocketAddr = "[2001:db8:1::11]:7000".parse().expect("addr");
        let icmp_tos = vec![
            [
                &[0u8][..],
                &auth(
                    req(Method::ALLOCATE)
                        .u32(attr::REQUESTED_TRANSPORT, 17 << 24)
                        .attr(attr::ADDITIONAL_ADDRESS_FAMILY, &[2, 0, 0, 0]),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(
                    req(Method::CHANNEL_BIND)
                        .u32(attr::CHANNEL_NUMBER, 0x4000 << 16)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer),
                ),
            ]
            .concat(),
            [
                &[0u8][..],
                &auth(req(Method::CREATE_PERMISSION).xor_addr(attr::XOR_PEER_ADDRESS, peer6b)),
            ]
            .concat(),
            [&[0x80u8, 0xb9][..], &cd].concat(),
            [
                &[0x80u8, 0xb9][..],
                &MessageBuilder::new(Method::SEND, Class::Indication, transaction_id())
                    .xor_addr(attr::XOR_PEER_ADDRESS, peer6b)
                    .attr(attr::DATA, b"ef")
                    .build(),
            ]
            .concat(),
            [&[0xfcu8, 0x0f, 0x8a][..], b"af41 v4"].concat(),
            [&[0xfcu8, 0x8b, 0x8a][..], b"af41 v6"].concat(),
            vec![0xfe, 0x0f, 3, 3, 0, 0],
            vec![0xfe, 0x0f, 3, 4, 0x05, 0x78],
            vec![0xfe, 0x8b, 2, 0, 0x05, 0x00],
            vec![0xfe, 0x8b, 1, 0x84, 0, 0],
            vec![0xfe, 0x0f, 12, 0, 0, 0],
            vec![0xff],
        ];
        // TTL both ways and DONT-FRAGMENT: an Allocate with DONT-FRAGMENT refused (420) and
        // accepted once the environment sets DF, a channel to 10.0.0.1, ChannelData and a
        // Send indication with DONT-FRAGMENT at TTL 64, the peer at 2 and 1 (dropped), the
        // client at 1 (dropped) and 0 (unknown).
        let alloc_df = || {
            [
                &[0u8][..],
                &auth(
                    req(Method::ALLOCATE)
                        .u32(attr::REQUESTED_TRANSPORT, 17 << 24)
                        .attr(attr::DONT_FRAGMENT, &[]),
                ),
            ]
            .concat()
        };
        let send_df = MessageBuilder::new(Method::SEND, Class::Indication, transaction_id())
            .xor_addr(attr::XOR_PEER_ADDRESS, peer)
            .attr(attr::DATA, b"df")
            .attr(attr::DONT_FRAGMENT, &[])
            .build();
        let ttl_df = vec![
            alloc_df(),
            vec![0xf6],
            alloc_df(),
            [
                &[0u8][..],
                &auth(
                    req(Method::CHANNEL_BIND)
                        .u32(attr::CHANNEL_NUMBER, 0x4000 << 16)
                        .xor_addr(attr::XOR_PEER_ADDRESS, peer),
                ),
            ]
            .concat(),
            [&[0xfau8, 0xb9, 64][..], &cd].concat(),
            [&[0xfau8, 0, 64][..], &send_df].concat(),
            [&[0xf8u8, 0x0f, 0x8a, 2][..], b"two"].concat(),
            [&[0xf8u8, 0x0f, 0x8a, 1][..], b"one"].concat(),
            [&[0xfau8, 0, 1][..], &cd].concat(),
            [&[0xfau8, 0, 0][..], &send_df].concat(),
            vec![0xf6],
            [&[0xfau8, 0, 64][..], &send_df].concat(),
            vec![0xff],
        ];
        vec![join(&pkts), join(&dual), join(&icmp_tos), join(&ttl_df)]
    }

    /// A TCP allocation's life: challenge, allocate, a Connect that succeeds and is bound from
    /// a data connection with the control connection's nonce, one that fails, a permission
    /// and a peer connecting, a bind on the wrong connection, deadlines; and a data
    /// connection fed a challenge, then a success followed by the peer's bytes.
    pub(crate) fn turn_tcp() -> Vec<Vec<u8>> {
        let start = Instant::now();
        let core = turn_core(start);
        let nonce = core.fuzz_nonce(start, CLIENT);
        let key = long_term_key(USER.0, REALM, USER.1);
        let auth = |b: MessageBuilder| {
            b.attr(attr::USERNAME, USER.0.as_bytes())
                .attr(attr::REALM, REALM.as_bytes())
                .attr(attr::NONCE, nonce.as_bytes())
                .integrity(&key)
                .fingerprint()
                .build()
        };
        let req = |m| MessageBuilder::new(m, Class::Request, transaction_id());
        let peer: SocketAddr = "10.0.0.9:80".parse().expect("addr");
        let peer2: SocketAddr = "10.0.0.10:80".parse().expect("addr");
        let ctl = |m: Vec<u8>| [&[0u8][..], &m].concat();
        // Connection ids count from 1 in a fuzz run: the Connect that succeeds is 1, the one
        // that fails 2, the peers connecting 3 and 4.
        let bind = |id: u32, port: u8| {
            [
                &[1u8, port][..],
                &auth(req(Method::CONNECTION_BIND).u32(attr::CONNECTION_ID, id)),
            ]
            .concat()
        };
        let pkts = vec![
            ctl(req(Method::ALLOCATE)
                .u32(attr::REQUESTED_TRANSPORT, 6 << 24)
                .build()),
            ctl(auth(
                req(Method::ALLOCATE).u32(attr::REQUESTED_TRANSPORT, 6 << 24),
            )),
            ctl(auth(
                req(Method::CONNECT).xor_addr(attr::XOR_PEER_ADDRESS, peer),
            )),
            vec![3],
            bind(1, 1),
            ctl(auth(
                req(Method::CONNECT).xor_addr(attr::XOR_PEER_ADDRESS, peer2),
            )),
            vec![4],
            ctl(auth(
                req(Method::CREATE_PERMISSION).xor_addr(attr::XOR_PEER_ADDRESS, peer),
            )),
            vec![2, 9],
            vec![2, 11],
            bind(3, 2),
            bind(2, 3),
            vec![5, 0],
            vec![0xff],
            ctl(auth(req(Method::REFRESH).u32(attr::LIFETIME, 0))),
        ];
        let server = [&[0u8][..], &join(&pkts)].concat();
        let tid = [9u8; 12];
        let dkey = long_term_key("u", "r", "p");
        let challenge = MessageBuilder::new(Method::CONNECTION_BIND, Class::Error, tid)
            .error(438, "Stale Nonce")
            .attr(attr::REALM, b"r")
            .attr(attr::NONCE, b"fresh")
            .build();
        let ok = MessageBuilder::new(Method::CONNECTION_BIND, Class::Success, tid)
            .integrity(&dkey)
            .fingerprint()
            .build();
        let mut ok_then_data = ok;
        ok_then_data.extend_from_slice(b"peer bytes");
        let cut: Vec<Vec<u8>> = ok_then_data.chunks(7).map(<[u8]>::to_vec).collect();
        let client_side = [&[1u8][..], &join(&[challenge])].concat();
        let client_ok = [&[3u8][..], &join(&cut)].concat();
        vec![server, client_side, client_ok]
    }

    /// First flights of DTLS 1.2 and 1.3 clients (with the cookie-less and the accepted start),
    /// a junk record and a timer tick.
    pub(crate) fn turn_dtls() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for versions in [
            vec![akio_dtls::Version::Dtls12],
            vec![akio_dtls::Version::Dtls13, akio_dtls::Version::Dtls12],
        ] {
            let cfg = akio_dtls::Config::without_identity().with_versions(versions);
            let mut c = akio_dtls::Connection::client(std::sync::Arc::new(cfg), Instant::now())
                .expect("client");
            let mut pkts = Vec::new();
            while let Some(d) = c.poll_transmit() {
                pkts.push(d);
            }
            pkts.push(b"\x17\xfe\xfd\x00\x01\x00\x00\x00\x00\x00\x01\x00\x03abc".to_vec());
            pkts.push(vec![0xff]);
            for mode in [0u8, 1] {
                out.push([&[mode][..], &join(&pkts)].concat());
            }
        }
        out
    }

    /// The server session above as one stream (client messages only, ChannelData padded),
    /// cut at odd places; and a client fed a challenge and server messages.
    pub(crate) fn turn_stream() -> Vec<Vec<u8>> {
        let mut stream = Vec::new();
        for p in packets(&turn_server()[0]) {
            if p.first() == Some(&0) {
                let mut m = p[1..].to_vec();
                if crate::stun::is_channel_data(&m) {
                    m.resize(m.len() + crate::framing::channel_data_padding(m.len()), 0);
                }
                stream.extend_from_slice(&m);
            }
        }
        let cuts: Vec<Vec<u8>> = stream.chunks(37).map(<[u8]>::to_vec).collect();
        let server_side = [&[0u8][..], &join(&cuts)].concat();
        let tid = [9u8; 12];
        let challenge = MessageBuilder::new(Method::ALLOCATE, Class::Error, tid)
            .error(401, "Unauthorized")
            .attr(attr::REALM, REALM.as_bytes())
            .attr(attr::NONCE, b"0123456789abcdef")
            .build();
        let data = MessageBuilder::new(Method::DATA, Class::Indication, tid)
            .xor_addr(
                attr::XOR_PEER_ADDRESS,
                "203.0.113.1:9".parse().expect("addr"),
            )
            .attr(attr::DATA, b"payload")
            .build();
        let client_side = [
            &[1u8][..],
            &join(&[challenge, data, vec![0x40, 0, 0, 1, 7, 0, 0, 0]]),
        ]
        .concat();
        vec![server_side, client_side]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akio_core::fuzzing::{replay, write_target_seeds};

    const DIR: &str = env!("CARGO_MANIFEST_DIR");

    #[test]
    fn replay_corpora() {
        let n = replay(DIR, "stun_message", stun_message)
            + replay(DIR, "turn_server", turn_server)
            + replay(DIR, "turn_stream", turn_stream)
            + replay(DIR, "turn_dtls", turn_dtls)
            + replay(DIR, "turn_tcp", turn_tcp);
        assert!(n > 0);
    }

    #[test]
    fn seeds_run_clean() {
        for s in &seeds::stun_message() {
            stun_message(s);
        }
        for s in &seeds::turn_server() {
            turn_server(s);
        }
        for s in &seeds::turn_stream() {
            turn_stream(s);
        }
        for s in &seeds::turn_dtls() {
            turn_dtls(s);
        }
        for s in &seeds::turn_tcp() {
            turn_tcp(s);
        }
    }

    /// Regenerates the seed files: `cargo test -p akio-turn --lib write_fuzz_seeds -- --ignored`.
    #[test]
    #[ignore]
    fn write_fuzz_seeds() {
        write_target_seeds(DIR, "stun_message", &seeds::stun_message());
        write_target_seeds(DIR, "turn_server", &seeds::turn_server());
        write_target_seeds(DIR, "turn_stream", &seeds::turn_stream());
        write_target_seeds(DIR, "turn_dtls", &seeds::turn_dtls());
        write_target_seeds(DIR, "turn_tcp", &seeds::turn_tcp());
    }
}
