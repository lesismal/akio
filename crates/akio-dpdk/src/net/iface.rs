//! One stack instance (one per device queue): Ethernet / ARP / IPv4 / ICMP and IPv6 / ICMPv6 /
//! NDP demultiplexing, UDP and TCP over both families, the TCP connection table and listeners
//! (dual-stack: a listener on a port accepts IPv4 and IPv6), timers, and the output path
//! (routing, ARP / NDP resolution with a pending queue, fragmentation, IPv6 path MTU).
//!
//! The interface never reads a clock or touches a device: the caller passes `now`, hands it
//! received frames ([`Iface::receive`]), runs [`Iface::poll`] for timers and queued output, and
//! provides a [`Tx`] for the frames it sends. That keeps it deterministic for the simulated-link
//! tests.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    hash::{BuildHasher, Hash, Hasher, RandomState},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use super::{
    arp::{ArpCache, Lookup, NdpCache},
    frag::Reassembler,
    hash::KeyedHash,
    tcp::{Clock, Endpoints, IcmpError, Notes, Params, SegOut, State, SynOpts, Tcb, TcpError},
    wire::{
        self, ACK, ARP_LEN, ARP_REPLY, ARP_REQUEST, Arp, BROADCAST, ECN_MASK, ECT0, ETH_HDR,
        ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, Eth, ICMP_HDR, IP_DF, IP_MF, IPV4_HDR, Icmp,
        Ipv4, Mac, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, RST, SYN, Tcp, TcpOpts, TcpOut,
        UDP_HDR, Udp,
    },
    wire6::{self, ExtError, FRAG_HDR, ICMP6_HDR, IPV6_HDR, Icmp6, Ipv6, ND_MSG, Nd},
};

/// How long a sent UDP datagram may be quoted by an ICMP error, and how many distinct recent
/// sends are remembered per stack instance.
const UDP_SENT_LIFETIME: Duration = Duration::from_secs(60);
const UDP_SENT_MAX: usize = 1024;

/// Where frames go: a device queue. A frame is built in the buffer `buffer` returns and sent by
/// `commit`.
pub(crate) trait Tx {
    /// A writable buffer of exactly `len` bytes for the next frame.
    fn buffer(&mut self, len: usize) -> &mut [u8];
    /// Sends the frame last built with `buffer`.
    fn commit(&mut self);
}

/// Configuration of one interface.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) mac: Mac,
    pub(crate) ip: Ipv4Addr,
    pub(crate) prefix_len: u8,
    pub(crate) gateway: Option<Ipv4Addr>,
    /// The global (or unique local) IPv6 address: IPv6 is on when set (with a link-local
    /// address derived from the MAC next to it).
    pub(crate) ip6: Option<Ipv6Addr>,
    pub(crate) prefix_len6: u8,
    /// IPv6 default router (often a link-local address).
    pub(crate) gateway6: Option<Ipv6Addr>,
    /// IPv6 stateless autoconfiguration (RFC 4862): router solicitations at start, addresses,
    /// default routers, on-link prefixes, MTU and hop limit from router advertisements. Turns
    /// IPv6 on without `ip6`.
    pub(crate) slaac: bool,
    /// Duplicate address detection (RFC 4862 5.4) of our addresses before they are used.
    pub(crate) dad: bool,
    /// IP MTU.
    pub(crate) mtu: usize,
    pub(crate) tcp: Params,
    /// Half-open connections per listener before SYN cookies (or drops) take over.
    pub(crate) backlog: usize,
    pub(crate) syn_cookies: bool,
    /// Bytes of received UDP datagrams queued per bound port.
    pub(crate) udp_queue: usize,
    /// Verify received checksums (off for AF_PACKET, which sees the local kernel's partial
    /// checksums).
    pub(crate) verify_checksums: bool,
    /// This interface's queue index and the number of queues of the device (multi-queue
    /// steering of dialed connections, see [`Iface::dial_port_owner`]).
    pub(crate) queue: usize,
    pub(crate) queues: usize,
    /// First port of the range dialed connections use.
    pub(crate) dial_first: u16,
    /// Seed for ISNs, SYN cookies and the timestamp clock (tests pass a fixed one).
    pub(crate) seed: Option<u64>,
}

/// A TCP connection of this interface. Stale after the connection is freed (every call on it
/// then does nothing).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TcpHandle {
    idx: u32,
    ver: u32,
}

/// What the interface tells its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// A connection to listener `port` completed its handshake.
    Accepted {
        port: u16,
        h: TcpHandle,
    },
    Connected(TcpHandle),
    ConnectFailed(TcpHandle, TcpError),
    /// New data (or the peer's FIN) to read.
    Readable(TcpHandle),
    /// Send-buffer space freed after a short `tcp_send`.
    Writable(TcpHandle),
    /// A connection the owner holds ended without the owner closing it (reset, timeout, or
    /// the closing exchange finished). The handle is stale afterwards.
    Closed(TcpHandle, Option<TcpError>),
    /// ICMP port / host unreachable for a datagram sent from `port` to `remote` (boxed: the
    /// address would triple the size of every event).
    UdpUnreachable {
        port: u16,
        remote: Box<SocketAddr>,
    },
}

#[derive(Debug)]
struct Slot {
    ver: u32,
    tcb: Option<Box<Tcb>>,
    dirty: bool,
    /// The owner knows the connection (dialed, or announced by `Accepted`).
    known: bool,
    /// `Connected` / `Accepted` was emitted.
    announced: bool,
    /// `Closed` / `ConnectFailed` was emitted.
    reported: bool,
    /// Send a RST with the next `poll` (accepted for a listener that is gone).
    abort: bool,
    /// Counted in its listener's half-open connections.
    half_open: Option<u16>,
}

#[derive(Debug)]
struct Listener {
    half_open: usize,
}

#[derive(Debug)]
struct Datagram {
    port: u16,
    from: SocketAddr,
    /// ECN codepoint it arrived with (of the last fragment when reassembled).
    ecn: u8,
    data: Vec<u8>,
}

/// Errors of the owner-facing calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    AddrInUse,
    TooBig,
    Unreachable,
}

/// A connection-table key: (local port, remote address), packed in 20 bytes whatever the
/// family (an IPv4 address as its IPv4-mapped IPv6 form): the remote address's four words, then
/// both ports. Hashed as two words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Key([u32; 5]);

impl Key {
    fn new(local_port: u16, remote: SocketAddr) -> Key {
        let ip = match remote.ip() {
            IpAddr::V4(a) => [0, 0, 0xffff, u32::from(a)],
            IpAddr::V6(a) => words(IpAddr::V6(a)),
        };
        let ports = (u32::from(local_port) << 16) | u32::from(remote.port());
        Key([ip[0], ip[1], ip[2], ip[3], ports])
    }
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, h: &mut H) {
        let w = &self.0;
        h.write_u64((u64::from(w[3]) << 32 | u64::from(w[4])) ^ u64::from(w[2]));
        h.write_u64(u64::from(w[0]) << 32 | u64::from(w[1]));
    }
}

/// An address as words for the keyed hashes (ISNs, SYN cookies).
fn words(a: IpAddr) -> [u32; 4] {
    match a {
        IpAddr::V4(a) => [u32::from(a), 0, 0, 0],
        IpAddr::V6(a) => {
            let o = u128::from(a);
            [
                (o >> 96) as u32,
                (o >> 64) as u32,
                (o >> 32) as u32,
                o as u32,
            ]
        }
    }
}

/// A received IP packet, either family, as the transport layer sees it.
#[derive(Clone, Copy, Debug)]
struct Pkt<'a> {
    src: IpAddr,
    dst: IpAddr,
    /// Upper-layer protocol.
    proto: u8,
    /// ECN codepoint.
    ecn: u8,
    /// Hop limit / TTL.
    hops: u8,
    /// Sent to a broadcast or multicast address.
    bcast: bool,
    /// The upper-layer data.
    payload: &'a [u8],
    /// The whole packet from its IP header (what an ICMP error quotes).
    raw: &'a [u8],
    /// IPv4: the header length. IPv6: offset of the Next Header field naming `proto`.
    hdr: usize,
    /// The sender's MAC (NDP answers to a solicitation without a link-layer option).
    src_mac: Mac,
    /// The pseudo-header's address sum (TCP / UDP checksums).
    ps: wire::Pseudo,
}

/// What an ICMP error about a received packet says, in both families' terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unreach {
    Port,
    /// Unknown protocol (IPv6: parameter problem "next header", pointing at it).
    Proto,
}

/// How long a SYN cookie stays valid (two 64 s counter periods).
const COOKIE_LIFE: Duration = Duration::from_secs(128);
/// SYN-cookie MSS table (3 bits).
const COOKIE_MSS: [u16; 8] = [536, 1200, 1360, 1400, 1440, 1460, 4312, 8960];
/// ICMP error budget: tokens, refilled one per `ICMP_REFILL`.
const ICMP_BURST: u32 = 50;
const ICMP_REFILL: Duration = Duration::from_millis(10);
const TTL: u8 = 64;
/// Most destinations with a learned path MTU (IPv6 packet-too-big); the oldest goes first.
const PMTU_ENTRIES: usize = 1024;
/// A learned path MTU is forgotten after this (RFC 8201 4: at least 5 minutes, 10 suggested).
const PMTU_LIFE: Duration = Duration::from_secs(600);
/// Bytes of the invoking packet an ICMPv6 error quotes: as much as fits in the minimum MTU.
const ICMP6_QUOTE: usize = wire6::MIN_MTU - IPV6_HDR - ICMP6_HDR;

/// What one IP packet to send looks like (the payload is written by a callback).
#[derive(Clone, Copy, Debug)]
struct IpOut {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    /// Payload bytes.
    len: usize,
    /// Never fragment (TCP: segments are sized to the path MTU instead).
    df: bool,
    /// TOS / traffic class byte.
    tos: u8,
}

impl IpOut {
    fn body(&self) -> Body {
        Body {
            proto: self.proto,
            len: self.len,
            df: self.df,
            tos: self.tos,
        }
    }
}

/// The family-independent part of [`IpOut`] (what the per-family senders take, in registers).
#[derive(Clone, Copy, Debug)]
struct Body {
    proto: u8,
    len: usize,
    df: bool,
    tos: u8,
}

/// Where one of our IPv6 addresses stands (RFC 4862 5.4, 5.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrState {
    /// Duplicate address detection in progress: `probes` solicitations still to send, the
    /// next one (or, with none left, the verdict) at `at`. Not used, packets to it dropped.
    Tentative {
        probes: u8,
        at: Instant,
    },
    Preferred,
    /// Past its preferred lifetime: still ours, no longer picked as a source.
    Deprecated,
    /// Another node has it: never used.
    Duplicate,
}

/// One of our IPv6 addresses.
#[derive(Clone, Copy, Debug)]
struct Addr6 {
    ip: Ipv6Addr,
    state: AddrState,
    /// Formed from a router advertisement's prefix (SLAAC): its lifetimes apply.
    slaac: bool,
    /// `None`: infinite.
    preferred_until: Option<Instant>,
    valid_until: Option<Instant>,
}

impl Addr6 {
    fn usable(&self) -> bool {
        matches!(self.state, AddrState::Preferred | AddrState::Deprecated)
    }
}

/// An on-link prefix (static, or from a router advertisement's L flag).
#[derive(Clone, Copy, Debug)]
struct Prefix6 {
    net: u128,
    mask: u128,
    /// `None`: infinite (the static address's subnet).
    until: Option<Instant>,
}

/// A default router learned from router advertisements.
#[derive(Clone, Copy, Debug)]
struct Router6 {
    ip: Ipv6Addr,
    until: Instant,
}

/// Most addresses formed by SLAAC, on-link prefixes and default routers kept (all three are
/// driven by advertisements anyone on the link can send).
const MAX_SLAAC_ADDRS: usize = 8;
const MAX_PREFIXES: usize = 16;
const MAX_ROUTERS: usize = 4;
/// Neighbor solicitations per duplicate address detection (RFC 4862 `DupAddrDetectTransmits`)
/// and the wait after each (RFC 4861 `RetransTimer`).
const DAD_TRANSMITS: u8 = 1;
const RETRANS_TIMER: Duration = Duration::from_secs(1);
/// Router solicitations at start and their spacing (RFC 4861 10:
/// `MAX_RTR_SOLICITATIONS`, `RTR_SOLICITATION_INTERVAL`), and the random delay before the
/// first message after start (`MAX_RTR_SOLICITATION_DELAY`).
const RTR_SOLICITATIONS: u8 = 3;
const RTR_SOLICITATION_INTERVAL: Duration = Duration::from_secs(4);
const MAX_RTR_SOLICITATION_DELAY: Duration = Duration::from_secs(1);
/// RFC 4862 5.5.3 e): an advertisement may shorten a SLAAC address's remaining valid lifetime
/// to no less than this.
const TWO_HOURS: Duration = Duration::from_secs(7200);

/// IPv6 addressing and neighbour state.
#[derive(Debug)]
struct Net6 {
    /// Link-local address (from the MAC); also `addrs[0]`.
    ll: Ipv6Addr,
    /// Our addresses: the link-local one first, then the static one, then SLAAC ones.
    addrs: Vec<Addr6>,
    /// On-link prefixes (link-local is always on link).
    prefixes: Vec<Prefix6>,
    /// Static default router.
    gateway: Option<Ipv6Addr>,
    /// Default routers from router advertisements (after the static one).
    routers: Vec<Router6>,
    /// IPv6 link MTU (an advertisement's MTU option may lower it below the device's).
    mtu: usize,
    /// Hop limit of our packets (an advertisement may set it).
    hop_limit: u8,
    ndp: NdpCache,
    frag_id: u32,
    /// Path MTUs learned from packet-too-big messages: destination -> (MTU, expiry).
    pmtu: HashMap<Ipv6Addr, (usize, Instant)>,
    /// Ethernet multicast addresses we receive (all-nodes, our solicited-node groups).
    mcast_macs: Vec<Mac>,
    /// When to send an MLDv2 report (at start, after a query, when our groups change).
    mld_at: Option<Instant>,
    /// Stateless autoconfiguration from router advertisements (RFC 4862).
    slaac: bool,
    /// This queue transmits the device's solicitations, probes and reports (queue 0; the others
    /// follow the same timeline and see the answers, which are copied to every queue).
    speaker: bool,
    /// Router solicitations left to send and when the next goes out.
    rs: Option<(u8, Instant)>,
    /// Nonce of our duplicate address detection probes (RFC 7527).
    nonce: [u8; 6],
    /// The link-local address is a duplicate: IPv6 is off (RFC 4862 5.4.5).
    disabled: bool,
    /// The addresses may have changed since `reported` (see `Iface::ipv6_changed`).
    changed: bool,
    /// The usable addresses last reported to the owner.
    reported: Option<Vec<Ipv6Addr>>,
    /// Earliest autoconfiguration deadline (probes, solicitations, lifetimes).
    auto_at: Option<Instant>,
}

impl Net6 {
    #[inline]
    fn ours(&self, a: Ipv6Addr) -> bool {
        self.addrs.iter().any(|x| x.ip == a && x.usable())
    }

    /// One of our addresses, tentative or usable (not a duplicate).
    fn claimed(&self, a: Ipv6Addr) -> Option<&Addr6> {
        self.addrs
            .iter()
            .find(|x| x.ip == a && x.state != AddrState::Duplicate)
    }

    /// A multicast group we listen to (the solicited-node groups of tentative addresses too:
    /// duplicate address detection hears other nodes' probes for them there).
    fn listening(&self, a: Ipv6Addr) -> bool {
        a == wire6::ALL_NODES
            || self
                .addrs
                .iter()
                .any(|x| x.state != AddrState::Duplicate && a == wire6::solicited_node(x.ip))
    }

    fn on_link(&self, dst: Ipv6Addr) -> bool {
        let d = u128::from(dst);
        wire6::is_link_local(dst) || self.prefixes.iter().any(|p| d & p.mask == p.net)
    }

    fn next_hop(&self, dst: Ipv6Addr) -> Option<Ipv6Addr> {
        if self.on_link(dst) || dst.is_multicast() {
            Some(dst)
        } else {
            self.gateway.or_else(|| self.routers.first().map(|r| r.ip))
        }
    }

    /// Source address for a packet to `dst` (RFC 6724, reduced: link-scope destinations get
    /// the link-local address; others the usable global address sharing the longest prefix
    /// with `dst`, a preferred one before a deprecated one, else the link-local address).
    /// Unspecified while no address is usable (duplicate address detection still running).
    fn src_for(&self, dst: Ipv6Addr) -> Ipv6Addr {
        let link_scope =
            wire6::is_link_local(dst) || (dst.is_multicast() && dst.segments()[0] & 0x000f <= 2);
        let ll = self.addrs[0];
        if !link_scope {
            let d = u128::from(dst);
            let best = self.addrs[1..]
                .iter()
                .filter(|a| a.usable())
                .max_by_key(|a| {
                    (
                        a.state == AddrState::Preferred,
                        (u128::from(a.ip) ^ d).leading_zeros(),
                    )
                });
            if let Some(a) = best {
                return a.ip;
            }
        }
        if ll.usable() {
            ll.ip
        } else {
            Ipv6Addr::UNSPECIFIED
        }
    }

    fn path_mtu(&self, dst: Ipv6Addr, now: Instant) -> usize {
        match self.pmtu.get(&dst) {
            Some(&(m, exp)) if now < exp => m.min(self.mtu),
            _ => self.mtu,
        }
    }

    fn learn_pmtu(&mut self, dst: Ipv6Addr, mtu: usize, now: Instant) {
        let link = self.mtu;
        let mtu = mtu.clamp(wire6::MIN_MTU, link);
        if mtu >= link {
            return;
        }
        if self.pmtu.len() >= PMTU_ENTRIES && !self.pmtu.contains_key(&dst) {
            self.pmtu.retain(|_, (_, exp)| *exp > now);
            if self.pmtu.len() >= PMTU_ENTRIES {
                let oldest = self
                    .pmtu
                    .iter()
                    .min_by_key(|(_, (_, e))| *e)
                    .map(|(a, _)| *a);
                if let Some(a) = oldest {
                    self.pmtu.remove(&a);
                }
            }
        }
        let e = self.pmtu.entry(dst).or_insert((mtu, now + PMTU_LIFE));
        if mtu <= e.0 {
            *e = (mtu, now + PMTU_LIFE);
        }
    }

    /// Our usable addresses.
    fn usable(&self) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.addrs.iter().filter(|a| a.usable()).map(|a| a.ip)
    }

    /// Recomputes the multicast MACs we receive after our addresses changed, and schedules an
    /// MLD report when the groups changed.
    fn refresh_groups(&mut self, now: Instant) {
        let mut macs = vec![wire6::multicast_mac(wire6::ALL_NODES)];
        for a in &self.addrs {
            if a.state == AddrState::Duplicate {
                continue;
            }
            let m = wire6::multicast_mac(wire6::solicited_node(a.ip));
            if !macs.contains(&m) {
                macs.push(m);
            }
        }
        if macs != self.mcast_macs {
            self.mcast_macs = macs;
            if self.speaker {
                self.mld_at = Some(now);
            }
        }
    }

    /// Recomputes the earliest autoconfiguration deadline.
    fn rearm(&mut self) {
        let mut at: Option<Instant> = self.rs.map(|(_, t)| t);
        let mut take = |t: Option<Instant>| {
            if let Some(t) = t {
                at = Some(at.map_or(t, |a| a.min(t)));
            }
        };
        for a in &self.addrs {
            if let AddrState::Tentative { at, .. } = a.state {
                take(Some(at));
            }
            if a.slaac {
                if a.state == AddrState::Preferred {
                    take(a.preferred_until);
                }
                take(a.valid_until);
            }
        }
        for p in &self.prefixes {
            take(p.until);
        }
        for r in &self.routers {
            take(Some(r.until));
        }
        self.auto_at = at;
    }
}

/// `seconds` from an advertisement as an expiry (`u32::MAX`: never).
fn lifetime(now: Instant, seconds: u32) -> Option<Instant> {
    (seconds != u32::MAX).then(|| now + Duration::from_secs(u64::from(seconds)))
}

/// `a`'s top `len` bits as (network, mask).
fn prefix_of(a: Ipv6Addr, len: u8) -> (u128, u128) {
    let len = u32::from(len.min(128));
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    };
    (u128::from(a) & mask, mask)
}

/// IP output: addresses, routing, ARP / NDP, fragmentation.
#[derive(Debug)]
struct Net {
    mac: Mac,
    ip: Ipv4Addr,
    mask: u32,
    gateway: Option<Ipv4Addr>,
    mtu: usize,
    ip_id: u16,
    arp: ArpCache,
    v6: Option<Net6>,
    scratch: Vec<u8>,
    icmp_tokens: u32,
    icmp_refill: Instant,
}

impl Net {
    fn on_link(&self, dst: Ipv4Addr) -> bool {
        u32::from(dst) & self.mask == u32::from(self.ip) & self.mask
    }

    fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ip) | !self.mask)
    }

    fn next_hop(&self, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        if self.on_link(dst) || dst.is_broadcast() {
            Some(dst)
        } else {
            self.gateway
        }
    }

    /// `dst` can be routed (a dial's precondition).
    fn routable(&self, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V4(d) => self.next_hop(d).is_some(),
            IpAddr::V6(d) => self
                .v6
                .as_ref()
                .is_some_and(|v| v.next_hop(d).is_some() && !v.src_for(d).is_unspecified()),
        }
    }

    /// Our source address for a packet to `dst`.
    fn src_for(&self, dst: IpAddr) -> IpAddr {
        match (dst, &self.v6) {
            (IpAddr::V6(d), Some(v)) => IpAddr::V6(v.src_for(d)),
            (IpAddr::V6(_), None) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            (IpAddr::V4(_), _) => IpAddr::V4(self.ip),
        }
    }

    fn send_arp(&self, tx: &mut dyn Tx, op: u16, dst_mac: Mac, tha: Mac, tpa: Ipv4Addr) {
        let b = tx.buffer(ETH_HDR + ARP_LEN);
        wire::write_eth(b, dst_mac, self.mac, ETHERTYPE_ARP);
        Arp {
            op,
            sha: self.mac,
            spa: self.ip,
            tha,
            tpa,
        }
        .write(&mut b[ETH_HDR..]);
        tx.commit();
    }

    /// Sends an IP packet whose `o.len`-byte payload `write` fills in (over IPv4 or IPv6, by
    /// the destination). Packets larger than the (path) MTU are fragmented (unless `o.df`, then
    /// dropped). Returns `false` if the packet could not be sent or queued.
    #[inline]
    fn send_ip(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        o: IpOut,
        write: &mut dyn FnMut(&mut [u8]),
    ) -> bool {
        match (o.src, o.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => self.send_ip4(now, tx, src, dst, o.body(), write),
            (IpAddr::V6(src), IpAddr::V6(dst)) => self.send_ip6(now, tx, src, dst, o.body(), write),
            _ => false,
        }
    }

    fn send_ip4(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        o: Body,
        write: &mut dyn FnMut(&mut [u8]),
    ) -> bool {
        let Some(hop) = self.next_hop(dst) else {
            return false;
        };
        let (proto, len, tos) = (o.proto, o.len, o.tos);
        let mac = if dst.is_broadcast() || dst == self.broadcast() {
            Some(BROADCAST)
        } else {
            match self.arp.lookup(hop, now) {
                Lookup::Mac { mac, refresh } => {
                    if refresh {
                        self.send_arp(tx, ARP_REQUEST, mac, [0; 6], hop);
                    }
                    Some(mac)
                }
                Lookup::Pending { request } => {
                    if request {
                        self.send_arp(tx, ARP_REQUEST, BROADCAST, [0; 6], hop);
                    }
                    None
                }
            }
        };
        self.ip_id = self.ip_id.wrapping_add(1);
        let id = self.ip_id;
        if IPV4_HDR + len <= self.mtu {
            let frag = if o.df { IP_DF } else { 0 };
            match mac {
                Some(mac) => {
                    let b = tx.buffer(ETH_HDR + IPV4_HDR + len);
                    wire::write_eth(b, mac, self.mac, ETHERTYPE_IPV4);
                    write(&mut b[ETH_HDR + IPV4_HDR..]);
                    wire::write_ipv4(&mut b[ETH_HDR..], src, dst, proto, id, frag, TTL, tos, len);
                    tx.commit();
                    true
                }
                None => {
                    let mut p = vec![0u8; IPV4_HDR + len];
                    write(&mut p[IPV4_HDR..]);
                    wire::write_ipv4(&mut p, src, dst, proto, id, frag, TTL, tos, len);
                    self.arp.queue_packet(hop, p)
                }
            }
        } else {
            if o.df {
                return false;
            }
            // Fragment: payload into scratch, then 8-byte aligned pieces.
            let mut payload = std::mem::take(&mut self.scratch);
            payload.clear();
            payload.resize(len, 0);
            write(&mut payload);
            let max = (self.mtu - IPV4_HDR) & !7;
            let mut ok = true;
            let mut off = 0;
            while off < len {
                let n = max.min(len - off);
                let more = off + n < len;
                let frag = ((off / 8) as u16) | if more { IP_MF } else { 0 };
                let piece = &payload[off..off + n];
                match mac {
                    Some(mac) => {
                        let b = tx.buffer(ETH_HDR + IPV4_HDR + n);
                        wire::write_eth(b, mac, self.mac, ETHERTYPE_IPV4);
                        b[ETH_HDR + IPV4_HDR..].copy_from_slice(piece);
                        wire::write_ipv4(&mut b[ETH_HDR..], src, dst, proto, id, frag, TTL, tos, n);
                        tx.commit();
                    }
                    None => {
                        let mut p = vec![0u8; IPV4_HDR + n];
                        p[IPV4_HDR..].copy_from_slice(piece);
                        wire::write_ipv4(&mut p, src, dst, proto, id, frag, TTL, tos, n);
                        ok &= self.arp.queue_packet(hop, p);
                    }
                }
                off += n;
            }
            self.scratch = payload;
            ok
        }
    }

    /// Resolves an IPv6 next hop: its MAC, or `None` with the packet to be queued (a neighbor
    /// solicitation went out when needed).
    fn resolve6(&mut self, now: Instant, tx: &mut dyn Tx, hop: Ipv6Addr) -> Option<Mac> {
        if hop.is_multicast() {
            return Some(wire6::multicast_mac(hop));
        }
        let v6 = self.v6.as_mut()?;
        match v6.ndp.lookup(hop, now) {
            Lookup::Mac { mac, refresh } => {
                if refresh {
                    // NUD probe: unicast solicitation (RFC 4861 7.3.3, PROBE).
                    self.send_ns(tx, hop, Some(mac));
                }
                Some(mac)
            }
            Lookup::Pending { request } => {
                if request {
                    self.send_ns(tx, hop, None);
                }
                None
            }
        }
    }

    /// A neighbor solicitation for `target`: to its solicited-node group, or unicast to
    /// `known` (reachability confirmation).
    fn send_ns(&self, tx: &mut dyn Tx, target: Ipv6Addr, known: Option<Mac>) {
        let Some(v6) = &self.v6 else { return };
        let src = v6.src_for(target);
        if src.is_unspecified() {
            return; // no usable address yet (only probes come from `::`)
        }
        let (dst, dmac) = match known {
            Some(m) => (target, m),
            None => {
                let sn = wire6::solicited_node(target);
                (sn, wire6::multicast_mac(sn))
            }
        };
        let b = tx.buffer(ETH_HDR + IPV6_HDR + ND_MSG);
        wire::write_eth(b, dmac, self.mac, ETHERTYPE_IPV6);
        wire6::write_ipv6(&mut b[ETH_HDR..], src, dst, PROTO_ICMPV6, 255, 0, ND_MSG);
        wire6::write_ns(
            &mut b[ETH_HDR + IPV6_HDR..],
            src,
            dst,
            target,
            Some(self.mac),
        );
        tx.commit();
    }

    /// A neighbor advertisement for our `target`, to `dst` at `dmac`.
    fn send_na(&self, tx: &mut dyn Tx, target: Ipv6Addr, dst: Ipv6Addr, dmac: Mac, flags: u8) {
        let b = tx.buffer(ETH_HDR + IPV6_HDR + ND_MSG);
        wire::write_eth(b, dmac, self.mac, ETHERTYPE_IPV6);
        wire6::write_ipv6(&mut b[ETH_HDR..], target, dst, PROTO_ICMPV6, 255, 0, ND_MSG);
        wire6::write_na(
            &mut b[ETH_HDR + IPV6_HDR..],
            target,
            dst,
            flags,
            target,
            self.mac,
        );
        tx.commit();
    }

    /// A duplicate address detection probe for our tentative `target` (RFC 4862 5.4.2).
    fn send_dad_ns(&self, tx: &mut dyn Tx, target: Ipv6Addr, nonce: [u8; 6]) {
        let dst = wire6::solicited_node(target);
        let b = tx.buffer(ETH_HDR + IPV6_HDR + wire6::DAD_NS);
        wire::write_eth(b, wire6::multicast_mac(dst), self.mac, ETHERTYPE_IPV6);
        wire6::write_ipv6(
            &mut b[ETH_HDR..],
            Ipv6Addr::UNSPECIFIED,
            dst,
            PROTO_ICMPV6,
            255,
            0,
            wire6::DAD_NS,
        );
        wire6::write_dad_ns(&mut b[ETH_HDR + IPV6_HDR..], target, nonce);
        tx.commit();
    }

    /// A router solicitation (RFC 4861 6.3.7): from the link-local address with our link-layer
    /// address, or from `::` without it while the link-local address is tentative.
    fn send_rs(&self, tx: &mut dyn Tx) {
        let Some(v6) = &self.v6 else { return };
        let src = if v6.addrs[0].usable() {
            v6.ll
        } else {
            Ipv6Addr::UNSPECIFIED
        };
        let lla = !src.is_unspecified();
        let len = wire6::rs_len(lla);
        let dst = wire6::ALL_ROUTERS;
        let b = tx.buffer(ETH_HDR + IPV6_HDR + len);
        wire::write_eth(b, wire6::multicast_mac(dst), self.mac, ETHERTYPE_IPV6);
        wire6::write_ipv6(&mut b[ETH_HDR..], src, dst, PROTO_ICMPV6, 255, 0, len);
        wire6::write_rs(&mut b[ETH_HDR + IPV6_HDR..], src, lla.then_some(self.mac));
        tx.commit();
    }

    /// An MLDv2 report joining our solicited-node groups (RFC 3810 5.2: from the link-local
    /// address, or the unspecified one while it is tentative (5.2.13), hop limit 1, with a
    /// router alert).
    fn send_mld_report(&self, tx: &mut dyn Tx) {
        let Some(v6) = &self.v6 else { return };
        if v6.disabled {
            return;
        }
        let mut groups = Vec::with_capacity(v6.addrs.len());
        for a in &v6.addrs {
            let g = wire6::solicited_node(a.ip);
            if a.state != AddrState::Duplicate && !groups.contains(&g) {
                groups.push(g);
            }
        }
        let src = if v6.addrs[0].usable() {
            v6.ll
        } else {
            Ipv6Addr::UNSPECIFIED
        };
        let mlen = wire6::mld2_report_len(groups.len());
        let hbh = wire6::HBH_ROUTER_ALERT.len();
        let dst = wire6::ALL_MLDV2_ROUTERS;
        let b = tx.buffer(ETH_HDR + IPV6_HDR + hbh + mlen);
        wire::write_eth(b, wire6::multicast_mac(dst), self.mac, ETHERTYPE_IPV6);
        wire6::write_ipv6(
            &mut b[ETH_HDR..],
            src,
            dst,
            wire6::NH_HOPOPT,
            1,
            0,
            hbh + mlen,
        );
        let at = ETH_HDR + IPV6_HDR;
        b[at..at + hbh].copy_from_slice(&wire6::HBH_ROUTER_ALERT);
        wire6::write_mld2_report(&mut b[at + hbh..], src, &groups);
        tx.commit();
    }

    fn send_ip6(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        o: Body,
        write: &mut dyn FnMut(&mut [u8]),
    ) -> bool {
        let Some(v6) = &self.v6 else { return false };
        let Some(hop) = v6.next_hop(dst) else {
            return false;
        };
        let mtu = v6.path_mtu(dst, now);
        let hops = v6.hop_limit;
        let mac = self.resolve6(now, tx, hop);
        let (proto, len, tos) = (o.proto, o.len, o.tos);
        if IPV6_HDR + len <= mtu {
            match mac {
                Some(mac) => {
                    let b = tx.buffer(ETH_HDR + IPV6_HDR + len);
                    wire::write_eth(b, mac, self.mac, ETHERTYPE_IPV6);
                    write(&mut b[ETH_HDR + IPV6_HDR..]);
                    wire6::write_ipv6(&mut b[ETH_HDR..], src, dst, proto, hops, tos, len);
                    tx.commit();
                    true
                }
                None => {
                    let mut p = vec![0u8; IPV6_HDR + len];
                    write(&mut p[IPV6_HDR..]);
                    wire6::write_ipv6(&mut p, src, dst, proto, hops, tos, len);
                    self.v6.as_mut().is_some_and(|v| v.ndp.queue_packet(hop, p))
                }
            }
        } else {
            // Only the source fragments in IPv6 (RFC 8200 4.5); TCP sizes its segments instead.
            if o.df || len + FRAG_HDR > 65535 {
                return false;
            }
            let Some(v6) = self.v6.as_mut() else {
                return false;
            };
            v6.frag_id = v6.frag_id.wrapping_add(1);
            let id = v6.frag_id;
            let mut payload = std::mem::take(&mut self.scratch);
            payload.clear();
            payload.resize(len, 0);
            write(&mut payload);
            let max = (mtu - IPV6_HDR - FRAG_HDR) & !7;
            let mut ok = true;
            let mut off = 0;
            while off < len {
                let n = max.min(len - off);
                let more = off + n < len;
                let piece = &payload[off..off + n];
                let plen = FRAG_HDR + n;
                let fill = |p: &mut [u8]| {
                    wire6::write_ipv6(p, src, dst, wire6::NH_FRAGMENT, hops, tos, plen);
                    wire6::write_frag(&mut p[IPV6_HDR..], proto, off, more, id);
                    p[IPV6_HDR + FRAG_HDR..].copy_from_slice(piece);
                };
                match mac {
                    Some(mac) => {
                        let b = tx.buffer(ETH_HDR + IPV6_HDR + plen);
                        wire::write_eth(b, mac, self.mac, ETHERTYPE_IPV6);
                        fill(&mut b[ETH_HDR..]);
                        tx.commit();
                    }
                    None => {
                        let mut p = vec![0u8; IPV6_HDR + plen];
                        fill(&mut p);
                        ok &= self.v6.as_mut().is_some_and(|v| v.ndp.queue_packet(hop, p));
                    }
                }
                off += n;
            }
            self.scratch = payload;
            ok
        }
    }

    /// Sends the IP packets that waited for `mac`.
    fn release(&self, tx: &mut dyn Tx, mac: Mac, ethertype: u16, packets: VecDeque<Vec<u8>>) {
        for p in packets {
            let b = tx.buffer(ETH_HDR + p.len());
            wire::write_eth(b, mac, self.mac, ethertype);
            b[ETH_HDR..].copy_from_slice(&p);
            tx.commit();
        }
    }

    fn icmp_allowed(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.icmp_refill);
        let add = (elapsed.as_micros() / ICMP_REFILL.as_micros()) as u32;
        if add > 0 {
            self.icmp_tokens = (self.icmp_tokens + add).min(ICMP_BURST);
            self.icmp_refill = now;
        }
        if self.icmp_tokens == 0 {
            return false;
        }
        self.icmp_tokens -= 1;
        true
    }

    /// ICMP / ICMPv6 error about a received packet, rate limited.
    fn send_unreach(&mut self, now: Instant, tx: &mut dyn Tx, why: Unreach, p: &Pkt<'_>) {
        match p.src {
            IpAddr::V4(_) => {
                let code = match why {
                    Unreach::Port => wire::UNREACH_PORT,
                    Unreach::Proto => wire::UNREACH_PROTO,
                };
                self.send_icmp4_error(now, tx, wire::ICMP_UNREACHABLE, code, p);
            }
            IpAddr::V6(_) => {
                let (kind, code, rest) = match why {
                    Unreach::Port => (wire6::ICMP6_UNREACHABLE, wire6::UNREACH6_PORT, 0),
                    Unreach::Proto => (
                        wire6::ICMP6_PARAM_PROBLEM,
                        wire6::PARAM_NEXT_HEADER,
                        p.hdr as u32,
                    ),
                };
                self.send_icmp6_error(now, tx, kind, code, rest, p.raw, p.bcast);
            }
        }
    }

    /// ICMPv4 error about a received datagram, rate limited.
    fn send_icmp4_error(&mut self, now: Instant, tx: &mut dyn Tx, kind: u8, code: u8, p: &Pkt<'_>) {
        let IpAddr::V4(src) = p.src else { return };
        if !self.icmp_allowed(now) {
            return;
        }
        // RFC 1812 4.3.2.3: quote as much as fits in 576 bytes.
        let hl = p.hdr;
        let quote = (p.raw.len() - hl).min(576 - IPV4_HDR - ICMP_HDR - hl);
        let body = &p.raw[..hl + quote];
        let o = IpOut {
            src: IpAddr::V4(self.ip),
            dst: IpAddr::V4(src),
            proto: PROTO_ICMP,
            len: ICMP_HDR + body.len(),
            df: false,
            tos: 0,
        };
        self.send_ip(now, tx, o, &mut |b| {
            wire::write_icmp(b, kind, code, [0; 4], body);
        });
    }

    /// ICMPv6 error (RFC 4443 2.4): rate limited, never about a packet from an unspecified or
    /// multicast source, nor (except `always`) about one sent to a multicast address.
    #[allow(clippy::too_many_arguments)]
    fn send_icmp6_error(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        kind: u8,
        code: u8,
        rest: u32,
        raw: &[u8],
        to_multicast: bool,
    ) {
        let Some(ip) = Ipv6::parse(raw) else {
            return;
        };
        let always = kind == wire6::ICMP6_PACKET_TOO_BIG
            || (kind == wire6::ICMP6_PARAM_PROBLEM && code == wire6::PARAM_OPTION);
        if ip.src.is_unspecified() || ip.src.is_multicast() || (to_multicast && !always) {
            return;
        }
        let Some(v6) = &self.v6 else { return };
        let src = if v6.ours(ip.dst) {
            ip.dst
        } else {
            v6.src_for(ip.src)
        };
        if !self.icmp_allowed(now) {
            return;
        }
        let body = &raw[..raw.len().min(ICMP6_QUOTE)];
        let (s, d) = (src, ip.src);
        let o = IpOut {
            src: IpAddr::V6(s),
            dst: IpAddr::V6(d),
            proto: PROTO_ICMPV6,
            len: ICMP6_HDR + body.len(),
            df: false,
            tos: 0,
        };
        self.send_ip(now, tx, o, &mut |b| {
            wire6::write_icmp6(b, s, d, kind, code, rest.to_be_bytes(), body);
        });
    }
}

/// `SegOut` over the IP output path.
struct NetOut<'a> {
    net: &'a mut Net,
    tx: &'a mut dyn Tx,
    now: Instant,
}

impl SegOut for NetOut<'_> {
    #[inline]
    fn segment(&mut self, ep: &Endpoints, hdr: &TcpOut, payload: (&[u8], &[u8])) {
        let hl = hdr.header_len();
        let len = hl + payload.0.len() + payload.1.len();
        let tos = if hdr.ect { ECT0 } else { 0 };
        let fill = |b: &mut [u8], ps: wire::Pseudo| {
            b[hl..hl + payload.0.len()].copy_from_slice(payload.0);
            b[hl + payload.0.len()..].copy_from_slice(payload.1);
            hdr.write_with(b, ps);
        };
        match ep {
            // IPv4 first and without the family dispatch of `send_ip`.
            Endpoints::V4(l, r) => {
                let (src, dst) = (*l.ip(), *r.ip());
                let o = Body {
                    proto: PROTO_TCP,
                    len,
                    df: true,
                    tos,
                };
                let ps = wire::Pseudo::v4(src, dst);
                self.net
                    .send_ip4(self.now, self.tx, src, dst, o, &mut |b| fill(b, ps));
            }
            Endpoints::V6(a) => {
                let (src, dst) = (*a.0.ip(), *a.1.ip());
                let o = Body {
                    proto: PROTO_TCP,
                    len,
                    df: true,
                    tos,
                };
                let ps = wire::Pseudo::of(IpAddr::V6(src), IpAddr::V6(dst));
                self.net
                    .send_ip6(self.now, self.tx, src, dst, o, &mut |b| fill(b, ps));
            }
        }
    }
}

/// One userspace TCP/IP stack instance.
#[derive(Debug)]
pub(crate) struct Iface {
    cfg: Config,
    net: Net,
    slots: Vec<Slot>,
    free: Vec<u32>,
    table: HashMap<Key, u32, KeyedHash>,
    listeners: HashMap<u16, Listener>,
    udp_ports: HashSet<u16>,
    udp_q: VecDeque<Datagram>,
    udp_bytes: usize,
    udp_pool: Vec<Vec<u8>>,
    /// Recently sent UDP datagrams `(when, local port, remote)`, to validate a quoted source
    /// before an ICMP error may tear the association down; bounded (oldest evicted).
    udp_sent: VecDeque<(Instant, u16, SocketAddr)>,
    timers: BinaryHeap<Reverse<(Instant, u32, u32)>>,
    dirty: Vec<u32>,
    events: Vec<Event>,
    reasm: Reassembler,
    /// Frames for other queues (multi-queue steering): (queue, frame).
    forward: Vec<(usize, Vec<u8>)>,
    epoch: Instant,
    ts_offset: u32,
    secret: RandomState,
    seed: u64,
    arp_retry: Vec<Ipv4Addr>,
    arp_failed: Vec<Ipv4Addr>,
    nd_retry: Vec<Ipv6Addr>,
    nd_failed: Vec<Ipv6Addr>,
    /// When a SYN cookie was last sent.
    cookie_sent: Option<Instant>,
    /// Our addresses found to be duplicates.
    dad_failed: u32,
}

impl Iface {
    pub(crate) fn new(cfg: Config, now: Instant) -> Iface {
        let seed = cfg
            .seed
            .unwrap_or_else(|| RandomState::new().hash_one(cfg.queue));
        let mask = if cfg.prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(cfg.prefix_len.min(32)))
        };
        let mtu = cfg.mtu.clamp(576, 65535);
        let v6_on = (cfg.ip6.is_some() || cfg.slaac) && mtu >= wire6::MIN_MTU;
        let v6 = v6_on.then(|| {
            let ll = wire6::link_local(cfg.mac);
            // RFC 4862 5.4.2: the first probe after start waits a random time.
            let start = now
                + Duration::from_nanos(
                    seed.rotate_left(17) % MAX_RTR_SOLICITATION_DELAY.as_nanos() as u64,
                );
            let state = if cfg.dad {
                AddrState::Tentative {
                    probes: DAD_TRANSMITS,
                    at: start,
                }
            } else {
                AddrState::Preferred
            };
            let addr = |ip| Addr6 {
                ip,
                state,
                slaac: false,
                preferred_until: None,
                valid_until: None,
            };
            let mut addrs = vec![addr(ll)];
            let mut prefixes = Vec::new();
            if let Some(g) = cfg.ip6.filter(|g| !g.is_unspecified() && *g != ll) {
                addrs.push(addr(g));
                let (net, mask) = prefix_of(g, cfg.prefix_len6);
                prefixes.push(Prefix6 {
                    net,
                    mask,
                    until: None,
                });
            }
            let speaker = cfg.queue == 0;
            let n = seed.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes();
            let mut v = Net6 {
                ll,
                addrs,
                prefixes,
                gateway: cfg.gateway6,
                routers: Vec::new(),
                mtu,
                hop_limit: TTL,
                ndp: NdpCache::default(),
                frag_id: (seed >> 16) as u32,
                pmtu: HashMap::new(),
                mcast_macs: Vec::new(),
                mld_at: None,
                slaac: cfg.slaac,
                speaker,
                rs: cfg.slaac.then_some((RTR_SOLICITATIONS, start)),
                nonce: [n[0], n[1], n[2], n[3], n[4], n[5]],
                disabled: false,
                changed: true,
                reported: None,
                auto_at: None,
            };
            v.refresh_groups(now);
            // One report for the device (queue 0); any queue answers a query.
            v.mld_at = speaker.then_some(now);
            v.rearm();
            v
        });
        let net = Net {
            mac: cfg.mac,
            ip: cfg.ip,
            mask,
            gateway: cfg.gateway,
            mtu,
            ip_id: seed as u16,
            arp: ArpCache::default(),
            v6,
            scratch: Vec::new(),
            icmp_tokens: ICMP_BURST,
            icmp_refill: now,
        };
        Iface {
            net,
            slots: Vec::new(),
            free: Vec::new(),
            table: HashMap::with_hasher(KeyedHash(seed ^ 0x5851_f42d_4c95_7f2d)),
            listeners: HashMap::new(),
            udp_ports: HashSet::new(),
            udp_q: VecDeque::new(),
            udp_bytes: 0,
            udp_pool: Vec::new(),
            udp_sent: VecDeque::new(),
            timers: BinaryHeap::new(),
            dirty: Vec::new(),
            events: Vec::new(),
            reasm: Reassembler::default(),
            forward: Vec::new(),
            epoch: now,
            ts_offset: (seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32 | 1,
            secret: RandomState::new(),
            seed,
            arp_retry: Vec::new(),
            arp_failed: Vec::new(),
            nd_retry: Vec::new(),
            nd_failed: Vec::new(),
            cookie_sent: None,
            dad_failed: 0,
            cfg,
        }
    }

    fn clock(&self, now: Instant) -> Clock {
        let ms = now.saturating_duration_since(self.epoch).as_millis() as u32;
        Clock {
            now,
            ts: ms.wrapping_add(self.ts_offset),
        }
    }

    fn keyed(&self, words: &[u32]) -> u32 {
        let mut h = self.secret.build_hasher();
        self.seed.hash(&mut h);
        words.hash(&mut h);
        h.finish() as u32
    }

    /// RFC 6528 initial sequence number: a keyed hash of the connection plus a 4 µs clock.
    fn isn(&self, local: SocketAddr, remote: SocketAddr, now: Instant) -> u32 {
        let t = (now.saturating_duration_since(self.epoch).as_micros() / 4) as u32;
        let (lp, rp) = (u32::from(local.port()), u32::from(remote.port()));
        let h = match (local.ip(), remote.ip()) {
            // IPv4 hashes the four words it always did.
            (IpAddr::V4(l), IpAddr::V4(r)) => self.keyed(&[u32::from(l), lp, u32::from(r), rp]),
            (l, r) => {
                let (l, r) = (words(l), words(r));
                self.keyed(&[l[0], l[1], l[2], l[3], lp, r[0], r[1], r[2], r[3], rp])
            }
        };
        h.wrapping_add(t)
    }

    /// Frames waiting to be handed to other queues.
    pub(crate) fn take_forward(&mut self) -> Vec<(usize, Vec<u8>)> {
        std::mem::take(&mut self.forward)
    }

    pub(crate) fn take_events(&mut self, out: &mut Vec<Event>) {
        out.append(&mut self.events);
    }

    pub(crate) fn has_events(&self) -> bool {
        !self.events.is_empty() || !self.udp_q.is_empty()
    }

    /// The earliest time `poll` has work (timers, ARP retries, reassembly expiry).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let t = self.timers.peek().map(|Reverse((t, _, _))| *t);
        let (nd, mld, auto) = self.net.v6.as_ref().map_or((None, None, None), |v| {
            (v.ndp.next_deadline(), v.mld_at, v.auto_at)
        });
        [
            t,
            self.net.arp.next_deadline(),
            self.reasm.next_deadline(),
            nd,
            mld,
            auto,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Output is queued (`poll` should run now).
    pub(crate) fn has_dirty(&self) -> bool {
        !self.dirty.is_empty()
    }

    // ---- slots ----------------------------------------------------------------------------

    fn alloc(&mut self, tcb: Tcb) -> u32 {
        let key = Key::new(tcb.local().port(), tcb.remote());
        let idx = match self.free.pop() {
            Some(i) => {
                let s = &mut self.slots[i as usize];
                s.tcb = Some(Box::new(tcb));
                s.dirty = false;
                s.known = false;
                s.announced = false;
                s.reported = false;
                s.abort = false;
                s.half_open = None;
                i
            }
            None => {
                self.slots.push(Slot {
                    ver: 0,
                    tcb: Some(Box::new(tcb)),
                    dirty: false,
                    known: false,
                    announced: false,
                    reported: false,
                    abort: false,
                    half_open: None,
                });
                (self.slots.len() - 1) as u32
            }
        };
        self.table.insert(key, idx);
        idx
    }

    fn handle(&self, idx: u32) -> TcpHandle {
        TcpHandle {
            idx,
            ver: self.slots[idx as usize].ver,
        }
    }

    fn slot(&self, h: TcpHandle) -> Option<&Tcb> {
        let s = self.slots.get(h.idx as usize)?;
        if s.ver != h.ver {
            return None;
        }
        s.tcb.as_deref()
    }

    fn slot_mut(&mut self, h: TcpHandle) -> Option<&mut Tcb> {
        let s = self.slots.get_mut(h.idx as usize)?;
        if s.ver != h.ver {
            return None;
        }
        s.tcb.as_deref_mut()
    }

    fn mark_dirty(&mut self, idx: u32) {
        let s = &mut self.slots[idx as usize];
        if !s.dirty && s.tcb.is_some() {
            s.dirty = true;
            self.dirty.push(idx);
        }
    }

    /// After anything touched connection `idx`: turn its notes into events, keep the
    /// listener's half-open count and the timer heap up to date, free it if it is finished.
    fn settle(&mut self, idx: u32) {
        let h = self.handle(idx);
        let slot = &mut self.slots[idx as usize];
        let Some(tcb) = slot.tcb.as_deref_mut() else {
            return;
        };
        let notes = tcb.take_notes();
        if slot.half_open.is_some() && tcb.state != State::SynReceived {
            if let Some(l) = slot
                .half_open
                .take()
                .and_then(|p| self.listeners.get_mut(&p))
            {
                l.half_open = l.half_open.saturating_sub(1);
            }
        }
        if !notes.is_empty() && !tcb.orphan {
            if notes.has(Notes::ESTABLISHED) {
                if let Some(acc) = tcb.ecn_mode() {
                    super::tcp::ECN_STATS[usize::from(!acc)]
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                match tcb.listener {
                    Some(port) if self.listeners.contains_key(&port) => {
                        slot.known = true;
                        slot.announced = true;
                        self.events.push(Event::Accepted { port, h });
                    }
                    Some(_) => {
                        // The listener is gone: refuse the connection.
                        tcb.orphan = true;
                        slot.abort = true;
                        if !slot.dirty {
                            slot.dirty = true;
                            self.dirty.push(idx);
                        }
                    }
                    None => {
                        slot.announced = true;
                        self.events.push(Event::Connected(h));
                    }
                }
            }
            if slot.known && !tcb.orphan {
                if notes.has(Notes::READABLE) {
                    self.events.push(Event::Readable(h));
                }
                if notes.has(Notes::WRITABLE) {
                    self.events.push(Event::Writable(h));
                }
            }
        }
        let gone = notes.has(Notes::CLOSED) || tcb.is_dead();
        if gone && slot.known && !tcb.orphan && !slot.reported {
            slot.reported = true;
            if slot.announced {
                self.events.push(Event::Closed(h, tcb.error));
            } else {
                self.events.push(Event::ConnectFailed(
                    h,
                    tcb.error.unwrap_or(TcpError::Reset),
                ));
            }
        }
        if tcb.is_dead() {
            let key = Key::new(tcb.local().port(), tcb.remote());
            if let Some(p) = slot.half_open.take() {
                if let Some(l) = self.listeners.get_mut(&p) {
                    l.half_open = l.half_open.saturating_sub(1);
                }
            }
            slot.tcb = None;
            slot.ver = slot.ver.wrapping_add(1);
            slot.dirty = false;
            if self.table.get(&key) == Some(&idx) {
                self.table.remove(&key);
            }
            self.free.push(idx);
            return;
        }
        if let Some(t) = tcb.next_timer() {
            if tcb.scheduled.is_none_or(|s| t < s) {
                tcb.scheduled = Some(t);
                self.timers.push(Reverse((t, idx, slot.ver)));
            }
        }
    }

    // ---- owner calls: TCP -----------------------------------------------------------------

    pub(crate) fn tcp_listen(&mut self, port: u16) {
        self.listeners
            .entry(port)
            .or_insert(Listener { half_open: 0 });
    }

    pub(crate) fn tcp_unlisten(&mut self, port: u16) {
        self.listeners.remove(&port);
    }

    /// Opens a connection from local `port` to `remote` (IPv4 or IPv6); the SYN goes out with
    /// the next `poll`.
    pub(crate) fn tcp_connect(
        &mut self,
        port: u16,
        remote: SocketAddr,
        now: Instant,
    ) -> Result<TcpHandle, CallError> {
        let remote = SocketAddr::new(remote.ip(), remote.port()); // no scope id / flow label
        if !self.net.routable(remote.ip()) {
            return Err(CallError::Unreachable);
        }
        if let Some(&idx) = self.table.get(&Key::new(port, remote)) {
            // TIME-WAIT reuse for a new connection (its ISN is larger: the clock moved on).
            match self.slots[idx as usize].tcb.as_deref() {
                Some(t) if t.state == State::TimeWait => {
                    let s = &mut self.slots[idx as usize];
                    s.tcb = None;
                    s.ver = s.ver.wrapping_add(1);
                    self.table.remove(&Key::new(port, remote));
                    self.free.push(idx);
                }
                _ => return Err(CallError::AddrInUse),
            }
        }
        let local = SocketAddr::new(self.net.src_for(remote.ip()), port);
        let iss = self.isn(local, remote, now);
        let tcb = Tcb::connect(
            self.tcp_params(remote.ip()),
            local,
            remote,
            iss,
            self.clock(now),
        );
        let idx = self.alloc(tcb);
        self.slots[idx as usize].known = true;
        self.mark_dirty(idx);
        Ok(self.handle(idx))
    }

    /// TCP parameters for a connection with `remote`: an IPv6 link MTU lowered by a router
    /// advertisement lowers the MSS (`Tcb::new` takes IPv6's 20 extra header bytes off).
    #[inline]
    fn tcp_params(&self, remote: IpAddr) -> Params {
        let mut p = self.cfg.tcp;
        if let (IpAddr::V6(_), Some(v6)) = (remote, &self.net.v6) {
            p.mss = p.mss.min((v6.mtu - IPV4_HDR - wire::TCP_HDR) as u16);
        }
        p
    }

    /// Whether a connection exists for `(port, remote)` (dial port selection).
    pub(crate) fn tcp_in_use(&self, port: u16, remote: SocketAddr) -> bool {
        let remote = SocketAddr::new(remote.ip(), remote.port());
        self.table
            .get(&Key::new(port, remote))
            .and_then(|&i| self.slots[i as usize].tcb.as_deref())
            .is_some_and(|t| t.state != State::TimeWait)
    }

    pub(crate) fn tcp_peer(&self, h: TcpHandle) -> Option<SocketAddr> {
        self.slot(h).map(|t| t.remote())
    }

    pub(crate) fn tcp_local(&self, h: TcpHandle) -> Option<SocketAddr> {
        self.slot(h).map(|t| t.local())
    }

    /// The stack has an address of `a`'s family.
    pub(crate) fn has_family(&self, a: IpAddr) -> bool {
        a.is_ipv4() || self.net.v6.is_some()
    }

    /// Our address for traffic with `remote`.
    pub(crate) fn local_for(&self, remote: IpAddr) -> IpAddr {
        self.net.src_for(remote)
    }

    /// Queues data; returns the bytes taken (sent with the next `poll`).
    pub(crate) fn tcp_send(&mut self, h: TcpHandle, data: &[u8]) -> usize {
        let Some(t) = self.slot_mut(h) else { return 0 };
        let n = t.send(data);
        if n > 0 {
            self.mark_dirty(h.idx);
        }
        n
    }

    pub(crate) fn tcp_recv(&mut self, h: TcpHandle, out: &mut [u8]) -> usize {
        let Some(t) = self.slot_mut(h) else { return 0 };
        let n = t.recv(out);
        if n > 0 {
            self.mark_dirty(h.idx);
        }
        n
    }

    pub(crate) fn tcp_readable(&self, h: TcpHandle) -> usize {
        self.slot(h).map_or(0, Tcb::readable)
    }

    /// The peer closed its side and everything was read (or the connection is gone).
    pub(crate) fn tcp_eof(&self, h: TcpHandle) -> bool {
        self.slot(h).is_none_or(Tcb::eof)
    }

    #[cfg(test)]
    pub(crate) fn tcp_state(&self, h: TcpHandle) -> Option<State> {
        self.slot(h).map(|t| t.state)
    }

    #[cfg(test)]
    pub(crate) fn tcb(&self, h: TcpHandle) -> Option<&Tcb> {
        self.slot(h)
    }

    /// Orderly close (FIN after queued data); the owner is done with the handle.
    pub(crate) fn tcp_close(&mut self, h: TcpHandle, now: Instant) {
        let clock = self.clock(now);
        let Some(t) = self.slot_mut(h) else { return };
        t.close(true, clock);
        self.mark_dirty(h.idx);
        self.settle(h.idx);
    }

    /// Abort (RST); the owner is done with the handle.
    pub(crate) fn tcp_abort(&mut self, h: TcpHandle, now: Instant, tx: &mut dyn Tx) {
        let s = match self.slots.get_mut(h.idx as usize) {
            Some(s) if s.ver == h.ver && s.tcb.is_some() => s,
            _ => return,
        };
        if let Some(t) = s.tcb.as_deref_mut() {
            let mut out = NetOut {
                net: &mut self.net,
                tx,
                now,
            };
            t.abort(&mut out);
        }
        self.settle(h.idx);
    }

    // ---- owner calls: UDP -----------------------------------------------------------------

    pub(crate) fn udp_bind(&mut self, port: u16) -> bool {
        self.udp_ports.insert(port)
    }

    pub(crate) fn udp_unbind(&mut self, port: u16) {
        self.udp_ports.remove(&port);
        let mut freed = 0;
        self.udp_q.retain(|d| {
            if d.port == port {
                freed += d.data.len();
                false
            } else {
                true
            }
        });
        self.udp_bytes -= freed;
    }

    /// Sends a datagram from local `port` (fragmented if larger than the (path) MTU).
    #[cfg(test)]
    pub(crate) fn udp_send(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        port: u16,
        remote: SocketAddr,
        data: &[u8],
    ) -> Result<(), CallError> {
        self.udp_send_ecn(now, tx, port, remote, data, 0)
    }

    /// Sends a datagram from local `port` (fragmented if larger than the (path) MTU) with ECN
    /// codepoint `ecn` (its low two bits) in the IP header's TOS / traffic class.
    pub(crate) fn udp_send_ecn(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        port: u16,
        remote: SocketAddr,
        data: &[u8],
        ecn: u8,
    ) -> Result<(), CallError> {
        let max = if remote.is_ipv6() {
            65535 - FRAG_HDR - UDP_HDR
        } else {
            65535 - IPV4_HDR - UDP_HDR
        };
        if data.len() > max {
            return Err(CallError::TooBig);
        }
        let dst = remote.ip();
        let src = self.net.src_for(dst);
        let o = IpOut {
            src,
            dst,
            proto: PROTO_UDP,
            len: UDP_HDR + data.len(),
            df: false,
            tos: ecn & ECN_MASK,
        };
        let ok = self.net.send_ip(now, tx, o, &mut |b| {
            b[UDP_HDR..].copy_from_slice(data);
            wire::write_udp(b, src, dst, port, remote.port(), data.len());
        });
        if ok {
            self.remember_udp_sent(now, port, remote);
            Ok(())
        } else {
            Err(CallError::Unreachable)
        }
    }

    /// Records a sent UDP datagram for ICMP error validation, dropping entries older than
    /// [`UDP_SENT_LIFETIME`] and keeping the list bounded.
    fn remember_udp_sent(&mut self, now: Instant, port: u16, remote: SocketAddr) {
        while self
            .udp_sent
            .front()
            .is_some_and(|(at, _, _)| now.saturating_duration_since(*at) > UDP_SENT_LIFETIME)
        {
            self.udp_sent.pop_front();
        }
        if let Some((at, p, r)) = self.udp_sent.back_mut() {
            if *p == port && *r == remote {
                *at = now;
                return;
            }
        }
        if self.udp_sent.len() >= UDP_SENT_MAX {
            self.udp_sent.pop_front();
        }
        self.udp_sent.push_back((now, port, remote));
    }

    /// Whether a datagram from `port` to `remote` was sent recently enough that a quoted
    /// ICMP error for it may be genuine.
    fn udp_sent_recently(&self, now: Instant, port: u16, remote: SocketAddr) -> bool {
        self.udp_sent.iter().any(|&(at, p, r)| {
            p == port && r == remote && now.saturating_duration_since(at) <= UDP_SENT_LIFETIME
        })
    }

    /// The next received datagram: (local port, sender, length copied into `out`).
    #[cfg(test)]
    pub(crate) fn udp_recv(&mut self, out: &mut [u8]) -> Option<(u16, SocketAddr, usize)> {
        self.udp_recv_ecn(out).map(|(p, f, n, _)| (p, f, n))
    }

    /// The next received datagram: (local port, sender, length copied into `out`, ECN
    /// codepoint).
    pub(crate) fn udp_recv_ecn(&mut self, out: &mut [u8]) -> Option<(u16, SocketAddr, usize, u8)> {
        let d = self.udp_q.pop_front()?;
        self.udp_bytes -= d.data.len();
        let n = d.data.len().min(out.len());
        out[..n].copy_from_slice(&d.data[..n]);
        if self.udp_pool.len() < 256 {
            self.udp_pool.push(d.data);
        }
        Some((d.port, d.from, n, d.ecn))
    }

    // ---- receive path ---------------------------------------------------------------------

    /// The queue a dialed connection's port belongs to (multi-queue: dial ports are spread
    /// over the queues by `port % queues`, and frames the NIC's RSS put on the wrong queue are
    /// handed to the right one). `None`: this queue.
    fn dial_port_owner(&self, proto: u8, port: u16) -> Option<usize> {
        if self.cfg.queues <= 1 || port < self.cfg.dial_first {
            return None;
        }
        let bound = match proto {
            PROTO_TCP => self.listeners.contains_key(&port),
            _ => self.udp_ports.contains(&port),
        };
        if bound {
            return None;
        }
        let q = usize::from(port) % self.cfg.queues;
        (q != self.cfg.queue).then_some(q)
    }

    /// Processes one received Ethernet frame.
    pub(crate) fn receive(&mut self, now: Instant, frame: &[u8], tx: &mut dyn Tx) {
        let Some(eth) = Eth::parse(frame) else { return };
        if eth.dst != self.cfg.mac
            && eth.dst != BROADCAST
            && !self
                .net
                .v6
                .as_ref()
                .is_some_and(|v| v.mcast_macs.contains(&eth.dst))
        {
            return;
        }
        match eth.ethertype {
            ETHERTYPE_ARP => self.on_arp(now, eth.payload, tx),
            ETHERTYPE_IPV4 => self.on_ipv4(now, frame, eth.payload, tx),
            ETHERTYPE_IPV6 if self.net.v6.is_some() => {
                self.on_ipv6(now, frame, eth.src, eth.payload, tx);
            }
            _ => {}
        }
    }

    fn on_arp(&mut self, now: Instant, b: &[u8], tx: &mut dyn Tx) {
        let Some(a) = Arp::parse(b) else { return };
        if a.spa == self.cfg.ip {
            return; // our own (fanned out) or a conflicting announcement
        }
        let for_us = a.tpa == self.cfg.ip;
        // RFC 826: update an existing entry; create one when the packet is aimed at us.
        if let Some(q) = self.net.arp.learn(a.spa, a.sha, now, for_us) {
            self.net.release(tx, a.sha, ETHERTYPE_IPV4, q);
        }
        if for_us && a.op == ARP_REQUEST {
            self.net.send_arp(tx, ARP_REPLY, a.sha, a.sha, a.spa);
        }
    }

    fn on_ipv4(&mut self, now: Instant, frame: &[u8], b: &[u8], tx: &mut dyn Tx) {
        let verify = self.cfg.verify_checksums;
        let Some(ip) = Ipv4::parse(b, verify) else {
            return;
        };
        let bcast = ip.dst.is_broadcast() || ip.dst == self.net.broadcast();
        if ip.dst != self.cfg.ip && !bcast {
            return;
        }
        let src_mac = wire::mac_at(frame, 6);
        if ip.is_fragment() {
            let Some(d) = self.reasm.add(
                IpAddr::V4(ip.src),
                IpAddr::V4(ip.dst),
                ip.proto,
                u32::from(ip.id),
                ip.frag_offset(),
                ip.more_fragments(),
                ip.payload,
                now,
            ) else {
                return;
            };
            // Rebuild a whole packet so the rest of the path (and steering) sees one.
            let mut pkt = vec![0u8; IPV4_HDR + d.payload.len()];
            pkt[IPV4_HDR..].copy_from_slice(&d.payload);
            if pkt.len() > 65535 {
                return;
            }
            wire::write_ipv4(
                &mut pkt,
                ip.src,
                ip.dst,
                d.proto,
                ip.id,
                0,
                ip.ttl,
                ip.tos,
                d.payload.len(),
            );
            if let Some(q) = self.dial_owner(d.proto, &d.payload) {
                let mut f = Vec::with_capacity(ETH_HDR + pkt.len());
                f.extend_from_slice(&frame[..ETH_HDR]);
                f.extend_from_slice(&pkt);
                self.forward.push((q, f));
                return;
            }
            let Some(whole) = Ipv4::parse(&pkt, false) else {
                return;
            };
            self.on_packet(now, &Self::pkt4(&whole, &pkt, bcast, src_mac), false, tx);
            return;
        }
        if let Some(q) = self.dial_owner(ip.proto, ip.payload) {
            self.forward.push((q, frame.to_vec()));
            return;
        }
        let raw = &b[..ip.hdr_len + ip.payload.len()];
        let p = Self::pkt4(&ip, raw, bcast, src_mac);
        if ip.proto == PROTO_TCP && !bcast {
            // The common case, without the protocol dispatch.
            return self.on_tcp(now, &p, verify, tx);
        }
        self.on_packet(now, &p, verify, tx);
    }

    fn pkt4<'a>(ip: &Ipv4<'a>, raw: &'a [u8], bcast: bool, src_mac: Mac) -> Pkt<'a> {
        Pkt {
            src: IpAddr::V4(ip.src),
            dst: IpAddr::V4(ip.dst),
            proto: ip.proto,
            ecn: ip.tos & ECN_MASK,
            hops: ip.ttl,
            bcast,
            payload: ip.payload,
            raw,
            hdr: ip.hdr_len,
            src_mac,
            ps: wire::Pseudo::v4(ip.src, ip.dst),
        }
    }

    fn on_ipv6(&mut self, now: Instant, frame: &[u8], src_mac: Mac, b: &[u8], tx: &mut dyn Tx) {
        let Some(ip) = Ipv6::parse(b) else { return };
        let Some(v6) = &self.net.v6 else { return };
        if v6.disabled {
            return;
        }
        let mcast = ip.dst.is_multicast();
        if !(v6.ours(ip.dst) || (mcast && v6.listening(ip.dst))) || ip.src.is_multicast() {
            return;
        }
        let raw = &b[..IPV6_HDR + ip.payload.len()];
        let up = match wire6::walk(ip.next, ip.payload, IPV6_HDR, true) {
            Ok(up) => up,
            Err(ExtError::Drop) => return,
            Err(ExtError::Problem {
                code,
                pointer,
                always,
            }) => {
                if !mcast || always {
                    self.net.send_icmp6_error(
                        now,
                        tx,
                        wire6::ICMP6_PARAM_PROBLEM,
                        code,
                        pointer as u32,
                        raw,
                        mcast,
                    );
                }
                return;
            }
        };
        let verify = self.cfg.verify_checksums;
        let Some(f) = up.frag else {
            let p = Self::pkt6(
                &ip,
                up.proto,
                &ip.payload[up.offset..],
                raw,
                up.nh_field,
                src_mac,
            );
            if let Some(q) = self.dial_owner(p.proto, p.payload) {
                self.forward.push((q, frame.to_vec()));
                return;
            }
            return self.on_packet(now, &p, verify, tx);
        };
        let data = &ip.payload[f.data..];
        if f.offset == 0 && !f.more {
            // An atomic fragment (RFC 6946): processed as is, never reassembled.
            let base = IPV6_HDR + f.data;
            match wire6::walk(f.next, data, base, false) {
                Ok(u) if u.frag.is_none() => {
                    let p = Self::pkt6(&ip, u.proto, &data[u.offset..], raw, u.nh_field, src_mac);
                    self.on_packet(now, &p, verify, tx);
                }
                _ => {}
            }
            return;
        }
        let Some(d) = self.reasm.add(
            IpAddr::V6(ip.src),
            IpAddr::V6(ip.dst),
            f.next,
            f.id,
            f.offset,
            f.more,
            data,
            now,
        ) else {
            return;
        };
        // The rest of the chain follows the fragment header in the reassembled part.
        let Ok(u) = wire6::walk(d.proto, &d.payload, IPV6_HDR, false) else {
            return;
        };
        if u.frag.is_some() {
            return; // a fragment inside a fragment
        }
        let upper = &d.payload[u.offset..];
        // Rebuild a whole packet without extension headers so the rest of the path (and
        // steering) sees one.
        let mut pkt = vec![0u8; IPV6_HDR + upper.len()];
        if upper.len() > 65535 {
            return;
        }
        wire6::write_ipv6(
            &mut pkt,
            ip.src,
            ip.dst,
            u.proto,
            ip.hop_limit,
            ip.tclass,
            upper.len(),
        );
        pkt[IPV6_HDR..].copy_from_slice(upper);
        if let Some(q) = self.dial_owner(u.proto, upper) {
            let mut fr = Vec::with_capacity(ETH_HDR + pkt.len());
            fr.extend_from_slice(&frame[..ETH_HDR]);
            fr.extend_from_slice(&pkt);
            self.forward.push((q, fr));
            return;
        }
        let Some(whole) = Ipv6::parse(&pkt) else {
            return;
        };
        let p = Self::pkt6(&whole, u.proto, whole.payload, &pkt, 6, src_mac);
        self.on_packet(now, &p, verify, tx);
    }

    fn pkt6<'a>(
        ip: &Ipv6<'a>,
        proto: u8,
        payload: &'a [u8],
        raw: &'a [u8],
        nh_field: usize,
        src_mac: Mac,
    ) -> Pkt<'a> {
        Pkt {
            src: IpAddr::V6(ip.src),
            dst: IpAddr::V6(ip.dst),
            proto,
            ecn: ip.tclass & ECN_MASK,
            hops: ip.hop_limit,
            bcast: ip.dst.is_multicast(),
            payload,
            raw,
            hdr: nh_field,
            src_mac,
            ps: wire::Pseudo::of(IpAddr::V6(ip.src), IpAddr::V6(ip.dst)),
        }
    }

    /// The queue owning the dialed connection a packet (`proto`, `payload`) is for, when that
    /// is another queue: see [`dial_port_owner`](Self::dial_port_owner).
    fn dial_owner(&self, proto: u8, payload: &[u8]) -> Option<usize> {
        if self.cfg.queues <= 1 {
            return None;
        }
        let (proto, port) = Self::local_port(proto, payload)?;
        self.dial_port_owner(proto, port)
    }

    /// The transport protocol and local port a packet is for: a TCP or UDP destination port,
    /// or, for an ICMP / ICMPv6 error, the source port of the segment or datagram of ours it
    /// quotes (RSS hashes an ICMP error by its addresses only, so it can land on any queue,
    /// while the connection it reports on lives on one).
    fn local_port(proto: u8, payload: &[u8]) -> Option<(u8, u16)> {
        let port = |b: &[u8], at: usize| Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]));
        match proto {
            PROTO_TCP | PROTO_UDP => Some((proto, port(payload, 2)?)),
            PROTO_ICMP if payload.first() == Some(&wire::ICMP_UNREACHABLE) => {
                let q = payload.get(ICMP_HDR..)?;
                let (version, inner) = (q.first()? >> 4, *q.get(9)?);
                if version != 4 || !matches!(inner, PROTO_TCP | PROTO_UDP) {
                    return None;
                }
                Some((inner, port(q, usize::from(q[0] & 0x0f) * 4)?))
            }
            PROTO_ICMPV6
                if matches!(
                    payload.first(),
                    Some(&(wire6::ICMP6_UNREACHABLE | wire6::ICMP6_PACKET_TOO_BIG))
                ) =>
            {
                // Only a transport header right after the quoted IPv6 header (what this stack
                // sends; a quoted fragment header is left to the queue it landed on).
                let q = payload.get(ICMP6_HDR..)?;
                let (version, inner) = (q.first()? >> 4, *q.get(6)?);
                if version != 6 || !matches!(inner, PROTO_TCP | PROTO_UDP) {
                    return None;
                }
                Some((inner, port(q, IPV6_HDR)?))
            }
            _ => None,
        }
    }

    fn on_packet(&mut self, now: Instant, p: &Pkt<'_>, verify: bool, tx: &mut dyn Tx) {
        match p.proto {
            PROTO_ICMP if p.src.is_ipv4() && !p.bcast => self.on_icmp(now, p, verify, tx),
            PROTO_ICMPV6 if p.src.is_ipv6() => self.on_icmp6(now, p, verify, tx),
            PROTO_UDP => self.on_udp(now, p, verify, tx),
            PROTO_TCP if !p.bcast => self.on_tcp(now, p, verify, tx),
            PROTO_ICMP | PROTO_ICMPV6 | PROTO_TCP => {}
            _ if !p.bcast => self.net.send_unreach(now, tx, Unreach::Proto, p),
            _ => {}
        }
    }

    /// An ICMP / ICMPv6 error quoting one of our datagrams or segments, received from `from`.
    fn on_icmp_error(
        &mut self,
        now: Instant,
        from: IpAddr,
        q: wire::Quoted,
        err: IcmpError,
        udp_hard: bool,
    ) -> bool {
        // For UDP, an error from anywhere but the quoted destination is dropped: unlike
        // TCP's, a UDP quoted header has no sequence number, so an off-path sender could
        // otherwise name any recent flow and tear it down with a forged unreachable. TCP also
        // accepts router ICMP errors (a packet-too-big for its in-flight sequence) on its own.
        if q.proto == PROTO_UDP && from != q.dst {
            return false;
        }
        if q.src != self.net.src_for(q.dst) && !self.is_ours(q.src) {
            return false;
        }
        let remote = SocketAddr::new(q.dst, q.dst_port);
        match q.proto {
            PROTO_UDP => {
                if udp_hard
                    && self.udp_ports.contains(&q.src_port)
                    && self.udp_sent_recently(now, q.src_port, remote)
                {
                    self.events.push(Event::UdpUnreachable {
                        port: q.src_port,
                        remote: Box::new(remote),
                    });
                    return true;
                }
                false
            }
            PROTO_TCP => {
                let Some(&idx) = self.table.get(&Key::new(q.src_port, remote)) else {
                    return false;
                };
                let accepted = self.slots[idx as usize]
                    .tcb
                    .as_deref_mut()
                    .is_some_and(|t| t.on_icmp_error(err, q.seq));
                if accepted {
                    self.mark_dirty(idx);
                    self.settle(idx);
                }
                accepted
            }
            _ => false,
        }
    }

    fn is_ours(&self, a: IpAddr) -> bool {
        match a {
            IpAddr::V4(a) => a == self.cfg.ip,
            IpAddr::V6(a) => self.net.v6.as_ref().is_some_and(|v| v.ours(a)),
        }
    }

    fn on_icmp(&mut self, now: Instant, p: &Pkt<'_>, verify: bool, tx: &mut dyn Tx) {
        let Some(m) = Icmp::parse(p.payload, verify) else {
            return;
        };
        match m.kind {
            wire::ICMP_ECHO_REQUEST if m.code == 0 => {
                let (rest, body) = (m.rest, m.body);
                let o = IpOut {
                    src: p.dst,
                    dst: p.src,
                    proto: PROTO_ICMP,
                    len: ICMP_HDR + body.len(),
                    df: false,
                    tos: 0,
                };
                self.net.send_ip(now, tx, o, &mut |b| {
                    wire::write_icmp(b, wire::ICMP_ECHO_REPLY, 0, rest, body);
                });
            }
            wire::ICMP_UNREACHABLE => {
                let Some(q) = m.quoted() else { return };
                let err = if m.code == wire::UNREACH_FRAG_NEEDED {
                    IcmpError::TooBig(u32::from(u16::from_be_bytes([m.rest[2], m.rest[3]])))
                } else {
                    IcmpError::Unreachable
                };
                let hard = matches!(
                    m.code,
                    wire::UNREACH_NET
                        | wire::UNREACH_HOST
                        | wire::UNREACH_PROTO
                        | wire::UNREACH_PORT
                );
                self.on_icmp_error(now, p.src, q, err, hard);
            }
            _ => {}
        }
    }

    fn on_icmp6(&mut self, now: Instant, p: &Pkt<'_>, verify: bool, tx: &mut dyn Tx) {
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (p.src, p.dst) else {
            return;
        };
        // ICMPv6 checksums are always verified: unlike TCP / UDP, the kernel next to an
        // AF_PACKET socket fills them in before the frame reaches us.
        let _ = verify;
        let Some(m) = Icmp6::parse(p.payload, src, dst, true) else {
            return;
        };
        match m.kind {
            wire6::ICMP6_ECHO_REQUEST if m.code == 0 => {
                if p.bcast && !self.net.icmp_allowed(now) {
                    return;
                }
                let Some(v6) = &self.net.v6 else { return };
                let from = if p.bcast { v6.src_for(src) } else { dst };
                let (rest, body) = (m.rest, m.body);
                let o = IpOut {
                    src: IpAddr::V6(from),
                    dst: IpAddr::V6(src),
                    proto: PROTO_ICMPV6,
                    len: ICMP6_HDR + body.len(),
                    df: false,
                    tos: 0,
                };
                self.net.send_ip(now, tx, o, &mut |b| {
                    wire6::write_icmp6(b, from, src, wire6::ICMP6_ECHO_REPLY, 0, rest, body);
                });
            }
            wire6::ND_NEIGHBOR_SOLICIT => self.on_ns(now, p, src, dst, &m, tx),
            wire6::ND_ROUTER_ADVERT => self.on_ra(now, src, p.hops, &m, tx),
            wire6::ND_NEIGHBOR_ADVERT => {
                let Some(nd) = Nd::parse(&m, src, dst, p.hops) else {
                    return;
                };
                let Some(v6) = self.net.v6.as_mut() else {
                    return;
                };
                if let Some(a) = v6.claimed(nd.target) {
                    // An advertisement for a tentative address of ours: a duplicate (RFC 4862
                    // 5.4.4). For an address in use, someone else claims it: we keep it.
                    if matches!(a.state, AddrState::Tentative { .. }) {
                        self.duplicate(now, nd.target);
                    }
                    return;
                }
                // RFC 4861 7.2.5: only updates an entry that exists (pending or resolved).
                if let Some(mac) = nd.lla {
                    if let Some(q) = v6.ndp.learn(nd.target, mac, now, false) {
                        self.net.release(tx, mac, ETHERTYPE_IPV6, q);
                    }
                }
            }
            wire6::ICMP6_PACKET_TOO_BIG => {
                let mtu = u32::from_be_bytes(m.rest);
                let Some(q) = m.quoted() else { return };
                let mtu = mtu.max(wire6::MIN_MTU as u32);
                if self.on_icmp_error(now, IpAddr::V6(src), q, IcmpError::TooBig(mtu), false) {
                    if let (Some(v6), IpAddr::V6(d)) = (self.net.v6.as_mut(), q.dst) {
                        v6.learn_pmtu(d, mtu as usize, now);
                    }
                }
            }
            wire6::ICMP6_UNREACHABLE => {
                let Some(q) = m.quoted() else { return };
                let hard = matches!(
                    m.code,
                    wire6::UNREACH6_NO_ROUTE
                        | wire6::UNREACH6_ADMIN
                        | wire6::UNREACH6_ADDR
                        | wire6::UNREACH6_PORT
                );
                self.on_icmp_error(now, IpAddr::V6(src), q, IcmpError::Unreachable, hard);
            }
            wire6::ICMP6_PARAM_PROBLEM if m.code == wire6::PARAM_NEXT_HEADER => {
                // The peer does not know the protocol: like IPv4's protocol unreachable.
                let Some(q) = m.quoted() else { return };
                self.on_icmp_error(now, IpAddr::V6(src), q, IcmpError::Unreachable, true);
            }
            wire6::MLD_QUERY => {
                // Answer queries for all groups or ours (RFC 3810 6.2; no random delay: one
                // host, few groups).
                if let Some(v6) = self.net.v6.as_mut() {
                    v6.mld_at = Some(now);
                }
            }
            _ => {}
        }
    }

    /// Neighbor solicitation (RFC 4861 7.2.3): learn the sender, advertise our address.
    fn on_ns(
        &mut self,
        now: Instant,
        p: &Pkt<'_>,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        m: &Icmp6<'_>,
        tx: &mut dyn Tx,
    ) {
        let Some(nd) = Nd::parse(m, src, dst, p.hops) else {
            return;
        };
        let Some(v6) = self.net.v6.as_mut() else {
            return;
        };
        match v6.claimed(nd.target).map(|a| a.state) {
            None => return,
            Some(AddrState::Tentative { .. }) => {
                // RFC 4862 5.4.3: another node's probe for our tentative address (not our own
                // looped back, RFC 7527) makes it a duplicate; address resolution of it from a
                // unicast source is ignored.
                if src.is_unspecified() && nd.nonce != Some(v6.nonce) {
                    self.duplicate(now, nd.target);
                }
                return;
            }
            Some(_) => {}
        }
        if src.is_unspecified() {
            // Another node's duplicate address detection for our address: defend it with an
            // advertisement to all nodes (RFC 4862 5.4.3).
            let dmac = wire6::multicast_mac(wire6::ALL_NODES);
            self.net
                .send_na(tx, nd.target, wire6::ALL_NODES, dmac, wire6::NA_OVERRIDE);
            return;
        }
        if let Some(mac) = nd.lla {
            if let Some(q) = v6.ndp.learn(src, mac, now, true) {
                self.net.release(tx, mac, ETHERTYPE_IPV6, q);
            }
        }
        // Unicast reply to the sender (its link-layer option, or the frame's source for a
        // reachability probe without one).
        let dmac = nd.lla.unwrap_or(p.src_mac);
        self.net.send_na(
            tx,
            nd.target,
            src,
            dmac,
            wire6::NA_SOLICITED | wire6::NA_OVERRIDE,
        );
    }

    fn on_udp(&mut self, now: Instant, p: &Pkt<'_>, verify: bool, tx: &mut dyn Tx) {
        let Some(u) = Udp::parse_with(p.payload, p.ps, p.src.is_ipv6(), verify) else {
            return;
        };
        if !self.udp_ports.contains(&u.dst_port) {
            if !p.bcast {
                self.net.send_unreach(now, tx, Unreach::Port, p);
            }
            return;
        }
        let budget = self
            .cfg
            .udp_queue
            .saturating_mul(self.udp_ports.len().max(1));
        if self.udp_bytes + u.payload.len() > budget {
            return; // queue full: dropped, like a full socket buffer
        }
        let mut data = self.udp_pool.pop().unwrap_or_default();
        data.clear();
        data.extend_from_slice(u.payload);
        self.udp_bytes += data.len();
        self.udp_q.push_back(Datagram {
            port: u.dst_port,
            from: SocketAddr::new(p.src, u.src_port),
            ecn: p.ecn,
            data,
        });
    }

    fn send_rst_for(&mut self, now: Instant, tx: &mut dyn Tx, p: &Pkt<'_>, seg: &Tcp<'_>) {
        if seg.flags & RST != 0 {
            return;
        }
        let hdr = if seg.flags & ACK != 0 {
            TcpOut {
                src_port: seg.dst_port,
                dst_port: seg.src_port,
                seq: seg.ack,
                flags: RST,
                ..TcpOut::default()
            }
        } else {
            TcpOut {
                src_port: seg.dst_port,
                dst_port: seg.src_port,
                seq: 0,
                ack: seg.seq.wrapping_add(seg.seg_len()),
                flags: RST | ACK,
                ..TcpOut::default()
            }
        };
        let mut out = NetOut {
            net: &mut self.net,
            tx,
            now,
        };
        let ep = Endpoints::new(
            SocketAddr::new(p.dst, seg.dst_port),
            SocketAddr::new(p.src, seg.src_port),
        );
        out.segment(&ep, &hdr, (&[], &[]));
    }

    fn on_tcp(&mut self, now: Instant, p: &Pkt<'_>, verify: bool, tx: &mut dyn Tx) {
        let Some(mut seg) = Tcp::parse_with(p.payload, p.ps, verify) else {
            return;
        };
        seg.ecn = p.ecn;

        let remote = SocketAddr::new(p.src, seg.src_port);
        let key = Key::new(seg.dst_port, remote);
        let clock = self.clock(now);
        if let Some(&idx) = self.table.get(&key) {
            let slot = &mut self.slots[idx as usize];
            let tw_reopen = slot.tcb.as_deref().is_some_and(|t| {
                t.state == State::TimeWait
                    && seg.flags & (SYN | ACK | RST) == SYN
                    && self.listeners.contains_key(&seg.dst_port)
            });
            if tw_reopen {
                // RFC 6191 / RFC 1122 4.2.2.13: a new SYN for a TIME-WAIT connection reopens it.
                slot.tcb = None;
                slot.ver = slot.ver.wrapping_add(1);
                slot.dirty = false;
                self.table.remove(&key);
                self.free.push(idx);
            } else {
                if let Some(t) = slot.tcb.as_deref_mut() {
                    let mut out = NetOut {
                        net: &mut self.net,
                        tx,
                        now,
                    };
                    t.on_segment(&seg, clock, &mut out);
                }
                self.mark_dirty(idx);
                self.settle(idx);
                return;
            }
        }
        let Some(listener) = self.listeners.get(&seg.dst_port) else {
            self.send_rst_for(now, tx, p, &seg);
            return;
        };
        let local = SocketAddr::new(p.dst, seg.dst_port);
        if seg.flags & RST != 0 {
            return;
        }
        if seg.flags & ACK != 0 {
            // An ACK for no connection: a SYN-cookie handshake completing, or stale.
            if self.cfg.syn_cookies && seg.flags & SYN == 0 {
                if let Some(opts) = self.check_cookie(local, remote, &seg, clock) {
                    let iss = seg.ack.wrapping_sub(1);
                    let irs = seg.seq.wrapping_sub(1);
                    let mut tcb = Tcb::from_cookie(
                        self.tcp_params(p.src),
                        local,
                        remote,
                        iss,
                        irs,
                        opts,
                        &seg,
                        clock,
                    );
                    tcb.listener = Some(seg.dst_port);
                    let idx = self.alloc(tcb);
                    if !seg.payload.is_empty() || seg.flags & wire::FIN != 0 {
                        if let Some(t) = self.slots[idx as usize].tcb.as_deref_mut() {
                            let mut out = NetOut {
                                net: &mut self.net,
                                tx,
                                now,
                            };
                            t.on_segment(&seg, clock, &mut out);
                        }
                    }
                    self.mark_dirty(idx);
                    self.settle(idx);
                    return;
                }
            }
            // A data segment that fails the cookie check while cookies are in use is most likely
            // a later segment of a cookie handshake whose ACK (and first data) was lost: drop it
            // (the peer retransmits the earlier one, which validates) rather than reset.
            let cookies_recent = self
                .cookie_sent
                .is_some_and(|t| now.saturating_duration_since(t) < COOKIE_LIFE);
            if !(cookies_recent && !seg.payload.is_empty()) {
                self.send_rst_for(now, tx, p, &seg);
            }
            return;
        }
        if seg.flags & SYN == 0 {
            return;
        }
        if listener.half_open >= self.cfg.backlog {
            if self.cfg.syn_cookies {
                self.send_cookie(now, tx, local, remote, &seg, clock);
            }
            return;
        }
        let iss = self.isn(local, remote, now);
        let mut tcb = Tcb::accept(self.tcp_params(p.src), local, remote, iss, &seg, clock);
        tcb.listener = Some(seg.dst_port);
        let idx = self.alloc(tcb);
        self.slots[idx as usize].half_open = Some(seg.dst_port);
        if let Some(l) = self.listeners.get_mut(&seg.dst_port) {
            l.half_open += 1;
        }
        self.mark_dirty(idx);
        self.settle(idx);
    }

    // ---- SYN cookies ----------------------------------------------------------------------

    fn cookie_hash(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        client_isn: u32,
        count: u32,
        mss_idx: u32,
    ) -> u32 {
        let (lp, rp) = (u32::from(local.port()), u32::from(remote.port()));
        let h = match (local.ip(), remote.ip()) {
            (IpAddr::V4(l), IpAddr::V4(r)) => self.keyed(&[
                u32::from(l),
                lp,
                u32::from(r),
                rp,
                client_isn,
                count,
                mss_idx,
                0x0c00_c1e5,
            ]),
            (l, r) => {
                let (l, r) = (words(l), words(r));
                self.keyed(&[
                    l[0],
                    l[1],
                    l[2],
                    l[3],
                    lp,
                    r[0],
                    r[1],
                    r[2],
                    r[3],
                    rp,
                    client_isn,
                    count,
                    mss_idx,
                    0x0c00_c1e5,
                ])
            }
        };
        h & 0x00ff_ffff
    }

    fn cookie_count(&self, now: Instant) -> u32 {
        ((now.saturating_duration_since(self.epoch).as_secs() / 64) & 31) as u32
    }

    /// A stateless SYN-ACK whose ISN encodes the handshake (RFC 4987 3.6): 5 bits of time,
    /// 3 bits of MSS, 24 bits of keyed hash; window scale and SACK ride in the low bits of our
    /// TSval when the peer offered timestamps.
    fn send_cookie(
        &mut self,
        now: Instant,
        tx: &mut dyn Tx,
        local: SocketAddr,
        remote: SocketAddr,
        syn: &Tcp<'_>,
        clock: Clock,
    ) {
        let peer_mss = syn.opts.mss.unwrap_or(536);
        let mss_idx = COOKIE_MSS.iter().rposition(|&m| m <= peer_mss).unwrap_or(0) as u32;
        let count = self.cookie_count(now);
        let h = self.cookie_hash(local, remote, syn.seq, count, mss_idx);
        let iss = (count << 27) | (mss_idx << 24) | h;
        self.cookie_sent = Some(now);
        let p = self.tcp_params(remote.ip());
        let mss = if remote.is_ipv6() {
            p.mss.saturating_sub(20)
        } else {
            p.mss
        };
        let mut opts = TcpOpts {
            mss: Some(mss),
            ..TcpOpts::default()
        };
        let mut window = 0xffffu32.min(p.rx_buf as u32);
        if let (true, Some(tsval)) = (p.timestamps, syn.opts.ts) {
            let ws = match (p.wscale, syn.opts.wscale) {
                (true, Some(w)) => u32::from(w.min(14)),
                _ => 15,
            };
            let sack = u32::from(p.sack && syn.opts.sack_perm);
            let mut ours = (clock.ts & !0x3f) | 0x20 | (sack << 4) | ws;
            if crate::net::tcp::seq_gt(ours, clock.ts) {
                // Never ahead of the clock: later segments' TSvals must not look older (PAWS).
                ours = ours.wrapping_sub(64);
            }
            opts.ts = Some((ours, tsval.0));
            opts.sack_perm = sack == 1;
            if ws != 15 {
                let mut s = 0u8;
                while s < 14 && (p.rx_buf >> s) > 0xffff {
                    s += 1;
                }
                opts.wscale = Some(s);
            }
        } else {
            window = window.min(0xffff);
        }
        // An AccECN SYN gets an AccECN SYN-ACK (feeding back its IP-ECN field) even from a
        // cookie: the client's ACE field on the ACK tells the connection's mode back
        // (RFC 9768 5.1, `Tcb::from_cookie`).
        let acc = p.accecn && syn.ae && syn.flags & (wire::CWR | wire::ECE) != 0;
        let ace = [0b010u8, 0b011, 0b100, 0b110][usize::from(syn.ecn & ECN_MASK)];
        let hdr = TcpOut {
            src_port: local.port(),
            dst_port: remote.port(),
            seq: iss,
            ack: syn.seq.wrapping_add(1),
            flags: SYN | ACK | if acc { (ace & 3) << 6 } else { 0 },
            window: window as u16,
            opts,
            ect: false,
            ae: acc && ace & 4 != 0,
        };
        let mut out = NetOut {
            net: &mut self.net,
            tx,
            now,
        };
        out.segment(&Endpoints::new(local, remote), &hdr, (&[], &[]));
    }

    fn check_cookie(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        ack: &Tcp<'_>,
        clock: Clock,
    ) -> Option<SynOpts> {
        let iss = ack.ack.wrapping_sub(1);
        let client_isn = ack.seq.wrapping_sub(1);
        let count = iss >> 27;
        let mss_idx = (iss >> 24) & 7;
        let now_count = self.cookie_count(clock.now);
        let age = now_count.wrapping_sub(count) & 31;
        if age > 1 {
            return None;
        }
        if self.cookie_hash(local, remote, client_isn, count, mss_idx) != iss & 0x00ff_ffff {
            return None;
        }
        let mut o = SynOpts {
            mss: Some(COOKIE_MSS[mss_idx as usize]),
            ..SynOpts::default()
        };
        if let Some((val, ecr)) = ack.opts.ts {
            if ecr & 0x20 != 0 {
                let ws = ecr & 0xf;
                o.wscale = (ws != 15).then_some(ws as u8);
                o.sack = ecr & 0x10 != 0;
                o.ts = Some(val);
            }
        }
        Some(o)
    }

    // ---- timers and output ----------------------------------------------------------------

    /// Runs due timers, sends queued output (data the owner queued, ACKs owed after a receive
    /// burst, window updates), retries ARP requests and expires reassembly.
    pub(crate) fn poll(&mut self, now: Instant, tx: &mut dyn Tx) {
        let clock = self.clock(now);
        while let Some(&Reverse((t, idx, ver))) = self.timers.peek() {
            if t > now {
                break;
            }
            self.timers.pop();
            let slot = &mut self.slots[idx as usize];
            if slot.ver != ver {
                continue;
            }
            let Some(tcb) = slot.tcb.as_deref_mut() else {
                continue;
            };
            if tcb.scheduled != Some(t) {
                continue; // superseded by an earlier entry
            }
            tcb.scheduled = None;
            let mut out = NetOut {
                net: &mut self.net,
                tx,
                now,
            };
            tcb.on_timer(clock, &mut out);
            slot.dirty = false;
            self.settle(idx);
        }
        let mut dirty = std::mem::take(&mut self.dirty);
        for &idx in &dirty {
            let slot = &mut self.slots[idx as usize];
            if !slot.dirty {
                continue;
            }
            slot.dirty = false;
            let Some(tcb) = slot.tcb.as_deref_mut() else {
                continue;
            };
            if std::mem::take(&mut slot.abort) {
                let mut out = NetOut {
                    net: &mut self.net,
                    tx,
                    now,
                };
                tcb.abort(&mut out);
            } else {
                let mut out = NetOut {
                    net: &mut self.net,
                    tx,
                    now,
                };
                tcb.output(clock, &mut out);
            }
            self.settle(idx);
        }
        dirty.clear();
        if self.dirty.is_empty() {
            self.dirty = dirty;
        }
        if self.net.arp.next_deadline().is_some_and(|t| now >= t) {
            let mut retry = std::mem::take(&mut self.arp_retry);
            let mut failed = std::mem::take(&mut self.arp_failed);
            self.net.arp.poll(now, &mut retry, &mut failed);
            for ip in retry.drain(..) {
                self.net.send_arp(tx, ARP_REQUEST, BROADCAST, [0; 6], ip);
            }
            failed.clear();
            self.arp_retry = retry;
            self.arp_failed = failed;
        }
        if self.net.v6.is_some() {
            self.poll6(now, tx);
        }
        self.reasm.expire(now);
    }

    /// The IPv6 part of `poll`: neighbor solicitation retries, the MLD report.
    #[inline(never)]
    fn poll6(&mut self, now: Instant, tx: &mut dyn Tx) {
        if let Some(v6) = self.net.v6.as_mut() {
            if v6.ndp.next_deadline().is_some_and(|t| now >= t) {
                let mut retry = std::mem::take(&mut self.nd_retry);
                let mut failed = std::mem::take(&mut self.nd_failed);
                v6.ndp.poll(now, &mut retry, &mut failed);
                for ip in retry.drain(..) {
                    self.net.send_ns(tx, ip, None);
                }
                failed.clear();
                self.nd_retry = retry;
                self.nd_failed = failed;
            }
        }
        if let Some(v6) = self.net.v6.as_mut() {
            if v6.mld_at.is_some_and(|t| now >= t) {
                v6.mld_at = None;
                self.net.send_mld_report(tx);
            }
        }
        if self
            .net
            .v6
            .as_ref()
            .is_some_and(|v| v.auto_at.is_some_and(|t| now >= t))
        {
            self.poll_auto(now, tx);
        }
    }

    /// Autoconfiguration timers: duplicate address detection probes and verdicts, router
    /// solicitations, the end of addresses', prefixes' and routers' lifetimes.
    fn poll_auto(&mut self, now: Instant, tx: &mut dyn Tx) {
        let Some(v6) = self.net.v6.as_mut() else {
            return;
        };
        let mut probes: Vec<Ipv6Addr> = Vec::new();
        let mut changed = false;
        for a in &mut v6.addrs {
            if let AddrState::Tentative { probes: n, at } = a.state {
                if now >= at {
                    if n > 0 {
                        probes.push(a.ip);
                        a.state = AddrState::Tentative {
                            probes: n - 1,
                            at: now + RETRANS_TIMER,
                        };
                    } else {
                        // No answer to any probe: the address is ours (RFC 4862 5.4.5).
                        a.state = AddrState::Preferred;
                        changed = true;
                    }
                }
            }
            if a.state == AddrState::Preferred && a.preferred_until.is_some_and(|t| now >= t) {
                a.state = AddrState::Deprecated;
                changed = true;
            }
        }
        let before = v6.addrs.len();
        v6.addrs
            .retain(|a| !(a.slaac && a.valid_until.is_some_and(|t| now >= t)));
        changed |= v6.addrs.len() != before;
        v6.prefixes.retain(|p| p.until.is_none_or(|t| now < t));
        v6.routers.retain(|r| now < r.until);
        let rs = match v6.rs {
            Some((n, at)) if now >= at => {
                v6.rs = (n > 1).then(|| (n - 1, now + RTR_SOLICITATION_INTERVAL));
                true
            }
            _ => false,
        };
        if changed {
            v6.changed = true;
            v6.refresh_groups(now);
        }
        v6.rearm();
        let (speaker, nonce) = (v6.speaker, v6.nonce);
        if speaker {
            for ip in probes {
                self.net.send_dad_ns(tx, ip, nonce);
            }
            if rs {
                self.net.send_rs(tx);
            }
        }
    }

    /// One of our tentative addresses is somebody else's (RFC 4862 5.4.5): never used. A
    /// duplicate link-local address (formed from the MAC) turns IPv6 off.
    fn duplicate(&mut self, now: Instant, ip: Ipv6Addr) {
        let Some(v6) = self.net.v6.as_mut() else {
            return;
        };
        let Some(i) = v6.addrs.iter().position(|a| a.ip == ip) else {
            return;
        };
        v6.addrs[i].state = AddrState::Duplicate;
        if i == 0 {
            v6.disabled = true;
            v6.rs = None;
        }
        self.dad_failed += 1;
        v6.changed = true;
        v6.refresh_groups(now);
        v6.rearm();
    }

    /// A router advertisement (RFC 4861 6.3.4, RFC 4862 5.5.3), with autoconfiguration on:
    /// default router, hop limit, MTU, on-link prefixes and SLAAC addresses.
    fn on_ra(&mut self, now: Instant, src: Ipv6Addr, hops: u8, m: &Icmp6<'_>, tx: &mut dyn Tx) {
        let Some(ra) = wire6::Ra::parse(m, src, hops) else {
            return;
        };
        let link_mtu = self.net.mtu;
        let dad = self.cfg.dad;
        let Some(v6) = self.net.v6.as_mut() else {
            return;
        };
        if !v6.slaac || v6.disabled || v6.claimed(src).is_some() {
            return;
        }
        v6.rs = None; // a router answered
        if ra.hop_limit != 0 {
            v6.hop_limit = ra.hop_limit;
        }
        let life = now + Duration::from_secs(u64::from(ra.lifetime));
        match v6.routers.iter().position(|r| r.ip == src) {
            Some(i) if ra.lifetime == 0 => {
                v6.routers.remove(i);
            }
            Some(i) => v6.routers[i].until = life,
            None if ra.lifetime > 0 && v6.routers.len() < MAX_ROUTERS => {
                v6.routers.push(Router6 {
                    ip: src,
                    until: life,
                });
            }
            None => {}
        }
        if let Some(mtu) = ra.mtu {
            let mtu = mtu as usize;
            if (wire6::MIN_MTU..=link_mtu).contains(&mtu) {
                v6.mtu = mtu;
            }
        }
        let iid = u128::from(v6.ll) & u128::from(u64::MAX);
        let mut changed = false;
        for pi in ra.prefixes.iter().flatten() {
            if wire6::is_link_local(pi.prefix) {
                continue;
            }
            if pi.on_link {
                let (net, mask) = prefix_of(pi.prefix, pi.len);
                let until = lifetime(now, pi.valid);
                match v6
                    .prefixes
                    .iter()
                    .position(|p| p.net == net && p.mask == mask)
                {
                    // The static address's subnet stays.
                    Some(i) if v6.prefixes[i].until.is_none() => {}
                    Some(i) if pi.valid == 0 => {
                        v6.prefixes.remove(i);
                    }
                    Some(i) => v6.prefixes[i].until = until,
                    None if pi.valid > 0 && v6.prefixes.len() < MAX_PREFIXES => {
                        v6.prefixes.push(Prefix6 { net, mask, until });
                    }
                    None => {}
                }
            }
            // SLAAC (5.5.3): a 64-bit prefix (our interface identifier is 64 bits).
            if !pi.autonomous || pi.preferred > pi.valid || pi.len != 64 {
                continue;
            }
            let (net, _) = prefix_of(pi.prefix, 64);
            let ip = Ipv6Addr::from(net | iid);
            let preferred_until = lifetime(now, pi.preferred);
            match v6.addrs.iter().position(|a| a.ip == ip) {
                Some(i) if !v6.addrs[i].slaac => {} // the static address
                Some(i) => {
                    let a = &mut v6.addrs[i];
                    a.preferred_until = preferred_until;
                    if a.state == AddrState::Deprecated && pi.preferred > 0 {
                        a.state = AddrState::Preferred;
                        changed = true;
                    }
                    // 5.5.3 e): the "two hours" rule against advertisements cutting the
                    // valid lifetime short.
                    let remaining = a.valid_until.map(|t| t.saturating_duration_since(now));
                    let received = Duration::from_secs(u64::from(pi.valid));
                    if pi.valid == u32::MAX
                        || received > TWO_HOURS
                        || remaining.is_some_and(|r| received > r)
                    {
                        a.valid_until = lifetime(now, pi.valid);
                    } else if remaining.is_none_or(|r| r > TWO_HOURS) {
                        a.valid_until = Some(now + TWO_HOURS);
                    }
                }
                None if pi.valid > 0
                    && v6.addrs.iter().filter(|a| a.slaac).count() < MAX_SLAAC_ADDRS =>
                {
                    let state = if dad {
                        AddrState::Tentative {
                            probes: DAD_TRANSMITS,
                            at: now,
                        }
                    } else if pi.preferred == 0 {
                        AddrState::Deprecated
                    } else {
                        AddrState::Preferred
                    };
                    v6.addrs.push(Addr6 {
                        ip,
                        state,
                        slaac: true,
                        preferred_until,
                        valid_until: lifetime(now, pi.valid),
                    });
                    changed = true;
                }
                None => {}
            }
        }
        if changed {
            v6.changed = true;
            v6.refresh_groups(now);
        }
        v6.rearm();
        // RFC 4861 6.3.4: record the router's link-layer address.
        if let Some(mac) = ra.lla {
            if let Some(q) = v6.ndp.learn(src, mac, now, true) {
                self.net.release(tx, mac, ETHERTYPE_IPV6, q);
            }
        }
    }

    /// Our usable IPv6 addresses, when they changed since the last call (or `None`).
    pub(crate) fn ipv6_changed(&mut self) -> Option<Vec<Ipv6Addr>> {
        let v6 = self.net.v6.as_mut()?;
        if !std::mem::take(&mut v6.changed) {
            return None;
        }
        let now: Vec<Ipv6Addr> = v6.usable().collect();
        if v6.reported.as_ref() == Some(&now) {
            return None;
        }
        v6.reported = Some(now.clone());
        Some(now)
    }

    /// Duplicate address detection failures (tests).
    #[cfg(test)]
    pub(crate) fn dad_failures(&self) -> u32 {
        self.dad_failed
    }

    /// Connections in the table (tests, stats).
    #[cfg(test)]
    pub(crate) fn tcp_count(&self) -> usize {
        self.table.len()
    }
}
