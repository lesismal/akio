//! SOCKS5 UDP ASSOCIATE (RFC 1928 section 7): one UDP socket per association, bound through
//! [`akio::Engine::bind_udp`], relaying between the client and the destinations it names.
//!
//! Rules applied:
//! - only datagrams from the client's IP (the control connection's peer) count as the client's,
//!   and once its first datagram fixes the source port (or the request named one), only that
//!   address; anything else from that IP is a remote host;
//! - fragmented datagrams (non-zero FRAG) are reassembled in order, one sequence at a time,
//!   bounded in size and time ([`crate::frag`]), and relayed as one datagram once complete;
//! - every destination goes through the access-control hook ([`Command::UdpDatagram`]),
//!   decided once per destination and association;
//! - datagrams from remote hosts are relayed to the client only from addresses the client has
//!   sent to (endpoint-dependent filtering), so the relay is not an open inbound port; with
//!   [`Socks::udp_fragment_size`](crate::Socks::udp_fragment_size) set, larger ones go in
//!   fragments of that size (ADR-059);
//! - the association ends with the control TCP connection, or after the idle timeout without
//!   a datagram either way (the sweeper closes the control connection);
//! - over GSS-API with per-message protection (RFC 1961 §5), every datagram between the client
//!   and the relay is one encapsulated-data message wrapped with the control connection's
//!   context; datagrams that do not unwrap are dropped.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use akio::{Acceptor, Conn, Handler, UdpBinding};
use akio_core::ConnInner;

use crate::{
    Allow, Command, Dest, Destinations, Request,
    frag::{Frag, Reassembly},
    gssapi::DatagramGss,
};

/// Remote addresses remembered per association (for filtering their answers).
const MAX_SENT_TO: usize = 4096;
/// Hook decisions and name resolutions cached per association.
const MAX_CACHE: usize = 256;
/// Inline per-peer fast-path cache size for client -> remote destinations.
const OUT_CACHE_SIZE: usize = 8;
/// Most concurrent in-flight DNS resolutions per UDP association.
const MAX_INFLIGHT_LOOKUPS: usize = 32;
/// Most concurrent UDP associations per [`Socks`](crate::Socks) server.
const MAX_UDP_ASSOCIATIONS: usize = 1024;
/// Per-lookup deadline for SOCKS5 UDP ASSOCIATE domain targets.
const UDP_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// An IPv4-mapped IPv6 address as IPv4, anything else unchanged.
#[inline]
pub(crate) fn canon(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => a,
        },
        IpAddr::V4(_) => a,
    }
}

/// Zero-allocation borrowed destination parsed from a UDP datagram header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DestRef<'a> {
    Addr(SocketAddr),
    Name(&'a [u8], u16),
}

impl DestRef<'_> {
    fn into_owned(self) -> Dest {
        match self {
            DestRef::Addr(a) => Dest::Addr(a),
            DestRef::Name(raw, port) => Dest::Name(String::from_utf8_lossy(raw).into_owned(), port),
        }
    }
}

/// Zero-allocation parser for the UDP request header: `RSV(2) FRAG ATYP DST.ADDR DST.PORT`.
#[inline]
pub(crate) fn parse_header_ref(d: &[u8]) -> Option<(u8, DestRef<'_>, usize)> {
    if d.len() < 4 {
        return None;
    }
    let frag = d[2];
    let b = &d[4..];
    match d[3] {
        1 => {
            let b: &[u8; 6] = b.get(..6)?.try_into().ok()?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Some((
                frag,
                DestRef::Addr(SocketAddr::new(IpAddr::V4(ip), port)),
                10,
            ))
        }
        4 => {
            let b: &[u8; 18] = b.get(..18)?.try_into().ok()?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Some((
                frag,
                DestRef::Addr(canon(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(o)), port))),
                22,
            ))
        }
        3 => {
            let l = *b.first()? as usize;
            let rest = b.get(1..3 + l)?;
            let port = u16::from_be_bytes([rest[l], rest[l + 1]]);
            Some((frag, DestRef::Name(&rest[..l], port), 7 + l))
        }
        _ => None,
    }
}

/// Parses the UDP request header: `RSV(2) FRAG ATYP DST.ADDR DST.PORT`, returning the
/// fragment number, the destination and the header length.
pub(crate) fn parse_header(d: &[u8]) -> Option<(u8, Dest, usize)> {
    let (frag, dest, n) = parse_header_ref(d)?;
    Some((frag, dest.into_owned(), n))
}

/// Writes the UDP reply header for a datagram from `from`.
pub(crate) fn push_header(out: &mut Vec<u8>, from: SocketAddr) {
    out.extend_from_slice(&[0, 0, 0]);
    crate::push_addr(out, from);
}

/// DNS cache keyed by host string without allocating on lookup.
#[derive(Default)]
struct ResolvedCache {
    by_host: HashMap<String, Vec<(u16, SocketAddr)>>,
    len: usize,
}

impl ResolvedCache {
    fn get(&self, host: &str, port: u16) -> Option<SocketAddr> {
        self.by_host
            .get(host)?
            .iter()
            .find(|&&(p, _)| p == port)
            .map(|&(_, a)| a)
    }

    fn insert(&mut self, host: String, port: u16, addr: SocketAddr) {
        if self.len >= MAX_CACHE {
            return;
        }
        let entries = self.by_host.entry(host).or_default();
        if let Some(existing) = entries.iter_mut().find(|(p, _)| *p == port) {
            existing.1 = addr;
        } else {
            entries.push((port, addr));
            self.len += 1;
        }
    }
}

/// Outcome of the per-association access-control check.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AllowOutcome {
    Denied,
    /// Allowed and permanently cached for this association (or no hook is installed).
    AllowedCached,
    /// Allowed, but the cache is full so future datagrams must re-invoke the hook.
    AllowedUncached,
}

/// The sweeper shared by the associations of one [`Socks`](crate::Socks): one thread, started
/// with the first association, that ends idle ones. It exits when the server and all its
/// sessions are gone.
pub(crate) struct Sweeper {
    epoch: Instant,
    assocs: Mutex<Vec<Weak<Assoc>>>,
    started: AtomicBool,
    active_count: Arc<AtomicUsize>,
    max_assocs: usize,
}

impl Sweeper {
    pub(crate) fn new() -> Arc<Sweeper> {
        Self::with_max(MAX_UDP_ASSOCIATIONS)
    }

    fn with_max(max_assocs: usize) -> Arc<Sweeper> {
        Arc::new(Sweeper {
            epoch: Instant::now(),
            assocs: Mutex::new(Vec::new()),
            started: AtomicBool::new(false),
            active_count: Arc::new(AtomicUsize::new(0)),
            max_assocs,
        })
    }

    fn try_acquire(&self) -> Option<Arc<AtomicUsize>> {
        let mut cur = self.active_count.load(Ordering::Acquire);
        loop {
            if cur >= self.max_assocs {
                return None;
            }
            match self.active_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(self.active_count.clone()),
                Err(now) => cur = now,
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn add(self: &Arc<Sweeper>, a: &Arc<Assoc>) {
        lock(&self.assocs).push(Arc::downgrade(a));
        if !self.started.swap(true, Ordering::AcqRel) {
            let weak = Arc::downgrade(self);
            let _ = std::thread::Builder::new()
                .name("akio-socks-udp-sweep".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_millis(250));
                        let Some(s) = weak.upgrade() else { return };
                        s.sweep();
                    }
                });
        }
    }

    fn sweep(&self) {
        let now = self.now_ms();
        let mut expired = Vec::new();
        lock(&self.assocs).retain(|w| match w.upgrade() {
            Some(a) if a.closed.load(Ordering::Acquire) => false,
            Some(a) => {
                if a.active.swap(false, Ordering::Relaxed) {
                    a.last.store(now, Ordering::Relaxed);
                }
                if now.saturating_sub(a.last.load(Ordering::Relaxed)) >= a.idle_ms {
                    expired.push(a);
                    false
                } else {
                    true
                }
            }
            None => false,
        });
        for a in expired {
            a.control.close();
            a.close();
        }
    }
}

/// One UDP association.
pub(crate) struct Assoc {
    /// The control TCP connection: the association lives as long as it.
    control: Arc<ConnInner>,
    /// The client's TCP address (for the access-control hook).
    client_tcp: SocketAddr,
    user: Option<String>,
    allow: Option<Allow>,
    /// Which addresses datagrams may be sent to (checked after resolution).
    destinations: Destinations,
    /// Port the request said the client sends from (0: learn it from the first datagram).
    declared_port: u16,
    /// The client's UDP address, once known (write-once, lock-free on the hot path).
    client: OnceLock<SocketAddr>,
    binding: OnceLock<UdpBinding>,
    /// Whether the relay socket is IPv6 (avoids re-reading `local_addr` per datagram).
    local_is_v6: bool,
    sent_to: Mutex<HashSet<SocketAddr>>,
    /// Incremented (under `sent_to`'s lock) whenever `sent_to` clears at [`MAX_SENT_TO`].
    /// Starts at 1 so per-peer caches initialized to 0 miss on their first datagram.
    sent_to_gen: AtomicU64,
    decisions: Mutex<HashMap<Dest, bool>>,
    resolved: Mutex<ResolvedCache>,
    /// Uncached `(host, port)` lookups currently in flight for this association (coalesced).
    inflight: Mutex<HashSet<(String, u16)>>,
    last: AtomicU64,
    /// Raised by I/O threads on datagram activity (no clock read on the hot path);
    /// cleared and stamped with real time by [`Sweeper::sweep`].
    active: AtomicBool,
    idle_ms: u64,
    closed: AtomicBool,
    /// Datagrams to the client larger than this go in fragments.
    frag_size: Option<usize>,
    /// GSS-API per-message protection of the client's datagrams.
    gss: Option<DatagramGss>,
    /// Shared active-association counter decremented once on close/drop.
    active_count: Option<Arc<AtomicUsize>>,
}

impl Drop for Assoc {
    fn drop(&mut self) {
        self.close();
    }
}

impl Assoc {
    /// The address replies go to the client from (the bound socket), after binding it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open(
        engine: &akio::Engine,
        control: Arc<ConnInner>,
        client: SocketAddr,
        user: Option<String>,
        allow: Option<Allow>,
        declared: Option<SocketAddr>,
        destinations: Destinations,
        sweeper: &Arc<Sweeper>,
        idle: Duration,
        frag_size: Option<usize>,
        gss: Option<DatagramGss>,
    ) -> std::io::Result<(Arc<Assoc>, SocketAddr)> {
        let Some(active_count) = sweeper.try_acquire() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "too many active UDP associations",
            ));
        };
        // The client's identity is the PROXY-protocol address the request hook saw, not the
        // front-end socket's peer.
        let client_tcp = canon(client);
        // The client's declared address only counts when it is its own IP (behind NAT it
        // often sends 0.0.0.0:0 or a private address): the port is what helps.
        let declared_port = declared
            .map(canon)
            .filter(|d| d.ip().is_unspecified() || d.ip() == client_tcp.ip())
            .map_or(0, |d| d.port());
        let local = SocketAddr::new(canon(control.local_addr()).ip(), 0);
        let local_is_v6 = local.is_ipv6();
        let a = Arc::new(Assoc {
            control,
            client_tcp,
            user,
            allow,
            destinations,
            declared_port,
            client: OnceLock::new(),
            binding: OnceLock::new(),
            local_is_v6,
            sent_to: Mutex::new(HashSet::new()),
            sent_to_gen: AtomicU64::new(1),
            decisions: Mutex::new(HashMap::new()),
            resolved: Mutex::new(ResolvedCache::default()),
            inflight: Mutex::new(HashSet::new()),
            last: AtomicU64::new(sweeper.now_ms()),
            active: AtomicBool::new(false),
            idle_ms: idle.as_millis().max(1) as u64,
            closed: AtomicBool::new(false),
            frag_size,
            gss,
            active_count: Some(active_count),
        });
        let b = engine.bind_udp(local, RelayAcceptor(a.clone()))?;
        let bound = canon(b.local_addr());
        let _ = a.binding.set(b);
        sweeper.add(&a);
        Ok((a, bound))
    }

    /// Closes the relay socket. Idempotent.
    pub(crate) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(b) = self.binding.get() {
                b.close();
            }
            if let Some(c) = &self.active_count {
                c.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    #[inline]
    fn touch(&self) {
        if !self.active.load(Ordering::Relaxed) {
            self.active.store(true, Ordering::Relaxed);
        }
    }

    /// Whether `peer` is the client (learning its port from its first datagram).
    /// Once this returns `false` for a given `peer`, it can never become `true` later.
    #[inline]
    fn is_client(&self, peer: SocketAddr) -> bool {
        if let Some(&c) = self.client.get() {
            return c == peer;
        }
        self.try_learn_client(peer)
    }

    #[cold]
    fn try_learn_client(&self, peer: SocketAddr) -> bool {
        if peer.ip() == self.client_tcp.ip()
            && (self.declared_port == 0 || self.declared_port == peer.port())
        {
            let _ = self.client.set(peer);
            return self.client.get() == Some(&peer);
        }
        false
    }

    fn allowed_outcome(&self, dest: &Dest) -> AllowOutcome {
        let Some(f) = &self.allow else {
            return AllowOutcome::AllowedCached;
        };
        if let Some(&d) = lock(&self.decisions).get(dest) {
            return if d {
                AllowOutcome::AllowedCached
            } else {
                AllowOutcome::Denied
            };
        }
        let ok = f(&Request {
            version: 5,
            client: self.client_tcp,
            user: self.user.as_deref(),
            command: Command::UdpDatagram,
            dest,
        });
        let mut m = lock(&self.decisions);
        let cached = if m.len() < MAX_CACHE {
            m.insert(dest.clone(), ok);
            true
        } else {
            false
        };
        if !ok {
            AllowOutcome::Denied
        } else if cached {
            AllowOutcome::AllowedCached
        } else {
            AllowOutcome::AllowedUncached
        }
    }

    /// Sends `payload` to `to` from the relay socket, remembering `to` for its answers.
    /// Returns `(wire_addr, sent_to_gen)` when the datagram was allowed and sent.
    fn send_out_wired(&self, to: SocketAddr, payload: &[u8]) -> Option<(SocketAddr, u64)> {
        let b = self.binding.get()?;
        let to = canon(to);
        // The destination policy, on the address actually used (after name resolution).
        if !self.destinations.allows(to) {
            return None;
        }
        // The socket's family decides how the address is written.
        let wire = match (self.local_is_v6, to.ip()) {
            (true, IpAddr::V4(v4)) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), to.port()),
            (false, IpAddr::V6(_)) => return None, // unreachable from this socket
            _ => to,
        };
        let epoch = {
            let mut s = lock(&self.sent_to);
            if s.len() >= MAX_SENT_TO && !s.contains(&to) {
                s.clear();
                self.sent_to_gen.fetch_add(1, Ordering::AcqRel);
            }
            s.insert(to);
            self.sent_to_gen.load(Ordering::Relaxed)
        };
        let _ = b.send_to(payload, wire);
        self.touch();
        Some((wire, epoch))
    }

    fn send_out(&self, to: SocketAddr, payload: &[u8]) {
        let _ = self.send_out_wired(to, payload);
    }

    /// Sends one datagram (header included) to the client, wrapped under GSS-API protection.
    #[inline]
    fn to_client(&self, b: &UdpBinding, d: &[u8], client: SocketAddr) {
        match &self.gss {
            // Too large to wrap within the 16-bit length: cannot be expressed.
            Some(g) => {
                if let Ok(w) = g.seal(d) {
                    let _ = b.send_to(&w, client);
                }
            }
            None => {
                let _ = b.send_to(d, client);
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerRole {
    Unknown,
    Client,
    Remote,
}

#[derive(Clone, Copy)]
struct OutCacheEntry {
    raw: SocketAddr,
    wire: SocketAddr,
}

struct RelayAcceptor(Arc<Assoc>);

impl Acceptor for RelayAcceptor {
    type Handler = RelayPeer;
    fn on_open(&self, c: &Conn<RelayPeer>) -> RelayPeer {
        RelayPeer {
            assoc: self.0.clone(),
            peer: canon(c.peer_addr()),
            role: PeerRole::Unknown,
            reasm: Reassembly::default(),
            out_cache_gen: 0,
            out_cache_len: 0,
            out_cache_next: 0,
            out_cache: [None; OUT_CACHE_SIZE],
            remote_allowed_gen: 0,
            remote_client: None,
            hdr_len: 0,
            tx_buf: Vec::new(),
        }
    }
}

/// One peer address of an association's relay socket (the client's peer reassembles its
/// fragments: the client sends from one address).
pub(crate) struct RelayPeer {
    assoc: Arc<Assoc>,
    /// Canonical peer address (computed once when this peer opens).
    peer: SocketAddr,
    /// Permanent role once resolved on the first datagram from this peer.
    role: PeerRole,
    reasm: Reassembly,
    /// Client-side fast-path cache of recently allowed & recorded destinations.
    out_cache_gen: u64,
    out_cache_len: u8,
    out_cache_next: u8,
    out_cache: [Option<OutCacheEntry>; OUT_CACHE_SIZE],
    /// Remote-side: `sent_to_gen` at which `self.peer` was confirmed in `assoc.sent_to`.
    remote_allowed_gen: u64,
    /// Remote-side: cached client UDP address once learned.
    remote_client: Option<SocketAddr>,
    /// Remote-side: length of the pre-encoded SOCKS5 UDP reply header at `tx_buf[..hdr_len]`.
    hdr_len: usize,
    /// Remote-side: reusable transmit buffer (0 bytes heap for the client peer).
    tx_buf: Vec<u8>,
}

impl std::fmt::Debug for RelayPeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayPeer").finish_non_exhaustive()
    }
}

impl RelayPeer {
    #[inline]
    fn out_cache_lookup(&mut self, raw: SocketAddr, cur_gen: u64) -> Option<SocketAddr> {
        if self.out_cache_gen != cur_gen {
            self.out_cache_len = 0;
            self.out_cache_next = 0;
            self.out_cache_gen = cur_gen;
            return None;
        }
        let len = self.out_cache_len as usize;
        for entry in self.out_cache[..len].iter().flatten() {
            if entry.raw == raw {
                return Some(entry.wire);
            }
        }
        None
    }

    fn out_cache_insert(&mut self, raw: SocketAddr, wire: SocketAddr, epoch: u64) {
        if self.out_cache_gen != epoch {
            self.out_cache_len = 0;
            self.out_cache_next = 0;
            self.out_cache_gen = epoch;
        }
        let len = self.out_cache_len as usize;
        for entry in self.out_cache[..len].iter().flatten() {
            if entry.raw == raw {
                return;
            }
        }
        if len < OUT_CACHE_SIZE {
            self.out_cache[len] = Some(OutCacheEntry { raw, wire });
            self.out_cache_len += 1;
        } else {
            let idx = self.out_cache_next as usize;
            self.out_cache[idx] = Some(OutCacheEntry { raw, wire });
            self.out_cache_next = ((idx + 1) % OUT_CACHE_SIZE) as u8;
        }
    }

    #[inline]
    fn relay_from_client(&mut self, data: &[u8]) {
        let opened;
        let data = match &self.assoc.gss {
            Some(g) => match g.open(data) {
                Ok(d) => {
                    opened = d;
                    &opened[..]
                }
                Err(_) => return,
            },
            None => data,
        };
        let Some((frag, dest_ref, n)) = parse_header_ref(data) else {
            return;
        };
        let payload = &data[n..];
        if frag == 0 {
            self.reasm.reset();
            match dest_ref {
                DestRef::Addr(raw_to) => {
                    let cur_gen = self.assoc.sent_to_gen.load(Ordering::Acquire);
                    if let Some(wire) = self.out_cache_lookup(raw_to, cur_gen) {
                        if let Some(b) = self.assoc.binding.get() {
                            let _ = b.send_to(payload, wire);
                            self.assoc.touch();
                        }
                        return;
                    }
                    let allow = self.assoc.allowed_outcome(&Dest::Addr(raw_to));
                    if allow == AllowOutcome::Denied {
                        return;
                    }
                    if let Some((wire, epoch)) = self.assoc.send_out_wired(raw_to, payload) {
                        if allow == AllowOutcome::AllowedCached
                            && self.assoc.destinations.is_deterministic()
                        {
                            self.out_cache_insert(raw_to, wire, epoch);
                        }
                    }
                    return;
                }
                DestRef::Name(raw_host, port) => {
                    self.relay_name_from_client(raw_host, port, payload);
                    return;
                }
            }
        }
        let dest = dest_ref.into_owned();
        if self.assoc.allowed_outcome(&dest) == AllowOutcome::Denied {
            return;
        }
        if let Frag::Complete(dest, whole) = self.reasm.push(Instant::now(), frag, &dest, payload) {
            self.relay_to_owned(dest, &whole);
        }
    }

    fn relay_name_from_client(&mut self, raw_host: &[u8], port: u16, payload: &[u8]) {
        if self.assoc.allow.is_none() {
            if let Ok(host_str) = std::str::from_utf8(raw_host) {
                let cached = lock(&self.assoc.resolved).get(host_str, port);
                if let Some(addr) = cached {
                    let cur_gen = self.assoc.sent_to_gen.load(Ordering::Acquire);
                    if let Some(wire) = self.out_cache_lookup(addr, cur_gen) {
                        if let Some(b) = self.assoc.binding.get() {
                            let _ = b.send_to(payload, wire);
                            self.assoc.touch();
                        }
                        return;
                    }
                    if let Some((wire, epoch)) = self.assoc.send_out_wired(addr, payload) {
                        if self.assoc.destinations.is_deterministic() {
                            self.out_cache_insert(addr, wire, epoch);
                        }
                    }
                    return;
                }
                self.resolve_and_send(host_str.to_owned(), port, payload);
                return;
            }
        }
        let host = String::from_utf8_lossy(raw_host).into_owned();
        let dest = Dest::Name(host, port);
        if self.assoc.allowed_outcome(&dest) == AllowOutcome::Denied {
            return;
        }
        self.relay_to_owned(dest, payload);
    }

    /// Relays one (whole or reassembled) datagram from the client to `dest`.
    fn relay_to_owned(&self, dest: Dest, payload: &[u8]) {
        match dest {
            Dest::Addr(a) => self.assoc.send_out(a, payload),
            Dest::Name(host, port) => {
                let cached = lock(&self.assoc.resolved).get(&host, port);
                if let Some(a) = cached {
                    return self.assoc.send_out(a, payload);
                }
                self.resolve_and_send(host, port, payload);
            }
        }
    }
}

impl Assoc {
    /// Claims an in-flight lookup slot for `(host, port)`, returning a guard that releases it on
    /// drop. Returns `None` if the association is closed, already resolving `(host, port)`, or at
    /// [`MAX_INFLIGHT_LOOKUPS`].
    fn try_begin_lookup(self: &Arc<Self>, host: String, port: u16) -> Option<InflightGuard> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let key = (host, port);
        let mut inflight = lock(&self.inflight);
        if inflight.len() >= MAX_INFLIGHT_LOOKUPS || !inflight.insert(key.clone()) {
            return None;
        }
        Some(InflightGuard {
            assoc: self.clone(),
            key,
        })
    }

    fn resolve_and_send_inner(self: &Arc<Self>, host: String, port: u16, payload: &[u8]) {
        let Some(guard) = self.try_begin_lookup(host.clone(), port) else {
            return;
        };
        let assoc = self.clone();
        let payload = payload.to_vec();
        let cancel_assoc = self.clone();
        let cancelled: crate::guard::Cancelled =
            Arc::new(move || cancel_assoc.closed.load(Ordering::Acquire));
        let deadline = Some(Instant::now() + UDP_RESOLVE_TIMEOUT);
        let _ = crate::guard::resolve(
            host.clone(),
            port,
            deadline,
            cancelled,
            Box::new(move |res| {
                let _guard = guard;
                if assoc.closed.load(Ordering::Acquire) {
                    return;
                }
                if let Ok(addrs) = res {
                    if let Some(&a) = addrs.iter().find(|a| assoc.destinations.allows(**a)) {
                        lock(&assoc.resolved).insert(host, port, a);
                        assoc.send_out(a, &payload);
                    }
                }
            }),
        );
    }
}

struct InflightGuard {
    assoc: Arc<Assoc>,
    key: (String, u16),
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        lock(&self.assoc.inflight).remove(&self.key);
    }
}

impl RelayPeer {
    fn resolve_and_send(&self, host: String, port: u16, payload: &[u8]) {
        self.assoc.resolve_and_send_inner(host, port, payload);
    }

    fn on_datagram(&mut self, data: &[u8]) {
        if self.assoc.closed.load(Ordering::Acquire) {
            return;
        }
        match self.role {
            PeerRole::Client => {
                self.relay_from_client(data);
            }
            PeerRole::Remote => {
                if self.relay_from_remote(data) {
                    self.assoc.touch();
                }
            }
            PeerRole::Unknown => {
                if self.assoc.is_client(self.peer) {
                    self.role = PeerRole::Client;
                    self.relay_from_client(data);
                } else {
                    self.role = PeerRole::Remote;
                    if self.relay_from_remote(data) {
                        self.assoc.touch();
                    }
                }
            }
        }
    }

    /// Relays a datagram from a remote host to the client, if the client has sent to that
    /// host. Returns whether it did.
    #[inline]
    fn relay_from_remote(&mut self, data: &[u8]) -> bool {
        let cur_gen = self.assoc.sent_to_gen.load(Ordering::Acquire);
        if self.remote_allowed_gen != cur_gen {
            let ok_gen = {
                let s = lock(&self.assoc.sent_to);
                if s.contains(&self.peer) {
                    Some(self.assoc.sent_to_gen.load(Ordering::Relaxed))
                } else {
                    None
                }
            };
            let Some(g) = ok_gen else {
                return false;
            };
            self.remote_allowed_gen = g;
        }
        let client = match self.remote_client {
            Some(c) => c,
            None => {
                let Some(&c) = self.assoc.client.get() else {
                    return false;
                };
                self.remote_client = Some(c);
                c
            }
        };
        let Some(b) = self.assoc.binding.get() else {
            return false;
        };
        if self.hdr_len == 0 {
            self.tx_buf.clear();
            push_header(&mut self.tx_buf, self.peer);
            self.hdr_len = self.tx_buf.len();
        }
        if let Some(max) = self.assoc.frag_size.filter(|&m| data.len() > m) {
            let hdr_len = self.hdr_len;
            let assoc = &self.assoc;
            let tx_buf = &mut self.tx_buf;
            let _ = crate::frag::for_each_part(data, max, |frag, piece| {
                tx_buf.truncate(hdr_len);
                tx_buf[2] = frag;
                tx_buf.extend_from_slice(piece);
                assoc.to_client(b, tx_buf, client);
                Ok(())
            });
            tx_buf[2] = 0;
            return true;
        }
        self.tx_buf.truncate(self.hdr_len);
        self.tx_buf.extend_from_slice(data);
        self.assoc.to_client(b, &self.tx_buf, client);
        true
    }
}

impl Handler for RelayPeer {
    fn on_data(&mut self, _c: &Conn<Self>, data: &[u8]) {
        self.on_datagram(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers() {
        let mut h = Vec::new();
        push_header(&mut h, "10.1.2.3:53".parse().unwrap());
        assert_eq!(h, [0, 0, 0, 1, 10, 1, 2, 3, 0, 53]);
        h.extend_from_slice(b"payload");
        let (frag, dest, n) = parse_header(&h).unwrap();
        assert_eq!((frag, n), (0, 10));
        assert_eq!(dest, Dest::Addr("10.1.2.3:53".parse().unwrap()));
        assert_eq!(&h[n..], b"payload");
        let named = b"\x00\x00\x01\x03\x0bexample.com\x00\x35x";
        let (frag, dest, n) = parse_header(named).unwrap();
        assert_eq!((frag, n), (1, 18));
        assert_eq!(dest, Dest::Name("example.com".into(), 53));
        let mut h6 = Vec::new();
        push_header(&mut h6, "[::1]:9".parse().unwrap());
        assert_eq!((h6[3], h6.len()), (4, 22));
        assert!(parse_header(&[0, 0, 0]).is_none());
        assert!(parse_header(&[0, 0, 0, 1, 1, 2]).is_none());
        assert!(parse_header(&[0, 0, 0, 9, 1, 2, 3, 4, 0, 1]).is_none());
        assert_eq!(
            canon("[::ffff:1.2.3.4]:5".parse().unwrap()),
            "1.2.3.4:5".parse().unwrap()
        );
    }

    #[test]
    fn parse_header_ref_zero_copy_variants() {
        let v4 = [0, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90, b'h', b'i'];
        let (f, d, n) = parse_header_ref(&v4).unwrap();
        assert_eq!((f, n), (0, 10));
        assert_eq!(d, DestRef::Addr("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(&v4[n..], b"hi");

        let mut v6 = Vec::new();
        push_header(&mut v6, "[2001:db8::1]:443".parse().unwrap());
        v6.extend_from_slice(b"abc");
        let (f, d, n) = parse_header_ref(&v6).unwrap();
        assert_eq!((f, n), (0, 22));
        assert_eq!(d, DestRef::Addr("[2001:db8::1]:443".parse().unwrap()));
        assert_eq!(&v6[n..], b"abc");

        // IPv4-mapped destinations are canonicalized before the Allow hook and cache use
        // them, so they match the IPv4 address the relay actually sends to.
        let mut mapped = Vec::new();
        push_header(&mut mapped, "[::ffff:127.0.0.1]:80".parse().unwrap());
        let (_, d, _) = parse_header_ref(&mapped).unwrap();
        assert_eq!(d, DestRef::Addr("127.0.0.1:80".parse().unwrap()));

        let dom = b"\x00\x00\x02\x03\x09localhost\x00\x35ok";
        let (f, d, n) = parse_header_ref(dom).unwrap();
        assert_eq!((f, n), (2, 16));
        assert_eq!(d, DestRef::Name(b"localhost", 53));
        assert_eq!(&dom[n..], b"ok");
    }

    #[test]
    fn resolved_cache_lookup_and_bound() {
        let mut cache = ResolvedCache::default();
        let a1: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        cache.insert("example.com".into(), 53, a1);
        cache.insert("example.com".into(), 5353, a2);
        assert_eq!(cache.get("example.com", 53), Some(a1));
        assert_eq!(cache.get("example.com", 5353), Some(a2));
        assert_eq!(cache.get("example.com", 80), None);
        assert_eq!(cache.get("other.com", 53), None);
        assert_eq!(cache.len, 2);

        // Respects MAX_CACHE bound.
        for i in 0..(MAX_CACHE + 20) {
            cache.insert(format!("h{i}.test"), 80, a1);
        }
        assert_eq!(cache.len, MAX_CACHE);
    }

    #[test]
    fn out_cache_eviction_and_generation_invalidation() {
        let c = akio_core::fuzzing::conn_inner();
        let a = Arc::new(Assoc {
            control: c,
            client_tcp: "127.0.0.1:1000".parse().unwrap(),
            user: None,
            allow: None,
            destinations: Destinations::Any,
            declared_port: 0,
            client: OnceLock::new(),
            binding: OnceLock::new(),
            local_is_v6: false,
            sent_to: Mutex::new(HashSet::new()),
            sent_to_gen: AtomicU64::new(1),
            decisions: Mutex::new(HashMap::new()),
            resolved: Mutex::new(ResolvedCache::default()),
            inflight: Mutex::new(HashSet::new()),
            last: AtomicU64::new(0),
            active: AtomicBool::new(false),
            idle_ms: 1000,
            closed: AtomicBool::new(false),
            frag_size: None,
            gss: None,
            active_count: None,
        });
        let mut peer = RelayPeer {
            assoc: a,
            peer: "127.0.0.1:2000".parse().unwrap(),
            role: PeerRole::Client,
            reasm: Reassembly::default(),
            out_cache_gen: 0,
            out_cache_len: 0,
            out_cache_next: 0,
            out_cache: [None; OUT_CACHE_SIZE],
            remote_allowed_gen: 0,
            remote_client: None,
            hdr_len: 0,
            tx_buf: Vec::new(),
        };
        let addrs: Vec<SocketAddr> = (0..(OUT_CACHE_SIZE + 3))
            .map(|i| SocketAddr::from(([127, 0, 0, 1], 5000 + i as u16)))
            .collect();
        for &addr in &addrs[..OUT_CACHE_SIZE] {
            peer.out_cache_insert(addr, addr, 1);
            assert_eq!(peer.out_cache_lookup(addr, 1), Some(addr));
        }
        assert_eq!(peer.out_cache_len as usize, OUT_CACHE_SIZE);
        // Inserting beyond OUT_CACHE_SIZE evicts oldest (round-robin).
        peer.out_cache_insert(addrs[OUT_CACHE_SIZE], addrs[OUT_CACHE_SIZE], 1);
        assert_eq!(peer.out_cache_lookup(addrs[0], 1), None);
        assert_eq!(
            peer.out_cache_lookup(addrs[OUT_CACHE_SIZE], 1),
            Some(addrs[OUT_CACHE_SIZE])
        );
        // Generation bump invalidates the whole cache cleanly.
        assert_eq!(peer.out_cache_lookup(addrs[OUT_CACHE_SIZE], 2), None);
        assert_eq!(peer.out_cache_len, 0);
        assert_eq!(peer.out_cache_gen, 2);
    }

    #[test]
    fn udp_inflight_lookups_coalesce_bound_and_respect_closed() {
        let c = akio_core::fuzzing::conn_inner();
        let a = Arc::new(Assoc {
            control: c,
            client_tcp: "127.0.0.1:1000".parse().unwrap(),
            user: None,
            allow: None,
            destinations: Destinations::Any,
            declared_port: 0,
            client: OnceLock::new(),
            binding: OnceLock::new(),
            local_is_v6: false,
            sent_to: Mutex::new(HashSet::new()),
            sent_to_gen: AtomicU64::new(1),
            decisions: Mutex::new(HashMap::new()),
            resolved: Mutex::new(ResolvedCache::default()),
            inflight: Mutex::new(HashSet::new()),
            last: AtomicU64::new(0),
            active: AtomicBool::new(false),
            idle_ms: 1000,
            closed: AtomicBool::new(false),
            frag_size: None,
            gss: None,
            active_count: None,
        });

        // Duplicate (host, port) is coalesced while in flight.
        let g0 = a.try_begin_lookup("dup.example".into(), 53).unwrap();
        assert!(a.try_begin_lookup("dup.example".into(), 53).is_none());
        drop(g0);
        // Dropping the guard releases the slot.
        let mut guards = vec![a.try_begin_lookup("dup.example".into(), 53).unwrap()];

        // Fill up to MAX_INFLIGHT_LOOKUPS; further distinct names are refused.
        for i in 1..MAX_INFLIGHT_LOOKUPS {
            guards.push(a.try_begin_lookup(format!("h{i}.example"), 80).unwrap());
        }
        assert_eq!(guards.len(), MAX_INFLIGHT_LOOKUPS);
        assert!(a.try_begin_lookup("overflow.example".into(), 80).is_none());
        guards.clear();

        // Closed associations never enqueue lookups.
        a.closed.store(true, Ordering::Release);
        assert!(
            a.try_begin_lookup("after-close.example".into(), 80)
                .is_none()
        );
    }

    #[test]
    fn sweeper_caps_concurrent_udp_associations_and_releases_on_close() {
        let sweeper = Sweeper::with_max(2);
        let c1 = sweeper.try_acquire().expect("slot 1");
        let c2 = sweeper.try_acquire().expect("slot 2");
        assert!(sweeper.try_acquire().is_none(), "cap enforced at 2");
        assert_eq!(sweeper.active_count.load(Ordering::Acquire), 2);

        let a1 = Assoc {
            control: akio_core::fuzzing::conn_inner(),
            client_tcp: "127.0.0.1:1000".parse().unwrap(),
            user: None,
            allow: None,
            destinations: Destinations::Any,
            declared_port: 0,
            client: OnceLock::new(),
            binding: OnceLock::new(),
            local_is_v6: false,
            sent_to: Mutex::new(HashSet::new()),
            sent_to_gen: AtomicU64::new(1),
            decisions: Mutex::new(HashMap::new()),
            resolved: Mutex::new(ResolvedCache::default()),
            inflight: Mutex::new(HashSet::new()),
            last: AtomicU64::new(0),
            active: AtomicBool::new(false),
            idle_ms: 1000,
            closed: AtomicBool::new(false),
            frag_size: None,
            gss: None,
            active_count: Some(c1),
        };
        // Closing twice is idempotent and frees exactly one slot.
        a1.close();
        a1.close();
        assert_eq!(sweeper.active_count.load(Ordering::Acquire), 1);
        let c3 = sweeper.try_acquire().expect("slot freed after close");
        assert!(sweeper.try_acquire().is_none());

        // Dropping an unclosed Assoc also releases its slot via Drop.
        {
            let _a2 = Assoc {
                control: akio_core::fuzzing::conn_inner(),
                client_tcp: "127.0.0.1:1001".parse().unwrap(),
                user: None,
                allow: None,
                destinations: Destinations::Any,
                declared_port: 0,
                client: OnceLock::new(),
                binding: OnceLock::new(),
                local_is_v6: false,
                sent_to: Mutex::new(HashSet::new()),
                sent_to_gen: AtomicU64::new(1),
                decisions: Mutex::new(HashMap::new()),
                resolved: Mutex::new(ResolvedCache::default()),
                inflight: Mutex::new(HashSet::new()),
                last: AtomicU64::new(0),
                active: AtomicBool::new(false),
                idle_ms: 1000,
                closed: AtomicBool::new(false),
                frag_size: None,
                gss: None,
                active_count: Some(c2),
            };
        }
        assert_eq!(sweeper.active_count.load(Ordering::Acquire), 1);
        drop(a1);
        assert_eq!(sweeper.active_count.load(Ordering::Acquire), 1);
        c3.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(sweeper.active_count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn refused_datagram_does_not_refresh_idle_timer() {
        let deny_all: Allow = Arc::new(|_| false);
        let a = Arc::new(Assoc {
            control: akio_core::fuzzing::conn_inner(),
            client_tcp: "127.0.0.1:1000".parse().unwrap(),
            user: None,
            allow: Some(deny_all),
            destinations: Destinations::Any,
            declared_port: 0,
            client: OnceLock::new(),
            binding: OnceLock::new(),
            local_is_v6: false,
            sent_to: Mutex::new(HashSet::new()),
            sent_to_gen: AtomicU64::new(1),
            decisions: Mutex::new(HashMap::new()),
            resolved: Mutex::new(ResolvedCache::default()),
            inflight: Mutex::new(HashSet::new()),
            last: AtomicU64::new(0),
            active: AtomicBool::new(false),
            idle_ms: 100,
            closed: AtomicBool::new(false),
            frag_size: None,
            gss: None,
            active_count: None,
        });
        let mut peer = RelayPeer {
            assoc: a.clone(),
            peer: "127.0.0.1:2000".parse().unwrap(),
            role: PeerRole::Client,
            reasm: Reassembly::default(),
            out_cache_gen: 0,
            out_cache_len: 0,
            out_cache_next: 0,
            out_cache: [None; OUT_CACHE_SIZE],
            remote_allowed_gen: 0,
            remote_client: None,
            hdr_len: 0,
            tx_buf: Vec::new(),
        };
        let mut dgram = Vec::new();
        push_header(&mut dgram, "10.0.0.1:53".parse().unwrap());
        dgram.extend_from_slice(b"blocked");
        // Refused by the allow hook: must not set `active` or keep the association alive.
        peer.on_datagram(&dgram);
        assert!(
            !a.active.load(Ordering::Acquire),
            "refused datagram must not touch idle timer"
        );
        // Malformed datagram also must not set `active`.
        peer.on_datagram(&[0, 0]);
        assert!(
            !a.active.load(Ordering::Acquire),
            "malformed datagram must not touch idle timer"
        );
    }
}
