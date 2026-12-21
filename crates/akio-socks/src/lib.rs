#![forbid(unsafe_code)]
//! Proxies on `akio`: a SOCKS5 / SOCKS4 / SOCKS4a server ([`Socks`]) and an HTTP `CONNECT`
//! proxy ([`connect_proxy`]), both relaying callback to callback with backpressure in both
//! directions: when one side cannot keep up, reading from the other pauses until it drains;
//! and a SOCKS client ([`SocksClient`]).
//!
//! Server: SOCKS5 `CONNECT`, `BIND` and `UDP ASSOCIATE` (RFC 1928; the last two opt-in,
//! [`Socks::bind`], [`Socks::udp_associate`]) with no authentication or username/password
//! (RFC 1929), IPv4, IPv6 and domain names (resolved on the logical pool), UDP fragments
//! reassembled; SOCKS4 and 4a `CONNECT` and `BIND`; HTTP `CONNECT host:port`; an
//! access-control hook over every request ([`Socks::allow`]).
//!
//! Client ([`SocksClient`], ADR-019): SOCKS5 `CONNECT`, `BIND` and `UDP ASSOCIATE`, SOCKS4 and
//! 4a `CONNECT` and `BIND`, on the engine or blocking. The HTTP and WebSocket clients take SOCKS
//! proxies through `akio_ws::proxy::Proxy` (`socks5h://…`) with the same handshake.
//!
//! GSS-API authentication (RFC 1961, method 1; ADR-071), server and client, with the
//! per-message protection levels (integrity, confidentiality) or none: the GSS-API mechanism
//! (Kerberos through the system library, SSPI, ...) is the application's, behind the
//! [`gssapi::GssContext`] trait. With protection, `UDP ASSOCIATE` datagrams are wrapped too
//! (RFC 1961 §5, with the control connection's context), on both sides; the client's blocking
//! `CONNECT` / `BIND` helpers need level none.
//!
//! Linux fast path (opt-in, [`ProxyConfig::sockmap`]): `CONNECT` tunnels (SOCKS and HTTP) are
//! spliced in the kernel with `akio::ebpf::Relay` once the upstream is connected, so their bytes
//! no longer pass through userspace; wherever that is unavailable or unsafe the tunnel relays
//! in userspace as usual.
//!
//! Safe defaults ([`ProxyConfig`]): a handshake must complete (upstream connected) within 10 s,
//! a tunnel with no byte in either direction for 5 minutes is closed, at most 256 KiB of early
//! data is held while the upstream connects, and only public destinations are dialled
//! ([`Destinations::PublicOnly`]): a proxy reachable by others must not become a way into the
//! loopback, link-local (cloud metadata) or private networks behind it. A tunnel's upstream may
//! also be checked once it is open, by the name asked for and both of its addresses
//! ([`ProxyConfig::connected`]), and its connect given a timeout of its own
//! ([`ProxyConfig::connect_timeout`], ADR-119).
//!
//! Guide: [SOCKS and HTTP CONNECT proxies](https://lesismal.github.io/akio/en/protocols/socks.html)
//! (中文: [SOCKS 与 HTTP CONNECT 代理](https://lesismal.github.io/akio/zh-CN/protocols/socks.html)).
#![warn(clippy::unwrap_used)]

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

mod guard;
use guard::Watch;
pub mod gssapi;
mod splice;
use splice::SpliceCtl;
pub use splice::spliced_tunnels;

use akio::relay::{End, Relay, RelayConfig};
use akio::{Acceptor, Conn, EngineRef, Handler};
use akio_core::ConnInner;
use akio_http::{
    BodyEvent, BodyReads, BodyStream, Context, Detached, Headers, Method, Response, Service,
    raw::{RawConn, RawHandler},
};

/// Largest handshake (greeting, authentication or request) buffered before the client is cut
/// off. The largest valid SOCKS5 message is 513 bytes; SOCKS4's user id and 4a's host name are
/// NUL-terminated, so without a bound a client could make the buffer grow forever.
const MAX_HANDSHAKE: usize = 4096;

/// The same while GSS-API tokens are exchanged: one message (64 KiB token) and a little.
const MAX_GSS_HANDSHAKE: usize = 4 + 65_535 + 4096;

/// Most BIND requests waiting for their peer at once: each holds a listener and a thread.
const MAX_BINDS: usize = 64;

/// A BIND slot: decrements the shared count when the request's thread ends.
struct BindSlot(Arc<AtomicUsize>);

impl Drop for BindSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_bind_slot(binds: &Arc<AtomicUsize>) -> Option<BindSlot> {
    let mut current = binds.load(Ordering::Acquire);
    loop {
        if current >= MAX_BINDS {
            return None;
        }
        match binds.compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Some(BindSlot(binds.clone())),
            Err(now) => current = now,
        }
    }
}

/// Queue size on the outgoing side above which reading from the incoming side pauses; also the
/// most early data (sent before the upstream is connected) held for the upstream.
const HIGH_WATER: usize = 256 << 10;

/// Default [`ProxyConfig::handshake_timeout`].
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default [`ProxyConfig::idle_timeout`].
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Which upstream addresses a proxy may dial. Checked on every address, after name resolution
/// (a host name that resolves to a denied address is denied too).
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum Destinations {
    /// Only globally routable unicast addresses: loopback, private (RFC 1918, IPv6 ULA),
    /// carrier-grade NAT, link-local (including the `169.254.169.254` cloud metadata service),
    /// unspecified, multicast, broadcast, documentation and other reserved ranges are denied,
    /// as are IPv4-mapped, 6to4 and NAT64 IPv6 forms of them. The default.
    #[default]
    PublicOnly,
    /// Any address. Use it for a proxy that exists to reach a private network (a bastion), and
    /// restrict who may use it ([`Socks::auth`], a listener bound to a trusted interface).
    Any,
    /// Your own rule: `true` allows the address.
    Custom(Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>),
}

impl std::fmt::Debug for Destinations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Destinations::PublicOnly => f.write_str("PublicOnly"),
            Destinations::Any => f.write_str("Any"),
            Destinations::Custom(_) => f.write_str("Custom(..)"),
        }
    }
}

impl Destinations {
    /// Whether a proxy may dial `addr`.
    pub fn allows(&self, addr: SocketAddr) -> bool {
        let addr = udp::canon(addr);
        match self {
            Destinations::PublicOnly => is_public(addr.ip()),
            Destinations::Any => true,
            Destinations::Custom(f) => f(addr),
        }
    }

    /// Whether [`allows`](Self::allows) is pure (depends only on `addr`), so a positive
    /// decision can be cached per peer on the UDP relay hot path.
    #[inline]
    pub(crate) fn is_deterministic(&self) -> bool {
        matches!(self, Destinations::PublicOnly | Destinations::Any)
    }
}

/// Whether `ip` is a globally routable unicast address ([`Destinations::PublicOnly`]).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            // NAT64 well-known prefix 64:ff9b::/96 embeds the IPv4 address in the last 32 bits.
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public_v4(Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7])));
            }
            // 6to4 2002::/16 embeds it in bits 16..48.
            if s[0] == 0x2002 {
                return is_public_v4(Ipv4Addr::from((u32::from(s[1]) << 16) | u32::from(s[2])));
            }
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || s[..6] == [0; 6] // IPv4-compatible (deprecated) and ::/96
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // local-use NAT64 64:ff9b:1::/48
                || s[..6] == [0, 0, 0, 0, 0xffff, 0] // IPv4-translatable ::ffff:0:0:0/96
                || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo 2001::/32
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10 (deprecated)
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0100 && s[1..4] == [0; 3])) // discard-only 100::/64
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0 // "this network", unspecified
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // carrier-grade NAT 100.64/10
        || (o[0] == 169 && o[1] == 254) // link-local, cloud metadata
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224) // multicast, reserved, broadcast
}

/// Limits and policy of a proxy ([`Socks::config`], [`connect_proxy_with`]).
#[derive(Clone)]
#[non_exhaustive]
pub struct ProxyConfig {
    /// Longest time from accepting the client until its upstream is connected (SOCKS greeting,
    /// authentication, request, name resolution and connect; for `CONNECT`, resolution and
    /// connect). Past it the client is closed. Default 10 s; `None` disables it.
    pub handshake_timeout: Option<Duration>,
    /// A tunnel that moved no byte in either direction for this long is closed (both ends).
    /// Default 5 minutes; `None` disables it. Stalled readers are also bounded by the engine's
    /// `Config::write_timeout`.
    pub idle_timeout: Option<Duration>,
    /// Which addresses may be dialled. Default [`Destinations::PublicOnly`].
    pub destinations: Destinations,
    /// Splice `CONNECT` tunnels in the kernel with this sockmap relay (Linux, privileged, 6.15+
    /// by default; see `akio::ebpf::Relay::new`). Default `None`: userspace relaying. A tunnel
    /// is spliced right after its upstream connects, as its success reply is written, unless
    /// the client already sent data behind its request, the client connection has TLS, or
    /// splicing fails; those relay in userspace. Spliced bytes bypass the engine's write
    /// watermarks; the idle timeout and closing keep working (from the sockets' TCP counters).
    pub sockmap: Option<akio::ebpf::Relay>,
    /// Decides each `CONNECT` tunnel's upstream connection (SOCKS and HTTP) once it is open and
    /// before anything is sent on it or the client hears of it ([`Connected`]), after
    /// [`destinations`](Self::destinations) allowed its address. A refused one is closed, no
    /// other address is tried, and the request fails as not allowed: SOCKS5 reply 2, SOCKS4
    /// `0x5b`, HTTP `502 Bad Gateway`. Default `None`.
    pub connected: Option<Connected>,
    /// Longest time from a `CONNECT` request (SOCKS or HTTP) to its upstream being connected:
    /// name resolution and every address tried. Past it the request fails: SOCKS5 reply 4 (host
    /// unreachable), SOCKS4 `0x5b`, HTTP `504 Gateway Timeout`, and the client is closed once the
    /// reply is sent. Default `None`: only [`handshake_timeout`](Self::handshake_timeout), which
    /// still runs, bounds it.
    pub connect_timeout: Option<Duration>,
    /// Pass a side's end of stream on (ADR-191 phase 3): when the client of an HTTP/1
    /// `CONNECT` or SOCKS `CONNECT`/`BIND` tunnel shuts its send direction (`nc -N`, an
    /// HTTP/1.0 client), the upstream's is shut once what was relayed to it is written, and
    /// the upstream's reply still comes back; the same the other way. The tunnel closes once
    /// both directions ended, or either side closed or reset. Default `true`; `false` closes
    /// both sides at the first end of stream, as before. A spliced tunnel
    /// ([`sockmap`](Self::sockmap)) and a client that sent its end of stream before a SOCKS
    /// request completed close as before. A client that closed rather than half-closed looks
    /// the same until something is sent to it: an upstream that sends nothing and never closes
    /// is bounded by [`idle_timeout`](Self::idle_timeout).
    pub half_close: bool,
}

/// A check of a `CONNECT` tunnel's upstream connection once it is open
/// ([`ProxyConfig::connected`]): given the destination as the client asked for it (an address,
/// or a host name with the address it resolved to in the second argument), the address the
/// connection was opened to and the local address it was opened from (both with IPv4-mapped
/// IPv6 addresses written as IPv4), `true` lets the tunnel go on.
///
/// It sees what a check before the dial cannot: the name a resolved address was asked for, so
/// that a rule may treat an address differently by the name that led to it, and the local
/// address, so that a connection to the host's own address shows as one coming from the address
/// it goes to. It runs on the upstream's I/O thread, so it must not block.
pub type Connected = Arc<dyn Fn(&Dest, SocketAddr, SocketAddr) -> bool + Send + Sync>;

impl Default for ProxyConfig {
    fn default() -> ProxyConfig {
        ProxyConfig {
            handshake_timeout: Some(DEFAULT_HANDSHAKE_TIMEOUT),
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
            destinations: Destinations::PublicOnly,
            sockmap: None,
            connected: None,
            connect_timeout: None,
            half_close: true,
        }
    }
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("handshake_timeout", &self.handshake_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("destinations", &self.destinations)
            .field("sockmap", &self.sockmap)
            .field("connected", &self.connected.as_ref().map(|_| ".."))
            .field("connect_timeout", &self.connect_timeout)
            .field("half_close", &self.half_close)
            .finish()
    }
}

/// The far side of a tunnel: its connection, whose data goes back to the client (the slot
/// derefs to its lock), and the tunnel's relay.
#[derive(Default)]
struct Slot {
    conn: Mutex<Option<Arc<ConnInner>>>,
    /// The relay (client: [`End::A`], upstream: [`End::B`]), set when the upstream opens, before
    /// `conn`: each side forwards through it, paced both ways at [`HIGH_WATER`] (ADR-191). Both
    /// ends are relayed ([`ConnInner::set_relayed`]): this pacing replaces the engine's own write
    /// backpressure, which would stop reading the upstream while it has client data queued for
    /// it; an upstream that only reads once its writes go through (an echo server) would then
    /// wait on us while we wait on it, and the tunnel hang.
    relay: OnceLock<Arc<Relay>>,
    /// What the client sent while the upstream connects (its early data, up to [`HIGH_WATER`]
    /// bytes) and whether its end of stream came meanwhile: passed on by the upstream's
    /// `on_open`, under `conn`'s lock (always taken first), so that it goes out before any
    /// later read of the client's.
    early: Mutex<Early>,
    /// [`ProxyConfig::half_close`] ([`RelayConfig::half_close`] of the relay).
    half_close: bool,
}

#[derive(Default)]
struct Early {
    buf: Vec<u8>,
    eof: bool,
}

/// What became of bytes the client read ([`Slot::client_data`]).
enum ClientData {
    /// The upstream is open: forward them through this relay (and cache it on the handler).
    Up(Arc<Relay>),
    /// Kept for the upstream being dialed.
    Kept,
    /// Past [`HIGH_WATER`] while dialing: the client is cut off.
    Overrun,
    /// No upstream, and none is being dialed for them.
    Dropped,
}

impl Slot {
    fn new(cfg: &ProxyConfig) -> UpstreamSlot {
        Arc::new(Slot {
            half_close: cfg.half_close,
            ..Slot::default()
        })
    }

    /// The client read `data`: forward it to the open upstream, or keep it while `dialing`.
    fn client_data(&self, splice: Option<&SpliceCtl>, data: &[u8], dialing: bool) -> ClientData {
        let g = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_some() {
            return match self.relay.get() {
                Some(r) => ClientData::Up(r.clone()),
                None => ClientData::Dropped,
            };
        }
        if !dialing {
            return ClientData::Dropped;
        }
        if let Some(s) = splice {
            s.mark_early(); // held for the upstream: no splicing
        }
        let mut e = self.early();
        if e.buf.len() + data.len() > HIGH_WATER {
            e.buf = Vec::new();
            return ClientData::Overrun;
        }
        e.buf.extend_from_slice(data);
        ClientData::Kept
    }

    /// The client's end of stream (ADR-191 phase 3): the upstream's send direction is shut
    /// after what was relayed to it, its replies still coming back. While `dialing` it is kept
    /// and passed on once the upstream opens, after the early data. `false` when there is
    /// nothing to pass it to (the caller closes the client as before).
    fn client_eof(&self, splice: Option<&SpliceCtl>, dialing: bool) -> bool {
        if !self.half_close {
            return false;
        }
        let g = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        if g.is_none() {
            if !dialing {
                return false;
            }
            if let Some(s) = splice {
                s.mark_early(); // the kernel's splice cannot half-close
            }
            self.early().eof = true;
            return true;
        }
        drop(g);
        match self.relay.get() {
            Some(r) => {
                r.eof(End::A);
                true
            }
            None => false,
        }
    }

    /// The upstream `up` opened: opens the tunnel's relay, sets the slot and passes on what
    /// the client sent meanwhile.
    fn open(&self, client: &Arc<ConnInner>, up: &Arc<ConnInner>) -> Arc<Relay> {
        let cfg = RelayConfig::default()
            .watermark(HIGH_WATER)
            .half_close(self.half_close);
        let r = Relay::new(client, up, cfg);
        let _ = self.relay.set(r.clone());
        let mut g = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(up.clone());
        let e = std::mem::take(&mut *self.early());
        if !e.buf.is_empty() {
            r.forward(End::A, &e.buf);
        }
        if e.eof {
            r.eof(End::A);
        }
        drop(g);
        r
    }

    fn early(&self) -> std::sync::MutexGuard<'_, Early> {
        self.early.lock().unwrap_or_else(|p| p.into_inner())
    }
}

impl std::ops::Deref for Slot {
    type Target = Mutex<Option<Arc<ConnInner>>>;
    fn deref(&self) -> &Self::Target {
        &self.conn
    }
}

/// How long a spliced side may make no forwarding progress after the other closed.
fn stall(cfg: &ProxyConfig) -> Duration {
    cfg.idle_timeout.unwrap_or(DEFAULT_IDLE_TIMEOUT)
}

/// Payload read in userspace from a side of a spliced tunnel (`from`; `to` is the other side):
/// `true` when it must not be forwarded. While both sides are open it can only be bytes read
/// before the splice took over (an io_uring read completing late), which the kernel may already
/// have overtaken: the tunnel is closed rather than reordered. Once `to` closed, the kernel
/// passes `from`'s data to userspace, where it has nowhere to go.
fn spliced_payload(splice: Option<&SpliceCtl>, from: &Arc<ConnInner>, to: &Arc<ConnInner>) -> bool {
    if !splice.is_some_and(SpliceCtl::is_spliced) {
        return false;
    }
    if to.is_open() {
        from.close();
        to.close();
    }
    true
}

/// Sends the success `reply` to the client, splicing the tunnel first if the fast path is on
/// and safe (its idle timeout then follows the sockets' counters, as no byte reaches the
/// handlers any more).
fn reply_and_splice(
    splice: Option<&SpliceCtl>,
    watch: Option<&Watch>,
    client: &Arc<ConnInner>,
    up: &Arc<ConnInner>,
    reply: &[u8],
) {
    let written = splice.map_or(0, |s| s.try_splice(client, up, reply));
    if written == reply.len() {
        if let Some(w) = watch {
            let (c, u) = (client.clone(), up.clone());
            w.set_probe(Box::new(move || SpliceCtl::activity(&c, &u)));
        }
    } else {
        let _ = client.send(&reply[written..]);
    }
}

/// The far side of a tunnel, shared by the client's session and the upstream's dial.
type UpstreamSlot = Arc<Slot>;

struct Upstream {
    client: Arc<ConnInner>,
    /// Set in `on_open` once the tunnel is settled.
    relay: Option<Arc<Relay>>,
    watch: Option<Arc<Watch>>,
    splice: Option<Arc<SpliceCtl>>,
    stall: Duration,
}

impl Handler for Upstream {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if let Some(s) = &self.splice {
            if spliced_payload(Some(s), c.inner(), &self.client) {
                return;
            }
        }
        if let Some(w) = &self.watch {
            w.touch();
        }
        if let Some(r) = &self.relay {
            r.forward(End::B, data);
        }
    }
    // The upstream's end of stream goes on to the client after what it relayed (ADR-191
    // phase 3); the client may go on sending. A spliced tunnel closes as before.
    fn on_eof(&mut self, c: &Conn<Self>) {
        match &self.relay {
            Some(r) if !self.splice.as_deref().is_some_and(SpliceCtl::is_spliced) => {
                r.eof(End::B);
            }
            _ => c.inner().close_after_responses(),
        }
    }
    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        match &self.splice {
            Some(s) if s.is_spliced() => {
                s.close_after_forward(false, &self.client, self.stall);
            }
            _ => self.client.close_after_send(),
        }
    }
}

/// Runs when the upstream connection is established (on its I/O thread).
type OnUp = Box<dyn FnOnce(&Arc<ConnInner>) + Send>;

/// Why a `CONNECT` tunnel's upstream was not connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The name did not resolve.
    Unresolved,
    /// No address could be connected to.
    Unreachable,
    /// The destination's addresses are not allowed ([`ProxyConfig::destinations`]), or the
    /// connection was refused once open ([`ProxyConfig::connected`]).
    Refused,
    /// [`ProxyConfig::connect_timeout`] passed.
    TimedOut,
    /// The resolver's queue is full (HTTP `CONNECT`).
    Busy,
}

/// Tells the client why its tunnel failed.
type OnFail = Box<dyn FnOnce(Failure) + Send>;

/// The outcome of one tunnel's dial, settled once: by the first upstream connection that opens
/// and passes [`ProxyConfig::connected`] (`on_up`), or by a failure or the connect timeout
/// (`on_fail`), whichever comes first; the other never runs.
struct Pending(Mutex<Option<(OnUp, OnFail)>>);

impl Pending {
    fn new(on_up: OnUp, on_fail: OnFail) -> Arc<Pending> {
        Arc::new(Pending(Mutex::new(Some((on_up, on_fail)))))
    }

    fn settle(&self) -> Option<(OnUp, OnFail)> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    /// Fails the tunnel, unless it is settled already.
    fn fail(&self, why: Failure) {
        if let Some((_, f)) = self.settle() {
            f(why);
        }
    }
}

/// What decides a tunnel's upstream once open: the check, and the destination asked for.
type Check = (Connected, Arc<Dest>);

struct UpstreamAcceptor {
    client: Arc<ConnInner>,
    slot: UpstreamSlot,
    pending: Arc<Pending>,
    check: Option<Check>,
    watch: Option<Arc<Watch>>,
    splice: Option<Arc<SpliceCtl>>,
    stall: Duration,
}

impl Acceptor for UpstreamAcceptor {
    type Handler = Upstream;
    fn on_open(&self, c: &Conn<Upstream>) -> Upstream {
        c.inner().set_relayed(true);
        let mut handler = Upstream {
            client: self.client.clone(),
            relay: None,
            watch: self.watch.clone(),
            splice: self.splice.clone(),
            stall: self.stall,
        };
        if let Some((check, dest)) = &self.check {
            if !check(dest, udp::canon(c.peer_addr()), udp::canon(c.local_addr())) {
                // The reply goes out before this connection's close closes the client.
                self.pending.fail(Failure::Refused);
                c.close();
                return handler;
            }
        }
        // Settled already: the connect timeout passed, or the client is gone.
        let Some((up, _)) = self.pending.settle() else {
            c.close();
            return handler;
        };
        if !self.client.is_open() {
            c.close(); // the client went while we dialed
            return handler;
        }
        handler.relay = Some(self.slot.open(&self.client, c.inner()));
        if let Some(w) = &self.watch {
            w.established();
        }
        up(c.inner());
        handler
    }

    // The engine shuts down (a follow-up of akit's A301): the tunnel ends once what was
    // relayed to the upstream is written; its close closes the client after what it relayed
    // back.
    fn on_shutdown(&self, c: &Conn<Upstream>) {
        c.close_after_send();
    }
}

/// What one session needs to dial its upstream.
#[derive(Clone)]
struct DialCtx {
    client: Arc<ConnInner>,
    slot: UpstreamSlot,
    watch: Option<Arc<Watch>>,
    splice: Option<Arc<SpliceCtl>>,
    /// How long a spliced side may make no progress forwarding before it is closed anyway.
    stall: Duration,
    /// [`ProxyConfig::connected`] and the destination asked for.
    check: Option<Check>,
}

/// Starts the connect timeout of a tunnel whose request came now: past `timeout`, `pending`
/// fails as timed out.
fn time_connect(watch: Option<&Watch>, timeout: Option<Duration>, pending: &Arc<Pending>) {
    if let (Some(w), Some(_)) = (watch, timeout) {
        let p = pending.clone();
        w.connecting(Box::new(move || p.fail(Failure::TimedOut)));
    }
}

/// Addresses to dial in order without allocating a `Vec` + `Arc` for the single-IP case.
#[derive(Clone)]
enum DialAddrs {
    One(SocketAddr),
    Many(Arc<Vec<SocketAddr>>),
}

impl DialAddrs {
    fn get(&self, i: usize) -> Option<SocketAddr> {
        match self {
            DialAddrs::One(a) => (i == 0).then_some(*a),
            DialAddrs::Many(v) => v.get(i).copied(),
        }
    }
}

/// Dials a single address for `client` without heap-allocating an address list.
fn dial_one(engine: &EngineRef, addr: SocketAddr, ctx: DialCtx, pending: Arc<Pending>) {
    try_dial(engine.get(), DialAddrs::One(addr), 0, ctx, pending);
}

/// Dials the addresses in order for `client`; `pending` settles on the first that connects
/// (and passes the check), or fails when none does.
fn dial(engine: &EngineRef, addrs: Vec<SocketAddr>, ctx: DialCtx, pending: Arc<Pending>) {
    let addrs = if addrs.len() == 1 {
        DialAddrs::One(addrs[0])
    } else {
        DialAddrs::Many(Arc::new(addrs))
    };
    try_dial(engine.get(), addrs, 0, ctx, pending);
}

fn try_dial(
    engine: Option<Arc<akio::Engine>>,
    addrs: DialAddrs,
    i: usize,
    ctx: DialCtx,
    pending: Arc<Pending>,
) {
    if !ctx.client.is_open() {
        return; // the client gave up (or timed out) while we were dialling
    }
    let (Some(e), Some(addr)) = (engine, addrs.get(i)) else {
        return pending.fail(Failure::Unreachable);
    };
    let acceptor = UpstreamAcceptor {
        client: ctx.client.clone(),
        slot: ctx.slot.clone(),
        pending: pending.clone(),
        check: ctx.check.clone(),
        watch: ctx.watch.clone(),
        splice: ctx.splice.clone(),
        stall: ctx.stall,
    };
    let e2 = e.clone();
    e.dial(addr, acceptor, move |_err| {
        try_dial(Some(e2), addrs, i + 1, ctx, pending);
    });
}

mod client;
mod frag;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzzing;
mod udp;

pub use client::{
    BlockingBind, BlockingUdp, DEFAULT_BIND_TIMEOUT, DEFAULT_CLIENT_HANDSHAKE_TIMEOUT,
    ProxyRefused, SocksClient, UdpAssociation, Version,
};

// ---- SOCKS ---------------------------------------------------------------------------------

/// Username/password check for SOCKS5.
pub type Auth = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Per-client failed username/password attempts, with an exponential lockout.
///
/// The callback receives only the credentials; the server tracks failures by the client's
/// address so repeated guesses cannot be unlimited.
struct AuthThrottle {
    state: Mutex<HashMap<IpAddr, AuthFail>>,
}

#[derive(Clone, Copy)]
struct AuthFail {
    fails: u32,
    blocked_until: Option<Instant>,
    last: Instant,
}

impl AuthThrottle {
    /// Failures allowed before the first lockout; the lockout then doubles per failure.
    const AFTER: u32 = 5;
    const BASE: Duration = Duration::from_millis(250);
    const MAX_BACKOFF: Duration = Duration::from_secs(30);
    const MAX_TRACKED: usize = 4096;

    fn new() -> Arc<AuthThrottle> {
        Arc::new(AuthThrottle {
            state: Mutex::new(HashMap::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, AuthFail>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether `ip` may try the credentials now.
    fn allow(&self, ip: IpAddr, now: Instant) -> bool {
        let mut state = self.lock();
        match state.get_mut(&ip) {
            Some(s) => {
                if s.blocked_until.is_some_and(|until| now < until) {
                    return false;
                }
                s.blocked_until = None;
                true
            }
            None => true,
        }
    }

    /// Counts a failed check and starts (or lengthens) the lockout once [`Self::AFTER`] is hit.
    fn failed(&self, ip: IpAddr, now: Instant) {
        let mut state = self.lock();
        if !state.contains_key(&ip) && state.len() >= Self::MAX_TRACKED {
            // Bound the table: drop an entry whose lockout is over and that has been idle
            // longest, else the oldest entry.
            let idle = state
                .iter()
                .filter(|(_, s)| s.blocked_until.is_none_or(|until| now >= until))
                .min_by_key(|(_, s)| s.last)
                .map(|(&ip, _)| ip);
            let victim =
                idle.or_else(|| state.iter().min_by_key(|(_, s)| s.last).map(|(&ip, _)| ip));
            if let Some(victim) = victim {
                state.remove(&victim);
            }
        }
        let s = state.entry(ip).or_insert(AuthFail {
            fails: 0,
            blocked_until: None,
            last: now,
        });
        s.fails = s.fails.saturating_add(1);
        s.last = now;
        if s.fails >= Self::AFTER {
            let shift = (s.fails - Self::AFTER).min(16);
            let delay = Self::BASE
                .saturating_mul(1u32 << shift)
                .min(Self::MAX_BACKOFF);
            s.blocked_until = Some(now + delay);
        }
    }

    fn succeeded(&self, ip: IpAddr) {
        self.lock().remove(&ip);
    }
}

/// Access-control hook: whether a [`Request`] may proceed.
pub type Allow = Arc<dyn Fn(&Request<'_>) -> bool + Send + Sync>;

/// GSS-API settings of a server.
struct GssServer {
    factory: gssapi::ServerFactory,
    min: gssapi::Protection,
    max: gssapi::Protection,
}

/// What a SOCKS client asks for, as the access-control hook ([`Socks::allow`]) sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Command {
    /// `CONNECT` (SOCKS5, SOCKS4, 4a): a TCP connection to the destination.
    Connect,
    /// `BIND` (SOCKS5, SOCKS4, 4a): accept one TCP connection from the destination (the
    /// address the client expects it from).
    Bind,
    /// SOCKS5 `UDP ASSOCIATE`: open a UDP relay. The destination is the address the client
    /// says it will send from (often `0.0.0.0:0`).
    UdpAssociate,
    /// One destination of a UDP association's datagrams: asked once per destination and
    /// association, before the first datagram to it is relayed.
    UdpDatagram,
}

/// A destination: an address, or a host name the server resolves.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Dest {
    /// An IPv4 or IPv6 address and port.
    Addr(SocketAddr),
    /// A host name (not resolved yet) and port.
    Name(String, u16),
}

impl Dest {
    /// The port.
    pub fn port(&self) -> u16 {
        match self {
            Dest::Addr(a) => a.port(),
            Dest::Name(_, p) => *p,
        }
    }
}

impl From<SocketAddr> for Dest {
    fn from(a: SocketAddr) -> Dest {
        Dest::Addr(a)
    }
}

impl std::fmt::Display for Dest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Dest::Addr(a) => write!(f, "{a}"),
            Dest::Name(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

/// A request checked by the access-control hook ([`Socks::allow`]).
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    version: u8,
    client: SocketAddr,
    user: Option<&'a str>,
    command: Command,
    dest: &'a Dest,
}

impl<'a> Request<'a> {
    /// The SOCKS version: 5, or 4 (SOCKS4 and 4a).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The client's address: its TCP control connection's peer, or the client a PROXY header
    /// names when akio-mux's `proxy::ProxyProtocol` layer took one from a trusted proxy in front
    /// of the server (ADR-119).
    pub fn client(&self) -> SocketAddr {
        self.client
    }

    /// The SOCKS5 user name, when authentication is on ([`Socks::auth`]), or the GSS-API
    /// peer's name ([`gssapi::GssContext::peer_name`]); the SOCKS4 user id otherwise, if not
    /// empty.
    pub fn user(&self) -> Option<&'a str> {
        self.user
    }

    /// What is asked.
    pub fn command(&self) -> Command {
        self.command
    }

    /// The destination (see [`Command`] for what it is per command).
    pub fn dest(&self) -> &'a Dest {
        self.dest
    }
}

/// A SOCKS5/4/4a server. Serve it on a listener (`Listener::tcp(..).serve(socks)`); set the
/// [`EngineRef`] once the engine is built so it can dial upstream.
///
/// `CONNECT` is always available; SOCKS5 `BIND` ([`bind`](Self::bind)) and `UDP ASSOCIATE`
/// ([`udp_associate`](Self::udp_associate)) are off until enabled, and every command goes
/// through the access-control hook ([`allow`](Self::allow)) when one is set.
pub struct Socks {
    engine: EngineRef,
    auth: Option<Auth>,
    auth_throttle: Arc<AuthThrottle>,
    binds: Arc<AtomicUsize>,
    gss: Option<Arc<GssServer>>,
    allow: Option<Allow>,
    allow_socks4: bool,
    cfg: Arc<ProxyConfig>,
    bind: bool,
    udp: bool,
    bind_timeout: Duration,
    udp_idle: Duration,
    udp_frag: Option<usize>,
    sweeper: Arc<udp::Sweeper>,
}

impl std::fmt::Debug for Socks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks")
            .field("bind", &self.bind)
            .field("udp_associate", &self.udp)
            .finish_non_exhaustive()
    }
}

impl Socks {
    /// A server that dials through `engine`.
    pub fn new(engine: EngineRef) -> Socks {
        Socks {
            engine,
            auth: None,
            auth_throttle: AuthThrottle::new(),
            binds: Arc::new(AtomicUsize::new(0)),
            gss: None,
            allow: None,
            allow_socks4: true,
            cfg: Arc::new(ProxyConfig::default()),
            bind: false,
            udp: false,
            bind_timeout: Duration::from_secs(60),
            udp_idle: Duration::from_secs(120),
            udp_frag: None,
            sweeper: udp::Sweeper::new(),
        }
    }

    /// Replaces the limits and destination policy (default [`ProxyConfig::default`]).
    #[must_use]
    pub fn config(mut self, cfg: ProxyConfig) -> Socks {
        self.cfg = Arc::new(cfg);
        self
    }

    /// Sets [`ProxyConfig::destinations`].
    #[must_use]
    pub fn destinations(mut self, d: Destinations) -> Socks {
        Arc::make_mut(&mut self.cfg).destinations = d;
        self
    }

    /// Sets [`ProxyConfig::half_close`]: whether a side's end of stream is passed on.
    #[must_use]
    pub fn half_close(mut self, on: bool) -> Socks {
        Arc::make_mut(&mut self.cfg).half_close = on;
        self
    }

    /// Sets [`ProxyConfig::sockmap`]: splice `CONNECT` tunnels in the kernel with `relay`.
    #[must_use]
    pub fn sockmap(mut self, relay: akio::ebpf::Relay) -> Socks {
        Arc::make_mut(&mut self.cfg).sockmap = Some(relay);
        self
    }

    /// Requires SOCKS5 username/password authentication (and turns SOCKS4, which has none, off).
    ///
    /// Failed checks are throttled per client address: after 5 failures the address is refused
    /// the authentication-failure reply without calling the check again, for a lockout that
    /// doubles on each further failure (250 ms, up to 30 s). A successful check clears it.
    #[must_use]
    pub fn auth(mut self, check: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> Socks {
        self.auth = Some(Arc::new(check));
        self.allow_socks4 = false;
        self
    }

    /// Accepts GSS-API authentication (RFC 1961, method 1) and turns SOCKS4 off. `factory` makes
    /// the acceptor's security context of each connection, on the logical pool (it may load a
    /// keytab); `levels` are the per-message protection levels granted: a client asking for
    /// less than the lowest gets the lowest, one asking for more than the highest gets the
    /// highest (`Protection::None..=Protection::Confidentiality` grants what is asked; a range
    /// whose end is below its start grants the start). With [`auth`](Self::auth) as well,
    /// a client may use either; without, no-authentication is no longer accepted. The
    /// context's [`peer_name`](gssapi::GssContext::peer_name) is the [`Request::user`] the
    /// access-control hook sees.
    ///
    /// Protection levels other than none need the session's own transport: serve the server
    /// on a plain TCP listener (not inside TLS), else such clients are refused. At those
    /// levels a `UDP ASSOCIATE` relay wraps and unwraps every datagram exchanged with the
    /// client (RFC 1961 §5; one encapsulated-data message per datagram, the control
    /// connection's context; datagrams that do not unwrap are dropped), and the `sockmap` fast
    /// path does not apply to their tunnels.
    #[must_use]
    pub fn gssapi(
        mut self,
        factory: impl Fn() -> std::io::Result<Box<dyn gssapi::GssContext>> + Send + Sync + 'static,
        levels: std::ops::RangeInclusive<gssapi::Protection>,
    ) -> Socks {
        let (min, max) = levels.into_inner();
        self.gss = Some(Arc::new(GssServer {
            factory: Arc::new(factory),
            min,
            max: max.max(min),
        }));
        self.allow_socks4 = false;
        self
    }

    /// Access control: `check` decides whether each request may proceed, after
    /// authentication and before anything is dialed, bound or resolved. A refused SOCKS5
    /// request gets reply 2 ("connection not allowed by ruleset"), a refused SOCKS4 one 0x5b,
    /// and a refused UDP destination has its datagrams dropped. Destinations given as host
    /// names are checked as names ([`Dest::Name`]); resolve them in the hook to check
    /// addresses.
    ///
    /// ```
    /// use akio_socks::{Command, Dest, Socks};
    /// let socks = Socks::new(akio::EngineRef::new())
    ///     .udp_associate(true)
    ///     .allow(|r| match r.dest() {
    ///         // No proxied traffic to the loopback interface, except UDP ASSOCIATE's
    ///         // own client address.
    ///         Dest::Addr(a) => r.command() == Command::UdpAssociate || !a.ip().is_loopback(),
    ///         Dest::Name(host, _) => host != "localhost",
    ///     });
    /// # let _ = socks;
    /// ```
    #[must_use]
    pub fn allow(mut self, check: impl Fn(&Request<'_>) -> bool + Send + Sync + 'static) -> Socks {
        self.allow = Some(Arc::new(check));
        self
    }

    /// Enables `BIND`, SOCKS5 and SOCKS4/4a (off by default): the server listens on a new port
    /// of the address the client reached it on, replies with it, accepts one connection (from
    /// the requested address's IP, unless that is unspecified or a host name), replies again
    /// with the peer's address and relays. Gives up after [`bind_timeout`](Self::bind_timeout).
    /// SOCKS4 replies carry IPv4 only: a SOCKS4 `BIND` reaching the server over IPv6 is
    /// refused.
    #[must_use]
    pub fn bind(mut self, enabled: bool) -> Socks {
        self.bind = enabled;
        self
    }

    /// How long a `BIND` waits for the incoming connection (default 60 s).
    #[must_use]
    pub fn bind_timeout(mut self, timeout: Duration) -> Socks {
        self.bind_timeout = timeout;
        self
    }

    /// Enables SOCKS5 `UDP ASSOCIATE` (off by default): each association gets its own UDP
    /// socket on the address the client reached the server on. The engine needs UDP I/O
    /// threads (`EngineBuilder::udp_client_threads`, or a UDP listener); without them the
    /// request fails with reply 1. Fragmented datagrams (non-zero `FRAG`) are reassembled:
    /// in order, one sequence per association, at most 65,507 bytes, within 5 s.
    #[must_use]
    pub fn udp_associate(mut self, enabled: bool) -> Socks {
        self.udp = enabled;
        self
    }

    /// How long a UDP association lasts without a datagram in either direction (default
    /// 120 s); it then ends with its control connection. Checked every 250 ms.
    #[must_use]
    pub fn udp_idle_timeout(mut self, timeout: Duration) -> Socks {
        self.udp_idle = timeout;
        self
    }

    /// Sends datagrams from remote hosts to the client in fragments (RFC 1928 `FRAG`) when
    /// they are larger than `size` bytes, for paths whose MTU the client knows to be small.
    /// `None` (the default) sends every datagram whole, which every client understands; not
    /// all clients reassemble fragments. Raised to 516 bytes when smaller, so that any
    /// datagram fits in the 127 fragments a sequence may have.
    #[must_use]
    pub fn udp_fragment_size(mut self, size: Option<usize>) -> Socks {
        self.udp_frag = size.map(|s| s.max(frag::MIN_FRAGMENT));
        self
    }
}

enum St {
    Greeting,
    Auth,
    /// GSS-API: waiting for the client's next establishment token.
    GssAuth,
    /// GSS-API: an establishment step runs on the pool.
    GssWait,
    /// GSS-API: waiting for the protection-level message.
    GssProt,
    Request,
    Socks4,
    /// Waiting for the upstream connection.
    Connecting,
    /// `BIND`: waiting for the incoming connection.
    Binding,
    /// `UDP ASSOCIATE`: the control connection only waits to be closed.
    Associated,
    Relaying,
}

/// One client of the SOCKS server.
pub struct SocksSession {
    engine: EngineRef,
    auth: Option<Auth>,
    auth_throttle: Arc<AuthThrottle>,
    binds: Arc<AtomicUsize>,
    gss: Option<Arc<GssServer>>,
    /// In a mutex only to keep the session `Sync`; reached through `&mut self` (`get_mut`).
    gss_ctx: Mutex<Option<Box<dyn gssapi::GssContext>>>,
    /// The protection agreed over GSS-API (none otherwise).
    protection: gssapi::Protection,
    allow: Option<Allow>,
    allow_socks4: bool,
    bind: bool,
    udp: bool,
    bind_timeout: Duration,
    udp_idle: Duration,
    udp_frag: Option<usize>,
    sweeper: Arc<udp::Sweeper>,
    user: Option<String>,
    st: St,
    buf: Vec<u8>,
    /// Cached relay once the upstream is open: client `on_data` forwards directly without
    /// locking `upstream.conn` or cloning `Arc<ConnInner>` per chunk.
    relay: Option<Arc<Relay>>,
    upstream: UpstreamSlot,
    cfg: Arc<ProxyConfig>,
    watch: Option<Arc<Watch>>,
    assoc: Option<Arc<udp::Assoc>>,
    bind_cancel: Option<Arc<AtomicBool>>,
    splice: Option<Arc<SpliceCtl>>,
}

impl std::fmt::Debug for SocksSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksSession").finish_non_exhaustive()
    }
}

impl Acceptor for Socks {
    type Handler = SocksSession;
    fn on_open(&self, c: &Conn<SocksSession>) -> SocksSession {
        let upstream = Slot::new(&self.cfg);
        let watch = Watch::start(
            c.inner(),
            &upstream,
            self.cfg.handshake_timeout,
            self.cfg.idle_timeout,
            self.cfg.connect_timeout,
        );
        SocksSession {
            engine: self.engine.clone(),
            auth: self.auth.clone(),
            auth_throttle: self.auth_throttle.clone(),
            binds: self.binds.clone(),
            gss: self.gss.clone(),
            gss_ctx: Mutex::new(None),
            protection: gssapi::Protection::None,
            allow: self.allow.clone(),
            allow_socks4: self.allow_socks4,
            bind: self.bind,
            udp: self.udp,
            bind_timeout: self.bind_timeout,
            udp_idle: self.udp_idle,
            udp_frag: self.udp_frag,
            sweeper: self.sweeper.clone(),
            user: None,
            st: St::Greeting,
            buf: Vec::new(),
            relay: None,
            upstream,
            cfg: self.cfg.clone(),
            watch,
            assoc: None,
            bind_cancel: None,
            splice: SpliceCtl::new(self.cfg.sockmap.as_ref()),
        }
    }

    // The engine shuts down (a follow-up of akit's A301): a session still negotiating is
    // refused (its connection closed), a tunnel ends once what was relayed to the client is
    // written (its close closes the upstream after what it relayed there), a BIND waiting for
    // its connection and a UDP association end with the control connection. Without it an
    // open session held `Engine::wait` until `shutdown_timeout`.
    fn on_shutdown(&self, c: &Conn<SocksSession>) {
        c.close_after_send();
    }

    fn transport(&self) -> Option<Box<dyn akio::Transport>> {
        // Pass-through until a GSS-API client agrees on per-message protection.
        self.gss
            .as_ref()
            .map(|_| Box::new(gssapi::GssLayer::passthrough()) as Box<dyn akio::Transport>)
    }
}

/// SOCKS5 reply codes.
const REP_OK: u8 = 0;
const REP_FAILURE: u8 = 1;
const REP_NOT_ALLOWED: u8 = 2;
const REP_UNREACHABLE: u8 = 4;
const REP_REFUSED: u8 = 5;
const REP_CMD: u8 = 7;
const REP_ATYP: u8 = 8;

/// SOCKS4 "rejected or failed".
const SOCKS4_FAIL: [u8; 8] = [0, 0x5b, 0, 0, 0, 0, 0, 0];

/// Appends `ATYP ADDR PORT` for `a`.
pub(crate) fn push_addr(out: &mut Vec<u8>, a: SocketAddr) {
    match a {
        SocketAddr::V6(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
    }
    out.extend_from_slice(&a.port().to_be_bytes());
}

/// Parses `ADDR PORT` of address type `atyp` from `b`: the destination and the bytes used.
/// `None` when `b` is too short or `atyp` unknown.
pub(crate) fn parse_addr(atyp: u8, b: &[u8]) -> Option<(Dest, usize)> {
    match atyp {
        1 => {
            let b: &[u8; 6] = b.get(..6)?.try_into().ok()?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Some((Dest::Addr(SocketAddr::new(IpAddr::V4(ip), port)), 6))
        }
        4 => {
            let b: &[u8; 18] = b.get(..18)?.try_into().ok()?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Some((
                Dest::Addr(udp::canon(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(o)),
                    port,
                ))),
                18,
            ))
        }
        3 => {
            let l = *b.first()? as usize;
            let rest = b.get(1..3 + l)?;
            let host = String::from_utf8_lossy(&rest[..l]).into_owned();
            let port = u16::from_be_bytes([rest[l], rest[l + 1]]);
            Some((Dest::Name(host, port), 3 + l))
        }
        _ => None,
    }
}

/// A `BIND` reply: success with `addr`, or a failure (`REP_FAILURE` / SOCKS4 0x5b; `denied`:
/// `REP_NOT_ALLOWED`).
fn bind_reply(v5: bool, addr: Option<SocketAddr>, denied: bool) -> Vec<u8> {
    match (v5, addr) {
        (true, Some(a)) => socks5_reply(REP_OK, Some(a)),
        (true, None) => socks5_reply(if denied { REP_NOT_ALLOWED } else { REP_FAILURE }, None),
        (false, Some(SocketAddr::V4(a))) => {
            let mut r = vec![0, 0x5a];
            r.extend_from_slice(&a.port().to_be_bytes());
            r.extend_from_slice(&a.ip().octets());
            r
        }
        (false, _) => SOCKS4_FAIL.to_vec(),
    }
}

/// Encodes a SOCKS5 reply onto the stack (10 bytes for IPv4/none, 22 for IPv6).
fn encode_socks5_reply(code: u8, bound: Option<SocketAddr>) -> ([u8; 22], usize) {
    let mut out = [0u8; 22];
    out[0] = 5;
    out[1] = code;
    out[2] = 0;
    match bound {
        Some(SocketAddr::V4(a)) => {
            out[3] = 1;
            out[4..8].copy_from_slice(&a.ip().octets());
            out[8..10].copy_from_slice(&a.port().to_be_bytes());
            (out, 10)
        }
        Some(SocketAddr::V6(a)) => {
            out[3] = 4;
            out[4..20].copy_from_slice(&a.ip().octets());
            out[20..22].copy_from_slice(&a.port().to_be_bytes());
            (out, 22)
        }
        None => {
            out[3] = 1;
            (out, 10)
        }
    }
}

fn socks5_reply(code: u8, bound: Option<SocketAddr>) -> Vec<u8> {
    let (buf, n) = encode_socks5_reply(code, bound);
    buf[..n].to_vec()
}

impl SocksSession {
    fn fail(&mut self, c: &Conn<Self>, reply: Vec<u8>) {
        let _ = c.send_owned(reply);
        c.close_after_send();
        self.st = St::Relaying; // ignore anything else
    }

    fn fail_bytes(&mut self, c: &Conn<Self>, reply: &[u8]) {
        let _ = c.send(reply);
        c.close_after_send();
        self.st = St::Relaying; // ignore anything else
    }

    /// Asks the access-control hook.
    fn allowed(&self, c: &Conn<Self>, version: u8, command: Command, dest: &Dest) -> bool {
        self.allow.as_ref().is_none_or(|f| {
            f(&Request {
                version,
                client: udp::canon(akio_mux::proxy::client_addr(c)),
                user: self.user.as_deref(),
                command,
                dest,
            })
        })
    }

    fn connect(&mut self, c: &Conn<Self>, target: Dest, v5: bool) {
        if let Dest::Addr(a) = target {
            if !self.cfg.destinations.allows(a) {
                if v5 {
                    let (buf, n) = encode_socks5_reply(REP_NOT_ALLOWED, None);
                    return self.fail_bytes(c, &buf[..n]);
                }
                return self.fail_bytes(c, &SOCKS4_FAIL);
            }
        }
        self.st = St::Connecting;
        c.inner().set_relayed(true);
        c.hold_reads(true);
        let engine = self.engine.clone();
        if !self.buf.is_empty() {
            // Bytes behind the request go first, through userspace, once the upstream opens.
            let early = std::mem::take(&mut self.buf);
            let _ = self
                .upstream
                .client_data(self.splice.as_deref(), &early, true);
        } else if self.buf.capacity() > 0 {
            self.buf = Vec::new();
        }
        let ctx = DialCtx {
            client: c.inner().clone(),
            slot: self.upstream.clone(),
            watch: self.watch.clone(),
            splice: self.splice.clone(),
            stall: stall(&self.cfg),
            check: self
                .cfg
                .connected
                .clone()
                .map(|f| (f, Arc::new(target.clone()))),
        };
        let client = c.inner().clone();
        let (splice, watch) = (self.splice.clone(), self.watch.clone());
        let ok_reply = move |up: &Arc<ConnInner>| {
            if v5 {
                let (buf, n) = encode_socks5_reply(REP_OK, Some(up.local_addr()));
                reply_and_splice(splice.as_deref(), watch.as_deref(), &client, up, &buf[..n]);
            } else {
                const SOCKS4_OK: [u8; 8] = [0, 0x5a, 0, 0, 0, 0, 0, 0];
                reply_and_splice(splice.as_deref(), watch.as_deref(), &client, up, &SOCKS4_OK);
            }
            client.hold_reads(false);
        };
        let client2 = c.inner().clone();
        let fail = move |why: Failure| {
            if !v5 {
                let _ = client2.send(&SOCKS4_FAIL);
            } else {
                let code = match why {
                    Failure::Refused => REP_NOT_ALLOWED,
                    Failure::Unresolved | Failure::TimedOut => REP_UNREACHABLE,
                    Failure::Busy => REP_FAILURE,
                    Failure::Unreachable => REP_REFUSED,
                };
                let (buf, n) = encode_socks5_reply(code, None);
                let _ = client2.send(&buf[..n]);
            }
            client2.close_after_send();
        };
        let pending = Pending::new(Box::new(ok_reply), Box::new(fail));
        time_connect(self.watch.as_deref(), self.cfg.connect_timeout, &pending);
        match target {
            Dest::Addr(a) => dial_one(&engine, a, ctx, pending),
            Dest::Name(host, port) => {
                let p = pending.clone();
                let cfg = self.cfg.clone();
                let alive = ctx.client.clone();
                let cancelled: guard::Cancelled = Arc::new(move || !alive.is_open());
                let deadline = cfg
                    .connect_timeout
                    .or(cfg.handshake_timeout)
                    .map(|d| Instant::now() + d);
                // Name resolution may block: run it on the proxy's bounded, deadline-aware
                // resolver threads rather than the engine's shared logical pool.
                let queued = guard::resolve(
                    host,
                    port,
                    deadline,
                    cancelled,
                    Box::new(move |res| {
                        if !ctx.client.is_open() {
                            return;
                        }
                        match res {
                            Ok(addrs) if !addrs.is_empty() => {
                                let allowed: Vec<SocketAddr> = addrs
                                    .into_iter()
                                    .filter(|a| cfg.destinations.allows(*a))
                                    .collect();
                                if allowed.is_empty() {
                                    return p.fail(Failure::Refused);
                                }
                                dial(&engine, allowed, ctx, p);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                p.fail(Failure::Busy);
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                                p.fail(Failure::TimedOut);
                            }
                            _ => p.fail(Failure::Unresolved),
                        }
                    }),
                );
                if queued.is_err() {
                    pending.fail(Failure::Busy);
                }
            }
        }
    }

    /// `BIND` (SOCKS5, or SOCKS4 when `!v5`): listen, reply with the port, accept one
    /// connection (on a thread of its own, polling so that it notices the client leaving),
    /// adopt it into the engine, reply with the peer and relay.
    fn bind(&mut self, c: &Conn<Self>, expected: Dest, v5: bool) {
        // The destination policy applies to the peer BIND waits for: a stated address must be
        // allowed, and a connection from a denied address is never taken.
        if let Dest::Addr(a) = expected {
            if !a.ip().is_unspecified() && !self.cfg.destinations.allows(a) {
                return self.fail(c, bind_reply(v5, None, true));
            }
        }
        let Some(engine) = self.engine.get() else {
            return self.fail(c, bind_reply(v5, None, false));
        };
        let local = SocketAddr::new(udp::canon(c.local_addr()).ip(), 0);
        // SOCKS4 replies carry IPv4 addresses only.
        if !v5 && !local.is_ipv4() {
            return self.fail(c, bind_reply(v5, None, false));
        }
        let Some(bind_slot) = try_bind_slot(&self.binds) else {
            return self.fail(c, bind_reply(v5, None, false));
        };
        let listener = match std::net::TcpListener::bind(local) {
            Ok(l) if l.set_nonblocking(true).is_ok() => l,
            _ => return self.fail(c, bind_reply(v5, None, false)),
        };
        let Ok(bound) = listener.local_addr() else {
            return self.fail(c, bind_reply(v5, None, false));
        };
        self.st = St::Binding;
        c.inner().set_relayed(true);
        let _ = c.send_owned(bind_reply(v5, Some(udp::canon(bound)), false));
        // The handshake is over; `bind_timeout` bounds the wait, the idle timeout what follows.
        if let Some(w) = &self.watch {
            w.established();
        }
        let destinations = self.cfg.destinations.clone();
        let watch = self.watch.clone();
        // Only a connection from the expected IP is taken (any, when it is unspecified or a
        // name: the client usually does not know where the peer connects from).
        let want_ip = match expected {
            Dest::Addr(a) if !a.ip().is_unspecified() => Some(udp::canon(a).ip()),
            _ => None,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        self.bind_cancel = Some(cancel.clone());
        let client = c.inner().clone();
        let slot = self.upstream.clone();
        let deadline = Instant::now() + self.bind_timeout;
        let spawned = std::thread::Builder::new()
            .name("akio-socks-bind".into())
            .spawn(move || {
                let _bind_slot = bind_slot;
                let stream = loop {
                    if cancel.load(Ordering::Acquire) {
                        return;
                    }
                    match listener.accept() {
                        Ok((s, peer))
                            if want_ip.is_none_or(|ip| udp::canon(peer).ip() == ip)
                                && destinations.allows(udp::canon(peer)) =>
                        {
                            break s;
                        }
                        Ok(_) => {} // someone else: dropped
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                let _ = client.send_owned(bind_reply(v5, None, false));
                                return client.close_after_send();
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => {
                            let _ = client.send_owned(bind_reply(v5, None, false));
                            return client.close_after_send();
                        }
                    }
                };
                drop(listener);
                let client_up = client.clone();
                let acceptor = UpstreamAcceptor {
                    client: client.clone(),
                    slot,
                    watch,
                    splice: None,
                    stall: Duration::ZERO,
                    check: None,
                    // Settled by the connection adopted, or by `adopt_tcp`'s error below.
                    pending: Pending::new(
                        Box::new(move |up: &Arc<ConnInner>| {
                            if !client_up.is_open() {
                                return up.close();
                            }
                            let peer = udp::canon(up.peer_addr());
                            let _ = client_up.send_owned(bind_reply(v5, Some(peer), false));
                        }),
                        Box::new(|_| {}),
                    ),
                };
                engine.adopt_tcp(stream, acceptor, move |_e| {
                    let _ = client.send_owned(bind_reply(v5, None, false));
                    client.close_after_send();
                });
            });
        if spawned.is_err() {
            self.fail(c, bind_reply(v5, None, false));
        }
    }

    /// SOCKS5 `UDP ASSOCIATE`: bind the relay socket and reply with its address.
    fn associate(&mut self, c: &Conn<Self>, declared: Dest) {
        let Some(engine) = self.engine.get() else {
            return self.fail(c, socks5_reply(REP_FAILURE, None));
        };
        let declared = match declared {
            Dest::Addr(a) => Some(a),
            Dest::Name(..) => None,
        };
        // RFC 1961 §5: with per-message protection the datagrams are wrapped too, with the
        // control connection's context.
        let gss = if self.protection == gssapi::Protection::None {
            None
        } else {
            let d = c
                .with_transport(|t| {
                    t.as_any()
                        .downcast_mut::<gssapi::GssLayer>()
                        .and_then(|l| l.datagrams())
                })
                .flatten();
            if d.is_none() {
                return self.fail(c, socks5_reply(REP_FAILURE, None));
            }
            d
        };
        let client = udp::canon(akio_mux::proxy::client_addr(c));
        match udp::Assoc::open(
            &engine,
            c.inner().clone(),
            client,
            self.user.clone(),
            self.allow.clone(),
            declared,
            self.cfg.destinations.clone(),
            &self.sweeper,
            self.udp_idle,
            self.udp_frag,
            gss,
        ) {
            Ok((a, bound)) => {
                // The association has its own idle timeout (its datagrams never touch the
                // control connection), so the session's timeouts stop here.
                if let Some(w) = &self.watch {
                    w.disarm();
                }
                self.assoc = Some(a);
                self.st = St::Associated;
                if self.buf.capacity() > 0 {
                    self.buf = Vec::new();
                }
                let (buf, n) = encode_socks5_reply(REP_OK, Some(bound));
                let _ = c.send(&buf[..n]);
            }
            Err(_) => {
                let (buf, n) = encode_socks5_reply(REP_FAILURE, None);
                self.fail_bytes(c, &buf[..n]);
            }
        }
    }

    /// Handles as much of the handshake as is buffered.
    fn step(&mut self, c: &Conn<Self>) {
        loop {
            let b = &self.buf;
            match self.st {
                St::Greeting => {
                    let Some(&ver) = b.first() else { return };
                    if ver == 4 {
                        if !self.allow_socks4 {
                            return self.fail(c, SOCKS4_FAIL.to_vec());
                        }
                        self.st = St::Socks4;
                        continue;
                    }
                    if ver != 5 {
                        c.close();
                        self.st = St::Relaying;
                        return;
                    }
                    if b.len() < 2 || b.len() < 2 + b[1] as usize {
                        return;
                    }
                    let methods = &b[2..2 + b[1] as usize];
                    let n = 2 + b[1] as usize;
                    // GSS-API first, then username/password; none only when neither is on.
                    let want = [
                        (self.gss.is_some(), 1),
                        (self.auth.is_some(), 2),
                        (self.gss.is_none() && self.auth.is_none(), 0),
                    ]
                    .into_iter()
                    .find(|(on, m)| *on && methods.contains(m))
                    .map(|(_, m)| m);
                    let Some(want) = want else {
                        return self.fail(c, vec![5, 0xff]);
                    };
                    let _ = c.send(&[5, want]);
                    self.buf.drain(..n);
                    self.st = match want {
                        1 => St::GssAuth,
                        2 => St::Auth,
                        _ => St::Request,
                    };
                }
                St::GssWait => return,
                St::GssAuth => {
                    let msg = match gssapi::parse_msg(b) {
                        Ok(Some(m)) => m,
                        Ok(None) => return,
                        Err(_) => return self.gss_abort(c),
                    };
                    let (gssapi::MTYP_AUTH, token, n) = msg else {
                        return self.gss_abort(c);
                    };
                    let token = token.to_vec();
                    self.buf.drain(..n);
                    return self.gss_step(c, token);
                }
                St::GssProt => {
                    let msg = match gssapi::parse_msg(b) {
                        Ok(Some(m)) => m,
                        Ok(None) => return,
                        Err(_) => return self.gss_abort(c),
                    };
                    let (gssapi::MTYP_PROTECTION, token, n) = msg else {
                        return self.gss_abort(c);
                    };
                    let token = token.to_vec();
                    self.buf.drain(..n);
                    if !self.gss_protection(c, &token) {
                        return;
                    }
                }
                St::Auth => {
                    // RFC 1929: VER=1 ULEN UNAME PLEN PASSWD
                    if b.len() < 2 {
                        return;
                    }
                    let ul = b[1] as usize;
                    if b.len() < 3 + ul || b.len() < 3 + ul + b[2 + ul] as usize {
                        return;
                    }
                    let pl = b[2 + ul] as usize;
                    let user = String::from_utf8_lossy(&b[2..2 + ul]).into_owned();
                    let pass = String::from_utf8_lossy(&b[3 + ul..3 + ul + pl]).into_owned();
                    let n = 3 + ul + pl;
                    let client = akio_mux::proxy::client_addr(c);
                    let ip = client.ip().to_canonical();
                    let now = Instant::now();
                    if !self.auth_throttle.allow(ip, now) {
                        return self.fail(c, vec![1, 1]);
                    }
                    let ok = self.auth.as_ref().is_some_and(|f| f(&user, &pass));
                    if !ok {
                        self.auth_throttle.failed(ip, now);
                        return self.fail(c, vec![1, 1]);
                    }
                    self.auth_throttle.succeeded(ip);
                    let _ = c.send(&[1, 0]);
                    self.buf.drain(..n);
                    self.user = Some(user);
                    self.st = St::Request;
                }
                St::Request => {
                    if b.len() < 4 {
                        return;
                    }
                    let (cmd, atyp) = (b[1], b[3]);
                    if !matches!(atyp, 1 | 3 | 4) {
                        return self.fail(c, socks5_reply(REP_ATYP, None));
                    }
                    let Some((target, n)) = parse_addr(atyp, &b[4..]) else {
                        return;
                    };
                    let command = match cmd {
                        1 => Command::Connect,
                        2 if self.bind => Command::Bind,
                        3 if self.udp => Command::UdpAssociate,
                        _ => return self.fail(c, socks5_reply(REP_CMD, None)),
                    };
                    self.buf.drain(..4 + n);
                    if !self.allowed(c, 5, command, &target) {
                        return self.fail(c, socks5_reply(REP_NOT_ALLOWED, None));
                    }
                    return match command {
                        Command::Bind => self.bind(c, target, true),
                        Command::UdpAssociate => self.associate(c, target),
                        _ => self.connect(c, target, true),
                    };
                }
                St::Socks4 => {
                    // VN CD DSTPORT DSTIP USERID NUL [DOMAIN NUL]
                    if b.len() < 9 {
                        return;
                    }
                    let Some(uend) = b[8..].iter().position(|x| *x == 0).map(|p| p + 8) else {
                        return;
                    };
                    let command = match b[1] {
                        1 => Command::Connect,
                        2 if self.bind => Command::Bind,
                        _ => return self.fail(c, SOCKS4_FAIL.to_vec()),
                    };
                    let port = u16::from_be_bytes([b[2], b[3]]);
                    let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
                    let user = String::from_utf8_lossy(&b[8..uend]).into_owned();
                    let (target, n) = if b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] != 0 {
                        // 4a: a domain name follows the user id.
                        let Some(dend) = b[uend + 1..]
                            .iter()
                            .position(|x| *x == 0)
                            .map(|p| p + uend + 1)
                        else {
                            return;
                        };
                        let host = String::from_utf8_lossy(&b[uend + 1..dend]).into_owned();
                        (Dest::Name(host, port), dend + 1)
                    } else {
                        (Dest::Addr(SocketAddr::new(IpAddr::V4(ip), port)), uend + 1)
                    };
                    self.buf.drain(..n);
                    self.user = (!user.is_empty()).then_some(user);
                    if !self.allowed(c, 4, command, &target) {
                        return self.fail(c, SOCKS4_FAIL.to_vec());
                    }
                    return match command {
                        Command::Bind => self.bind(c, target, false),
                        _ => self.connect(c, target, false),
                    };
                }
                St::Connecting | St::Binding | St::Associated | St::Relaying => return,
            }
        }
    }

    /// The GSS-API context slot.
    fn ctx(&mut self) -> &mut Option<Box<dyn gssapi::GssContext>> {
        self.gss_ctx
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// RFC 1961: an establishment failure gets `VER = 1, MTYP = 0xff`, then the close.
    fn gss_abort(&mut self, c: &Conn<Self>) {
        *self.ctx() = None;
        self.fail(c, gssapi::ABORT.to_vec());
    }

    /// Runs one establishment step on the logical pool (it may block: keytab, replay cache).
    fn gss_step(&mut self, c: &Conn<Self>, token: Vec<u8>) {
        let Some(gss) = self.gss.clone() else {
            return self.gss_abort(c);
        };
        let ctx = self.ctx().take();
        self.st = St::GssWait;
        let r = c.spawn_blocking(
            move || {
                let mut ctx = match ctx {
                    Some(ctx) => ctx,
                    None => match (gss.factory)() {
                        Ok(ctx) => ctx,
                        Err(e) => return (None, Err(e)),
                    },
                };
                let r = ctx.step(&token);
                (Some(ctx), r)
            },
            |me: &mut SocksSession, c, (ctx, r)| {
                if !matches!(me.st, St::GssWait) {
                    return; // closed meanwhile
                }
                *me.ctx() = ctx;
                let Ok(step) = r else {
                    return me.gss_abort(c);
                };
                let mut out = Vec::new();
                let (token, done) = match step {
                    gssapi::GssStep::Continue(t) => (t, false),
                    gssapi::GssStep::Complete(t) => (t, true),
                };
                if (!done || !token.is_empty())
                    && gssapi::push_msg(&mut out, gssapi::MTYP_AUTH, &token).is_err()
                {
                    return me.gss_abort(c);
                }
                let _ = c.send_owned(out);
                if done {
                    me.user = me.ctx().as_ref().and_then(|x| x.peer_name());
                    me.st = St::GssProt;
                } else {
                    me.st = St::GssAuth;
                }
                // Go on with what came meanwhile.
                me.step(c);
            },
        );
        if r.is_err() {
            c.close();
        }
    }

    /// The protection-level message: answers with the level and, unless it is none, turns
    /// the session's transport on. `false` when the session failed.
    fn gss_protection(&mut self, c: &Conn<Self>, token: &[u8]) -> bool {
        let (Some(ctx), Some(gss)) = (
            self.gss_ctx
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut(),
            self.gss.as_ref(),
        ) else {
            self.gss_abort(c);
            return false;
        };
        let Ok(asked) = gssapi::protection_of(ctx.as_mut(), token) else {
            self.gss_abort(c);
            return false;
        };
        let level = asked.clamp(gss.min, gss.max);
        let mut out = Vec::new();
        if gssapi::protection_msg(ctx.as_mut(), level, &mut out).is_err() {
            self.gss_abort(c);
            return false;
        }
        let _ = c.send_owned(out);
        self.st = St::Request;
        if level == gssapi::Protection::None {
            *self.ctx() = None;
            return true;
        }
        // What follows, in this read and later ones, is wrapped.
        let Some(ctx) = self.ctx().take() else {
            return false;
        };
        let pending = std::mem::take(&mut self.buf);
        let mut plain = Vec::new();
        let activated = c.with_transport(|t| {
            t.as_any()
                .downcast_mut::<gssapi::GssLayer>()
                .map(|l| l.activate(ctx, level, &pending, &mut plain))
        });
        match activated {
            Some(Some(Ok(()))) => {
                self.protection = level;
                self.buf = plain;
                // The kernel cannot wrap: these tunnels stay in userspace.
                self.splice = None;
                true
            }
            _ => {
                // No GSS-API layer under the session (served inside TLS), or the pending
                // bytes did not unwrap.
                c.close();
                self.st = St::Relaying;
                false
            }
        }
    }
}

impl Handler for SocksSession {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if let Some(relay) = &self.relay {
            if let Some(s) = &self.splice {
                if spliced_payload(Some(s), c.inner(), relay.conn(End::B)) {
                    return;
                }
            }
            if let Some(w) = &self.watch {
                w.touch();
            }
            relay.forward(End::A, data);
            return;
        }
        if let St::Associated = self.st {
            // RFC 1928: the control connection carries nothing more; its close ends the
            // association.
            return;
        }
        if let St::Relaying | St::Connecting | St::Binding = self.st {
            // Early data while the upstream connects is kept for it, up to the relay's high
            // water mark (reads are held meanwhile, so only a client that pushed past what was
            // already read gets here), and goes out first once it opens; after a failure (the
            // session is closing) there is nobody to give it to.
            let dialing = matches!(self.st, St::Connecting);
            match self
                .upstream
                .client_data(self.splice.as_deref(), data, dialing)
            {
                ClientData::Up(relay) => {
                    if let Some(s) = &self.splice {
                        if spliced_payload(Some(s), c.inner(), relay.conn(End::B)) {
                            return;
                        }
                    }
                    if let Some(w) = &self.watch {
                        w.touch();
                    }
                    relay.forward(End::A, data);
                    self.relay = Some(relay);
                    self.st = St::Relaying;
                }
                ClientData::Overrun => {
                    self.st = St::Relaying;
                    c.close();
                }
                ClientData::Kept => {}
                // A BIND client must wait for the second reply.
                ClientData::Dropped if matches!(self.st, St::Binding) => {
                    self.st = St::Relaying;
                    c.close();
                }
                ClientData::Dropped => {}
            }
            return;
        }
        // Zero-allocation fast path for complete SOCKS5 greeting / request frames when `self.buf`
        // is empty (the common case for well-behaved clients).
        let mut data = data;
        if self.buf.is_empty() {
            loop {
                match self.st {
                    St::Greeting if data.len() >= 2 && data[0] == 5 => {
                        let n = 2 + data[1] as usize;
                        if data.len() < n {
                            break;
                        }
                        let methods = &data[2..n];
                        let want = [
                            (self.gss.is_some(), 1),
                            (self.auth.is_some(), 2),
                            (self.gss.is_none() && self.auth.is_none(), 0),
                        ]
                        .into_iter()
                        .find(|(on, m)| *on && methods.contains(m))
                        .map(|(_, m)| m);
                        let Some(want) = want else {
                            return self.fail_bytes(c, &[5, 0xff]);
                        };
                        let _ = c.send(&[5, want]);
                        data = &data[n..];
                        self.st = match want {
                            1 => St::GssAuth,
                            2 => St::Auth,
                            _ => St::Request,
                        };
                        if data.is_empty() {
                            return;
                        }
                    }
                    St::Request if data.len() >= 4 => {
                        let (cmd, atyp) = (data[1], data[3]);
                        if !matches!(atyp, 1 | 3 | 4) {
                            let (buf, n) = encode_socks5_reply(REP_ATYP, None);
                            return self.fail_bytes(c, &buf[..n]);
                        }
                        let Some((target, n)) = parse_addr(atyp, &data[4..]) else {
                            break;
                        };
                        let command = match cmd {
                            1 => Command::Connect,
                            2 if self.bind => Command::Bind,
                            3 if self.udp => Command::UdpAssociate,
                            _ => {
                                let (buf, n) = encode_socks5_reply(REP_CMD, None);
                                return self.fail_bytes(c, &buf[..n]);
                            }
                        };
                        let rest = &data[4 + n..];
                        if !self.allowed(c, 5, command, &target) {
                            let (buf, n) = encode_socks5_reply(REP_NOT_ALLOWED, None);
                            return self.fail_bytes(c, &buf[..n]);
                        }
                        if !rest.is_empty() {
                            self.buf.extend_from_slice(rest);
                        }
                        return match command {
                            Command::Bind => self.bind(c, target, true),
                            Command::UdpAssociate => self.associate(c, target),
                            _ => self.connect(c, target, true),
                        };
                    }
                    _ => break,
                }
            }
        }
        self.buf.extend_from_slice(data);
        self.step(c);
        let limit = if matches!(self.st, St::GssAuth | St::GssWait | St::GssProt) {
            MAX_GSS_HANDSHAKE
        } else {
            MAX_HANDSHAKE
        };
        if matches!(
            self.st,
            St::Greeting
                | St::Auth
                | St::Request
                | St::Socks4
                | St::GssAuth
                | St::GssWait
                | St::GssProt
        ) && self.buf.len() > limit
        {
            self.buf = Vec::new();
            self.st = St::Relaying; // ignore anything else
            c.close();
        }
    }

    // The client's end of stream, once relaying (or while dialing): passed on to the upstream
    // after what was relayed to it, its reply still coming back (ADR-191 phase 3). During the
    // handshake, a UDP association's control connection, a BIND that has no peer yet, or a
    // spliced tunnel, the client closes as before.
    fn on_eof(&mut self, c: &Conn<Self>) {
        if let Some(relay) = &self.relay {
            if self.cfg.half_close && !self.splice.as_deref().is_some_and(SpliceCtl::is_spliced) {
                relay.eof(End::A);
                return;
            }
            c.inner().close_after_responses();
            return;
        }
        let passed = matches!(self.st, St::Relaying | St::Connecting | St::Binding)
            && !self.splice.as_deref().is_some_and(SpliceCtl::is_spliced)
            && self
                .upstream
                .client_eof(self.splice.as_deref(), matches!(self.st, St::Connecting));
        if !passed {
            c.inner().close_after_responses();
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        self.relay = None;
        if let Some(cancel) = self.bind_cancel.take() {
            cancel.store(true, Ordering::Release);
        }
        if let Some(a) = self.assoc.take() {
            a.close();
        }
        let taken = self
            .upstream
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(up) = taken {
            match &self.splice {
                Some(s) if s.is_spliced() => {
                    s.close_after_forward(true, &up, stall(&self.cfg));
                }
                _ => up.close_after_send(),
            }
        }
    }
}

// ---- HTTP CONNECT --------------------------------------------------------------------------

/// An HTTP proxy service for `CONNECT host:port` tunnels (use it as a `akio-http` service, or
/// mount it in a router's fallback). Other methods get 405.
///
/// A `CONNECT` on an HTTP/1.1 connection takes the connection over; one on an HTTP/2 or
/// HTTP/3 stream (RFC 9113 §8.5, RFC 9114 §4.4; ADR-122) is relayed on its stream, next to
/// the connection's other requests: the stream's DATA goes to the upstream as it arrives and the
/// upstream's bytes come back in a streamed `200`, each way paced by the other side (the
/// stream's reads held while the upstream is behind, the upstream's while the stream is). The
/// halves close separately: the client's END_STREAM shuts the upstream's send direction down
/// (a FIN) once what it sent is written, and the upstream's close ends our half. Its failures
/// are answered as on HTTP/1.1, its timeouts and checks are the same, and a timeout or an
/// early-data overrun resets the stream.
pub fn connect_proxy(engine: EngineRef) -> impl Service {
    connect_proxy_with(engine, ProxyConfig::default())
}

/// [`connect_proxy`] with explicit limits and destination policy. A denied destination gets
/// 403, an unresolvable one or a failed connect 502, and 503 when the resolver queue is full.
pub fn connect_proxy_with(engine: EngineRef, cfg: ProxyConfig) -> impl Service {
    let cfg = Arc::new(cfg);
    move |ctx: &mut Context| {
        if *ctx.method() != Method::Connect {
            return ctx.respond(
                Response::text(405, "only CONNECT is proxied").header("Allow", "CONNECT"),
            );
        }
        let target = ctx.req().target.clone();
        let Some((host, port)) = target.rsplit_once(':').and_then(|(h, p)| {
            Some((
                h.trim_matches(['[', ']']).to_owned(),
                p.parse::<u16>().ok()?,
            ))
        }) else {
            return ctx.text(400, "CONNECT needs host:port");
        };
        // A literal address is checked before anything is set up.
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !cfg
                .destinations
                .allows(udp::canon(SocketAddr::new(ip, port)))
            {
                return ctx.text(403, "destination not allowed");
            }
        }
        if matches!(
            ctx.req().version,
            akio_http::Version::Http2 | akio_http::Version::Http3
        ) {
            return stream_tunnel(ctx, &engine, &cfg, host, port);
        }
        ctx.upgrade_raw(Tunnel {
            engine: engine.clone(),
            host: Some((host, port)),
            relay: None,
            upstream: Slot::new(&cfg),
            splice: SpliceCtl::new(cfg.sockmap.as_ref()),
            cfg: cfg.clone(),
            watch: None,
            client: None,
        });
    }
}

// ---- HTTP CONNECT on an HTTP/2 or HTTP/3 stream (A134) ---------------------------------------

/// The client end of a `CONNECT` on an HTTP/2 or HTTP/3 stream: the request's streamed body is
/// what the client sends, a streamed response what it receives.
struct StreamSide {
    /// Spreads the watchdog's shards (streams have no connection id of their own).
    id: u64,
    /// Cleared when the client goes (its stream reset, its connection closed) or the tunnel is
    /// torn down.
    open: AtomicBool,
    /// Holds the stream's reads while the upstream is behind (or not connected yet).
    reads: Option<BodyReads>,
    upstream: UpstreamSlot,
    /// Set once [`connected`](Self::connected) has flushed any early bytes and `ended` under
    /// `st`: subsequent `client_sent` calls forward without locking `st` or `upstream`.
    up_fast: OnceLock<Arc<ConnInner>>,
    /// Before the answer: the right to answer, and what the client sent meanwhile. Never held
    /// while calling into akio-http (whose callbacks may come back here), only while sending to
    /// the upstream, which keeps the client's bytes in order.
    st: Mutex<StreamSt>,
    /// After the `200`: the stream's half towards the client. Held while writing to it; what
    /// runs under it never takes `st`.
    out: Mutex<Option<BodyStream>>,
}

#[derive(Default)]
struct StreamSt {
    reply: Option<Detached>,
    /// Sent before the upstream was connected (bounded by [`HIGH_WATER`]).
    early: Vec<u8>,
    /// The client ended its half before the upstream was connected.
    ended: bool,
}

impl StreamSide {
    fn lock(&self) -> std::sync::MutexGuard<'_, StreamSt> {
        self.st.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_out(&self) -> std::sync::MutexGuard<'_, Option<BodyStream>> {
        self.out.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn up(&self) -> Option<Arc<ConnInner>> {
        self.upstream
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn hold(&self, hold: bool) {
        if let Some(r) = &self.reads {
            r.hold(hold);
        }
    }

    /// The client's bytes (or the end of its half), on the stream's thread.
    fn client_sent(&self, ev: BodyEvent<'_>, watch: Option<&Watch>) {
        if !self.is_open() {
            return; // the tunnel is over: nowhere to go
        }
        if let Some(up) = self.up_fast.get() {
            match ev {
                BodyEvent::Chunk(b) => {
                    if let Some(w) = watch {
                        w.touch();
                    }
                    if up.send(b).is_err() {
                        return self.abort(502, "upstream gone");
                    }
                    if up.queued_bytes() > HIGH_WATER {
                        if let Some(r) = self.reads.clone() {
                            r.hold(true);
                            up.on_drain(Box::new(move || r.hold(false)));
                        }
                    }
                }
                BodyEvent::End(_) => up.shutdown_write_after_send(),
                BodyEvent::TooLarge => self.abort(413, "too much sent"),
            }
            return;
        }
        let mut st = self.lock();
        let Some(up) = self.up() else {
            match ev {
                BodyEvent::Chunk(b) if st.early.len() + b.len() > HIGH_WATER => {
                    drop(st);
                    self.abort(400, "too much sent before the tunnel opened");
                }
                BodyEvent::Chunk(b) => st.early.extend_from_slice(b),
                BodyEvent::End(_) => st.ended = true,
                // A limit a middleware set (`Context::limit_body`): the tunnel is over.
                BodyEvent::TooLarge => {
                    drop(st);
                    self.abort(413, "too much sent");
                }
            }
            return;
        };
        if !st.early.is_empty() {
            let early = std::mem::take(&mut st.early);
            let _ = up.send(&early);
        }
        match ev {
            BodyEvent::Chunk(b) => {
                if let Some(w) = watch {
                    w.touch();
                }
                // Sent under the lock, so early bytes flushed by `connected` stay first; the
                // stream's reads are held outside it (holding may drive the stream inline).
                let sent = up.send(b).is_ok();
                drop(st);
                if !sent {
                    return self.abort(502, "upstream gone");
                }
                if up.queued_bytes() > HIGH_WATER {
                    if let Some(r) = self.reads.clone() {
                        r.hold(true);
                        up.on_drain(Box::new(move || r.hold(false)));
                    }
                }
            }
            // The client ended its half: the upstream's ends too (a FIN once what it sent is
            // written, RFC 9113 §8.5); its answer still comes, until it closes, which ends ours.
            BodyEvent::End(_) => up.shutdown_write_after_send(),
            BodyEvent::TooLarge => {
                drop(st);
                self.abort(413, "too much sent");
            }
        }
    }

    /// The upstream is connected (on its thread): the `200` goes out and the tunnel opens.
    fn connected(&self, up: &Arc<ConnInner>) {
        let reply = self.lock().reply.take();
        let out = match reply {
            Some(r) if self.is_open() => r.stream_response(200, Headers::new()),
            _ => None,
        };
        let Some(out) = out else {
            return up.close();
        };
        *self.lock_out() = Some(out);
        {
            let mut st = self.lock();
            if !st.early.is_empty() {
                let early = std::mem::take(&mut st.early);
                let _ = up.send(&early);
            }
            if st.ended {
                up.shutdown_write_after_send();
            }
            let _ = self.up_fast.set(up.clone());
        }
        self.hold(false);
    }

    /// The upstream failed to connect: the client gets `status`.
    fn failed(&self, status: u16, why: &str) {
        let reply = self.lock().reply.take();
        if let Some(r) = reply {
            r.respond(Response::text(status, why));
        }
        self.open.store(false, Ordering::Release);
    }

    /// The upstream's bytes, on its thread.
    fn upstream_sent(&self, up: &Arc<ConnInner>, data: &[u8]) {
        let out = self.lock_out();
        let Some(s) = out.as_ref() else {
            drop(out);
            return up.close();
        };
        if s.write(data).is_err() {
            drop(out);
            return up.close();
        }
        if s.queued_bytes() > HIGH_WATER {
            up.hold_reads(true);
            let u = up.clone();
            s.on_drain(move || u.hold_reads(false));
        }
    }

    /// The upstream closed: our half ends (the client's may go on until it ends it; HTTP/2
    /// resets a stream whose peer never does, a few seconds on).
    fn upstream_closed(&self) {
        // The tunnel is over for the proxy: what the client still sends has nowhere to go.
        self.gone();
        let out = self.lock_out().take();
        if let Some(s) = out {
            s.finish();
        }
    }

    /// Tears the tunnel down: a stream not answered yet gets `status`, one that is is reset
    /// (its response dropped unfinished), and the upstream is closed.
    fn abort(&self, status: u16, why: &str) {
        self.gone();
        let reply = self.lock().reply.take();
        if let Some(r) = reply {
            r.respond(Response::text(status, why));
        }
        let out = self.lock_out().take();
        drop(out);
    }

    /// The client went: the upstream goes too.
    fn gone(&self) {
        self.open.store(false, Ordering::Release);
        let up = self
            .upstream
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(up) = up {
            up.close();
        }
    }
}

impl guard::Side for StreamSide {
    fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// A timeout: see [`StreamSide::abort`].
    fn close(&self) {
        self.abort(504, "tunnel timed out");
    }

    fn id(&self) -> u64 {
        self.id
    }
}

use guard::Side as _;

/// The far side of a stream's tunnel.
struct StreamUpstream {
    side: Arc<StreamSide>,
    watch: Option<Arc<Watch>>,
}

impl Handler for StreamUpstream {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if let Some(w) = &self.watch {
            w.touch();
        }
        self.side.upstream_sent(c.inner(), data);
    }
    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        self.side.upstream_closed();
    }
}

struct StreamUpAcceptor {
    side: Arc<StreamSide>,
    pending: Arc<Pending>,
    check: Option<Check>,
    watch: Option<Arc<Watch>>,
}

impl Acceptor for StreamUpAcceptor {
    type Handler = StreamUpstream;
    fn on_open(&self, c: &Conn<StreamUpstream>) -> StreamUpstream {
        c.inner().set_relayed(true);
        let handler = StreamUpstream {
            side: self.side.clone(),
            watch: self.watch.clone(),
        };
        if let Some((check, dest)) = &self.check {
            if !check(dest, udp::canon(c.peer_addr()), udp::canon(c.local_addr())) {
                self.pending.fail(Failure::Refused);
                c.close();
                return handler;
            }
        }
        let Some((up, _)) = self.pending.settle() else {
            c.close();
            return handler;
        };
        *self.side.upstream.lock().unwrap_or_else(|p| p.into_inner()) = Some(c.inner().clone());
        if let Some(w) = &self.watch {
            w.established();
        }
        up(c.inner());
        handler
    }

    // The engine shuts down (a follow-up of akit's A301): the upstream is closed once what
    // was relayed to it is written, which ends the stream's response; the HTTP/2 or HTTP/3
    // connection then goes away with its last stream.
    fn on_shutdown(&self, c: &Conn<StreamUpstream>) {
        c.close_after_send();
    }
}

fn dial_stream(
    engine: Option<Arc<akio::Engine>>,
    addrs: Arc<Vec<SocketAddr>>,
    i: usize,
    acceptor: Arc<StreamUpAcceptor>,
) {
    if !acceptor.side.is_open() {
        return;
    }
    let (Some(e), Some(&addr)) = (engine, addrs.get(i)) else {
        return acceptor.pending.fail(Failure::Unreachable);
    };
    let e2 = e.clone();
    let next = acceptor.clone();
    e.dial(addr, ArcAcceptor(acceptor), move |_err| {
        dial_stream(Some(e2), addrs, i + 1, next);
    });
}

/// Lets one [`StreamUpAcceptor`] serve the dial of each address tried.
struct ArcAcceptor(Arc<StreamUpAcceptor>);

impl Acceptor for ArcAcceptor {
    type Handler = StreamUpstream;
    fn on_open(&self, c: &Conn<StreamUpstream>) -> StreamUpstream {
        self.0.on_open(c)
    }
    fn on_shutdown(&self, c: &Conn<StreamUpstream>) {
        self.0.on_shutdown(c);
    }
}

/// Serves a `CONNECT` on an HTTP/2 or HTTP/3 stream (A134).
fn stream_tunnel(
    ctx: &mut Context,
    engine: &EngineRef,
    cfg: &Arc<ProxyConfig>,
    host: String,
    port: u16,
) {
    static IDS: AtomicU64 = AtomicU64::new(0);
    let reads = ctx.body_reads();
    let Some(mut reply) = ctx.detach() else {
        return;
    };
    let side = Arc::new(StreamSide {
        id: IDS.fetch_add(1, Ordering::Relaxed),
        open: AtomicBool::new(true),
        reads,
        upstream: UpstreamSlot::default(),
        up_fast: OnceLock::new(),
        st: Mutex::new(StreamSt::default()),
        out: Mutex::new(None),
    });
    // Nothing more from the client until the upstream is there.
    side.hold(true);
    let s = side.clone();
    reply.on_gone(move || s.gone());
    side.lock().reply = Some(reply);
    let watch = Watch::start_side(
        side.clone(),
        &side.upstream,
        cfg.handshake_timeout,
        cfg.idle_timeout,
        cfg.connect_timeout,
    );
    let (s, w) = (side.clone(), watch.clone());
    ctx.on_body(move |_ctx, ev| s.client_sent(ev, w.as_deref()));
    let (s_ok, s_fail) = (side.clone(), side.clone());
    let pending = Pending::new(
        Box::new(move |up| s_ok.connected(up)),
        Box::new(move |why| match why {
            Failure::TimedOut => s_fail.failed(504, "upstream connect timed out"),
            Failure::Busy => s_fail.failed(503, "resolver busy"),
            _ => s_fail.failed(502, "upstream unreachable"),
        }),
    );
    time_connect(watch.as_deref(), cfg.connect_timeout, &pending);
    let dest = match host.parse::<IpAddr>() {
        Ok(ip) => Dest::Addr(udp::canon(SocketAddr::new(ip, port))),
        Err(_) => Dest::Name(host.clone(), port),
    };
    let acceptor = Arc::new(StreamUpAcceptor {
        side,
        pending: pending.clone(),
        check: cfg.connected.clone().map(|f| (f, Arc::new(dest))),
        watch,
    });
    let alive = acceptor.side.clone();
    let cancelled: guard::Cancelled = Arc::new(move || !alive.is_open());
    let deadline = cfg
        .connect_timeout
        .or(cfg.handshake_timeout)
        .map(|d| Instant::now() + d);
    let (engine, cfg, p) = (engine.clone(), cfg.clone(), pending.clone());
    // Resolution may block: it runs on the proxy's resolver threads, never on the I/O thread.
    let queued = guard::resolve(
        host,
        port,
        deadline,
        cancelled,
        Box::new(move |res| {
            if !acceptor.side.is_open() {
                return;
            }
            let addrs: Vec<SocketAddr> = res.unwrap_or_default();
            if addrs.is_empty() {
                return p.fail(Failure::Unresolved);
            }
            let allowed: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| cfg.destinations.allows(*a))
                .collect();
            if allowed.is_empty() {
                // A name whose every address the policy denies: 403, as a literal one.
                if p.settle().is_some() {
                    acceptor.side.failed(403, "destination not allowed");
                }
                return;
            }
            dial_stream(engine.get(), Arc::new(allowed), 0, acceptor);
        }),
    );
    if queued.is_err() {
        pending.fail(Failure::Busy);
    }
}

struct Tunnel {
    engine: EngineRef,
    host: Option<(String, u16)>,
    /// Cached relay once the upstream is open (zero mutex locks / Arc clones per client chunk).
    relay: Option<Arc<Relay>>,
    upstream: UpstreamSlot,
    cfg: Arc<ProxyConfig>,
    watch: Option<Arc<Watch>>,
    splice: Option<Arc<SpliceCtl>>,
    /// The client connection (for closing a spliced tunnel).
    client: Option<Arc<ConnInner>>,
}

const BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const GATEWAY_TIMEOUT: &[u8] =
    b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

impl RawHandler for Tunnel {
    fn on_open(&mut self, conn: &RawConn) {
        conn.inner().set_relayed(true);
        conn.hold_reads(true);
        let (host, port) = self.host.take().expect("opened once");
        self.watch = Watch::start(
            conn.inner(),
            &self.upstream,
            self.cfg.handshake_timeout,
            self.cfg.idle_timeout,
            self.cfg.connect_timeout,
        );
        let engine = self.engine.clone();
        self.client = Some(conn.inner().clone());
        let literal = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        let dest = match literal {
            Some(a) => Dest::Addr(udp::canon(a)),
            None => Dest::Name(host.clone(), port),
        };
        let ctx = DialCtx {
            client: conn.inner().clone(),
            slot: self.upstream.clone(),
            watch: self.watch.clone(),
            splice: self.splice.clone(),
            stall: stall(&self.cfg),
            check: self.cfg.connected.clone().map(|f| (f, Arc::new(dest))),
        };
        let (splice, watch) = (self.splice.clone(), self.watch.clone());
        let cfg = self.cfg.clone();
        let (c_ok, c_fail) = (conn.inner().clone(), conn.inner().clone());
        let pending = Pending::new(
            Box::new(move |up| {
                const OK: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
                reply_and_splice(splice.as_deref(), watch.as_deref(), &c_ok, up, OK);
                c_ok.hold_reads(false);
            }),
            Box::new(move |why| {
                let _ = c_fail.send(match why {
                    Failure::TimedOut => GATEWAY_TIMEOUT,
                    Failure::Busy => UNAVAILABLE,
                    _ => BAD_GATEWAY,
                });
                c_fail.close_after_send();
            }),
        );
        time_connect(self.watch.as_deref(), self.cfg.connect_timeout, &pending);
        if let Some(addr) = literal {
            // Policy was already checked in `connect_proxy_with`; dial directly without a
            // resolver-thread round trip.
            return dial_one(&engine, addr, ctx, pending);
        }
        let p = pending.clone();
        let alive = ctx.client.clone();
        let cancelled: guard::Cancelled = Arc::new(move || !alive.is_open());
        let deadline = cfg
            .connect_timeout
            .or(cfg.handshake_timeout)
            .map(|d| Instant::now() + d);
        // Resolution may block: it runs on the proxy's resolver threads (a raw connection has
        // no typed handle for the logical pool), never on the I/O thread.
        let queued = guard::resolve(
            host,
            port,
            deadline,
            cancelled,
            Box::new(move |res| {
                if !ctx.client.is_open() {
                    return;
                }
                let addrs: Vec<SocketAddr> = res.unwrap_or_default();
                if addrs.is_empty() {
                    return p.fail(Failure::Unresolved);
                }
                let allowed: Vec<SocketAddr> = addrs
                    .into_iter()
                    .filter(|a| cfg.destinations.allows(*a))
                    .collect();
                if allowed.is_empty() {
                    // A name whose every address the policy denies: 403, as a literal one.
                    let client = ctx.client.clone();
                    if p.settle().is_some() {
                        let _ = client.send(FORBIDDEN);
                        client.close_after_send();
                    }
                    return;
                }
                dial(&engine, allowed, ctx, p);
            }),
        );
        if queued.is_err() {
            pending.fail(Failure::Busy);
        }
    }

    fn on_data(&mut self, conn: &RawConn, data: &[u8]) {
        if let Some(relay) = &self.relay {
            if let Some(s) = &self.splice {
                if spliced_payload(Some(s), conn.inner(), relay.conn(End::B)) {
                    return;
                }
            }
            if let Some(w) = &self.watch {
                w.touch();
            }
            relay.forward(End::A, data);
            return;
        }
        // Early data is kept in the slot, bounded like the SOCKS session's (after a failure the
        // client is closing and nothing is dialed: kept for nobody).
        match self
            .upstream
            .client_data(self.splice.as_deref(), data, true)
        {
            ClientData::Up(relay) => {
                if let Some(s) = &self.splice {
                    if spliced_payload(Some(s), conn.inner(), relay.conn(End::B)) {
                        return;
                    }
                }
                if let Some(w) = &self.watch {
                    w.touch();
                }
                relay.forward(End::A, data);
                self.relay = Some(relay);
            }
            ClientData::Overrun => conn.close(),
            ClientData::Kept | ClientData::Dropped => {}
        }
    }

    // The client's end of stream goes on to the upstream after what was relayed to it, kept
    // until the upstream opens while it is dialed; its reply still comes back (ADR-191
    // phase 3, RFC 9110 §9.3.6). A spliced tunnel closes as before.
    fn on_eof(&mut self, conn: &RawConn) {
        if let Some(relay) = &self.relay {
            if self.cfg.half_close && !self.splice.as_deref().is_some_and(SpliceCtl::is_spliced) {
                relay.eof(End::A);
                return;
            }
            conn.inner().close_after_responses();
            return;
        }
        let spliced = self.splice.as_deref().is_some_and(SpliceCtl::is_spliced);
        if spliced || !self.upstream.client_eof(self.splice.as_deref(), true) {
            conn.inner().close_after_responses();
        }
    }

    fn on_close(&mut self) {
        self.relay = None;
        let taken = self
            .upstream
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(up) = taken {
            match (&self.splice, &self.client) {
                (Some(s), Some(_)) if s.is_spliced() => {
                    s.close_after_forward(true, &up, stall(&self.cfg));
                }
                _ => up.close_after_send(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a SOCKS4 request whose user id never ends used to be buffered without limit.
    #[test]
    fn endless_socks4_user_id_is_cut_off() {
        let c = akio_core::fuzzing::conn();
        let mut s = Socks::new(EngineRef::new()).on_open(&c);
        s.on_data(&c, &[4, 1, 0, 80, 127, 0, 0, 1]);
        for _ in 0..100 {
            s.on_data(&c, &[b'u'; 1000]);
        }
        assert!(s.buf.len() <= MAX_HANDSHAKE);
        assert!(!c.is_open());
    }

    /// Early data sent while the upstream connects is held up to the relay's high water mark,
    /// and the client is cut off past it.
    #[test]
    fn early_data_is_bounded() {
        let c = akio_core::fuzzing::conn();
        let mut s = Socks::new(EngineRef::new()).on_open(&c);
        s.st = St::Connecting;
        s.on_data(&c, &vec![1; HIGH_WATER - 10]);
        s.on_data(&c, &[2; 10]); // at the limit: kept
        assert!(c.is_open());
        assert_eq!(s.upstream.early().buf.len(), HIGH_WATER);
        s.on_data(&c, &[3]); // over
        assert!(!c.is_open());
        assert!(s.upstream.early().buf.is_empty());
    }

    #[test]
    fn public_addresses() {
        let p = |s: &str| is_public(s.parse().unwrap());
        for a in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.0.1",
            "172.32.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(p(a), "{a} is public");
        }
        for a in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b:1::7f00:1",
            "::ffff:0:7f00:1",
            "2001::7f00:1",
            "2002:7f00:1::1",
            "::127.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!p(a), "{a} is not public");
        }
        let any = Destinations::Any;
        assert!(any.allows("127.0.0.1:1".parse().unwrap()));
        let only_80 = Destinations::Custom(Arc::new(|a: SocketAddr| a.port() == 80));
        assert!(only_80.allows("10.0.0.1:80".parse().unwrap()));
        assert!(!only_80.allows("8.8.8.8:81".parse().unwrap()));
    }

    #[test]
    fn mapped_socks_destination_is_canonicalized() {
        // ATYP 4 with ::ffff:127.0.0.1 and port 80 is exposed as 127.0.0.1:80.
        let bytes = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1, 0, 80,
        ];
        let (dest, n) = parse_addr(4, &bytes).unwrap();
        assert_eq!(n, 18);
        assert_eq!(dest, Dest::Addr("127.0.0.1:80".parse().unwrap()));
    }

    #[test]
    fn bind_slots_are_bounded_and_released() {
        let n = Arc::new(AtomicUsize::new(0));
        let mut slots = Vec::new();
        for _ in 0..MAX_BINDS {
            slots.push(try_bind_slot(&n).unwrap());
        }
        assert!(try_bind_slot(&n).is_none());
        slots.pop();
        assert_eq!(n.load(Ordering::Acquire), MAX_BINDS - 1);
        let slot = try_bind_slot(&n).unwrap();
        drop(slots);
        drop(slot);
        assert_eq!(n.load(Ordering::Acquire), 0);
    }

    #[test]
    fn socks5_replies() {
        assert_eq!(
            socks5_reply(REP_OK, Some("1.2.3.4:80".parse().unwrap())),
            vec![5, 0, 0, 1, 1, 2, 3, 4, 0, 80]
        );
        assert_eq!(socks5_reply(REP_REFUSED, None)[..4], [5, 5, 0, 1]);
        let r = socks5_reply(REP_OK, Some("[::1]:443".parse().unwrap()));
        assert_eq!((r[3], r.len()), (4, 22));
    }

    #[test]
    fn failed_auth_is_throttled_per_source() {
        let t = AuthThrottle::new();
        let now = Instant::now();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        for _ in 0..AuthThrottle::AFTER {
            assert!(t.allow(ip, now));
            t.failed(ip, now);
        }
        assert!(!t.allow(ip, now));
        assert!(t.allow(other, now), "another source is unaffected");
        // After the base lockout the source can try again; one more failure doubles it.
        let after = now + AuthThrottle::BASE;
        assert!(t.allow(ip, after));
        t.failed(ip, after);
        assert!(!t.allow(ip, after));
        assert!(!t.allow(ip, after + AuthThrottle::BASE));
        let later = after + AuthThrottle::BASE * 2;
        assert!(t.allow(ip, later));
        // A successful check clears the failure count.
        t.succeeded(ip);
        assert!(t.allow(ip, later));
        for _ in 0..AuthThrottle::AFTER {
            t.failed(ip, later);
        }
        assert!(!t.allow(ip, later));
    }

    #[test]
    fn custom_destinations_sees_canonicalized_ipv4_mapped_addresses() {
        let policy = Destinations::Custom(Arc::new(|a| !a.ip().is_loopback()));
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:80".parse().unwrap();
        assert!(!policy.allows(mapped));
        let public_mapped: SocketAddr = "[::ffff:198.51.100.1]:443".parse().unwrap();
        assert!(policy.allows(public_mapped));
    }
}
