//! TURN allocations of an [`Endpoint`](crate::Endpoint): relayed candidates shared by its peers.
//!
//! One [`Relay`] drives one [`akio_turn::client::Client`], over the endpoint's UDP socket (in
//! the clear, or inside a DTLS association: TURN over DTLS, RFC 7350) or over a TCP or TLS
//! connection of the engine ([`RelayServer`](crate::RelayServer)). Over UDP the server's
//! datagrams are read off the socket before peer routing; over a stream the connection's
//! messages are cut by [`FrameReader`]. Relayed data comes out as if it had
//! arrived on the relayed address, and whatever a peer sends from the relayed address goes to
//! the client (channels, permissions and refreshes are its business). Its timers run on the
//! shared WebRTC timer thread.
//!
//! An allocation that is lost after it was made (the connection closed, a refresh failed) is
//! made again, with a backoff from [`RETRY_MIN`] doubling to [`RETRY_MAX`], for as long as the
//! endpoint lives: the new relayed address replaces the old one in the endpoint's candidates
//! and is added to every open peer, whose agent checks it against the remote candidates it
//! knows. What a peer still sends from a retired relayed address is dropped.

use std::collections::VecDeque;
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use akio::{Acceptor, Conn, Engine, Handler, tls};
use akio_turn::client::{Client, ClientConfig, ClientEvent, ClientState};
use akio_turn::framing::FrameReader;
use akio_turn::stun;

use crate::{Hub, lock, timer};

/// Whether `data` starts with an unauthenticated DTLS epoch-0 plaintext record header
/// (content type 20..=23, epoch == 0).
fn is_unauthenticated_dtls_epoch0(data: &[u8]) -> bool {
    data.len() >= 13 && matches!(data[0], 20..=23) && u16::from_be_bytes([data[3], data[4]]) == 0
}

/// What the waiter of an allocation gets: (relayed addresses, mapped) or why it failed. One
/// relayed address, or an IPv4 and an IPv6 one for a dual allocation
/// ([`RelayServer::dual_allocation`]).
pub(crate) type Allocated = Result<(Vec<SocketAddr>, Option<SocketAddr>), String>;

/// First wait before an allocation that was lost is made again.
pub(crate) const RETRY_MIN: Duration = Duration::from_secs(1);
/// Longest wait between two attempts.
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(60);
/// Relayed data (ChannelData, Send indications) for a stream with more than this queued is
/// dropped: media goes stale, and DTLS, SCTP and RTP recover; requests always go.
pub(crate) const MAX_STREAM_QUEUE: usize = 256 * 1024;
/// Bytes waiting for a connection to open (the first Allocate, a few datagrams).
const MAX_CONNECTING: usize = 64 * 1024;
/// Retired relayed addresses remembered (what peers send from them is dropped).
const RETIRED: usize = 8;

/// How the client reaches the server.
#[derive(Clone)]
pub(crate) enum Wire {
    Udp,
    Tcp,
    /// TLS client configuration and server name.
    Tls(tls::ClientConfig, String),
    /// DTLS over the endpoint's UDP socket (RFC 7350): the TLS client configuration's roots
    /// and client certificate, and the server name.
    Dtls(tls::ClientConfig, String),
}

impl Wire {
    pub(crate) fn is_stream(&self) -> bool {
        matches!(self, Wire::Tcp | Wire::Tls(..))
    }

    /// 0 UDP, 1 TCP, 2 TLS, 3 DTLS (an endpoint has one allocation per server and transport).
    pub(crate) fn code(&self) -> u8 {
        match self {
            Wire::Udp => 0,
            Wire::Tcp => 1,
            Wire::Tls(..) => 2,
            Wire::Dtls(..) => 3,
        }
    }
}

/// The DTLS client configuration of TURN over DTLS from a TLS client configuration: its roots
/// and CRLs verify the server's chain for `server_name` (nothing is verified when it skips
/// verification; stapled OCSP policies fail closed because DTLS does not carry stapled OCSP
/// responses), its client certificate, if any, is sent; DTLS 1.3 with fallback to 1.2 (1.3
/// only when it is TLS 1.3 only).
pub(crate) fn dtls_config(
    cfg: &tls::ClientConfig,
    server_name: &str,
) -> Result<Arc<akio_dtls::Config>, String> {
    let p = cfg.__parts();
    let mut c = match &p.client_cert {
        Some((chain, key)) => {
            let key = akio_crypto::pkey::PrivateKey::from_pkcs8_der(key)
                .map_err(|e| format!("dtls: client key: {e}"))?;
            akio_dtls::Config::new(
                akio_dtls::Identity::new(chain.clone(), key).map_err(|e| format!("dtls: {e}"))?,
            )
        }
        None => akio_dtls::Config::without_identity(),
    };
    c = c.with_versions(if p.tls13_only {
        vec![akio_dtls::Version::Dtls13]
    } else {
        vec![akio_dtls::Version::Dtls13, akio_dtls::Version::Dtls12]
    });
    // The server's connection ID goes into our records when it asks for one (RFC 9146): an
    // association that outlives a change of our address (NAT rebinding) keeps the allocation.
    c = c.with_connection_id(Some(0));
    if !p.insecure {
        // DTLS does not negotiate status_request / stapled OCSP responses, so any non-Off OCSP
        // revocation policy must fail closed rather than silently bypassing the caller's policy.
        match p.ocsp_policy {
            tls::RevocationPolicy::Off => {}
            tls::RevocationPolicy::SoftFail | tls::RevocationPolicy::HardFail | _ => {
                return Err("dtls: stapled OCSP revocation checking is not supported".into());
            }
        }
        let mut roots = akio_x509::RootStore::new();
        for r in &p.roots {
            if let Ok(c) = akio_x509::Certificate::from_der(r.clone()) {
                roots.add(c);
            }
        }
        let crls = p.crls.clone();
        let name = server_name.to_owned();
        c = c.with_verifier(akio_dtls::PeerVerifier::Custom(Arc::new(
            move |chain: &[Vec<u8>]| {
                let mut certs = chain.iter().map(|d| {
                    akio_x509::Certificate::from_der(d.clone()).map_err(|e| e.to_string())
                });
                let leaf = certs.next().ok_or("no certificate")??;
                let rest = certs.collect::<Result<Vec<_>, _>>()?;
                let mut v = akio_x509::Verifier::new(&roots);
                if let Some((set, mode)) = &crls {
                    v = v.crls(set).revocation_mode(*mode);
                }
                v.verify_server(&leaf, &rest, &name)
                    .map(drop)
                    .map_err(|e| e.to_string())
            },
        )));
    }
    Ok(Arc::new(c))
}

enum Link {
    /// No connection (UDP, or a stream that is down).
    None,
    /// Dialing: what the client sent meanwhile.
    Connecting(Vec<Vec<u8>>),
    Open(Conn<TurnConn>),
}

/// Work done after the state lock is released (it calls into the hub, peers or the engine).
pub(crate) enum Deferred {
    /// Dial connection generation `.0`.
    Dial(u64),
    /// A new allocation replaced a lost one: swap the candidate, offer it to open peers.
    Reallocated(akio_ice::Candidate),
    /// The allocation at this address is gone.
    Lost(SocketAddr),
    /// The server relayed an ICMP error: relayed address, peer, type, code.
    Icmp(SocketAddr, SocketAddr, u8, u8),
    /// Close this connection (outside the lock: closing may call back).
    Close(Conn<TurnConn>),
    /// Close this connection once what is queued (the allocation's deletion) is written.
    Finish(Conn<TurnConn>),
}

struct State {
    client: Client,
    /// TURN over DTLS: the association (made again with the allocation) and what the client
    /// sent before its handshake completed.
    dtls: Option<akio_dtls::Connection>,
    dtls_queue: Vec<Vec<u8>>,
    /// Waiting to make the allocation again (the client is not driven).
    down: bool,
    armed: Option<Instant>,
    retry_at: Option<Instant>,
    backoff: Duration,
    waiter: Option<mpsc::Sender<Allocated>>,
    link: Link,
    /// Connection generation: a handler or dial result of another one is stale.
    generation: u64,
    /// The local address the allocation is reached from (the candidate's base).
    base: Option<SocketAddr>,
    /// The relayed addresses of the current allocation (two for a dual one).
    relayed: Vec<SocketAddr>,
    retired: VecDeque<SocketAddr>,
    deferred: Vec<Deferred>,
    /// The ECN codepoint for the relayed data being flushed ([`Relay::send`]).
    ecn: u8,
}

pub(crate) struct Relay {
    pub(crate) server: SocketAddr,
    pub(crate) wire: Wire,
    /// ICE component 2 (RTCP without rtcp-mux, ADR-072): the allocation is made from the
    /// endpoint's RTCP socket and its candidates are component 2's.
    pub(crate) rtcp: bool,
    cfg: ClientConfig,
    /// TURN over DTLS: the association's configuration.
    dtls_cfg: Option<Arc<akio_dtls::Config>>,
    engine: Weak<Engine>,
    closed: AtomicBool,
    state: Mutex<State>,
    hub: Weak<Hub>,
    me: Weak<Relay>,
}

impl Relay {
    pub(crate) fn new(
        hub: &Arc<Hub>,
        engine: Weak<Engine>,
        wire: Wire,
        dtls_cfg: Option<Arc<akio_dtls::Config>>,
        cfg: ClientConfig,
        rtcp: bool,
        waiter: mpsc::Sender<Allocated>,
    ) -> Arc<Relay> {
        let cfg = cfg.stream(wire.is_stream());
        Arc::new_cyclic(|me| Relay {
            server: cfg.server,
            wire,
            rtcp,
            dtls_cfg,
            engine,
            closed: AtomicBool::new(false),
            state: Mutex::new(State {
                client: Client::new(cfg.clone(), Instant::now()),
                dtls: None,
                dtls_queue: Vec::new(),
                down: false,
                armed: None,
                retry_at: None,
                backoff: RETRY_MIN,
                waiter: Some(waiter),
                link: Link::None,
                generation: 0,
                base: None,
                relayed: Vec::new(),
                retired: VecDeque::new(),
                deferred: Vec::new(),
                ecn: 0,
            }),
            cfg,
            hub: Arc::downgrade(hub),
            me: me.clone(),
        })
    }

    /// Runs `f` on the state, then sends what the client produced, handles its events, arms
    /// the timer, releases the lock and runs the deferred work.
    fn with<R>(&self, f: impl FnOnce(&Relay, &mut State) -> R) -> R {
        let (r, d) = {
            let mut st = lock(&self.state);
            let r = f(self, &mut st);
            self.after(&mut st);
            (r, mem::take(&mut st.deferred))
        };
        self.run(d);
        r
    }

    /// Starts: the first Allocate goes out (over UDP), or the connection is dialed.
    pub(crate) fn start(&self) {
        self.with(|me, st| {
            if me.wire.is_stream() {
                me.dial(st);
            } else {
                st.base = me.udp_base();
                me.handshake(st, Instant::now());
            }
        });
    }

    /// TURN over DTLS: starts a new association (its ClientHello goes out with the next
    /// flush); the client's messages wait for it.
    fn handshake(&self, st: &mut State, now: Instant) {
        let Some(cfg) = &self.dtls_cfg else { return };
        st.dtls_queue.clear();
        match akio_dtls::Connection::client(cfg.clone(), now) {
            Ok(c) => st.dtls = Some(c),
            Err(e) => self.fail(st, format!("turn {}: dtls: {e}", self.server)),
        }
    }

    /// Whether the allocation is gone for good (it failed before it was made, or the endpoint
    /// closed it).
    pub(crate) fn is_dead(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// `Some(true)` if `addr` is a current relayed address, `Some(false)` if it is a retired
    /// one.
    pub(crate) fn owns(&self, addr: SocketAddr) -> Option<bool> {
        let st = lock(&self.state);
        if st.relayed.contains(&addr) {
            Some(true)
        } else if st.retired.contains(&addr) {
            Some(false)
        } else {
            None
        }
    }

    /// The candidate of relayed address `relayed` reached from `base`.
    pub(crate) fn candidate(&self, relayed: SocketAddr, base: SocketAddr) -> akio_ice::Candidate {
        let c = match &self.wire {
            Wire::Udp => akio_ice::Candidate::relayed(relayed, base),
            Wire::Tcp => akio_ice::Candidate::relayed_over_stream(relayed, base, false),
            Wire::Tls(..) => akio_ice::Candidate::relayed_over_stream(relayed, base, true),
            Wire::Dtls(..) => akio_ice::Candidate::relayed(relayed, base),
        };
        if self.rtcp { c.with_component(2) } else { c }
    }

    /// The endpoint socket a datagram allocation runs on: the RTCP socket for component 2.
    fn socket(&self) -> Option<akio::UdpBinding> {
        let hub = self.hub.upgrade()?;
        if self.rtcp {
            hub.rtcp.get().cloned()
        } else {
            hub.binding().cloned()
        }
    }

    /// The base of the current allocation.
    pub(crate) fn base(&self) -> Option<SocketAddr> {
        lock(&self.state).base
    }

    /// A datagram (or stream message) from the server: relayed data comes back as (peer,
    /// relayed address, data), the relayed address being the one of the peer's family; a DTLS
    /// datagram may carry several.
    pub(crate) fn input(&self, data: &[u8]) -> Vec<(SocketAddr, SocketAddr, Vec<u8>)> {
        self.with(|me, st| {
            let mut out = Vec::new();
            if st.down {
                return out;
            }
            let now = Instant::now();
            if st.dtls.is_none() {
                Self::client_input(st, now, data, &mut out);
                return out;
            }
            if st
                .dtls
                .as_ref()
                .is_some_and(akio_dtls::Connection::is_connected)
                && is_unauthenticated_dtls_epoch0(data)
            {
                return out;
            }
            let failed = st
                .dtls
                .as_mut()
                .is_some_and(|d| d.handle_datagram(now, data).is_err() && d.is_closed());
            if failed {
                me.dtls_down(st, now, "dtls: fatal error");
                return out;
            }
            for m in me.dtls_events(st, now) {
                Self::client_input(st, now, &m, &mut out);
            }
            out
        })
    }

    fn client_input(
        st: &mut State,
        now: Instant,
        data: &[u8],
        out: &mut Vec<(SocketAddr, SocketAddr, Vec<u8>)>,
    ) {
        let r = st
            .client
            .handle_input(now, data)
            .map(|(p, d)| (p, d.to_vec()));
        if let Some((p, d)) = r {
            if let Some(relayed) = st.client.relayed_addr_for(p) {
                out.push((p, relayed, d));
            }
        }
    }

    /// Reads the DTLS association's events: its application data (STUN and ChannelData
    /// messages) is returned; the handshake's end releases what the client sent meanwhile; a
    /// close_notify loses the allocation.
    fn dtls_events(&self, st: &mut State, now: Instant) -> Vec<Vec<u8>> {
        let mut msgs = Vec::new();
        let mut closed = false;
        let mut connected = false;
        if let Some(d) = st.dtls.as_mut() {
            while let Some(e) = d.poll_event() {
                match e {
                    akio_dtls::Event::ApplicationData(m) => msgs.push(m),
                    akio_dtls::Event::Connected(_) => connected = true,
                    akio_dtls::Event::Closed => closed = true,
                    _ => {}
                }
            }
        }
        if connected {
            for m in mem::take(&mut st.dtls_queue) {
                self.transmit(st, m);
            }
        }
        if closed {
            self.dtls_down(st, now, "dtls: closed by the server");
        }
        msgs
    }

    /// The DTLS association failed or closed: so did the allocation over it.
    fn dtls_down(&self, st: &mut State, now: Instant, why: &str) {
        self.flush_dtls(st);
        st.dtls = None;
        st.dtls_queue.clear();
        akio_log::debug!(target: "akio_webrtc", "turn {}: {why}", self.server);
        if st.waiter.is_some() {
            self.fail(st, format!("turn {}: {why}", self.server));
        } else if !self.closed.load(Ordering::Acquire) {
            self.lose(st, now);
        }
    }

    /// Sends the DTLS association's datagrams.
    fn flush_dtls(&self, st: &mut State) {
        let Some(d) = st.dtls.as_mut() else { return };
        let b = self.socket();
        while let Some(m) = d.poll_transmit() {
            if let Some(b) = &b {
                let _ = b.send_to(&m, self.server);
            }
        }
    }

    /// Sends `data` to `peer` through the relay; over UDP (not DTLS) the datagram to the
    /// server carries the ECN codepoint `ecn`, which the server copies onto the relayed one
    /// (RFC 8656 §12).
    pub(crate) fn send(&self, peer: SocketAddr, data: &[u8], ecn: u8) {
        self.with(|me, st| {
            if !st.down {
                let _ = st.client.send_to(Instant::now(), peer, data);
                if ecn != 0 && matches!(me.wire, Wire::Udp) {
                    st.ecn = ecn;
                    me.flush(st);
                    st.ecn = 0;
                }
            }
        });
    }

    /// Deletes the allocation (best effort: the request goes out once, the answer is not
    /// awaited) and closes the connection.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.with(|me, st| {
            if !st.down {
                st.client.close(Instant::now());
                me.flush(st);
                if let Some(d) = st.dtls.as_mut() {
                    d.close();
                }
                me.flush_dtls(st);
            }
            st.dtls = None;
            st.down = true;
            st.retry_at = None;
            st.waiter = None;
            if let Link::Open(c) = mem::replace(&mut st.link, Link::None) {
                // After the Refresh (lifetime 0) and the DTLS close_notify just queued.
                st.deferred.push(Deferred::Finish(c));
            }
            st.generation += 1;
        });
    }

    fn udp_base(&self) -> Option<SocketAddr> {
        let hub = self.hub.upgrade()?;
        let comp = if self.rtcp { 2 } else { 1 };
        let cs = lock(&hub.candidates);
        cs.iter()
            .find(|c| {
                c.kind() == akio_ice::CandidateKind::Host
                    && c.tcp_type().is_none()
                    && c.component() == comp
            })
            .map(akio_ice::Candidate::addr)
            .or_else(|| self.socket().map(|b| b.local_addr()))
    }

    /// A new connection (generation bumped) whose dial runs once the lock is released.
    fn dial(&self, st: &mut State) {
        st.generation += 1;
        st.link = Link::Connecting(Vec::new());
        st.deferred.push(Deferred::Dial(st.generation));
    }

    /// Sends one message from the client to the server.
    fn transmit(&self, st: &mut State, m: Vec<u8>) {
        if let Some(d) = st.dtls.as_mut() {
            if !d.is_connected() {
                // A retransmission of a queued request (same transaction) is not queued again.
                let tid = |x: &[u8]| (stun::is_stun(x) && x.len() >= 20).then(|| x[8..20].to_vec());
                let dup = tid(&m)
                    .is_some_and(|t| st.dtls_queue.iter().any(|q| tid(q).as_ref() == Some(&t)));
                if !dup
                    && st.dtls_queue.iter().map(Vec::len).sum::<usize>() + m.len() <= MAX_CONNECTING
                {
                    st.dtls_queue.push(m);
                }
            } else {
                let _ = d.send_application_data(&m);
            }
            return;
        }
        match &mut st.link {
            Link::None if !self.wire.is_stream() => {
                if let Some(b) = self.socket() {
                    // Relayed data (ChannelData or a Send indication) carries the codepoint
                    // of what it carries; STUN requests none.
                    let data = m.first().is_some_and(|b| (0x40..=0x7f).contains(b))
                        || is_send_indication(&m);
                    let _ = if st.ecn != 0 && data {
                        b.send_to_ecn(&m, self.server, st.ecn)
                    } else {
                        b.send_to(&m, self.server)
                    };
                }
            }
            Link::None => {}
            Link::Connecting(q) => {
                if q.iter().map(Vec::len).sum::<usize>() + m.len() <= MAX_CONNECTING {
                    q.push(m);
                }
            }
            Link::Open(c) => {
                // Relayed data waits behind nothing: past the bound it is stale.
                if (!stun::is_stun(&m) || is_send_indication(&m))
                    && c.queued_bytes() > MAX_STREAM_QUEUE
                {
                    return;
                }
                let _ = c.send_owned(m);
            }
        }
    }

    fn flush(&self, st: &mut State) {
        while let Some(m) = st.client.poll_transmit() {
            self.transmit(st, m);
        }
    }

    /// The allocation is lost: forget it and try again later.
    fn lose(&self, st: &mut State, now: Instant) {
        st.dtls = None;
        st.dtls_queue.clear();
        for old in mem::take(&mut st.relayed) {
            st.retired.push_back(old);
            if st.retired.len() > RETIRED {
                st.retired.pop_front();
            }
            st.deferred.push(Deferred::Lost(old));
        }
        if let Link::Open(c) = mem::replace(&mut st.link, Link::None) {
            st.deferred.push(Deferred::Close(c));
        }
        st.generation += 1;
        st.down = true;
        st.retry_at = Some(now + st.backoff);
        akio_log::debug!(target: "akio_webrtc", "turn {}: allocation lost, again in {:?}", self.server, st.backoff);
        st.backoff = (st.backoff * 2).min(RETRY_MAX);
    }

    /// Fails for good before the first allocation.
    fn fail(&self, st: &mut State, why: String) {
        if let Some(w) = st.waiter.take() {
            let _ = w.send(Err(why));
        }
        self.closed.store(true, Ordering::Release);
        st.down = true;
        st.retry_at = None;
        st.dtls = None;
        st.dtls_queue.clear();
        if let Link::Open(c) = mem::replace(&mut st.link, Link::None) {
            st.deferred.push(Deferred::Close(c));
        }
        st.generation += 1;
    }

    /// The connection (or the dial) of generation `g` ended.
    fn link_down(&self, g: u64, why: &str) {
        self.with(|me, st| {
            if g != st.generation || st.down {
                return;
            }
            if st.waiter.is_some() {
                me.fail(st, format!("turn {}: {why}", me.server));
            } else if !me.closed.load(Ordering::Acquire) {
                st.link = Link::None;
                me.lose(st, Instant::now());
            }
        });
    }

    /// The connection of generation `g` is up.
    fn link_up(&self, g: u64, c: &Conn<TurnConn>) -> bool {
        self.with(|me, st| {
            if g != st.generation || st.down || me.closed.load(Ordering::Acquire) {
                return false;
            }
            st.base = Some(c.local_addr());
            if let Link::Connecting(q) = mem::replace(&mut st.link, Link::Open(c.clone())) {
                for m in q {
                    let _ = c.send_owned(m);
                }
            }
            true
        })
    }

    /// Sends what the client produced, reports its events and arms its timer.
    fn after(&self, st: &mut State) {
        let now = Instant::now();
        if !st.down {
            self.flush(st);
            while let Some(e) = st.client.poll_event() {
                match e {
                    ClientEvent::Allocated { mapped, .. } => {
                        st.backoff = RETRY_MIN;
                        st.relayed = st.client.relayed_addrs().to_vec();
                        if let Some((f, code, why)) = st.client.address_error() {
                            akio_log::debug!(target: "akio_webrtc", "turn {}: no relayed address of family {f}: {code} {why}", self.server);
                        }
                        if let Some(w) = st.waiter.take() {
                            let _ = w.send(Ok((st.relayed.clone(), mapped)));
                        } else if let Some(base) = st.base {
                            for &relayed in &st.relayed {
                                akio_log::debug!(target: "akio_webrtc", "turn {}: allocated again: {relayed}", self.server);
                                st.deferred
                                    .push(Deferred::Reallocated(self.candidate(relayed, base)));
                            }
                        }
                    }
                    ClientEvent::Failed(e) => {
                        akio_log::debug!(target: "akio_webrtc", "turn {}: {e}", self.server);
                        if st.waiter.is_some() {
                            self.fail(st, e.to_string());
                        } else if !self.closed.load(Ordering::Acquire) {
                            self.lose(st, now);
                        }
                        break;
                    }
                    ClientEvent::PeerFailed(p, e) => {
                        akio_log::debug!(target: "akio_webrtc", "turn {}: peer {p}: {e}", self.server);
                    }
                    ClientEvent::Icmp {
                        peer,
                        icmp_type,
                        code,
                        ..
                    } => {
                        // RFC 8656 section 11.6: the peer (or the way to it) refused what the
                        // server relayed from the relayed address of the peer's family.
                        akio_log::debug!(target: "akio_webrtc", "turn {}: ICMP {icmp_type}/{code} for {peer}", self.server);
                        if let Some(relayed) = st.client.relayed_addr_for(peer) {
                            st.deferred
                                .push(Deferred::Icmp(relayed, peer, icmp_type, code));
                        }
                    }
                    _ => {}
                }
            }
        }
        if !st.down {
            self.flush_dtls(st);
        }
        let client_due = if st.down {
            None
        } else {
            let dtls_due = st
                .dtls
                .as_ref()
                .and_then(akio_dtls::Connection::poll_timeout);
            match (st.client.poll_timeout(), dtls_due) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        };
        let due = match (client_due, st.retry_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(t) = due {
            if st.armed.is_none_or(|a| t < a) {
                st.armed = Some(t);
                let target: Weak<dyn timer::Due> = self.me.clone();
                timer::timer().schedule(t, target);
            }
        }
    }

    /// Makes the allocation again (after a loss).
    fn retry(&self, st: &mut State, now: Instant) {
        st.retry_at = None;
        st.down = false;
        st.client = Client::new(self.cfg.clone(), now);
        if self.wire.is_stream() {
            self.dial(st);
        } else {
            st.base = self.udp_base();
            self.handshake(st, now);
        }
    }

    fn run(&self, deferred: Vec<Deferred>) {
        for d in deferred {
            match d {
                Deferred::Dial(g) => self.dial_now(g),
                Deferred::Close(c) => c.close(),
                Deferred::Finish(c) => c.close_after_send(),
                Deferred::Lost(old) => {
                    if let Some(h) = self.hub.upgrade() {
                        h.relay_lost(old);
                    }
                }
                Deferred::Icmp(relayed, peer, icmp_type, code) => {
                    if let Some(h) = self.hub.upgrade() {
                        h.icmp_to_peers(relayed, peer, icmp_type, code);
                    }
                }
                Deferred::Reallocated(c) => {
                    if let Some(h) = self.hub.upgrade() {
                        h.relay_reallocated(c);
                    }
                }
            }
        }
    }

    fn dial_now(&self, g: u64) {
        let Some(engine) = self.engine.upgrade() else {
            self.link_down(g, "the engine is gone");
            return;
        };
        let acc = TurnDial {
            relay: self.me.clone(),
            generation: g,
        };
        let me = self.me.clone();
        let on_error = move |e: std::io::Error| {
            if let Some(r) = me.upgrade() {
                r.link_down(g, &format!("connect: {e}"));
            }
        };
        match &self.wire {
            Wire::Tls(cfg, name) => match tls::Tls::client(cfg.clone(), name, acc) {
                Ok(t) => engine.dial(self.server, t, on_error),
                Err(e) => self.link_down(g, &format!("tls: {e}")),
            },
            _ => engine.dial(self.server, acc, on_error),
        }
    }
}

/// A Send indication (relayed data over a permission, not a request).
fn is_send_indication(m: &[u8]) -> bool {
    // STUN type: method SEND (0x006) in the indication class is 0x0016.
    m.len() >= 2 && u16::from_be_bytes([m[0], m[1]]) == 0x0016
}

impl timer::Due for Relay {
    fn fire(&self, at: Instant) {
        self.with(|me, st| {
            if st.armed != Some(at) {
                return;
            }
            st.armed = None;
            let now = Instant::now();
            if st.retry_at.is_some_and(|t| t <= now) && !me.closed.load(Ordering::Acquire) {
                me.retry(st, now);
            }
            if !st.down
                && st
                    .dtls
                    .as_ref()
                    .is_some_and(|d| d.poll_timeout().is_some_and(|t| t <= now))
            {
                let ok = st
                    .dtls
                    .as_mut()
                    .is_some_and(|d| d.handle_timeout(now).is_ok());
                if ok {
                    let _ = me.dtls_events(st, now);
                } else {
                    me.dtls_down(st, now, "dtls: handshake timed out");
                }
            }
            if !st.down {
                st.client.handle_timeout(now);
                if st.client.state() == ClientState::Closed {
                    st.down = true;
                }
            }
        });
    }
}

/// Dials the connection of one generation.
struct TurnDial {
    relay: Weak<Relay>,
    generation: u64,
}

impl Acceptor for TurnDial {
    type Handler = TurnConn;
    fn on_open(&self, c: &Conn<TurnConn>) -> TurnConn {
        let up = self
            .relay
            .upgrade()
            .is_some_and(|r| r.link_up(self.generation, c));
        if !up {
            c.close();
        }
        TurnConn {
            relay: self.relay.clone(),
            generation: self.generation,
            reader: FrameReader::new(),
        }
    }

    /// The engine shuts down: the endpoint closes ([`crate::engine_shutdown`]), deleting this
    /// allocation, and the connection closes once that is written.
    fn on_shutdown(&self, c: &Conn<TurnConn>) {
        match self.relay.upgrade() {
            Some(r) => crate::engine_shutdown(&r.hub),
            None => c.close(),
        }
    }
}

/// The TCP or TLS connection of an allocation.
pub(crate) struct TurnConn {
    relay: Weak<Relay>,
    generation: u64,
    reader: FrameReader,
}

impl std::fmt::Debug for TurnConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnConn")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Handler for TurnConn {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let Some(r) = self.relay.upgrade() else {
            c.close();
            return;
        };
        let hub = r.hub.upgrade();
        let res = self.reader.push(data, |m| {
            for (peer, relayed, d) in r.input(m) {
                if let Some(h) = &hub {
                    h.route(peer, relayed, &d, 0);
                }
            }
        });
        if res.is_err() {
            c.close();
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<akio::Error>) {
        if let Some(r) = self.relay.upgrade() {
            let why = err.map_or_else(|| "connection closed".to_owned(), |e| e.to_string());
            r.link_down(self.generation, &why);
        }
    }
}

/// A TURN server an [`Endpoint`](crate::Endpoint) allocates a relayed candidate on
/// ([`Endpoint::gather_relay_via`](crate::Endpoint::gather_relay_via)): its address, the
/// transport (UDP or DTLS from the endpoint's socket, or a TCP or TLS connection of the
/// engine) and long-term credentials.
#[derive(Clone)]
pub struct RelayServer {
    pub(crate) addr: SocketAddr,
    pub(crate) wire: Wire,
    pub(crate) username: String,
    pub(crate) password: String,
    /// Ask for a dual allocation ([`dual_allocation`](Self::dual_allocation)).
    pub(crate) dual: bool,
    /// `turns:` URL without a TLS configuration yet: its server name, and whether it is over
    /// DTLS (`transport=udp`).
    pending_tls: Option<(String, bool)>,
}

impl std::fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayServer")
            .field("addr", &self.addr)
            .field("transport", &self.transport())
            .field("username", &self.username)
            .field("dual", &self.dual)
            .finish_non_exhaustive()
    }
}

impl RelayServer {
    fn new(addr: SocketAddr, wire: Wire, username: &str, password: &str) -> RelayServer {
        RelayServer {
            addr,
            wire,
            username: username.to_owned(),
            password: password.to_owned(),
            dual: false,
            pending_tls: None,
        }
    }

    /// TURN over UDP (`turn:host:port`), from the endpoint's own socket.
    pub fn udp(addr: SocketAddr, username: &str, password: &str) -> RelayServer {
        RelayServer::new(addr, Wire::Udp, username, password)
    }

    /// TURN over TCP (`turn:host:port?transport=tcp`): the allocation lives as long as the
    /// connection.
    pub fn tcp(addr: SocketAddr, username: &str, password: &str) -> RelayServer {
        RelayServer::new(addr, Wire::Tcp, username, password)
    }

    /// TURN over TLS (`turns:host:port`), verifying the server's certificate for
    /// `server_name` with `config`.
    pub fn tls(
        addr: SocketAddr,
        server_name: &str,
        config: tls::ClientConfig,
        username: &str,
        password: &str,
    ) -> RelayServer {
        RelayServer::new(
            addr,
            Wire::Tls(config, server_name.to_owned()),
            username,
            password,
        )
    }

    /// TURN over DTLS (`turns:host:port?transport=udp`, RFC 7350), from the endpoint's own
    /// socket: the allocation is made inside a DTLS association (DTLS 1.3 with fallback to
    /// 1.2), which verifies the server's certificate for `server_name` against the roots of
    /// `config` (or not at all if it skips verification) and sends its client certificate if
    /// it has one. Relayed candidates are UDP ones, as with [`udp`](Self::udp); the server's
    /// mapped address becomes a server-reflexive candidate too. The allocation lives as long
    /// as the association: a lost association is made again with the allocation.
    pub fn dtls(
        addr: SocketAddr,
        server_name: &str,
        config: tls::ClientConfig,
        username: &str,
        password: &str,
    ) -> RelayServer {
        RelayServer::new(
            addr,
            Wire::Dtls(config, server_name.to_owned()),
            username,
            password,
        )
    }

    /// Parses an RFC 7065 URL, `turn:<host>[:<port>][?transport=udp|tcp]` or
    /// `turns:<host>[:<port>][?transport=tcp|udp]` (ports 3478 and 5349 by default; an IPv6
    /// address in brackets), as browsers take it in `iceServers`; `turns:` is TLS over TCP,
    /// or DTLS with `transport=udp` (RFC 7350). A host name is resolved here (blocking: not
    /// on a `akio` I/O thread) and its first address used. A `turns:` server needs
    /// [`tls_config`](Self::tls_config) before use; the URL's host is the name its
    /// certificate is verified for.
    pub fn from_url(
        url: &str,
        username: &str,
        password: &str,
    ) -> Result<RelayServer, crate::Error> {
        let bad = |why: &str| crate::Error::Turn(format!("bad TURN URL {url:?}: {why}"));
        let u = parse_url(url).map_err(bad)?;
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&(u.host, u.port))
            .map_err(|e| bad(&e.to_string()))?
            .next()
            .ok_or_else(|| bad("the host has no address"))?;
        Ok(RelayServer::from_parts(&u, addr, username, password))
    }

    pub(crate) fn from_parts(
        u: &TurnUrl<'_>,
        addr: SocketAddr,
        username: &str,
        password: &str,
    ) -> RelayServer {
        let mut s = if u.tcp {
            RelayServer::tcp(addr, username, password)
        } else {
            RelayServer::udp(addr, username, password)
        };
        if u.secure {
            s.pending_tls = Some((u.host.to_owned(), !u.tcp));
        }
        s
    }

    /// The TLS client configuration of a `turns:` server made by
    /// [`from_url`](Self::from_url) (it has no default: the roots are the application's),
    /// for TLS or, with `transport=udp`, DTLS. On a DTLS server, replaces its configuration.
    /// On another server, makes it TLS with the server's IP address as the name to verify.
    #[must_use]
    pub fn tls_config(mut self, config: tls::ClientConfig) -> Self {
        self.wire = match (self.pending_tls.take(), &self.wire) {
            (Some((n, true)), _) => Wire::Dtls(config, n),
            (Some((n, false)), _) => Wire::Tls(config, n),
            (None, Wire::Tls(_, n)) => Wire::Tls(config, n.clone()),
            (None, Wire::Dtls(_, n)) => Wire::Dtls(config, n.clone()),
            (None, _) => Wire::Tls(config, self.addr.ip().to_string()),
        };
        self
    }

    /// Asks for a dual allocation (RFC 8656 `ADDITIONAL-ADDRESS-FAMILY`): an IPv4 and an IPv6
    /// relayed address from one Allocate, both added as relayed candidates (each pairs with
    /// remote candidates of its family; the server relays to IPv6 peers even when this
    /// endpoint reaches it over IPv4). A server without IPv6 relays answers with the IPv4 one
    /// only, and one that does not know the attribute ignores it. Not for TCP or TLS servers'
    /// TCP allocations, which have one address. Off by default.
    #[must_use]
    pub fn dual_allocation(mut self, yes: bool) -> Self {
        self.dual = yes;
        self
    }

    /// The server's address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// `"udp"`, `"tcp"`, `"tls"` or `"dtls"`.
    pub fn transport(&self) -> &'static str {
        match (&self.pending_tls, &self.wire) {
            (Some((_, true)), _) | (None, Wire::Dtls(..)) => "dtls",
            (Some((_, false)), _) | (None, Wire::Tls(..)) => "tls",
            (None, Wire::Udp) => "udp",
            (None, Wire::Tcp) => "tcp",
        }
    }

    /// Whether it is a `turns:` server still waiting for its TLS configuration.
    pub(crate) fn needs_tls_config(&self) -> bool {
        self.pending_tls.is_some()
    }
}

/// The parts of a `turn:` / `turns:` URL (RFC 7065).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TurnUrl<'a> {
    pub(crate) secure: bool,
    pub(crate) tcp: bool,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
}

/// Parses a `turn:` / `turns:` URL without resolving its host.
pub(crate) fn parse_url(url: &str) -> Result<TurnUrl<'_>, &'static str> {
    let (secure, rest) = if let Some(r) = url.strip_prefix("turns:") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("turn:") {
        (false, r)
    } else {
        return Err("not turn: or turns:");
    };
    let (hostport, query) = rest.split_once('?').unwrap_or((rest, ""));
    let tcp = match query {
        "" => secure,
        "transport=tcp" => true,
        // turns: over UDP is DTLS (RFC 7350).
        "transport=udp" => false,
        _ => return Err("transport must be udp or tcp"),
    };
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, p) = r.split_once(']').ok_or("unclosed [")?;
        let p = match p {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or("junk after ]")?),
        };
        (h, p)
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() || host.contains(['/', '@', ' ', '[', ']']) {
        return Err("bad host");
    }
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
        None if secure => 5349,
        None => 3478,
    };
    Ok(TurnUrl {
        secure,
        tcp,
        host,
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p256() -> akio_crypto::pkey::PrivateKey {
        akio_crypto::pkey::PrivateKey::P256(akio_crypto::p256::SecretKey::generate().unwrap())
    }

    fn ca_and_leaf() -> (
        akio_x509::Certificate,
        akio_crypto::pkey::PrivateKey,
        akio_x509::Certificate,
        akio_crypto::pkey::PrivateKey,
    ) {
        let ca_key = p256();
        let ca = akio_x509::CertificateParams::ca("TURN DTLS Test CA")
            .self_signed(&ca_key)
            .unwrap();
        let leaf_key = p256();
        let leaf = akio_x509::CertificateParams::new(["localhost"])
            .signed_by(&leaf_key.public_key(), &ca, &ca_key)
            .unwrap();
        (ca, ca_key, leaf, leaf_key)
    }

    fn roots(ca: &akio_x509::Certificate) -> tls::RootCerts {
        let mut r = tls::RootCerts::empty();
        r.add(&tls::Certificate::from_der(ca.as_der().to_vec()))
            .unwrap();
        r
    }

    #[test]
    fn dtls_config_enforces_crls_and_fails_closed_on_ocsp() {
        let (ca, ca_key, leaf, leaf_key) = ca_and_leaf();
        let clean_crl = akio_x509::CrlParams::new().sign(&ca, &ca_key).unwrap();
        let revoking_crl = akio_x509::CrlParams::new()
            .revoke(&leaf, Some(akio_x509::RevocationReason::KeyCompromise))
            .sign(&ca, &ca_key)
            .unwrap();
        let make_crls = |c: &akio_x509::Crl| {
            let mut s = tls::Crls::new();
            s.add_der(c.as_der()).unwrap();
            s
        };

        // Any non-Off OCSP policy fails closed when verification is enabled.
        for policy in [
            tls::RevocationPolicy::SoftFail,
            tls::RevocationPolicy::HardFail,
        ] {
            let cfg = tls::ClientConfig::builder()
                .roots(roots(&ca))
                .ocsp_policy(policy)
                .build()
                .unwrap();
            let err = dtls_config(&cfg, "localhost").unwrap_err();
            assert!(err.contains("OCSP"), "{policy:?}: {err}");
        }
        // Insecure mode skips verification (including OCSP), matching akio-tls.
        let insecure = tls::ClientConfig::builder()
            .insecure_skip_verify()
            .ocsp_policy(tls::RevocationPolicy::HardFail)
            .build()
            .unwrap();
        assert!(dtls_config(&insecure, "localhost").is_ok());

        // Helper: run an in-memory DTLS handshake using dtls_config on the client.
        let handshake = |ccfg: &tls::ClientConfig| -> bool {
            let client_dtls = dtls_config(ccfg, "localhost").unwrap();
            let server_id = akio_dtls::Identity::new(
                vec![leaf.as_der().to_vec(), ca.as_der().to_vec()],
                leaf_key.clone(),
            )
            .unwrap();
            let server_dtls = Arc::new(
                akio_dtls::Config::new(server_id)
                    .with_hello_verify(false)
                    .with_require_client_certificate(false),
            );
            let now = Instant::now();
            let mut client = akio_dtls::Connection::client(client_dtls, now).unwrap();
            let mut server = akio_dtls::Connection::server(server_dtls, now, b"peer").unwrap();
            for _ in 0..16 {
                while let Some(d) = client.poll_transmit() {
                    if server.handle_datagram(now, &d).is_err() {
                        return false;
                    }
                }
                while let Some(d) = server.poll_transmit() {
                    if client.handle_datagram(now, &d).is_err() {
                        return false;
                    }
                }
                if client.is_connected() && server.is_connected() {
                    return true;
                }
            }
            false
        };

        // Revoked server cert is rejected under both SoftFail and HardFail.
        for policy in [
            tls::RevocationPolicy::SoftFail,
            tls::RevocationPolicy::HardFail,
        ] {
            let revoked = tls::ClientConfig::builder()
                .roots(roots(&ca))
                .crls(make_crls(&revoking_crl), policy)
                .build()
                .unwrap();
            assert!(
                !handshake(&revoked),
                "revoked cert accepted under {policy:?}"
            );
        }
        // Clean CRL passes under HardFail; empty CRL set fails under HardFail and passes SoftFail.
        let clean = tls::ClientConfig::builder()
            .roots(roots(&ca))
            .crls(make_crls(&clean_crl), tls::RevocationPolicy::HardFail)
            .build()
            .unwrap();
        assert!(handshake(&clean));
        let empty_hard = tls::ClientConfig::builder()
            .roots(roots(&ca))
            .crls(tls::Crls::new(), tls::RevocationPolicy::HardFail)
            .build()
            .unwrap();
        assert!(!handshake(&empty_hard));
        let empty_soft = tls::ClientConfig::builder()
            .roots(roots(&ca))
            .crls(tls::Crls::new(), tls::RevocationPolicy::SoftFail)
            .build()
            .unwrap();
        assert!(handshake(&empty_soft));
    }

    #[test]
    fn unauthenticated_epoch0_dtls_records_do_not_break_connected_relay_dtls() {
        let mut oversized = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x01];
        oversized.resize(13 + 16385, 0);
        assert!(is_unauthenticated_dtls_epoch0(&oversized));
        // Epoch-1 encrypted DTLS 1.2 record and DTLS 1.3 unified ciphertext are not epoch 0.
        assert!(!is_unauthenticated_dtls_epoch0(&[
            23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4
        ]));
        assert!(!is_unauthenticated_dtls_epoch0(&[
            0x2f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]));

        // Verify both DTLS 1.2 and DTLS 1.3 relay client associations survive oversized and
        // spoofed epoch-0 records without closing.
        let now = Instant::now();
        for ver in [akio_dtls::Version::Dtls12, akio_dtls::Version::Dtls13] {
            let ci = akio_dtls::Identity::generate_self_signed().unwrap();
            let si = akio_dtls::Identity::generate_self_signed().unwrap();
            let mut client = akio_dtls::Connection::client(
                Arc::new(akio_dtls::Config::new(ci).with_versions(vec![ver])),
                now,
            )
            .unwrap();
            let mut server = akio_dtls::Connection::server(
                Arc::new(
                    akio_dtls::Config::new(si)
                        .with_versions(vec![ver])
                        .with_hello_verify(false),
                ),
                now,
                b"turn",
            )
            .unwrap();
            // Spoofed epoch-0 close_notify, malformed alert and unexpected Finished while
            // handshake is pending (and fatal alert on DTLS 1.3).
            let fatal_alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40];
            let close_alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0];
            let bad_alert = [21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2];
            let unexp_hs = [
                22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 14, 20, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2,
                1, 2,
            ];
            assert!(client.handle_datagram(now, &close_alert).is_ok());
            assert!(client.handle_datagram(now, &bad_alert).is_ok());
            assert!(client.handle_datagram(now, &unexp_hs).is_ok());
            if ver == akio_dtls::Version::Dtls13 {
                assert!(client.handle_datagram(now, &fatal_alert).is_ok());
            }
            assert!(
                !client.is_closed(),
                "{ver:?} closed during pending handshake"
            );

            for _ in 0..16 {
                while let Some(d) = client.poll_transmit() {
                    server.handle_datagram(now, &d).unwrap();
                }
                while let Some(d) = server.poll_transmit() {
                    client.handle_datagram(now, &d).unwrap();
                }
                if client.is_connected() && server.is_connected() {
                    break;
                }
            }
            assert!(client.is_connected(), "{ver:?} did not connect");
            assert!(client.handle_datagram(now, &oversized).is_ok());
            assert!(client.handle_datagram(now, &fatal_alert).is_ok());
            assert!(client.handle_datagram(now, &unexp_hs).is_ok());
            assert!(!client.is_closed(), "{ver:?} closed after connected");
        }
    }
}
