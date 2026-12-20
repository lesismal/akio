#![forbid(unsafe_code)]
//! KCP for `akio`: reliable, ordered messages over UDP, wire-compatible with
//! [skywind3000/kcp](https://github.com/skywind3000/kcp) and with
//! [kcp-go](https://github.com/xtaci/kcp-go)'s FEC and encryption (so with kcptun and fib's kcp).
//!
//! A [`KcpServer`] is the acceptor of a UDP [`akio::Listener`]: each peer address that starts
//! a conversation gets a [`Session`] and a [`KcpHandler`] from the factory. [`dial`] starts a
//! client session on an engine with UDP client threads. A session's KCP is driven by the
//! datagrams its I/O thread reads, by a shared timer thread and by [`Session::send`]; the
//! handler's `on_message` runs on the I/O thread, one message at a time, in order.
//!
//! ```no_run
//! use akio::{Engine, Listener};
//! use akio_kcp::{KcpConfig, KcpHandler, KcpServer, Session};
//!
//! struct Echo;
//! impl KcpHandler for Echo {
//!     fn on_message(&mut self, s: &Session, msg: Vec<u8>) {
//!         let _ = s.send(&msg);
//!     }
//! }
//! let server = KcpServer::new(KcpConfig::fast(), |_s: &Session| Echo).unwrap();
//! let engine = Engine::builder()
//!     .listen(Listener::udp("0.0.0.0:4000".parse().unwrap()).serve(server))
//!     .build()
//!     .unwrap();
//! engine.start().unwrap();
//! ```
//!
//! Guide: [KCP](https://lesismal.github.io/akio/en/protocols/kcp.html)
//! (中文: [KCP](https://lesismal.github.io/akio/zh-CN/protocols/kcp.html)).
#![warn(clippy::unwrap_used)]

pub mod crypt;
mod fec;
mod frame;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzzing;
pub mod kcp;
mod rs;

use std::collections::BinaryHeap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use akio_core::{Acceptor, Conn, Handler};

pub use crypt::Crypt;
pub use kcp::{Kcp, KcpError};

use frame::Framer;

/// A session's settings; both sides should agree on the KCP knobs, and must on FEC and crypt.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KcpConfig {
    /// KCP `nodelay`: 0 normal, 1 fast retransmission timing.
    pub nodelay: i32,
    /// Internal update interval in milliseconds (10..=5000; KCP's default is 100).
    pub interval: i32,
    /// Fast resend after this many duplicate ACKs (0 off).
    pub resend: i32,
    /// Turns congestion control off.
    pub no_congestion: bool,
    /// Send window in segments.
    pub send_window: i32,
    /// Receive window in segments.
    pub recv_window: i32,
    /// Largest datagram sent, framing included.
    pub mtu: usize,
    /// KCP stream mode: sends are packed into whole segments, so messages are not preserved.
    pub stream: bool,
    /// Transmissions of an unacknowledged segment before the session closes with
    /// [`CloseReason::DeadLink`].
    pub dead_link: u32,
    /// Datagram encryption, as kcp-go's crypt of the same name and key.
    pub crypt: Option<Arc<Crypt>>,
    /// kcp-go's forward error correction (kcptun default 10 data / 3 parity); either at zero
    /// turns it off. At most 32 data shards (and 256 in all) are accepted.
    pub data_shards: usize,
    /// See `data_shards`.
    pub parity_shards: usize,
    /// [`Session::send`] fails with `KcpError::Full` once this many segments wait, queued or
    /// in flight (0: twice the send window); [`KcpHandler::on_writable`] follows once they are
    /// down to half.
    pub write_queue: usize,
}

impl Default for KcpConfig {
    /// The reference implementation's normal mode.
    fn default() -> KcpConfig {
        KcpConfig {
            nodelay: 0,
            interval: 100,
            resend: 0,
            no_congestion: false,
            send_window: kcp::DEFAULT_WINDOW as i32,
            recv_window: kcp::DEFAULT_WINDOW as i32,
            mtu: kcp::DEFAULT_MTU as usize,
            stream: false,
            dead_link: 20,
            crypt: None,
            data_shards: 0,
            parity_shards: 0,
            write_queue: 0,
        }
    }
}

impl KcpConfig {
    /// kcptun's "fast3": nodelay, 10 ms interval, resend after 2, no congestion control.
    pub fn fast() -> KcpConfig {
        KcpConfig {
            nodelay: 1,
            interval: 10,
            resend: 2,
            no_congestion: true,
            ..KcpConfig::default()
        }
    }

    fn validate(&self) -> std::io::Result<()> {
        let fr = Framer::new(self.data_shards, self.parity_shards)
            .ok_or_else(|| invalid_input("bad FEC shard counts".into()))?;
        let ovh = fr.overhead(self.crypt.as_deref());
        if self.mtu < kcp::OVERHEAD + ovh + 1 || self.mtu > 1500 {
            return Err(invalid_input("MTU out of range for the framing".into()));
        }
        Ok(())
    }
}

/// Why a session closed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// [`Session::close`] closed it.
    Closed,
    /// A segment went unacknowledged through `KcpConfig::dead_link` transmissions.
    DeadLink,
    /// The peer started a new conversation from the same address.
    Replaced,
    /// The UDP connection under it closed (the engine's UDP idle timeout, an ICMP error, a
    /// shutdown) or could not be created.
    Transport,
}

/// The application side of a session.
pub trait KcpHandler: Send + 'static {
    /// A whole message (in stream mode, whatever bytes arrived), in order. It runs on the I/O
    /// thread that also reads the peer's ACKs, so it must not block waiting for
    /// [`Session::send`] to stop failing with `KcpError::Full`: queue or drop instead.
    fn on_message(&mut self, s: &Session, msg: Vec<u8>);
    /// A [`Session::send`] failed with `KcpError::Full` and the segments waiting are down to
    /// half of `KcpConfig::write_queue`: send again (link a relay's backpressure here: pause
    /// the source on `Full`, resume it here). Called once per refusal, on the I/O thread.
    fn on_writable(&mut self, _s: &Session) {}
    /// The session closed; called once.
    fn on_close(&mut self, _s: &Session, _why: CloseReason) {}
}

/// Session statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Segments sent for the first time.
    pub sent: u64,
    /// Segments retransmitted on timeout.
    pub retransmitted: u64,
    /// Segments retransmitted fast (duplicate ACKs).
    pub fast_retransmitted: u64,
    /// Loss events.
    pub lost: u64,
    /// Packets the FEC recovered.
    pub recovered: u64,
}

struct State {
    kcp: Kcp,
    fr: Framer,
    conn: Option<Conn<Udp>>,
    out: Vec<Vec<u8>>,
    closed: Option<CloseReason>,
    armed: Option<Instant>,
    /// A send was refused (`Full`): `on_writable` once the queue is down to half.
    want_writable: bool,
    /// A handler is running on its I/O loop; that loop already corks this connection for its
    /// receive batch, so do not flush the handler's reply in the middle of it.
    in_handler: bool,
}

struct Shared {
    cfg: KcpConfig,
    conv: u32,
    remote: SocketAddr,
    epoch: Instant,
    write_queue: usize,
    state: Mutex<State>,
    handler: Mutex<Option<Box<dyn KcpHandler>>>,
    owner: Option<Arc<ServerShared>>,
    client: bool,
}

/// A KCP conversation with one peer. Cheap to clone and usable from any thread.
#[derive(Clone)]
pub struct Session(Arc<Shared>);

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    fn new(
        cfg: &KcpConfig,
        conv: u32,
        remote: SocketAddr,
        owner: Option<Arc<ServerShared>>,
    ) -> Session {
        let fr = Framer::new(cfg.data_shards, cfg.parity_shards).expect("validated");
        let mut k = Kcp::new(conv);
        k.set_mtu(cfg.mtu - fr.overhead(cfg.crypt.as_deref()));
        k.nodelay(cfg.nodelay, cfg.interval, cfg.resend, cfg.no_congestion);
        k.set_window(cfg.send_window, cfg.recv_window);
        k.set_stream(cfg.stream);
        k.set_dead_link(cfg.dead_link);
        let write_queue = if cfg.write_queue == 0 {
            2 * cfg.send_window.max(1) as usize
        } else {
            cfg.write_queue
        };
        Session(Arc::new(Shared {
            cfg: cfg.clone(),
            conv,
            remote,
            epoch: Instant::now(),
            write_queue,
            state: Mutex::new(State {
                kcp: k,
                fr,
                conn: None,
                out: Vec::new(),
                closed: None,
                armed: None,
                want_writable: false,
                in_handler: false,
            }),
            handler: Mutex::new(None),
            client: owner.is_none(),
            owner,
        }))
    }

    /// The conversation id.
    pub fn conv(&self) -> u32 {
        self.0.conv
    }

    /// The peer's address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.0.remote
    }

    /// Whether the session is still open.
    pub fn is_open(&self) -> bool {
        lock(&self.0.state).closed.is_none()
    }

    /// Segments queued or in flight.
    pub fn wait_send(&self) -> usize {
        lock(&self.0.state).kcp.wait_send()
    }

    /// Counters since the session started.
    pub fn stats(&self) -> Stats {
        let st = lock(&self.0.state);
        let s = st.kcp.stats;
        Stats {
            sent: s[0],
            retransmitted: s[1],
            fast_retransmitted: s[2],
            lost: s[3],
            recovered: st.fr.recovered,
        }
    }

    /// Queues a message and sends what KCP allows right away. Fails with `KcpError::Closed`
    /// once closed, `KcpError::Full` when `KcpConfig::write_queue` segments wait, or as KCP's send.
    pub fn send(&self, msg: &[u8]) -> Result<(), KcpError> {
        let mut st = lock(&self.0.state);
        if st.closed.is_some() {
            return Err(KcpError::Closed);
        }
        if st.kcp.wait_send() >= self.0.write_queue {
            st.want_writable = true;
            return Err(KcpError::Full);
        }
        let add = st.kcp.send_segments(msg.len())?;
        if st.kcp.wait_send().saturating_add(add) > self.0.write_queue {
            st.want_writable = true;
            return Err(KcpError::Full);
        }
        st.kcp.send(msg)?;
        let now = self.now_ms();
        self.flush_locked(&mut st, now);
        self.unlock(st);
        Ok(())
    }

    /// Closes the session: what is due goes out, the handler's `on_close` runs.
    pub fn close(&self) {
        self.close_with(CloseReason::Closed);
    }

    fn now_ms(&self) -> u32 {
        self.0.epoch.elapsed().as_millis() as u32
    }

    fn flush_locked(&self, st: &mut State, now: u32) {
        let State { kcp, fr, out, .. } = st;
        let crypt = self.0.cfg.crypt.as_deref();
        kcp.flush(now, &mut |p| {
            fr.encode(crypt, p, i64::from(now), &mut |d| out.push(d));
        });
    }

    /// Flushes what is due, checks for a dead link, rearms the timer, releases the lock and
    /// sends what was framed.
    fn unlock(&self, mut st: std::sync::MutexGuard<'_, State>) {
        let mut dead = false;
        if st.closed.is_none() {
            let now = self.now_ms();
            if st
                .kcp
                .next_flush(now)
                .is_some_and(|at| at.wrapping_sub(now) as i32 <= 0)
            {
                self.flush_locked(&mut st, now);
            }
            dead = st.kcp.is_dead();
            if !dead {
                self.rearm(&mut st, now);
            }
        }
        let conn = st.conn.clone();
        let out = if conn.is_some() {
            std::mem::take(&mut st.out)
        } else {
            Vec::new()
        };
        let batch = st.fr.has_fec() && !st.in_handler && out.len() >= 8;
        drop(st);
        if let Some(c) = conn {
            send_out(&c, out, batch);
        }
        if dead {
            self.close_with(CloseReason::DeadLink);
        }
    }

    /// The receive batch is over: what is due goes out (see [`input_with`](Self::input_with)).
    fn flush_due(&self) {
        let st = lock(&self.0.state);
        if st.closed.is_some() {
            return;
        }
        self.unlock(st);
    }

    fn rearm(&self, st: &mut State, now: u32) {
        let Some(at) = st.kcp.next_flush(now) else {
            return;
        };
        let wait = (at.wrapping_sub(now) as i32).max(0) as u64;
        let when = Instant::now() + Duration::from_millis(wait);
        if st.armed.is_none_or(|a| when < a) {
            st.armed = Some(when);
            ticker().schedule(when, Arc::downgrade(&self.0));
        }
    }

    fn on_timer(&self, at: Instant) {
        let mut st = lock(&self.0.state);
        if st.armed != Some(at) || st.closed.is_some() {
            return;
        }
        st.armed = None;
        let now = self.now_ms();
        self.flush_locked(&mut st, now);
        self.unlock(st);
    }

    /// Feeds opened datagrams, then hands complete messages to the handler. `flush`: what is
    /// due (acknowledgments, data the peer's window let in) goes out now, else it waits for [`flush_due`](Self::flush_due) at the end of the
    /// receive batch, so that one datagram carries the acknowledgments of a whole batch, as
    /// kcp-go's interval flush gathers them, instead of one datagram each.
    fn input_with(&self, dgrams: &[impl AsRef<[u8]>], flush: bool) {
        let mut st = lock(&self.0.state);
        if st.closed.is_some() {
            return;
        }
        let now = self.now_ms();
        for d in dgrams {
            let d = d.as_ref();
            let State { kcp, fr, .. } = &mut *st;
            fr.decode(d, &mut |p| {
                let _ = kcp.input(p, now);
            });
        }
        let mut msgs = Vec::new();
        while let Some(m) = st.kcp.recv() {
            msgs.push(m);
        }
        // Acknowledgments may have made room for a refused sender.
        let writable = st.want_writable && st.kcp.wait_send() <= self.0.write_queue / 2;
        if writable {
            st.want_writable = false;
        }
        let call_handler = !msgs.is_empty() || writable;
        if call_handler {
            st.in_handler = true;
        }
        if flush {
            self.unlock(st);
        } else {
            drop(st);
        }
        if call_handler {
            self.deliver(msgs, writable);
            lock(&self.0.state).in_handler = false;
        }
    }

    fn deliver(&self, msgs: Vec<Vec<u8>>, writable: bool) {
        let Some(mut h) = lock(&self.0.handler).take() else {
            return;
        };
        for m in msgs {
            h.on_message(self, m);
        }
        if writable && self.is_open() {
            h.on_writable(self);
        }
        *lock(&self.0.handler) = Some(h);
        // A close while the handler was out could not notify it.
        if lock(&self.0.state).closed.is_some() {
            self.notify_close();
        }
    }

    fn notify_close(&self) {
        let h = lock(&self.0.handler).take();
        if let Some(mut h) = h {
            let why = lock(&self.0.state)
                .closed
                .clone()
                .unwrap_or(CloseReason::Closed);
            h.on_close(self, why);
        }
    }

    fn close_with(&self, why: CloseReason) {
        let mut st = lock(&self.0.state);
        if st.closed.is_some() {
            return;
        }
        if why == CloseReason::Closed {
            let now = self.now_ms();
            self.flush_locked(&mut st, now);
        }
        st.closed = Some(why);
        st.armed = None;
        let conn = st.conn.take();
        let out = std::mem::take(&mut st.out);
        let batch = st.fr.has_fec() && !st.in_handler && out.len() >= 8;
        drop(st);
        if let Some(c) = conn {
            send_out(&c, out, batch);
            if self.0.client {
                c.close_after_send();
            }
        }
        if let Some(o) = &self.0.owner {
            o.sessions.fetch_sub(1, Ordering::Relaxed);
        }
        self.notify_close();
    }

    fn attach(&self, conn: Conn<Udp>) {
        let mut st = lock(&self.0.state);
        if st.closed.is_some() {
            drop(st);
            conn.close();
            return;
        }
        st.conn = Some(conn);
        self.unlock(st);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sends a flush outside a receive-batch callback. With FEC, and only when there are enough
/// datagrams for a burst (echo replies and parity or a handful are left to akio-core's loop
/// batch), cork them so the UDP layer sends them in one `sendmmsg` / GSO batch instead of one
/// syscall each. Plain sessions keep their direct path: batching a non-FEC burst through GSO
/// measured slower than sending its datagrams.
fn send_out(c: &Conn<Udp>, out: Vec<Vec<u8>>, batch: bool) {
    if !batch {
        for d in out {
            let _ = c.send_owned(d);
        }
        return;
    }
    c.cork();
    for d in out {
        let _ = c.send_owned(d);
    }
    let _ = c.flush();
}

// ---- the timer thread shared by every session ----

struct Due {
    at: Instant,
    s: Weak<Shared>,
}

impl PartialEq for Due {
    fn eq(&self, o: &Due) -> bool {
        self.at == o.at
    }
}
impl Eq for Due {}
impl PartialOrd for Due {
    fn partial_cmp(&self, o: &Due) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Due {
    fn cmp(&self, o: &Due) -> std::cmp::Ordering {
        o.at.cmp(&self.at) // min-heap
    }
}

struct Ticker {
    heap: Mutex<BinaryHeap<Due>>,
    cv: Condvar,
}

impl Ticker {
    fn schedule(&self, at: Instant, s: Weak<Shared>) {
        let mut h = lock(&self.heap);
        let earliest = h.peek().is_none_or(|d| at < d.at);
        h.push(Due { at, s });
        drop(h);
        if earliest {
            self.cv.notify_one();
        }
    }

    fn run(&self) {
        let mut h = lock(&self.heap);
        loop {
            let now = Instant::now();
            match h.peek() {
                None => h = self.cv.wait(h).unwrap_or_else(|e| e.into_inner()),
                Some(d) if d.at > now => {
                    let wait = d.at - now;
                    h = self
                        .cv
                        .wait_timeout(h, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                Some(_) => {
                    let d = h.pop().expect("peeked");
                    drop(h);
                    if let Some(s) = d.s.upgrade() {
                        // A panic in a handler this reaches (`on_close` on a dead link) must not
                        // take the thread down: no session's timer would ever fire again.
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            Session(s).on_timer(d.at);
                        }));
                    }
                    h = lock(&self.heap);
                }
            }
        }
    }
}

fn ticker() -> &'static Ticker {
    static T: OnceLock<&'static Ticker> = OnceLock::new();
    T.get_or_init(|| {
        let t: &'static Ticker = Box::leak(Box::new(Ticker {
            heap: Mutex::new(BinaryHeap::new()),
            cv: Condvar::new(),
        }));
        std::thread::Builder::new()
            .name("akio-kcp-timer".into())
            .spawn(move || t.run())
            .expect("spawn the KCP timer thread");
        t
    })
}

// ---- the UDP side ----

type Factory = dyn Fn(&Session) -> Box<dyn KcpHandler> + Send + Sync;

/// Sessions a [`KcpServer`] holds at once by default (see [`KcpServer::max_sessions`]).
pub const DEFAULT_MAX_SESSIONS: usize = 4096;

struct ServerShared {
    cfg: KcpConfig,
    factory: Box<Factory>,
    max_sessions: usize,
    sessions: AtomicUsize,
}

/// Serves KCP on a UDP listener: an [`Acceptor`] whose peers each get a session. A datagram
/// from a peer without one starts a session when its first segment opens a conversation (data
/// with sequence number 0); a peer opening another conversation that way replaces its session.
pub struct KcpServer(Arc<ServerShared>);

impl std::fmt::Debug for KcpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KcpServer").finish_non_exhaustive()
    }
}

impl KcpServer {
    /// A server whose sessions get handlers from `factory`.
    /// Fails with `InvalidInput` when `cfg` is inconsistent (FEC shards, MTU).
    pub fn new<H: KcpHandler, F>(cfg: KcpConfig, factory: F) -> std::io::Result<KcpServer>
    where
        F: Fn(&Session) -> H + Send + Sync + 'static,
    {
        cfg.validate()?;
        Ok(KcpServer(Arc::new(ServerShared {
            cfg,
            factory: Box::new(move |s| Box::new(factory(s))),
            max_sessions: DEFAULT_MAX_SESSIONS,
            sessions: AtomicUsize::new(0),
        })))
    }

    /// Bounds the open sessions (default [`DEFAULT_MAX_SESSIONS`], 4096; 0 lifts the limit).
    /// A peer starting a conversation beyond it gets no session: its datagrams are dropped
    /// until a session closes. Every session holds KCP windows and buffers (up to
    /// `write_queue` segments of `mtu` bytes queued), so the limit bounds the server's memory
    /// against peers that open conversations and leave.
    #[must_use]
    pub fn max_sessions(mut self, n: usize) -> KcpServer {
        if let Some(s) = Arc::get_mut(&mut self.0) {
            s.max_sessions = n;
        }
        self
    }

    /// Open sessions.
    pub fn sessions(&self) -> usize {
        self.0.sessions.load(Ordering::Relaxed)
    }
}

impl Acceptor for KcpServer {
    type Handler = Udp;
    fn on_open(&self, _c: &Conn<Udp>) -> Udp {
        Udp {
            batched: false,
            held: false,
            server: Some(self.0.clone()),
            session: None,
        }
    }
}

/// The UDP connection handler under a session (internal).
#[doc(hidden)]
pub struct Udp {
    server: Option<Arc<ServerShared>>,
    session: Option<Session>,
    /// The I/O loop reports the end of receive batches (it called `on_batch_end` once): from
    /// then on what a batch's datagrams make due goes out at its end.
    batched: bool,
    /// The session took datagrams in this batch without flushing.
    held: bool,
}

impl std::fmt::Debug for Udp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Udp").finish_non_exhaustive()
    }
}

impl Udp {
    fn start(&self, c: &Conn<Udp>, conv: u32) -> Option<Session> {
        let srv = self.server.as_ref()?;
        if srv.max_sessions > 0 && srv.sessions.load(Ordering::Relaxed) >= srv.max_sessions {
            return None;
        }
        srv.sessions.fetch_add(1, Ordering::Relaxed);
        let s = Session::new(&srv.cfg, conv, c.peer_addr(), Some(srv.clone()));
        let h = (srv.factory)(&s);
        *lock(&s.0.handler) = Some(h);
        s.attach(c.clone());
        Some(s)
    }
}

impl Handler for Udp {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        let (crypt, server) = match (&self.server, &self.session) {
            (Some(srv), _) => (srv.cfg.crypt.clone(), true),
            (None, Some(s)) => (s.0.cfg.crypt.clone(), false),
            (None, None) => return,
        };
        let Some(o) = frame::open(crypt.as_deref(), data) else {
            return;
        };
        if let Some(s) = &self.session {
            if !s.is_open() && server {
                self.session = None;
            }
        }
        let peek = frame::peek(&o);
        if let Some(s) = &self.session {
            if !server || peek.is_none_or(|(conv, _, _)| conv == s.conv()) {
                s.input_with(&[o], !self.batched);
                self.held |= self.batched;
                return;
            }
        }
        let Some((conv, cmd, sn)) = peek else {
            return;
        };
        if cmd != 81 || sn != 0 {
            return; // not a conversation's start: the peer's session is gone
        }
        if let Some(old) = self.session.take() {
            old.close_with(CloseReason::Replaced);
        }
        self.session = self.start(c, conv);
        if let Some(s) = &self.session {
            s.input_with(&[o], !self.batched);
            self.held |= self.batched;
        }
    }

    fn on_batch_end(&mut self, _c: &Conn<Self>) {
        self.batched = true;
        if std::mem::take(&mut self.held) {
            if let Some(s) = &self.session {
                s.flush_due();
            }
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio_core::Error>) {
        if let Some(s) = self.session.take() {
            s.close_with(CloseReason::Transport);
        }
    }
}

struct Client(Session);

impl Acceptor for Client {
    type Handler = Udp;
    fn on_open(&self, c: &Conn<Udp>) -> Udp {
        self.0.attach(c.clone());
        Udp {
            server: None,
            session: Some(self.0.clone()),
            batched: false,
            held: false,
        }
    }
}

/// Starts a client session to `addr` with a random conversation id. The engine needs UDP
/// client threads ([`akio::EngineBuilder::udp_client_threads`]) and must be started. Messages
/// may be sent right away; they go out once the socket is up.
pub fn dial<H: KcpHandler>(
    engine: &akio::Engine,
    addr: SocketAddr,
    cfg: KcpConfig,
    handler: H,
) -> std::io::Result<Session> {
    let mut b = [0u8; 4];
    akio_crypto::rand::fill_random(&mut b)?;
    dial_conv(engine, addr, u32::from_le_bytes(b), cfg, handler)
}

/// [`dial`] with a chosen conversation id.
pub fn dial_conv<H: KcpHandler>(
    engine: &akio::Engine,
    addr: SocketAddr,
    conv: u32,
    cfg: KcpConfig,
    handler: H,
) -> std::io::Result<Session> {
    cfg.validate()?;
    let s = Session::new(&cfg, conv, addr, None);
    *lock(&s.0.handler) = Some(Box::new(handler));
    let failed = s.clone();
    engine.dial_udp(addr, Client(s.clone()), move |_e| {
        failed.close_with(CloseReason::Transport);
    });
    Ok(s)
}

/// An `InvalidInput` error with `msg`.
pub(crate) fn invalid_input(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A handler that keeps what arrives.
    struct Keep;
    impl KcpHandler for Keep {
        fn on_message(&mut self, _s: &Session, _m: Vec<u8>) {}
    }

    /// 64 data segments of a peer, each its own datagram.
    fn burst(conv: u32) -> Vec<Vec<u8>> {
        let mut peer = Kcp::new(conv);
        peer.set_mtu(1400);
        peer.nodelay(1, 10, 2, true);
        peer.set_window(128, 128);
        for _ in 0..64 {
            peer.send(&[7u8; 1000]).unwrap();
        }
        let mut out = Vec::new();
        peer.flush(0, &mut |p| out.push(p.to_vec()));
        out
    }

    /// The datagrams a session without a socket framed (they wait in `out`).
    fn framed(s: &Session) -> usize {
        lock(&s.0.state).out.len()
    }

    fn session(conv: u32) -> Session {
        let s = Session::new(
            &KcpConfig::fast(),
            conv,
            "127.0.0.1:9".parse().unwrap(),
            None,
        );
        *lock(&s.0.handler) = Some(Box::new(Keep));
        s
    }

    /// A receive batch's acknowledgments leave together at its end: the 64 segments of one
    /// batch are acknowledged in 2 datagrams (64 acknowledgments of 24 bytes), where flushing
    /// after each datagram sent 64, one per segment. kcp-go gathers them likewise (in its
    /// interval flush); one datagram each loaded both ends' sockets and I/O threads twice
    /// over and made the receive buffers overflow under bulk transfers.
    #[test]
    fn a_batch_is_acknowledged_together() {
        let conv = 0x1234;
        let data = burst(conv);
        assert_eq!(data.len(), 64);

        let held = session(conv);
        for d in &data {
            held.input_with(std::slice::from_ref(d), false);
        }
        assert_eq!(framed(&held), 0, "nothing goes out during the batch");
        held.flush_due();
        assert_eq!(framed(&held), 2);

        let eager = session(conv);
        for d in &data {
            eager.input_with(std::slice::from_ref(d), true);
        }
        assert_eq!(framed(&eager), 64);
    }
}
