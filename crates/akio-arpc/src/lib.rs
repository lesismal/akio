#![forbid(unsafe_code)]
//! arpc on `akio`: two-way calls, notifies, asynchronous calls, streams and broadcast on the wire
//! format of [lesismal/arpc](https://github.com/lesismal/arpc) and fib's `arpc` package, so a
//! peer of either talks to one of these.
//!
//! Every connection is a [`Peer`] on both ends: it calls the other side and serves the other
//! side's calls with the [`Routes`] it was given. Payloads are bytes (Go peers send `string` and
//! `[]byte` as they are, and other values JSON-encoded by default).
//!
//! Handlers run inline on the connection's I/O thread and must not block; [`Context::detach`]
//! answers later from any thread.
//!
//! Middleware ([`Routes::middleware`], [`Routes::method_middleware`]) wraps the handlers of
//! requests and notifies; [coders](coder) transform whole frames on the wire (gzip, appended
//! [`Values`]) with the same reserved-header bits as Go arpc's; a [`Pool`] spreads calls over
//! several connections.
//!
//! ```no_run
//! # use std::sync::Arc; use akio::{Engine, EngineRef, Listener}; use akio_arpc::{Routes, Server};
//! let routes = Routes::new().handle("/echo", |ctx| {
//!     let body = ctx.body().to_vec();
//!     ctx.write(&body);
//! });
//! let server = Server::new(Arc::new(routes));
//! let engine = Engine::builder()
//!     .listen(Listener::tcp("127.0.0.1:8888".parse().unwrap()).serve(server.clone()))
//!     .build()
//!     .unwrap();
//! engine.run().unwrap();
//! ```
//!
//! The engine's graceful shutdown ([`Engine::shutdown`]) ends every connection, client and
//! server alike, once its work is done: calls already sent wait for their answers and calls
//! being served are answered, while new calls fail with [`CallError::Closed`] unsent, the
//! peer's new calls are answered with [`SERVER_BUSY`], and a client stops reconnecting; the
//! connection closes at once when nothing is in flight. Streams do not hold it: they end
//! ([`StreamEvent::Eof`]) when it closes.
//!
//! Guide: [arpc](https://lesismal.github.io/akio/en/protocols/arpc.html)
//! (中文: [arpc](https://lesismal.github.io/akio/zh-CN/protocols/arpc.html)).
#![warn(clippy::unwrap_used)]

pub mod coder;
mod deadline;
#[cfg(any(test, feature = "fuzzing"))]
#[doc(hidden)]
pub mod fuzzing;
mod pool;
pub mod proto;

pub use coder::{Coder, Values};
pub use pool::{Balance, Pool, PoolBuilder};

use std::{
    collections::HashMap,
    future::Future,
    hash::{BuildHasherDefault, Hasher},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Condvar, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll, Waker},
    time::{Duration, Instant},
};

use akio::{Acceptor, Conn, Engine, EngineRef, Handler};
use akio_buf::SharedBuf;
use akio_core::ConnInner;

use crate::{
    deadline::Timer,
    proto::{Cmd, Decoder, FrameError, Message, encode},
};

/// Error text of a call to a method the peer does not serve (the same as Go's).
pub const METHOD_NOT_FOUND: &str = "method not found";

/// Error text of a call that found the logical pool full ([`Routes::handlers_on_logical_pool`]),
/// or that came while the engine shuts down.
pub const SERVER_BUSY: &str = "server busy";

/// Default most streams the peer may have open on one connection
/// ([`Routes::max_streams_per_conn`]).
pub const DEFAULT_MAX_STREAMS_PER_CONN: usize = 1024;

/// Default timeout of calls made without one ([`Routes::call_timeout`]).
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Default most calls waiting for their answer on one connection
/// ([`Routes::max_pending_calls`]).
pub const DEFAULT_MAX_PENDING_CALLS: usize = 65_536;

/// Default most peers a [`Server`] keeps open at once ([`Server::max_peers`]).
pub const DEFAULT_MAX_PEERS: usize = 10_000;

/// Default idle timeout applied to connections accepted by a [`Server`]
/// ([`Server::idle_timeout`]).
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// The hash of the route tables: they are built once and peers only look names up in them
/// (they cannot insert), so a fast unkeyed hash is safe here and cheaper than SipHash.
#[derive(Default, Clone, Copy)]
struct RouteHasher(u64);

impl RouteHasher {
    #[inline]
    fn add(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for RouteHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut it = bytes.chunks_exact(8);
        for c in &mut it {
            self.add(u64::from_le_bytes(c.try_into().expect("8 bytes")));
        }
        let rest = it.remainder();
        if !rest.is_empty() {
            let mut b = [0u8; 8];
            b[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type RouteMap<V> = HashMap<String, V, BuildHasherDefault<RouteHasher>>;

type HandlerFn = Arc<dyn Fn(&mut Context) + Send + Sync>;
type MiddlewareFn = Arc<dyn Fn(&mut Context, Next<'_>) + Send + Sync>;
type StreamFn =
    Arc<dyn Fn(&Stream) -> Box<dyn FnMut(&Stream, StreamEvent<'_>) + Send> + Send + Sync>;
type PeerFn = Arc<dyn Fn(&Peer) + Send + Sync>;
type ReadyFn = Box<dyn FnOnce(Peer) + Send>;
type StreamCb = Box<dyn FnMut(&Stream, StreamEvent<'_>) + Send>;

/// A connection's streams by (id, opened by this side).
#[derive(Default)]
struct Streams {
    map: HashMap<(u64, bool), Arc<Mutex<StreamState>>>,
    /// Entries opened by the peer (bounded by [`Routes::max_streams_per_conn`]).
    remote: usize,
}

impl Streams {
    fn remove(&mut self, key: &(u64, bool)) {
        if self.map.remove(key).is_some() && !key.1 {
            self.remote -= 1;
        }
    }
}

/// A method's own middleware and handler (`None`: served by the fallback).
#[derive(Default)]
struct Route {
    middleware: Vec<MiddlewareFn>,
    handler: Option<HandlerFn>,
}

/// Methods served to the peer, their middleware, coders, connection hooks and limits.
///
/// Built once and shared ([`Arc`]) by every connection that uses it, on servers and clients
/// alike: a client's routes serve the calls and notifies its server sends it, and their
/// coders and middleware apply there too.
pub struct Routes {
    handlers: RouteMap<Route>,
    streams: RouteMap<StreamFn>,
    middleware: Vec<MiddlewareFn>,
    coders: Vec<Arc<dyn Coder>>,
    on_connected: Option<PeerFn>,
    on_disconnected: Option<PeerFn>,
    max_body: Option<usize>,
    max_streams: usize,
    max_pending: usize,
    call_timeout: Option<Duration>,
    handlers_on_logical_pool: bool,
}

impl Default for Routes {
    fn default() -> Self {
        Routes {
            handlers: RouteMap::default(),
            streams: RouteMap::default(),
            middleware: Vec::new(),
            coders: Vec::new(),
            on_connected: None,
            on_disconnected: None,
            max_body: None,
            max_streams: DEFAULT_MAX_STREAMS_PER_CONN,
            max_pending: DEFAULT_MAX_PENDING_CALLS,
            call_timeout: Some(DEFAULT_CALL_TIMEOUT),
            handlers_on_logical_pool: false,
        }
    }
}

impl std::fmt::Debug for Routes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Routes").finish_non_exhaustive()
    }
}

impl Routes {
    /// No methods.
    pub fn new() -> Routes {
        Routes::default()
    }

    /// Serves `method` (requests and notifies). `""` is the fallback for unknown methods;
    /// without it they get the error [`METHOD_NOT_FOUND`].
    #[must_use]
    pub fn handle(
        mut self,
        method: &str,
        f: impl Fn(&mut Context) + Send + Sync + 'static,
    ) -> Routes {
        self.handlers.entry(method.to_owned()).or_default().handler = Some(Arc::new(f));
        self
    }

    /// Adds middleware that wraps the handler of every request and notify (those of unknown
    /// methods too), in the order added and before any method's own
    /// ([`method_middleware`](Self::method_middleware)), whenever the methods are registered.
    ///
    /// Middleware runs the rest of the chain with [`Next::run`]: what it does before is
    /// "before the handler", what it does after is "after" (the answer, if any, has been
    /// sent by then; [`Context::responded`] tells). Returning without calling it aborts the
    /// chain: answer with [`Context::error`] first, or the caller gets no answer and times
    /// out. Middleware runs on the I/O thread like handlers and must not block. Streams have
    /// no middleware (as in Go).
    ///
    /// ```
    /// # use akio_arpc::Routes;
    /// let routes = Routes::new()
    ///     .middleware(|ctx, next| {
    ///         if ctx.values().get("token").is_none() && ctx.method() != "/login" {
    ///             return ctx.error("unauthorized"); // abort
    ///         }
    ///         next.run(ctx);
    ///     })
    ///     .handle("/login", |ctx| ctx.write(b"ok"));
    /// ```
    #[must_use]
    pub fn middleware(
        mut self,
        f: impl Fn(&mut Context, Next<'_>) + Send + Sync + 'static,
    ) -> Routes {
        self.middleware.push(Arc::new(f));
        self
    }

    /// Adds middleware for `method` alone, after the global middleware and before its handler
    /// (or the fallback, if `method` has no handler of its own).
    #[must_use]
    pub fn method_middleware(
        mut self,
        method: &str,
        f: impl Fn(&mut Context, Next<'_>) + Send + Sync + 'static,
    ) -> Routes {
        self.handlers
            .entry(method.to_owned())
            .or_default()
            .middleware
            .push(Arc::new(f));
        self
    }

    /// Adds a [`Coder`]: frames sent are encoded by the coders in the order added, frames
    /// received decoded in the opposite order. Both ends need the same chain (as with Go's
    /// `Handler.UseCoder`); a peer without it cannot read coded frames.
    #[must_use]
    pub fn coder(mut self, c: impl Coder) -> Routes {
        self.coders.push(Arc::new(c));
        self
    }

    /// Serves streams the peer opens for `method`: `open` runs on the first message and returns
    /// the callback that receives this and every later message of the stream.
    #[must_use]
    pub fn handle_stream<F>(
        mut self,
        method: &str,
        open: impl Fn(&Stream) -> F + Send + Sync + 'static,
    ) -> Routes
    where
        F: FnMut(&Stream, StreamEvent<'_>) + Send + 'static,
    {
        self.streams
            .insert(method.to_owned(), Arc::new(move |s| Box::new(open(s))));
        self
    }

    /// Runs when a connection is established.
    #[must_use]
    pub fn on_connected(mut self, f: impl Fn(&Peer) + Send + Sync + 'static) -> Routes {
        self.on_connected = Some(Arc::new(f));
        self
    }

    /// Runs when a connection is lost.
    #[must_use]
    pub fn on_disconnected(mut self, f: impl Fn(&Peer) + Send + Sync + 'static) -> Routes {
        self.on_disconnected = Some(Arc::new(f));
        self
    }

    /// Longest body (method + payload) accepted; longer closes the connection. Default 64 MiB.
    #[must_use]
    pub fn max_body_bytes(mut self, n: usize) -> Routes {
        self.max_body = Some(n);
        self
    }

    /// Most streams the peer may have open at once on one connection (default
    /// [`DEFAULT_MAX_STREAMS_PER_CONN`], 1024). A stream opened past it is ended at once (the
    /// opener gets its end, as for a method that is not served) and its message dropped.
    /// Streams this side opens are not counted.
    #[must_use]
    pub fn max_streams_per_conn(mut self, n: usize) -> Routes {
        self.max_streams = n;
        self
    }

    /// Most calls one connection may have waiting for their answer (default
    /// [`DEFAULT_MAX_PENDING_CALLS`], 65536). A call made past it fails at once with
    /// [`CallError::Overloaded`] and is not sent.
    #[must_use]
    pub fn max_pending_calls(mut self, n: usize) -> Routes {
        self.max_pending = n;
        self
    }

    /// Timeout of calls on connections using these routes that are made without one
    /// ([`Peer::call`] / [`Peer::call_async`] with `None`). Default
    /// [`DEFAULT_CALL_TIMEOUT`] (30 s), so a peer that never answers cannot grow the table of
    /// pending calls for ever; `None` lets such calls wait until the connection closes.
    #[must_use]
    pub fn call_timeout(mut self, t: Option<Duration>) -> Routes {
        self.call_timeout = t;
        self
    }

    /// Run each request's and notify's middleware and handler on the engine's logical pool
    /// instead of the connection's I/O thread, so handlers may block and the requests of one
    /// connection are served at the same time: answers go out as they are ready (callers match
    /// them by sequence number), and notifies may be handled in any order. Streams stay on the
    /// I/O thread, in order. When the pool's queue is full a request is answered with the
    /// error [`SERVER_BUSY`] (a notify is dropped). Default `false`.
    #[must_use]
    pub fn handlers_on_logical_pool(mut self, on: bool) -> Routes {
        self.handlers_on_logical_pool = on;
        self
    }
}

thread_local! {
    /// Set while a job the pool refused runs here instead, to answer [`SERVER_BUSY`] (a
    /// refused job comes back as an opaque `FnOnce`).
    static REFUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs the middleware and handler of `ctx`.
fn serve(routes: &Routes, ctx: &mut Context) {
    let route = routes.handlers.get(ctx.msg.method.as_str());
    let handler = match route.and_then(|r| r.handler.as_ref()) {
        Some(h) => Some(h),
        None => routes.handlers.get("").and_then(|r| r.handler.as_ref()),
    };
    let local = route.map_or(&[][..], |r| r.middleware.as_slice());
    if routes.middleware.is_empty() && local.is_empty() {
        match handler {
            Some(h) => h(ctx),
            None => ctx.error(METHOD_NOT_FOUND),
        }
    } else {
        Next {
            global: &routes.middleware,
            local,
            handler,
        }
        .run(ctx);
    }
}

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CallError {
    /// The peer answered with an error (its text).
    Remote(String),
    /// The connection is gone (or was lost before the answer).
    Closed,
    /// No answer in time.
    Timeout,
    /// Too many calls already wait for their answer on the connection
    /// ([`Routes::max_pending_calls`]); this one was not sent.
    Overloaded,
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Remote(s) => write!(f, "{s}"),
            CallError::Closed => f.write_str("connection closed"),
            CallError::Timeout => f.write_str("timeout"),
            CallError::Overloaded => f.write_str("too many pending calls"),
        }
    }
}

impl std::error::Error for CallError {}

/// The outcome of a call: the response payload or an error.
pub type CallResult = Result<Vec<u8>, CallError>;
type CallCb = Box<dyn FnOnce(CallResult) + Send>;

/// A call waiting for its answer.
struct PendingCall {
    done: CallCb,
    timer: Option<Timer>,
    /// `done` is the crate's own, which only signals a waiter ([`Peer::call`]): it may run on
    /// the deadline thread. A caller's `done` may block, so at the deadline it goes to the
    /// callbacks thread ([`deadline::hand_off`]).
    inline: bool,
}

/// One message of a stream, or its end.
pub enum StreamEvent<'a> {
    /// A message's payload.
    Message(&'a [u8]),
    /// The peer closed its sending half (or the connection is gone).
    Eof,
}

impl<'a> std::fmt::Debug for StreamEvent<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamEvent").finish_non_exhaustive()
    }
}

struct StreamState {
    cb: StreamCb,
}

struct PeerInner {
    conn: Mutex<Option<Arc<ConnInner>>>,
    routes: Arc<Routes>,
    seq: AtomicU64,
    /// Calls waiting for their answer, with their timeout.
    pending: Mutex<HashMap<u64, PendingCall>>,
    /// The length of `pending`, stored under its lock (read without it by pools).
    pending_len: AtomicUsize,
    streams: Mutex<Streams>,
    /// For clients: how to reconnect.
    redial: Option<Redial>,
    stopped: AtomicBool,
    /// The engine is shutting down: no new calls, and the connection closes once `pending`
    /// and `serving` are both empty.
    draining: AtomicBool,
    /// The peer's calls being served: answered neither yet nor dropped unanswered.
    serving: AtomicUsize,
    /// Whether a connection is attached (read without the lock by pools).
    connected: AtomicBool,
    /// Ping interval of a client with a heartbeat.
    heartbeat: Option<Duration>,
    /// When the connection last received anything, in [`now_ms`] (heartbeat only).
    last_rx: AtomicU64,
    /// When the heartbeat last sent a ping, in [`now_ms`] (0: none since connecting).
    last_ping: AtomicU64,
}

/// How a client reconnects.
#[derive(Clone)]
struct Redial {
    engine: EngineRef,
    addr: SocketAddr,
    interval: Duration,
}

impl PeerInner {
    fn new(
        routes: Arc<Routes>,
        conn: Option<Arc<ConnInner>>,
        redial: Option<Redial>,
        heartbeat: Option<Duration>,
    ) -> PeerInner {
        PeerInner {
            connected: AtomicBool::new(conn.is_some()),
            conn: Mutex::new(conn),
            routes,
            seq: AtomicU64::new(0),
            pending: Mutex::new(HashMap::new()),
            pending_len: AtomicUsize::new(0),
            streams: Mutex::new(Streams::default()),
            redial,
            stopped: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            serving: AtomicUsize::new(0),
            heartbeat,
            last_rx: AtomicU64::new(now_ms()),
            last_ping: AtomicU64::new(0),
        }
    }

    /// Encodes a message and runs the coders over it.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn frame(
        &self,
        cmd: Cmd,
        flags: u8,
        local: bool,
        eof: bool,
        method: &str,
        seq: u64,
        payload: &[u8],
        values: &Values,
    ) -> Vec<u8> {
        let mut f = encode(cmd, flags, local, eof, method, seq, payload);
        if !self.routes.coders.is_empty() {
            coder::encode_frame(&self.routes.coders, &mut f, values);
        }
        f
    }
}

/// Milliseconds since the first call in this process.
fn now_ms() -> u64 {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// One end of an arpc connection: call, notify and stream to the peer. Cheap to clone.
#[derive(Clone)]
pub struct Peer(Arc<PeerInner>);

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer").finish_non_exhaustive()
    }
}

impl Peer {
    fn conn(&self) -> Option<Arc<ConnInner>> {
        self.0
            .conn
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn send(&self, frame: Vec<u8>) -> bool {
        match self.conn() {
            Some(c) => c.send_owned(frame).is_ok(),
            None => false,
        }
    }

    /// Whether the connection is up (and takes calls: not while the engine shuts down).
    pub fn is_connected(&self) -> bool {
        !self.0.draining.load(Ordering::SeqCst) && self.conn().is_some_and(|c| c.is_open())
    }

    /// The peer's address.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.conn().map(|c| c.peer_addr())
    }

    /// Calls `method`; `done` receives the answer, an error, or `Timeout` after `timeout`
    /// (`None`: the routes' [`call_timeout`](Routes::call_timeout), 30 s by default).
    ///
    /// `done` runs on the connection's I/O thread for an answer or the connection's loss, and
    /// must not block there; at once on this thread when the call is not sent (`Overloaded`,
    /// `Closed`); and for `Timeout` on the callbacks thread (`akio-arpc-callbacks`, shared by
    /// every peer in the process, never the thread that fires deadlines), where a blocking
    /// [`call`](Self::call)`.wait()` does not stall other calls' deadlines, but does delay the
    /// other calls' `done` at their timeouts.
    pub fn call_async(
        &self,
        method: &str,
        payload: &[u8],
        timeout: Option<Duration>,
        done: impl FnOnce(CallResult) + Send + 'static,
    ) {
        self.call_async_with(method, payload, timeout, &Values::new(), done);
    }

    /// [`call_async`](Self::call_async) with values for the coders (an [`Appender`](
    /// coder::Appender) sends them to the peer's middleware and handler).
    pub fn call_async_with(
        &self,
        method: &str,
        payload: &[u8],
        timeout: Option<Duration>,
        values: &Values,
        done: impl FnOnce(CallResult) + Send + 'static,
    ) {
        self.start_call(method, payload, timeout, values, Box::new(done), false);
    }

    /// [`call_async_with`](Self::call_async_with); `inline`: `done` is the crate's own and only
    /// signals a waiter, so it may run on the deadline thread.
    fn start_call(
        &self,
        method: &str,
        payload: &[u8],
        timeout: Option<Duration>,
        values: &Values,
        done: CallCb,
        inline: bool,
    ) {
        let seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let frame = self
            .0
            .frame(Cmd::Request, 0, false, false, method, seq, payload, values);
        let deadline = timeout
            .or(self.0.routes.call_timeout)
            .and_then(|t| Instant::now().checked_add(t));
        {
            let mut pending = self.0.pending.lock().unwrap_or_else(|p| p.into_inner());
            if self.0.draining.load(Ordering::SeqCst) {
                // The engine shuts down: never sent.
                drop(pending);
                done(Err(CallError::Closed));
                return;
            }
            if pending.len() >= self.0.routes.max_pending {
                drop(pending);
                done(Err(CallError::Overloaded));
                return;
            }
            // Armed under the lock: a timer that fires at once waits for the entry.
            let timer = deadline.map(|at| {
                let me = Arc::downgrade(&self.0);
                Timer::at(at, move || {
                    if let Some(p) = me.upgrade() {
                        Peer(p).time_out(seq);
                    }
                })
            });
            pending.insert(
                seq,
                PendingCall {
                    done,
                    timer,
                    inline,
                },
            );
            self.0.pending_len.store(pending.len(), Ordering::Relaxed);
        }
        if !self.send(frame) {
            self.complete(seq, Err(CallError::Closed));
        }
    }

    /// Calls `method` and returns a handle to wait on or await (`timeout` as in
    /// [`call_async`](Self::call_async)).
    pub fn call(&self, method: &str, payload: &[u8], timeout: Option<Duration>) -> CallFuture {
        let shared = Arc::new(Shared::default());
        let s = shared.clone();
        let done: CallCb = Box::new(move |r| s.done(r));
        self.start_call(method, payload, timeout, &Values::new(), done, true);
        CallFuture(shared)
    }

    /// [`call`](Self::call) with values for the coders.
    pub fn call_with(
        &self,
        method: &str,
        payload: &[u8],
        timeout: Option<Duration>,
        values: &Values,
    ) -> CallFuture {
        let shared = Arc::new(Shared::default());
        let s = shared.clone();
        let done: CallCb = Box::new(move |r| s.done(r));
        self.start_call(method, payload, timeout, values, done, true);
        CallFuture(shared)
    }

    /// Sends a one-way notify. `false` if the connection is down (or the engine shuts down).
    pub fn notify(&self, method: &str, payload: &[u8]) -> bool {
        self.notify_with(method, payload, &Values::new())
    }

    /// [`notify`](Self::notify) with values for the coders.
    pub fn notify_with(&self, method: &str, payload: &[u8], values: &Values) -> bool {
        if self.0.draining.load(Ordering::SeqCst) {
            return false;
        }
        let seq = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.send(
            self.0
                .frame(Cmd::Notify, 0, false, false, method, seq, payload, values),
        )
    }

    /// Calls waiting for their answer on this connection.
    pub fn pending_calls(&self) -> usize {
        self.0.pending_len.load(Ordering::Relaxed)
    }

    /// Sends a ping (answered with a pong, which only refreshes the heartbeat).
    pub fn ping(&self) -> bool {
        self.send(proto::ping())
    }

    /// Opens a stream for `method`; `on_event` receives the peer's messages and end.
    pub fn new_stream(
        &self,
        method: &str,
        on_event: impl FnMut(&Stream, StreamEvent<'_>) + Send + 'static,
    ) -> Stream {
        let id = self.0.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let s = Stream {
            peer: self.clone(),
            id,
            local: true,
            method: method.to_owned(),
        };
        self.0
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map
            .insert(
                (id, true),
                Arc::new(Mutex::new(StreamState {
                    cb: Box::new(on_event),
                })),
            );
        s
    }

    /// Closes the connection (and stops reconnecting).
    pub fn close(&self) {
        // The same lock as `Attach::on_open`: a dial that opens after this sees `stopped` and
        // closes its fresh connection instead of attaching it, and one that opened before is
        // found here and closed.
        let c = {
            let conn = self.0.conn.lock().unwrap_or_else(|p| p.into_inner());
            self.0.stopped.store(true, Ordering::Release);
            conn.clone()
        };
        if let Some(c) = c {
            c.close();
        }
    }

    /// The engine is shutting down (a follow-up of akit's A301): no more calls or
    /// reconnecting, and the connection closed once the calls in flight both ways are over
    /// (at once when there are none).
    fn shut_down(&self) {
        self.0.stopped.store(true, Ordering::Release);
        {
            // Under the calls' lock: a call either is refused or counts as pending here.
            let _g = self.0.pending.lock().unwrap_or_else(|p| p.into_inner());
            self.0.draining.store(true, Ordering::SeqCst);
        }
        self.close_if_drained();
    }

    /// While the engine shuts down: closes the connection once no call is in flight, after
    /// what was queued (the last answers) is written.
    fn close_if_drained(&self) {
        if self.0.draining.load(Ordering::SeqCst)
            && self.0.pending_len.load(Ordering::Acquire) == 0
            && self.0.serving.load(Ordering::SeqCst) == 0
        {
            if let Some(c) = self.conn() {
                c.close_after_send();
            }
        }
    }

    fn take_pending(&self, seq: u64) -> Option<PendingCall> {
        let mut g = self.0.pending.lock().unwrap_or_else(|p| p.into_inner());
        let e = g.remove(&seq);
        self.0.pending_len.store(g.len(), Ordering::Relaxed);
        e
    }

    fn complete(&self, seq: u64, r: CallResult) {
        if let Some(c) = self.take_pending(seq) {
            if let Some(t) = c.timer {
                t.cancel();
            }
            (c.done)(r);
            self.close_if_drained();
        }
    }

    /// The call's deadline passed (on the deadline thread): a caller's `done` runs on the
    /// callbacks thread, so a blocking call there cannot stall every deadline.
    fn time_out(&self, seq: u64) {
        if let Some(c) = self.take_pending(seq) {
            if c.inline {
                (c.done)(Err(CallError::Timeout));
            } else {
                let done = c.done;
                deadline::hand_off(move || done(Err(CallError::Timeout)));
            }
            self.close_if_drained();
        }
    }

    fn fail_all(&self) {
        let pending: Vec<_> = {
            let mut g = self.0.pending.lock().unwrap_or_else(|p| p.into_inner());
            self.0.pending_len.store(0, Ordering::Relaxed);
            g.drain().map(|(_, c)| c).collect()
        };
        for c in pending {
            if let Some(t) = c.timer {
                t.cancel();
            }
            (c.done)(Err(CallError::Closed));
        }
        let streams: Vec<_> = {
            let mut g = self.0.streams.lock().unwrap_or_else(|p| p.into_inner());
            g.remote = 0;
            g.map.drain().collect()
        };
        for ((id, local), st) in streams {
            let s = Stream {
                peer: self.clone(),
                id,
                local,
                method: String::new(),
            };
            (st.lock().unwrap_or_else(|p| p.into_inner()).cb)(&s, StreamEvent::Eof);
        }
    }

    /// Dispatches one message received on `conn`.
    fn on_message(&self, conn: &Arc<ConnInner>, m: Message, values: Values) {
        match m.cmd {
            Cmd::Ping => {
                let _ = conn.send_owned(proto::pong());
            }
            Cmd::Pong => {}
            Cmd::Request | Cmd::Notify => {
                let request = m.cmd == Cmd::Request;
                let mut ctx = Context {
                    peer: self.clone(),
                    conn: conn.clone(),
                    msg: m,
                    responded: false,
                    values,
                    serving: None,
                };
                if self.0.draining.load(Ordering::SeqCst) {
                    // The engine shuts down: new calls are refused, notifies dropped.
                    return ctx.error(SERVER_BUSY);
                }
                if request {
                    ctx.serving = Some(Serving::new(self));
                }
                if !self.0.routes.handlers_on_logical_pool {
                    return serve(&self.0.routes, &mut ctx);
                }
                let job: akio_core::Job = Box::new(move || {
                    if REFUSED.get() {
                        return ctx.error(SERVER_BUSY);
                    }
                    let routes = ctx.peer.0.routes.clone();
                    serve(&routes, &mut ctx);
                });
                if let Err(job) = conn.execute(job) {
                    REFUSED.set(true);
                    job();
                    REFUSED.set(false);
                }
            }
            Cmd::Response => {
                let r = if m.error {
                    Err(CallError::Remote(
                        String::from_utf8_lossy(&m.payload).into_owned(),
                    ))
                } else {
                    Ok(m.payload)
                };
                self.complete(m.seq, r);
            }
            Cmd::Stream => self.on_stream(m),
        }
    }

    fn on_stream(&self, m: Message) {
        // The opener sets the local bit; from here, a local-bit message is the peer's stream.
        let ours = !m.stream_local;
        let key = (m.seq, ours);
        let (existing, full) = {
            let g = self.0.streams.lock().unwrap_or_else(|p| p.into_inner());
            (
                g.map.get(&key).cloned(),
                g.remote >= self.0.routes.max_streams,
            )
        };
        let Message {
            seq,
            method,
            payload,
            stream_eof,
            ..
        } = m;
        let stream = Stream {
            peer: self.clone(),
            id: seq,
            local: ours,
            method,
        };
        let st = match existing {
            Some(st) => st,
            None => {
                let open = if ours || full {
                    None
                } else {
                    self.0.routes.streams.get(stream.method.as_str())
                };
                let Some(open) = open else {
                    if !ours {
                        // Not served, or too many open: end the opener's receiving half so it
                        // does not wait for good.
                        self.send(self.0.frame(
                            Cmd::Stream,
                            0,
                            false,
                            true,
                            &stream.method,
                            seq,
                            &[],
                            &Values::new(),
                        ));
                    }
                    return;
                };
                let st = Arc::new(Mutex::new(StreamState { cb: open(&stream) }));
                if !stream_eof {
                    let mut g = self.0.streams.lock().unwrap_or_else(|p| p.into_inner());
                    if g.map.insert(key, st.clone()).is_none() {
                        g.remote += 1;
                    }
                }
                st
            }
        };
        let mut g = st.lock().unwrap_or_else(|p| p.into_inner());
        if !payload.is_empty() || !stream_eof {
            (g.cb)(&stream, StreamEvent::Message(&payload));
        }
        if stream_eof {
            (g.cb)(&stream, StreamEvent::Eof);
            drop(g);
            self.0
                .streams
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&key);
        }
    }

    /// Streams the peer has open.
    #[cfg(test)]
    fn remote_streams(&self) -> usize {
        self.0
            .streams
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remote
    }
}

/// One side of a stream.
#[derive(Debug, Clone)]
pub struct Stream {
    peer: Peer,
    id: u64,
    local: bool,
    method: String,
}

impl Stream {
    /// The stream's id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The method it is bound to.
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Sends a message.
    pub fn send(&self, payload: &[u8]) -> bool {
        self.peer.send(self.peer.0.frame(
            Cmd::Stream,
            0,
            self.local,
            false,
            &self.method,
            self.id,
            payload,
            &Values::new(),
        ))
    }

    /// Closes the sending half (the peer gets its end).
    pub fn close_send(&self) -> bool {
        self.peer.send(self.peer.0.frame(
            Cmd::Stream,
            0,
            self.local,
            true,
            &self.method,
            self.id,
            &[],
            &Values::new(),
        ))
    }

    /// The connection it belongs to.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }
}

/// A request or notify being served.
#[derive(Debug)]
pub struct Context {
    peer: Peer,
    /// The connection the request came on: the answer goes there without taking the peer's
    /// connection lock.
    conn: Arc<ConnInner>,
    msg: Message,
    responded: bool,
    values: Values,
    /// Counts the request as being served until it is answered (or dropped unanswered).
    serving: Option<Serving>,
}

/// A request being served: counted in [`PeerInner::serving`] while it lives, so the engine's
/// shutdown closes the connection only once its answer is queued.
#[derive(Debug)]
struct Serving(Peer);

impl Serving {
    fn new(peer: &Peer) -> Serving {
        peer.0.serving.fetch_add(1, Ordering::SeqCst);
        Serving(peer.clone())
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.0.0.serving.fetch_sub(1, Ordering::SeqCst);
        self.0.close_if_drained();
    }
}

impl Context {
    /// The method called.
    pub fn method(&self) -> &str {
        &self.msg.method
    }

    /// The request payload.
    pub fn body(&self) -> &[u8] {
        &self.msg.payload
    }

    /// Whether this is a notify (no answer expected).
    pub fn is_notify(&self) -> bool {
        self.msg.cmd == Cmd::Notify
    }

    /// The connection, to call the peer back.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// The message's values: those the coders decoded (such as an [`Appender`](
    /// coder::Appender)'s) and those middleware set. The answer is encoded with them, so an
    /// appender echoes them back, as in Go.
    pub fn values(&self) -> &Values {
        &self.values
    }

    /// The message's values, to set some for later middleware, the handler or the answer.
    pub fn values_mut(&mut self) -> &mut Values {
        &mut self.values
    }

    /// Whether the request has been answered (or detached), or is a notify.
    pub fn responded(&self) -> bool {
        self.responded || self.msg.cmd != Cmd::Request
    }

    /// Answers with `payload` (ignored for notifies and after the first answer).
    pub fn write(&mut self, payload: &[u8]) {
        self.answer(payload, false);
    }

    /// Answers with an error.
    pub fn error(&mut self, text: &str) {
        self.answer(text.as_bytes(), true);
    }

    fn answer(&mut self, payload: &[u8], err: bool) {
        if self.responded || self.msg.cmd != Cmd::Request {
            return;
        }
        self.responded = true;
        let frame = response(
            &self.peer,
            &self.msg.method,
            self.msg.seq,
            self.msg.async_flag,
            payload,
            err,
            &self.values,
        );
        let _ = self.conn.send_owned(frame);
        self.serving = None;
    }

    /// Takes over the answer, to send it later from any thread.
    pub fn detach(&mut self) -> Responder {
        let r = Responder {
            peer: self.peer.clone(),
            method: self.msg.method.clone(),
            seq: self.msg.seq,
            async_flag: self.msg.async_flag,
            request: self.msg.cmd == Cmd::Request && !self.responded,
            values: self.values.clone(),
            serving: self.serving.take(),
        };
        self.responded = true;
        r
    }
}

/// A response frame, coded with `values`.
fn response(
    peer: &Peer,
    method: &str,
    seq: u64,
    async_flag: bool,
    payload: &[u8],
    err: bool,
    values: &Values,
) -> Vec<u8> {
    let mut flags = if async_flag { proto::FLAG_ASYNC } else { 0 };
    if err {
        flags |= proto::FLAG_ERROR;
    }
    peer.0.frame(
        Cmd::Response,
        flags,
        false,
        false,
        method,
        seq,
        payload,
        values,
    )
}

/// The rest of a middleware chain; see [`Routes::middleware`].
pub struct Next<'a> {
    global: &'a [MiddlewareFn],
    local: &'a [MiddlewareFn],
    handler: Option<&'a HandlerFn>,
}

impl std::fmt::Debug for Next<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Next")
            .field("remaining", &(self.global.len() + self.local.len()))
            .finish_non_exhaustive()
    }
}

impl Next<'_> {
    /// Runs the rest of the chain: the next middleware, or the handler (the
    /// [`METHOD_NOT_FOUND`] error when the method has none).
    pub fn run(self, ctx: &mut Context) {
        if let Some((f, rest)) = self.global.split_first() {
            f(
                ctx,
                Next {
                    global: rest,
                    ..self
                },
            );
        } else if let Some((f, rest)) = self.local.split_first() {
            f(
                ctx,
                Next {
                    local: rest,
                    ..self
                },
            );
        } else {
            match self.handler {
                Some(h) => h(ctx),
                None => ctx.error(METHOD_NOT_FOUND),
            }
        }
    }
}

/// An answer to send later; see [`Context::detach`].
#[derive(Debug)]
pub struct Responder {
    peer: Peer,
    method: String,
    seq: u64,
    async_flag: bool,
    request: bool,
    values: Values,
    serving: Option<Serving>,
}

impl Responder {
    /// Answers with `payload`.
    pub fn write(self, payload: &[u8]) {
        self.send(payload, false);
    }

    /// Answers with an error.
    pub fn error(self, text: &str) {
        self.send(text.as_bytes(), true);
    }

    fn send(self, payload: &[u8], err: bool) {
        if !self.request {
            return;
        }
        let frame = response(
            &self.peer,
            &self.method,
            self.seq,
            self.async_flag,
            payload,
            err,
            &self.values,
        );
        self.peer.send(frame);
        drop(self.serving);
    }
}

// ---- futures ---------------------------------------------------------------------------------

#[derive(Default)]
struct Shared {
    slot: Mutex<(Option<CallResult>, Option<Waker>)>,
    cv: Condvar,
}

impl Shared {
    fn done(&self, r: CallResult) {
        let mut g = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        g.0 = Some(r);
        if let Some(w) = g.1.take() {
            w.wake();
        }
        self.cv.notify_all();
    }
}

/// The result of [`Peer::call`]: wait for it or `.await` it.
pub struct CallFuture(Arc<Shared>);

impl std::fmt::Debug for CallFuture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallFuture").finish_non_exhaustive()
    }
}

impl CallFuture {
    /// Blocks until the answer. On a pool thread the wait is [`akio_core::blocking`]: the
    /// pool may start a thread in this one's place meanwhile.
    pub fn wait(self) -> CallResult {
        let mut g = self.0.slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = g.0.take() {
            return r;
        }
        akio_core::blocking(|| {
            loop {
                g = self.0.cv.wait(g).unwrap_or_else(|p| p.into_inner());
                if let Some(r) = g.0.take() {
                    return r;
                }
            }
        })
    }
}

impl Future for CallFuture {
    type Output = CallResult;
    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<CallResult> {
        let mut g = self.0.slot.lock().unwrap_or_else(|p| p.into_inner());
        match g.0.take() {
            Some(r) => Poll::Ready(r),
            None => {
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

// ---- the connection handler ------------------------------------------------------------------

/// The `akio` handler of an arpc connection.
#[derive(Debug)]
pub struct ArpcConn {
    peer: Peer,
    dec: Decoder,
}

/// Decodes what a connection read and dispatches each message; an error closes it.
fn feed(
    peer: &Peer,
    dec: &mut Decoder,
    conn: &Arc<ConnInner>,
    data: &[u8],
) -> Result<(), FrameError> {
    if peer.0.heartbeat.is_some() {
        peer.0.last_rx.store(now_ms(), Ordering::Relaxed);
    }
    let routes = &peer.0.routes;
    if routes.coders.is_empty() {
        return dec.feed_with(data, |m| peer.on_message(conn, m, Values::new()));
    }
    let max = dec.max_body();
    dec.feed_frames(data, |frame| {
        let mut values = Values::new();
        if proto::is_heartbeat(frame) {
            return proto::decode_frame(frame, &mut |m| {
                peer.on_message(conn, m, std::mem::take(&mut values));
            });
        }
        let mut buf = frame.to_vec();
        coder::decode_frame(&routes.coders, &mut buf, &mut values, max)
            .map_err(|e| FrameError(e.0))?;
        proto::decode_frame(&buf, &mut |m| {
            peer.on_message(conn, m, std::mem::take(&mut values));
        })
    })
}

/// Detaches a closed connection from its peer and fails what waited on it.
fn detach(peer: &Peer) {
    let was_connected = peer.0.connected.swap(false, Ordering::AcqRel);
    *peer.0.conn.lock().unwrap_or_else(|p| p.into_inner()) = None;
    peer.fail_all();
    if was_connected {
        if let Some(f) = &peer.0.routes.on_disconnected {
            f(peer);
        }
    }
}

impl Handler for ArpcConn {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if feed(&self.peer, &mut self.dec, c.inner(), data).is_err() {
            c.close();
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        detach(&self.peer);
        // Clients reconnect on their own.
        if let Some(r) = self.peer.0.redial.clone() {
            if !self.peer.0.stopped.load(Ordering::Acquire) {
                let weak = Arc::downgrade(&self.peer.0);
                Timer::at(Instant::now() + r.interval, move || redial(weak, r));
            }
        }
    }
}

fn redial(weak: Weak<PeerInner>, r: Redial) {
    let (Some(inner), Some(e)) = (weak.upgrade(), r.engine.get()) else {
        return;
    };
    if inner.stopped.load(Ordering::Acquire) {
        return;
    }
    let peer = Peer(inner);
    let w2 = Arc::downgrade(&peer.0);
    let addr = r.addr;
    e.dial(
        addr,
        Attach {
            peer,
            ready: Mutex::new(None),
        },
        move |_err| {
            Timer::at(Instant::now() + r.interval, move || redial(w2, r));
        },
    );
}

/// Attaches a dialed connection to an existing (client) peer.
struct Attach {
    peer: Peer,
    ready: Mutex<Option<ReadyFn>>,
}

impl Acceptor for Attach {
    type Handler = ArpcConn;
    fn on_open(&self, c: &Conn<ArpcConn>) -> ArpcConn {
        let dec = Decoder::new(
            self.peer
                .0
                .routes
                .max_body
                .unwrap_or(proto::DEFAULT_MAX_BODY),
        );
        {
            let mut conn = self.peer.0.conn.lock().unwrap_or_else(|p| p.into_inner());
            if self.peer.0.stopped.load(Ordering::Acquire) {
                drop(conn);
                c.close();
                return ArpcConn {
                    peer: self.peer.clone(),
                    dec,
                };
            }
            *conn = Some(c.inner().clone());
        }
        self.peer.0.last_rx.store(now_ms(), Ordering::Relaxed);
        self.peer.0.last_ping.store(0, Ordering::Relaxed);
        self.peer.0.connected.store(true, Ordering::Release);
        if let Some(f) = &self.peer.0.routes.on_connected {
            f(&self.peer);
        }
        let taken = self.ready.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(r) = taken {
            r(self.peer.clone());
        }
        ArpcConn {
            peer: self.peer.clone(),
            dec,
        }
    }

    // A graceful engine shutdown (a follow-up of akit's A301): no new calls, no reconnecting,
    // and the connection closed once the calls in flight are over. Without it a connected
    // client held `Engine::wait` until `shutdown_timeout`.
    fn on_shutdown(&self, _c: &Conn<ArpcConn>) {
        self.peer.shut_down();
    }
}

/// Connects to an arpc server and keeps reconnecting (every second) until [`Peer::close`].
/// Blocks until the first connection is up (10 s at most).
pub fn dial_blocking(
    engine: &Arc<Engine>,
    addr: SocketAddr,
    routes: Arc<Routes>,
) -> io::Result<Peer> {
    let (rx, pending) = start_dial(engine, addr, routes, Duration::from_secs(1), None);
    match akio_core::blocking(|| rx.recv_timeout(Duration::from_secs(10))) {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(e)) => {
            pending.close();
            Err(e)
        }
        Err(_) => {
            pending.close();
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "arpc dial timed out",
            ))
        }
    }
}

/// Starts dialing a client peer; the receiver gets it once connected, or the dial error.
fn start_dial(
    engine: &Arc<Engine>,
    addr: SocketAddr,
    routes: Arc<Routes>,
    reconnect: Duration,
    heartbeat: Option<Duration>,
) -> (std::sync::mpsc::Receiver<io::Result<Peer>>, Peer) {
    let er = EngineRef::new();
    er.set(engine);
    let redial = Redial {
        engine: er,
        addr,
        interval: reconnect,
    };
    let peer = Peer(Arc::new(PeerInner::new(
        routes,
        None,
        Some(redial),
        heartbeat,
    )));
    let (tx, rx) = std::sync::mpsc::channel();
    let tx2 = tx.clone();
    let handle = peer.clone();
    engine.dial(
        addr,
        Attach {
            peer,
            ready: Mutex::new(Some(Box::new(move |p| {
                let _ = tx.send(Ok(p));
            }))),
        },
        move |e| {
            let _ = tx2.send(Err(e));
        },
    );
    (rx, handle)
}

/// An arpc server: serve it on a listener. Every accepted connection is a [`Peer`].
#[derive(Debug, Clone)]
pub struct Server {
    routes: Arc<Routes>,
    peers: Arc<Mutex<HashMap<u64, Peer>>>,
    max_peers: usize,
    idle_timeout: Option<Duration>,
}

impl Server {
    /// A server for `routes`, capped at [`DEFAULT_MAX_PEERS`] concurrent connections and with
    /// [`DEFAULT_IDLE_TIMEOUT`] on accepted connections.
    pub fn new(routes: Arc<Routes>) -> Server {
        Server {
            routes,
            peers: Arc::new(Mutex::new(HashMap::new())),
            max_peers: DEFAULT_MAX_PEERS,
            idle_timeout: Some(DEFAULT_IDLE_TIMEOUT),
        }
    }

    /// Limits how many accepted peers the server keeps open at once (`0` disables the limit;
    /// default [`DEFAULT_MAX_PEERS`]). Connections past the cap are closed on accept without
    /// registering them or firing `on_connected`.
    #[must_use]
    pub fn max_peers(mut self, max: usize) -> Server {
        self.max_peers = max;
        self
    }

    /// Sets the idle timeout applied to accepted connections (`None` leaves it to the engine's
    /// `Config::idle_timeout`; default `Some(DEFAULT_IDLE_TIMEOUT)`). When the engine sets a
    /// shorter idle timeout, the shorter one applies.
    #[must_use]
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Server {
        self.idle_timeout = timeout;
        self
    }

    /// Sends a notify to every connected client. The frame is encoded once and shared.
    pub fn broadcast(&self, method: &str, payload: &[u8]) {
        let mut frame = encode(Cmd::Notify, 0, false, false, method, 0, payload);
        if !self.routes.coders.is_empty() {
            coder::encode_frame(&self.routes.coders, &mut frame, &Values::new());
        }
        let frame = SharedBuf::from(frame);
        for p in self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
        {
            if let Some(c) = p.conn() {
                let _ = c.send_shared(frame.clone());
            }
        }
    }

    /// The connected clients.
    pub fn peers(&self) -> Vec<Peer> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

/// The handler of a server-side connection: an [`ArpcConn`] that also leaves the registry.
#[derive(Debug)]
pub struct ServerConn {
    conn: ArpcConn,
    id: u64,
    peers: Arc<Mutex<HashMap<u64, Peer>>>,
    registered: bool,
}

impl Handler for ServerConn {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        if !self.registered {
            return;
        }
        if feed(&self.conn.peer, &mut self.conn.dec, c.inner(), data).is_err() {
            c.close();
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, _err: Option<akio::Error>) {
        if self.registered {
            self.peers
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&self.id);
        }
        detach(&self.conn.peer);
    }
}

impl Acceptor for Server {
    type Handler = ServerConn;
    fn on_open(&self, c: &Conn<ServerConn>) -> ServerConn {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if self.max_peers > 0 && peers.len() >= self.max_peers {
            drop(peers);
            c.close();
            let peer = Peer(Arc::new(PeerInner::new(
                self.routes.clone(),
                None,
                None,
                None,
            )));
            return ServerConn {
                conn: ArpcConn {
                    dec: Decoder::new(self.routes.max_body.unwrap_or(proto::DEFAULT_MAX_BODY)),
                    peer,
                },
                id: c.id(),
                peers: self.peers.clone(),
                registered: false,
            };
        }
        let peer = Peer(Arc::new(PeerInner::new(
            self.routes.clone(),
            Some(c.inner().clone()),
            None,
            None,
        )));
        peers.insert(c.id(), peer.clone());
        drop(peers);
        if let Some(d) = self.idle_timeout {
            let effective = c
                .inner()
                .telemetry()
                .live()
                .idle_timeout()
                .map_or(d, |e| e.min(d));
            let _ = c.set_idle_timeout(Some(effective));
        }
        if let Some(f) = &self.routes.on_connected {
            f(&peer);
        }
        ServerConn {
            conn: ArpcConn {
                dec: Decoder::new(self.routes.max_body.unwrap_or(proto::DEFAULT_MAX_BODY)),
                peer,
            },
            id: c.id(),
            peers: self.peers.clone(),
            registered: true,
        }
    }

    // A graceful engine shutdown (a follow-up of akit's A301): the client's calls in flight
    // are answered, its new ones refused ([`SERVER_BUSY`]), and the connection closed once
    // none is left; without it a connected client held `Engine::wait` until the timeout.
    fn on_shutdown(&self, c: &Conn<ServerConn>) {
        let peer = self
            .peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&c.id())
            .cloned();
        match peer {
            Some(p) => p.shut_down(),
            None => c.close(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::mpsc,
        time::{Duration, Instant},
    };

    use akio::{Config, Listener};

    use super::*;

    fn engine(server: Server) -> Arc<Engine> {
        let e = Engine::builder()
            .config({
                let mut v = Config::default();
                v.shutdown_timeout = Duration::from_millis(300);
                v
            })
            .client_threads(1)
            .listen(
                Listener::tcp("127.0.0.1:0".parse().expect("addr"))
                    .threads(1)
                    .serve(server),
            )
            .build()
            .expect("engine");
        let e = Arc::new(e);
        e.start().expect("start");
        e
    }

    fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
        let t = Instant::now();
        while !f() {
            assert!(t.elapsed() < Duration::from_secs(5), "timed out: {what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn calls_time_out_by_default_and_finished_calls_leave_no_timer() {
        assert_eq!(Routes::new().call_timeout, Some(DEFAULT_CALL_TIMEOUT));
        let server = Server::new(Arc::new(
            Routes::new()
                .handle("/echo", |ctx| {
                    let b = ctx.body().to_vec();
                    ctx.write(&b);
                })
                .handle("/never", |ctx| drop(ctx.detach())),
        ));
        let e = engine(server);
        let routes = Routes::new().call_timeout(Some(Duration::from_millis(100)));
        let peer = dial_blocking(&e, e.local_addrs()[0], Arc::new(routes)).expect("dial");

        // No timeout given: the routes' default ends a call the peer never answers.
        let t = Instant::now();
        assert_eq!(
            peer.call("/never", b"", None).wait(),
            Err(CallError::Timeout)
        );
        assert!(t.elapsed() >= Duration::from_millis(100));
        assert_eq!(peer.pending_calls(), 0);

        // A flood of calls with long deadlines that are answered at once: each timer is
        // removed when its call completes, so neither table grows.
        let before = deadline::pending();
        let futs: Vec<_> = (0..2000)
            .map(|_| peer.call("/echo", b"x", Some(Duration::from_secs(3600))))
            .collect();
        for f in futs {
            assert_eq!(f.wait().expect("answer"), b"x");
        }
        assert_eq!(peer.pending_calls(), 0);
        assert!(
            deadline::pending() < before + 50,
            "timers left behind: {} -> {}",
            before,
            deadline::pending()
        );

        // Calls pending when the connection closes fail at once and drop their timers.
        let hung: Vec<_> = (0..100)
            .map(|_| peer.call("/never", b"", Some(Duration::from_secs(3600))))
            .collect();
        wait_until("calls sent", || peer.pending_calls() == 100);
        peer.close();
        for f in hung {
            assert_eq!(f.wait(), Err(CallError::Closed));
        }
        assert!(deadline::pending() < before + 50);
        e.shutdown();
        e.wait();
    }

    /// A `call_async` whose `done` makes a blocking call when it times out: `done` runs off
    /// the deadline thread, so the inner call's own deadline still fires (before, `done` ran
    /// on the deadline thread and `.wait()` waited for a deadline only that thread could fire,
    /// stalling every deadline in the process).
    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn done_at_timeout_may_make_a_blocking_call() {
        let server = Server::new(Arc::new(
            Routes::new().handle("/never", |ctx| drop(ctx.detach())),
        ));
        let e = engine(server);
        let peer = dial_blocking(&e, e.local_addrs()[0], Arc::new(Routes::new())).expect("dial");
        let (tx, rx) = mpsc::channel();
        let p2 = peer.clone();
        peer.call_async("/never", b"", Some(Duration::from_millis(30)), move |r| {
            let on_deadline_thread = deadline::on_deadline_thread();
            let inner = p2
                .call("/never", b"", Some(Duration::from_millis(30)))
                .wait();
            let _ = tx.send((r, on_deadline_thread, inner));
        });
        let (r, on_deadline_thread, inner) =
            rx.recv_timeout(Duration::from_secs(10)).expect("done ran");
        assert_eq!(r, Err(CallError::Timeout));
        assert!(!on_deadline_thread);
        assert_eq!(inner, Err(CallError::Timeout));
        e.shutdown();
        e.wait();
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn peer_opened_streams_are_capped() {
        let server = Server::new(Arc::new(
            Routes::new()
                .max_streams_per_conn(3)
                .handle_stream("/s", |_s| {
                    |s: &Stream, ev: StreamEvent<'_>| {
                        if let StreamEvent::Eof = ev {
                            s.close_send();
                        }
                    }
                }),
        ));
        let e = engine(server.clone());
        let peer = dial_blocking(&e, e.local_addrs()[0], Arc::new(Routes::new())).expect("dial");
        wait_until("registered", || server.peers().len() == 1);
        let sp = server.peers().remove(0);
        let (tx, rx) = mpsc::channel();
        let open = |i: usize| {
            let tx = tx.clone();
            let s = peer.new_stream("/s", move |_s, ev| {
                if let StreamEvent::Eof = ev {
                    let _ = tx.send(i);
                }
            });
            assert!(s.send(b"hi"));
            s
        };
        // Under and at the limit: every stream stays open.
        let s0 = open(0);
        let _s1 = open(1);
        let _s2 = open(2);
        wait_until("three open", || sp.remote_streams() == 3);
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        // Over: the fourth is ended at once and not stored.
        let _s3 = open(3);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).expect("end"), 3);
        assert_eq!(sp.remote_streams(), 3);
        // Closing one frees its place.
        s0.close_send();
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).expect("end"), 0);
        wait_until("one closed", || sp.remote_streams() == 2);
        let _s4 = open(4);
        wait_until("reopened", || sp.remote_streams() == 3);
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        // The connection going away clears the count.
        peer.close();
        wait_until("cleared", || sp.remote_streams() == 0);
        e.shutdown();
        e.wait();
    }

    #[test]
    fn route_hash_spreads_and_finds_names() {
        let r = Routes::new()
            .handle("/a", |_| {})
            .handle("/abcdefgh", |_| {})
            .handle("/abcdefgh1", |_| {});
        for k in ["/a", "/abcdefgh", "/abcdefgh1"] {
            assert!(r.handlers[k].handler.is_some(), "{k}");
        }
        assert!(!r.handlers.contains_key("/abcdefgh2"));
        assert!(!r.handlers.contains_key(""));
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn server_caps_peers_and_closes_silent_connections() {
        use std::io::Read;
        use std::net::TcpStream;

        let default_srv = Server::new(Arc::new(Routes::new()));
        assert_eq!(default_srv.max_peers, DEFAULT_MAX_PEERS);
        assert_eq!(default_srv.idle_timeout, Some(DEFAULT_IDLE_TIMEOUT));

        // Peer cap: at most 2 silent peers accepted; 3rd is closed at once and never registered.
        let server = Server::new(Arc::new(Routes::new()))
            .max_peers(2)
            .idle_timeout(Some(Duration::from_secs(30)));
        let e = engine(server.clone());
        let addr = e.local_addrs()[0];

        let s1 = TcpStream::connect(addr).expect("connect 1");
        let s2 = TcpStream::connect(addr).expect("connect 2");
        wait_until("two peers", || server.peers().len() == 2);

        let mut s3 = TcpStream::connect(addr).expect("connect 3");
        s3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut buf = [0u8; 8];
        // The server closes the excess connection immediately.
        assert_eq!(s3.read(&mut buf).unwrap_or(0), 0);
        assert_eq!(server.peers().len(), 2);

        // Closing one frees its slot.
        drop(s1);
        wait_until("one peer left", || server.peers().len() == 1);
        let _s4 = TcpStream::connect(addr).expect("connect 4");
        wait_until("back to two peers", || server.peers().len() == 2);
        drop(s2);
        drop(_s4);
        e.shutdown();
        e.wait();

        // Idle timeout: a silent TCP connection is closed and removed from `peers`.
        let server =
            Server::new(Arc::new(Routes::new())).idle_timeout(Some(Duration::from_millis(80)));
        let e = engine(server.clone());
        let addr = e.local_addrs()[0];
        let mut silent = TcpStream::connect(addr).expect("connect silent");
        silent
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        wait_until("silent peer registered", || server.peers().len() == 1);
        assert_eq!(silent.read(&mut buf).unwrap_or(0), 0);
        wait_until("silent peer evicted on idle timeout", || {
            server.peers().is_empty()
        });
        e.shutdown();
        e.wait();
    }
}
