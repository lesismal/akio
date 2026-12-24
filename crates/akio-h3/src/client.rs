//! An HTTP/3 client: requests multiplexed on one QUIC connection, request bodies streamed
//! ([`H3Client::upload`]), responses streamed ([`H3Client::open`], with flow control
//! backpressure) and WebSocket over HTTP/3 ([`H3Client::websocket`]).
//!
//! Responses are bounded by [`H3ClientOptions`]: body (8 MiB), field sections (64 KiB,
//! advertised as `SETTINGS_MAX_FIELD_SECTION_SIZE`) and a total request timeout (30 s).
//!
//! The engine's graceful shutdown (`akio::Engine::shutdown`) closes the connection with
//! `H3_NO_ERROR`, so the server hears of it at once. The engine gives the client's UDP socket
//! no drain time, so nothing in flight finishes: requests fail, and new ones are refused, with
//! [`H3Error::Closed`], and WebSockets end as on a lost connection.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, mpsc};
use std::time::{Duration, Instant};

use akio_http::message::{Headers, Method, Response};
use akio_http::ws::deflate::PmdOffer;
use akio_http::ws::{WsConfig, WsHandler, WsSender, WsSession};
use akio_quic::Bytes;
use akio_quic::{Connection, ConnectionError, Dir, QuicHandler, StreamId};

use crate::frame::{self, Piece, Reader, StreamReader};
use crate::qpack::{self, FieldBuf, SectionError};
use crate::{
    Aborted, Blocked, Drains, EncShared, H3Config, Peer, Settings, StreamLink, StreamMap, Uni,
    code, lock, run_drain, sid,
};

type Callback = Box<dyn FnOnce(Result<Response, H3Error>) + Send>;
type WsDone = Box<dyn FnOnce(Result<WsSender, H3Error>) + Send>;
type Encode = Box<dyn FnOnce(StreamId, Option<&EncShared>) -> Vec<u8> + Send>;
type EventCb = Box<dyn FnMut(H3Event<'_>) + Send>;

/// What a streamed response ([`H3Client::open`]) reports as it arrives, on the connection's
/// I/O thread. After `End` or `Error` nothing more is reported.
#[non_exhaustive]
pub enum H3Event<'a> {
    /// The response head (interim 1xx responses are skipped).
    Head {
        /// Status code.
        status: u16,
        /// Header fields.
        headers: &'a Headers,
    },
    /// Body bytes, as they arrive (valid for this call only).
    Data(&'a [u8]),
    /// Trailer fields.
    Trailers(&'a Headers),
    /// The response is complete.
    End,
    /// The request failed: reset, connection lost, a limit or the protocol broken, or no head
    /// within [`H3ClientOptions::request_timeout`] (reported from the client's timer thread).
    Error(H3Error),
}

impl std::fmt::Debug for H3Event<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H3Event::Head { status, .. } => f
                .debug_struct("Head")
                .field("status", status)
                .finish_non_exhaustive(),
            H3Event::Data(d) => f.debug_tuple("Data").field(&d.len()).finish(),
            H3Event::Trailers(_) => f.write_str("Trailers"),
            H3Event::End => f.write_str("End"),
            H3Event::Error(e) => f.debug_tuple("Error").field(e).finish(),
        }
    }
}

/// Limits and QPACK settings of an [`H3Client`]. Every one has a safe default.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct H3ClientOptions {
    /// Largest response body; past it the request stream is stopped and the request fails
    /// with [`H3Error::TooLarge`]. Streamed responses ([`H3Client::open`]) are handed over as
    /// they arrive and not limited. Default 8 MiB (as `H3Config::max_body_bytes`).
    pub max_body_bytes: usize,
    /// Largest response field section (headers or trailers, decoded), advertised as
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`; larger ones fail the request with
    /// [`H3Error::TooLarge`]. Default 64 KiB (as `H3Config::max_field_section_bytes`).
    pub max_field_section_bytes: usize,
    /// Total time from [`H3Client::request`] (or [`H3Client::websocket`]) to the complete
    /// response (a WebSocket's: its head), waiting for the handshake or a stream included.
    /// Past it the request stream is reset (`H3_REQUEST_CANCELLED`) and the request fails with
    /// [`H3Error::Timeout`]; that callback runs on the client's timer thread. Uploads
    /// ([`H3Client::upload`]) have no timeout; streamed responses ([`H3Client::open`]) have it
    /// until their head arrives. `None` opts out. Default 30 s.
    pub request_timeout: Option<Duration>,
    /// QPACK dynamic table capacity this client's decoder allows the server
    /// (as `H3Config::qpack_max_table_capacity`). Default 0 (ADR-235).
    pub qpack_max_table_capacity: usize,
    /// Response streams that may wait for QPACK inserts at once
    /// (as `H3Config::qpack_blocked_streams`). Default 16.
    pub qpack_blocked_streams: usize,
    /// Dynamic table capacity this client's encoder uses, at most what the server allows
    /// (as `H3Config::qpack_encoder_capacity`). Default 0: off.
    pub qpack_encoder_capacity: usize,
}

impl Default for H3ClientOptions {
    fn default() -> H3ClientOptions {
        let h3 = H3Config::default();
        H3ClientOptions {
            max_body_bytes: 8 << 20,
            max_field_section_bytes: 64 << 10,
            request_timeout: Some(Duration::from_secs(30)),
            qpack_max_table_capacity: h3.qpack_max_table_capacity,
            qpack_blocked_streams: h3.qpack_blocked_streams,
            qpack_encoder_capacity: 0,
        }
    }
}

impl H3ClientOptions {
    /// The HTTP/3 settings these options make.
    fn h3(&self) -> H3Config {
        H3Config {
            max_field_section_bytes: self.max_field_section_bytes,
            max_body_bytes: self.max_body_bytes,
            qpack_max_table_capacity: self.qpack_max_table_capacity,
            qpack_blocked_streams: self.qpack_blocked_streams,
            qpack_encoder_capacity: self.qpack_encoder_capacity,
            ..H3Config::default()
        }
    }
}

/// Why an HTTP/3 request got no response.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum H3Error {
    /// The connection is closed (why).
    Closed(String),
    /// The server reset the request stream with this HTTP/3 error code ([`code`](crate::code)).
    Reset(u64),
    /// The response broke the protocol (what was wrong).
    Protocol(&'static str),
    /// No response within the timeout of a blocking call or
    /// [`H3ClientOptions::request_timeout`].
    Timeout,
    /// The server refused a WebSocket ([`H3Client::websocket`]) with this status.
    Status(u16),
    /// The response passed a size limit of [`H3ClientOptions`] (which one).
    TooLarge(&'static str),
    /// Too many requests are already queued while the connection is not ready: the
    /// client refuses further ones until the queue drains ([`H3Client::request`]).
    TooManyQueued,
}

impl std::fmt::Display for H3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H3Error::Closed(why) => write!(f, "connection closed: {why}"),
            H3Error::Reset(code) => write!(f, "stream reset (code {code:#x})"),
            H3Error::Protocol(what) => write!(f, "HTTP/3 protocol error: {what}"),
            H3Error::Timeout => f.write_str("timed out"),
            H3Error::Status(s) => write!(f, "WebSocket refused with status {s}"),
            H3Error::TooLarge(what) => write!(f, "too large: {what}"),
            H3Error::TooManyQueued => f.write_str("too many requests queued while connecting"),
        }
    }
}

impl std::error::Error for H3Error {}

/// How [`H3Client::websocket`] opens a WebSocket over HTTP/3 (RFC 9220).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct H3WsOptions {
    /// Message limits and compression; `permessage_deflate` decides whether it is offered.
    pub config: WsConfig,
    /// What the `permessage-deflate` offer asks for.
    pub pmd: PmdOffer,
    /// Subprotocols to offer, in order of preference; the server's choice is
    /// [`WsSender::subprotocol`].
    pub protocols: Vec<String>,
    /// `Origin` header, for servers that check it.
    pub origin: Option<String>,
    /// Extra request header fields (e.g. `authorization`).
    pub headers: Vec<(String, String)>,
    /// After the close handshake, how long to wait for the server to end the stream before
    /// ending it from this side.
    pub close_timeout: Duration,
}

impl Default for H3WsOptions {
    fn default() -> H3WsOptions {
        H3WsOptions {
            config: WsConfig::default(),
            pmd: PmdOffer::default(),
            protocols: Vec::new(),
            origin: None,
            headers: Vec::new(),
            close_timeout: Duration::from_secs(3),
        }
    }
}

/// A WebSocket being opened.
struct WsOpen {
    handler: Box<dyn WsHandler>,
    cfg: WsConfig,
    pmd: Option<PmdOffer>,
    protocols: Vec<String>,
    close_timeout: Duration,
    done: WsDone,
}

/// A streamed response's callback and its request's body.
struct StreamOpen {
    ev: EventCb,
    up: Arc<UpState>,
}

impl StreamOpen {
    /// Reports `e`, unless the request was cancelled.
    fn fail(&mut self, e: H3Error) {
        self.up.fail();
        if !self.up.cancelled() {
            (self.ev)(H3Event::Error(e));
        }
    }
}

/// What a request stream is for.
enum Kind {
    /// A request whose response goes to the callback.
    Plain(Callback),
    /// A WebSocket being opened: done once the response head arrives.
    Ws(Box<WsOpen>),
    /// A streamed response: reported from its head on.
    Stream(Box<StreamOpen>),
}

impl Kind {
    fn fail(self, e: H3Error) {
        match self {
            Kind::Plain(cb) => cb(Err(e)),
            Kind::Ws(w) => (w.done)(Err(e)),
            Kind::Stream(mut s) => s.fail(e),
        }
    }
}

/// A request waiting for a stream.
struct Job {
    /// Its bytes (empty when `x.encode` encodes them once the stream is open).
    wire: Bytes,
    kind: Kind,
    /// What only uploads, WebSockets and dynamic-table encoding need (boxed, so a plain
    /// request stays small).
    x: Option<Box<JobX>>,
    /// Identifies the request to its deadline (0: none).
    token: u64,
}

struct JobX {
    /// How to encode the request once its stream id is known (QPACK with a dynamic table
    /// needs it).
    encode: Option<Encode>,
    up: Option<Arc<UpState>>,
    /// End the stream after the request's bytes (not for uploads and WebSockets).
    fin: bool,
}

impl Job {
    /// A request whose bytes are ready and end its stream.
    fn plain(wire: Bytes, kind: Kind) -> Job {
        Job {
            wire,
            kind,
            x: None,
            token: 0,
        }
    }

    fn with(wire: Result<Bytes, Encode>, fin: bool, up: Option<Arc<UpState>>, kind: Kind) -> Job {
        let (wire, encode) = match wire {
            Ok(b) => (b, None),
            Err(f) => (Bytes::default(), Some(f)),
        };
        Job {
            wire,
            kind,
            x: Some(Box::new(JobX { encode, up, fin })),
            token: 0,
        }
    }

    fn up(&self) -> Option<&Arc<UpState>> {
        self.x.as_ref()?.up.as_ref()
    }
}

struct InFlight {
    r: Reader,
    resp: Option<Response>,
    cb: Option<Callback>,
    /// What only uploads, WebSockets and blocked responses need (boxed, so a plain request's
    /// state stays small).
    x: Option<Box<Extra>>,
    /// Identifies the request to its deadline (0: none).
    token: u64,
}

#[derive(Default)]
struct Extra {
    ws: Option<Box<WsOpen>>,
    st: Option<Box<StreamOpen>>,
    up: Option<Arc<UpState>>,
    blocked: Option<Box<Blocked>>,
}

impl InFlight {
    #[inline]
    fn new(kind: Kind, up: Option<Arc<UpState>>, token: u64) -> InFlight {
        let (cb, ws, st) = match kind {
            Kind::Plain(cb) => (Some(cb), None, None),
            Kind::Ws(w) => (None, Some(w), None),
            Kind::Stream(s) => (None, None, Some(s)),
        };
        let x = (ws.is_some() || st.is_some() || up.is_some()).then(|| {
            Box::new(Extra {
                ws,
                st,
                up,
                blocked: None,
            })
        });
        InFlight {
            r: Reader::default(),
            resp: None,
            cb,
            x,
            token,
        }
    }

    fn take_kind(&mut self) -> Option<Kind> {
        match self.cb.take() {
            Some(cb) => Some(Kind::Plain(cb)),
            None => {
                let x = self.x.as_mut()?;
                match x.ws.take() {
                    Some(w) => Some(Kind::Ws(w)),
                    None => x.st.take().map(Kind::Stream),
                }
            }
        }
    }

    fn up(&self) -> Option<&Arc<UpState>> {
        self.x.as_ref()?.up.as_ref()
    }

    fn blocked(&self) -> Option<&Blocked> {
        self.x.as_ref()?.blocked.as_deref()
    }

    fn take_blocked(&mut self) -> Option<Box<Blocked>> {
        self.x.as_mut()?.blocked.take()
    }
}

/// The most requests the client may hold while the connection is not ready (the QUIC
/// handshake pending): every queued job holds its encoded headers and body, and a
/// server withholding its handshake flight would otherwise grow the queue without
/// bound (audit finding X-c3a914ce1a).
const MAX_QUEUED: usize = 256;

#[derive(Default)]
struct State {
    ready: bool,
    closed: Option<String>,
    queue: VecDeque<Job>,
    inflight: StreamMap<InFlight>,
    /// The server's SETTINGS, once they arrived.
    settings: Option<Settings>,
    /// WebSockets waiting for the server's SETTINGS (extended CONNECT allowed?).
    ws_wait: Vec<Job>,
    next_token: u64,
    /// Request deadlines in order (every request has the same timeout), for consecutive
    /// tokens from `first`; `false` once the request finished. A finished request's entry
    /// is dropped once it reaches the front.
    deadlines: VecDeque<(Instant, bool)>,
    /// The token of `deadlines[0]`.
    first: u64,
    /// When the pending timer job runs; one job per connection, not per request.
    armed_at: Option<Instant>,
    /// Streams whose blocked response a timeout gave up: the connection's handler cancels
    /// them on the decoder stream (the timer thread cannot).
    expired_blocked: Vec<StreamId>,
}

impl State {
    fn finished(&mut self, token: u64) {
        // Tokens below `first` left with their entries; 0 is no deadline.
        if let Some(i) = token.checked_sub(self.first) {
            if let Some(d) = self.deadlines.get_mut(i as usize) {
                d.1 = false;
            }
        }
    }

    /// Drops the front deadline: its time, its token, and whether its request still waits.
    fn pop_front(&mut self) -> Option<(Instant, u64, bool)> {
        let (at, live) = self.deadlines.pop_front()?;
        self.first += 1;
        Some((at, self.first - 1, live))
    }

    fn prune(&mut self) {
        while self.deadlines.front().is_some_and(|d| !d.1) {
            self.pop_front();
        }
    }

    /// A deadline for a new request (0 without a timeout).
    fn deadline(&mut self, timeout: Option<Duration>) -> u64 {
        let Some(d) = timeout else { return 0 };
        self.prune();
        self.next_token += 1;
        let token = self.next_token;
        if self.deadlines.is_empty() {
            self.first = token;
        }
        self.deadlines.push_back((Instant::now() + d, true));
        token
    }
}

struct Shared {
    st: Mutex<State>,
    /// The QPACK encoder with a dynamic table, once the server allows one.
    enc: OnceLock<Arc<EncShared>>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// An HTTP/3 connection to one server. Cheap to clone; usable from any thread.
#[derive(Clone)]
pub struct H3Client {
    conn: Connection,
    sh: Arc<Shared>,
    authority: String,
    request_timeout: Option<Duration>,
}

impl std::fmt::Debug for H3Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Client").finish_non_exhaustive()
    }
}

/// The body of a request started with [`H3Client::upload`] or [`H3Client::open`]: write it in
/// pieces from any thread, then finish it. For [`open`](H3Client::open) it also paces
/// ([`hold_reads`](Self::hold_reads)) and cancels ([`cancel`](Self::cancel)) the response.
pub struct H3Upload {
    up: Arc<UpState>,
}

impl std::fmt::Debug for H3Upload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3Upload").finish_non_exhaustive()
    }
}

/// A request body's state, shared by its [`H3Upload`] and the connection's handler.
///
/// A call on the [`Connection`] from outside its handler (`send`, `finish`, `reset`, `stop`,
/// resuming reads) drives the connection on the calling thread, which runs the handler for
/// whatever is pending, this stream's events included. So the handler never waits for this
/// lock, which that very thread may hold: what it changes is atomic (`failed`, `held`), and a
/// flush it cannot do for want of the lock is left to the lock's holder (`again`).
struct UpState {
    c: Connection,
    s: Mutex<Up>,
    /// [`H3Upload::cancel`] was called: nothing more is reported.
    cancelled: AtomicBool,
    /// No more writes: the request failed or was cancelled, or its response ended.
    failed: AtomicBool,
    /// The response's reads are held ([`H3Upload::hold_reads`]); written under the lock.
    held: AtomicBool,
    /// The stream became writable while the lock was held: whoever releases it flushes.
    again: AtomicBool,
}

#[derive(Default)]
struct Up {
    /// The stream, once open (the head is sent first).
    id: Option<StreamId>,
    /// DATA frames written before the stream opened, or refused while its send buffer was
    /// full; they go out in order once there is room.
    queued: Vec<u8>,
    finished: bool,
    /// The stream's end was sent.
    ended: bool,
}

impl UpState {
    fn lock(&self) -> MutexGuard<'_, Up> {
        self.s.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn new(c: &Connection) -> UpState {
        UpState {
            c: c.clone(),
            s: Mutex::new(Up::default()),
            cancelled: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            held: AtomicBool::new(false),
            again: AtomicBool::new(false),
        }
    }

    /// The stream is open and its head sent: what was written goes out (or the stream is
    /// cancelled, or its reads held, if that was asked before).
    fn attach(&self, id: StreamId) {
        let mut u = self.lock();
        u.id = Some(id);
        if self.cancelled() {
            drop(u);
            let _ = self.c.reset(id, code::REQUEST_CANCELLED);
            let _ = self.c.stop(id, code::REQUEST_CANCELLED);
            return;
        }
        if self.held.load(Ordering::Acquire) {
            // Holding drives nothing.
            let _ = self.c.hold_reads(id, true);
        }
        self.flush(&mut u);
        drop(u);
        self.released();
    }

    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Puts the stream's reads back as the application wants them (after QPACK held them).
    fn restore_hold(&self, id: StreamId) {
        let _ = self.c.hold_reads(id, self.held.load(Ordering::Acquire));
    }

    /// Sends what waits (as far as the send buffer takes it), then the end if finished.
    /// `false` if sending failed the upload.
    fn flush(&self, u: &mut Up) -> bool {
        let Some(id) = u.id else { return true };
        if !u.queued.is_empty() {
            let q = Bytes::from(std::mem::take(&mut u.queued));
            match self.c.send(id, q.clone()) {
                Ok(()) => {}
                // Again once the stream is writable (`on_stream_writable`).
                Err(akio_quic::Error::Overloaded) => {
                    u.queued = q.to_vec();
                    return true;
                }
                Err(_) => {
                    self.fail();
                    return false;
                }
            }
        }
        if u.finished && !u.ended {
            u.ended = true;
            let _ = self.c.finish(id);
        }
        true
    }

    /// The stream became writable (the handler): flushes, or leaves it to the thread holding
    /// the lock, maybe this one, driving the connection from a call made under it.
    fn writable(&self) {
        self.again.store(true, Ordering::SeqCst);
        self.released();
    }

    /// After the lock was let go: a flush left to its holder runs now.
    fn released(&self) {
        while self.again.load(Ordering::SeqCst) {
            let mut u = match self.s.try_lock() {
                Ok(u) => u,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                // Its holder checks again once it lets go.
                Err(TryLockError::WouldBlock) => return,
            };
            if self.again.swap(false, Ordering::SeqCst) {
                self.flush(&mut u);
            }
        }
    }

    fn fail(&self) {
        self.failed.store(true, Ordering::Release);
    }
}

impl H3Upload {
    /// Sends body bytes (in a DATA frame). `false` once the request failed or was finished.
    /// What the stream's send buffer cannot take yet is kept here until it can: pace the
    /// writer with [`queued_bytes`](Self::queued_bytes).
    pub fn write(&self, data: &[u8]) -> bool {
        let mut u = self.up.lock();
        if self.up.failed() || u.finished {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        let ok = match u.id {
            Some(id) if u.queued.is_empty() => match self.up.c.send(id, crate::data_frame(data)) {
                Ok(()) => true,
                Err(akio_quic::Error::Overloaded) => {
                    frame::put_frame(&mut u.queued, frame::DATA, data);
                    true
                }
                Err(_) => false,
            },
            _ => {
                frame::put_frame(&mut u.queued, frame::DATA, data);
                true
            }
        };
        drop(u);
        self.up.released();
        ok
    }

    /// Ends the body. `false` if the request already failed (or was over), or sending what
    /// was written failed it.
    pub fn finish(&self) -> bool {
        let mut u = self.up.lock();
        if self.up.failed() {
            return false;
        }
        // Whether this call ended the body: not read back from `failed` afterwards, which the
        // response, complete once the end is out, may set (its request over) before we look.
        let ok = std::mem::replace(&mut u.finished, true) || self.up.flush(&mut u);
        drop(u);
        self.up.released();
        ok
    }

    /// Bytes written but not yet sent, for pacing the writer.
    pub fn queued_bytes(&self) -> usize {
        let u = self.up.lock();
        u.queued.len() + u.id.map_or(0, |id| self.up.c.queued_bytes(id))
    }

    /// Holds (`true`) or resumes (`false`) reading a streamed response
    /// ([`H3Client::open`]): while held, no more [`H3Event::Data`] is reported (bytes already
    /// received may still be) and QUIC flow control stops the server once the stream's receive
    /// window is used, so a slow consumer bounds the memory a response takes. Holding before
    /// the head arrives holds the head too (and [`H3ClientOptions::request_timeout`] still
    /// runs). Callable from any thread, the event callback included; resuming may report what
    /// was held, its end included, on the calling thread before it returns.
    pub fn hold_reads(&self, hold: bool) {
        let u = self.up.lock();
        self.up.held.store(hold, Ordering::Release);
        if let Some(id) = u.id {
            let _ = self.up.c.hold_reads(id, hold);
        }
        drop(u);
        self.up.released();
    }

    /// Abandons the request: its stream is reset and the server asked to stop sending
    /// (`H3_REQUEST_CANCELLED`); nothing more is reported (an event callback already running
    /// finishes). Writes fail from then on.
    pub fn cancel(&self) {
        let u = self.up.lock();
        self.up.cancelled.store(true, Ordering::Release);
        self.up.fail();
        let id = u.id;
        // Resetting drives the connection, whose handler may run here: not under the lock.
        drop(u);
        if let Some(id) = id {
            let _ = self.up.c.reset(id, code::REQUEST_CANCELLED);
            let _ = self.up.c.stop(id, code::REQUEST_CANCELLED);
        }
    }
}

impl H3Client {
    /// Connects to `addr`, verifying it as `server_name`, with a QUIC client config offering
    /// ALPN `h3` (for example `akio_quic::client_config(roots, &[b"h3"])`). The engine needs
    /// UDP client threads. Requests sent before the handshake completes wait for it, unless
    /// the connection resumes with 0-RTT (`akio_quic::ClientConfig::zero_rtt`): then they go
    /// out at once, in 0-RTT packets that may be **replayed**, so make only requests that are
    /// safe to repeat on such a client (a server may answer `425 Too Early`, RFC 8470).
    pub fn dial(
        engine: &akio::Engine,
        addr: SocketAddr,
        server_name: &str,
        config: akio_quic::ClientConfig,
    ) -> Result<H3Client, akio_quic::Error> {
        H3Client::dial_with(
            engine,
            addr,
            server_name,
            config,
            H3ClientOptions::default(),
        )
    }

    /// [`dial`](Self::dial) with limits and QPACK settings.
    pub fn dial_with(
        engine: &akio::Engine,
        addr: SocketAddr,
        server_name: &str,
        config: akio_quic::ClientConfig,
        opts: H3ClientOptions,
    ) -> Result<H3Client, akio_quic::Error> {
        let h3 = opts.h3();
        let sh = Arc::new(Shared {
            st: Mutex::new(State::default()),
            enc: OnceLock::new(),
        });
        let handler = ClientConn {
            sh: sh.clone(),
            peer: Peer::new(&h3),
            cfg: h3,
            max_body: opts.max_body_bytes,
            uni: StreamMap::default(),
            ws: StreamMap::default(),
            ws_drains: Arc::default(),
            ws_aborted: Arc::default(),
            ws_answer: None,
            dl_start: None,
            dl: StreamMap::default(),
            fields: FieldBuf::default(),
        };
        let conn = akio_quic::dial(engine, addr, server_name, config, handler)?;
        // Resuming with 0-RTT: requests go out before the handshake completes.
        if conn.early_data() == akio::tls::EarlyData::Pending {
            sh.lock().ready = true;
        }
        let authority = if addr.port() == 443 {
            server_name.to_owned()
        } else {
            format!("{server_name}:{}", addr.port())
        };
        Ok(H3Client {
            conn,
            sh,
            authority,
            request_timeout: opts.request_timeout,
        })
    }

    /// The QUIC connection.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Sends a request; `cb` gets the response (interim 1xx responses are skipped) or why
    /// there is none. `path` is the request target (`/a?b=c`).
    pub fn request(
        &self,
        method: Method,
        path: &str,
        headers: &Headers,
        body: Vec<u8>,
        cb: impl FnOnce(Result<Response, H3Error>) + Send + 'static,
    ) {
        let kind = Kind::Plain(Box::new(cb));
        let Some(enc) = self.sh.enc.get() else {
            // Static QPACK: encoded now, sent on a stream opened under the same lock (the
            // usual case), else queued (`start_queued` opens streams in order).
            let wire = self.encode_now(&method, path, headers, body, true);
            return match self.open_now(kind) {
                Ok(id) => {
                    let _ = self.conn.send(id, wire);
                    let _ = self.conn.finish(id);
                }
                Err(kind) => self.push(Job::plain(wire, kind)),
            };
        };
        match self.open_now(kind) {
            // A stream right away (the usual case): encoded with its id, nothing copied.
            Ok(id) => {
                let wire = encode_with(
                    &method,
                    &self.authority,
                    path,
                    headers,
                    &body,
                    true,
                    id,
                    enc,
                );
                let _ = self.conn.send(id, wire);
                let _ = self.conn.finish(id);
            }
            Err(kind) => self.push(Job::with(
                Err(self.encode_later(method, path, headers, body, true)),
                true,
                None,
                kind,
            )),
        }
    }

    /// Opens a stream for a request now if nothing is queued before it; `Err` gives `kind`
    /// back when it has to wait.
    fn open_now(&self, kind: Kind) -> Result<StreamId, Kind> {
        let mut st = self.sh.lock();
        if st.closed.is_some() || !st.ready || !st.queue.is_empty() {
            return Err(kind);
        }
        let Some(id) = self.conn.open_bi() else {
            return Err(kind);
        };
        let token = self.timed(&mut st);
        st.inflight.insert(id, InFlight::new(kind, None, token));
        Ok(id)
    }

    /// The request's HEADERS and DATA frames, with static QPACK references and literals.
    #[inline]
    fn encode_now(
        &self,
        method: &Method,
        path: &str,
        headers: &Headers,
        body: Vec<u8>,
        strip_cl: bool,
    ) -> Bytes {
        let pseudo = pseudo(method, &self.authority, path);
        let pseudo = pseudo_for(method, &pseudo);
        let hint = crate::head_hint(headers) + self.authority.len() + path.len() + body.len() + 64;
        let len = (!body.is_empty()).then_some(body.len() as u64);
        let encode = |wire: &mut Vec<u8>| {
            crate::put_head(wire, None, pseudo, headers, false, len, strip_cl, None);
            if !body.is_empty() {
                frame::put_frame(wire, frame::DATA, &body);
            }
        };
        if body.len() <= crate::POOLED_BODY_MAX {
            Bytes::pooled(hint, encode)
        } else {
            let mut wire = Vec::with_capacity(hint);
            encode(&mut wire);
            Bytes::from(wire)
        }
    }

    /// Encoding deferred until the stream is open (the dynamic table tracks sections by
    /// stream).
    fn encode_later(
        &self,
        method: Method,
        path: &str,
        headers: &Headers,
        body: Vec<u8>,
        strip_cl: bool,
    ) -> Encode {
        let (authority, path, headers) = (self.authority.clone(), path.to_owned(), headers.clone());
        Box::new(move |id, enc| match enc {
            Some(enc) => encode_with(
                &method, &authority, &path, &headers, &body, strip_cl, id, enc,
            ),
            None => {
                let pseudo = pseudo(&method, &authority, &path);
                let pseudo = pseudo_for(&method, &pseudo);
                let len = (!body.is_empty()).then_some(body.len() as u64);
                let mut wire = Vec::with_capacity(crate::head_hint(&headers) + body.len() + 64);
                crate::put_head(
                    &mut wire, None, pseudo, &headers, false, len, strip_cl, None,
                );
                if !body.is_empty() {
                    frame::put_frame(&mut wire, frame::DATA, &body);
                }
                wire
            }
        })
    }

    /// A deadline for a request (0 without a timeout), the timer armed for it (`st` is
    /// locked).
    #[inline]
    fn timed(&self, st: &mut State) -> u64 {
        if self.request_timeout.is_none() {
            return 0;
        }
        let token = st.deadline(self.request_timeout);
        arm(&self.conn, &self.sh, st);
        token
    }

    #[inline(always)]
    fn push(&self, mut job: Job) {
        let mut st = self.sh.lock();
        if let Some(e) = st.closed.clone() {
            drop(st);
            if let Some(up) = job.up() {
                up.fail();
            }
            return job.kind.fail(H3Error::Closed(e));
        }
        // A server withholding its handshake flight keeps `ready` false: bound the
        // jobs held meanwhile, each holding its encoded headers and body (X-c3a914ce1a).
        if !st.ready && st.queue.len() >= MAX_QUEUED {
            drop(st);
            if let Some(up) = job.up() {
                up.fail();
            }
            return job.kind.fail(H3Error::TooManyQueued);
        }
        if job.token == 0 {
            // Every queued job has a deadline until its stream opens: a stalled
            // connection expires them instead of holding them forever. An upload's
            // deadline is dropped once its stream opens (`start_queued`) — a slow
            // body is legitimate, a queued upload is not (X-c3a914ce1a).
            job.token = self.timed(&mut st);
        }
        st.queue.push_back(job);
        let ready = st.ready;
        drop(st);
        if ready {
            start_queued(&self.conn, &self.sh);
        }
    }

    /// Starts a request whose body is written afterwards through the returned [`H3Upload`]
    /// (uploads of unknown size, or too large to hold); `cb` gets the response. Add a
    /// `content-length` header when the size is known.
    pub fn upload(
        &self,
        method: Method,
        path: &str,
        headers: &Headers,
        cb: impl FnOnce(Result<Response, H3Error>) + Send + 'static,
    ) -> H3Upload {
        let up = Arc::new(UpState::new(&self.conn));
        let wire = match self.sh.enc.get() {
            None => Ok(self.encode_now(&method, path, headers, Vec::new(), false)),
            Some(_) => Err(self.encode_later(method, path, headers, Vec::new(), false)),
        };
        self.push(Job::with(
            wire,
            false,
            Some(up.clone()),
            Kind::Plain(Box::new(cb)),
        ));
        H3Upload { up }
    }

    /// Starts a request whose body is written afterwards through the returned [`H3Upload`]
    /// (call [`finish`](H3Upload::finish) at once when there is none) and whose response is
    /// reported piece by piece to `on_event` as it arrives, on the connection's I/O thread:
    /// [`H3Event::Head`], [`H3Event::Data`] for each piece of the body, [`H3Event::Trailers`],
    /// then [`H3Event::End`], or [`H3Event::Error`]. The body is not buffered and not limited
    /// by [`H3ClientOptions::max_body_bytes`]; pace it with [`H3Upload::hold_reads`] (QUIC flow
    /// control then holds the server back). [`H3ClientOptions::request_timeout`] applies until
    /// the head arrives; [`H3Upload::cancel`] abandons the request at any time. On a closed
    /// connection `on_event` gets [`H3Event::Error`] before this returns.
    pub fn open(
        &self,
        method: Method,
        path: &str,
        headers: &Headers,
        on_event: impl FnMut(H3Event<'_>) + Send + 'static,
    ) -> H3Upload {
        let up = Arc::new(UpState::new(&self.conn));
        let wire = match self.sh.enc.get() {
            None => Ok(self.encode_now(&method, path, headers, Vec::new(), false)),
            Some(_) => Err(self.encode_later(method, path, headers, Vec::new(), false)),
        };
        self.push(Job::with(
            wire,
            false,
            Some(up.clone()),
            Kind::Stream(Box::new(StreamOpen {
                ev: Box::new(on_event),
                up: up.clone(),
            })),
        ));
        H3Upload { up }
    }

    /// Sends a request and waits for its response, up to `timeout`.
    pub fn request_blocking(
        &self,
        method: Method,
        path: &str,
        headers: &Headers,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<Response, H3Error> {
        let (tx, rx) = mpsc::channel();
        self.request(method, path, headers, body, move |r| {
            let _ = tx.send(r);
        });
        akio_core::blocking(|| rx.recv_timeout(timeout)).map_err(|_| H3Error::Timeout)?
    }

    /// `GET path`, blocking.
    pub fn get(&self, path: &str, timeout: Duration) -> Result<Response, H3Error> {
        self.request_blocking(Method::Get, path, &Headers::new(), Vec::new(), timeout)
    }

    /// Opens a WebSocket on `path` over this connection (RFC 9220: an extended CONNECT on a
    /// new stream, which then carries the WebSocket), served by `handler` as a
    /// `akio_ws::client` connection is: callbacks on the connection's I/O thread,
    /// [`WsSender`] to send from any thread. `done` gets the sender once the server accepted
    /// (`on_open` has run), or why not: [`H3Error::Status`] for a refusal,
    /// [`H3Error::Protocol`] when the server does not allow extended CONNECT.
    pub fn websocket(
        &self,
        path: &str,
        opts: &H3WsOptions,
        handler: impl WsHandler,
        done: impl FnOnce(Result<WsSender, H3Error>) + Send + 'static,
    ) {
        let mut headers = Headers::new();
        headers.append("sec-websocket-version", "13");
        if !opts.protocols.is_empty() {
            headers.append("sec-websocket-protocol", opts.protocols.join(", "));
        }
        let pmd = opts.config.permessage_deflate.then_some(opts.pmd);
        if let Some(p) = &pmd {
            headers.append("sec-websocket-extensions", p.header());
        }
        if let Some(o) = &opts.origin {
            headers.append("origin", o.as_str());
        }
        forward_ws_headers(&mut headers, &opts.headers);
        let (authority, path) = (self.authority.clone(), path.to_owned());
        let wire: Encode = Box::new(move |id, enc| {
            let pseudo: [(&[u8], &[u8]); 5] = [
                (b":method", b"CONNECT"),
                (b":protocol", b"websocket"),
                (b":scheme", b"https"),
                (b":authority", authority.as_bytes()),
                (b":path", path.as_bytes()),
            ];
            let mut wire = Vec::with_capacity(crate::head_hint(&headers) + 128);
            crate::put_head(
                &mut wire,
                None,
                &pseudo,
                &headers,
                false,
                None,
                false,
                enc.map(|e| (e, id)),
            );
            wire
        });
        let job = Job::with(
            Err(wire),
            false,
            None,
            Kind::Ws(Box::new(WsOpen {
                handler: Box::new(handler),
                cfg: opts.config.clone(),
                pmd,
                protocols: opts.protocols.clone(),
                close_timeout: opts.close_timeout,
                done: Box::new(done),
            })),
        );
        let mut st = self.sh.lock();
        match st.settings {
            // Extended CONNECT needs the server's SETTINGS first (RFC 8441 §3).
            None if st.closed.is_none() => {
                let mut job = job;
                job.token = self.timed(&mut st);
                st.ws_wait.push(job);
            }
            Some(s) if !s.connect_protocol => {
                drop(st);
                job.kind
                    .fail(H3Error::Protocol("server does not allow extended CONNECT"));
            }
            _ => {
                drop(st);
                self.push(job);
            }
        }
    }

    /// [`websocket`](Self::websocket), waiting up to `timeout` for the server's answer.
    pub fn websocket_blocking(
        &self,
        path: &str,
        opts: &H3WsOptions,
        handler: impl WsHandler,
        timeout: Duration,
    ) -> Result<WsSender, H3Error> {
        let (tx, rx) = mpsc::channel();
        self.websocket(path, opts, handler, move |r| {
            let _ = tx.send(r);
        });
        akio_core::blocking(|| rx.recv_timeout(timeout)).map_err(|_| H3Error::Timeout)?
    }

    /// Closes the connection (`H3_NO_ERROR`).
    pub fn close(&self) {
        self.conn.close(code::NO_ERROR, b"");
    }
}

/// A request's HEADERS (with the dynamic table, for stream `id`) and DATA frames.
#[allow(clippy::too_many_arguments)]
fn encode_with(
    method: &Method,
    authority: &str,
    path: &str,
    headers: &Headers,
    body: &[u8],
    strip_cl: bool,
    id: StreamId,
    enc: &EncShared,
) -> Vec<u8> {
    let pseudo = pseudo(method, authority, path);
    let pseudo = pseudo_for(method, &pseudo);
    let len = (!body.is_empty()).then_some(body.len() as u64);
    let mut wire = Vec::with_capacity(crate::head_hint(headers) + body.len() + 64);
    crate::put_head(
        &mut wire,
        None,
        pseudo,
        headers,
        false,
        len,
        strip_cl,
        Some((enc, id)),
    );
    if !body.is_empty() {
        frame::put_frame(&mut wire, frame::DATA, body);
    }
    wire
}

/// The request pseudo-header fields (`:path` and `:scheme` are left out of a CONNECT by
/// [`pseudo_for`]).
fn pseudo<'a>(method: &'a Method, authority: &'a str, path: &'a str) -> [(&'a [u8], &'a [u8]); 4] {
    [
        (b":method", method.as_str().as_bytes()),
        (b":scheme", b"https"),
        (b":authority", authority.as_bytes()),
        (b":path", path.as_bytes()),
    ]
}

fn pseudo_for<'a, 'b>(
    method: &Method,
    p: &'b [(&'a [u8], &'a [u8]); 4],
) -> &'b [(&'a [u8], &'a [u8])] {
    if *method == Method::Connect {
        &p[..3]
    } else {
        &p[..]
    }
}

/// Appends the caller's WebSocket option headers to an extended CONNECT's field
/// section: the handshake-set fields and the body-framing fields are skipped — the
/// CONNECT has no body, and a caller-supplied `content-length` or `transfer-encoding`
/// would make a peer wait for bytes that never come (the request path strips
/// content-length for the same reason; audit finding X-1b54707bda).
fn forward_ws_headers(headers: &mut Headers, caller: &[(String, String)]) {
    for (n, v) in caller {
        let lower = n.to_ascii_lowercase();
        if !lower.starts_with("sec-websocket-")
            && lower != "origin"
            && lower != "content-length"
            && lower != "transfer-encoding"
        {
            headers.append(lower, v.as_str());
        }
    }
}

/// Makes sure a timer job runs by the earliest request deadline (`s` is `sh` locked).
fn arm(conn: &Connection, sh: &Arc<Shared>, s: &mut State) {
    let Some(&(at, _)) = s.deadlines.front() else {
        return;
    };
    if s.armed_at.is_some_and(|t| t <= at) {
        return;
    }
    s.armed_at = Some(at);
    let (conn, sh) = (conn.clone(), Arc::downgrade(sh));
    timer::at(at, move || {
        if let Some(sh) = sh.upgrade() {
            expire(&conn, &sh, at);
        }
    });
}

/// The job armed for `armed` ran: fail the requests whose deadline passed (resetting their
/// streams), then re-arm for the next deadline.
fn expire(conn: &Connection, sh: &Arc<Shared>, armed: Instant) {
    let mut s = sh.lock();
    if s.armed_at != Some(armed) {
        return; // superseded by an earlier job
    }
    s.armed_at = None;
    let now = Instant::now();
    let mut kinds = Vec::new();
    let mut reset = Vec::new();
    while s.deadlines.front().is_some_and(|d| d.0 <= now) {
        let Some((_, token, true)) = s.pop_front() else {
            continue;
        };
        if let Some(i) = s.queue.iter().position(|j| j.token == token) {
            let job = s.queue.remove(i).expect("position found");
            if let Some(up) = job.up() {
                up.fail();
            }
            kinds.push(job.kind);
        } else if let Some(i) = s.ws_wait.iter().position(|j| j.token == token) {
            kinds.push(s.ws_wait.swap_remove(i).kind);
        } else if let Some(id) = s
            .inflight
            .iter()
            .find(|(_, f)| f.token == token)
            .map(|(id, _)| *id)
        {
            if let Some(mut f) = s.inflight.remove(&id) {
                if f.take_blocked().is_some() {
                    s.expired_blocked.push(id);
                }
                if let Some(up) = f.up() {
                    up.fail();
                }
                kinds.extend(f.take_kind());
            }
            reset.push(id);
        }
    }
    s.prune();
    arm(conn, sh, &mut s);
    drop(s);
    // Resetting drives the connection, whose handler may run on this thread and lock the
    // state: not under it.
    for id in reset {
        let _ = conn.reset(id, code::REQUEST_CANCELLED);
        let _ = conn.stop(id, code::REQUEST_CANCELLED);
    }
    for k in kinds {
        k.fail(H3Error::Timeout);
    }
}

/// Opens streams for queued requests while the peer allows.
fn start_queued(conn: &Connection, sh: &Shared) {
    loop {
        let mut s = sh.lock();
        if s.queue.is_empty() || !s.ready {
            return;
        }
        let Some(id) = conn.open_bi() else { return };
        let job = s.queue.pop_front().expect("non-empty");
        let Some(x) = job.x else {
            // A plain request, its bytes ready.
            s.inflight
                .insert(id, InFlight::new(job.kind, None, job.token));
            drop(s);
            let _ = conn.send(id, job.wire);
            let _ = conn.finish(id);
            continue;
        };
        let JobX { encode, up, fin } = *x;
        if up.is_some() && !matches!(job.kind, Kind::Stream(_)) && job.token != 0 {
            // The upload's stream is open: its deadline ends here (a slow body is
            // legitimate; only a queued upload expires — X-c3a914ce1a). A streamed
            // response (`open`) keeps its deadline until the head arrives.
            s.finished(job.token);
        }
        s.inflight
            .insert(id, InFlight::new(job.kind, up.clone(), job.token));
        drop(s);
        let wire = match encode {
            None => job.wire,
            Some(f) => Bytes::from(f(id, sh.enc.get().map(|e| &**e))),
        };
        let _ = conn.send(id, wire);
        match &up {
            Some(up) => up.attach(id),
            None if fin => {
                let _ = conn.finish(id);
            }
            None => {}
        }
    }
}

struct ClientConn {
    sh: Arc<Shared>,
    cfg: H3Config,
    /// Largest response body.
    max_body: usize,
    peer: Peer,
    uni: StreamMap<Uni>,
    /// A WebSocket's answer `on_resp` just took off its stream, for `report`.
    ws_answer: Option<Box<WsAnswer>>,
    /// Open WebSockets, by stream.
    ws: StreamMap<(StreamReader, WsSession)>,
    /// Their drain waiters (`WsSender::on_drain`), run once their stream has room.
    ws_drains: Arc<Drains>,
    /// Those aborted from any thread (`WsSender::abort`), ended in `on_notify`.
    ws_aborted: Arc<Aborted>,
    /// A streamed response's head `on_resp` just took off its stream, for `report`.
    dl_start: Option<Box<DlStart>>,
    /// Streamed responses past their head, by stream.
    dl: StreamMap<Dl>,
    /// Field sections are decoded here, then copied once into the response's `Headers`.
    fields: FieldBuf,
}

/// Validates a response field section: one leading `:status` for a response head, and regular
/// fields that pass the same RFC 9114 §4.2 checks as a request. Trailers allow no pseudo-header.
fn response_fields(fields: &FieldBuf, trailers: bool) -> Option<(u16, Headers)> {
    let mut status = None;
    // The storage of a response dropped on this thread before, when there is one: callers that
    // do not keep the response give it back that way (ADR-081).
    let mut headers = akio_http::transport::response_headers(fields.len(), fields.bytes());
    let mut regular = false;
    for (n, v) in fields.strs()? {
        if n.starts_with(':') {
            if trailers || regular || n != ":status" || status.is_some() {
                return None;
            }
            if v.len() != 3 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            status = Some(v.parse::<u16>().ok()?);
            continue;
        }
        regular = true;
        if n.is_empty()
            || !n
                .bytes()
                .all(|b| matches!(b, 0x21..=0x40 | 0x5b..=0x7e) && b != b':')
            || !crate::field_value(v)
        {
            return None;
        }
        if matches!(
            n,
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            return None;
        }
        if n == "te" && v != "trailers" {
            return None;
        }
        headers.append(n, v);
    }
    if trailers {
        return Some((0, headers));
    }
    Some((status?, headers))
}

fn fields_to_response(fields: &FieldBuf) -> Option<Response> {
    let (status, headers) = response_fields(fields, false)?;
    let mut r = Response::new(status);
    r.headers = headers;
    Some(r)
}

/// A WebSocket's answer (its body: the WebSocket bytes that came with it), whether the stream
/// already ended, and the stream's reader (holding the start of a frame, maybe).
struct WsAnswer {
    w: Box<WsOpen>,
    r: Result<Response, H3Error>,
    fin: bool,
    reader: Reader,
}

/// A finished request: its callback and the response, or why there is none.
type Done = (Callback, Result<Response, H3Error>);

/// A streamed response whose head arrived (with what came along: body bytes, trailers,
/// the end), and the stream's reader (holding the start of a frame, maybe).
struct DlStart {
    s: Box<StreamOpen>,
    r: Result<Response, H3Error>,
    fin: bool,
    reader: Reader,
}

/// A streamed response past its head.
struct Dl {
    r: StreamReader,
    s: Box<StreamOpen>,
    /// Trailers arrived: nothing but the end may follow.
    trailers: bool,
    /// Trailers waiting for QPACK inserts (the stream's reads are held meanwhile).
    blocked: Option<Box<Blocked>>,
}

/// Handles one piece of a streamed response past its head.
fn dl_piece(
    peer: &mut Peer,
    fields: &mut FieldBuf,
    max_field: usize,
    id: StreamId,
    d: &mut DlParts<'_>,
    p: Piece<'_>,
) -> Result<(), H3Error> {
    if let Some(b) = d.blocked.as_mut() {
        // Held back, in order, until the trailers before them can be decoded.
        let held = match p {
            Piece::Data(x) => b.hold(frame::DATA, x, max_field),
            Piece::Headers(h) => b.hold(frame::HEADERS, h, max_field),
            Piece::Skip(_) => true,
        };
        if !held {
            return Err(H3Error::TooLarge(
                "too much held behind a blocked field section",
            ));
        }
        return Ok(());
    }
    match p {
        Piece::Data(x) => {
            if *d.trailers {
                return Err(H3Error::Protocol("DATA after trailers"));
            }
            if !x.is_empty() && !d.s.up.cancelled() {
                (d.s.ev)(H3Event::Data(x));
            }
        }
        Piece::Headers(h) => {
            if *d.trailers {
                return Err(H3Error::Protocol("HEADERS after trailers"));
            }
            match qpack::decode_section(h, max_field, &peer.dec, fields) {
                Ok(ric) => {
                    if ric > 0 {
                        peer.dec.section_ack(sid(id), ric);
                    }
                    *d.trailers = true;
                    let Some((_, t)) = response_fields(fields, true) else {
                        return Err(H3Error::Protocol("malformed response trailers"));
                    };
                    if !d.s.up.cancelled() {
                        (d.s.ev)(H3Event::Trailers(&t));
                    }
                }
                Err(SectionError::Blocked(ric)) => {
                    if peer.blocked >= peer.max_blocked {
                        return Err(H3Error::Protocol("too many blocked streams"));
                    }
                    peer.blocked += 1;
                    *d.blocked = Some(Box::new(Blocked {
                        ric,
                        section: h.to_vec(),
                        rest: Vec::new(),
                        fin: false,
                    }));
                }
                Err(SectionError::Bad(qpack::QpackError::TooLarge)) => {
                    return Err(H3Error::TooLarge("response field section too large"));
                }
                Err(SectionError::Bad(_)) => return Err(H3Error::Protocol("bad field section")),
            }
        }
        Piece::Skip(t) if crate::h2_only(t) || t == frame::SETTINGS => {
            return Err(H3Error::Protocol("frame not allowed on a request stream"));
        }
        Piece::Skip(_) => {}
    }
    Ok(())
}

/// The parts of a [`Dl`] a piece changes.
struct DlParts<'a> {
    s: &'a mut StreamOpen,
    trailers: &'a mut bool,
    blocked: &'a mut Option<Box<Blocked>>,
}

/// Blocked responses a timeout gave up: their sections are cancelled.
fn cancel_expired(peer: &mut Peer, st: &mut State) {
    if !st.expired_blocked.is_empty() {
        for b in std::mem::take(&mut st.expired_blocked) {
            peer.blocked -= 1;
            peer.dec.cancel(sid(b));
        }
    }
}

impl ClientConn {
    fn fail_all(&mut self, why: String) {
        let mut st = self.sh.lock();
        // The first reason stays (the engine's shutdown, before the close it causes).
        st.closed.get_or_insert_with(|| why.clone());
        let mut kinds: Vec<Kind> = st.queue.drain(..).map(|j| j.kind).collect();
        kinds.extend(st.ws_wait.drain(..).map(|j| j.kind));
        st.deadlines.clear();
        st.expired_blocked.clear();
        for (_, mut f) in st.inflight.drain() {
            if let Some(up) = f.up() {
                up.fail();
            }
            kinds.extend(f.take_kind());
        }
        drop(st);
        for k in kinds {
            k.fail(H3Error::Closed(why.clone()));
        }
        for (_, (_, mut ws)) in self.ws.drain() {
            ws.on_transport_closed();
        }
        let drains: Vec<_> = lock(&self.ws_drains).drain().map(|(_, f)| f).collect();
        for f in drains {
            f();
        }
        for (_, mut d) in self.dl.drain() {
            d.s.fail(H3Error::Closed(why.clone()));
        }
    }

    /// Feeds a response stream; what to report, once the response is complete (a WebSocket's
    /// once its head arrived).
    #[inline(always)]
    fn on_resp(&mut self, id: StreamId, data: &[u8], fin: bool) -> Option<Done> {
        if fin {
            if let Some(done) = self.whole_resp(id, data) {
                return Some(done);
            }
        }
        let mut st = self.sh.lock();
        cancel_expired(&mut self.peer, &mut st);
        let InFlight { r, resp, x, .. } = st.inflight.get_mut(&id)?;
        // A streamed response's body is not limited (what comes with its head is handed on).
        let streamed = x.as_ref().is_some_and(|x| x.st.is_some());
        let fields = &mut self.fields;
        let peer = &mut self.peer;
        let (max_body, max_field) = (self.max_body, self.cfg.max_field_section_bytes);
        let fed = r.feed(
            data,
            max_body.saturating_add(max_field) as u64,
            || H3Error::TooLarge("response frame too large"),
            |ty, p| {
                if let Some(b) = x.as_mut().and_then(|x| x.blocked.as_mut()) {
                    // Held back, in order, until the section before them can be decoded.
                    if !b.hold(ty, p, max_field) {
                        return Err(H3Error::TooLarge(
                            "too much held behind a blocked field section",
                        ));
                    }
                    return Ok(());
                }
                match ty {
                    frame::HEADERS => {
                        match qpack::decode_section(p, max_field, &peer.dec, fields) {
                            Ok(0) => {}
                            Ok(ric) => peer.dec.section_ack(sid(id), ric),
                            Err(SectionError::Blocked(ric)) => {
                                if peer.blocked >= peer.max_blocked {
                                    return Err(H3Error::Protocol("too many blocked streams"));
                                }
                                peer.blocked += 1;
                                x.get_or_insert_with(Box::default).blocked =
                                    Some(Box::new(Blocked {
                                        ric,
                                        section: p.to_vec(),
                                        rest: Vec::new(),
                                        fin: false,
                                    }));
                                return Ok(());
                            }
                            Err(SectionError::Bad(qpack::QpackError::TooLarge)) => {
                                return Err(H3Error::TooLarge("response field section too large"));
                            }
                            Err(SectionError::Bad(_)) => {
                                return Err(H3Error::Protocol("bad field section"));
                            }
                        }
                        match resp.as_mut() {
                            None => match fields_to_response(fields) {
                                Some(r) if r.status < 200 => {}
                                Some(r) => *resp = Some(r),
                                None => return Err(H3Error::Protocol("malformed response")),
                            },
                            Some(r) => {
                                let Some((_, t)) = response_fields(fields, true) else {
                                    return Err(H3Error::Protocol("malformed response trailers"));
                                };
                                r.trailers = Some(t);
                            }
                        }
                    }
                    frame::DATA => match resp.as_mut() {
                        Some(r) if !streamed && r.body.len() + p.len() > max_body => {
                            return Err(H3Error::TooLarge("response body too large"));
                        }
                        Some(r) => r.body.extend_from_slice(p),
                        None => return Err(H3Error::Protocol("DATA before HEADERS")),
                    },
                    _ => {}
                }
                Ok(())
            },
        );
        let err = fed.err();
        if err.is_none() {
            if let Some(b) = x.as_mut().and_then(|x| x.blocked.as_mut()) {
                b.fin |= fin;
                return None;
            }
        }
        let ws_head = resp.is_some() && x.as_ref().is_some_and(|x| x.ws.is_some() || streamed);
        if err.is_none() && !fin && !ws_head {
            return None;
        }
        let mut f = st.inflight.remove(&id)?;
        st.finished(f.token);
        if f.x.is_some() {
            if f.take_blocked().is_some() {
                self.peer.blocked -= 1;
            }
            // A streamed response goes on from its head: its request body may too.
            if !(streamed && err.is_none() && !fin) {
                if let Some(up) = f.up() {
                    up.fail();
                }
            }
        }
        let r = match (err, f.resp.take()) {
            (Some(e), _) => Err(e),
            (None, Some(r)) => Ok(r),
            (None, None) => Err(H3Error::Protocol("stream ended without a response")),
        };
        match f.take_kind()? {
            Kind::Plain(cb) => Some((cb, r)),
            Kind::Ws(w) => {
                // Started by the caller (`report`), outside the lock.
                self.ws_answer = Some(Box::new(WsAnswer {
                    w,
                    r,
                    fin,
                    reader: std::mem::take(&mut f.r),
                }));
                None
            }
            Kind::Stream(s) => {
                // Reported by the caller (`report`), outside the lock.
                self.dl_start = Some(Box::new(DlStart {
                    s,
                    r,
                    fin,
                    reader: std::mem::take(&mut f.r),
                }));
                None
            }
        }
    }

    /// A plain request's response that arrived whole as one HEADERS frame and at most one DATA
    /// frame (the usual case): decoded before the state is locked, without a frame reader.
    /// `None` leaves it to the general path: other frames, an interim or malformed head, a
    /// section that is blocked or too large, a body too large, or a stream that is not a plain
    /// request with nothing read yet.
    #[inline(always)]
    fn whole_resp(&mut self, id: StreamId, data: &[u8]) -> Option<Done> {
        let (section, rest) = frame::frame_at(data, frame::HEADERS)?;
        let body = match rest {
            [] => &[][..],
            _ => match frame::frame_at(rest, frame::DATA)? {
                (b, []) if b.len() <= self.max_body => b,
                _ => return None,
            },
        };
        let max_field = self.cfg.max_field_section_bytes;
        let ric =
            qpack::decode_section(section, max_field, &self.peer.dec, &mut self.fields).ok()?;
        let mut r = fields_to_response(&self.fields).filter(|r| r.status >= 200)?;
        let mut st = self.sh.lock();
        cancel_expired(&mut self.peer, &mut st);
        let std::collections::hash_map::Entry::Occupied(e) = st.inflight.entry(id) else {
            return None;
        };
        if !(e.get().x.is_none() && e.get().cb.is_some() && e.get().r.idle()) {
            return None;
        }
        let mut f = e.remove();
        st.finished(f.token);
        drop(st);
        if ric > 0 {
            self.peer.dec.section_ack(sid(id), ric);
        }
        r.body = body.to_vec();
        Some((f.cb.take()?, Ok(r)))
    }

    /// Reports what a response stream produced (without the state lock: callbacks may send
    /// requests).
    #[inline]
    fn report(&mut self, c: &Connection, id: StreamId, done: Option<Done>) {
        if let Some((cb, r)) = done {
            if r.is_err() {
                // Given up (maybe before the server finished): tell it to stop sending.
                let _ = c.stop(id, code::REQUEST_CANCELLED);
            }
            return cb(r);
        }
        if let Some(a) = self.ws_answer.take() {
            let WsAnswer { w, r, fin, reader } = *a;
            self.ws_open(c, id, *w, r, fin, reader);
        }
        if let Some(d) = self.dl_start.take() {
            self.dl_begin(c, id, *d);
        }
    }

    /// A streamed response's head arrived: reports it (and what came with it), then keeps the
    /// stream for its body.
    fn dl_begin(&mut self, c: &Connection, id: StreamId, d: DlStart) {
        let DlStart {
            mut s,
            r,
            fin,
            reader,
        } = d;
        let resp = match r {
            Ok(r) => r,
            Err(e) => {
                let _ = c.stop(id, code::REQUEST_CANCELLED);
                let _ = c.reset(id, code::REQUEST_CANCELLED);
                return s.fail(e);
            }
        };
        if s.up.cancelled() {
            return;
        }
        (s.ev)(H3Event::Head {
            status: resp.status,
            headers: &resp.headers,
        });
        if !resp.body.is_empty() && !s.up.cancelled() {
            (s.ev)(H3Event::Data(&resp.body));
        }
        if let Some(t) = &resp.trailers {
            if !s.up.cancelled() {
                (s.ev)(H3Event::Trailers(t));
            }
        }
        if fin {
            if !s.up.cancelled() {
                (s.ev)(H3Event::End);
            }
            return;
        }
        let trailers = resp.trailers.is_some();
        self.prune_cancelled(c);
        self.dl.insert(
            id,
            Dl {
                r: StreamReader::from(reader),
                s,
                trailers,
                blocked: None,
            },
        );
    }

    /// Drops streamed responses cancelled through their `H3Upload` whose stream will report
    /// nothing more (a server that had sent everything need not reset it).
    fn prune_cancelled(&mut self, c: &Connection) {
        if !self.dl.values().any(|d| d.s.up.cancelled()) {
            return;
        }
        let gone: Vec<StreamId> = self
            .dl
            .iter()
            .filter(|(_, d)| d.s.up.cancelled())
            .map(|(&id, _)| id)
            .collect();
        for id in gone {
            if let Some(mut d) = self.dl.remove(&id) {
                if d.blocked.take().is_some() {
                    self.peer.blocked -= 1;
                    self.peer.dec.cancel(sid(id));
                }
            }
        }
        self.peer.flush(c);
    }

    /// Bytes of a streamed response past its head; with `fresh`, they are held-back frames
    /// fed through their own reader (the stream's keeps its place).
    fn on_dl(&mut self, c: &Connection, id: StreamId, data: &[u8], fin: bool, fresh: bool) {
        let Some(d) = self.dl.get_mut(&id) else {
            return;
        };
        let was_blocked = d.blocked.is_some();
        let max_field = self.cfg.max_field_section_bytes;
        let (peer, fields) = (&mut self.peer, &mut self.fields);
        let Dl {
            r,
            s,
            trailers,
            blocked,
        } = d;
        let mut parts = DlParts {
            s,
            trailers,
            blocked,
        };
        let mut own = StreamReader::default();
        let reader = if fresh { &mut own } else { r };
        let fed = reader.feed_stream(
            data,
            max_field as u64,
            || H3Error::TooLarge("response field section too large"),
            |p| dl_piece(peer, fields, max_field, id, &mut parts, p),
        );
        let cancelled = d.s.up.cancelled();
        if fed.is_ok() && !cancelled {
            if let Some(b) = d.blocked.as_mut() {
                b.fin |= fin;
                if !was_blocked {
                    // Nothing more is read until the inserts arrive (flow control bounds it).
                    let _ = c.hold_reads(id, true);
                }
                return;
            }
            if !fin {
                return;
            }
        }
        let Some(mut d) = self.dl.remove(&id) else {
            return;
        };
        if d.blocked.take().is_some() {
            self.peer.blocked -= 1;
            self.peer.dec.cancel(sid(id));
        }
        d.s.up.fail();
        match fed {
            _ if cancelled => {}
            Err(e) => {
                let _ = c.stop(id, code::REQUEST_CANCELLED);
                let _ = c.reset(id, code::REQUEST_CANCELLED);
                d.s.fail(e);
            }
            Ok(()) => (d.s.ev)(H3Event::End),
        }
    }

    /// Checks a WebSocket's answer and starts it.
    fn ws_open(
        &mut self,
        c: &Connection,
        id: StreamId,
        w: WsOpen,
        r: Result<Response, H3Error>,
        fin: bool,
        reader: Reader,
    ) {
        let checked = r.and_then(|resp| {
            if !(200..300).contains(&resp.status) {
                return Err(H3Error::Status(resp.status));
            }
            let mut protos = resp.headers.get_all("sec-websocket-protocol");
            let protocol = match (protos.next(), protos.next()) {
                (None, _) => None,
                (Some(p), None) if w.protocols.iter().any(|o| o == p) => Some(p.to_owned()),
                _ => {
                    return Err(H3Error::Protocol(
                        "server selected a subprotocol that was not offered",
                    ));
                }
            };
            let pmd = match &w.pmd {
                Some(offer) => offer
                    .accept_response(resp.headers.get_all("sec-websocket-extensions"))
                    .map_err(H3Error::Protocol)?,
                None => {
                    if resp
                        .headers
                        .get_all("sec-websocket-extensions")
                        .any(|v| !v.is_empty())
                    {
                        return Err(H3Error::Protocol(
                            "server accepted an extension that was not offered",
                        ));
                    }
                    None
                }
            };
            Ok((resp.body, protocol, pmd))
        });
        let (early, protocol, pmd) = match checked {
            Ok(v) => v,
            Err(e) => {
                let _ = c.stop(id, code::REQUEST_CANCELLED);
                let _ = c.reset(id, code::REQUEST_CANCELLED);
                return (w.done)(Err(e));
            }
        };
        let link = Arc::new(StreamLink::new(
            c.clone(),
            id,
            self.ws_drains.clone(),
            self.ws_aborted.clone(),
        ));
        let mut ws =
            WsSession::client_with_link(link, &w.cfg, pmd, w.handler, protocol, w.close_timeout);
        let sender = ws.sender().clone();
        ws.open();
        if !early.is_empty() {
            ws.on_data(&early);
        }
        if fin {
            ws.on_transport_closed();
        } else {
            self.ws.insert(id, (StreamReader::from(reader), ws));
        }
        (w.done)(Ok(sender));
    }

    /// Bytes of an open WebSocket's stream.
    fn on_ws(&mut self, c: &Connection, id: StreamId, data: &[u8], fin: bool) {
        let Some((r, ws)) = self.ws.get_mut(&id) else {
            return;
        };
        let fed = r.feed_stream(
            data,
            self.cfg.max_field_section_bytes as u64,
            || (),
            |p| {
                match p {
                    Piece::Data(d) => ws.on_data(d),
                    // Trailers end nothing; unknown frames are skipped.
                    Piece::Headers(_) => {}
                    Piece::Skip(t) if crate::h2_only(t) || t == frame::SETTINGS => return Err(()),
                    Piece::Skip(_) => {}
                }
                Ok(())
            },
        );
        if fed.is_err() {
            c.close(code::FRAME_UNEXPECTED, b"");
        }
        if fin || fed.is_err() {
            if let Some((_, mut ws)) = self.ws.remove(&id) {
                ws.on_transport_closed();
                run_drain(&self.ws_drains, id);
            }
        }
    }

    /// Responses whose field sections the last inserts made decodable go on.
    fn unblock(&mut self, c: &Connection) {
        if !std::mem::take(&mut self.peer.inserted) || self.peer.blocked == 0 {
            return;
        }
        let have = self.peer.dec.inserted();
        // Streamed responses' trailers.
        let dl_ready: Vec<StreamId> = self
            .dl
            .iter()
            .filter(|(_, d)| d.blocked.as_ref().is_some_and(|b| b.ric <= have))
            .map(|(&id, _)| id)
            .collect();
        for id in dl_ready {
            let Some(b) = self.dl.get_mut(&id).and_then(|d| d.blocked.take()) else {
                continue;
            };
            self.peer.blocked -= 1;
            let mut data = Vec::with_capacity(b.section.len() + b.rest.len() + 9);
            frame::put_frame(&mut data, frame::HEADERS, &b.section);
            data.extend_from_slice(&b.rest);
            self.on_dl(c, id, &data, b.fin, true);
            if let Some(d) = self.dl.get(&id) {
                if d.blocked.is_none() {
                    d.s.up.restore_hold(id);
                }
            }
        }
        let ready: Vec<StreamId> = self
            .sh
            .lock()
            .inflight
            .iter()
            .filter(|(_, f)| f.blocked().is_some_and(|b| b.ric <= have))
            .map(|(&id, _)| id)
            .collect();
        for id in ready {
            let (b, held) = {
                let mut st = self.sh.lock();
                let Some(f) = st.inflight.get_mut(&id) else {
                    continue;
                };
                let Some(b) = f.take_blocked() else { continue };
                (b, std::mem::take(&mut f.r))
            };
            self.peer.blocked -= 1;
            let mut data = Vec::with_capacity(b.section.len() + b.rest.len() + 9);
            frame::put_frame(&mut data, frame::HEADERS, &b.section);
            data.extend_from_slice(&b.rest);
            // The held-back frames come before whatever the stream's reader still holds.
            let mut done = self.on_resp(id, &data, false);
            if let Some(f) = self.sh.lock().inflight.get_mut(&id) {
                f.r = held;
            } else if let Some(d) = self.dl_start.as_mut() {
                d.reader = held;
                d.fin |= b.fin;
            }
            if done.is_none() && self.ws_answer.is_none() && self.dl_start.is_none() && b.fin {
                done = self.on_resp(id, &[], true);
            }
            self.report(c, id, done);
        }
    }
}

impl QuicHandler for ClientConn {
    fn on_connected(&mut self, c: &Connection) {
        self.peer
            .open(c, crate::control_stream_preamble(&self.cfg, false));
        self.sh.lock().ready = true;
        start_queued(c, &self.sh);
    }

    fn on_stream_opened(&mut self, _c: &Connection, id: StreamId) {
        if id.dir() == Dir::Uni {
            self.uni.insert(id, Uni::Unknown(Reader::default()));
        }
    }

    fn on_stream_data(&mut self, c: &Connection, id: StreamId, data: Bytes, fin: bool) {
        if id.dir() == Dir::Uni {
            if let Some(u) = self.uni.get_mut(&id) {
                let mut stop = |id, e| {
                    let _ = c.stop(id, e);
                };
                if let Err(e) = crate::on_uni(u, &mut self.peer, &mut stop, id, &data, fin, false) {
                    c.close(e, b"");
                    return;
                }
                if self.peer.new_settings {
                    self.on_settings(c);
                }
                if fin || matches!(self.uni.get(&id), Some(Uni::Skip)) {
                    self.uni.remove(&id);
                }
                self.unblock(c);
                self.peer.dec.increment();
                self.peer.after(c);
                if let Some(e) = &self.peer.enc {
                    let _ = self.sh.enc.set(e.clone());
                }
            }
            return;
        }
        if !self.ws.is_empty() && self.ws.contains_key(&id) {
            return self.on_ws(c, id, &data, fin);
        }
        if !self.dl.is_empty() && self.dl.contains_key(&id) {
            self.on_dl(c, id, &data, fin, false);
            return self.peer.flush(c);
        }
        match self.on_resp(id, &data, fin) {
            Some((cb, r)) => {
                if r.is_err() && !fin {
                    // Given up before the server finished: tell it to stop sending.
                    let _ = c.stop(id, code::REQUEST_CANCELLED);
                }
                cb(r);
            }
            None if self.ws_answer.is_some() || self.dl_start.is_some() => {
                self.report(c, id, None);
            }
            None => {}
        }
        self.peer.flush(c);
    }

    fn on_stream_reset(&mut self, c: &Connection, id: StreamId, code: u64) {
        if id.dir() == Dir::Uni {
            self.uni.remove(&id);
            return;
        }
        if let Some((_, mut ws)) = self.ws.remove(&id) {
            ws.on_transport_closed();
            return run_drain(&self.ws_drains, id);
        }
        if let Some(mut d) = self.dl.remove(&id) {
            if d.blocked.take().is_some() {
                self.peer.blocked -= 1;
                self.peer.dec.cancel(sid(id));
                self.peer.flush(c);
            }
            return d.s.fail(H3Error::Reset(code));
        }
        let f = {
            let mut st = self.sh.lock();
            let f = st.inflight.remove(&id);
            if let Some(f) = &f {
                st.finished(f.token);
            }
            f
        };
        if let Some(mut f) = f {
            if f.take_blocked().is_some() {
                self.peer.blocked -= 1;
                self.peer.dec.cancel(sid(id));
                self.peer.flush(c);
            }
            if let Some(up) = f.up() {
                up.fail();
            }
            if let Some(k) = f.take_kind() {
                k.fail(H3Error::Reset(code));
            }
        }
    }

    fn on_stream_stopped(&mut self, _c: &Connection, id: StreamId, _code: u64) {
        // A WebSocket's writes are not wanted any more: its drain waiter runs.
        run_drain(&self.ws_drains, id);
    }

    fn on_notify(&mut self, _c: &Connection) {
        // WebSockets aborted (`WsSender::abort`, their stream reset both ways): their sessions
        // end, hearing 1006, and their drain waiters run.
        let ids = std::mem::take(&mut *lock(&self.ws_aborted));
        for id in ids {
            if let Some((_, mut ws)) = self.ws.remove(&id) {
                ws.on_transport_closed();
                run_drain(&self.ws_drains, id);
            }
        }
    }

    fn on_stream_writable(&mut self, _c: &Connection, id: StreamId) {
        // A WebSocket's drain waiter runs once its stream has room.
        run_drain(&self.ws_drains, id);
        // An upload whose writes were refused goes on.
        let up = match self.dl.get(&id) {
            Some(d) => Some(d.s.up.clone()),
            None => self
                .sh
                .lock()
                .inflight
                .get(&id)
                .and_then(|f| f.up().cloned()),
        };
        if let Some(up) = up {
            up.writable();
        }
    }

    fn on_streams_available(&mut self, c: &Connection, _dir: Dir) {
        start_queued(c, &self.sh);
    }

    fn on_close(&mut self, _c: &Connection, reason: ConnectionError) {
        self.fail_all(reason.to_string());
    }

    // The engine shuts down (a follow-up of akit's A301): its UDP socket closes as soon as this
    // returns, so nothing in flight can finish. Requests (queued, in flight, streamed, uploads)
    // fail and new ones are refused, with `H3Error::Closed`; WebSockets end as on a lost
    // connection; and CONNECTION_CLOSE(H3_NO_ERROR) tells the server at once, which otherwise
    // learnt of it only at its idle timeout. No GOAWAY: a client's names the pushes it takes,
    // and this one never allows any (no MAX_PUSH_ID).
    fn on_shutdown(&mut self, c: &Connection) {
        self.fail_all(SHUTTING_DOWN.to_owned());
        c.close(code::NO_ERROR, b"");
    }
}

/// Why requests fail once the engine shuts down.
const SHUTTING_DOWN: &str = "the engine is shutting down";

impl ClientConn {
    /// The server's SETTINGS arrived: WebSockets waiting for them go (or fail).
    fn on_settings(&self, c: &Connection) {
        let s = self.peer.settings.unwrap_or_default();
        let mut st = self.sh.lock();
        st.settings = Some(s);
        let waiting = std::mem::take(&mut st.ws_wait);
        if s.connect_protocol {
            st.queue.extend(waiting);
            let ready = st.ready;
            drop(st);
            if ready {
                start_queued(c, &self.sh);
            }
        } else {
            drop(st);
            for j in waiting {
                j.kind
                    .fail(H3Error::Protocol("server does not allow extended CONNECT"));
            }
        }
    }
}
/// Request deadlines: one lazily started thread with a heap, fed through a channel. Jobs only
/// fail requests and reset their streams. A connection has at most one job pending (see
/// `arm`), so requests cost no timer message.
mod timer {
    use std::{
        cmp::Reverse,
        collections::BinaryHeap,
        sync::{
            OnceLock,
            mpsc::{self, RecvTimeoutError, Sender},
        },
        time::Instant,
    };

    type Job = Box<dyn FnOnce() + Send>;

    struct Entry(Instant, u64, Job);

    impl PartialEq for Entry {
        fn eq(&self, o: &Entry) -> bool {
            (self.0, self.1) == (o.0, o.1)
        }
    }
    impl Eq for Entry {}
    impl PartialOrd for Entry {
        fn partial_cmp(&self, o: &Entry) -> Option<std::cmp::Ordering> {
            Some(self.cmp(o))
        }
    }
    impl Ord for Entry {
        fn cmp(&self, o: &Entry) -> std::cmp::Ordering {
            (self.0, self.1).cmp(&(o.0, o.1))
        }
    }

    fn sender() -> &'static Sender<(Instant, Job)> {
        static TX: OnceLock<Sender<(Instant, Job)>> = OnceLock::new();
        TX.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<(Instant, Job)>();
            std::thread::Builder::new()
                .name("akio-h3-timer".into())
                .spawn(move || run(&rx))
                .expect("spawn akio-h3 timer thread");
            tx
        })
    }

    fn run(rx: &mpsc::Receiver<(Instant, Job)>) {
        let mut heap: BinaryHeap<Reverse<Entry>> = BinaryHeap::new();
        let mut seq = 0u64;
        loop {
            let now = Instant::now();
            while heap.peek().is_some_and(|Reverse(e)| e.0 <= now) {
                let Reverse(Entry(_, _, job)) = heap.pop().expect("peeked");
                // A panicking job (a request's callback it reached) must not take the thread
                // down: no later request deadline of the process would fire.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
            }
            let msg = match heap.peek() {
                Some(Reverse(e)) => rx.recv_timeout(e.0.saturating_duration_since(Instant::now())),
                None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            };
            match msg {
                Ok((at, job)) => {
                    seq += 1;
                    heap.push(Reverse(Entry(at, seq, job)));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Runs `job` on the timer thread at `at`.
    pub(super) fn at(at: Instant, job: impl FnOnce() + Send + 'static) {
        let _ = sender().send((at, Box::new(job)));
    }

    #[cfg(test)]
    mod tests {
        use std::{sync::mpsc, time::Duration};

        use super::*;

        /// A job that panics does not stop the thread: later jobs still run.
        #[test]
        fn a_panicking_job_does_not_stop_the_timer() {
            at(Instant::now(), || panic!("a job panics"));
            let (tx, rx) = mpsc::channel();
            at(Instant::now() + Duration::from_millis(20), move || {
                tx.send(()).unwrap();
            });
            rx.recv_timeout(Duration::from_secs(5))
                .expect("a job after a panicking one runs");
        }
    }
}

#[cfg(test)]
mod field_tests {
    use super::*;

    fn fields(list: &[(&str, &str)]) -> FieldBuf {
        let mut b = Vec::new();
        qpack::encode(list.iter().copied(), &mut b);
        let mut f = FieldBuf::default();
        qpack::decode_into(&b, 1 << 16, &mut f).unwrap();
        f
    }

    /// X-1b54707bda: caller-supplied body-framing fields are stripped from the
    /// extended CONNECT's headers; the handshake-set ones too; others pass through.
    #[test]
    fn ws_caller_headers_strip_body_framing() {
        let mut h = Headers::new();
        forward_ws_headers(
            &mut h,
            &[
                ("Content-Length".to_owned(), "999".to_owned()),
                ("Transfer-Encoding".to_owned(), "chunked".to_owned()),
                ("Sec-WebSocket-Protocol".to_owned(), "chat".to_owned()),
                ("Origin".to_owned(), "https://evil.example".to_owned()),
                ("X-Test".to_owned(), "1".to_owned()),
            ],
        );
        assert_eq!(h.get("content-length"), None);
        assert_eq!(h.get("transfer-encoding"), None);
        assert_eq!(h.get("sec-websocket-protocol"), None);
        assert_eq!(h.get("origin"), None);
        assert_eq!(h.get("x-test"), Some("1"));
    }

    #[test]
    fn response_fields_validate_names_values_and_pseudo_headers() {
        let ok = fields(&[(":status", "200"), ("x-a", "1")]);
        let (s, h) = response_fields(&ok, false).unwrap();
        assert_eq!(s, 200);
        assert_eq!(h.get("x-a"), Some("1"));
        let (s, h) = response_fields(&fields(&[("x-b", "2")]), true).unwrap();
        assert_eq!(s, 0);
        assert_eq!(h.get("x-b"), Some("2"));
        for bad in [
            vec![("x-a", "1")],
            vec![(":status", "20")],
            vec![(":status", "200"), (":status", "404")],
            vec![(":status", "200"), (":path", "/")],
            vec![("x-a", "1"), (":status", "200")],
            vec![(":status", "200"), ("X-A", "1")],
            vec![(":status", "200"), ("x a", "1")],
            vec![(":status", "200"), ("x-a", "a\x1bb")],
            vec![(":status", "200"), ("x-a", "a\rb")],
        ] {
            let f = fields(&bad);
            assert!(response_fields(&f, false).is_none(), "{bad:?}");
        }
        assert!(response_fields(&fields(&[(":status", "200")]), true).is_none());
        assert!(response_fields(&fields(&[("x-t", "1")]), true).is_some());
    }

    #[test]
    fn whole_body_request_strips_caller_content_length() {
        let mut h = Headers::new();
        h.append("Content-Length", "999");
        h.append("X-Test", "1");

        // Whole-body request with a 5-byte body replaces caller Content-Length with 5.
        let p = pseudo(&Method::Post, "a.example", "/submit");
        let p = pseudo_for(&Method::Post, &p);
        let mut wire = Vec::new();
        crate::put_head(&mut wire, None, p, &h, false, Some(5), true, None);
        let (body_slice, rest) = frame::frame_at(&wire, frame::HEADERS).unwrap();
        assert!(rest.is_empty());
        let mut fb = FieldBuf::default();
        qpack::decode_into(body_slice, 1 << 16, &mut fb).unwrap();
        let cls: Vec<&str> = fb
            .iter()
            .filter(|(n, _)| *n == b"content-length")
            .map(|(_, v)| std::str::from_utf8(v).unwrap())
            .collect();
        assert_eq!(cls, ["5"]);

        // Whole-body request with an empty body strips caller Content-Length completely.
        let mut wire = Vec::new();
        crate::put_head(&mut wire, None, p, &h, false, None, true, None);
        let (body_slice, _) = frame::frame_at(&wire, frame::HEADERS).unwrap();
        let mut fb = FieldBuf::default();
        qpack::decode_into(body_slice, 1 << 16, &mut fb).unwrap();
        assert!(fb.iter().all(|(n, _)| n != b"content-length"));

        // Streamed upload (strip_cl = false) preserves caller Content-Length.
        let mut wire = Vec::new();
        crate::put_head(&mut wire, None, p, &h, false, None, false, None);
        let (body_slice, _) = frame::frame_at(&wire, frame::HEADERS).unwrap();
        let mut fb = FieldBuf::default();
        qpack::decode_into(body_slice, 1 << 16, &mut fb).unwrap();
        let cls: Vec<&str> = fb
            .iter()
            .filter(|(n, _)| *n == b"content-length")
            .map(|(_, v)| std::str::from_utf8(v).unwrap())
            .collect();
        assert_eq!(cls, ["999"]);
    }
}
