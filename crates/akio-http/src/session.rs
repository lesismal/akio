//! The HTTP/1.1 connection state machine and its `akio` `Acceptor`.

use std::{
    ops::ControlFlow::{self, Break, Continue},
    sync::Arc,
    time::Duration,
};

use akio_core::{Acceptor, Conn, Error, Handler};
use akio_ws::{WsSession, http1::Resume};

use crate::{
    deadline::{OnDeadline, Watch},
    h2::{H2Config, H2Session, PREFACE},
};

use crate::{
    context::{BodyEvent, BodyMode, Context, Service},
    message::{Headers, Request, Response, Version},
    observer::ResponseObserver,
    parse::{ChunkDecoder, ChunkError, Head, ParseError, parse_head},
};

/// The interim answer to `Expect: 100-continue`.
const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Limits and options of the HTTP server.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct HttpConfig {
    /// Largest request head (request line + headers) accepted; else 431.
    pub max_header_bytes: usize,
    /// Largest request body accepted; else 413. Bodies are buffered in memory.
    pub max_body_bytes: usize,
    /// Maximum number of non-zero chunks accepted in one HTTP/1 chunked request body (`0` =
    /// unlimited, the default; akit A334). Past it, buffered bodies are answered `413`, and
    /// streamed bodies receive [`BodyEvent::TooLarge`] (answered `413` if unanswered) and close
    /// the connection.
    pub max_chunks: usize,
    /// HTTP/2 settings, or `None` to serve HTTP/1 only. HTTP/2 is detected from the client
    /// preface (prior knowledge, and TLS with ALPN `h2`) or an `Upgrade: h2c` request.
    pub h2: Option<H2Config>,
    /// Serve HTTP/1 (default `true`). With `false` the server speaks HTTP/2 alone (ADR-174), as
    /// a listener of `h2c` with prior knowledge and nothing else: a connection whose first
    /// bytes are not the HTTP/2 client preface gets a `GOAWAY` (`PROTOCOL_ERROR`) and is
    /// closed, and no HTTP/1 request is read, so no `Upgrade: h2c` either. With `h2` also
    /// `None` nothing is served: every connection is closed at once.
    pub http1: bool,
    /// Longest time a request head may take to arrive, measured from its first byte to its
    /// end, so a peer trickling a byte at a time cannot keep a half-received head alive
    /// (slowloris). When it passes the request is answered `408` and the connection closed.
    /// On HTTP/2 it bounds the time from the connection start to the client's `SETTINGS`.
    /// Default 10 s; `None` disables it.
    pub head_timeout: Option<Duration>,
    /// Longest time a keep-alive connection may wait for its next request. It starts once a
    /// request has been read; when it passes, the connection is closed after the responses
    /// still being prepared have been sent. On HTTP/2 it is the time without any frame from
    /// the peer, after which a connection with no open stream is closed with `GOAWAY`.
    /// Default 75 s; `None` disables it.
    pub keep_alive_timeout: Option<Duration>,
    /// Longest time without progress while a request body is being received: no body byte
    /// for this long answers a buffered request `408` (a streamed one is cut) and closes the
    /// connection. On HTTP/2, no frame for this long while request bodies are incomplete
    /// answers those streams `408` (streamed ones are reset). Default 60 s; `None` disables it.
    pub body_timeout: Option<Duration>,
    /// Run each HTTP/1.1 request's service (middleware and handler) on the engine's logical
    /// pool instead of the connection's I/O thread, so handlers may block and pipelined
    /// requests of one connection are served at the same time. Responses still go out in
    /// request order. Requests that may take the connection over (`CONNECT`, `Upgrade`) and
    /// requests whose body the service takes as a stream stay on the I/O thread; a pooled
    /// handler's `upgrade_websocket` / `upgrade_raw` return `false`. When the pool's queue is
    /// full the request is answered `503`. HTTP/2 has its own switch,
    /// [`H2Config::handlers_on_logical_pool`], off by default too. Default `false`: handlers run inline and must
    /// not block (a single request can still go to the pool with [`Context::detach_to_pool`]).
    ///
    /// [`Context::detach_to_pool`]: crate::Context::detach_to_pool
    pub handlers_on_logical_pool: bool,
    /// How long an idle HTTP/1 keep-alive connection stays open once its listener is drained
    /// (`Engine::shutdown_listener`, `Engine::shutdown`), for a request its client may have
    /// sent already. HTTP/1 cannot tell an idle client its connection is going (HTTP/2 has
    /// `GOAWAY`), so closing it at once races a request on the wire. Within the grace a request
    /// that arrives (or was already in the receive buffer) is answered with `Connection: close`
    /// and the connection closed after its response; a request partly received is busy and is
    /// answered so too; with none, the connection is closed at the end of the grace (after any
    /// response still being prepared). The drain's own deadline (`shutdown_listener`'s `drain`,
    /// `Config::shutdown_timeout`) caps it: what is open then is closed. A request in progress
    /// when the drain starts is answered with `Connection: close` too. Default 250 ms;
    /// `Duration::ZERO` closes an idle connection at once, as before (akit A54).
    pub idle_drain_grace: Duration,
    /// Encode an HTTP/1 response straight into the connection's send queue (ADR-223): when a
    /// handler answers on the I/O thread before it returns, during the read that brought its
    /// request, and nothing is ahead of it, the status line, fields and body are written into
    /// the queue's tail buffer, which the loop writes once the read's requests are done.
    /// Otherwise (TLS, a response from another thread or the pool, one queued behind others,
    /// a file body, a ring send in flight) the response goes out as without it. The bytes sent
    /// are the same.
    ///
    /// Turn it on for servers whose handlers answer inline with small responses, several per
    /// read (pipelined requests, request-response APIs under load): it saves a pooled buffer
    /// and a copy of the whole response each. Its cost: the connection's write lock is held
    /// while the response is encoded, so another thread sending on the same connection waits
    /// that long. Default `false`: each response is encoded into a buffer of its own, then
    /// copied into the queue.
    pub encode_into_send_queue: bool,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            max_header_bytes: 64 << 10,
            max_body_bytes: 1 << 20,
            max_chunks: 0,
            h2: Some(H2Config::default()),
            http1: true,
            head_timeout: Some(Duration::from_secs(10)),
            keep_alive_timeout: Some(Duration::from_secs(75)),
            body_timeout: Some(Duration::from_secs(60)),
            handlers_on_logical_pool: false,
            idle_drain_grace: Duration::from_millis(250),
            encode_into_send_queue: false,
        }
    }
}

impl HttpConfig {
    /// The shortest timeout configured, if any.
    fn shortest_timeout(&self) -> Option<Duration> {
        [
            self.head_timeout,
            self.keep_alive_timeout,
            self.body_timeout,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// Serves HTTP/1.x with `service`. Pass the result to `Listener::serve` (or wrap it in `Tls`).
pub fn serve<S: Service>(service: S) -> HttpAcceptor<S> {
    serve_with(HttpConfig::default(), service)
}

/// [`serve`] with explicit limits.
pub fn serve_with<S: Service>(cfg: HttpConfig, service: S) -> HttpAcceptor<S> {
    HttpAcceptor {
        service: Arc::new(service),
        cfg: Arc::new(cfg),
        observer: None,
    }
}

/// The `akio` acceptor created by [`serve`].
pub struct HttpAcceptor<S> {
    service: Arc<S>,
    cfg: Arc<HttpConfig>,
    observer: Option<Arc<dyn ResponseObserver>>,
}

impl<S> HttpAcceptor<S> {
    /// Sets the listener's response observer (ADR-158, akit A29): told of the response of each
    /// request that asks for it with [`Context::set_observed`](crate::Context::set_observed),
    /// over HTTP/1.1 and HTTP/2, on the thread that sends it. See [`ResponseObserver`].
    #[must_use]
    pub fn observer(mut self, observer: Arc<dyn ResponseObserver>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl<S> std::fmt::Debug for HttpAcceptor<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAcceptor").finish_non_exhaustive()
    }
}

impl<S: Service> Acceptor for HttpAcceptor<S> {
    type Handler = Session<S>;

    fn on_open(&self, c: &Conn<Session<S>>) -> Session<S> {
        // The first head is timed from the connection's start (a peer that connects and sends
        // nothing, or stalls in the TLS handshake, is covered too).
        let watch = self.cfg.shortest_timeout().map(|t| {
            let w = Watch::register(c, t);
            w.arm(self.cfg.head_timeout);
            w
        });
        Session {
            service: self.service.clone(),
            cfg: self.cfg.clone(),
            watch,
            armed: Phase::Head,
            buf: Vec::new(),
            state: State::Head,
            ws: None,
            raw: None,
            h2: None,
            started: false,
            head: Resume::default(),
            early_probe: true,
            early_len: 0,
            consumed: 0,
            span: crate::trace::connection_span(akio_mux::proxy::client_addr(c), "1.1"),
            peer_chain: None,
            peer_known: false,
            draining: false,
            observer: self.observer.as_ref().map(crate::observer::per_conn),
        }
    }

    fn on_shutdown(&self, c: &Conn<Session<S>>) {
        // Run on the handler (it knows whether this is HTTP/1 or HTTP/2).
        let ok = c.run_on_loop(|h: &mut Session<S>, c| h.shutdown(c));
        if ok.is_err() {
            h1_shutdown(c);
        }
    }
}

enum Kind {
    Length(usize),
    Chunked(Box<ChunkDecoder>),
}

enum State {
    Head,
    /// A buffered body being collected before dispatch.
    Body {
        req: Box<Request>,
        kind: Kind,
        body: Vec<u8>,
        keep_alive: bool,
    },
    /// A streamed body: the service already runs and receives chunks through its sink.
    Stream {
        ctx: Box<Context>,
        kind: Kind,
        keep_alive: bool,
        scratch: Vec<u8>,
        /// The key of the connection's peer-gone callback that closes it should the client stop
        /// sending mid-body; 0 once it ran or when none was set (a key has its top bit set, so it
        /// is never 0). A plain `u64` keeps an idle `Session` within its size (`size_tests`).
        gone: u64,
    },
    /// No more requests are read (`Connection: close`, or a protocol error).
    Closed,
}

/// Which deadline is armed on a connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase {
    /// None (or one that must be re-armed at the next read).
    Off,
    /// A request head is arriving (measured from its first byte).
    Head,
    /// Waiting for the next request.
    Idle,
    /// A request body is arriving (re-armed on progress).
    Body,
}

/// The per-connection handler: parses requests and dispatches them to the [`Service`].
pub struct Session<S> {
    service: Arc<S>,
    /// Shared by every connection of the acceptor.
    cfg: Arc<HttpConfig>,
    /// The connection's deadline, when any timeout is configured.
    watch: Option<Arc<Watch<Session<S>>>>,
    /// What `watch` is armed for.
    armed: Phase,
    /// Bytes of an incomplete head, carried over to the next `on_data`.
    buf: Vec<u8>,
    state: State,
    /// Set once a request was upgraded to WebSocket; the connection then speaks only that.
    ws: Option<Box<WsSession>>,
    /// Set once a request handed the connection over as raw bytes.
    raw: Option<(crate::raw::RawConn, Box<dyn crate::raw::RawHandler>)>,
    /// Set once the connection speaks HTTP/2.
    h2: Option<Box<H2Session<S>>>,
    /// Some bytes have been seen (the HTTP/2 preface is only looked for at the very start).
    started: bool,
    /// Progress on the head being received (so a head arriving in pieces is scanned once).
    head: Resume,
    /// TLS early data may still be arriving: ask the transport how much there is.
    early_probe: bool,
    /// The first this many bytes of the connection came as TLS early data (0-RTT).
    early_len: u64,
    /// Bytes consumed so far, while within the early data.
    consumed: u64,
    /// The connection span (`crate::trace`), ended on close.
    span: akio_log::span::Span,
    /// The client's verified certificate chain, for its requests (see [`PeerCerts`]; kept as
    /// two fields here so the flag packs with the session's other flags, `size_tests`).
    peer_chain: Option<Arc<[Vec<u8>]>>,
    /// Whether `peer_chain` is known: the handshake is done.
    peer_known: bool,
    /// The listener is being drained ([`HttpConfig::idle_drain_grace`]): every request read
    /// from now on is answered with `Connection: close`.
    draining: bool,
    /// The connection's handle on the listener's response observer (ADR-158), if it has one.
    observer: Option<Arc<dyn ResponseObserver>>,
}

/// A connection's verified client certificate chain ([`Request::peer_certificates`]), asked of
/// its TLS transport until the handshake is done, then kept: each request clones an `Arc`.
#[derive(Debug, Default)]
pub(crate) struct PeerCerts {
    known: bool,
    chain: Option<Arc<[Vec<u8>]>>,
}

impl PeerCerts {
    /// The chain the client of `c` sent and the handshake verified, if any.
    pub(crate) fn get(&mut self, c: &akio_core::ConnInner) -> Option<Arc<[Vec<u8>]>> {
        peer_chain(&mut self.known, &mut self.chain, c)
    }

    /// Asks `c`'s transport for the chain until the handshake is done (a client connection:
    /// the server's chain); then nothing.
    pub(crate) fn learn(&mut self, c: &akio_core::ConnInner) {
        if !self.known {
            peer_chain(&mut self.known, &mut self.chain, c);
        }
    }

    /// The chain learned so far.
    pub(crate) fn chain(&self) -> Option<Arc<[Vec<u8>]>> {
        self.chain.clone()
    }
}

/// [`PeerCerts::get`] on its two parts, `known` and `chain`.
fn peer_chain(
    known: &mut bool,
    chain: &mut Option<Arc<[Vec<u8>]>>,
    c: &akio_core::ConnInner,
) -> Option<Arc<[Vec<u8>]>> {
    if !*known {
        match akio::tls::peer_chain(c) {
            // TLS 1.3 early data comes before the client's certificate.
            akio::tls::PeerChain::Handshaking => return None,
            akio::tls::PeerChain::Chain(ch) => *chain = Some(ch),
            _ => {}
        }
        *known = true;
    }
    chain.clone()
}

impl<S> std::fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// HTTP/1 shutdown: the close goes into the response order, so it happens after every response
/// still being prepared (possibly on the pool) has been written, and right away when idle.
fn h1_shutdown<S: Service>(c: &Conn<Session<S>>) {
    match c.reserve_response() {
        Ok(slot) => slot.fill_close(Vec::new()),
        Err(_) => c.close_after_send(),
    }
}

impl<S: Service> Handler for Session<S> {
    fn on_data(&mut self, c: &Conn<Self>, data: &[u8]) {
        self.read(c, data);
        if self.watch.is_some() {
            self.rearm();
        }
    }

    // A connection taken over as raw bytes hands the end of stream to its handler (a tunnel
    // passes it on); otherwise the connection closes once its responses are written, as before.
    fn on_eof(&mut self, c: &Conn<Self>) {
        match &mut self.raw {
            Some((rc, h)) => h.on_eof(rc),
            None => c.inner().close_after_responses(),
        }
    }

    fn on_close(&mut self, _c: &Conn<Self>, err: Option<Error>) {
        if let Some(w) = &self.watch {
            w.release();
        }
        // A streamed request body cut short: its context, and with it the body's sink, goes now
        // (ADR-108), as HTTP/2 drops a closed connection's streams. The session itself may live
        // on while a detached response holds the connection.
        if matches!(self.state, State::Stream { .. }) {
            let st = std::mem::replace(&mut self.state, State::Closed);
            if let State::Stream { ctx, .. } = st {
                ctx.end_reads();
                drop(ctx);
            }
        }
        if self.span.is_recording() {
            if let Some(e) = &err {
                self.span.record("error.type", e.to_string());
            }
            drop(std::mem::take(&mut self.span));
        }
        if let Some(h2) = &self.h2 {
            h2.on_close();
        }
        if let Some(ws) = &mut self.ws {
            ws.on_transport_closed();
        }
        if let Some((_, h)) = &mut self.raw {
            h.on_close();
        }
    }
}

impl<S> Drop for Session<S> {
    fn drop(&mut self) {
        if let Some(w) = &self.watch {
            w.release();
        }
    }
}

impl<S: Service> OnDeadline for Session<S> {
    fn on_deadline(&mut self, c: &Conn<Self>) {
        let Some(w) = &self.watch else { return };
        if !w.fired() {
            return; // re-armed since it fired
        }
        self.armed = Phase::Off;
        if let Some(h2) = &self.h2 {
            if let Some(p) = h2.on_deadline() {
                self.arm_h2(p, true);
            }
            return;
        }
        if self.ws.is_some() || self.raw.is_some() {
            return;
        }
        match &self.state {
            State::Closed => {}
            // Waiting for the next request: close once the pending responses are out.
            State::Head if self.buf.is_empty() => {
                self.state = State::Closed;
                h1_shutdown(c);
            }
            State::Head | State::Body { .. } => {
                self.buf = Vec::new();
                self.fail(c, 408);
            }
            // The service already runs and owns the response: the request cannot be answered.
            // Unless the handler holds the body's reads (its consumer is behind), or let them go
            // less than the timeout ago: the client is not the slow one (ADR-231).
            State::Stream { ctx, .. } => {
                match self.cfg.body_timeout.and_then(|t| ctx.body_timeout_left(t)) {
                    Some(left) => {
                        self.armed = Phase::Body;
                        w.arm(Some(left));
                    }
                    None => {
                        self.state = State::Closed;
                        c.close();
                    }
                }
            }
        }
    }
}

impl<S: Service> Session<S> {
    /// Arms the deadline that fits the connection's state after a read.
    fn rearm(&mut self) {
        if let Some(h2) = &self.h2 {
            let p = h2.phase();
            return self.arm_h2(p, false);
        }
        let (phase, t) = if self.ws.is_some() || self.raw.is_some() {
            (Phase::Off, None)
        } else {
            match self.state {
                State::Closed => (Phase::Off, None),
                State::Head if self.buf.is_empty() => (Phase::Idle, self.cfg.keep_alive_timeout),
                State::Head => (Phase::Head, self.cfg.head_timeout),
                State::Body { .. } | State::Stream { .. } => (Phase::Body, self.cfg.body_timeout),
            }
        };
        // A head is timed from its first byte and idleness from the end of the last request:
        // only progress on a body re-arms an armed deadline.
        if phase == self.armed && phase != Phase::Body {
            return;
        }
        self.armed = phase;
        if let Some(w) = &self.watch {
            w.arm(t);
        }
    }

    /// HTTP/2: the preface deadline runs from the connection start; the others restart with
    /// every read.
    fn arm_h2(&mut self, phase: Phase, force: bool) {
        if phase == Phase::Head && self.armed == Phase::Head && !force {
            return;
        }
        let t = match phase {
            Phase::Off => None,
            Phase::Head => self.cfg.head_timeout,
            Phase::Idle => self.cfg.keep_alive_timeout,
            Phase::Body => self.cfg.body_timeout,
        };
        self.armed = phase;
        if let Some(w) = &self.watch {
            w.arm(t);
        }
    }

    fn read(&mut self, c: &Conn<Self>, data: &[u8]) {
        // Cold paths out of line (M13-T16): the request path's code stays in fewer cache lines.
        if self.early_probe {
            self.probe_early(c);
        }
        if self.h2.is_some() || self.ws.is_some() || self.raw.is_some() {
            return self.read_taken_over(data);
        }
        if !self.started && self.start(c, data) {
            return;
        }
        if matches!(self.state, State::Closed) {
            return;
        }
        // The responses to this read's requests read the clock once for their `Date`.
        let _date = crate::message::DatePin::new();
        // Common case: nothing carried over, so parse straight from the borrowed read buffer.
        let mut owned = std::mem::take(&mut self.buf);
        if owned.is_empty() {
            let used = self.process(c, data);
            self.count_early(used);
            if !matches!(self.state, State::Closed) && used < data.len() {
                self.buf = data[used..].to_vec();
            }
        } else {
            owned.extend_from_slice(data);
            let used = self.process(c, &owned);
            self.count_early(used);
            if !matches!(self.state, State::Closed) && used < owned.len() {
                // Keep the allocation: an incomplete head grows in place.
                owned.drain(..used);
                self.buf = owned;
            }
        }
    }

    /// Whether this connection's bytes arrive as TLS early data, read from its TLS state until
    /// the handshake ends (once on plain TCP).
    #[cold]
    #[inline(never)]
    fn probe_early(&mut self, c: &Conn<Self>) {
        // TLS early data comes first and ends with the handshake; plain TCP has none.
        match akio::tls::tls_info(c) {
            Some(i) => {
                self.early_len = i.early_data_len;
                self.early_probe = i.handshaking;
            }
            None => self.early_probe = false,
        }
    }

    /// A read on a connection HTTP/2, a WebSocket or a raw handler took over.
    #[inline(never)]
    fn read_taken_over(&mut self, data: &[u8]) {
        if let Some(h2) = &self.h2 {
            return h2.on_data(data);
        }
        if let Some(ws) = &mut self.ws {
            return ws.on_data(data);
        }
        if let Some((rc, h)) = &mut self.raw {
            h.on_data(rc, data);
        }
    }

    /// The connection's first bytes: HTTP/2 with prior knowledge, HTTP/1, or neither. Returns
    /// whether the read is done with (HTTP/2 took over, or the connection closes).
    #[cold]
    #[inline(never)]
    fn start(&mut self, c: &Conn<Self>, data: &[u8]) -> bool {
        if !self.cfg.http1 && self.cfg.h2.is_none() {
            // Neither protocol is served.
            c.close();
            self.state = State::Closed;
            self.started = true;
            return true;
        }
        // HTTP/2 with prior knowledge starts with a fixed 24-byte preface.
        if let Some(cfg) = self.cfg.h2.clone() {
            let mut seen = std::mem::take(&mut self.buf);
            seen.extend_from_slice(data);
            let n = seen.len().min(PREFACE.len());
            if PREFACE[..n] == seen[..n] {
                if seen.len() >= PREFACE.len() {
                    self.started = true;
                    self.span.record("network.protocol.version", "2");
                    self.h2 = Some(Box::new(H2Session::new(
                        c.inner().clone(),
                        cfg,
                        self.service.clone(),
                        akio_mux::proxy::client_addr(c),
                        &seen,
                        None,
                        self.early_len > 0,
                        self.observer.clone(),
                    )));
                    self.h2_drain();
                } else {
                    self.buf = seen; // wait for the rest of the preface
                }
                return true;
            }
            // Neither the HTTP/2 preface nor the start of an HTTP/1 request line after a whole
            // preface's worth of bytes: a client that meant HTTP/2 and got it wrong. Say so in
            // HTTP/2 terms (GOAWAY PROTOCOL_ERROR) and hang up. So is any client of a server
            // of HTTP/2 alone (`http1: false`) as soon as its bytes leave the preface.
            if !self.cfg.http1 || (seen.len() >= PREFACE.len() && !starts_with_http1_method(&seen))
            {
                let goaway = [
                    0, 0, 8, 7, 0, 0, 0, 0, 0, // GOAWAY on stream 0, 8 bytes
                    0, 0, 0, 0, 0, 0, 0, 1, // last stream 0, PROTOCOL_ERROR
                ];
                let _ = c.send(&goaway);
                c.close_after_send();
                self.state = State::Closed;
                self.started = true;
                return true;
            }
            self.buf = seen[..seen.len() - data.len()].to_vec();
        }
        self.started = true;
        false
    }

    /// Counts consumed bytes while they may be early data.
    fn count_early(&mut self, used: usize) {
        if self.early_probe || self.consumed < self.early_len {
            self.consumed += used as u64;
        }
    }

    /// Whether a request head starting `pos` bytes into what `process` got arrived as TLS
    /// early data.
    fn early_at(&self, pos: usize) -> bool {
        self.consumed + (pos as u64) < self.early_len
    }

    fn shutdown(&mut self, c: &Conn<Self>) {
        if let Some(h2) = &self.h2 {
            return h2.shutdown();
        }
        let grace = self.cfg.idle_drain_grace;
        if grace.is_zero() || self.ws.is_some() || self.raw.is_some() {
            return h1_shutdown(c);
        }
        if std::mem::replace(&mut self.draining, true) {
            return;
        }
        match &mut self.state {
            // No more requests are read: close after the responses still being prepared.
            State::Closed => h1_shutdown(c),
            // Idle: a request may be on its way; wait for it up to the grace (akit A54).
            State::Head if self.buf.is_empty() => {
                let conn = c.clone();
                crate::timer::after(grace, move || {
                    let _ = conn.run_on_loop(|h: &mut Session<S>, c| h.drain_grace_over(c));
                });
            }
            // A head partly received: busy, answered with `Connection: close` once it is in.
            State::Head => {}
            // A body arriving: its request is answered with `Connection: close`.
            State::Body { keep_alive, .. } => *keep_alive = false,
            // The service runs already and its response has its slot: answered with
            // `Connection: close` while it was not sent yet, and the connection closes after it.
            State::Stream {
                ctx, keep_alive, ..
            } => {
                *keep_alive = false;
                ctx.set_close();
                h1_shutdown(c);
            }
        }
    }

    /// A connection that turned HTTP/2 while drained is sent `GOAWAY` at once.
    fn h2_drain(&self) {
        if let (true, Some(h2)) = (self.draining, &self.h2) {
            h2.shutdown();
        }
    }

    /// The grace of a drained idle connection ended: closed now (after any response still
    /// being prepared) unless a request began meanwhile, which closes it after its response.
    fn drain_grace_over(&mut self, c: &Conn<Self>) {
        if self.h2.is_some() {
            return; // became HTTP/2 meanwhile, and was sent GOAWAY then
        }
        if self.ws.is_some() || self.raw.is_some() {
            return h1_shutdown(c);
        }
        if matches!(self.state, State::Head) && self.buf.is_empty() {
            self.state = State::Closed;
            h1_shutdown(c);
        }
    }

    /// Consumes as many whole requests as `src` holds. Returns the bytes used.
    fn process(&mut self, c: &Conn<Self>, src: &[u8]) -> usize {
        let mut pos = 0;
        loop {
            // After an upgrade whatever follows the handshake request is WebSocket data.
            if self.ws.is_some() || self.raw.is_some() {
                return self.process_taken_over(src, pos);
            }
            // An HTTP/1.1 -> h2c upgrade in this same read took the connection over: the
            // remaining bytes are HTTP/2's, never another HTTP/1 request.
            if let Some(h2) = &self.h2 {
                h2.on_data(&src[pos..]);
                return src.len();
            }
            let step = match &mut self.state {
                State::Closed => return src.len(),
                State::Head => {
                    if pos == src.len() {
                        return pos;
                    }
                    match parse_head(&src[pos..], &mut self.head) {
                        Ok(None) => {
                            if src.len() - pos > self.cfg.max_header_bytes {
                                self.fail(c, 431);
                                return src.len();
                            }
                            return pos;
                        }
                        Ok(Some((head, n))) => {
                            if n > self.cfg.max_header_bytes {
                                self.fail(c, 431);
                                return src.len();
                            }
                            let early = self.early_at(pos);
                            pos += n;
                            // The next head and the next idle period are timed afresh.
                            self.armed = Phase::Off;
                            self.on_head(c, head, early);
                            continue;
                        }
                        Err(e) => {
                            self.fail(c, parse_status(e));
                            return src.len();
                        }
                    }
                }
                State::Body { .. } => self.process_body(c, src, pos),
                State::Stream { .. } => self.process_stream(c, src, pos),
            };
            match step {
                Continue(p) => pos = p,
                Break(n) => return n,
            }
        }
    }

    /// What follows, in the same read, a request that handed the connection over to a
    /// WebSocket or a raw handler.
    #[cold]
    #[inline(never)]
    fn process_taken_over(&mut self, src: &[u8], pos: usize) -> usize {
        if let Some(ws) = &mut self.ws {
            ws.on_data(&src[pos..]);
        } else if let Some((rc, h)) = &mut self.raw {
            if pos < src.len() {
                h.on_data(rc, &src[pos..]);
            }
        }
        src.len()
    }

    /// A buffered request body's bytes, from `pos` in `src`: `Continue` with the position after
    /// the body once it is in and dispatched, `Break` with the bytes used otherwise.
    #[inline(never)]
    fn process_body(
        &mut self,
        c: &Conn<Self>,
        src: &[u8],
        mut pos: usize,
    ) -> ControlFlow<usize, usize> {
        let State::Body { kind, body, .. } = &mut self.state else {
            return Break(pos);
        };
        let rest = &src[pos..];
        let done = match kind {
            Kind::Length(left) => {
                let n = rest.len().min(*left);
                body.extend_from_slice(&rest[..n]);
                *left -= n;
                pos += n;
                *left == 0
            }
            Kind::Chunked(dec) => match dec.feed(rest, body, self.cfg.max_body_bytes) {
                Ok(n) => {
                    pos += n;
                    dec.is_done()
                }
                Err(e) => {
                    let status = if e == ChunkError::TooLarge { 413 } else { 400 };
                    self.fail(c, status);
                    return Break(src.len());
                }
            },
        };
        if !done {
            return Break(pos); // need more bytes
        }
        let State::Body {
            mut req,
            kind,
            body,
            keep_alive,
        } = std::mem::replace(&mut self.state, State::Head)
        else {
            unreachable!()
        };
        if let Kind::Chunked(dec) = kind {
            req.trailers = dec.trailers();
        }
        req.body = body;
        let upgrade = req.headers.get("upgrade").is_some();
        self.dispatch(c, req, keep_alive, upgrade);
        Continue(pos)
    }

    /// A streamed request body's bytes, from `pos` in `src`, delivered to its handler; see
    /// [`process_body`](Self::process_body) for what it returns.
    #[cold]
    #[inline(never)]
    fn process_stream(
        &mut self,
        c: &Conn<Self>,
        src: &[u8],
        mut pos: usize,
    ) -> ControlFlow<usize, usize> {
        let State::Stream {
            ctx, kind, scratch, ..
        } = &mut self.state
        else {
            return Break(pos);
        };
        let rest = &src[pos..];
        let done = match kind {
            Kind::Length(left) => {
                let n = rest.len().min(*left);
                if n > 0 {
                    ctx.deliver(BodyEvent::Chunk(&rest[..n]));
                }
                *left -= n;
                pos += n;
                *left == 0
            }
            Kind::Chunked(dec) => {
                scratch.clear();
                match dec.feed(rest, scratch, usize::MAX) {
                    Ok(n) => {
                        pos += n;
                        if !scratch.is_empty() {
                            ctx.deliver(BodyEvent::Chunk(scratch));
                        }
                        dec.is_done()
                    }
                    Err(ChunkError::TooLarge) => {
                        if !scratch.is_empty() {
                            ctx.deliver(BodyEvent::Chunk(scratch));
                        }
                        ctx.deliver(BodyEvent::TooLarge);
                        let State::Stream { ctx, gone, .. } =
                            std::mem::replace(&mut self.state, State::Closed)
                        else {
                            unreachable!()
                        };
                        stop_body(c, ctx, gone);
                        return Break(src.len());
                    }
                    Err(ChunkError::Bad) => {
                        // Framing error mid-stream: the request cannot be answered
                        // normally any more.
                        self.state = State::Closed;
                        c.close();
                        return Break(src.len());
                    }
                }
            }
        };
        if ctx.body_stopped() || ctx.closes() {
            // Refused (`Context::limit_body`), or answered with `Connection: close`:
            // the rest of the body is not read (akit A24, A49).
            let State::Stream { ctx, gone, .. } = std::mem::replace(&mut self.state, State::Closed)
            else {
                unreachable!()
            };
            stop_body(c, ctx, gone);
            return Break(src.len());
        }
        if !done {
            return Break(pos);
        }
        let State::Stream {
            mut ctx,
            kind,
            keep_alive,
            gone,
            ..
        } = std::mem::replace(&mut self.state, State::Head)
        else {
            unreachable!()
        };
        if gone != 0 {
            c.inner().forget_peer_gone(gone);
        }
        let trailers = match kind {
            Kind::Chunked(dec) => dec.trailers(),
            Kind::Length(_) => Headers::new(),
        };
        // The body is in: the next request's reads are not the handler's to hold.
        ctx.end_reads();
        ctx.deliver(BodyEvent::End(&trailers));
        if !ctx.responded() && !ctx.is_detached() {
            no_response(&mut ctx);
        }
        if !keep_alive {
            self.state = State::Closed;
        }
        Continue(pos)
    }

    /// Validates a head, decides how the body is framed, and either dispatches or waits for it.
    fn on_head(&mut self, c: &Conn<Self>, mut req: Head, early: bool) {
        let f = match framing(&mut req, early, self.draining, self.cfg.max_chunks) {
            Ok(f) => f,
            Err(status) => return self.fail(c, status),
        };
        // The parser filled the request in where it stays (ADR-242); the rest is the server's.
        req.peer = akio_mux::proxy::client_addr(c);
        req.local = c.local_addr();
        req.peer_certificates = peer_chain(&mut self.peer_known, &mut self.peer_chain, c.inner());
        let Some(kind) = f.kind else {
            return self.dispatch(c, req, f.keep_alive, f.upgrade);
        };
        self.on_body_head(c, req, kind, f.declared, f.keep_alive, f.expect_continue);
    }

    /// A head with a body: waits for a buffered body, or runs a streamed body's service now.
    #[inline(never)]
    fn on_body_head(
        &mut self,
        c: &Conn<Self>,
        mut req: Head,
        kind: Kind,
        declared: usize,
        keep_alive: bool,
        expect_continue: bool,
    ) {
        let stream =
            self.service.streams_bodies() && self.service.body_mode(&req) == BodyMode::Stream;
        if !stream && declared > self.cfg.max_body_bytes {
            return self.fail(c, 413);
        }
        // `100 Continue` takes a response position of its own (A332), so that it follows the
        // responses of earlier pipelined requests and precedes this one's.
        let continue_slot = if expect_continue {
            match c.reserve_response() {
                Ok(s) => Some(s),
                Err(_) => {
                    self.state = State::Closed;
                    return;
                }
            }
        } else {
            None
        };
        if !stream {
            if let Some(s) = continue_slot {
                s.fill(CONTINUE.to_vec());
            }
            // The body grows in the buffer the thread's spare request kept (ADR-242).
            let body = std::mem::take(&mut req.body);
            self.state = State::Body {
                req,
                kind,
                body,
                keep_alive,
            };
            return;
        }
        self.start_stream(c, req, kind, keep_alive, continue_slot);
    }

    /// Streamed: runs the service now, and feeds it the body as it arrives.
    #[cold]
    #[inline(never)]
    fn start_stream(
        &mut self,
        c: &Conn<Self>,
        req: Head,
        kind: Kind,
        keep_alive: bool,
        continue_slot: Option<akio_core::ResponseSlot>,
    ) {
        let Ok(slot) = c.reserve_response() else {
            self.state = State::Closed;
            return;
        };
        // The peer-gone key below, apart from the responses' numbers (`Context::on_gone`'s).
        let key = slot.seq() | 1 << 63;
        let mut ctx = Box::new(Context::new(req, slot, keep_alive, false));
        ctx.set_observer(self.observer.as_ref());
        ctx.set_streamed();
        let g = crate::trace::begin(&mut ctx);
        self.service.call(&mut ctx);
        drop(g);
        // The handler has seen the head: `100 Continue` only if it still wants the body. One
        // that answered (a redirect, say: a response sent, `status`), refused the body or closes
        // the connection asks for nothing (RFC 9110 §10.1.1): what the client sends anyway is
        // read and dropped, or the connection closes. One that took its responder to answer
        // later (`detach`, `suspend`: a proxy streaming the body upstream) still reads the
        // body, so it gets the `100` (akit's conformance `h1_expect_100_continue`).
        if let Some(s) = continue_slot {
            let wants = !(ctx.status().is_some() || ctx.body_stopped() || ctx.closes());
            s.fill(if wants { CONTINUE.to_vec() } else { Vec::new() });
        }
        if ctx.body_stopped() || ctx.closes() {
            // Refused before its body (a declared length past `Context::limit_body`), or
            // answered with `Connection: close`: the body is not read (akit A24, A49).
            self.state = State::Closed;
            return stop_body(c, ctx, 0);
        }
        // A client that stops sending (EOF) mid-body cannot complete the request, and the
        // response it waits for may never come (a detached handler waiting on the body): close
        // the connection, which drops the context and its sink (ADR-108).
        let weak = Arc::downgrade(c.inner());
        let gone = if c.inner().on_peer_gone(
            key,
            Box::new(move || {
                if let Some(i) = weak.upgrade() {
                    i.close();
                }
            }),
        ) {
            key
        } else {
            0
        };
        self.state = State::Stream {
            ctx,
            kind,
            keep_alive,
            scratch: Vec::new(),
            gone,
        };
    }

    /// `upgrade`: the request has an `Upgrade` field (only such a request may switch to `h2c`;
    /// most have none, which spares them the look for one).
    fn dispatch(&mut self, c: &Conn<Self>, mut req: Head, keep_alive: bool, upgrade: bool) {
        if upgrade && self.cfg.h2.is_some() && req.body.is_empty() {
            match self.upgrade_h2c(c, req) {
                Ok(()) => return,
                Err(r) => req = r,
            }
        }
        if self.cfg.handlers_on_logical_pool && !may_take_over(&req, upgrade) {
            return self.dispatch_pooled(c, req, keep_alive);
        }
        // A handler run here usually answers before it returns: its position is an inline one,
        // sent straight away without the ordered queue's lock (ADR-215).
        let Ok((slot, inline)) = c.reserve_inline_response() else {
            self.state = State::Closed;
            return;
        };
        let mut ctx = Context::new(req, slot, keep_alive, self.cfg.encode_into_send_queue);
        ctx.set_observer(self.observer.as_ref());
        let g = crate::trace::begin(&mut ctx);
        self.service.call(&mut ctx);
        drop(g);
        if !ctx.responded() && !ctx.is_detached() {
            no_response(&mut ctx);
        }
        drop(inline);
        ctx.recycle_request();
        if ctx.takes_over() {
            return self.take_over(c, &mut ctx);
        }
        // A response that said `Connection: close` ends the connection's requests (akit A24):
        // the ones pipelined behind it are not served.
        if !keep_alive || ctx.ends_connection() {
            self.state = State::Closed;
        }
    }

    /// An `Upgrade: h2c` request (RFC 7540 §3.2): HTTP/2 takes the connection over, or the
    /// request is given back to be served over HTTP/1.
    #[cold]
    #[inline(never)]
    fn upgrade_h2c(&mut self, c: &Conn<Self>, req: Head) -> Result<(), Head> {
        let Some(settings) = h2c_settings(&req) else {
            return Err(req);
        };
        if c.inner().pending_responses().0 > 0 {
            // An earlier pipelined response has not gone yet: its ordered position must come
            // before the 101, so leave this request to HTTP/1 and its own ordered response.
            return Err(req);
        }
        // HTTP/2 takes the connection over: no HTTP/1 response slot is needed.
        let _ = c.send(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        );
        let cfg = self.cfg.h2.clone().unwrap_or_default();
        self.span.record("network.protocol.version", "2");
        self.h2 = Some(Box::new(H2Session::new(
            c.inner().clone(),
            cfg,
            self.service.clone(),
            akio_mux::proxy::client_addr(c),
            &[],
            Some((*req, settings)),
            self.early_len > 0,
            self.observer.clone(),
        )));
        self.h2_drain();
        self.state = State::Closed;
        Ok(())
    }

    /// `handlers_on_logical_pool`: the handler runs on the pool; its response keeps its place
    /// through an ordinary position, and reading goes on meanwhile. Its context is built here,
    /// so that [`dispatch`](Self::dispatch)'s frame holds one context, not two (M13-T17).
    #[inline(never)]
    fn dispatch_pooled(&mut self, c: &Conn<Self>, req: Head, keep_alive: bool) {
        let Ok(slot) = c.reserve_response() else {
            self.state = State::Closed;
            return;
        };
        let mut ctx = Context::new(req, slot, keep_alive, false);
        ctx.set_observer(self.observer.as_ref());
        let exec = crate::pool::Executor::conn(c.inner().clone());
        crate::pool::call_on_pool(self.service.clone(), ctx, &exec);
        if !keep_alive {
            self.state = State::Closed;
        }
    }

    /// The handler took the connection over: as raw bytes, or as a WebSocket.
    #[cold]
    #[inline(never)]
    fn take_over(&mut self, c: &Conn<Self>, ctx: &mut Context) {
        if let Some(mut h) = ctx.take_raw() {
            let rc = crate::raw::RawConn(c.inner().clone());
            h.on_open(&rc);
            self.raw = Some((rc, h));
            return;
        }
        if let Some(up) = ctx.take_upgrade() {
            let mut ws = WsSession::with_peer_addr(
                c.inner().clone(),
                Some(akio_mux::proxy::client_addr(c)),
                &up.cfg,
                up.pmd,
                up.handler,
            );
            ws.open();
            self.ws = Some(Box::new(ws));
        }
    }

    /// Answers a protocol error and stops reading from the connection.
    #[cold]
    #[inline(never)]
    fn fail(&mut self, c: &Conn<Self>, status: u16) {
        self.state = State::Closed;
        if let Ok(slot) = c.reserve_response() {
            let mut out = Vec::new();
            Response::text(status, crate::message::reason(status)).encode(
                Version::Http11,
                false,
                false,
                &mut out,
            );
            slot.fill_close(out);
        }
    }
}

/// How a request head frames what follows it, and whether the connection stays open: what
/// [`framing`] finds.
struct Framing {
    keep_alive: bool,
    /// The head has an `Upgrade` field.
    upgrade: bool,
    /// The body's framing; `None`: no body.
    kind: Option<Kind>,
    /// The body's declared length (`Content-Length`), 0 without one.
    declared: usize,
    expect_continue: bool,
}

/// Validates a head and decides how its body is framed (RFC 9112 §6), or the status refusing it.
/// Marks a head that arrived as TLS early data (`early`) and takes the host of a target in
/// absolute form. Apart from [`Session`]: nothing here depends on the service, so it is compiled
/// once, not once per service type (M13-T17).
#[inline(never)]
fn framing(
    req: &mut Request,
    early: bool,
    draining: bool,
    max_chunks: usize,
) -> Result<Framing, u16> {
    // A client-supplied field is never the marker: the server sets that itself.
    req.headers.remove("early-data");
    if early {
        // Arrived as TLS early data (maybe a replay): marked as an RFC 8470 intermediary
        // would, so the application can answer 425 Too Early.
        req.headers.append("early-data", "1");
    }
    let h = &req.headers;
    // One pass over the fields for everything framing needs (a lookup per header name
    // cost ~4% of pipelined throughput).
    let (mut hosts, mut host_bad, mut close, mut keep, mut te, mut te_n, mut expect, mut upgrade) =
        (0u32, false, false, false, None, 0, None, false);
    // Content-Length: every value must parse and agree.
    let (mut cl, mut cl_bad) = (None::<usize>, false);
    for (n, v) in h.iter() {
        match n.len() {
            4 if n.eq_ignore_ascii_case("host") => {
                hosts += 1;
                // RFC 9110 §7.2: Host is `uri-host [ ":" port ]`, never userinfo, path,
                // comma-separated list, or embedded whitespace.
                if v.bytes()
                    .any(|b| matches!(b, b'@' | b'/' | b',' | b' ' | b'\t'))
                {
                    host_bad = true;
                }
            }
            6 if n.eq_ignore_ascii_case("expect") => {
                expect = expect.or(Some(v));
            }
            7 if n.eq_ignore_ascii_case("upgrade") => upgrade = true,
            10 if n.eq_ignore_ascii_case("connection") => {
                let (c, k) = connection_tokens(v);
                close |= c;
                keep |= k;
            }
            14 if n.eq_ignore_ascii_case("content-length") => {
                match crate::parse::content_length(v).and_then(|n| usize::try_from(n).ok()) {
                    Some(len) if cl.is_none_or(|l| l == len) => cl = Some(len),
                    _ => cl_bad = true,
                }
            }
            17 if n.eq_ignore_ascii_case("transfer-encoding") => {
                te = te.or(Some(v));
                te_n += 1;
            }
            _ => {}
        }
    }
    // RFC 9112 §3.2: no Host in HTTP/1.1, more than one, or a malformed value is a 400 (an
    // intermediary behind this server could route by either one).
    if (req.version == Version::Http11 && hosts == 0) || hosts > 1 || host_bad {
        return Err(400);
    }
    let keep_alive = !draining
        && match req.version {
            Version::Http11 => !close,
            Version::Http10 => keep,
            Version::Http2 | Version::Http3 => true,
        };
    let mut declared = 0usize;
    let kind = match (te, cl.is_none() && !cl_bad) {
        (Some(_), false) => return Err(400), // request smuggling vector
        (Some(_), true) if req.version != Version::Http11 => return Err(400),
        (Some(te), true) => {
            let last = te.rsplit(',').next().unwrap_or("").trim();
            if !last.eq_ignore_ascii_case("chunked") || te_n > 1 {
                return Err(501);
            }
            Some(Kind::Chunked(Box::new(ChunkDecoder::with_max_chunks(
                max_chunks,
            ))))
        }
        (None, false) => {
            if cl_bad {
                return Err(400);
            }
            declared = cl.unwrap_or(0);
            (declared > 0).then_some(Kind::Length(declared))
        }
        (None, true) => None,
    };
    let expect_continue = req.version == Version::Http11
        && expect.is_some_and(|e| e.eq_ignore_ascii_case("100-continue"));
    // A target in absolute form names the host (`absolute_host`).
    if req.absolute.is_some() {
        absolute_host(req);
    }
    Ok(Framing {
        keep_alive,
        upgrade,
        kind,
        declared,
        expect_continue,
    })
}

/// Whether a `Connection` field value lists `close` and `keep-alive`, in one pass over it.
#[inline(never)]
fn connection_tokens(v: &str) -> (bool, bool) {
    let (mut close, mut keep) = (false, false);
    for x in v.split(',') {
        let x = x.trim();
        close |= x.eq_ignore_ascii_case("close");
        keep |= x.eq_ignore_ascii_case("keep-alive");
    }
    (close, keep)
}

/// The answer to a head that does not parse.
#[cold]
#[inline(never)]
fn parse_status(e: ParseError) -> u16 {
    match e {
        ParseError::Bad => 400,
        ParseError::TooManyHeaders => 431,
        ParseError::Version => 505,
    }
}

/// A handler returned without responding or taking the response to answer later.
#[cold]
#[inline(never)]
fn no_response(ctx: &mut Context) {
    ctx.respond(Response::text(500, "handler did not respond"));
}

/// A target in absolute form names the host (RFC 9112 §3.2.2): an origin server ignores the
/// `Host` field and takes the target's authority, without user information.
#[cold]
#[inline(never)]
fn absolute_host(req: &mut Request) {
    if let Some((host, _)) = req
        .absolute
        .as_deref()
        .and_then(crate::parse::absolute_form)
    {
        req.headers.set("host", host);
    }
}

/// A streamed request body that is not read on: refused ([`Context::limit_body`]), or answered
/// with `Connection: close` (akit A24, A49). Its context (and sink) goes, and the connection
/// stops reading and closes once the responses before now, this request's included, are out.
fn stop_body<S: Service>(c: &Conn<Session<S>>, ctx: Box<Context>, gone: u64) {
    if gone != 0 {
        c.inner().forget_peer_gone(gone);
    }
    // Ending the body's reads releases a hold its handler took: the hold below comes after.
    ctx.end_reads();
    drop(ctx);
    h1_shutdown(c);
    c.inner().hold_reads(true);
}

/// Whether the handler of `req` may take the connection over (`upgrade_raw`,
/// `upgrade_websocket`): such requests run on the I/O thread even with `handlers_on_logical_pool`.
fn may_take_over(req: &Request, upgrade: bool) -> bool {
    req.method == crate::message::Method::Connect || upgrade
}

/// The decoded `HTTP2-Settings` of an `Upgrade: h2c` request, if it is one.
fn h2c_settings(req: &Request) -> Option<Vec<u8>> {
    let h = &req.headers;
    if !h.has_token("upgrade", "h2c") || !h.has_token("connection", "upgrade") {
        return None;
    }
    let mut all = h.get_all("http2-settings");
    let v = all.next()?;
    if all.next().is_some() {
        return None;
    }
    let bytes = akio_crypto::base64::URL_SAFE_NO_PAD
        .decode(v.trim().trim_end_matches('='))
        .ok()?;
    (bytes.len() % 6 == 0).then_some(bytes)
}

fn starts_with_http1_method(b: &[u8]) -> bool {
    // A request line starts with a method token (RFC 9110's tchar) and a space. Any token
    // counts, not only the methods RFC 9110 defines: WebDAV's (PROPFIND, MKCOL, LOCK, ...) and
    // other extension methods are HTTP/1 requests too (ADR-212). The token must end within a
    // preface's worth of bytes.
    let is_tchar = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
    match b.iter().take(PREFACE.len()).position(|&c| c == b' ') {
        Some(sp) => sp > 0 && b[..sp].iter().all(|&c| is_tchar(c)),
        None => false,
    }
}

#[cfg(test)]
mod size_tests {
    /// Every keep-alive connection holds one `Session`; the WebSocket / HTTP/2 / body states are
    /// boxed so an idle HTTP/1 connection does not pay for them (it was 736 bytes).
    #[test]
    fn idle_session_stays_small() {
        let n = size_of::<super::Session<crate::Router>>();
        assert!(n <= 256, "Session is {n} bytes");
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn pipelined_ws_and_raw_takeovers_do_not_overtake_pending_ordered_responses() {
        use std::{
            io::{Read, Write},
            net::TcpStream,
            sync::{Arc, Mutex},
            time::Duration,
        };

        use akio::{Engine, Listener};
        use akio_ws::{Message, WsHandler, WsSender};

        use crate::{
            Context, Response, Router, WsOptions,
            raw::{RawConn, RawHandler},
            serve,
        };

        struct GreetWs;
        impl WsHandler for GreetWs {
            fn on_open(&mut self, ws: &WsSender) {
                let _ = ws.send_text("EARLY-WS-FRAME");
            }
            fn on_message(&mut self, _ws: &WsSender, _msg: Message) {}
        }

        struct GreetRaw;
        impl RawHandler for GreetRaw {
            fn on_open(&mut self, conn: &RawConn) {
                let _ = conn.send(b"EARLY-RAW-BYTES");
            }
            fn on_data(&mut self, _conn: &RawConn, _data: &[u8]) {}
        }

        let held: Arc<Mutex<Option<crate::Detached>>> = Arc::new(Mutex::new(None));
        let held_slow = held.clone();
        let app = Router::new()
            .get("/slow", move |ctx: &mut Context| {
                *held_slow.lock().unwrap() = ctx.detach();
            })
            .get("/ws", |ctx: &mut Context| {
                ctx.upgrade_websocket(GreetWs, &WsOptions::default());
            })
            .route(crate::Method::Connect, "/tunnel", |ctx: &mut Context| {
                ctx.upgrade_raw(GreetRaw);
            });

        let e = Engine::builder()
            .listen(Listener::tcp("127.0.0.1:0".parse().unwrap()).serve(serve(app)))
            .build()
            .unwrap();
        e.start().unwrap();
        let addr = e.local_addrs()[0];

        // 1) Pipelined Upgrade: websocket behind a pending detached response.
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n\
              GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let d = loop {
            let taken = held.lock().unwrap().take();
            if let Some(d) = taken {
                break d;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        };
        // Give the I/O thread time to dispatch the pipelined Upgrade request.
        std::thread::sleep(Duration::from_millis(30));
        d.respond(Response::text(200, "FIRST-RESPONSE"));
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "first ordered response must come first: {text:?}"
        );
        assert!(
            text.contains("FIRST-RESPONSE") && text.contains("HTTP/1.1 409"),
            "pipelined upgrade must be refused in order after first response: {text:?}"
        );
        assert!(
            !text.contains("EARLY-WS-FRAME"),
            "WebSocket frames must never overtake pending HTTP/1 responses: {text:?}"
        );

        // 2) Pipelined CONNECT (upgrade_raw) behind a pending detached response.
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n\
              CONNECT /tunnel HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let d = loop {
            let taken = held.lock().unwrap().take();
            if let Some(d) = taken {
                break d;
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        };
        std::thread::sleep(Duration::from_millis(30));
        d.respond(Response::text(200, "FIRST-RAW-TEST"));
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "first ordered response must come first: {text:?}"
        );
        assert!(
            text.contains("FIRST-RAW-TEST") && text.contains("HTTP/1.1 409"),
            "pipelined CONNECT must be refused in order after first response: {text:?}"
        );
        assert!(
            !text.contains("EARLY-RAW-BYTES"),
            "Raw handler bytes must never overtake pending HTTP/1 responses: {text:?}"
        );

        e.shutdown();
        e.wait();
    }

    #[test]
    #[cfg_attr(miri, ignore = "uses real TCP sockets")]
    fn h1_websocket_inherits_proxy_protocol_client_addr() {
        use std::{
            io::{Read, Write},
            net::{SocketAddr, TcpStream},
            sync::mpsc,
            time::Duration,
        };

        use akio::{Engine, Listener};
        use akio_ws::{Message, WsHandler, WsSender};

        use crate::{Context, Router, WsOptions, serve};

        struct ReportPeer(mpsc::Sender<Option<SocketAddr>>);
        impl WsHandler for ReportPeer {
            fn on_open(&mut self, ws: &WsSender) {
                let _ = self.0.send(ws.peer_addr());
                ws.close(1000, "");
            }
            fn on_message(&mut self, _ws: &WsSender, _msg: Message) {}
        }

        let (tx, rx) = mpsc::channel();
        let app = Router::new().get("/ws", move |ctx: &mut Context| {
            ctx.upgrade_websocket(ReportPeer(tx.clone()), &WsOptions::default());
        });
        let acceptor = akio_mux::proxy::ProxyProtocol::new(serve(app))
            .trusted(|_| true)
            .header_timeout(Some(Duration::from_secs(5)));
        let e = Engine::builder()
            .listen(Listener::tcp("127.0.0.1:0".parse().unwrap()).serve_any(acceptor))
            .build()
            .unwrap();
        e.start().unwrap();
        let addr = e.local_addrs()[0];

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"PROXY TCP4 203.0.113.42 127.0.0.1 54321 80\r\n\
              GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).unwrap_or(0);
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(head.starts_with("HTTP/1.1 101"), "got response: {head:?}");

        let seen = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(seen, Some("203.0.113.42:54321".parse().unwrap()));
        e.shutdown();
        e.wait();
    }

    #[test]
    fn invalid_host_headers_are_rejected() {
        use super::framing;
        use crate::{Method, Request, Version};
        let check = |host: &str| {
            let mut req = Request::new(Method::Get, "/");
            req.version = Version::Http11;
            req.headers.append("Host", host);
            framing(&mut req, false, false, 0).map(|_| ())
        };
        assert_eq!(check("example.com"), Ok(()));
        assert_eq!(check("example.com:8080"), Ok(()));
        assert_eq!(check("[::1]:8080"), Ok(()));
        for bad in [
            "user@example.com",
            "example.com/path",
            "a.example,b.example",
            "a.example b.example",
        ] {
            assert_eq!(check(bad), Err(400), "{bad:?}");
        }
    }
}
