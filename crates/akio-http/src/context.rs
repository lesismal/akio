//! The per-request [`Context`] and the [`Service`] / [`Middleware`] traits.

use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError, atomic::Ordering},
    time::{Duration, Instant},
};

use akio_core::{ConnHandle, Part, ResponseSlot, ResponseStream};

use crate::h2::{H2Responder, H2Stream};
use akio_ws::{WsConfig, WsHandler, deflate::PmdParams};

use crate::coding::StreamEncoder;
use crate::gate::{BodyFilter, Gate, GateHandle};
use crate::message::{Headers, Method, Request, Response, Spare, Version};
use crate::observer::ResponseObserver;
use crate::router::RouteInfo;
use akio_log::span::Span;

/// Application code: handles one request.
///
/// `call` runs on the connection's I/O thread, so it must not block. To do slow work, call
/// [`Context::detach_to_pool`] (or [`Context::detach`] and finish the response later from any
/// thread), or run every request on the logical pool with `handlers_on_logical_pool`
/// ([`HttpConfig`](crate::HttpConfig), [`H2Config`](crate::H2Config)).
pub trait Service: Send + Sync + 'static {
    /// Handles `ctx`. It must either respond, or detach the context and respond later; if it
    /// does neither, the client gets a 500.
    fn call(&self, ctx: &mut Context);

    /// How the request body should be delivered for `req` (whose head is complete and whose body
    /// is not). The default buffers it (within `HttpConfig::max_body_bytes`) before `call`.
    fn body_mode(&self, _req: &Request) -> BodyMode {
        BodyMode::Buffered
    }

    /// Whether [`body_mode`](Self::body_mode) may answer [`BodyMode::Stream`] for some request.
    /// `false` lets the server skip asking for every request with a body (for a router, a
    /// second route lookup). The default, `true`, is always correct.
    fn streams_bodies(&self) -> bool {
        true
    }
}

/// How a request body reaches the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyMode {
    /// Fully received (and size-limited) before `call`; the body is `ctx.body()`.
    Buffered,
    /// `call` runs as soon as the head is parsed; register [`Context::on_body`] to receive the
    /// chunks as they arrive. No size limit applies but the one a middleware sets
    /// ([`Context::limit_body`]): the sink decides what to do with the data.
    Stream,
}

/// Marks a service as taking its request body as a stream; see [`BodyMode::Stream`].
pub struct Streaming<S>(pub S);

impl<S> std::fmt::Debug for Streaming<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<S: Service> Service for Streaming<S> {
    fn call(&self, ctx: &mut Context) {
        self.0.call(ctx);
    }
    fn body_mode(&self, _req: &Request) -> BodyMode {
        BodyMode::Stream
    }
    fn streams_bodies(&self) -> bool {
        true
    }
}

/// A piece of a streamed request body; see [`Context::on_body`].
pub enum BodyEvent<'a> {
    /// More body bytes.
    Chunk(&'a [u8]),
    /// The body is complete; chunked bodies may carry trailer fields.
    End(&'a Headers),
    /// The body grew past the limit [`Context::limit_body`] set (akit A49): delivery ends here,
    /// the sink is dropped after this call and hears nothing more (the chunk that passed the
    /// limit is not delivered). The request is answered `413` when nothing answered it yet,
    /// HTTP/1 closes its connection once the response is out rather than read the rest, and
    /// HTTP/2 and HTTP/3 stop the client's sending on the stream.
    TooLarge,
}

impl<'a> std::fmt::Debug for BodyEvent<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyEvent").finish_non_exhaustive()
    }
}

type Sink = Box<dyn FnMut(&mut Context, BodyEvent<'_>) + Send>;
type Filter = Box<dyn FnOnce(&mut Response, &Request) + Send>;
type EndHook = Box<dyn FnOnce(End) + Send>;
type GoneHook = Box<dyn FnOnce() + Send>;
type HoldHook = Box<dyn FnOnce(HeldHead, &Request) + Send>;

/// How a request ended, for [`Context::on_end`] (ADR-127).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum End {
    /// Its response was handed to the connection in full: a whole response once sent, a
    /// streamed one once [`BodyStream::finish`]ed (its last byte, and on HTTP/1.1 its last
    /// chunk, queued on the connection or stream), an upgrade once its `101` (or `200`) went
    /// out or the connection was taken over ([`Context::upgrade_raw`]).
    Sent,
    /// It ended before that: its client went (as [`Context::on_gone`] hears it: the connection
    /// closed, or on HTTP/2 and HTTP/3 the stream reset or its response stopped), or the server
    /// gave its response up (a [`Detached`] or [`BodyStream`] dropped unfinished, which closes
    /// the connection or resets the stream).
    Gone,
}

/// A request's end hooks ([`Context::on_end`]) and its peer-gone callback
/// ([`Context::on_gone`]), shared by the context and whatever holds its response (a
/// [`Detached`], a [`BodyStream`]); the transport holds it weakly, to run when the client goes.
/// Made only for a request that registers one.
#[derive(Default)]
pub(crate) struct Hooks(Mutex<HookState>);

#[derive(Default)]
struct HookState {
    /// The [`Context::on_gone`] callback: run when the client goes, dropped once the response
    /// is sent.
    gone: Option<GoneHook>,
    /// The [`Context::on_end`] hooks, in registration order, each run once.
    ends: Vec<EndHook>,
    /// How the request ended, once it did: a hook registered later runs at once with it.
    ended: Option<End>,
    /// The transport was asked to tell the client's going.
    watched: bool,
    /// The transport told it: a callback set later runs at once.
    client_went: bool,
}

fn lock_hooks(h: &Hooks) -> std::sync::MutexGuard<'_, HookState> {
    h.0.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Hooks {
    /// The client went (the transport's peer-gone callback): the [`Context::on_gone`] callback
    /// runs, and the request ends [`End::Gone`] unless it already ended.
    fn client_gone(&self) {
        let (gone, ends) = {
            let mut st = lock_hooks(self);
            st.client_went = true;
            let gone = st.gone.take();
            if st.ended.is_some() {
                (gone, Vec::new())
            } else {
                st.ended = Some(End::Gone);
                (gone, std::mem::take(&mut st.ends))
            }
        };
        if let Some(g) = gone {
            g();
        }
        for f in ends {
            f(End::Gone);
        }
    }

    /// The request ended `end`, unless it already ended. Once sent, the [`Context::on_gone`]
    /// callback is dropped unrun; when given up ([`End::Gone`] from a dropped [`Detached`] or
    /// stream) it stays for the transport, which runs it as the connection or stream closes.
    fn end(&self, end: End) {
        let (gone, ends) = {
            let mut st = lock_hooks(self);
            if st.ended.is_some() {
                return;
            }
            st.ended = Some(end);
            let gone = if end == End::Sent {
                st.gone.take()
            } else {
                None
            };
            (gone, std::mem::take(&mut st.ends))
        };
        drop(gone);
        for f in ends {
            f(end);
        }
    }

    /// Adds an end hook; runs it at once when the request already ended.
    fn add_end(&self, f: EndHook) {
        let ended = {
            let mut st = lock_hooks(self);
            if st.ended.is_none() {
                st.ends.push(f);
                return;
            }
            st.ended
        };
        if let Some(e) = ended {
            f(e);
        }
    }

    /// Sets the [`Context::on_gone`] callback, replacing an earlier one; dropped when the
    /// response was already sent, run at once when the client already went.
    fn set_gone(&self, f: GoneHook) {
        let old = {
            let mut st = lock_hooks(self);
            if st.ended == Some(End::Sent) {
                return;
            }
            if st.client_went {
                drop(st);
                return f();
            }
            st.gone.replace(f)
        };
        drop(old);
    }

    /// Asks the transport of `out` to tell the client's going, once.
    fn watch(self: &Arc<Self>, out: &mut Out) {
        if std::mem::replace(&mut lock_hooks(self).watched, true) {
            return;
        }
        let w = Arc::downgrade(self);
        out.on_gone(Box::new(move || {
            if let Some(h) = w.upgrade() {
                h.client_gone();
            }
        }));
    }
}

/// The duty to end a request's hooks, carried with its response (a [`Detached`], a
/// [`BodyStream`]): [`sent`](Self::sent) once the response is out, [`End::Gone`] when dropped
/// before.
#[derive(Default)]
struct EndGuard(Option<Arc<Hooks>>);

impl EndGuard {
    fn sent(&mut self) {
        if let Some(h) = self.0.take() {
            h.end(End::Sent);
        }
    }
}

impl Drop for EndGuard {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.end(End::Gone);
        }
    }
}

impl<F> Service for F
where
    F: Fn(&mut Context) + Send + Sync + 'static,
{
    fn call(&self, ctx: &mut Context) {
        self(ctx);
    }
    fn streams_bodies(&self) -> bool {
        false
    }
}

/// Wraps a [`Service`]: runs before and/or after it, or answers without calling it.
pub trait Middleware: Send + Sync + 'static {
    /// Handles `ctx`, usually by calling `next.call(ctx)`.
    fn handle(&self, ctx: &mut Context, next: &dyn Service);
}

impl<F> Middleware for F
where
    F: Fn(&mut Context, &dyn Service) + Send + Sync + 'static,
{
    fn handle(&self, ctx: &mut Context, next: &dyn Service) {
        self(ctx, next);
    }
}

/// Everything the response path needs, shared by [`Context`] and [`Detached`].
struct Responder {
    slot: ResponseSlot,
    version: Version,
    keep_alive: bool,
    head_only: bool,
    /// [`Context::on_gone`] registered a peer-gone callback under this slot's number (it fits
    /// in the padding: `Out` stays 24 bytes), forgotten once the response is sent.
    gone: bool,
    /// Encode the response straight into the connection's send queue
    /// ([`HttpConfig::encode_into_send_queue`](crate::HttpConfig::encode_into_send_queue)).
    into_queue: bool,
}

/// Where a response goes: an HTTP/1 ordered slot, or an HTTP/2 stream.
enum Out {
    H1(Responder),
    H2(H2Responder),
    Ext(ExtOut),
}

/// A response for a transport outside this crate (HTTP/3): the connection's sink (a thin
/// pointer) and the transport's tag for this request. 16 bytes, so `Out` (and `Context`, boxed
/// per request on HTTP/2) stays as small as with the boxed sink it replaces.
pub(crate) struct ExtOut(pub(crate) crate::transport::SharedSink, pub(crate) u64);

impl ExtOut {
    #[inline]
    fn send(self, resp: Response) {
        self.0.get().send(self.1, resp);
    }

    fn start_stream(self, resp: Response) -> Option<Box<dyn crate::transport::BodySink>> {
        self.0.get().start_stream(self.1, resp)
    }
}

impl Out {
    /// Gives the response up before its head went: closes the HTTP/1 connection, resets the
    /// stream (ADR-128).
    fn cut(self) {
        match self {
            Out::H1(r) => drop(r),
            Out::H2(r) => r.reset(),
            Out::Ext(e) => e.0.get().reset(e.1),
        }
    }

    fn on_gone(&mut self, f: Box<dyn FnOnce() + Send>) {
        match self {
            Out::H1(r) => r.set_gone(f),
            Out::H2(r) => r.on_gone(f),
            Out::Ext(e) => e.0.get().on_gone(e.1, f),
        }
    }

    /// Sends `resp`, its filters applied, then ends the request's hooks [`End::Sent`] (a coded
    /// file's, streamed, once its stream finishes). A response with a held head or body filters
    /// goes through them first (ADR-128).
    /// Returns the status sent, and whether an HTTP/1 response asked to close its connection
    /// (`Connection: close`, akit A24) as it was sent here (not when it goes later, through a
    /// held head or body filters).
    fn send(
        self,
        mut resp: Response,
        fin: &mut Finish,
        req: &mut ReqSrc<'_>,
        end: EndGuard,
    ) -> (u16, bool) {
        if fin.asyncs.is_some() && req.get().method != Method::Connect {
            return (send_async(self, resp, fin, req, end, false).0, false);
        }
        fin.apply(&mut resp, req.get());
        self.deliver(resp, req.get(), end)
    }

    /// Sends `resp`, whose filters ran, then ends the request's hooks; see [`send`](Self::send)
    /// for what it returns.
    fn deliver(self, resp: Response, req: &Request, mut end: EndGuard) -> (u16, bool) {
        let status = resp.status;
        if resp.stream_coding.is_some()
            && resp.file.is_some()
            && status >= 200
            && status != 204
            && status != 304
        {
            // A file body a filter gave a coding (ADR-124): read and encoded on the disk pool.
            coded_file(self, resp, req, end);
            return (status, false);
        }
        let close = match self {
            Out::H1(r) => r.send(resp),
            Out::H2(r) => {
                r.send(resp);
                false
            }
            Out::Ext(r) => {
                r.send(resp);
                false
            }
        };
        end.sent();
        (status, close)
    }
}

/// Sends `resp`, whose body is a file and which a response filter gave a stream coding, as a
/// streamed response (ADR-124): `Content-Length` dropped, chunked on keep-alive HTTP/1.1, the
/// file read in pieces on the disk pool and each piece encoded there and written under the
/// connection's backpressure ([`FilePump`]). A HEAD answer sends the head alone.
fn coded_file(out: Out, mut resp: Response, req: &Request, end: EndGuard) {
    let Some(file) = resp.file.take() else { return };
    resp.streaming = true;
    resp.headers.remove("Content-Length");
    let Some(stream) = open_stream(out, resp, req, end) else {
        return;
    };
    if req.method == Method::Head || file.len == 0 {
        stream.finish();
        return;
    }
    FilePump {
        stream,
        file: file.file,
        offset: file.offset,
        left: file.len,
    }
    .submit();
}

/// A file body being read, encoded and written on the disk pool (ADR-124).
struct FilePump {
    stream: BodyStream,
    file: Arc<std::fs::File>,
    offset: u64,
    left: u64,
}

/// What [`FilePump`] reads at a time: each piece is encoded and flushed as one write.
const PUMP_PIECE: usize = 64 << 10;
/// Bytes queued on the connection past which [`FilePump`] waits for it to drain.
const PUMP_HIGH: usize = 256 << 10;

impl FilePump {
    /// Runs the pump on the disk pool. Its head is out already, so this is the next step of a
    /// response under way: resumed work, which a full pool does not refuse (`Pool::resume`);
    /// one pump has one run queued or running at a time.
    fn submit(self) {
        // Refused only by a pool shut down: the pump dropped with the job, its stream
        // unfinished, closes the connection.
        let _ = crate::files::disk_pool().resume(Box::new(move || self.run()));
    }

    /// Reads, encodes and writes pieces until the file is sent (the stream finished), the
    /// connection falls behind (resumed when it drains) or a read or write fails (the stream
    /// dropped, which closes the connection: the body is cut).
    fn run(mut self) {
        let mut buf = vec![0u8; PUMP_PIECE.min(usize::try_from(self.left).unwrap_or(PUMP_PIECE))];
        while self.left > 0 {
            let n = buf
                .len()
                .min(usize::try_from(self.left).unwrap_or(usize::MAX));
            let Some(piece) = buf.get_mut(..n) else {
                return;
            };
            if std::os::unix::fs::FileExt::read_exact_at(&*self.file, piece, self.offset).is_err()
                || self.stream.write(piece).is_err()
            {
                return; // the file shrank, or the client went
            }
            self.offset = self.offset.saturating_add(n as u64);
            self.left -= n as u64;
            if self.left > 0 && self.stream.queued_bytes() > PUMP_HIGH {
                return self.wait();
            }
        }
        self.stream.finish();
    }

    /// Resumes on the disk pool once the connection drained (or is gone).
    fn wait(self) {
        let cell: Arc<Mutex<Option<FilePump>>> = Arc::new(Mutex::new(None));
        let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (c, f) = (cell.clone(), fired.clone());
        // `on_drain` may run at once, here: the pump is put in its cell after, and the flag
        // tells whether that happened.
        self.stream.on_drain(move || {
            f.store(true, Ordering::SeqCst);
            let p = c.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(p) = p {
                p.submit();
            }
        });
        *cell.lock().unwrap_or_else(PoisonError::into_inner) = Some(self);
        if fired.load(Ordering::SeqCst) {
            let p = cell.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(p) = p {
                p.submit();
            }
        }
    }
}

/// Response filters: the first two inline (a middleware stack rarely registers more), the rest
/// in a vector, so a request with filters does not also allocate a list for them. Outer filters
/// ([`Context::add_outer_response_filter`], ADR-116) go in the vector, marked.
#[derive(Default)]
struct Filters {
    inline: [Option<Filter>; 2],
    /// Each filter, and whether it is an outer one.
    rest: Vec<(bool, Filter)>,
}

impl Filters {
    #[inline]
    fn is_empty(&self) -> bool {
        self.inline[0].is_none() && self.rest.is_empty()
    }

    fn push(&mut self, f: Filter) {
        match self.inline.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(f),
            None => self.rest.push((false, f)),
        }
    }

    fn push_outer(&mut self, f: Filter) {
        self.rest.push((true, f));
    }

    /// Takes the ordinary filters, in registration order, leaving the outer ones.
    fn drain_ordinary(&mut self) -> impl Iterator<Item = Filter> {
        let [a, b] = std::mem::take(&mut self.inline);
        let rest = std::mem::take(&mut self.rest);
        let (outer, ordinary): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(outer, _)| *outer);
        self.rest = outer;
        a.into_iter()
            .chain(b)
            .chain(ordinary.into_iter().map(|(_, f)| f))
    }

    /// Takes every filter: the ordinary ones in registration order, then the outer ones in
    /// reverse registration order.
    fn drain(&mut self) -> impl Iterator<Item = Filter> {
        let [a, b] = std::mem::take(&mut self.inline);
        let mut rest = std::mem::take(&mut self.rest);
        // Only a request with an outer filter pays for sorting them out.
        let outer: Vec<Filter> = if rest.iter().any(|(outer, _)| *outer) {
            let (outer, ordinary): (Vec<_>, Vec<_>) =
                rest.into_iter().partition(|(outer, _)| *outer);
            rest = ordinary;
            outer.into_iter().rev().map(|(_, f)| f).collect()
        } else {
            Vec::new()
        };
        a.into_iter()
            .chain(b)
            .chain(rest.into_iter().map(|(_, f)| f))
            .chain(outer)
    }
}

/// What is applied to a response on its way out.
struct Finish {
    extra: Headers,
    filters: Filters,
    /// Set with the time header: reading the clock for every request costs.
    started: Option<Instant>,
    time_header: Option<Cow<'static, str>>,
    /// The request span (`crate::trace`), ended when the response goes out.
    span: Span,
    /// Held heads and body filters (ADR-128), once one is registered.
    asyncs: Option<Box<Asyncs>>,
    /// The listener's response observer (ADR-158), when it has one: the connection's handle.
    observer: Option<Arc<dyn ResponseObserver>>,
    /// The words [`Context::set_observed`] stored, and when: the request is observed.
    observed: Option<([u64; 2], Instant)>,
}

/// A response's held heads and body filters (ADR-128), in registration order.
#[derive(Default)]
struct Asyncs {
    holds: Vec<(Duration, HoldHook)>,
    filters: Vec<Box<dyn BodyFilter>>,
}

impl Finish {
    fn new() -> Finish {
        Finish {
            extra: Headers::new(),
            filters: Filters::default(),
            started: None,
            time_header: None,
            span: Span::none(),
            asyncs: None,
            observer: None,
            observed: None,
        }
    }

    /// Nothing to apply to a response, and no held head or body filter: one sent from this
    /// context goes out as the handler gave it ([`Context::respond_plain`]).
    #[inline]
    fn is_quiet(&self) -> bool {
        self.filters.is_empty()
            && self.extra.is_empty()
            && self.time_header.is_none()
            && self.span.is_none()
            && self.observed.is_none()
            && self.asyncs.is_none()
    }

    /// Nothing to apply to the response: no filters, extra headers, held heads or body
    /// filters, time header, span or observer.
    fn is_plain(&self) -> bool {
        self.filters.is_empty()
            && self.extra.is_empty()
            && self.started.is_none()
            && self.time_header.is_none()
            && self.span.is_none()
            && self.asyncs.is_none()
            && self.observer.is_none()
            && self.observed.is_none()
    }

    fn asyncs(&mut self) -> &mut Asyncs {
        self.asyncs.get_or_insert_with(Box::default)
    }

    /// The first half of [`apply`](Self::apply) for a response with held heads or body filters
    /// (ADR-128): the ordinary filters and the extra headers, which the hooks see.
    fn apply_inner(&mut self, resp: &mut Response, req: &Request) {
        if !self.span.is_none() {
            crate::trace::responded(std::mem::take(&mut self.span), resp);
        }
        for f in self.filters.drain_ordinary() {
            f(resp, req);
        }
        for (n, v) in self.extra.iter() {
            if resp.headers.get(n).is_none() {
                resp.headers.append(n, v);
            }
        }
        self.extra = Headers::new();
    }

    /// Runs the filters, then adds the extra headers the response did not set.
    #[inline]
    fn apply(&mut self, resp: &mut Response, req: &Request) {
        // Most responses have none of these: skip the draining and lookups.
        if self.filters.is_empty()
            && self.extra.is_empty()
            && self.time_header.is_none()
            && self.span.is_none()
            && self.observed.is_none()
        {
            return;
        }
        self.apply_all(resp, req);
    }

    /// [`apply`](Self::apply) for a response something applies to: kept out of line, so the
    /// request path without filters, extra fields, timing, span or observer stays short.
    #[cold]
    #[inline(never)]
    fn apply_all(&mut self, resp: &mut Response, req: &Request) {
        if !self.span.is_none() {
            crate::trace::responded(std::mem::take(&mut self.span), resp);
        }
        for f in self.filters.drain() {
            f(resp, req);
        }
        for (n, v) in self.extra.iter() {
            if resp.headers.get(n).is_none() {
                resp.headers.append(n, v);
            }
        }
        if let Some(h) = &self.time_header {
            use std::io::Write as _;
            // `<ms>ms` formatted on the stack.
            let ms = self.started.map_or(0.0, |s| s.elapsed().as_secs_f64()) * 1e3;
            let mut buf = [0u8; 40];
            let n = {
                let mut w = &mut buf[..];
                let _ = write!(w, "{ms:.3}ms");
                40 - w.len()
            };
            resp.headers
                .set(&**h, std::str::from_utf8(&buf[..n]).unwrap_or("0ms"));
        }
        // Last: the observer sees the response as it goes (ADR-158), once.
        if let Some((words, started)) = self.observed.take() {
            if let Some(o) = &self.observer {
                o.on_response(resp, req, words, started);
            }
        }
    }
}

impl Responder {
    /// Runs `f` when the connection closes before the response is sent ([`Context::on_gone`]).
    fn set_gone(&mut self, f: Box<dyn FnOnce() + Send>) {
        if let Some(c) = self.slot.conn() {
            self.gone = c.on_peer_gone(self.slot.seq(), f);
        }
    }

    #[inline]
    fn forget_gone(&mut self) {
        if self.gone {
            self.forget_gone_now();
        }
    }

    #[cold]
    #[inline(never)]
    fn forget_gone_now(&mut self) {
        self.gone = false;
        if let Some(c) = self.slot.conn() {
            c.forget_peer_gone(self.slot.seq());
        }
    }

    /// Sends `resp`, its filters applied. A response whose `Connection` field says `close`
    /// closes the connection once it is written, and the connection's reads stop now: the rest
    /// of a request body it refused is not read (akit A24). Returns whether it did.
    fn send(mut self, mut resp: Response) -> bool {
        self.forget_gone();
        if self.into_queue && resp.file.is_none() && resp.shared.is_none() {
            return self.send_into_queue(resp);
        }
        let status = resp.status;
        let shared = resp.shared.take();
        // From the I/O thread's buffer pool: the connection gives it back there once written.
        let mut head = akio_buf::get(192 + resp.body.len());
        // Put shared back temporarily so `encode` computes the right Content-Length without copying.
        resp.shared = shared;
        let close = resp.encode(self.version, self.keep_alive, self.head_only, &mut head);
        let shared = resp.shared.take();
        resp.headers.recycle(Spare::Resp);
        // The body is in `head` now (or not sent at all): its buffer is the thread's spare.
        crate::message::recycle_body(resp.body);
        let bodyless = status < 200 || status == 204 || status == 304;
        if close {
            self.keep_alive = false;
            if let Some(c) = self.slot.conn() {
                c.hold_reads(true);
            }
        }
        match (resp.file, shared) {
            (Some(f), _) if !self.head_only && !bodyless => self.slot.fill_parts(
                vec![
                    Part::Bytes(head),
                    Part::File {
                        file: f.file,
                        offset: f.offset,
                        len: f.len,
                    },
                ],
                !self.keep_alive,
            ),
            (None, Some(s)) if !self.head_only && !bodyless && !s.is_empty() => self
                .slot
                .fill_parts(vec![Part::Bytes(head), Part::Shared(s)], !self.keep_alive),
            _ if self.keep_alive => self.slot.fill(head),
            _ => self.slot.fill_close(head),
        }
        close
    }

    /// [`send`](Self::send) of `Response::with_body(status, content_type, body)`, encoded from
    /// the parts (ADR-242). Such a response never asks to close the connection itself.
    fn send_plain(mut self, status: u16, content_type: &str, body: &[u8]) {
        self.forget_gone();
        let (version, keep_alive, head_only) = (self.version, self.keep_alive, self.head_only);
        let encode = |out: &mut Vec<u8>| {
            crate::message::encode_plain(
                status,
                content_type,
                body,
                version,
                keep_alive,
                head_only,
                out,
            );
        };
        if self.into_queue {
            // `send_into_queue`'s hint: its field line is the name, the value and 4 bytes.
            let hint = 192 + "Content-Type".len() + content_type.len() + 4 + body.len();
            self.slot.fill_with(hint, |out| {
                encode(out);
                !keep_alive
            });
            return;
        }
        let mut head = akio_buf::get(192 + body.len());
        encode(&mut head);
        if keep_alive {
            self.slot.fill(head);
        } else {
            self.slot.fill_close(head);
        }
    }

    /// [`send`](Self::send) of a response without a file, encoded by the connection where it
    /// goes: into its send queue's tail when it can be (ADR-223).
    fn send_into_queue(self, resp: Response) -> bool {
        let (version, keep_alive, head_only) = (self.version, self.keep_alive, self.head_only);
        let hint = 192 + resp.headers.wire_len() + resp.body.len();
        let mut close = false;
        let conn = self.slot.fill_with(hint, |out| {
            close = resp.encode(version, keep_alive, head_only, out);
            close || !keep_alive
        });
        if close {
            if let Some(c) = conn {
                c.hold_reads(true);
            }
        }
        resp.headers.recycle(Spare::Resp);
        crate::message::recycle_body(resp.body);
        close
    }
}

/// The request of a [`Context`]: owned (no allocation) until a [`Detached`] or a WebSocket
/// upgrade needs to share it.
// Inline on purpose: boxing the request is the allocation this saves.
#[allow(clippy::large_enum_variant)]
enum ReqCell {
    Own(Request),
    /// HTTP/1: the request parsed into this thread's spare one (ADR-242), handed back to the
    /// thread once the handler is done ([`Context::recycle_request`]); `None` once handed back
    /// (nothing reads it any more). Taken out of the cell in place: moving the whole cell (the
    /// size of an inline [`Request`]) out to take it cost a copy per request (M13-T17).
    Boxed(Option<Box<Request>>),
    Shared(Arc<Request>),
}

impl ReqCell {
    /// The request, shared from now on.
    fn share(&mut self) -> Arc<Request> {
        let a = match self {
            ReqCell::Shared(a) => return a.clone(),
            ReqCell::Own(r) => Arc::new(std::mem::replace(r, Request::new(Method::Get, ""))),
            ReqCell::Boxed(slot) => match slot.take() {
                Some(mut r) => {
                    let req = std::mem::replace(&mut *r, Request::new(Method::Get, ""));
                    // Keep the empty Box shell for this thread's next HTTP/1 request instead of
                    // dropping it when `self` becomes `Shared`.
                    let _ = SPARE_H1_REQUEST.try_with(|c| {
                        let prev = c.take();
                        c.set(Some(prev.unwrap_or(r)));
                    });
                    Arc::new(req)
                }
                None => Arc::new(Request::new(Method::Get, "")),
            },
        };
        *self = ReqCell::Shared(a.clone());
        a
    }
}

impl std::ops::Deref for ReqCell {
    type Target = Request;
    fn deref(&self) -> &Request {
        match self {
            ReqCell::Own(r) => r,
            ReqCell::Boxed(Some(r)) => r,
            ReqCell::Shared(a) => a,
            ReqCell::Boxed(None) => &crate::message::EMPTY_REQUEST,
        }
    }
}

/// The request, for the response path: the context's (shared only when a held head or a body
/// filter needs to keep it, ADR-128), or a [`Detached`]'s.
enum ReqSrc<'a> {
    Cell(&'a mut ReqCell),
    Arc(&'a Arc<Request>),
}

impl ReqSrc<'_> {
    fn get(&self) -> &Request {
        match self {
            ReqSrc::Cell(c) => c,
            ReqSrc::Arc(a) => a,
        }
    }

    fn arc(&mut self) -> Arc<Request> {
        match self {
            ReqSrc::Cell(c) => c.share(),
            ReqSrc::Arc(a) => Arc::clone(a),
        }
    }
}

/// A target buffer larger than this is not kept for the next request (an occasional long
/// target should not pin its memory to the thread).
pub(crate) const SPARE_TARGET_MAX: usize = 1024;

thread_local! {
    /// The target buffer of the last request this thread finished with, emptied, for the next
    /// request's target. Per thread rather than per connection: the next request parsed on
    /// this thread finds it still in cache, as the allocator's own free list would (a buffer
    /// kept per connection is cold when that connection's turn comes again; measured on h2c).
    static SPARE_TARGET: std::cell::Cell<String> = const { std::cell::Cell::new(String::new()) };
}

thread_local! {
    /// The last HTTP/1 request this thread finished with, emptied, for the next request parsed
    /// here (ADR-242): its target and field storage are kept with it, and moving it from the
    /// parser to the handler's context moves a pointer.
    static SPARE_H1_REQUEST: std::cell::Cell<Option<Box<Request>>> =
        const { std::cell::Cell::new(None) };
}

/// An empty request for the HTTP/1 parser to fill in: this thread's spare one (see
/// [`SPARE_H1_REQUEST`]), or a new one.
#[inline]
pub(crate) fn h1_request() -> Box<Request> {
    SPARE_H1_REQUEST
        .take()
        .unwrap_or_else(|| Box::new(Request::new(Method::Get, String::new())))
}

/// Empties `r` and keeps it as this thread's spare HTTP/1 request; storage larger than a spare
/// keeps ([`SPARE_TARGET_MAX`], `Headers::recycle`'s bounds, 4 KiB of body) is let go.
fn recycle_h1_request(mut r: Box<Request>) {
    if r.target.capacity() > SPARE_TARGET_MAX {
        r.target = String::new();
    } else {
        r.target.clear();
    }
    r.headers.clear_for_reuse();
    if !r.trailers.is_empty() {
        r.trailers = Headers::new();
    }
    // A small body buffer stays, for the next request body read here.
    if r.body.capacity() > crate::message::SPARE_BODY_MAX {
        r.body = Vec::new();
    } else {
        r.body.clear();
    }
    r.protocol = None;
    r.peer_certificates = None;
    r.absolute = None;
    // `try_with`: not during the thread's TLS teardown.
    let _ = SPARE_H1_REQUEST.try_with(|c| c.set(Some(r)));
}

/// A new request's target: `target` written into this thread's spare buffer (see
/// [`Context::recycle_target`]), so requests do not allocate one each.
#[inline]
pub(crate) fn new_target(target: &str) -> String {
    let mut t = SPARE_TARGET.take();
    t.push_str(target);
    t
}

/// One request being handled, and the means to answer it.
pub struct Context {
    req: ReqCell,
    params: crate::router::Params,
    locals: Vec<(String, String)>,
    fin: Finish,
    responder: Option<Out>,
    status: Option<u16>,
    detached: bool,
    /// Running on the logical pool (`handlers_on_logical_pool`): the connection cannot be taken
    /// over.
    pooled: bool,
    upgrade: Option<PendingUpgrade>,
    raw: Option<Box<dyn crate::raw::RawHandler>>,
    sink: Option<Sink>,
    route: Option<&'static RouteInfo>,
    /// The body arrives after `call` ([`BodyMode::Stream`]): its reads can be held.
    streamed: bool,
    /// HTTP/1: the hold on the connection's reads that [`body_reads`](Self::body_reads) gave
    /// out, released when the body ends.
    reads: Option<Arc<H1Reads>>,
    /// The request's end hooks and peer-gone callback, once one is registered (ADR-127).
    hooks: Option<Arc<Hooks>>,
    /// A request whose streamed body was suspended (ADR-159): the side of its relay this
    /// context is.
    relay: Option<RelaySide>,
    /// Streamed body bytes delivered to the sink so far.
    body_seen: u64,
    /// The bound [`limit_body`](Self::limit_body) set on the body (`u64::MAX`: none).
    body_max: u64,
    /// The streamed body was refused ([`limit_body`](Self::limit_body)): nothing more is
    /// delivered, and the transport stops reading it.
    body_stopped: bool,
    /// HTTP/1: the response sent from this context asked to close the connection (akit A24).
    closes: bool,
    /// HTTP/1: the response streamed from this context asks to close the connection once it is
    /// done (akit A24).
    stream_closes: bool,
}

impl Drop for Context {
    fn drop(&mut self) {
        // Dropped still holding its response, unanswered (its connection or stream closes
        // with it): the request ends there.
        if self.responder.is_some() {
            if let Some(h) = &self.hooks {
                h.end(End::Gone);
            }
        }
        // The server's side of a suspended streamed body gone before the body ended: the
        // client went (ADR-159).
        if let Some(RelaySide::Feed(r)) = &self.relay {
            r.cut();
        }
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context").finish_non_exhaustive()
    }
}

/// A WebSocket upgrade accepted by [`Context::upgrade_websocket`], applied by the session.
pub(crate) struct PendingUpgrade {
    pub handler: Box<dyn WsHandler>,
    pub cfg: WsConfig,
    pub pmd: Option<PmdParams>,
    /// The `200` already sent on a transport outside this crate (HTTP/3), kept until the
    /// transport takes the stream over.
    pub ext: Option<Box<dyn crate::transport::BodySink>>,
}

/// Options for [`Context::upgrade_websocket`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct WsOptions {
    /// Message limits and compression.
    pub config: WsConfig,
    /// Subprotocols the server speaks, in no particular order; the client's first choice among
    /// them is selected.
    pub protocols: Vec<String>,
    /// Which origins may open a WebSocket. A request with an `Origin` header is refused with
    /// 403 unless this returns true for it; unset, only the request's own origin is allowed
    /// (the `Origin` names the host and port of the request's `Host` or `:authority`; its
    /// scheme only gives the default port), so a page on another site cannot open a
    /// connection that carries the user's cookies (cross-site WebSocket hijacking, ADR-247).
    /// Requests without `Origin` (non-browser clients) are not affected either way.
    pub origin_allowed: Option<fn(&str) -> bool>,
}

impl WsOptions {
    /// Whether the request with headers `h` may open a WebSocket, by its `Origin`.
    fn origin_ok(&self, h: &Headers) -> bool {
        let Some(origin) = h.get("origin") else {
            return true;
        };
        match self.origin_allowed {
            Some(allowed) => allowed(origin),
            None => same_origin(origin, h.get("host")),
        }
    }
}

/// Whether `origin` (an `Origin` header: `scheme://host[:port]`) names the host and port of
/// `host` (the request's `Host`, or `:authority`), case-insensitively. The scheme is not
/// compared (TLS may end in front of this server); it gives the port an origin or a host
/// without one has. An opaque origin (`null`) is never the same.
pub(crate) fn same_origin(origin: &str, host: Option<&str>) -> bool {
    let Some(host) = host.map(str::trim).filter(|h| !h.is_empty()) else {
        return false;
    };
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    let default = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss") {
        ":443"
    } else if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
        ":80"
    } else {
        return false;
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return false;
    }
    let bare = |a: &'_ str| -> String {
        let a = a.to_ascii_lowercase();
        match a.strip_suffix(default) {
            Some(b) if !b.is_empty() => b.to_owned(),
            _ => a,
        }
    };
    bare(authority) == bare(host)
}

impl Context {
    /// An HTTP/1 request's context; `req` is the parser's ([`h1_request`]).
    pub(crate) fn new(
        req: Box<Request>,
        slot: ResponseSlot,
        keep_alive: bool,
        into_queue: bool,
    ) -> Context {
        let head_only = req.method == Method::Head;
        Context {
            responder: Some(Out::H1(Responder {
                slot,
                version: req.version,
                keep_alive,
                head_only,
                gone: false,
                into_queue,
            })),
            fin: Finish::new(),
            req: ReqCell::Boxed(Some(req)),
            params: Default::default(),
            locals: Vec::new(),
            status: None,
            detached: false,
            pooled: false,
            upgrade: None,
            raw: None,
            sink: None,
            route: None,
            streamed: false,
            reads: None,
            hooks: None,
            relay: None,
            body_seen: 0,
            body_max: u64::MAX,
            body_stopped: false,
            closes: false,
            stream_closes: false,
        }
    }

    /// A context whose response goes to a transport outside this crate.
    #[inline(always)]
    pub(crate) fn new_ext(req: Request, sink: ExtOut) -> Context {
        let mut c = Context::new_h2_like(req);
        c.fin.observer = sink.0.get().observer().cloned();
        c.responder = Some(Out::Ext(sink));
        c
    }

    /// Once the handler is done: if this context still owns the request (the handler neither
    /// detached nor upgraded it), an HTTP/1 request becomes the thread's spare for the next one
    /// parsed there ([`h1_request`]); another's target buffer and header storage become the
    /// thread's spares for the next request's (see [`new_target`] and `Headers::spare`). Either
    /// keeps no more than is worth keeping.
    #[inline]
    pub(crate) fn recycle_request(&mut self) {
        if let ReqCell::Boxed(r) = &mut self.req {
            if let Some(r) = r.take() {
                recycle_h1_request(r);
            }
            return;
        }
        if let ReqCell::Own(r) = &mut self.req {
            // A request moved out ([`suspend`](Self::suspend)) left an empty one: nothing to keep.
            if r.target.capacity() == 0 {
                return;
            }
            if r.target.capacity() <= SPARE_TARGET_MAX {
                let mut t = std::mem::take(&mut r.target);
                t.clear();
                SPARE_TARGET.set(t);
            }
            std::mem::take(&mut r.headers).recycle(Spare::Req);
        }
    }

    fn new_h2_like(req: Request) -> Context {
        Context {
            fin: Finish::new(),
            req: ReqCell::Own(req),
            params: Default::default(),
            locals: Vec::new(),
            status: None,
            detached: false,
            pooled: false,
            upgrade: None,
            raw: None,
            sink: None,
            route: None,
            streamed: false,
            reads: None,
            hooks: None,
            relay: None,
            body_seen: 0,
            body_max: u64::MAX,
            body_stopped: false,
            closes: false,
            stream_closes: false,
            responder: None,
        }
    }

    /// A context for a request on an HTTP/2 stream.
    pub(crate) fn new_h2(req: Request, responder: H2Responder) -> Context {
        Context {
            fin: Finish::new(),
            req: ReqCell::Own(req),
            params: Default::default(),
            locals: Vec::new(),
            status: None,
            detached: false,
            pooled: false,
            upgrade: None,
            raw: None,
            sink: None,
            route: None,
            streamed: false,
            reads: None,
            hooks: None,
            relay: None,
            body_seen: 0,
            body_max: u64::MAX,
            body_stopped: false,
            closes: false,
            stream_closes: false,
            responder: Some(Out::H2(responder)),
        }
    }

    /// The request.
    pub fn req(&self) -> &Request {
        &self.req
    }

    /// The request, to change before the handler sees it (ADR-126): a middleware sets, adds and
    /// removes its fields, changes its target (a rewritten path), its method or its body. What
    /// reads the request afterwards sees the change: [`path`](Self::path),
    /// [`header`](Self::header), the handlers after this middleware, [`Files`](crate::files::Files)'
    /// conditional and range fields, the response filters' `&Request`. Route parameters keep
    /// reading the path they were matched in ([`param`](Self::param)): a router matches before
    /// its routes' layers run, so a target changed by one of them does not route the request
    /// again, while one changed by a [`Middleware`] wrapping the whole router does.
    ///
    /// `None` once the request is shared: after [`detach`](Self::detach) (the [`Detached`] has
    /// it) or a WebSocket upgrade. A context resumed after [`suspend`](Self::suspend) has it
    /// whole, to change.
    ///
    /// The request's framing is the server's: a changed `Content-Length` or
    /// `Transfer-Encoding` does not change how the rest of its body is read.
    pub fn req_mut(&mut self) -> Option<&mut Request> {
        self.params.pin(self.req.path());
        match &mut self.req {
            ReqCell::Own(r) => Some(r),
            ReqCell::Boxed(r) => r.as_deref_mut(),
            ReqCell::Shared(a) => Arc::get_mut(a),
        }
    }

    /// The method.
    pub fn method(&self) -> &Method {
        &self.req.method
    }

    /// The path, without the query.
    pub fn path(&self) -> &str {
        self.req.path()
    }

    /// A request header.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.req.headers.get(name)
    }

    /// The request body.
    pub fn body(&self) -> &[u8] {
        &self.req.body
    }

    /// The client's address: the source of the PROXY header akio-mux's `ProxyProtocol` layer
    /// read for the connection, when it read one naming an address, else the socket's peer
    /// ([`Request::peer`], ADR-118).
    pub fn peer(&self) -> SocketAddr {
        self.req.peer
    }

    /// The address the request came to ([`Request::local`], akit A148): the local address of
    /// the connection's socket on HTTP/1.1 and HTTP/2, of the QUIC connection's UDP socket on
    /// HTTP/3; unspecified where there is none.
    pub fn local_addr(&self) -> SocketAddr {
        self.req.local
    }

    /// A handle to the connection the request came on (akit A232, ADR-180): to change its idle
    /// timeout ([`ConnHandle::set_idle_timeout`]), cancel or set a deadline for it
    /// ([`ConnHandle::cancel_close`], [`ConnHandle::close_after`]) or close it, now or later
    /// from any thread; its [`id`](ConnHandle::id) is the one `Listener::on_accept` saw. On
    /// HTTP/2 that is the whole connection, every stream of it. `None` on HTTP/3 (the QUIC
    /// connection is the transport's) and once the response has been handed off
    /// ([`detach`](Self::detach), [`stream_response`](Self::stream_response)): take the
    /// handle before.
    ///
    /// The connection's idle timeout is the engine's (`Config::idle_timeout`) unless set here;
    /// [`HttpConfig`](crate::HttpConfig)'s head, body and keep-alive timeouts still apply
    /// alongside it, so the shorter one closes an idle connection.
    pub fn connection(&self) -> Option<ConnHandle> {
        let inner = match self.responder.as_ref()? {
            Out::H1(r) => r.slot.conn()?.clone(),
            Out::H2(r) => r.conn()?,
            Out::Ext(_) => return None,
        };
        Some(ConnHandle::from_inner(inner))
    }

    /// A route parameter (`:id`, `{id:re}` or `*rest`) matched by the router, percent-decoded
    /// (once, at dispatch; a value with a malformed escape or invalid UTF-8 is returned as sent).
    /// A decoded wildcard may contain `/` that was sent as `%2F`: use
    /// [`param_raw`](Self::param_raw) where segment boundaries matter.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name, self.req.path())
    }

    /// A route parameter exactly as it appears in the request path (not percent-decoded).
    pub fn param_raw(&self, name: &str) -> Option<&str> {
        self.params.raw(name, self.req.path())
    }

    pub(crate) fn set_params(&mut self, params: crate::router::Params) {
        self.params = params;
    }

    /// Stores a value for later middleware/handlers of this request.
    pub fn set_local(&mut self, key: &str, value: impl Into<String>) {
        self.locals.retain(|(k, _)| k != key);
        self.locals.push((key.to_owned(), value.into()));
    }

    /// A value stored with [`set_local`](Self::set_local).
    pub fn local(&self, key: &str) -> Option<&str> {
        self.locals
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Adds a header to the response, whenever and however it is sent, unless the response sets
    /// that header itself.
    pub fn add_response_header(&mut self, name: &str, value: impl AsRef<str>) {
        self.fin.extra.set(name, value);
    }

    /// Registers a function that edits the response just before it is sent (compression, ETags).
    /// Filters run in registration order, on the thread that sends the response.
    pub fn add_response_filter(
        &mut self,
        f: impl FnOnce(&mut Response, &Request) + Send + 'static,
    ) {
        self.fin.filters.push(Box::new(f));
    }

    /// Adds a response filter that runs after every filter
    /// [`add_response_filter`](Self::add_response_filter) adds, the outer filters in the reverse
    /// of the order they were added (ADR-116): a middleware that registers one before calling the
    /// handlers it wraps sees the response as the middlewares inside it left it (encoded by a
    /// `compress` filter, say), as a cache in front of them must.
    pub fn add_outer_response_filter(
        &mut self,
        f: impl FnOnce(&mut Response, &Request) + Send + 'static,
    ) {
        self.fin.filters.push_outer(Box::new(f));
    }

    /// Holds the response's head back where it would go, until work done elsewhere decides on it
    /// (ADR-128): a WebAssembly plugin's `proxy_on_response_headers` run on its pool, say.
    ///
    /// `f` runs on the thread sending the response, once the response filters
    /// ([`add_response_filter`](Self::add_response_filter)) ran and the extra headers
    /// ([`add_response_header`](Self::add_response_header)) were added, with the response's
    /// head in a [`HeldHead`] and the request. It must not block: it hands the head on, and
    /// whatever takes it calls [`HeldHead::resume`] (or `respond`, or `fail`) from any thread.
    /// The outer filters ([`add_outer_response_filter`](Self::add_outer_response_filter)) run
    /// after, then the head goes. Several held heads go one after another, in the order they
    /// were added.
    ///
    /// Meanwhile a response sent whole waits whole, and what the handler writes to a streamed
    /// one is held, its [`BodyStream::queued_bytes`] counting it (a producer pacing itself on
    /// them waits, as for a slow client), up to 4 MiB, past which its writes fail and the
    /// response is cut. Past `timeout` the response is cut, as [`HeldHead::fail`] cuts it, and
    /// a later answer does nothing. A response to `CONNECT`, and an upgrade's, go at once.
    pub fn hold_response_head(
        &mut self,
        timeout: Duration,
        f: impl FnOnce(HeldHead, &Request) + Send + 'static,
    ) {
        self.fin.asyncs().holds.push((timeout, Box::new(f)));
    }

    /// Passes the response's body through `filter`, whose work is done elsewhere (ADR-128): a
    /// WebAssembly plugin's `proxy_on_response_body` and `proxy_on_response_trailers` run on its
    /// pool, say. See [`BodyFilter`] for its calls.
    ///
    /// The filter is given the body once the head went (after any held head,
    /// [`hold_response_head`](Self::hold_response_head)): a streamed body as the handler writes
    /// it, a body sent whole in one last call, a file body as it is read (on the disk pool). Its
    /// output goes on to the next body filter (they run in the order they were added), then
    /// through the stream coding a response filter set and any [`BodyTap`](crate::BodyTap), to
    /// the client. A response sent whole goes as a streamed one, without `Content-Length`, so
    /// the response filters see a streamed head. What is written while a call is under way is
    /// held, as under a held head, up to 4 MiB; the filter's output is paced by the client, the
    /// next call waiting for what the connection holds of it.
    ///
    /// Not called for a response without a body (to `HEAD`, or `1xx`, `204`, `304`), nor for a
    /// response to `CONNECT` or an upgrade's: the filter is dropped. The request's
    /// [`on_end`](Self::on_end) hooks run once the filtered body finished
    /// ([`End::Sent`]), or the response was cut.
    pub fn add_body_filter(&mut self, filter: impl BodyFilter) {
        self.fin.asyncs().filters.push(Box::new(filter));
    }

    /// Adds `header: <elapsed>ms` (time since this call; at dispatch for the `response_time`
    /// middleware) to the response.
    pub fn set_response_time_header(&mut self, header: &str) {
        self.fin.time_header = Some(Cow::Owned(header.to_owned()));
        self.fin.started.get_or_insert_with(Instant::now);
    }

    /// [`set_response_time_header`](Self::set_response_time_header) without copying the name.
    pub(crate) fn set_response_time_header_static(&mut self, header: &'static str) {
        self.fin.time_header = Some(Cow::Borrowed(header));
        self.fin.started.get_or_insert_with(Instant::now);
    }

    /// Has the listener's [`ResponseObserver`] told of this request's response, with `words`
    /// (ADR-158, akit A29): a metrics slot, a log shard, whatever the observer reads them as.
    /// Stored inline, so a request observed costs no allocation. The observer runs once, when
    /// the response goes, on the thread that sends it (see [`ResponseObserver`]), whether the
    /// response is sent here, from a [`Detached`], after [`suspend`](Self::suspend), or
    /// streamed. `started` is the time of the first call; a later call replaces the words.
    ///
    /// `false` (nothing stored) when the listener has no observer
    /// ([`HttpAcceptor::observer`](crate::HttpAcceptor::observer)), or the response was already
    /// taken ([`detach`](Self::detach), [`stream_response`](Self::stream_response)): set it
    /// before.
    pub fn set_observed(&mut self, words: [u64; 2]) -> bool {
        if self.fin.observer.is_none() || self.responder.is_none() {
            return false;
        }
        let started = match self.fin.observed {
            Some((_, t)) => t,
            None => Instant::now(),
        };
        self.fin.observed = Some((words, started));
        true
    }

    /// Gives the context the listener's observer (a connection's handle on it).
    #[inline]
    pub(crate) fn set_observer(&mut self, obs: Option<&Arc<dyn ResponseObserver>>) {
        if let Some(o) = obs {
            self.fin.observer = Some(o.clone());
        }
    }

    /// Receives a streamed request body (see [`BodyMode::Stream`]). The sink is called with each
    /// chunk and finally with `End`; it may respond (early, too) or detach the context.
    pub fn on_body(&mut self, f: impl FnMut(&mut Context, BodyEvent<'_>) + Send + 'static) {
        self.sink = Some(Box::new(f));
    }

    /// Bounds the request's body to `max` bytes for whatever handler reads it (akit A49), as
    /// fit's `body_limit` does: a middleware calls it before (or after) the handler sets its
    /// sink. It only lowers the bound: a buffered body is already within the listener's
    /// `max_body_bytes`, and a second call keeps the lower of the two.
    ///
    /// - A body that is here already ([`BodyMode::Buffered`], or none) longer than `max` is
    ///   answered `413` now; the connection stays (the body was read).
    /// - A streamed body ([`BodyMode::Stream`]) whose declared `Content-Length` passes `max`, or
    ///   of which more than `max` was delivered already, is refused now; one that grows past
    ///   `max` later is refused then. Refused, its sink (if one is set) gets
    ///   [`BodyEvent::TooLarge`] and nothing more, and the request is answered `413` unless a
    ///   response was sent or taken ([`detach`](Self::detach),
    ///   [`stream_response`](Self::stream_response)) already: whoever holds it answers, as the
    ///   sink tells it. HTTP/1 then reads no more of the body and closes the connection once
    ///   the response is out (the `413` says `Connection: close`); HTTP/2 stops giving the
    ///   stream flow-control window and resets it once the response is done (`NO_ERROR`, as
    ///   for any response sent before its request ended); HTTP/3 asks the client to stop
    ///   sending (`STOP_SENDING` with `H3_NO_ERROR`).
    ///
    /// Returns `false` when the request was refused (now or before): the middleware does not
    /// go on to the handler then.
    pub fn limit_body(&mut self, max: u64) -> bool {
        self.body_max = self.body_max.min(max);
        if self.body_stopped {
            return false;
        }
        if !self.streamed {
            if self.req.body.len() as u64 > self.body_max {
                self.respond(Response::text(413, "Payload Too Large"));
                return false;
            }
            return true;
        }
        let declared = self
            .req
            .headers
            .get("content-length")
            .and_then(|v| crate::parse::content_length(v.trim()));
        if self.body_seen > self.body_max || declared.is_some_and(|n| n > self.body_max) {
            self.refuse_body();
            return false;
        }
        true
    }

    /// The streamed body passed its bound: the sink hears [`BodyEvent::TooLarge`] and is
    /// dropped, and the request is answered `413` when nothing answered it.
    fn refuse_body(&mut self) {
        self.body_stopped = true;
        if let Some(mut sink) = self.sink.take() {
            sink(self, BodyEvent::TooLarge);
            self.sink = None;
        }
        if let Some(out) = &self.responder {
            let mut resp = Response::text(413, "Payload Too Large");
            if matches!(out, Out::H1(_)) {
                // Not read on: the connection closes once the answer is out (akit A24).
                resp.headers.set("Connection", "close");
            }
            self.respond(resp);
        }
    }

    /// Whether the streamed body was refused ([`limit_body`](Self::limit_body)): the transport
    /// stops reading it.
    pub(crate) fn body_stopped(&self) -> bool {
        self.body_stopped
    }

    /// HTTP/1: whether the response sent from this context closes the connection, which then
    /// reads no further (akit A24).
    pub(crate) fn closes(&self) -> bool {
        self.closes
    }

    /// HTTP/1: whether the response from this context, sent or streamed, ends the connection's
    /// requests (akit A24): the ones pipelined behind it are not served. A streamed one stops
    /// the connection's reads once it is done, not before (its request's body may still be
    /// wanted meanwhile).
    pub(crate) fn ends_connection(&self) -> bool {
        self.closes || self.stream_closes
    }

    /// Delivers a body event to the sink, if any; for a suspended request, to the context it
    /// is resumed in (ADR-159), which holds the body to its bound. Nothing once the body was
    /// refused; a chunk that takes the body past its bound ([`limit_body`](Self::limit_body))
    /// refuses it.
    pub(crate) fn deliver(&mut self, ev: BodyEvent<'_>) {
        if let Some(RelaySide::Feed(r)) = &self.relay {
            return r.push(ev);
        }
        if self.body_stopped {
            return;
        }
        if matches!(ev, BodyEvent::TooLarge) {
            return self.refuse_body();
        }
        if let BodyEvent::Chunk(d) = &ev {
            self.body_seen = self.body_seen.saturating_add(d.len() as u64);
            if self.body_seen > self.body_max {
                return self.refuse_body();
            }
        }
        if let Some(mut sink) = self.sink.take() {
            sink(self, ev);
            if let Some(RelaySide::Feed(r)) = &self.relay {
                // The sink suspended the request from inside this call: `self.sink` was None, so
                // the resumed context got no sink. Leave it for the relay to hand over.
                if !self.body_stopped {
                    r.adopt_sink(sink);
                }
            } else if self.sink.is_none() && !self.body_stopped {
                // Kept, unless it set another, or refused the body itself (`limit_body`).
                self.sink = Some(sink);
            }
        }
    }

    /// Whether the request's body arrives after `call`, through [`on_body`](Self::on_body).
    /// `false` when it is here already in `req().body`: [`BodyMode::Buffered`], or a request
    /// with no body at all (`Content-Length: 0`, or an HTTP/2 or HTTP/3 request that ends with
    /// its headers), which is dispatched whole even when [`body_mode`](Service::body_mode)
    /// asks for a stream, and whose sink is then never called.
    #[inline]
    pub fn body_streams(&self) -> bool {
        self.streamed
    }

    /// Holds and resumes the reads of a streamed request body ([`BodyMode::Stream`], ADR-101),
    /// to pace the client by whatever the body is fed to (an upstream, say). `None` when the
    /// body is not streamed, or the response was already taken ([`detach`](Self::detach),
    /// [`stream_response`](Self::stream_response)): take it before. It works after `detach`,
    /// from any thread. See [`BodyReads::hold`].
    pub fn body_reads(&mut self) -> Option<BodyReads> {
        let inner = self.reads_inner()?;
        let relay = match &self.relay {
            Some(RelaySide::Take(r)) => Some(r.clone()),
            _ => None,
        };
        Some(BodyReads { inner, relay })
    }

    /// The hold on this streamed request body's reads, through the response's transport.
    fn reads_inner(&mut self) -> Option<ReadsInner> {
        if !self.streamed {
            return None;
        }
        let inner = match self.responder.as_ref()? {
            Out::H1(r) => {
                let conn = r.slot.conn()?.clone();
                let reads = self
                    .reads
                    .get_or_insert_with(|| {
                        Arc::new(H1Reads {
                            conn,
                            st: Mutex::new(ReadsSt::default()),
                        })
                    })
                    .clone();
                ReadsInner::H1(reads)
            }
            Out::H2(r) => ReadsInner::H2(r.reads()),
            Out::Ext(e) => ReadsInner::Ext(e.0.clone(), e.1),
        };
        Some(inner)
    }

    /// Calls `f` once if the client goes before the response is finished (ADR-108): on
    /// HTTP/1 its connection closes or it finishes sending (EOF: a client that half-closes after
    /// its request counts as gone, as Go's server takes it); on HTTP/2 and HTTP/3 the connection
    /// closes or the client resets the request's stream or stops its response. `f` runs on the
    /// connection's I/O thread (HTTP/2: the thread that drops the stream, usually that one), or
    /// at once on this thread when that already happened. It
    /// replaces an earlier `f`, carries over to [`detach`](Self::detach) and to a streamed
    /// response ([`BodyStream`]) until it is finished, and is dropped unrun once the response
    /// is sent whole or finished. A transport outside this crate runs it as its
    /// [`ConnSink::on_gone`](crate::transport::ConnSink::on_gone) says. Nothing when a response
    /// was already sent.
    ///
    /// A proxy cancels its upstream request from it ([`CancelToken`](crate::client::CancelToken)).
    pub fn on_gone(&mut self, f: impl FnOnce() + Send + 'static) {
        self.with_hooks(|h| h.set_gone(Box::new(f)));
    }

    /// Calls `f` once when the request is done with (ADR-127): [`End::Sent`] once its response
    /// was handed to the connection in full (a streamed one's once [`BodyStream::finish`]ed),
    /// [`End::Gone`] when its client went first (as [`on_gone`](Self::on_gone) hears it), or
    /// its response was given up (a [`Detached`] or [`BodyStream`] dropped unfinished, a
    /// context dropped unanswered). Whatever happens to the request after this call (answered
    /// here, detached, streamed, suspended, upgraded, run on the pool), `f` runs exactly once:
    /// a limit that counts requests under way gives the place back from it, an access log
    /// takes a streamed response's duration from it.
    ///
    /// Hooks run in the order they were added, on the thread that ends the request: the one
    /// that sends the response or finishes the stream, or the connection's I/O thread when the
    /// client goes. Registered after the request ended, `f` runs at once. Registering one also
    /// watches for the client's going, as `on_gone` does (on HTTP/1, an EOF from the client
    /// counts).
    ///
    /// `false`, `f` dropped unrun, when the response was already taken
    /// ([`detach`](Self::detach), [`stream_response`](Self::stream_response), an upgrade) with
    /// no hook registered before: the request can no longer be followed from here. Register
    /// before taking the response, or on the [`Detached`] ([`Detached::on_end`]).
    pub fn on_end(&mut self, f: impl FnOnce(End) + Send + 'static) -> bool {
        let mut f = Some(f);
        if self.with_hooks(|h| {
            if let Some(f) = f.take() {
                h.add_end(Box::new(f));
            }
        }) {
            return true;
        }
        match f {
            Some(f) if !self.detached && self.status.is_some() => {
                // Sent from this context, with no hook to follow it: it ended.
                f(End::Sent);
                true
            }
            _ => false,
        }
    }

    /// Runs `add` with the request's hooks: made, and the transport then asked to tell the
    /// client's going, while this context still holds the response; the existing ones once it
    /// does not (`false` when there are none).
    fn with_hooks(&mut self, add: impl FnOnce(&Hooks)) -> bool {
        if let Some(out) = self.responder.as_mut() {
            let h = self.hooks.get_or_insert_with(Arc::default);
            add(h);
            h.watch(out);
            return true;
        }
        match &self.hooks {
            Some(h) => {
                add(h);
                true
            }
            None => false,
        }
    }

    /// The duty to end this request's hooks, for what takes its response.
    fn end_guard(&self) -> EndGuard {
        EndGuard(self.hooks.clone())
    }

    /// HTTP/1: the response, while not taken yet, says `Connection: close` and closes the
    /// connection (its listener is drained, akit A54).
    pub(crate) fn set_close(&mut self) {
        if let Some(Out::H1(r)) = &mut self.responder {
            r.keep_alive = false;
        }
    }

    /// Marks the request as one whose body arrives after `call` (see [`body_reads`]).
    pub(crate) fn set_streamed(&mut self) {
        self.streamed = true;
    }

    /// HTTP/1: the streamed body ended; its reads are no longer held (the next request's are
    /// not the handler's to hold).
    pub(crate) fn end_reads(&self) {
        if let Some(r) = &self.reads {
            r.end();
        }
    }

    /// HTTP/1: how long the body timeout `t`, expired now, still has to run because the
    /// handler held the body's reads (ADR-231): all of it while they are held, since the client
    /// is not the slow one then; what is left of it since they were let go, if that was less
    /// than `t` ago; `None` when the client had all of `t` to send.
    ///
    /// The hold is let go from any thread, and the I/O thread reads again only once it gets to
    /// it: an expiry that reaches it before that read (it was busy, or the expiry was on its way)
    /// must not count the held time.
    pub(crate) fn body_timeout_left(&self, t: Duration) -> Option<Duration> {
        let r = self.reads.as_ref()?;
        let st = lock_reads(&r.st);
        if st.held {
            return Some(t);
        }
        let left = t.checked_sub(st.let_go?.elapsed())?;
        (!left.is_zero()).then_some(left)
    }

    /// The route the [`Router`](crate::Router) matched (method and pattern, e.g.
    /// `GET /users/:id`), set before the route's middleware and handler run. `None` before
    /// routing, for unmatched requests (404/405) and outside a router.
    pub fn route(&self) -> Option<&'static RouteInfo> {
        self.route
    }

    pub(crate) fn set_route(&mut self, route: &'static RouteInfo) {
        self.route = Some(route);
        if !self.fin.span.is_none() {
            crate::trace::routed(&mut self.fin.span, route);
        }
    }

    /// The context of this request's span (akio-log spans, `akio_http::request`), when request
    /// spans are enabled: pass it to an outgoing request's `traceparent`
    /// (`akio_log::span::SpanContext::to_traceparent`) or enter
    /// it on another thread. While the handler runs, the span is also the thread's current one.
    pub fn span_context(&self) -> Option<akio_log::span::SpanContext> {
        self.fin.span.context()
    }

    pub(crate) fn set_span(&mut self, span: Span) {
        self.fin.span = span;
    }

    /// Whether a response has been sent (or the context detached).
    pub fn responded(&self) -> bool {
        self.responder.is_none()
    }

    /// The status of the response sent from this context, once there is one.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Sends `resp`. Only the first response counts; later calls are ignored.
    ///
    /// On HTTP/1, a response whose `Connection` field says `close` closes the connection once
    /// it is written (akit A24), whatever the request asked, and sent from here, a
    /// [`Detached`] or after a held head: the connection reads nothing more from then on (the
    /// rest of a request body it refuses is not read), and the requests pipelined behind it
    /// are not served. HTTP/2 and HTTP/3 drop the field.
    pub fn respond(&mut self, resp: Response) {
        if let Some(r) = self.responder.take() {
            let end = self.end_guard();
            let mut req = ReqSrc::Cell(&mut self.req);
            let (status, close) = r.send(resp, &mut self.fin, &mut req, end);
            self.status = Some(status);
            self.closes |= close;
        }
    }

    /// Sends a `text/plain` response.
    pub fn text(&mut self, status: u16, body: impl Into<String>) {
        if let Some(s) = akio_buf::text::as_str(&body) {
            if self.respond_plain(status, crate::message::TEXT_PLAIN, s.as_bytes()) {
                return;
            }
        }
        self.respond(Response::text(status, body));
    }

    /// Sends a response with the given content type.
    pub fn bytes(&mut self, status: u16, content_type: &str, body: Vec<u8>) {
        if self.respond_plain(status, content_type, &body) {
            // As the transport does with a response's body once it is in its output.
            crate::message::recycle_body(body);
            return;
        }
        self.respond(Response::with_body(status, content_type, body));
    }

    /// [`respond`](Self::respond) with `Response::with_body(status, content_type, body)`, over
    /// HTTP/1 when nothing applies to the response on its way (no filter, extra field, timing,
    /// span, observer, held head or body filter): encoded straight from the parts, the same
    /// bytes, without a `Response` built and moved through the send path (ADR-242). `false`
    /// (and nothing done) otherwise, for `respond` to send it.
    #[inline]
    fn respond_plain(&mut self, status: u16, content_type: &str, body: &[u8]) -> bool {
        if !self.fin.is_quiet() {
            return false;
        }
        let Some(Out::H1(r)) = self.responder.take_if(|o| matches!(o, Out::H1(_))) else {
            return false;
        };
        let mut end = self.end_guard();
        r.send_plain(status, content_type, body);
        end.sent();
        self.status = Some(status);
        true
    }

    /// Sends `value` as an `application/json` response, written by [`crate::json`] into a
    /// buffer of [`ToJson::size_hint`](crate::json::ToJson::size_hint) bytes to start with.
    pub fn json<T: crate::json::ToJson + ?Sized>(&mut self, status: u16, value: &T) {
        self.bytes(status, "application/json", crate::json::to_vec(value));
    }

    /// Takes over the right to respond, so the response can be sent after `call` returns and
    /// from any thread. Responses to pipelined requests still go out in request order.
    /// `None` if a response was already sent.
    pub fn detach(&mut self) -> Option<Detached> {
        let responder = self.responder.take()?;
        self.detached = true;
        Some(Detached {
            end: self.end_guard(),
            req: self.req.share(),
            params: std::mem::take(&mut self.params).boxed(),
            fin: (!self.fin.is_plain()).then(|| {
                Box::new(Finish {
                    extra: std::mem::take(&mut self.fin.extra),
                    filters: std::mem::take(&mut self.fin.filters),
                    started: self.fin.started,
                    time_header: self.fin.time_header.take(),
                    span: std::mem::take(&mut self.fin.span),
                    asyncs: self.fin.asyncs.take(),
                    observer: self.fin.observer.take(),
                    observed: self.fin.observed.take(),
                })
            }),
            responder,
        })
    }

    /// Answers later: [detaches](Self::detach) the request and calls `f` with it once `delay`
    /// has passed, **on this I/O thread** (a loop timer, ADR-103): no lock, no other thread, no
    /// wakeup, and the response is written by the thread that owns the connection. `f` never
    /// runs early. `false` (and `f` is dropped) if a response was already sent.
    ///
    /// Called off an I/O thread, `f` runs on the crate's shared timer thread instead. If the
    /// loop already holds `akio_core::timer::MAX_TIMERS_PER_LOOP` timers, `f` is dropped and,
    /// with it, the request: the connection closes.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # use akio_http::{Context, message::Response};
    /// fn delayed(ctx: &mut Context) {
    ///     ctx.after(Duration::from_millis(10), |d| d.respond(Response::text(200, "late")));
    /// }
    /// ```
    pub fn after(&mut self, delay: Duration, f: impl FnOnce(Detached) + Send + 'static) -> bool {
        let Some(d) = self.detach() else {
            return false;
        };
        if akio_core::timer::on_loop() {
            let _ = akio_core::timer::after(delay, move || f(d));
        } else {
            crate::timer::after(delay, move || f(d));
        }
        true
    }

    /// Starts a response whose body is produced piece by piece (server-sent events, large
    /// generated downloads). `headers` are sent with the head. Response filters see the head
    /// (status and headers, no body); the [`compress`](crate::middleware::compress)
    /// middleware compresses the body when [`Compress::stream`](crate::middleware::Compress)
    /// is set, flushing the encoder on every write. `None` if a response was already started.
    /// Write from any thread; dropping the stream without [`BodyStream::finish`] closes the
    /// connection.
    ///
    /// On HTTP/1 the body is framed by the `Content-Length` the head gives, when it gives one
    /// (akit A35): the pieces go as written, a write past the length is refused
    /// (`Error::Io` of kind `InvalidInput`, nothing of it written), and a stream finished short
    /// of it is cut (its connection closes). A coding a response filter sets
    /// ([`Response::set_stream_coding`]) or a body filter ([`add_body_filter`](Self::add_body_filter))
    /// changes the length: the field is dropped then. Without a length the body is `chunked` on
    /// keep-alive HTTP/1.1, and delimited by the connection's close otherwise. A head whose
    /// `Connection` field says `close` closes the connection once the body is done, and the
    /// connection reads nothing more from then on (akit A24); the requests pipelined behind
    /// this one are not served. HTTP/2 and HTTP/3 frame the body themselves and keep the field.
    ///
    /// On HTTP/2 and HTTP/3, a `2xx` streamed to an extended CONNECT (RFC 8441, RFC 9220) that
    /// the handler did not [`upgrade_websocket`](Self::upgrade_websocket) opens a tunnel
    /// (ADR-113): the stream's bytes arrive as the streamed request body ([`on_body`](Self::on_body),
    /// held with [`body_reads`](Self::body_reads)), the stream's halves close separately, and a
    /// peer that never ends its half after [`BodyStream::finish`] is reset after a few seconds.
    pub fn stream_response(&mut self, status: u16, headers: Headers) -> Option<BodyStream> {
        let mut head = Response::new(status);
        head.headers = headers;
        self.stream_head(head)
    }

    /// [`stream_response`](Self::stream_response) with the head as a [`Response`]: its status,
    /// headers and [`date_header`](Response::date_header) (ADR-243). Its body, file and
    /// trailers are not used.
    pub fn stream_head(&mut self, head: Response) -> Option<BodyStream> {
        let out = self.responder.take()?;
        self.stream_closes =
            matches!(out, Out::H1(_)) && head.headers.has_token("connection", "close");
        self.detached = true;
        self.status = Some(head.status);
        let end = self.end_guard();
        let mut req = ReqSrc::Cell(&mut self.req);
        start_stream(out, &mut self.fin, &mut req, head, end)
    }

    /// Server push (HTTP/2): promises `GET path` to the client and serves it with the same
    /// service on a new stream. `false` when the connection is not HTTP/2, the client disabled
    /// push, or the connection is shutting down.
    pub fn push(&mut self, path: &str) -> bool {
        let authority = self.req.headers.get("host").unwrap_or("").to_owned();
        match &self.responder {
            Some(Out::H2(r)) => r.push(path, &authority),
            _ => false,
        }
    }

    /// Turns this request into a WebSocket connection served by `handler`.
    ///
    /// HTTP/1.1: validates the handshake (`GET`, `Upgrade`/`Connection` tokens, version 13, a
    /// well-formed key, the origin policy), answers `101 Switching Protocols` and switches the
    /// connection to WebSocket; the handler's `on_open` runs right away. Returns `false` after
    /// answering a bad handshake itself (400, 403 or 426), in which case the connection stays
    /// HTTP. Do not pipeline requests behind an upgrade request.
    ///
    /// HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220): the request is an extended CONNECT with
    /// `:protocol` `websocket` (which [`Router`](crate::Router) routes to the path's GET route);
    /// it is answered `200` and its stream carries the WebSocket connection, with the same
    /// checks (version 13, origin), subprotocol selection and `permessage-deflate`. On HTTP/2
    /// the stream's flow control paces the peer, and sends past
    /// [`H2Config::max_pending_bytes`](crate::H2Config::max_pending_bytes) queued fail with
    /// `Overloaded`; a reset stream is a close without handshake (1006).
    pub fn upgrade_websocket(&mut self, handler: impl WsHandler, opts: &WsOptions) -> bool {
        if self.responder.is_none() || self.pooled {
            return false;
        }
        if matches!(self.responder, Some(Out::Ext(_) | Out::H2(_))) {
            return self.upgrade_websocket_connect(Box::new(handler), opts);
        }
        if matches!(
            self.responder.as_ref(),
            Some(Out::H1(r)) if r.slot.conn().is_some_and(|c| c.pending_responses().0 > 1)
        ) {
            self.respond(
                Response::text(
                    409,
                    "cannot upgrade while earlier pipelined responses are pending",
                )
                .header("Connection", "close"),
            );
            return false;
        }
        let r = self.req.share();
        let h = &r.headers;
        if r.method != Method::Get || r.version != Version::Http11 {
            self.text(400, "WebSocket upgrade needs GET over HTTP/1.1");
            return false;
        }
        if !h.has_token("connection", "upgrade") || !h.has_token("upgrade", "websocket") {
            self.text(400, "missing Upgrade: websocket");
            return false;
        }
        if h.get("sec-websocket-version") != Some("13") {
            self.respond(
                Response::text(426, "unsupported WebSocket version")
                    .header("Sec-WebSocket-Version", "13"),
            );
            return false;
        }
        let Some(key) = h.get("sec-websocket-key").filter(|k| akio_ws::valid_key(k)) else {
            self.text(400, "bad Sec-WebSocket-Key");
            return false;
        };
        if !opts.origin_ok(h) {
            self.text(403, "origin not allowed");
            return false;
        }
        let mut resp = Response::new(101)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
            .header("Sec-WebSocket-Accept", akio_ws::accept_key(key));
        if let Some(p) =
            akio_ws::select_subprotocol(h.get_all("sec-websocket-protocol"), &opts.protocols)
        {
            resp = resp.header("Sec-WebSocket-Protocol", p);
        }
        let mut pmd = None;
        if opts.config.permessage_deflate {
            if let Some((params, header)) =
                akio_ws::deflate::negotiate(h.get_all("sec-websocket-extensions"))
            {
                resp = resp.header("Sec-WebSocket-Extensions", header);
                pmd = Some(params);
            }
        }
        // The connection continues as WebSocket whatever the request said about keep-alive.
        if let Some(Out::H1(r)) = self.responder.as_mut() {
            r.keep_alive = true;
        }
        self.respond(resp);
        self.upgrade = Some(PendingUpgrade {
            handler: Box::new(handler),
            cfg: opts.config.clone(),
            pmd,
            ext: None,
        });
        true
    }

    /// [`upgrade_websocket`](Self::upgrade_websocket) on HTTP/2 or a transport outside this
    /// crate (HTTP/3): an extended CONNECT answered `200` with the head only, the stream left
    /// open.
    fn upgrade_websocket_connect(&mut self, handler: Box<dyn WsHandler>, opts: &WsOptions) -> bool {
        let r = self.req.share();
        let h = &r.headers;
        if r.method != Method::Connect || r.protocol.as_deref() != Some("websocket") {
            self.text(
                400,
                if matches!(self.responder, Some(Out::H2(_))) {
                    "WebSocket over HTTP/2 needs an extended CONNECT (RFC 8441)"
                } else {
                    "WebSocket over HTTP/3 needs an extended CONNECT (RFC 9220)"
                },
            );
            return false;
        }
        if h.get("sec-websocket-version") != Some("13") {
            self.respond(
                Response::text(426, "unsupported WebSocket version")
                    .header("Sec-WebSocket-Version", "13"),
            );
            return false;
        }
        if !opts.origin_ok(h) {
            self.text(403, "origin not allowed");
            return false;
        }
        let mut headers = Headers::new();
        if let Some(p) =
            akio_ws::select_subprotocol(h.get_all("sec-websocket-protocol"), &opts.protocols)
        {
            headers.append("sec-websocket-protocol", p);
        }
        let mut pmd = None;
        if opts.config.permessage_deflate {
            if let Some((params, header)) =
                akio_ws::deflate::negotiate(h.get_all("sec-websocket-extensions"))
            {
                headers.append("sec-websocket-extensions", header);
                pmd = Some(params);
            }
        }
        // The head goes out as a streamed response's (no content length, the stream stays
        // open); the transport carries the WebSocket bytes on it from now on.
        let mut resp = Response::new(200);
        resp.headers = headers;
        resp.streaming = true;
        self.fin.apply(&mut resp, &r);
        self.status = Some(200);
        let ext = match self.responder.take() {
            Some(Out::Ext(out)) => match out.start_stream(resp) {
                Some(body) => Some(body),
                None => {
                    // The stream is gone: so is the request.
                    drop(self.end_guard());
                    return false;
                }
            },
            // HTTP/2: the session takes the stream over once the handler returns.
            Some(Out::H2(out)) => {
                if !out.start_tunnel(&resp) {
                    drop(self.end_guard());
                    return false;
                }
                None
            }
            other => {
                self.responder = other;
                return false;
            }
        };
        self.detached = true;
        self.end_guard().sent();
        self.upgrade = Some(PendingUpgrade {
            handler,
            cfg: opts.config.clone(),
            pmd,
            ext,
        });
        true
    }

    /// Hands the connection over to `handler` as a plain byte stream once this request is
    /// dispatched: nothing is sent for the request (the handler writes whatever the protocol
    /// needs, such as `HTTP/1.1 200 Connection Established`). HTTP/1 only; `false` otherwise.
    pub fn upgrade_raw(&mut self, handler: impl crate::raw::RawHandler) -> bool {
        if self.pooled {
            return false;
        }
        match self.responder.take() {
            Some(Out::H1(mut r)) => {
                if r.slot.conn().is_some_and(|c| c.pending_responses().0 > 1) {
                    self.responder = Some(Out::H1(r));
                    self.respond(
                        Response::text(
                            409,
                            "cannot upgrade while earlier pipelined responses are pending",
                        )
                        .header("Connection", "close"),
                    );
                    return false;
                }
                // The connection is the handler's now: its close is not a client gone early.
                r.forget_gone();
                // Keep the response order: earlier pipelined answers still go out first.
                r.slot.fill(Vec::new());
                self.detached = true;
                self.end_guard().sent();
                self.raw = Some(Box::new(handler));
                true
            }
            other => {
                self.responder = other;
                false
            }
        }
    }

    /// Whether the handler took the connection over ([`upgrade_raw`](Self::upgrade_raw),
    /// [`upgrade_websocket`](Self::upgrade_websocket)), for the session to take it from here.
    #[inline]
    pub(crate) fn takes_over(&self) -> bool {
        self.raw.is_some() || self.upgrade.is_some()
    }

    pub(crate) fn take_raw(&mut self) -> Option<Box<dyn crate::raw::RawHandler>> {
        self.raw.take()
    }

    pub(crate) fn take_upgrade(&mut self) -> Option<PendingUpgrade> {
        self.upgrade.take()
    }

    /// Whether [`detach`](Self::detach) was called.
    pub(crate) fn is_detached(&self) -> bool {
        self.detached
    }

    /// Pauses the request, so that work it waits for (a password checked on the logical pool,
    /// a call to an authorization server) runs after [`Service::call`] returns, and the request
    /// then goes on where it stopped: [`Suspended::resume`] runs a closure with the request's
    /// context, from any thread, as `call` would have gone on (the next middleware, the
    /// handler), and answers `500` if it neither responded nor detached. Responses to
    /// pipelined HTTP/1.1 requests still go out in request order. For the work itself on the
    /// pool, see [`suspend_to_pool`](Self::suspend_to_pool) (ADR-109).
    ///
    /// The context the server keeps reads as detached once `call` returns. `None` (nothing
    /// changed) when the response was sent or taken, or the request was upgraded.
    ///
    /// A request whose body streams ([`BodyMode::Stream`]) is suspended with its body's reads
    /// held (ADR-159, akit A75), as [`BodyReads::hold`] holds them: the client is paced, and
    /// what was read already (on HTTP/1.1 at most one read's worth, on HTTP/2 and HTTP/3 at
    /// most the stream's flow-control window) is kept for the resumed context. Once
    /// [`Suspended::resume`]'s closure returns, the body goes to the sink it registered
    /// ([`on_body`](Self::on_body); a sink registered before suspending goes with the
    /// request): what was kept first, then the rest as it arrives, in order, and the reads go
    /// on. A handler that takes [`body_reads`](Self::body_reads) in the closure and holds them
    /// keeps them held until it lets them go. The resumed context lives until its body ended,
    /// as a streamed request's does, and is answered `500` then if it neither responded nor
    /// detached. A client that goes meanwhile runs [`on_gone`](Self::on_gone) as for any
    /// suspended request, and the body's sink is dropped. Dropped unresumed, the request is
    /// answered `500` and its body read and dropped. A context already resumed and taking its
    /// body cannot be suspended again (`None`); one suspended again inside the closure can.
    ///
    /// A resumed context may be suspended again (a second check). It cannot take the connection over
    /// ([`upgrade_websocket`](Self::upgrade_websocket), [`upgrade_raw`](Self::upgrade_raw)), as
    /// one run on the pool cannot.
    pub fn suspend(&mut self) -> Option<Suspended> {
        if self.upgrade.is_some() || self.raw.is_some() || self.detached || self.responder.is_none()
        {
            return None;
        }
        let relay = if self.streamed {
            match &self.relay {
                // Resumed and taking its body already: it stays.
                Some(RelaySide::Take(r)) if r.installed() => return None,
                // Suspended again inside `resume`'s closure: the same relay, still holding.
                Some(RelaySide::Take(_)) => match self.relay.take() {
                    Some(RelaySide::Take(r)) => Some(r),
                    _ => None,
                },
                Some(RelaySide::Feed(_)) => return None,
                None => {
                    let inner = self.reads_inner()?;
                    let r = Arc::new(Relay::new(inner));
                    self.relay = Some(RelaySide::Feed(r.clone()));
                    Some(r)
                }
            }
        } else {
            None
        };
        let responder = self.responder.take()?;
        self.detached = true;
        // The request moves whole, so the resumed context can change it (`req_mut`); the one the
        // server keeps reads as detached and is not asked for it again.
        let req = std::mem::replace(&mut self.req, ReqCell::Own(Request::new(Method::Get, "")));
        let ctx = Context {
            req,
            params: std::mem::take(&mut self.params),
            locals: std::mem::take(&mut self.locals),
            fin: std::mem::replace(&mut self.fin, Finish::new()),
            responder: Some(responder),
            status: self.status,
            detached: false,
            pooled: true,
            upgrade: None,
            raw: None,
            // A streamed body's sink goes with the request.
            sink: if relay.is_some() {
                self.sink.take()
            } else {
                None
            },
            route: self.route,
            streamed: relay.is_some(),
            reads: if relay.is_some() {
                self.reads.clone()
            } else {
                None
            },
            hooks: self.hooks.take(),
            relay: relay.map(RelaySide::Take),
            body_seen: self.body_seen,
            body_max: self.body_max,
            body_stopped: false,
            closes: false,
            stream_closes: false,
        };
        Some(Suspended(Some(Box::new(ctx))))
    }

    /// Suspends the request ([`suspend`](Self::suspend)) and runs `work` with it on the
    /// engine's logical pool, which resumes it when done. `false` when it cannot be suspended
    /// (nothing changed then, and the caller still has the request), or when the pool has no
    /// room: the request is answered `503` (`Retry-After: 1`) then, as
    /// [`detach_to_pool`](Self::detach_to_pool) answers it.
    pub fn suspend_to_pool(&mut self, work: impl FnOnce(Suspended) + Send + 'static) -> bool {
        let Some(exec) = self.executor() else {
            return false;
        };
        let Some(s) = self.suspend() else {
            return false;
        };
        crate::pool::queue_suspended(&exec, s, work)
    }

    /// Marks the context as run on the logical pool.
    pub(crate) fn set_pooled(&mut self) {
        self.pooled = true;
    }

    /// The pool handle of the connection the response goes to.
    pub(crate) fn out_executor(&self) -> Option<crate::pool::Executor> {
        use crate::pool::Executor;
        match self.responder.as_ref()? {
            Out::H1(r) => r.slot.conn().cloned().map(Executor::conn),
            Out::H2(r) => r.conn().map(Executor::conn),
            Out::Ext(e) => Some(Executor::ext(e.0.clone())),
        }
    }
}

/// Holds the reads of a streamed request body; see [`Context::body_reads`]. Cheap to clone and
/// usable from any thread.
#[derive(Clone)]
pub struct BodyReads {
    inner: ReadsInner,
    /// A request resumed after a suspension (ADR-159): its hold goes with the suspension's.
    relay: Option<Arc<Relay>>,
}

#[derive(Clone)]
enum ReadsInner {
    H1(Arc<H1Reads>),
    H2(crate::h2::H2Reads),
    Ext(crate::transport::SharedSink, u64),
}

impl std::fmt::Debug for BodyReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyReads").finish_non_exhaustive()
    }
}

impl BodyReads {
    /// Stops (`true`) or resumes (`false`) taking the body from the client.
    ///
    /// - HTTP/1.1 holds the connection's reads, and so the pipelined requests behind this one,
    ///   as it must. Bytes already read are still delivered (at most one read's worth), and the
    ///   body's timeout (`HttpConfig::body_timeout`) does not fire while reads are held; it
    ///   counts again from when they are let go. The hold ends with the body.
    /// - HTTP/2 stops giving the stream's flow-control window back, so the client stops once
    ///   the window it has is used (`H2Config`'s initial window); the other streams go on.
    /// - HTTP/3 holds the stream as the transport allows ([`ConnSink::hold_reads`]).
    ///
    /// [`ConnSink::hold_reads`]: crate::transport::ConnSink::hold_reads
    pub fn hold(&self, hold: bool) {
        match &self.relay {
            Some(r) => r.hold_by_handler(hold),
            None => self.inner.hold(hold),
        }
    }
}

impl ReadsInner {
    fn hold(&self, hold: bool) {
        match self {
            ReadsInner::H1(r) => r.hold(hold),
            ReadsInner::H2(r) => r.hold(hold),
            ReadsInner::Ext(s, tag) => s.get().hold_reads(*tag, hold),
        }
    }
}

/// HTTP/1: a request body's hold on its connection's reads.
pub(crate) struct H1Reads {
    conn: Arc<akio_core::ConnInner>,
    st: Mutex<ReadsSt>,
}

#[derive(Default)]
struct ReadsSt {
    held: bool,
    /// The body ended: no more holding.
    ended: bool,
    /// When the hold was last let go (the body timeout counts from then: ADR-231).
    let_go: Option<Instant>,
}

fn lock_reads(m: &Mutex<ReadsSt>) -> std::sync::MutexGuard<'_, ReadsSt> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl H1Reads {
    fn hold(&self, hold: bool) {
        let mut st = lock_reads(&self.st);
        if st.ended || st.held == hold {
            return;
        }
        st.held = hold;
        if !hold {
            st.let_go = Some(Instant::now());
        }
        self.conn.hold_reads(hold);
    }

    fn end(&self) {
        let mut st = lock_reads(&self.st);
        st.ended = true;
        if std::mem::replace(&mut st.held, false) {
            st.let_go = Some(Instant::now());
            self.conn.hold_reads(false);
        }
    }
}

/// Which side of a suspended streamed body's [`Relay`] a context is (ADR-159).
enum RelaySide {
    /// The context the server keeps and feeds the body to: it passes the body on.
    Feed(Arc<Relay>),
    /// The context suspended and resumed: it takes the body.
    Take(Arc<Relay>),
}

/// The body of a request suspended while it streams (ADR-159, akit A75): the server goes on
/// feeding the context it kept ([`RelaySide::Feed`]), which passes the body on to the context
/// resumed from the suspension ([`RelaySide::Take`]) once that one is installed here, and
/// keeps it until then. The suspension holds the body's reads, so what is kept is what was
/// read already: on HTTP/1.1 one read's worth, on HTTP/2 and HTTP/3 the stream's flow-control
/// window. The body reaches the resumed context's sink in order, from one thread at a time
/// (`busy`) and never under the lock: the server's thread as it arrives, the resuming thread
/// for what was kept.
pub(crate) struct Relay {
    reads: ReadsInner,
    st: Mutex<RelaySt>,
}

#[derive(Default)]
struct RelaySt {
    /// The hold the resumed context's handler asked for ([`BodyReads::hold`]).
    handler: bool,
    /// The suspension holds the reads: until the resumed context is installed.
    suspended: bool,
    /// Whether the reads are held now, as last applied (or being applied).
    held: bool,
    /// A thread applies a change to the hold now (outside the lock; it checks again after).
    applying: bool,
    /// Body bytes, and the body's end with its trailers, the resumed context has not had yet.
    buf: Vec<u8>,
    end: Option<Headers>,
    too_large: bool,
    /// The resumed context, installed and idle.
    ctx: Option<Box<Context>>,
    /// A sink that was being called when the request suspended inside it: it goes to the
    /// resumed context once that one is installed.
    pending_sink: Option<Sink>,
    /// The resumed context was installed (it takes the body from now on).
    installed: bool,
    /// A thread delivers to the resumed context now (it is out of `ctx`).
    busy: bool,
    /// Its body ended and was delivered; or the client went first: nothing more.
    done: bool,
}

fn lock_relay(m: &Mutex<RelaySt>) -> std::sync::MutexGuard<'_, RelaySt> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Relay {
    /// A relay whose suspension holds the reads, from now.
    fn new(reads: ReadsInner) -> Relay {
        let r = Relay {
            reads,
            st: Mutex::new(RelaySt {
                suspended: true,
                ..RelaySt::default()
            }),
        };
        r.apply();
        r
    }

    /// Holds or lets the reads go as the handler and the suspension ask. Never under the
    /// lock: letting them go may deliver what was held on this thread (HTTP/3), into
    /// [`push`](Self::push). One thread applies at a time and looks again after, so changes
    /// made meanwhile by others are applied, last one last.
    fn apply(&self) {
        loop {
            let want = {
                let mut st = lock_relay(&self.st);
                let want = st.handler || st.suspended;
                if st.applying || want == st.held {
                    return;
                }
                st.applying = true;
                st.held = want;
                want
            };
            self.reads.hold(want);
            let mut st = lock_relay(&self.st);
            st.applying = false;
            if (st.handler || st.suspended) == st.held {
                return;
            }
        }
    }

    fn hold_by_handler(&self, hold: bool) {
        lock_relay(&self.st).handler = hold;
        self.apply();
    }

    fn installed(&self) -> bool {
        lock_relay(&self.st).installed
    }

    /// The server feeds a piece of the body (or its end).
    fn push(&self, ev: BodyEvent<'_>) {
        let mut st = lock_relay(&self.st);
        if st.done {
            return;
        }
        if let Some(ctx) = st.ctx.take() {
            st.busy = true;
            drop(st);
            return self.drain(ctx, Some(ev));
        }
        // Not installed yet, or another thread delivers what was kept: kept, in order.
        match ev {
            BodyEvent::Chunk(d) => st.buf.extend_from_slice(d),
            BodyEvent::End(t) => st.end = Some(t.clone()),
            BodyEvent::TooLarge => st.too_large = true,
        }
    }

    /// The resumed context takes the body: what was kept, then the rest as it arrives; the
    /// suspension's hold on the reads ends.
    fn install(&self, mut ctx: Box<Context>) {
        {
            let mut st = lock_relay(&self.st);
            if st.done {
                // The client went: the context goes, unanswered.
                drop(st);
                return drop(ctx);
            }
            st.installed = true;
            st.busy = true;
            if ctx.sink.is_none() {
                ctx.sink = st.pending_sink.take();
            } else {
                st.pending_sink = None;
            }
        }
        self.drain(ctx, None);
        lock_relay(&self.st).suspended = false;
        self.apply();
    }

    /// A sink was being called when the request suspended inside it: keep it for the resumed
    /// context (installed already, or not yet).
    fn adopt_sink(&self, sink: Sink) {
        let mut st = lock_relay(&self.st);
        if st.done {
            return;
        }
        if let Some(mut ctx) = st.ctx.take() {
            if ctx.sink.is_none() {
                ctx.sink = Some(sink);
            }
            st.ctx = Some(ctx);
            return;
        }
        if st.pending_sink.is_none() {
            st.pending_sink = Some(sink);
        }
    }

    /// Gives the resumed context a sink that was handed over while a delivery was under way.
    fn attach_pending(&self, ctx: &mut Context) {
        if ctx.sink.is_none() {
            let sink = lock_relay(&self.st).pending_sink.take();
            if sink.is_some() {
                ctx.sink = sink;
            }
        }
    }

    /// Delivers `first`, then whatever was kept meanwhile, to `ctx` (this thread is `busy`),
    /// then parks it for the next piece; or, the body ended, answers it if it did not.
    fn drain(&self, mut ctx: Box<Context>, first: Option<BodyEvent<'_>>) {
        if let Some(ev) = first {
            let end = matches!(ev, BodyEvent::End(_) | BodyEvent::TooLarge);
            self.attach_pending(&mut ctx);
            ctx.deliver(ev);
            if end {
                return self.finish(ctx);
            }
        }
        loop {
            let (buf, end, too_large) = {
                let mut st = lock_relay(&self.st);
                if st.done {
                    st.busy = false;
                    drop(st);
                    return drop(ctx);
                }
                if ctx.sink.is_none() {
                    if let Some(sink) = st.pending_sink.take() {
                        ctx.sink = Some(sink);
                    }
                }
                if st.buf.is_empty() && st.end.is_none() && !st.too_large {
                    st.ctx = Some(ctx);
                    st.busy = false;
                    return;
                }
                (
                    std::mem::take(&mut st.buf),
                    st.end.take(),
                    std::mem::take(&mut st.too_large),
                )
            };
            if !buf.is_empty() {
                ctx.deliver(BodyEvent::Chunk(&buf));
            }
            if too_large {
                ctx.deliver(BodyEvent::TooLarge);
                return self.finish(ctx);
            }
            if let Some(t) = end {
                ctx.deliver(BodyEvent::End(&t));
                return self.finish(ctx);
            }
        }
    }

    /// The body ended at the resumed context: answered `500` unless it responded or detached.
    fn finish(&self, mut ctx: Box<Context>) {
        {
            let mut st = lock_relay(&self.st);
            st.done = true;
            st.busy = false;
            st.pending_sink = None;
        }
        if !ctx.responded() && !ctx.detached {
            ctx.respond(Response::text(500, "handler did not respond"));
        }
    }

    /// The server's side went before the body ended (the connection closed, the stream was
    /// reset): the body never completes; the resumed context, once installed, is dropped with
    /// its sink, as a streamed request's is.
    fn cut(&self) {
        let ctx = {
            let mut st = lock_relay(&self.st);
            if st.done || st.end.is_some() {
                return;
            }
            st.done = true;
            st.buf = Vec::new();
            st.pending_sink = None;
            st.ctx.take()
        };
        drop(ctx);
    }
}

/// A request paused by [`Context::suspend`], to go on later from any thread with
/// [`resume`](Self::resume). Dropping it unresumed answers the request `500`.
pub struct Suspended(Option<Box<Context>>);

impl std::fmt::Debug for Suspended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Suspended").finish_non_exhaustive()
    }
}

impl Suspended {
    /// Puts the request under a deadline (akit A296, ADR-195): `on_expiry` gets it once
    /// `after` has passed, unless the returned [`Deadline`](crate::Deadline) was
    /// [`take`](crate::Deadline::take)n first, by the code that finishes it. `on_expiry` runs on
    /// akio-http's timer thread and must be quick: answer, as `s.resume(|ctx| ctx.text(503,
    /// "timed out"))` does (the response goes out on the connection's thread).
    ///
    /// ```no_run
    /// # fn demo(ctx: &mut akio_http::Context) {
    /// use std::time::Duration;
    /// let Some(s) = ctx.suspend() else { return };
    /// let d = s.deadline(Duration::from_secs(5), |s| s.resume(|ctx| ctx.text(503, "timed out")));
    /// std::thread::spawn(move || {
    ///     let page = "the slow work's result";
    ///     if let Some(s) = d.take() {
    ///         s.resume(|ctx| ctx.text(200, page));
    ///     }
    /// });
    /// # }
    /// ```
    pub fn deadline(
        self,
        after: Duration,
        on_expiry: impl FnOnce(Suspended) + Send + 'static,
    ) -> crate::Deadline<Suspended> {
        crate::Deadline::new(self, after, on_expiry)
    }

    /// The request.
    pub fn req(&self) -> &Request {
        // Always set until resumed or dropped, which take `self`.
        match &self.0 {
            Some(ctx) => ctx.req(),
            None => &EMPTY_REQUEST,
        }
    }

    /// Goes on with the request: runs `f` with its context on this thread, then answers `500`
    /// if `f` neither responded nor detached it.
    pub fn resume(mut self, f: impl FnOnce(&mut Context)) {
        if let Some(mut ctx) = self.0.take() {
            f(&mut ctx);
            go_on(ctx);
        }
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        if let Some(mut ctx) = self.0.take() {
            finish_suspended(&mut ctx);
            go_on(ctx);
        }
    }
}

/// A resumed context goes on: one whose body streams takes it now (ADR-159), and is answered
/// at its end; any other is answered now.
fn go_on(mut ctx: Box<Context>) {
    match &ctx.relay {
        Some(RelaySide::Take(r)) => r.clone().install(ctx),
        _ => finish_suspended(&mut ctx),
    }
}

fn finish_suspended(ctx: &mut Context) {
    if !ctx.responded() && !ctx.detached {
        ctx.respond(Response::text(500, "handler did not respond"));
    }
}

/// What [`Suspended::req`] gives in a state it cannot be seen in.
static EMPTY_REQUEST: std::sync::LazyLock<Request> =
    std::sync::LazyLock::new(|| Request::new(Method::Get, ""));

/// A request whose response will be sent later; see [`Context::detach`]. Dropping it without
/// responding closes the connection.
pub struct Detached {
    /// Ends the request's hooks: when the response goes, or [`End::Gone`] when dropped first.
    end: EndGuard,
    req: Arc<Request>,
    /// Boxed (and only when there are parameters) to keep `Detached` small.
    params: Option<Box<crate::router::Params>>,
    /// Boxed, and only when it holds something (ADR-229): a response without filters, extra
    /// headers, hooks, span or observer, the usual detached one, carries 8 bytes for it, not
    /// 208. A request waiting on a timer holds its `Detached` all that time.
    fin: Option<Box<Finish>>,
    responder: Out,
}

impl std::fmt::Debug for Detached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Detached").finish_non_exhaustive()
    }
}

impl Detached {
    /// Puts the request under a deadline, as [`Suspended::deadline`] does (akit A296,
    /// ADR-195): `on_expiry` gets it once `after` has passed, unless the returned
    /// [`Deadline`](crate::Deadline) was [`take`](crate::Deadline::take)n first. `on_expiry`
    /// runs on akio-http's timer thread and must be quick (`d.respond(..)`).
    pub fn deadline(
        self,
        after: Duration,
        on_expiry: impl FnOnce(Detached) + Send + 'static,
    ) -> crate::Deadline<Detached> {
        crate::Deadline::new(self, after, on_expiry)
    }

    /// The request.
    pub fn req(&self) -> &Request {
        &self.req
    }

    /// The request, shared: for work that runs apart from the response (`Files`' disk work,
    /// which a timeout may answer meanwhile).
    pub(crate) fn req_arc(&self) -> Arc<Request> {
        self.req.clone()
    }

    /// A route parameter, percent-decoded (see [`Context::param`]).
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.as_ref()?.get(name, self.req.path())
    }

    /// A route parameter as sent (see [`Context::param_raw`]).
    pub fn param_raw(&self, name: &str) -> Option<&str> {
        self.params.as_ref()?.raw(name, self.req.path())
    }

    /// Calls `f` once if the client goes before the response is finished, as
    /// [`Context::on_gone`] says; replaces an earlier `f` (one registered on the context too).
    pub fn on_gone(&mut self, f: impl FnOnce() + Send + 'static) {
        self.with_hooks(|h| h.set_gone(Box::new(f)));
    }

    /// Calls `f` once when the request is done with, as [`Context::on_end`] says (ADR-127); with
    /// the hooks registered on the context, in order.
    pub fn on_end(&mut self, f: impl FnOnce(End) + Send + 'static) {
        self.with_hooks(|h| h.add_end(Box::new(f)));
    }

    /// Runs `add` with the request's hooks (the context's, or new ones), then has its
    /// transport tell the client's going.
    fn with_hooks(&mut self, add: impl FnOnce(&Hooks)) {
        let h = self.end.0.get_or_insert_with(Arc::default);
        add(h);
        h.watch(&mut self.responder);
    }

    /// Sends the response. Safe from any thread.
    pub fn respond(mut self, resp: Response) {
        let end = std::mem::take(&mut self.end);
        match self.fin.take() {
            None => {
                // Fast path: no filters, extra headers, timing, span, observer, or async hooks.
                self.responder.deliver(resp, &self.req, end);
            }
            Some(mut fin) => {
                let mut req = ReqSrc::Arc(&self.req);
                self.responder.send(resp, &mut fin, &mut req, end);
            }
        }
        // Recycle the request's target/header storage onto this thread's spare buffers when
        // nothing else shares it (the common case for `ctx.after` / delayed responses).
        if let Ok(mut r) = Arc::try_unwrap(self.req) {
            let _ = SPARE_H1_REQUEST.try_with(|c| {
                if let Some(mut spare) = c.take() {
                    if spare.target.capacity() == 0 && r.target.capacity() <= SPARE_TARGET_MAX {
                        r.target.clear();
                        spare.target = r.target;
                    }
                    if spare.headers.is_empty() {
                        r.headers.clear_for_reuse();
                        spare.headers = r.headers;
                    }
                    c.set(Some(spare));
                } else {
                    if r.target.capacity() <= SPARE_TARGET_MAX && r.target.capacity() != 0 {
                        r.target.clear();
                        SPARE_TARGET.set(r.target);
                    }
                    r.headers.recycle(Spare::Req);
                }
            });
        }
    }

    /// Starts a streamed response, as [`Context::stream_response`] does, from any thread.
    pub fn stream_response(self, status: u16, headers: Headers) -> Option<BodyStream> {
        let mut head = Response::new(status);
        head.headers = headers;
        self.stream_head(head)
    }

    /// [`stream_response`](Self::stream_response) with the head as a [`Response`]:
    /// [`Context::stream_head`] from any thread.
    pub fn stream_head(mut self, head: Response) -> Option<BodyStream> {
        let end = std::mem::take(&mut self.end);
        let mut req = ReqSrc::Arc(&self.req);
        let mut fin = self.fin.take().map_or_else(Finish::new, |f| *f);
        start_stream(self.responder, &mut fin, &mut req, head, end)
    }
}

fn start_stream(
    out: Out,
    fin: &mut Finish,
    req: &mut ReqSrc<'_>,
    head: Response,
    end: EndGuard,
) -> Option<BodyStream> {
    let mut resp = Response::new(head.status);
    resp.headers = head.headers;
    resp.no_date = head.no_date;
    resp.streaming = true;
    // The filters run first, on the head as it would go: the compress middleware's picks the
    // body's coding (and drops a length it changes). An HTTP/1 body of a length given goes
    // framed by it (akit A35); `open_stream` settles the framing once they ran.
    if is_chunked(&out) && !bodyless(resp.status) && h1_length(&resp).is_none() {
        resp.headers.set("Transfer-Encoding", "chunked");
    }
    if fin.asyncs.is_some() && req.get().method != Method::Connect {
        return send_async(out, resp, fin, req, end, true).1;
    }
    fin.apply(&mut resp, req.get());
    open_stream(out, resp, req.get(), end)
}

/// The length a streamed HTTP/1 response's head gives its body (akit A35): its
/// `Content-Length`, every value of which must parse and agree, unless the head is chunked
/// already or its status has no body.
fn h1_length(resp: &Response) -> Option<u64> {
    if bodyless(resp.status) || resp.headers.get("transfer-encoding").is_some() {
        return None;
    }
    let mut len = None;
    for v in resp.headers.get_all("content-length") {
        let n = crate::parse::content_length(v.trim())?;
        if len.is_some_and(|l| l != n) {
            return None;
        }
        len = Some(n);
    }
    len
}

/// A status whose response has no body.
fn bodyless(status: u16) -> bool {
    status < 200 || status == 204 || status == 304
}

/// Sends `resp` through the held heads and body filters registered for it (ADR-128): the
/// ordinary response filters and the extra headers first, then each held head in turn, then the
/// outer filters, then the head goes, and the body through the filters. `streamed`: `resp` is
/// the head of a streamed response, whose stream is returned (the writer's side of the first
/// gate, written before the head goes). A whole response through body filters goes as a streamed
/// one, without `Content-Length`. Returns the status the ordinary filters left.
fn send_async(
    out: Out,
    mut resp: Response,
    fin: &mut Finish,
    req: &mut ReqSrc<'_>,
    end: EndGuard,
    streamed: bool,
) -> (u16, Option<BodyStream>) {
    let mut fin = std::mem::replace(fin, Finish::new());
    let Asyncs { holds, mut filters } = fin.asyncs.take().map(|a| *a).unwrap_or_default();
    let head = req.get().method == Method::Head;
    // A body to filter goes as a stream: the response filters see a streamed head (the
    // compress middleware's picks a stream coding, applied to what the filters let out).
    let converted = !streamed && !filters.is_empty() && !head && !bodyless(resp.status);
    if converted {
        resp.streaming = true;
        resp.headers.remove("Content-Length");
    }
    fin.apply_inner(&mut resp, req.get());
    let status = resp.status;
    if head || bodyless(status) {
        filters.clear();
    }
    let converted = converted && !filters.is_empty();
    if !converted && !streamed {
        // Sent whole: undo the conversion when a filter made the response bodyless.
        resp.streaming = false;
    }
    let body_filtered = !filters.is_empty();
    let mut filters = filters.into_iter();
    let mut front = None;
    let mut writer = None;
    let mut file = None;
    if streamed || converted {
        let gate = Gate::new(filters.next());
        if converted {
            resp.headers.remove("Content-Length");
            file = resp.file.take();
            if file.is_some() {
                writer = Some(BodyStream::gated(&gate));
            } else {
                let trailers = resp.trailers.take().unwrap_or_default();
                let preload = match resp.shared.take() {
                    Some(s) => s.to_vec(),
                    None => std::mem::take(&mut resp.body),
                };
                gate.preload(preload, trailers);
            }
        }
        if streamed {
            writer = Some(BodyStream::gated(&gate));
        }
        front = Some(gate);
    }
    let going = Going {
        out,
        fin,
        req: req.arc(),
        end,
        holds: holds.into_iter(),
        body_filtered,
        filters: filters.collect(),
        front,
        file,
        writer: if streamed { None } else { writer.take() },
    };
    going.advance(resp);
    (status, if streamed { writer } else { None })
}

/// A response between its head settling and going (ADR-128).
struct Going {
    out: Out,
    /// What is left of the finish: the outer filters and the time header.
    fin: Finish,
    req: Arc<Request>,
    end: EndGuard,
    /// The held heads still to go through.
    holds: std::vec::IntoIter<(Duration, HoldHook)>,
    /// The body goes through body filters, which may change its length.
    body_filtered: bool,
    /// The body filters after the first (which is the front gate's).
    filters: Vec<Box<dyn BodyFilter>>,
    /// The gate the body is written to, for a streamed (or converted) response.
    front: Option<Arc<Gate>>,
    /// A whole response's file body, read into `writer` once the head went.
    file: Option<crate::message::FileBody>,
    writer: Option<BodyStream>,
}

/// Past this, a held head has no deadline (an `Instant` that far would overflow).
const HOLD_FOREVER: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

impl Going {
    /// Goes through the next held head, or sends the head.
    fn advance(mut self, resp: Response) {
        let Some((timeout, hook)) = self.holds.next() else {
            return self.go(resp);
        };
        let req = self.req.clone();
        let cell = Arc::new(Mutex::new(Some(self)));
        if timeout < HOLD_FOREVER {
            let w = Arc::downgrade(&cell);
            crate::timer::after(timeout, move || {
                if let Some(c) = w.upgrade() {
                    let g = c.lock().unwrap_or_else(PoisonError::into_inner).take();
                    drop(c);
                    if let Some(g) = g {
                        g.cut();
                    }
                }
            });
        }
        hook(
            HeldHead {
                resp: Some(resp),
                cell: Some(cell),
            },
            &req,
        );
    }

    /// The head goes, after the outer filters; then the body, through the filters.
    fn go(mut self, mut resp: Response) {
        let req = self.req.clone();
        self.fin.apply(&mut resp, &req);
        let Some(front) = self.front.take() else {
            self.out.deliver(resp, &req, self.end);
            return;
        };
        if front.failed() {
            // The handler gave the stream up, or wrote past the bound, while the head was held.
            return self.out.cut();
        }
        resp.streaming = true;
        resp.body = Vec::new();
        if self.body_filtered {
            // What the filters let out has a length of its own.
            resp.headers.remove("Content-Length");
        }
        if is_chunked(&self.out) && h1_length(&resp).is_none() {
            resp.headers.set("Transfer-Encoding", "chunked");
        }
        let Some(mut s) = open_stream(self.out, resp, &req, self.end) else {
            front.fail();
            return;
        };
        for f in self.filters.into_iter().rev() {
            s = BodyStream::gated(&Gate::opened(f, s));
        }
        front.open(s);
        if let (Some(file), Some(stream)) = (self.file.take(), self.writer.take()) {
            if req.method == Method::Head || file.len == 0 {
                stream.finish();
                return;
            }
            FilePump {
                stream,
                file: file.file,
                offset: file.offset,
                left: file.len,
            }
            .submit();
        }
    }

    /// Cuts the response: its connection closed or stream reset, its request ended
    /// [`End::Gone`].
    fn cut(self) {
        if let Some(f) = &self.front {
            f.fail();
        }
        self.out.cut();
    }

    /// Sends `resp` in place of the held response, whole, after the outer filters.
    fn replace(mut self, mut resp: Response) {
        if let Some(f) = self.front.take() {
            f.fail();
        }
        let req = self.req.clone();
        self.fin.apply(&mut resp, &req);
        self.out.deliver(resp, &req, self.end);
    }
}

/// A response's head held back while work elsewhere decides on it
/// ([`Context::hold_response_head`], ADR-128): a WebAssembly plugin's
/// `proxy_on_response_headers` on its pool, say. Change its fields, then
/// [`resume`](Self::resume) it, from any thread; [`respond`](Self::respond) replaces the
/// response, [`fail`](Self::fail) cuts it. Dropped unresumed, it fails the response.
pub struct HeldHead {
    /// Always set until resumed, replaced or failed.
    resp: Option<Response>,
    /// The rest of the response; taken by whichever comes first of the hook's answer and the
    /// deadline.
    cell: Option<Arc<Mutex<Option<Going>>>>,
}

impl std::fmt::Debug for HeldHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldHead")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}

impl HeldHead {
    /// The response's status.
    pub fn status(&self) -> u16 {
        self.resp.as_ref().map_or(0, |r| r.status)
    }

    /// The response's header fields.
    pub fn headers(&self) -> &Headers {
        static NONE: std::sync::LazyLock<Headers> = std::sync::LazyLock::new(Headers::new);
        self.resp.as_ref().map_or(&NONE, |r| &r.headers)
    }

    /// The response's header fields, to change. The framing is the server's: a changed
    /// `Content-Length` or `Transfer-Encoding` is the caller's to keep true.
    pub fn headers_mut(&mut self) -> &mut Headers {
        let r = self.resp.get_or_insert_with(|| Response::new(500));
        &mut r.headers
    }

    /// The body of a response sent whole, as the response filters left it; `None` when it is
    /// streamed, a file, or goes through body filters ([`Context::add_body_filter`]), which see it.
    pub fn body(&self) -> Option<&[u8]> {
        let r = self.resp.as_ref()?;
        (!r.streaming && r.file.is_none()).then_some(r.body_bytes())
    }

    /// Whether the response is still to go: `false` once the deadline cut it.
    pub fn is_live(&self) -> bool {
        self.cell
            .as_ref()
            .is_some_and(|c| c.lock().unwrap_or_else(PoisonError::into_inner).is_some())
    }

    fn take(&mut self) -> Option<(Going, Response)> {
        let cell = self.cell.take()?;
        let g = cell.lock().unwrap_or_else(PoisonError::into_inner).take()?;
        Some((g, self.resp.take()?))
    }

    /// Lets the response go on, its head as changed: through the next held head, or to the
    /// client, its body through the body filters. Nothing once the deadline cut it.
    pub fn resume(mut self) {
        if let Some((g, resp)) = self.take() {
            g.advance(resp);
        }
    }

    /// Sends `resp` in place of the held response, whole, after the outer response filters
    /// (and through no held head or body filter): a plugin's local response. What the handler
    /// writes to a streamed response's body meanwhile fails. Nothing once the deadline cut it.
    pub fn respond(mut self, resp: Response) {
        if let Some((g, _)) = self.take() {
            g.replace(resp);
        }
    }

    /// Fails the response: its HTTP/1 connection is closed, its HTTP/2 or HTTP/3 stream reset,
    /// and the request ends [`End::Gone`].
    pub fn fail(mut self) {
        if let Some((g, _)) = self.take() {
            g.cut();
        }
    }
}

impl Drop for HeldHead {
    fn drop(&mut self) {
        if let Some((g, _)) = self.take() {
            g.cut();
        }
    }
}

/// A streamed body to `out` is chunked: keep-alive HTTP/1.1.
fn is_chunked(out: &Out) -> bool {
    matches!(out, Out::H1(r) if r.version == Version::Http11 && r.keep_alive)
}

/// [`start_stream`] once the filters ran: the stream of `resp`, a streamed head.
///
/// On HTTP/1 its framing settles here: a head the filters left a `Content-Length` (and no
/// coding, which changes the length) is framed by it (akit A35), else it is chunked on a
/// keep-alive HTTP/1.1 connection, else delimited by the connection's close.
fn open_stream(out: Out, mut resp: Response, req: &Request, end: EndGuard) -> Option<BodyStream> {
    if resp.stream_coding.is_some() {
        // Encoded, the body is not the length given.
        resp.headers.remove("Content-Length");
    }
    // A HEAD answer has the coding's headers and no body to encode.
    let coder = resp
        .stream_coding
        .take()
        .filter(|_| req.method != Method::Head)
        .map(|c| Box::new(Mutex::new(StreamEncoder::new(c))));
    // Kept by the stream until it ends (`Response::keep_until_sent`).
    let kept = resp.take_kept();
    // A HEAD answer sends no body to see. A stream that does not start drops the tap, which
    // tells it the body was cut.
    let tap = resp
        .tap
        .take()
        .filter(|_| req.method != Method::Head)
        .and_then(|t| t.take())
        .map(Box::new);
    let inner = match out {
        Out::H1(r) => {
            let no_body = bodyless(resp.status);
            if no_body {
                // A bodyless status has no framing and no body: drop a coding a filter set.
                resp.headers.remove("Transfer-Encoding");
            }
            let len = h1_length(&resp);
            let chunked = !no_body
                && (resp.headers.get("transfer-encoding").is_some()
                    || (len.is_none() && r.version == Version::Http11 && r.keep_alive));
            if chunked {
                if resp.headers.get("transfer-encoding").is_none() {
                    resp.headers.set("Transfer-Encoding", "chunked");
                }
                // Not beside `Transfer-Encoding` (RFC 9112, 6.3).
                resp.headers.remove("Content-Length");
            }
            // A response with no framing is delimited by closing the connection: it cannot
            // stay alive (HTTP/1.0 cannot chunk; a bodyless or HEAD response has no body to
            // frame).
            let framed = chunked || len.is_some() || no_body || r.head_only;
            let keep_alive = r.keep_alive && framed;
            let mut head = Vec::with_capacity(192);
            let close = resp.encode(r.version, keep_alive, r.head_only, &mut head);
            Inner::H1 {
                conn: r.slot.conn().cloned(),
                gone: r.gone,
                stream: r.slot.stream(head),
                chunked,
                keep_alive: keep_alive && !close,
                close_asked: close,
                // A bodyless status sends no body and no chunked terminator, as a HEAD does.
                head_only: r.head_only || no_body,
                left: len.map(std::sync::atomic::AtomicU64::new),
            }
        }
        Out::H2(r) => Inner::H2(r.start_stream(resp)?),
        Out::Ext(r) => Inner::Ext(r.start_stream(resp)?),
    };
    Some(BodyStream {
        inner,
        coder,
        tap,
        kept,
        end,
    })
}

/// A response body being written in pieces; see [`Context::stream_response`].
pub struct BodyStream {
    inner: Inner,
    /// The content coding's encoder (ADR-074); the lock also keeps concurrent writes in the
    /// order they are encoded.
    coder: Option<Box<Mutex<StreamEncoder>>>,
    /// What sees the body as it is sent (ADR-116).
    tap: Option<Box<crate::tap::StreamTap>>,
    /// What a response filter kept until the body is sent (ADR-112), dropped with the stream.
    #[allow(dead_code, reason = "kept for its drop")]
    kept: Option<Arc<crate::message::Kept>>,
    /// Ends the request's hooks once finished, [`End::Gone`] when dropped unfinished.
    end: EndGuard,
}

impl std::fmt::Debug for BodyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyStream").finish_non_exhaustive()
    }
}

enum Inner {
    H1 {
        /// For [`BodyStream::on_drain`].
        conn: Option<Arc<akio_core::ConnInner>>,
        /// [`Context::on_gone`]'s callback is registered (under the response's number),
        /// forgotten when finished.
        gone: bool,
        stream: ResponseStream,
        chunked: bool,
        keep_alive: bool,
        /// The head's `Connection` field says `close` (akit A24): once the response is done,
        /// the connection reads no more.
        close_asked: bool,
        head_only: bool,
        /// Framed by its length (akit A35): the bytes still to write.
        left: Option<std::sync::atomic::AtomicU64>,
    },
    H2(H2Stream),
    Ext(Box<dyn crate::transport::BodySink>),
    /// Through held heads and body filters (ADR-128) to the response's own stream.
    Gate(GateHandle),
}

impl BodyStream {
    /// The writer's side of `gate`.
    fn gated(gate: &Arc<Gate>) -> BodyStream {
        BodyStream {
            inner: Inner::Gate(GateHandle(Some(gate.clone()))),
            coder: None,
            tap: None,
            kept: None,
            end: EndGuard::default(),
        }
    }

    /// Appends body bytes. `Err` means the connection is gone or too far behind: stop producing.
    ///
    /// When the response is compressed, the bytes are encoded and the encoder flushed, so that
    /// the client can decode everything written so far: each write goes out as it is made.
    pub fn write(&self, data: &[u8]) -> akio_core::Result<()> {
        match &self.coder {
            None => self.send(data),
            Some(_) if data.is_empty() => Ok(()),
            Some(c) => {
                let mut c = c.lock().unwrap_or_else(PoisonError::into_inner);
                self.send(c.encode(data, false))
            }
        }
    }

    /// Writes `data`, as encoded, to the transport, and shows it to the tap.
    fn send(&self, data: &[u8]) -> akio_core::Result<()> {
        let r = self.inner.write(data);
        if let Some(t) = &self.tap {
            t.wrote(data, r.is_ok());
        }
        r
    }

    /// The encoder's last output, written before the stream ends. Returns whether that write
    /// failed: the caller then closes an HTTP/1 connection instead of leaving its framing
    /// unfinished.
    fn end_coding(&mut self) -> bool {
        if let Some(c) = self.coder.take() {
            let mut c = c.into_inner().unwrap_or_else(PoisonError::into_inner);
            return self.send(c.encode(&[], true)).is_err();
        }
        false
    }

    /// Tells the tap how the body ended.
    fn end_tap(&mut self, end: crate::TapEnd) {
        if let Some(t) = self.tap.take() {
            t.end(end);
        }
    }

    /// Gives the body up unfinished: as dropping it, and on HTTP/3 the stream reset (ADR-128).
    pub(crate) fn cut(self) {
        if let Inner::Ext(s) = self.inner {
            s.reset();
        }
    }

    /// Bytes written but not yet on the wire, for pacing the producer. On HTTP/2, the stream's
    /// bytes not framed yet plus the connection's send queue, which holds every stream's frames
    /// (ADR-240).
    pub fn queued_bytes(&self) -> usize {
        match &self.inner {
            Inner::H1 { stream, .. } => stream.queued_bytes(),
            Inner::H2(s) => s.queued_bytes(),
            Inner::Ext(s) => s.queued_bytes(),
            Inner::Gate(g) => g.gate().map_or(0, |g| g.queued_bytes()),
        }
    }

    /// Calls `f` once [`queued_bytes`](Self::queued_bytes) is down to nothing (ADR-101), or
    /// when the connection (or stream) is gone, to resume a producer paused while the client
    /// was behind. Runs `f` at once, on this thread, when nothing is queued; otherwise on the
    /// connection's I/O thread. Replaces an earlier waiter.
    ///
    /// - HTTP/1.1: the connection's send queue is empty (one waiter per connection, as
    ///   `akio_core::Conn::on_drain`).
    /// - HTTP/2: the stream's queued bytes were all framed, as its flow-control window allowed,
    ///   and the connection's send queue is down to its `write_high_watermark` (ADR-240).
    /// - HTTP/3: as the transport says ([`BodySink::on_drain`]).
    ///
    /// [`BodySink::on_drain`]: crate::transport::BodySink::on_drain
    pub fn on_drain(&self, f: impl FnOnce() + Send + 'static) {
        match &self.inner {
            Inner::H1 { conn: Some(c), .. } => c.on_drain(Box::new(f)),
            Inner::H1 { conn: None, .. } => f(),
            Inner::H2(s) => s.on_drain(Box::new(f)),
            Inner::Ext(s) => s.on_drain(Box::new(f)),
            Inner::Gate(g) => match g.gate() {
                Some(g) => g.on_drain(Box::new(f)),
                None => f(),
            },
        }
    }

    /// Completes the body (the final chunk) and lets later responses go out.
    ///
    /// An HTTP/1 body framed by its `Content-Length` (akit A35) that was not written in full
    /// is cut instead: the connection closes once what was written is out, as for a body cut
    /// short, its tap hears [`TapEnd::Cut`](crate::TapEnd::Cut) and its request ends
    /// [`End::Gone`].
    pub fn finish(mut self) {
        let force_close = self.end_coding();
        if self.inner.short() {
            self.end_tap(crate::TapEnd::Cut);
            return self.inner.finish(force_close);
        }
        self.end_tap(crate::TapEnd::Finished);
        self.inner.finish(force_close);
        self.end.sent();
    }

    /// Like [`finish`](Self::finish), with trailer fields after the body (HTTP/2 trailers, or
    /// the chunked trailer section on HTTP/1.1; an HTTP/1 body framed by its length or by the
    /// connection's close has none, and they are dropped).
    pub fn finish_with_trailers(mut self, trailers: Headers) {
        let force_close = self.end_coding();
        if self.inner.short() {
            self.end_tap(crate::TapEnd::Cut);
            return self.inner.finish(force_close);
        }
        self.end_tap(crate::TapEnd::Trailers);
        self.inner.finish_with_trailers(trailers, force_close);
        self.end.sent();
    }
}

impl Inner {
    fn write(&self, data: &[u8]) -> akio_core::Result<()> {
        match self {
            Inner::H1 {
                stream,
                chunked,
                head_only,
                left,
                ..
            } => {
                if data.is_empty() || *head_only {
                    return Ok(());
                }
                if let Some(left) = left {
                    // Framed by its length: a write past it is refused whole (akit A35).
                    let n = data.len() as u64;
                    // A compare-exchange loop rather than `fetch_update`, which newer
                    // compilers deprecate (its replacement is newer than the MSRV).
                    let mut l = left.load(Ordering::Acquire);
                    loop {
                        let Some(rest) = l.checked_sub(n) else {
                            return Err(akio_core::Error::Io(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "write past the response's Content-Length",
                            )));
                        };
                        match left.compare_exchange_weak(
                            l,
                            rest,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(cur) => l = cur,
                        }
                    }
                    return stream.write_slice(data);
                }
                if *chunked {
                    let (hdr, len) = chunk_size_buf(data.len());
                    stream.write_slices(&hdr[..len], data, b"\r\n")
                } else {
                    stream.write_slice(data)
                }
            }
            Inner::H2(s) => s.write(data),
            Inner::Ext(s) => s.write(data),
            Inner::Gate(g) => match g.gate() {
                Some(g) => g.write(data),
                None => Err(akio_core::Error::Closed),
            },
        }
    }

    /// An HTTP/1 body framed by its length, not written in full (akit A35).
    fn short(&self) -> bool {
        match self {
            Inner::H1 {
                left: Some(left),
                head_only: false,
                ..
            } => left.load(Ordering::Acquire) > 0,
            _ => false,
        }
    }

    fn finish(self, force_close: bool) {
        match self {
            Inner::H1 {
                conn,
                gone,
                stream,
                chunked,
                keep_alive,
                close_asked,
                head_only,
                left,
            } => {
                forget_gone(conn.as_ref(), gone, stream.seq());
                let mut close = force_close || !keep_alive;
                if chunked && !head_only && stream.write(b"0\r\n\r\n".to_vec()).is_err() {
                    close = true;
                }
                let short = !head_only && left.is_some_and(|l| l.into_inner() > 0);
                stop_reads(conn.as_ref(), close_asked);
                stream.finish(close || short);
            }
            Inner::H2(s) => s.finish(),
            Inner::Ext(s) => s.finish(None),
            Inner::Gate(g) => g.finish(Headers::new()),
        }
    }

    fn finish_with_trailers(self, trailers: Headers, force_close: bool) {
        match self {
            Inner::H1 {
                conn,
                gone,
                stream,
                chunked,
                keep_alive,
                close_asked,
                head_only,
                ..
            } => {
                forget_gone(conn.as_ref(), gone, stream.seq());
                stop_reads(conn.as_ref(), close_asked);
                let mut close = force_close || !keep_alive;
                if chunked && !head_only {
                    let mut t = Vec::with_capacity(64);
                    t.extend_from_slice(b"0\r\n");
                    for (n, v) in trailers.iter() {
                        if !crate::parse::is_token(n) {
                            continue;
                        }
                        t.extend_from_slice(n.as_bytes());
                        t.extend_from_slice(b": ");
                        t.extend(v.bytes().filter(|b| *b != b'\r' && *b != b'\n'));
                        t.extend_from_slice(b"\r\n");
                    }
                    t.extend_from_slice(b"\r\n");
                    if stream.write(t).is_err() {
                        close = true;
                    }
                }
                stream.finish(close);
            }
            Inner::H2(s) => s.finish_with(Some(trailers)),
            Inner::Ext(s) => s.finish(Some(trailers)),
            Inner::Gate(g) => g.finish(trailers),
        }
    }
}

/// The response, done, asked to close the connection (akit A24): it reads no more.
fn stop_reads(conn: Option<&Arc<akio_core::ConnInner>>, close_asked: bool) {
    if let (Some(c), true) = (conn, close_asked) {
        c.hold_reads(true);
    }
}

/// The response is finished: the connection's close no longer means the client went early.
fn forget_gone(conn: Option<&Arc<akio_core::ConnInner>>, gone: bool, seq: u64) {
    if let (Some(c), true) = (conn, gone) {
        c.forget_peer_gone(seq);
    }
}

/// Formats a chunk-size line (`<hex>\r\n`) for `n` bytes onto a stack buffer, returning the
/// buffer and used length.
pub(crate) fn chunk_size_buf(n: usize) -> ([u8; 18], usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 18];
    let digits = ((usize::BITS - n.leading_zeros()).div_ceil(4)).max(1) as usize;
    for i in 0..digits {
        buf[i] = HEX[(n >> ((digits - 1 - i) * 4)) & 15];
    }
    buf[digits] = b'\r';
    buf[digits + 1] = b'\n';
    (buf, digits + 2)
}

/// Appends a chunk-size line (`<hex>\r\n`) for `n` bytes.
#[cfg(test)]
pub(crate) fn push_chunk_size(out: &mut Vec<u8>, n: usize) {
    let (buf, len) = chunk_size_buf(n);
    out.extend_from_slice(&buf[..len]);
}

#[cfg(test)]
mod tests {
    #[test]
    fn chunk_size_lines() {
        for n in [
            0usize,
            1,
            9,
            10,
            15,
            16,
            255,
            256,
            4096,
            65_535,
            1 << 20,
            usize::MAX,
        ] {
            let mut out = Vec::new();
            super::push_chunk_size(&mut out, n);
            assert_eq!(out, format!("{n:x}\r\n").into_bytes(), "{n}");
        }
    }
}
#[cfg(test)]
#[test]
fn responders_stay_small() {
    // `Context` is boxed per request on HTTP/2: a larger `Out` measurably costs (ADR-025).
    assert_eq!(size_of::<Option<Out>>(), 24);
    assert_eq!(size_of::<ExtOut>(), 16);
}
