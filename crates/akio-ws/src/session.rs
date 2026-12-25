//! The WebSocket connection driver and the application-facing types.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use akio_buf::SharedBuf;
use akio_core::{ConnInner, Error, Result};
use akio_crypto::rand::ChaChaRng;

/// A transport other than a TCP connection that carries a WebSocket connection's bytes (an
/// HTTP/3 request stream for RFC 9220). Used by akio-h3; `#[doc(hidden)]`, outside the semver
/// promise.
#[doc(hidden)]
pub trait WsLink: Send + Sync + 'static {
    /// Queues bytes (whole frames) for the peer; `Err` when the transport is gone.
    fn send(&self, data: Vec<u8>) -> Result<()>;
    /// Ends the transport once what is queued is out (the server side after a close frame).
    fn close_after_send(&self);
    /// Ends the transport now (the client after its close timeout, or the peer went away).
    fn close(&self);
    /// Ends the transport at once, dropping what is queued, and resets it where it can be
    /// ([`WsSender::abort`]); the session is told (`on_transport_closed`) on its own thread.
    /// Default: [`close`](Self::close).
    fn abort(&self) {
        self.close();
    }
    /// Whether the transport can still send.
    fn is_open(&self) -> bool;
    /// Bytes queued but not yet sent.
    fn queued_bytes(&self) -> usize;
    /// Holds (`true`) or resumes (`false`) reading the transport: the stream's flow-control
    /// window is not given back while held ([`WsSender::hold_reads`]). Default: nothing.
    fn hold_reads(&self, _hold: bool) {}
    /// Calls `f` once what is queued is out (at once if nothing is), or when the transport goes
    /// ([`WsSender::on_drain`]); replaces an earlier waiter. Default: at once.
    fn on_drain(&self, f: Box<dyn FnOnce() + Send>) {
        f();
    }
    /// The peer's address. Default: `None`.
    fn peer_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// Where a session's frames go: a TCP (or TLS) connection, or another transport.
#[derive(Clone)]
enum Link {
    Tcp(Arc<ConnInner>),
    Ext(Arc<dyn WsLink>),
}

enum WeakLink {
    Tcp(std::sync::Weak<ConnInner>),
    Ext(std::sync::Weak<dyn WsLink>),
}

impl Link {
    fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Link::Tcp(c) => c.send(data),
            Link::Ext(l) => l.send(data.to_vec()),
        }
    }

    fn send_owned(&self, data: Vec<u8>) -> Result<()> {
        match self {
            Link::Tcp(c) => c.send_owned(data),
            Link::Ext(l) => l.send(data),
        }
    }

    fn send_shared(&self, data: SharedBuf) -> Result<()> {
        match self {
            Link::Tcp(c) => c.send_shared(data),
            Link::Ext(l) => l.send(data[..].to_vec()),
        }
    }

    fn close_after_send(&self) {
        match self {
            Link::Tcp(c) => c.close_after_send(),
            Link::Ext(l) => l.close_after_send(),
        }
    }

    fn abort(&self) {
        match self {
            // Unsent bytes are dropped; `on_close` follows on the I/O thread.
            Link::Tcp(c) => c.close(),
            Link::Ext(l) => l.abort(),
        }
    }

    fn is_open(&self) -> bool {
        match self {
            Link::Tcp(c) => c.is_open(),
            Link::Ext(l) => l.is_open(),
        }
    }

    fn queued_bytes(&self) -> usize {
        match self {
            Link::Tcp(c) => c.queued_bytes(),
            Link::Ext(l) => l.queued_bytes(),
        }
    }

    fn hold_reads(&self, hold: bool) {
        match self {
            Link::Tcp(c) => c.hold_reads(hold),
            Link::Ext(l) => l.hold_reads(hold),
        }
    }

    fn on_drain(&self, f: Box<dyn FnOnce() + Send>) {
        match self {
            Link::Tcp(c) => c.on_drain(f),
            Link::Ext(l) => l.on_drain(f),
        }
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Link::Tcp(c) => Some(c.peer_addr()),
            Link::Ext(l) => l.peer_addr(),
        }
    }

    fn downgrade(&self) -> WeakLink {
        match self {
            Link::Tcp(c) => WeakLink::Tcp(Arc::downgrade(c)),
            Link::Ext(l) => WeakLink::Ext(Arc::downgrade(l)),
        }
    }
}

impl WeakLink {
    fn close(&self) {
        match self {
            WeakLink::Tcp(w) => {
                if let Some(c) = w.upgrade() {
                    c.close();
                }
            }
            WeakLink::Ext(w) => {
                if let Some(l) = w.upgrade() {
                    l.close();
                }
            }
        }
    }
}

use crate::{
    deflate::{Deflater, PmdParams},
    protocol::{
        Decoder, EventRef, Opcode, Role, close_payload, encode_frame, encode_frame_masked,
        frame_header,
    },
};

/// A complete WebSocket message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// UTF-8 text.
    Text(String),
    /// Binary data.
    Binary(Vec<u8>),
}

/// A complete WebSocket message borrowed from the connection's buffers, valid for the
/// [`WsHandler::on_message_ref`] call only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageRef<'a> {
    /// UTF-8 text.
    Text(&'a str),
    /// Binary data.
    Binary(&'a [u8]),
}

impl MessageRef<'_> {
    /// An owned copy.
    pub fn to_message(self) -> Message {
        match self {
            MessageRef::Text(t) => Message::Text(t.to_owned()),
            MessageRef::Binary(b) => Message::Binary(b.to_vec()),
        }
    }

    /// The payload bytes.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            MessageRef::Text(t) => t.as_bytes(),
            MessageRef::Binary(b) => b,
        }
    }
}

/// Application callbacks for one WebSocket connection. They run on the connection's I/O thread
/// and must not block; keep a clone of the [`WsSender`] to answer from other threads.
pub trait WsHandler: Send + 'static {
    /// The handshake finished; the connection is ready.
    fn on_open(&mut self, _ws: &WsSender) {}

    /// A complete message arrived, owned. Called by the default
    /// [`on_message_ref`](Self::on_message_ref), which copies the message out of the
    /// connection's buffers; a handler that overrides `on_message_ref` need not implement this.
    fn on_message(&mut self, _ws: &WsSender, _msg: Message) {}

    /// A complete message arrived, borrowed from the connection's buffers for this call (rule
    /// 5): implement this instead of [`on_message`](Self::on_message) to handle a message
    /// without allocating, copying out only what is kept. The default calls `on_message` with
    /// an owned copy.
    fn on_message_ref(&mut self, ws: &WsSender, msg: MessageRef<'_>) {
        self.on_message(ws, msg.to_message());
    }

    /// A pong arrived (answering a [`WsSender::ping`]).
    fn on_pong(&mut self, _ws: &WsSender, _payload: &[u8]) {}

    /// The connection ended, exactly once. `code` is the peer's close status, the status this
    /// side closed with after a protocol error, or 1006 when the transport dropped without a
    /// close handshake.
    fn on_close(&mut self, _code: Option<u16>, _reason: &str) {}
}

/// Options for a WebSocket connection.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WsConfig {
    /// Largest message accepted, after decompression; larger ones close with 1009.
    pub max_message_bytes: usize,
    /// Offer `permessage-deflate` when the client does.
    pub permessage_deflate: bool,
    /// Messages shorter than this are sent uncompressed even when compression is negotiated.
    pub compress_min_bytes: usize,
}

impl Default for WsConfig {
    fn default() -> Self {
        WsConfig {
            max_message_bytes: 16 << 20,
            permessage_deflate: true,
            compress_min_bytes: 128,
        }
    }
}

struct Tx {
    /// Negotiated `permessage-deflate` parameters `(no_context_takeover, window_bits)` for lazy
    /// deflater allocation on the first compressed send.
    pmd: Option<(bool, u8)>,
    deflater: Option<Deflater>,
    compress_min: usize,
    /// Client side: frames are masked with keys from this generator.
    mask: Option<MaskGen>,
    /// Client side: after the close handshake, how long to wait for the server to close the TCP
    /// connection before closing it from this side.
    close_timeout: Duration,
    /// The subprotocol agreed in the handshake (client side).
    protocol: Option<String>,
}

/// Frames up to this size go through a reused per-thread scratch buffer and are sent with one
/// copy into the connection's (pooled) queue, so a message costs no allocation; larger ones are
/// encoded into a buffer of their own that the connection queues without copying it again.
const SCRATCH_MAX: usize = 64 << 10;

thread_local! {
    /// Frame encoding and compression output buffers, per thread rather than per connection so
    /// idle connections hold nothing. Taken out while in use: a re-entrant send (from a drain
    /// callback) just starts from an empty buffer.
    static BUFS: std::cell::Cell<(Vec<u8>, Vec<u8>)> = const { std::cell::Cell::new((Vec::new(), Vec::new())) };
}

/// Runs `f` with the thread's (scratch, compression) buffers and puts them back, dropping any
/// that grew past [`SCRATCH_MAX`].
fn with_bufs<R>(f: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>) -> R) -> R {
    let (mut a, mut b) = BUFS.with(|c| c.take());
    let r = f(&mut a, &mut b);
    if a.capacity() > 2 * SCRATCH_MAX {
        a = Vec::new();
    }
    if b.capacity() > 2 * SCRATCH_MAX {
        b = Vec::new();
    }
    BUFS.with(|c| c.set((a, b)));
    r
}

/// Appends one frame to `out`, masked when `mask` hands out keys (client side).
fn put_frame(
    mask: Option<&mut MaskGen>,
    op: Opcode,
    fin: bool,
    rsv1: bool,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    match mask {
        Some(m) => {
            let key = m.next_key()?;
            encode_frame_masked(op, fin, rsv1, payload, key, out);
        }
        None => {
            let (h, n) = frame_header(op, fin, rsv1, payload.len(), None);
            out.extend_from_slice(&h[..n]);
            out.extend_from_slice(payload);
        }
    }
    Ok(())
}

impl Tx {
    /// Encodes the frames of one message (`frame` payload bytes each, 0: one frame; `body`
    /// already compressed when `rsv1`) and sends them on `conn`.
    fn send_frames(
        &mut self,
        conn: &Link,
        op: Opcode,
        rsv1: bool,
        body: &[u8],
        frame: usize,
        scratch: &mut Vec<u8>,
    ) -> Result<()> {
        let mask = &mut self.mask;
        let frame = if frame == 0 { body.len().max(1) } else { frame };
        let frames = body.len().div_ceil(frame).max(1);
        let total = body.len() + 14 * frames;
        let mut own;
        let out: &mut Vec<u8> = if total <= SCRATCH_MAX {
            scratch.clear();
            scratch
        } else {
            own = Vec::with_capacity(total);
            &mut own
        };
        if body.is_empty() {
            put_frame(mask.as_mut(), op, true, rsv1, body, out)?;
        } else {
            for (i, piece) in body.chunks(frame).enumerate() {
                let first = i == 0;
                put_frame(
                    mask.as_mut(),
                    if first { op } else { Opcode::Continue },
                    i + 1 == frames,
                    rsv1 && first,
                    piece,
                    out,
                )?;
            }
        }
        if total <= SCRATCH_MAX {
            conn.send(out)
        } else {
            conn.send_owned(std::mem::take(out))
        }
    }

    /// Sends one control frame (payload already at most 125 bytes) from a stack buffer.
    fn send_control(&mut self, conn: &Link, op: Opcode, payload: &[u8]) -> Result<()> {
        let payload = &payload[..payload.len().min(125)];
        let key = match self.mask.as_mut() {
            Some(m) => Some(m.next_key()?),
            None => None,
        };
        let (h, n) = frame_header(op, true, false, payload.len(), key);
        let mut buf = [0u8; 14 + 125];
        buf[..n].copy_from_slice(&h[..n]);
        buf[n..n + payload.len()].copy_from_slice(payload);
        if let Some(k) = key {
            crate::protocol::unmask(&mut buf[n..n + payload.len()], k, 0);
        }
        conn.send(&buf[..n + payload.len()])
    }
}

/// Masking keys: a ChaCha20 generator seeded from the operating system's random source, one
/// per connection (RFC 6455 section 10.3 asks for unpredictable keys; they only protect
/// against cache poisoning by a peer that could predict them). If the OS source is unavailable
/// no predictable key is produced: sends fail.
enum MaskGen {
    Rng(ChaChaRng),
    Unavailable,
}

impl MaskGen {
    fn new() -> io::Result<MaskGen> {
        Ok(MaskGen::Rng(ChaChaRng::from_os()?))
    }

    fn failed() -> MaskGen {
        MaskGen::Unavailable
    }

    fn next_key(&mut self) -> Result<[u8; 4]> {
        match self {
            MaskGen::Rng(rng) => Ok(rng.next_u32().to_ne_bytes()),
            MaskGen::Unavailable => Err(Error::Io(io::Error::other(
                "OS random source unavailable for WebSocket mask keys",
            ))),
        }
    }
}

/// Sends on a WebSocket connection. Cheap to clone, usable from any thread; frames from different
/// threads never interleave.
#[derive(Clone)]
pub struct WsSender {
    conn: Link,
    tx: Arc<TxShared>,
}

/// A sender's state, shared by its clones.
struct TxShared {
    /// A close frame was sent (or the transport went away): sends fail. Set under `m`; read
    /// without it by the lock-free path, where the connection's own write lock keeps a data
    /// frame from following the close frame (`ConnInner::send_then_close`).
    closed: AtomicBool,
    /// [`WsSender::abort`] ended the connection: nothing more is delivered to the handler.
    aborted: AtomicBool,
    /// A server over TCP with no compression: unfragmented messages are sent without taking
    /// `m` (nothing in `Tx` is needed to encode them, and the connection orders the frames).
    plain: bool,
    /// Plain senders: the session's I/O thread is inside `on_data`, collecting what its handler
    /// sends into the thread's [`BATCH`]. A hint read without a lock; `late.on` decides.
    batching: AtomicBool,
    /// What other threads send while the batch is open, sent right after it.
    late: Mutex<Late>,
    /// `late.bytes.len()`, read without the lock by [`WsSender::queued_bytes`].
    late_len: AtomicUsize,
    /// Optional resolved peer address (e.g. from a PROXY protocol header on an HTTP/1 upgrade),
    /// overriding `Link::Tcp`'s socket peer address.
    peer: Option<SocketAddr>,
    m: Mutex<Tx>,
}

/// Output of other threads held back while the session's I/O thread collects a batch, so that
/// nothing caused by a message the handler sent can overtake it.
///
/// It is bounded by the connection's own queue (akit A305): the late bytes, the batch's
/// reservation and what the connection holds stay within the connection's `max_queued_bytes`,
/// so a send past that is refused with `Overloaded` as the connection would refuse it, and
/// everything accepted joins the connection's queue when the batch ends
/// (`ConnInner::send_admitted`, refused only by a connection already closing). While the batch
/// is open, whatever its owner sends to the connection goes through this lock and leaves the
/// late bytes their room.
#[derive(Default)]
struct Late {
    /// The batch is open: other threads queue here.
    on: bool,
    /// Encoded frames.
    bytes: Vec<u8>,
    /// Bytes of the connection's queue the batch may fill without taking this lock
    /// (`Batch::room`).
    reserved: usize,
    /// A close requested meanwhile: status, reason, and whether to drop the transport.
    close: Option<(Option<u16>, String, bool)>,
    /// A drain waiter set while late bytes were held: handed to the connection once they joined
    /// its queue.
    drain: Option<Box<dyn FnOnce() + Send>>,
}

/// Most output a handler's batch collects before it goes to the connection in the middle of a
/// read (and the most kept allocated per thread).
const BATCH_MAX: usize = 64 << 10;

/// A plain session's output while its `on_data` runs on this thread: no lock per message, one
/// send to the connection per read.
struct Batch {
    /// The session's `TxShared` address; 0: no batch open.
    owner: usize,
    /// Bytes `buf` may hold: the batch's reservation (`Late::reserved`), at most `BATCH_MAX` of
    /// the room the connection's queue had beyond the late bytes when it was taken.
    room: usize,
    buf: Vec<u8>,
}

/// The most bytes [`encode_plain`] writes for `len` payload bytes in frames of `frame` (0: one).
fn plain_len(len: usize, frame: usize) -> usize {
    let frames = if frame == 0 || len == 0 {
        1
    } else {
        len.div_ceil(frame)
    };
    len + frames * 10
}

thread_local! {
    static BATCH: std::cell::RefCell<Batch> = const {
        std::cell::RefCell::new(Batch { owner: 0, room: 0, buf: Vec::new() })
    };
}

/// Encodes an uncompressed, unmasked message as frames of at most `frame` payload bytes (0: one).
fn encode_plain(op: Opcode, payload: &[u8], frame: usize, out: &mut Vec<u8>) {
    if payload.is_empty() {
        let _ = put_frame(None, op, true, false, payload, out);
        return;
    }
    let frame = if frame == 0 { payload.len() } else { frame };
    let frames = payload.len().div_ceil(frame);
    for (i, piece) in payload.chunks(frame).enumerate() {
        let first = i == 0;
        let _ = put_frame(
            None,
            if first { op } else { Opcode::Continue },
            i + 1 == frames,
            false,
            piece,
            out,
        );
    }
}

/// Ends a batch when `on_data` returns or unwinds. It borrows the session's sender: a clone
/// would cost two reference counts up and down per read.
struct BatchGuard<'a>(&'a WsSender);

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.0.end_batch();
    }
}

impl std::fmt::Debug for WsSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsSender").finish_non_exhaustive()
    }
}

/// A message encoded once, to be sent to many connections ([`WsSender::send_prepared`]). It is
/// sent uncompressed, which every peer accepts.
#[derive(Debug, Clone)]
pub struct PreparedMessage {
    frame: SharedBuf,
}

impl PreparedMessage {
    /// A text message.
    pub fn text(text: &str) -> PreparedMessage {
        PreparedMessage::new(Opcode::Text, text.as_bytes())
    }

    /// A binary message.
    pub fn binary(data: &[u8]) -> PreparedMessage {
        PreparedMessage::new(Opcode::Binary, data)
    }

    fn new(op: Opcode, payload: &[u8]) -> PreparedMessage {
        let mut out = Vec::with_capacity(payload.len() + 10);
        encode_frame(op, true, false, payload, &mut out);
        PreparedMessage {
            frame: SharedBuf::from(out),
        }
    }
}

impl WsSender {
    fn new(
        conn: Link,
        pmd: Option<(bool, u8)>,
        compress_min: usize,
        peer: Option<SocketAddr>,
    ) -> WsSender {
        WsSender::with_plain(conn, pmd, compress_min, true, peer)
    }

    /// `plain`: whether the lock-free path may be used at all (not on the client side, which
    /// masks every frame with keys from `Tx`).
    fn with_plain(
        conn: Link,
        pmd: Option<(bool, u8)>,
        compress_min: usize,
        plain: bool,
        peer: Option<SocketAddr>,
    ) -> WsSender {
        let plain = plain && pmd.is_none() && matches!(conn, Link::Tcp(_));
        WsSender {
            conn,
            tx: Arc::new(TxShared {
                closed: AtomicBool::new(false),
                aborted: AtomicBool::new(false),
                plain,
                batching: AtomicBool::new(false),
                late: Mutex::new(Late::default()),
                late_len: AtomicUsize::new(0),
                peer,
                m: Mutex::new(Tx {
                    pmd,
                    deflater: None,
                    compress_min,
                    mask: None,
                    close_timeout: Duration::ZERO,
                    protocol: None,
                }),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tx> {
        self.tx.m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn closed(&self) -> bool {
        self.tx.closed.load(Ordering::Acquire)
    }

    fn id(&self) -> usize {
        Arc::as_ptr(&self.tx) as usize
    }

    fn late_lock(&self) -> std::sync::MutexGuard<'_, Late> {
        self.tx.late.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether this thread is collecting this sender's batch (inside its session's `on_data`).
    fn is_owner(&self) -> bool {
        let id = self.id();
        BATCH.with(|b| b.borrow().owner == id)
    }

    /// I/O thread, start of `on_data`: opens the batch of a plain session. Returns whether it did.
    fn begin_batch(&self) -> bool {
        if !self.tx.plain {
            return false;
        }
        if !matches!(self.conn, Link::Tcp(_)) {
            return false;
        }
        let id = self.id();
        // The connection's room is read before the late lock: its write lock is held across
        // other threads' direct writes, and a read waiting for one under the late lock held up
        // every late sender behind it.
        let room = self.tcp().send_room();
        let mut l = self.late_lock();
        l.on = true;
        self.tx.batching.store(true, Ordering::Release);
        BATCH.with(|b| {
            let mut b = b.borrow_mut();
            b.owner = id;
            b.buf.clear();
            b.room = BATCH_MAX.min(room.saturating_sub(l.bytes.len()));
            l.reserved = b.room;
        });
        true
    }

    /// The connection of a plain sender.
    fn tcp(&self) -> &Arc<ConnInner> {
        match &self.conn {
            Link::Tcp(c) => c,
            Link::Ext(_) => unreachable!("plain sessions are TCP"),
        }
    }

    /// Owner, with the late lock held: takes the batch's reservation (again), at most
    /// `BATCH_MAX` of the room the connection's queue has beyond the late bytes. Returns that
    /// room.
    fn reserve(&self, b: &mut Batch, l: &mut Late) -> usize {
        let free = self.tcp().send_room().saturating_sub(l.bytes.len());
        b.room = BATCH_MAX.min(free);
        l.reserved = b.room;
        free
    }

    /// Owner, with the late lock held: sends the batch collected so far to the connection (it
    /// fit the reservation, so only a closing connection refuses it) and reserves again; the
    /// batch stays open. Returns the room left beyond the late bytes.
    fn flush_batch(&self, b: &mut Batch, l: &mut Late) -> Result<usize> {
        let r = if b.buf.is_empty() {
            Ok(())
        } else {
            self.tcp().send_admitted(&b.buf)
        };
        b.buf.clear();
        let free = self.reserve(b, l);
        r.map(|()| free)
    }

    /// Owner, with the late lock held: what other threads sent so far joins the connection's
    /// queue. It was accepted against the room it leaves, so only a connection already closing
    /// refuses it, and the session hears of that end (`on_close`).
    fn send_late(&self, l: &mut Late) {
        if l.bytes.is_empty() {
            return;
        }
        let _ = self.tcp().send_admitted(&l.bytes);
        l.bytes.clear();
        if l.bytes.capacity() > BATCH_MAX {
            l.bytes = Vec::new();
        }
        self.tx.late_len.store(0, Ordering::Release);
    }

    /// The owner's path for what does not go through the batch (a control frame, a fragmented
    /// or prepared message of at most `len` bytes): the batch is sent first, then `send` runs
    /// under the late lock, refused with `Overloaded` past the room the late bytes leave. `None`
    /// when this thread does not own this sender's batch.
    fn owner_send(&self, len: usize, send: impl FnOnce() -> Result<()>) -> Option<Result<()>> {
        if !self.is_owner() {
            return None;
        }
        let mut l = self.late_lock();
        BATCH.with(|b| {
            let mut b = b.borrow_mut();
            let free = match self.flush_batch(&mut b, &mut l) {
                Ok(free) => free,
                Err(e) => return Some(Err(e)),
            };
            if self.closed() {
                return Some(Err(Error::Closed));
            }
            if len > free {
                return Some(Err(Error::Overloaded));
            }
            let r = send();
            self.reserve(&mut b, &mut l);
            Some(r)
        })
    }

    /// The owner's path for an unfragmented message: appended to the batch. `None` when this
    /// thread does not own this sender's batch. Inlined into the senders: a short message that
    /// fits the reservation (an echo) costs the append and nothing else.
    #[inline]
    fn batch_send(&self, op: Opcode, payload: &[u8]) -> Option<Result<()>> {
        let id = self.id();
        BATCH.with(|b| {
            let mut b = b.borrow_mut();
            if b.owner != id {
                return None;
            }
            if self.closed() {
                return Some(Err(Error::Closed));
            }
            let len = payload.len();
            if len < 126 && b.buf.len() + 2 + len <= b.room {
                // The header of a short unmasked frame is two bytes: FIN and the opcode, and
                // the length.
                b.buf.reserve(2 + len);
                b.buf.extend_from_slice(&[0x80 | op as u8, len as u8]);
                b.buf.extend_from_slice(payload);
                return Some(Ok(()));
            }
            Some(self.batch_send_long(&mut b, op, payload))
        })
    }

    /// [`batch_send`](Self::batch_send) for a message of 126 bytes or more, or one past the
    /// batch's reservation.
    #[inline(never)]
    fn batch_send_long(&self, b: &mut Batch, op: Opcode, payload: &[u8]) -> Result<()> {
        let (h, n) = frame_header(op, true, false, payload.len(), None);
        let need = n + payload.len();
        if b.buf.len() + need > b.room {
            // The reservation is used up: send the batch and reserve again, with what other
            // threads sent late counted.
            let mut l = self.late_lock();
            let free = self.flush_batch(b, &mut l)?;
            if need > b.room {
                if need > free {
                    return Err(Error::Overloaded);
                }
                // Too large for a batch: send it as is (under the late lock, so it cannot
                // take the late bytes' room), and reserve again.
                let r = self.tcp().send_parts(&h[..n], payload);
                self.reserve(b, &mut l);
                return r;
            }
        }
        b.buf.reserve(need);
        // Constant lengths, so the header is stored inline rather than through memcpy.
        match n {
            2 => b.buf.extend_from_slice(&h[..2]),
            4 => b.buf.extend_from_slice(&h[..4]),
            _ => b.buf.extend_from_slice(&h[..n]),
        }
        b.buf.extend_from_slice(payload);
        Ok(())
    }

    /// Another thread's path while the batch is open: `out` encodes the frames into the late
    /// queue. `None` when no batch is open (or this thread owns it): send as usual.
    fn late_send(&self, len: usize, out: impl FnOnce(&mut Vec<u8>)) -> Option<Result<()>> {
        if !self.tx.batching.load(Ordering::Acquire) || self.is_owner() {
            return None;
        }
        let mut l = self.late_lock();
        if !l.on {
            return None;
        }
        let c = self.tcp();
        if self.closed() || !c.is_open() {
            return Some(Err(Error::Closed));
        }
        // The connection's queue takes it beyond what is late and what the batch reserved, as
        // it would take it directly (`len` is at least what `out` writes).
        if l.bytes.len() + l.reserved + len > c.send_room() {
            return Some(Err(Error::Overloaded));
        }
        out(&mut l.bytes);
        self.tx.late_len.store(l.bytes.len(), Ordering::Release);
        Some(Ok(()))
    }

    /// I/O thread, end of `on_data` (or unwinding out of it): sends the batch, then what other
    /// threads sent meanwhile, then their close if one came, and closes the batch; a drain
    /// waiter set meanwhile goes to the connection. The hint is cleared last, under the lock,
    /// so a sender that sees it clear finds everything before it already queued.
    fn end_batch(&self) {
        let mut l = self.late_lock();
        BATCH.with(|b| {
            let mut b = b.borrow_mut();
            if !b.buf.is_empty() {
                // Within the batch's reservation: only a closing connection refuses it. It is
                // the read's last output, so with nothing queued it goes out now, without the
                // copy into the queue (ADR-207).
                let _ = self.tcp().send_admitted_last(&b.buf);
                b.buf.clear();
            }
            b.owner = 0;
            if b.buf.capacity() > BATCH_MAX {
                b.buf = Vec::new();
            }
        });
        self.send_late(&mut l);
        if let Some((code, reason, drop_tcp)) = l.close.take() {
            self.send_close_frame(code, &reason, drop_tcp);
        }
        l.on = false;
        l.reserved = 0;
        self.tx.batching.store(false, Ordering::Release);
        let drain = l.drain.take();
        drop(l);
        if let Some(f) = drain {
            self.conn.on_drain(f);
        }
    }

    /// Plain senders: the close frame and the close in one step (`closed` already set).
    fn send_close_frame(&self, code: Option<u16>, reason: &str, _drop_tcp: bool) {
        let Link::Tcp(c) = &self.conn else {
            return;
        };
        let payload = match code {
            Some(c) => close_payload(c, reason),
            None => Vec::new(),
        };
        let len = payload.len().min(125);
        let (h, n) = frame_header(Opcode::Close, true, false, len, None);
        let mut f = [0u8; 2 + 125];
        f[..n].copy_from_slice(&h[..n]);
        f[n..n + len].copy_from_slice(&payload[..len]);
        if c.send_then_close(&f[..n + len]).is_err() {
            c.close_after_send();
        }
    }

    /// Sends one message, split into frames of at most `frame` payload bytes (0: one frame).
    /// The batch's path is inlined into the senders; the rest is [`send_other`](Self::send_other).
    #[inline]
    fn send_data(&self, op: Opcode, payload: &[u8], frame: usize) -> Result<()> {
        if self.tx.plain && frame == 0 {
            if let Some(r) = self.batch_send(op, payload) {
                return r;
            }
        }
        self.send_other(op, payload, frame)
    }

    /// [`send_data`](Self::send_data) outside the batch: from another thread, fragmented,
    /// compressed or masked.
    #[inline(never)]
    fn send_other(&self, op: Opcode, payload: &[u8], frame: usize) -> Result<()> {
        if self.tx.plain {
            let len = plain_len(payload.len(), frame);
            if frame != 0 {
                if let Some(r) = self.owner_send(len, || self.send_locked(op, payload, frame)) {
                    return r;
                }
            }
            if let Some(r) = self.late_send(len, |out| {
                encode_plain(op, payload, frame, out);
            }) {
                return r;
            }
            if frame == 0 {
                if let Link::Tcp(c) = &self.conn {
                    // No compression or masking: the header is all there is to encode, and the
                    // connection's write lock alone keeps frames whole and in order.
                    if self.closed() {
                        return Err(Error::Closed);
                    }
                    let (h, n) = frame_header(op, true, false, payload.len(), None);
                    return c.send_parts(&h[..n], payload);
                }
            }
        }
        self.send_locked(op, payload, frame)
    }

    /// [`send_data`](Self::send_data) under the sender's lock: compressed, masked or fragmented.
    fn send_locked(&self, op: Opcode, payload: &[u8], frame: usize) -> Result<()> {
        // The lock is held across the send so compressed frames, whose compressor state depends
        // on order, reach the wire in the order they were compressed.
        let mut tx = self.lock();
        if self.closed() {
            return Err(Error::Closed);
        }
        let tx = &mut *tx;
        with_bufs(|scratch, zout| {
            let compressed = if payload.len() >= tx.compress_min {
                if let Some((no_ctx, wbits)) = tx.pmd {
                    let d = tx
                        .deflater
                        .get_or_insert_with(|| Deflater::new(no_ctx, wbits));
                    d.deflate_into(payload, zout);
                    true
                } else {
                    false
                }
            } else {
                false
            };
            let body: &[u8] = if compressed { zout } else { payload };
            tx.send_frames(&self.conn, op, compressed, body, frame, scratch)
        })
    }

    /// Sends a text message.
    #[inline]
    pub fn send_text(&self, text: &str) -> Result<()> {
        self.send_data(Opcode::Text, text.as_bytes(), 0)
    }

    /// Sends a binary message.
    #[inline]
    pub fn send_binary(&self, data: &[u8]) -> Result<()> {
        self.send_data(Opcode::Binary, data, 0)
    }

    /// Sends a text message as a sequence of frames of at most `frame_bytes` payload each
    /// (after compression, when negotiated). The frames leave together; this is about the wire
    /// format (for peers or intermediaries with frame size limits), not streaming.
    pub fn send_text_fragmented(&self, text: &str, frame_bytes: usize) -> Result<()> {
        self.send_data(Opcode::Text, text.as_bytes(), frame_bytes.max(1))
    }

    /// Binary counterpart of [`send_text_fragmented`](Self::send_text_fragmented).
    pub fn send_binary_fragmented(&self, data: &[u8], frame_bytes: usize) -> Result<()> {
        self.send_data(Opcode::Binary, data, frame_bytes.max(1))
    }

    /// Sends a message prepared once for many connections.
    pub fn send_prepared(&self, m: &PreparedMessage) -> Result<()> {
        if self.tx.plain {
            let f = &m.frame[..];
            if let Some(r) = self.owner_send(f.len(), || self.send_prepared_locked(m)) {
                return r;
            }
            if let Some(r) = self.late_send(f.len(), |out| out.extend_from_slice(f)) {
                return r;
            }
        }
        self.send_prepared_locked(m)
    }

    fn send_prepared_locked(&self, m: &PreparedMessage) -> Result<()> {
        let mut tx = self.lock();
        if self.closed() {
            return Err(Error::Closed);
        }
        if tx.mask.is_some() {
            // A client must mask every frame with a fresh key: re-encode the payload.
            let f = &m.frame[..];
            let at = match f[1] & 0x7f {
                126 => 4,
                127 => 10,
                _ => 2,
            };
            let op = if f[0] & 0x0f == Opcode::Text as u8 {
                Opcode::Text
            } else {
                Opcode::Binary
            };
            return with_bufs(|scratch, _| {
                tx.send_frames(&self.conn, op, false, &f[at..], 0, scratch)
            });
        }
        // Held across the send for ordering against compressed frames, like `send_data`.
        self.conn.send_shared(m.frame.clone())
    }

    fn control(&self, op: Opcode, payload: &[u8]) -> Result<()> {
        if self.tx.plain {
            let p = &payload[..payload.len().min(125)];
            if let Some(r) = self.owner_send(p.len() + 2, || self.control_locked(op, payload)) {
                return r;
            }
            if let Some(r) = self.late_send(p.len() + 2, |out| encode_plain(op, p, 0, out)) {
                return r;
            }
        }
        self.control_locked(op, payload)
    }

    fn control_locked(&self, op: Opcode, payload: &[u8]) -> Result<()> {
        let mut tx = self.lock();
        if self.closed() {
            return Err(Error::Closed);
        }
        tx.send_control(&self.conn, op, payload)
    }

    /// Sends a ping; the answer arrives in [`WsHandler::on_pong`].
    pub fn ping(&self, payload: &[u8]) -> Result<()> {
        self.control(Opcode::Ping, payload)
    }

    /// Sends an unsolicited pong.
    pub fn pong(&self, payload: &[u8]) -> Result<()> {
        self.control(Opcode::Pong, payload)
    }

    /// Starts the close handshake with `code` and `reason`; later sends fail. A server closes
    /// the connection once the frame is written. A client waits for the server's close frame
    /// (reported to [`WsHandler::on_close`]) and for the server to end the TCP connection, as
    /// RFC 6455 section 7.1.1 asks, up to the dial options' `close_timeout`.
    pub fn close(&self, code: u16, reason: &str) {
        self.close_with(Some(code), reason, false);
    }

    /// Ends the WebSocket at once, without a close frame: what is queued for the peer and not
    /// yet written is dropped, and the transport is closed now (the TCP or TLS connection's
    /// `close`; over HTTP/2 the stream reset with `CANCEL`, over HTTP/3 with
    /// `H3_REQUEST_CANCELLED` both ways). For a link that failed, a peer kicked or a service
    /// stopping, where [`close`](Self::close) would first send everything queued and, on a
    /// client, wait for the peer. Later sends fail with `Closed`, and no message reaches the
    /// handler after it (an abort inside a callback drops the rest of that read).
    /// [`WsHandler::on_close`] follows with 1006 on the connection's I/O thread (over HTTP/3,
    /// the QUIC connection's), unless a close handshake already ended the session; drain
    /// waiters run. Callable from any thread, from the handler's callbacks too, and after
    /// [`close`](Self::close) (cutting its handshake short); nothing once the transport is gone.
    pub fn abort(&self) {
        self.tx.aborted.store(true, Ordering::Release);
        self.tx.closed.store(true, Ordering::Release);
        if self.tx.plain {
            // What the handler's batch or other threads collected is not sent.
            let id = self.id();
            BATCH.with(|b| {
                let mut b = b.borrow_mut();
                if b.owner == id {
                    b.buf.clear();
                }
            });
            let drain = {
                let mut l = self.late_lock();
                l.bytes.clear();
                self.tx.late_len.store(0, Ordering::Release);
                l.close = None;
                l.drain.take()
            };
            self.conn.abort();
            if let Some(f) = drain {
                // The connection is closing: it runs at once.
                self.conn.on_drain(f);
            }
            return;
        }
        self.conn.abort();
    }

    fn aborted(&self) -> bool {
        self.tx.aborted.load(Ordering::Acquire)
    }

    /// Sends a close frame unless one was sent. `drop_tcp`: close the transport once it is
    /// written even on the client side (failing the connection after a protocol error).
    fn close_with(&self, code: Option<u16>, reason: &str, drop_tcp: bool) {
        if self.tx.plain {
            // The late lock is held across the close, so nothing another thread sends is
            // accepted into the late queue behind the close frame.
            let mut l = self.late_lock();
            if l.on {
                if !self.is_owner() {
                    // Another thread while the batch is open: the close goes after it.
                    if !self.closed() {
                        self.tx.closed.store(true, Ordering::Release);
                        l.close = Some((code, reason.to_owned(), drop_tcp));
                    }
                    return;
                }
                // The batch's owner: the batch, then what other threads sent, then the close.
                BATCH.with(|b| {
                    let _ = self.flush_batch(&mut b.borrow_mut(), &mut l);
                });
                self.send_late(&mut l);
            }
            if self.closed() {
                if drop_tcp {
                    self.conn.close_after_send();
                }
                return;
            }
            self.tx.closed.store(true, Ordering::Release);
            // Lock-free senders exist: the close frame and the close in one step, so one racing
            // with this cannot put a data frame behind the close frame.
            self.send_close_frame(code, reason, drop_tcp);
            return;
        }
        let mut tx = self.lock();
        if self.closed() {
            if drop_tcp {
                self.conn.close_after_send();
            }
            return;
        }
        self.tx.closed.store(true, Ordering::Release);
        let payload = match code {
            Some(c) => close_payload(c, reason),
            None => Vec::new(),
        };
        let server = tx.mask.is_none();
        let _ = tx.send_control(&self.conn, Opcode::Close, &payload);
        if server || drop_tcp {
            self.conn.close_after_send();
        } else {
            let weak = self.conn.downgrade();
            crate::timer::after(tx.close_timeout, move || weak.close());
        }
    }

    /// The subprotocol the server selected (client side; `None` on the server side, where the
    /// application chose it).
    pub fn subprotocol(&self) -> Option<String> {
        self.lock().protocol.clone()
    }

    /// Whether the connection can still send.
    pub fn is_open(&self) -> bool {
        !self.closed() && self.conn.is_open()
    }

    /// Bytes sent but not yet written to the socket, for pacing a producer (a sender that
    /// streams to a slow peer drops or waits while this is high). Over HTTP/2, the bytes not
    /// yet framed (waiting for the stream's or the connection's window); over HTTP/3, the
    /// bytes in the QUIC stream's send buffer not yet sent.
    ///
    /// Over TCP or TLS without compression, what other threads sent while the session's I/O
    /// thread was inside the handler's callbacks is held until the callback returns, so that it
    /// cannot overtake what the handler sent there; those bytes count here (akit A305), and so
    /// does what the handler sent in that callback, asked from inside it. A send is refused
    /// with `Overloaded` once everything counted here would pass the connection's
    /// `max_queued_bytes`, as the connection itself refuses one.
    ///
    /// A send handed to the kernel counts until the connection's I/O thread sees it complete:
    /// on io_uring the peer may already have read bytes still counted here, for as long as the
    /// completion takes to be reaped. [`on_drain`](Self::on_drain) runs once the count is 0.
    pub fn queued_bytes(&self) -> usize {
        let n = self.conn.queued_bytes();
        if !self.tx.plain {
            return n;
        }
        let id = self.id();
        let batch = BATCH.with(|b| {
            b.try_borrow()
                .map_or(0, |b| if b.owner == id { b.buf.len() } else { 0 })
        });
        n + self.tx.late_len.load(Ordering::Acquire) + batch
    }

    /// Holds (`true`) or resumes (`false`) reading from the peer, for backpressure linked to
    /// what this connection's messages are written to (rule 8): while held, no more is read,
    /// so the peer is stopped by its transport's flow control. Over TCP or TLS it holds the
    /// connection's reads (`Conn::hold_reads`); messages already read are still delivered.
    /// Over HTTP/2 and HTTP/3 it holds the stream alone, as a streamed request body's reads
    /// are held: its receive window is not given back (HTTP/3: what arrives stays in the QUIC
    /// stream's buffer), so the peer stops once it has sent the window it had; frames already
    /// in flight still arrive and are delivered. The connection's other streams go on.
    /// Callable from any thread, from the handler's callbacks too; nothing once closed.
    pub fn hold_reads(&self, hold: bool) {
        self.conn.hold_reads(hold);
    }

    /// Calls `f` once, when what is queued for the peer is out ([`queued_bytes`] back to 0),
    /// or when the connection closes: at once, on this thread, if that is so already,
    /// otherwise on the connection's I/O thread. Replaces an earlier waiter (only the last one
    /// set runs). For pacing what feeds this connection: past a high water of
    /// [`queued_bytes`], hold the feeders and resume them from `f`, as with `Conn::on_drain`.
    ///
    /// Over TCP or TLS the queue is the connection's (frames sent from inside the handler's
    /// callbacks join it first); without compression, what other threads sent while the I/O
    /// thread was inside the handler's callbacks counts too (akit A305, see [`queued_bytes`]):
    /// `f` waits for it to join the connection's queue when the callback returns, and to be
    /// written. Over HTTP/2 it is the stream's bytes not yet framed. Over HTTP/3 it is the
    /// QUIC stream's send buffer, and `f` runs once that buffer has room again (at once if it
    /// has, as for a streamed response's `BodyStream::on_drain`), not when it is empty: QUIC
    /// refuses writes past it (`Overloaded`) and reports room at three quarters of it.
    ///
    /// [`queued_bytes`]: Self::queued_bytes
    pub fn on_drain(&self, f: impl FnOnce() + Send + 'static) {
        if self.tx.plain && self.tx.batching.load(Ordering::Acquire) {
            let mut l = self.late_lock();
            if l.on {
                if self.is_owner() {
                    // Inside the session's `on_data` on its I/O thread: what the handler sent
                    // so far joins the connection's queue first.
                    BATCH.with(|b| {
                        let _ = self.flush_batch(&mut b.borrow_mut(), &mut l);
                    });
                }
                if !l.bytes.is_empty() {
                    // Late bytes join the connection's queue when the batch ends: so does `f`
                    // (`end_batch`).
                    let old = l.drain.replace(Box::new(f));
                    drop(l);
                    drop(old);
                    return;
                }
                // Replaced by `f`.
                let old = l.drain.take();
                drop(l);
                drop(old);
            }
        }
        self.conn.on_drain(Box::new(f));
    }

    /// The peer's address: the resolved client address when supplied (such as from a PROXY
    /// protocol header on an HTTP/1 upgrade), otherwise the TCP connection's or the HTTP/2 or
    /// QUIC connection's that carries the stream. `None` only for a transport that does not
    /// know it.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.tx.peer.or_else(|| self.conn.peer_addr())
    }

    /// Marks (`true`) or unmarks (`false`) this WebSocket's connection as one end of a relay
    /// (`Conn::set_relayed`): its reads no longer pause because its own output is queued past
    /// `Config::write_high_watermark`, so a relay that writes what it reads here to another
    /// connection, and paces it with [`hold_reads`](Self::hold_reads) and
    /// [`on_drain`](Self::on_drain), cannot stall with its peer. Over TCP or TLS. Over
    /// HTTP/2 and HTTP/3 a stream's reads never pause for its own output, and the setting
    /// does nothing (the connection is shared with other streams).
    pub fn set_relayed(&self, relayed: bool) {
        if let Link::Tcp(c) = &self.conn {
            c.set_relayed(relayed);
        }
    }

    /// Gives this WebSocket's connection a bound of its own on the bytes queued for it
    /// (`Conn::set_max_queued_bytes`, akit A234), in place of the engine's
    /// `Config::max_queued_bytes`; `None` restores the engine's. Over TCP or TLS. Over HTTP/2
    /// and HTTP/3 the stream's queue is bounded by its connection's options (`H2Config`,
    /// `H2WsOptions`, QUIC's send buffers): `Err` with `ErrorKind::Unsupported`.
    pub fn set_max_queued_bytes(&self, n: Option<usize>) -> Result<()> {
        match &self.conn {
            Link::Tcp(c) => {
                c.set_max_queued_bytes(n);
                Ok(())
            }
            Link::Ext(_) => Err(Error::Io(io::ErrorKind::Unsupported.into())),
        }
    }
}

/// Drives one WebSocket connection: feed it the bytes read, it calls the handler. Used by
/// akio-http's upgrade glue; `#[doc(hidden)]`, outside the semver promise.
#[doc(hidden)]
pub struct WsSession {
    decoder: Decoder,
    handler: Box<dyn WsHandler>,
    sender: WsSender,
    ended: bool,
}

impl std::fmt::Debug for WsSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsSession").finish_non_exhaustive()
    }
}

impl WsSession {
    /// Starts a session on `conn` after a successful handshake that agreed `pmd`.
    pub fn new(
        conn: Arc<ConnInner>,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
    ) -> WsSession {
        WsSession::server(Link::Tcp(conn), cfg, pmd, handler, None)
    }

    /// Starts a session on `conn` with an explicit peer address `peer` (for example the client
    /// address parsed from a PROXY protocol header), which [`WsSender::peer_addr`] reports
    /// instead of the TCP socket's peer.
    pub fn with_peer_addr(
        conn: Arc<ConnInner>,
        peer: Option<SocketAddr>,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
    ) -> WsSession {
        WsSession::server(Link::Tcp(conn), cfg, pmd, handler, peer)
    }

    /// The server side of a connection carried by `link` (WebSocket over HTTP/3).
    pub fn with_link(
        link: Arc<dyn WsLink>,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
    ) -> WsSession {
        WsSession::server(Link::Ext(link), cfg, pmd, handler, None)
    }

    fn server(
        conn: Link,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
        peer: Option<SocketAddr>,
    ) -> WsSession {
        let inf_no_ctx = pmd.map(|p| p.client_no_context_takeover);
        let def_pmd = pmd.map(|p| (p.server_no_context_takeover, p.server_max_window_bits));
        WsSession {
            decoder: Decoder::new_lazy(Role::Server, cfg.max_message_bytes, inf_no_ctx),
            handler,
            sender: WsSender::new(conn, def_pmd, cfg.compress_min_bytes, peer),
            ended: false,
        }
    }

    /// The client side of a connection whose handshake agreed `pmd` and `protocol`.
    pub(crate) fn client(
        conn: Arc<ConnInner>,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
        protocol: Option<String>,
        close_timeout: Duration,
    ) -> io::Result<WsSession> {
        WsSession::client_on(Link::Tcp(conn), cfg, pmd, handler, protocol, close_timeout)
    }

    /// The client side of a connection carried by `link` (WebSocket over HTTP/3) whose
    /// handshake agreed `pmd` and `protocol`.
    pub fn client_with_link(
        link: Arc<dyn WsLink>,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
        protocol: Option<String>,
        close_timeout: Duration,
    ) -> WsSession {
        let mask = MaskGen::new().unwrap_or_else(|_| MaskGen::failed());
        WsSession::client_with(
            Link::Ext(link),
            cfg,
            pmd,
            handler,
            protocol,
            close_timeout,
            mask,
        )
    }

    fn client_on(
        conn: Link,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
        protocol: Option<String>,
        close_timeout: Duration,
    ) -> io::Result<WsSession> {
        let mask = MaskGen::new()?;
        Ok(WsSession::client_with(
            conn,
            cfg,
            pmd,
            handler,
            protocol,
            close_timeout,
            mask,
        ))
    }

    fn client_with(
        conn: Link,
        cfg: &WsConfig,
        pmd: Option<PmdParams>,
        handler: Box<dyn WsHandler>,
        protocol: Option<String>,
        close_timeout: Duration,
        mask: MaskGen,
    ) -> WsSession {
        let inf_no_ctx = pmd.map(|p| p.server_no_context_takeover);
        let def_pmd = pmd.map(|p| (p.client_no_context_takeover, p.client_max_window_bits));
        let sender = WsSender::with_plain(conn, def_pmd, cfg.compress_min_bytes, false, None);
        {
            let mut tx = sender.lock();
            tx.mask = Some(mask);
            tx.close_timeout = close_timeout;
            tx.protocol = protocol;
        }
        WsSession {
            decoder: Decoder::new_lazy(Role::Client, cfg.max_message_bytes, inf_no_ctx),
            handler,
            sender,
            ended: false,
        }
    }

    /// The session's sender.
    pub fn sender(&self) -> &WsSender {
        &self.sender
    }

    /// Whether the session has ended (close handshake done or failed).
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Starts the close handshake with 1001 (going away), as an engine shutdown does.
    pub(crate) fn going_away(&self) {
        self.sender
            .close(crate::protocol::close::GOING_AWAY, "going away");
    }

    /// Calls `on_open`. Do this before feeding data.
    pub fn open(&mut self) {
        self.handler.on_open(&self.sender);
    }

    /// Processes bytes read from the connection.
    pub fn on_data(&mut self, data: &[u8]) {
        if self.ended || self.sender.aborted() {
            return;
        }
        let WsSession {
            decoder,
            handler,
            sender,
            ended,
        } = self;
        let sender = &*sender;
        // A plain session collects what its handler sends during this read and sends it to
        // the connection once at the end (or on unwinding).
        let _batch = sender.begin_batch().then(|| BatchGuard(sender));
        let res = decoder.decode_ref(data, |ev| {
            match ev {
                EventRef::Text(t) => handler.on_message_ref(sender, MessageRef::Text(t)),
                EventRef::Binary(b) => handler.on_message_ref(sender, MessageRef::Binary(b)),
                EventRef::Ping(p) => {
                    if let Err(Error::Overloaded) = sender.pong(p) {
                        sender.abort();
                        *ended = true;
                        handler.on_close(Some(1006), "outbound queue overloaded");
                    }
                }
                EventRef::Pong(p) => handler.on_pong(sender, p),
                EventRef::Close { code, reason } => {
                    // Echo the status (or an empty close), then end. A server closes the
                    // transport; a client waits for the server to do so.
                    sender.close_with(code, "", false);
                    *ended = true;
                    handler.on_close(code, reason);
                }
            }
            // An abort from the handler stops the rest of this read.
            !*ended && !sender.aborted()
        });
        if let Err(e) = res {
            if !*ended && !sender.aborted() {
                sender.close_with(Some(e.code), e.reason, true);
                *ended = true;
                handler.on_close(Some(e.code), e.reason);
            }
        }
    }

    /// The transport closed. Calls `on_close` with 1006 unless the close handshake already ended
    /// the session.
    pub fn on_transport_closed(&mut self) {
        if let Link::Ext(l) = &self.sender.conn {
            // The peer ended its side: end ours too (a TCP connection is already gone).
            l.close();
        }
        if !self.ended {
            self.sender.tx.closed.store(true, Ordering::Release);
            self.end(Some(1006), "connection closed without a close handshake");
        }
    }

    fn end(&mut self, code: Option<u16>, reason: &str) {
        self.ended = true;
        self.handler.on_close(code, reason);
    }
}

/// `Sec-WebSocket-Accept` for a client's `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut h = akio_crypto::hash::Sha1::new();
    h.update(key.trim().as_bytes());
    h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    akio_crypto::base64::STANDARD.encode(h.finalize())
}

/// Whether `key` is a valid `Sec-WebSocket-Key` (base64 of 16 bytes).
pub fn valid_key(key: &str) -> bool {
    akio_crypto::base64::STANDARD
        .decode(key.trim())
        .is_ok_and(|v| v.len() == 16)
}

/// The first of the client's offered subprotocols (`Sec-WebSocket-Protocol` values) that the
/// server supports.
pub fn select_subprotocol<'a>(
    offered: impl IntoIterator<Item = &'a str>,
    supported: &[String],
) -> Option<String> {
    for value in offered {
        for p in value.split(',').map(str::trim) {
            if supported.iter().any(|s| s == p) {
                return Some(p.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_accept_key_example() {
        // RFC 6455 section 1.3.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert!(valid_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(!valid_key("short"));
        assert!(!valid_key(""));
    }

    #[test]
    fn subprotocol_selection_follows_client_preference() {
        let sup = vec!["chat".to_string(), "v2.json".to_string()];
        assert_eq!(
            select_subprotocol(["mqtt, v2.json , chat"], &sup),
            Some("v2.json".to_string())
        );
        assert_eq!(select_subprotocol(["mqtt"], &sup), None);
        assert_eq!(select_subprotocol(std::iter::empty(), &sup), None);
    }

    /// Mask keys come from an OS-seeded generator (fresh, distinct keys), and a generator that
    /// could not be seeded yields an error rather than a predictable key.
    #[test]
    fn mask_keys_are_fresh_and_fail_closed() {
        let mut a = MaskGen::new().unwrap();
        let mut b = MaskGen::new().unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..8 {
            assert!(seen.insert(a.next_key().unwrap()));
        }
        assert_ne!(a.next_key().unwrap(), b.next_key().unwrap());
        assert!(MaskGen::failed().next_key().is_err());
    }

    #[test]
    fn ping_flood_aborts_on_overloaded_send_queue() {
        struct OverloadedLink {
            aborted: Arc<AtomicBool>,
        }
        impl WsLink for OverloadedLink {
            fn send(&self, _: Vec<u8>) -> Result<()> {
                Err(Error::Overloaded)
            }
            fn close_after_send(&self) {}
            fn close(&self) {}
            fn abort(&self) {
                self.aborted.store(true, Ordering::Release);
            }
            fn is_open(&self) -> bool {
                !self.aborted.load(Ordering::Acquire)
            }
            fn queued_bytes(&self) -> usize {
                0
            }
        }
        struct TrackClose(Arc<Mutex<Option<u16>>>);
        impl WsHandler for TrackClose {
            fn on_message(&mut self, _: &WsSender, _: Message) {}
            fn on_close(&mut self, code: Option<u16>, _: &str) {
                *self.0.lock().unwrap() = code;
            }
        }
        let aborted = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(Mutex::new(None));
        let link = Arc::new(OverloadedLink {
            aborted: aborted.clone(),
        });
        let mut sess = WsSession::with_link(
            link,
            &WsConfig::default(),
            None,
            Box::new(TrackClose(closed.clone())),
        );
        sess.open();
        let mut ping = Vec::new();
        encode_frame_masked(Opcode::Ping, true, false, b"hi", [1, 2, 3, 4], &mut ping);
        sess.on_data(&ping);
        assert!(aborted.load(Ordering::Acquire));
        assert_eq!(*closed.lock().unwrap(), Some(1006));
        assert!(sess.ended);
    }
}
