//! Sans-io RFC 6455 framing: an incremental decoder that reassembles messages and enforces the
//! protocol's rules, and frame encoders.

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::deflate::Inflater;

/// Process-wide ceiling on in-flight WebSocket fragmented-message reassembly and compressed
/// frame buffers across all connections (`ws-fragment-bomb`, `ws-deflate-bomb`). Unfragmented,
/// uncompressed frames take the `whole_message` fast path and never touch this counter.
static GLOBAL_WS_MEM: AtomicUsize = AtomicUsize::new(0);
const GLOBAL_WS_MEM_LIMIT: usize = 128 << 20;
/// Maximum tiny (`< 64` byte) continuation frames allowed in a single fragmented WebSocket
/// message (`ws-fragment-bomb`).
const MAX_WS_FRAGMENTS: u32 = 4096;
/// Payload size below which a continuation frame counts toward [`MAX_WS_FRAGMENTS`].
const MAX_WS_TINY_FRAGMENT_BYTES: u64 = 64;
/// Absolute ceiling on continuation frames in a single fragmented WebSocket message (high enough
/// for Autobahn 9.3.1 / 9.4.1: 4 MiB split into 64-byte frames = 65,536 fragments).
const MAX_WS_TOTAL_FRAGMENTS: u32 = 131_072;

/// Frame opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    /// Continuation of a fragmented message.
    Continue = 0x0,
    /// UTF-8 text.
    Text = 0x1,
    /// Binary.
    Binary = 0x2,
    /// Close.
    Close = 0x8,
    /// Ping.
    Ping = 0x9,
    /// Pong.
    Pong = 0xA,
}

impl Opcode {
    fn from_u8(b: u8) -> Option<Opcode> {
        Some(match b {
            0x0 => Opcode::Continue,
            0x1 => Opcode::Text,
            0x2 => Opcode::Binary,
            0x8 => Opcode::Close,
            0x9 => Opcode::Ping,
            0xA => Opcode::Pong,
            _ => return None,
        })
    }

    fn is_control(self) -> bool {
        (self as u8) & 0x8 != 0
    }
}

/// Close status codes used by the protocol itself.
pub mod close {
    /// Normal closure.
    pub const NORMAL: u16 = 1000;
    /// Endpoint going away.
    pub const GOING_AWAY: u16 = 1001;
    /// Protocol error.
    pub const PROTOCOL: u16 = 1002;
    /// Data of a type the endpoint cannot accept.
    pub const UNSUPPORTED: u16 = 1003;
    /// Text data was not valid UTF-8.
    pub const INVALID_DATA: u16 = 1007;
    /// Policy violation.
    pub const POLICY: u16 = 1008;
    /// Message too big.
    pub const TOO_BIG: u16 = 1009;
    /// Unexpected condition on the server.
    pub const INTERNAL: u16 = 1011;
}

/// What the decoder hands out.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A complete text message.
    Text(String),
    /// A complete binary message.
    Binary(Vec<u8>),
    /// A ping (a pong is due).
    Ping(Vec<u8>),
    /// A pong.
    Pong(Vec<u8>),
    /// The peer is closing.
    Close {
        /// Status code, if the frame had one.
        code: Option<u16>,
        /// Reason text.
        reason: String,
    },
}

/// What [`Decoder::decode_ref`] hands out: an [`Event`] whose payload borrows the decoder's
/// buffers (or the input), valid for the call only.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum EventRef<'a> {
    /// A complete text message.
    Text(&'a str),
    /// A complete binary message.
    Binary(&'a [u8]),
    /// A ping (a pong is due).
    Ping(&'a [u8]),
    /// A pong.
    Pong(&'a [u8]),
    /// The peer is closing.
    Close {
        /// Status code, if the frame had one.
        code: Option<u16>,
        /// Reason text.
        reason: &'a str,
    },
}

impl EventRef<'_> {
    /// An owned copy.
    pub fn to_event(self) -> Event {
        match self {
            EventRef::Text(t) => Event::Text(t.to_owned()),
            EventRef::Binary(b) => Event::Binary(b.to_vec()),
            EventRef::Ping(p) => Event::Ping(p.to_vec()),
            EventRef::Pong(p) => Event::Pong(p.to_vec()),
            EventRef::Close { code, reason } => Event::Close {
                code,
                reason: reason.to_owned(),
            },
        }
    }
}

/// A protocol violation; the connection should be closed with `code`.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProtocolError {
    /// The close status to send.
    pub code: u16,
    /// What went wrong.
    pub reason: &'static str,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "websocket protocol error {}: {}", self.code, self.reason)
    }
}

impl std::error::Error for ProtocolError {}

fn err(code: u16, reason: &'static str) -> ProtocolError {
    ProtocolError { code, reason }
}

/// Which side of the connection the decoder serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Receives masked frames.
    Server,
    /// Receives unmasked frames.
    Client,
}

enum State {
    /// Collecting the frame header.
    Header,
    /// Reading `remaining` payload bytes of the current frame.
    Payload {
        fin: bool,
        opcode: Opcode,
        compressed: bool,
        mask: Option<[u8; 4]>,
        mask_pos: usize,
        remaining: u64,
    },
}

/// A data message being reassembled.
enum Partial {
    /// Uncompressed text: incrementally validated as chunks arrive via `Utf8Buf`, so
    /// `finish_frame` hands out `&str` without a second pass.
    Text(akio_buf::scan::Utf8Buf),
    /// Binary or compressed payload (compressed text is validated after inflating).
    Raw {
        text: bool,
        compressed: bool,
        buf: Vec<u8>,
    },
}

impl Partial {
    #[inline]
    fn compressed(&self) -> bool {
        match self {
            Partial::Text(_) => false,
            Partial::Raw { compressed, .. } => *compressed,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        match self {
            Partial::Text(u) => u.len(),
            Partial::Raw { buf, .. } => buf.len(),
        }
    }
}

/// Incremental frame decoder and message assembler.
pub struct Decoder {
    role: Role,
    max_message: usize,
    state: State,
    hdr: [u8; 14],
    hdr_len: usize,
    partial: Option<Partial>,
    /// Number of continuation frames received for the current fragmented message.
    fragments: u32,
    /// Number of tiny (`< 64` byte) continuation frames in the current fragmented message.
    tiny_fragments: u32,
    /// Bytes currently charged by `self.partial` to [`GLOBAL_WS_MEM`].
    charged: usize,
    /// Payload of the control frame being read.
    control: Vec<u8>,
    /// Negotiated `permessage-deflate` client_no_context_takeover flag for lazy inflater creation.
    pmd_no_ctx: Option<bool>,
    inflater: Option<Inflater>,
    /// Buffer of the compressed bytes of the last message, reused by the next compressed one.
    zbuf: Vec<u8>,
    /// Buffer of the last message, reused by the next one: a message costs no allocation.
    mbuf: Vec<u8>,
}

impl Drop for Decoder {
    fn drop(&mut self) {
        self.release_charge();
    }
}

/// Largest buffer kept between messages for reuse; larger ones are freed.
const KEEP_BUF: usize = 64 << 10;

/// The most raw (compressed) bytes a message decompressing to at most `max` bytes may take.
/// Deflate never needs more than about 9/8 of the input for any data (fixed Huffman codes of
/// 9 bits per literal; stored blocks add 5 bytes per 64 KiB), so this never rejects a message
/// that would inflate within the limit, while bounding what a peer can make the decoder buffer
/// before any inflating is paid for (RFC 7692 messages fragmented forever without FIN).
pub(crate) fn max_compressed(max: usize) -> usize {
    max.saturating_add(max / 8).saturating_add(1024)
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder").finish_non_exhaustive()
    }
}

/// A frame header, checked as far as the header alone allows.
#[derive(Clone, Copy)]
struct Header {
    fin: bool,
    rsv1: bool,
    opcode: Opcode,
    mask: Option<[u8; 4]>,
    len: u64,
}

/// The size of a header from its second byte: 2, plus 2 or 8 for an extended length, plus 4
/// for the masking key.
#[inline]
fn header_len(b1: u8) -> usize {
    let ext = match b1 & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext + if b1 & 0x80 != 0 { 4 } else { 0 }
}

/// Parses a complete header (`h.len() == header_len(h[1])`) and enforces the rules that need
/// nothing but the header.
#[inline(always)]
fn parse_header(role: Role, h: &[u8]) -> Result<Header, ProtocolError> {
    let fin = h[0] & 0x80 != 0;
    let rsv1 = h[0] & 0x40 != 0;
    if h[0] & 0x30 != 0 {
        return Err(err(close::PROTOCOL, "reserved bits set"));
    }
    let opcode =
        Opcode::from_u8(h[0] & 0x0f).ok_or_else(|| err(close::PROTOCOL, "unknown opcode"))?;
    let masked = h[1] & 0x80 != 0;
    match (role, masked) {
        (Role::Server, false) => return Err(err(close::PROTOCOL, "client frame not masked")),
        (Role::Client, true) => return Err(err(close::PROTOCOL, "server frame masked")),
        _ => {}
    }
    let (len, at) = match h[1] & 0x7f {
        126 => (u64::from(u16::from_be_bytes([h[2], h[3]])), 4),
        127 => {
            let l = u64::from_be_bytes(h[2..10].try_into().expect("8 bytes"));
            if l >> 63 != 0 {
                return Err(err(close::PROTOCOL, "length high bit set"));
            }
            (l, 10)
        }
        n => (u64::from(n), 2),
    };
    // Lengths must be minimally encoded.
    if (h[1] & 0x7f == 126 && len < 126) || (h[1] & 0x7f == 127 && len < 65_536) {
        return Err(err(close::PROTOCOL, "non-minimal length encoding"));
    }
    let mask = if masked {
        Some([h[at], h[at + 1], h[at + 2], h[at + 3]])
    } else {
        None
    };
    if opcode.is_control() {
        if !fin {
            return Err(err(close::PROTOCOL, "fragmented control frame"));
        }
        if len > 125 {
            return Err(err(close::PROTOCOL, "control frame too long"));
        }
        if rsv1 {
            return Err(err(close::PROTOCOL, "compressed control frame"));
        }
    }
    Ok(Header {
        fin,
        rsv1,
        opcode,
        mask,
        len,
    })
}

/// Hands a complete data message to `f`, checking that text is UTF-8.
#[inline(always)]
fn emit_data(
    text: bool,
    payload: &[u8],
    f: &mut impl FnMut(EventRef<'_>) -> bool,
) -> Result<bool, ProtocolError> {
    if text {
        match akio_buf::scan::utf8_text(payload) {
            Some(t) => Ok(f(EventRef::Text(t))),
            None => Err(err(close::INVALID_DATA, "invalid UTF-8")),
        }
    } else {
        Ok(f(EventRef::Binary(payload)))
    }
}

impl Decoder {
    /// A decoder that accepts messages up to `max_message` bytes (after decompression).
    pub fn new(role: Role, max_message: usize, inflater: Option<Inflater>) -> Decoder {
        Decoder {
            role,
            max_message,
            state: State::Header,
            hdr: [0; 14],
            hdr_len: 0,
            partial: None,
            fragments: 0,
            tiny_fragments: 0,
            charged: 0,
            control: Vec::new(),
            pmd_no_ctx: None,
            inflater,
            zbuf: Vec::new(),
            mbuf: Vec::new(),
        }
    }

    /// Like [`new`](Self::new), but allocates the `permessage-deflate` inflater lazily on the
    /// first compressed frame (`RSV1=1`) instead of on the handshake.
    pub(crate) fn new_lazy(role: Role, max_message: usize, pmd_no_ctx: Option<bool>) -> Decoder {
        Decoder {
            role,
            max_message,
            state: State::Header,
            hdr: [0; 14],
            hdr_len: 0,
            partial: None,
            fragments: 0,
            tiny_fragments: 0,
            charged: 0,
            control: Vec::new(),
            pmd_no_ctx,
            inflater: None,
            zbuf: Vec::new(),
            mbuf: Vec::new(),
        }
    }

    #[inline]
    fn has_pmd(&self) -> bool {
        self.inflater.is_some() || self.pmd_no_ctx.is_some()
    }

    #[inline]
    fn charge(&mut self, add: usize) -> Result<(), ProtocolError> {
        if add == 0 {
            return Ok(());
        }
        let prev = GLOBAL_WS_MEM.fetch_add(add, Ordering::Relaxed);
        if prev.saturating_add(add) > GLOBAL_WS_MEM_LIMIT {
            GLOBAL_WS_MEM.fetch_sub(add, Ordering::Relaxed);
            return Err(err(close::TOO_BIG, "message too big"));
        }
        self.charged += add;
        Ok(())
    }

    #[inline]
    fn release_charge(&mut self) {
        let n = std::mem::take(&mut self.charged);
        if n != 0 {
            GLOBAL_WS_MEM.fetch_sub(n, Ordering::Relaxed);
        }
    }

    /// Keeps `buf` for the next message unless it grew too large.
    fn keep(&mut self, buf: Vec<u8>) {
        if buf.capacity() <= KEEP_BUF {
            self.mbuf = buf;
        }
    }

    /// The per-message buffer limit for raw bytes: compressed messages get some headroom.
    fn raw_limit(&self, compressed: bool) -> usize {
        if compressed {
            max_compressed(self.max_message)
        } else {
            self.max_message
        }
    }

    /// Feeds bytes from the peer; completed messages are appended to `out`. After an `Err` the
    /// decoder must not be used again. [`decode_ref`](Self::decode_ref) does the same without
    /// copying each message out.
    pub fn decode(&mut self, input: &[u8], out: &mut Vec<Event>) -> Result<(), ProtocolError> {
        self.decode_ref(input, |ev| {
            out.push(ev.to_event());
            true
        })
    }

    /// Feeds bytes from the peer and calls `f` with each completed message or control frame,
    /// borrowed from the decoder's reused buffers (or from `input`) for the call only, so a
    /// message costs no allocation. `f` returns `false` to stop: the rest of `input` is dropped
    /// and the decoder must not be used again. After an `Err` (reported once the events before
    /// it were handed out) the decoder must not be used again either.
    pub fn decode_ref(
        &mut self,
        mut input: &[u8],
        mut f: impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<(), ProtocolError> {
        while !input.is_empty() {
            match &mut self.state {
                State::Header => {
                    if self.hdr_len == 0 {
                        if self.partial.is_none() {
                            while !input.is_empty() {
                                if let Some((used, go)) = self.whole_message(input, &mut f)? {
                                    input = &input[used..];
                                    if !go {
                                        return Ok(());
                                    }
                                    continue;
                                }
                                if let Some((used, go)) = self.whole_control(input, &mut f) {
                                    input = &input[used..];
                                    if !go {
                                        return Ok(());
                                    }
                                    continue;
                                }
                                break;
                            }
                            if input.is_empty() {
                                return Ok(());
                            }
                        } else if let Some((used, go)) = self.whole_control(input, &mut f) {
                            input = &input[used..];
                            if !go {
                                return Ok(());
                            }
                            continue;
                        }
                    }
                    // Take header bytes one at a time until the header is complete.
                    let need = self.header_len_needed();
                    let take = (need - self.hdr_len).min(input.len());
                    self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&input[..take]);
                    self.hdr_len += take;
                    input = &input[take..];
                    if self.hdr_len < self.header_len_needed() {
                        continue; // still short (length bytes follow the first two)
                    }
                    if !self.start_frame(&mut f)? {
                        return Ok(());
                    }
                }
                State::Payload {
                    fin,
                    opcode,
                    compressed,
                    mask,
                    mask_pos,
                    remaining,
                } => {
                    let (fin, opcode, compressed, mask, mask_pos, remaining) =
                        (*fin, *opcode, *compressed, *mask, *mask_pos, *remaining);
                    let n = input.len().min(remaining as usize);
                    self.append(opcode, &input[..n], mask, mask_pos)?;
                    input = &input[n..];
                    if n as u64 == remaining {
                        self.state = State::Header;
                        self.hdr_len = 0;
                        if !self.finish_frame(fin, opcode, compressed, &mut f)? {
                            return Ok(());
                        }
                    } else if let State::Payload {
                        mask_pos,
                        remaining,
                        ..
                    } = &mut self.state
                    {
                        *mask_pos += n;
                        *remaining -= n as u64;
                    }
                }
            }
        }
        Ok(())
    }

    /// Fast path for a complete Ping or Pong control frame (FIN, no RSV bits, payload <= 125
    /// bytes, valid masking for `self.role`), unmasking into a stack buffer without touching
    /// `self.hdr`, `self.state` or `self.control`. Valid even while a fragmented data message is
    /// in progress (RFC 6455 §5.4).
    #[inline]
    fn whole_control(
        &self,
        input: &[u8],
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Option<(usize, bool)> {
        if input.len() < 2 {
            return None;
        }
        let (b0, b1) = (input[0], input[1]);
        if b0 != 0x89 && b0 != 0x8a {
            return None;
        }
        let is_ping = b0 == 0x89;
        match self.role {
            Role::Server => {
                if b1.wrapping_sub(0x80) >= 126 {
                    return None;
                }
                let len = usize::from(b1 & 0x7f);
                let frame = input.get(..6 + len)?;
                let mut stack = [0u8; 125];
                let m = [frame[2], frame[3], frame[4], frame[5]];
                akio_buf::scan::unmask_copy(&frame[6..], &mut stack[..len], m, 0);
                let ev = if is_ping {
                    EventRef::Ping(&stack[..len])
                } else {
                    EventRef::Pong(&stack[..len])
                };
                Some((6 + len, f(ev)))
            }
            Role::Client => {
                if b1 >= 126 {
                    return None;
                }
                let len = usize::from(b1);
                let frame = input.get(..2 + len)?;
                let ev = if is_ping {
                    EventRef::Ping(&frame[2..])
                } else {
                    EventRef::Pong(&frame[2..])
                };
                Some((2 + len, f(ev)))
            }
        }
    }

    /// The fast path, between messages: when `input` starts with a whole unfragmented,
    /// uncompressed data frame within the size limit, unmasks it into the reused message
    /// buffer (or borrows it from `input` when unmasked), checks it and hands it to `f`.
    /// Returns the bytes used and `f`'s answer, or `None` to leave the frame to the general
    /// path (which also reports any protocol error in it).
    #[inline]
    fn whole_message(
        &mut self,
        input: &[u8],
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<Option<(usize, bool)>, ProtocolError> {
        if input.len() < 2 {
            return Ok(None);
        }
        let (b0, b1) = (input[0], input[1]);
        if b0 == 0x81 || b0 == 0x82 {
            let text = b0 == 0x81;
            match self.role {
                Role::Server => {
                    // Short masked frame (< 126 bytes): 6-byte header.
                    if b1.wrapping_sub(0x80) < 126 {
                        let len = usize::from(b1 & 0x7f);
                        if len <= self.max_message {
                            let Some(frame) = input.get(..6 + len) else {
                                return Ok(None);
                            };
                            let m = [frame[2], frame[3], frame[4], frame[5]];
                            let go = self.emit_masked_short(text, &frame[6..], m, f)?;
                            return Ok(Some((6 + len, go)));
                        }
                    } else if b1 == 0xfe && input.len() >= 8 {
                        // Medium masked frame (126..=65535 bytes): 8-byte header.
                        let len = usize::from(u16::from_be_bytes([input[2], input[3]]));
                        if len >= 126 && len <= self.max_message && input.len() - 8 >= len {
                            let m = [input[4], input[5], input[6], input[7]];
                            let go = self.emit_masked(text, &input[8..8 + len], m, f)?;
                            return Ok(Some((8 + len, go)));
                        }
                    }
                }
                Role::Client => {
                    // Short unmasked frame (< 126 bytes): 2-byte header, zero-copy borrow.
                    if b1 < 126 {
                        let len = usize::from(b1);
                        if len <= self.max_message {
                            let Some(frame) = input.get(..2 + len) else {
                                return Ok(None);
                            };
                            let go = emit_data(text, &frame[2..], f)?;
                            return Ok(Some((2 + len, go)));
                        }
                    } else if b1 == 126 && input.len() >= 4 {
                        // Medium unmasked frame (126..=65535 bytes): 4-byte header, zero-copy.
                        let len = usize::from(u16::from_be_bytes([input[2], input[3]]));
                        if len >= 126 && len <= self.max_message && input.len() - 4 >= len {
                            let go = emit_data(text, &input[4..4 + len], f)?;
                            return Ok(Some((4 + len, go)));
                        }
                    }
                }
            }
        }
        let hl = header_len(b1);
        if input.len() < hl {
            return Ok(None);
        }
        let Ok(h) = parse_header(self.role, &input[..hl]) else {
            return Ok(None);
        };
        let text = match h.opcode {
            Opcode::Text => true,
            Opcode::Binary => false,
            _ => return Ok(None),
        };
        if !h.fin || h.rsv1 || h.len > self.max_message as u64 {
            return Ok(None);
        }
        let len = h.len as usize;
        if input.len() - hl < len {
            return Ok(None);
        }
        let payload = &input[hl..hl + len];
        let go = match h.mask {
            None => emit_data(text, payload, f)?,
            Some(m) => self.emit_masked(text, payload, m, f)?,
        };
        Ok(Some((hl + len, go)))
    }

    /// Short-frame (`len < 126`) variant of [`emit_masked`]: `mbuf` never grows past `KEEP_BUF`,
    /// so no post-callback capacity check is needed.
    #[inline(always)]
    fn emit_masked_short(
        &mut self,
        text: bool,
        payload: &[u8],
        mask: [u8; 4],
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<bool, ProtocolError> {
        if text {
            match akio_buf::scan::unmask_into_vec_text(&mut self.mbuf, payload, mask, KEEP_BUF) {
                Some(s) => Ok(f(EventRef::Text(s))),
                None => Err(err(close::INVALID_DATA, "invalid UTF-8")),
            }
        } else {
            let out = akio_buf::scan::unmask_into_vec(&mut self.mbuf, payload, mask, KEEP_BUF);
            Ok(f(EventRef::Binary(out)))
        }
    }

    /// Unmasks `payload` into `self.mbuf` (in one fused pass with ASCII/UTF-8 validation when
    /// `text` is true), hands the message to `f`, and frees `self.mbuf` if it grew past
    /// `KEEP_BUF`.
    #[inline(always)]
    fn emit_masked(
        &mut self,
        text: bool,
        payload: &[u8],
        mask: [u8; 4],
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<bool, ProtocolError> {
        let r = if text {
            match akio_buf::scan::unmask_into_vec_text(&mut self.mbuf, payload, mask, KEEP_BUF) {
                Some(s) => Ok(f(EventRef::Text(s))),
                None => Err(err(close::INVALID_DATA, "invalid UTF-8")),
            }
        } else {
            let out = akio_buf::scan::unmask_into_vec(&mut self.mbuf, payload, mask, KEEP_BUF);
            Ok(f(EventRef::Binary(out)))
        };
        if self.mbuf.capacity() > KEEP_BUF {
            self.mbuf = Vec::new();
        }
        r
    }

    /// Total header size for the bytes seen so far (2, then 4 or 10 with an extended length,
    /// plus 4 for the mask).
    fn header_len_needed(&self) -> usize {
        if self.hdr_len < 2 {
            return 2;
        }
        header_len(self.hdr[1])
    }

    /// A header is complete: checks it against the message state and starts reading the
    /// payload. Returns `f`'s answer when an empty frame completed something.
    fn start_frame(
        &mut self,
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<bool, ProtocolError> {
        let Header {
            fin,
            rsv1,
            opcode,
            mask,
            len,
        } = parse_header(self.role, &self.hdr[..self.hdr_len])?;
        if opcode.is_control() {
            self.control.clear();
        }
        let mut compressed = false;
        match opcode {
            Opcode::Text | Opcode::Binary => {
                if self.partial.is_some() {
                    return Err(err(close::PROTOCOL, "new message inside a fragmented one"));
                }
                if rsv1 {
                    if !self.has_pmd() {
                        return Err(err(close::PROTOCOL, "RSV1 without permessage-deflate"));
                    }
                    compressed = true;
                }
                self.fragments = 0;
                self.tiny_fragments = 0;
                let buf = if compressed {
                    // Reuse the compressed buffer of the previous message.
                    std::mem::take(&mut self.zbuf)
                } else {
                    let mut b = std::mem::take(&mut self.mbuf);
                    b.clear();
                    if fin && len <= self.max_message as u64 {
                        // Pre-reserve only the reusable size class; the rest grows in proportion
                        // to payload bytes actually received (a declared length alone must not
                        // allocate a whole max_message).
                        b.reserve((len as usize).min(KEEP_BUF));
                    }
                    b
                };
                self.partial = Some(if opcode == Opcode::Text && !compressed {
                    Partial::Text(akio_buf::scan::Utf8Buf::from_vec(buf))
                } else {
                    Partial::Raw {
                        text: opcode == Opcode::Text,
                        compressed,
                        buf,
                    }
                });
            }
            Opcode::Continue => {
                if rsv1 {
                    return Err(err(close::PROTOCOL, "RSV1 on a continuation frame"));
                }
                match &self.partial {
                    None => return Err(err(close::PROTOCOL, "continuation without a message")),
                    Some(p) => compressed = p.compressed(),
                }
                self.fragments = self.fragments.saturating_add(1);
                if len < MAX_WS_TINY_FRAGMENT_BYTES {
                    self.tiny_fragments = self.tiny_fragments.saturating_add(1);
                }
                if self.tiny_fragments > MAX_WS_FRAGMENTS || self.fragments > MAX_WS_TOTAL_FRAGMENTS
                {
                    return Err(err(close::TOO_BIG, "too many message fragments"));
                }
            }
            _ => {}
        }
        if len == 0 {
            self.hdr_len = 0;
            return self.finish_frame(fin, opcode, compressed, f);
        }
        // Reject early what can never fit, before buffering it. Compressed messages are bounded
        // too (rule 6): their raw bytes by `max_compressed`, their output by the inflater.
        if !opcode.is_control() {
            let have = self.partial.as_ref().map_or(0, Partial::len) as u64;
            if have + len > self.raw_limit(compressed) as u64 {
                return Err(err(close::TOO_BIG, "message too big"));
            }
            if GLOBAL_WS_MEM
                .load(Ordering::Relaxed)
                .saturating_add(len.min(usize::MAX as u64) as usize)
                > GLOBAL_WS_MEM_LIMIT
            {
                return Err(err(close::TOO_BIG, "message too big"));
            }
        }
        self.state = State::Payload {
            fin,
            opcode,
            compressed,
            mask,
            mask_pos: 0,
            remaining: len,
        };
        Ok(true)
    }

    /// Unmasks `chunk` into the message (or control payload) buffer and validates text so far.
    fn append(
        &mut self,
        opcode: Opcode,
        chunk: &[u8],
        mask: Option<[u8; 4]>,
        mask_pos: usize,
    ) -> Result<(), ProtocolError> {
        if opcode.is_control() {
            match mask {
                Some(m) => akio_buf::scan::unmask_extend(&mut self.control, chunk, m, mask_pos),
                None => self.control.extend_from_slice(chunk),
            }
            return Ok(());
        }
        let limit = self.raw_limit(self.partial.as_ref().is_some_and(Partial::compressed));
        let cur_len = self.partial.as_ref().expect("partial message").len();
        if cur_len.saturating_add(chunk.len()) > limit {
            return Err(err(close::TOO_BIG, "message too big"));
        }
        self.charge(chunk.len())?;
        let p = self.partial.as_mut().expect("partial message");
        match p {
            Partial::Text(u) => {
                // Fail fast on invalid UTF-8, without waiting for the end of the message, and
                // unmask + validate in one pass when the chunk is ASCII.
                if !u.push_chunk(chunk, mask.map(|m| (m, mask_pos))) {
                    return Err(err(close::INVALID_DATA, "invalid UTF-8"));
                }
            }
            Partial::Raw { buf, .. } => match mask {
                Some(m) => akio_buf::scan::unmask_extend(buf, chunk, m, mask_pos),
                None => buf.extend_from_slice(chunk),
            },
        }
        Ok(())
    }

    /// A frame's payload is complete: hands out the control frame or, at the end of a message,
    /// the message. Returns `f`'s answer (`true` when nothing was handed out).
    fn finish_frame(
        &mut self,
        fin: bool,
        opcode: Opcode,
        compressed: bool,
        f: &mut impl FnMut(EventRef<'_>) -> bool,
    ) -> Result<bool, ProtocolError> {
        if opcode.is_control() {
            return Ok(match opcode {
                Opcode::Ping => f(EventRef::Ping(&self.control)),
                Opcode::Pong => f(EventRef::Pong(&self.control)),
                _ => f(parse_close(&self.control)?),
            });
        }
        if !fin {
            return Ok(true);
        }
        let partial = self.partial.take().expect("partial message");
        self.release_charge();
        self.fragments = 0;
        match partial {
            Partial::Text(u) => {
                let r = match u.finish() {
                    Some(s) => Ok(f(EventRef::Text(s))),
                    None => Err(err(close::INVALID_DATA, "invalid UTF-8")),
                };
                self.keep(u.into_vec());
                r
            }
            Partial::Raw {
                text,
                compressed: _,
                mut buf,
            } => {
                if compressed {
                    let inf = match self.inflater.as_mut() {
                        Some(inf) => inf,
                        None => {
                            let no_ctx = self.pmd_no_ctx.expect("inflater");
                            self.inflater.insert(Inflater::new(no_ctx))
                        }
                    };
                    let inflated = inf.inflate(&buf, self.max_message).map_err(|e| match e {
                        crate::deflate::InflateError::TooBig => {
                            err(close::TOO_BIG, "message too big")
                        }
                        crate::deflate::InflateError::Corrupt => {
                            err(close::INVALID_DATA, "corrupt compressed data")
                        }
                    })?;
                    let mut raw = std::mem::replace(&mut buf, inflated);
                    if raw.capacity() <= KEEP_BUF {
                        raw.clear();
                        self.zbuf = raw;
                    }
                }
                let r = emit_data(text, &buf, f);
                self.keep(buf);
                r
            }
        }
    }
}

/// Writes `src` XORed with the mask (from byte 0 of the payload) to `dst`, of the same length.
#[cfg(test)]
#[inline]
fn unmask_copy(src: &[u8], dst: &mut [u8], mask: [u8; 4]) {
    akio_buf::scan::unmask_copy(src, dst, mask, 0);
}

/// XORs `data` with the mask, where `data[0]` is byte `pos` of the payload.
#[inline]
pub(crate) fn unmask(data: &mut [u8], mask: [u8; 4], pos: usize) {
    akio_buf::scan::unmask_in_place(data, mask, pos);
}

fn parse_close(payload: &[u8]) -> Result<EventRef<'_>, ProtocolError> {
    match payload.len() {
        0 => Ok(EventRef::Close {
            code: None,
            reason: "",
        }),
        1 => Err(err(close::PROTOCOL, "close payload of one byte")),
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            let valid = matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999);
            if !valid {
                return Err(err(close::PROTOCOL, "invalid close code"));
            }
            let reason = akio_buf::scan::utf8_text(&payload[2..])
                .ok_or_else(|| err(close::INVALID_DATA, "close reason is not UTF-8"))?;
            Ok(EventRef::Close {
                code: Some(code),
                reason,
            })
        }
    }
}

/// Encodes a frame header (with the masking key when `mask` is set) into a stack buffer;
/// returns it and its length.
pub(crate) fn frame_header(
    opcode: Opcode,
    fin: bool,
    rsv1: bool,
    len: usize,
    mask: Option<[u8; 4]>,
) -> ([u8; 14], usize) {
    let mut h = [0u8; 14];
    h[0] = (u8::from(fin) << 7) | (u8::from(rsv1) << 6) | opcode as u8;
    let m = if mask.is_some() { 0x80 } else { 0 };
    let mut at = match len {
        n if n < 126 => {
            h[1] = m | n as u8;
            2
        }
        n if n < 65_536 => {
            h[1] = m | 126;
            h[2..4].copy_from_slice(&(n as u16).to_be_bytes());
            4
        }
        n => {
            h[1] = m | 127;
            h[2..10].copy_from_slice(&(n as u64).to_be_bytes());
            10
        }
    };
    if let Some(k) = mask {
        h[at..at + 4].copy_from_slice(&k);
        at += 4;
    }
    (h, at)
}

/// Appends one unmasked (server → client) frame to `out`. `rsv1` marks a compressed message.
pub fn encode_frame(opcode: Opcode, fin: bool, rsv1: bool, payload: &[u8], out: &mut Vec<u8>) {
    let (h, n) = frame_header(opcode, fin, rsv1, payload.len(), None);
    out.reserve(n + payload.len());
    out.extend_from_slice(&h[..n]);
    out.extend_from_slice(payload);
}

/// Appends one masked (client → server) frame to `out`, masking the payload with `key`.
pub fn encode_frame_masked(
    opcode: Opcode,
    fin: bool,
    rsv1: bool,
    payload: &[u8],
    key: [u8; 4],
    out: &mut Vec<u8>,
) {
    let (h, n) = frame_header(opcode, fin, rsv1, payload.len(), Some(key));
    out.reserve(n + payload.len());
    out.extend_from_slice(&h[..n]);
    akio_buf::scan::unmask_extend(out, payload, key, 0);
}

/// Encodes a close frame body: status code and reason (truncated to fit a control frame).
pub fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    let mut end = reason.len().min(123);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    p.extend_from_slice(&reason.as_bytes()[..end]);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a masked client frame.
    fn client_frame(opcode: u8, fin: bool, payload: &[u8]) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut f = vec![(u8::from(fin) << 7) | opcode];
        match payload.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n if n < 65_536 => {
                f.push(0x80 | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(0x80 | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    fn decode_split(wire: &[u8], split: usize) -> Result<Vec<Event>, ProtocolError> {
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        let mut out = Vec::new();
        for piece in wire.chunks(split.max(1)) {
            d.decode(piece, &mut out)?;
        }
        Ok(out)
    }

    #[test]
    fn rfc_example_masked_hello() {
        // RFC 6455 5.7: a single-frame masked text message "Hello".
        let wire = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert_eq!(
            decode_split(&wire, 64).unwrap(),
            vec![Event::Text("Hello".into())]
        );
    }

    #[test]
    fn messages_survive_any_split_and_size_class() {
        for len in [0usize, 1, 125, 126, 127, 65_535, 65_536, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let wire = client_frame(2, true, &payload);
            for split in [1usize, 2, 3, 7, 13, 1000, wire.len()] {
                let ev = decode_split(&wire, split).unwrap();
                assert_eq!(
                    ev,
                    vec![Event::Binary(payload.clone())],
                    "len {len} split {split}"
                );
            }
        }
    }

    #[test]
    fn fragmentation_with_interleaved_control_frames() {
        let mut wire = client_frame(1, false, b"Hel");
        wire.extend(client_frame(9, true, b"ping")); // control frames may interleave
        wire.extend(client_frame(0, false, b"lo "));
        wire.extend(client_frame(0, true, b"world"));
        let ev = decode_split(&wire, 5).unwrap();
        assert_eq!(
            ev,
            vec![
                Event::Ping(b"ping".to_vec()),
                Event::Text("Hello world".into())
            ]
        );
    }

    #[test]
    fn utf8_split_across_fragments_is_fine_and_invalid_fails_fast() {
        let euro = "€".as_bytes(); // 3 bytes
        let mut wire = client_frame(1, false, &euro[..1]);
        wire.extend(client_frame(0, false, &euro[1..2]));
        wire.extend(client_frame(0, true, &euro[2..]));
        assert_eq!(
            decode_split(&wire, 64).unwrap(),
            vec![Event::Text("€".into())]
        );
        // An invalid byte in the first fragment fails before the message ends.
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        let e = d
            .decode(
                &client_frame(1, false, &[0x66, 0xff, 0x6f]),
                &mut Vec::new(),
            )
            .unwrap_err();
        assert_eq!(e.code, close::INVALID_DATA);
        // Truncated sequence at the end of a message is invalid too.
        let e = decode_split(&client_frame(1, true, &euro[..2]), 64).unwrap_err();
        assert_eq!(e.code, close::INVALID_DATA);
    }

    #[test]
    fn protocol_violations() {
        let bad = |wire: Vec<u8>| decode_split(&wire, 64).unwrap_err().code;
        // Unmasked client frame.
        assert_eq!(bad(vec![0x81, 0x01, b'x']), close::PROTOCOL);
        // RSV bits, unknown opcode.
        assert_eq!(
            bad({
                let mut f = client_frame(1, true, b"x");
                f[0] |= 0x40;
                f
            }),
            close::PROTOCOL
        );
        assert_eq!(bad(client_frame(3, true, b"x")), close::PROTOCOL);
        // Fragmented / oversized control frames.
        assert_eq!(bad(client_frame(9, false, b"x")), close::PROTOCOL);
        assert_eq!(bad(client_frame(9, true, &[0; 126])), close::PROTOCOL);
        // Continuation without a start; a new message inside a fragmented one.
        assert_eq!(bad(client_frame(0, true, b"x")), close::PROTOCOL);
        let mut w = client_frame(1, false, b"a");
        w.extend(client_frame(1, true, b"b"));
        assert_eq!(bad(w), close::PROTOCOL);
        // Non-minimal length.
        let mut f = vec![0x82, 0x80 | 126, 0, 5, 1, 2, 3, 4];
        f.extend([0; 5]);
        assert_eq!(bad(f), close::PROTOCOL);
    }

    #[test]
    fn close_frames() {
        let ok = |payload: &[u8]| decode_split(&client_frame(8, true, payload), 64);
        assert_eq!(
            ok(&[]).unwrap(),
            vec![Event::Close {
                code: None,
                reason: String::new()
            }]
        );
        assert_eq!(
            ok(&close_payload(1000, "bye")).unwrap(),
            vec![Event::Close {
                code: Some(1000),
                reason: "bye".into()
            }]
        );
        assert!(ok(&[0x03]).is_err(), "one-byte payload");
        for code in [999u16, 1004, 1005, 1006, 1012, 1015, 2999, 5000] {
            assert_eq!(
                ok(&close_payload(code, "")).unwrap_err().code,
                close::PROTOCOL,
                "{code}"
            );
        }
        assert!(ok(&close_payload(3000, "")).is_ok());
        assert_eq!(
            ok(&[0x03, 0xe8, 0xff]).unwrap_err().code,
            close::INVALID_DATA
        );
    }

    #[test]
    fn size_limit() {
        let mut d = Decoder::new(Role::Server, 10, None);
        let e = d
            .decode(&client_frame(2, true, &[0; 11]), &mut Vec::new())
            .unwrap_err();
        assert_eq!(e.code, close::TOO_BIG);
        let mut d = Decoder::new(Role::Server, 10, None);
        let mut w = client_frame(2, false, &[0; 6]);
        w.extend(client_frame(0, true, &[0; 6]));
        assert_eq!(
            d.decode(&w, &mut Vec::new()).unwrap_err().code,
            close::TOO_BIG
        );
    }

    /// A compressed message fragmented without FIN forever is cut at the raw-bytes cap (1009)
    /// instead of buffering without limit; before the fix `!compressed` skipped both checks.
    #[test]
    fn compressed_fragments_without_fin_are_bounded() {
        let max = 1000;
        let cap = max_compressed(max);
        let mut d = Decoder::new(Role::Server, max, Some(Inflater::new(false)));
        let mut first = client_frame(2, false, &[0u8; 100]);
        first[0] |= 0x40; // RSV1: compressed
        let mut out = Vec::new();
        d.decode(&first, &mut out).unwrap();
        let mut sent = 100;
        let e = loop {
            match d.decode(&client_frame(0, false, &[0u8; 100]), &mut out) {
                Ok(()) => sent += 100,
                Err(e) => break e,
            }
            assert!(sent <= cap, "buffered {sent} raw bytes past the cap {cap}");
        };
        assert_eq!(e.code, close::TOO_BIG);
        assert!(sent + 100 > cap);
        // One frame that alone passes the cap is refused from its header, before buffering.
        let mut d = Decoder::new(Role::Server, max, Some(Inflater::new(false)));
        let mut f = client_frame(2, false, &vec![0u8; cap + 1]);
        f[0] |= 0x40;
        assert_eq!(
            d.decode(&f[..16], &mut Vec::new()).unwrap_err().code,
            close::TOO_BIG
        );
    }

    /// Incompressible data at exactly the message limit still decodes: the raw cap leaves room
    /// for deflate's expansion. Messages after it reuse the compressed buffer.
    #[test]
    fn compressed_message_at_the_limit_decodes() {
        let max = 70_000;
        let mut x = 0x1234_5678u32;
        let data: Vec<u8> = (0..max)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let mut def = crate::deflate::Deflater::new(false, 15);
        let mut d = Decoder::new(Role::Server, max, Some(Inflater::new(false)));
        for msg in [&data[..], &data[..max - 1], b"small"] {
            let z = def.deflate(msg);
            assert!(z.len() <= max_compressed(max));
            let mut f = client_frame(2, true, &z);
            f[0] |= 0x40;
            let mut out = Vec::new();
            d.decode(&f, &mut out).unwrap();
            assert_eq!(out, vec![Event::Binary(msg.to_vec())]);
        }
        // Over the limit by one byte: refused after inflating.
        let mut big = data.clone();
        big.push(1);
        let mut f = client_frame(2, true, &def.deflate(&big));
        f[0] |= 0x40;
        assert_eq!(
            d.decode(&f, &mut Vec::new()).unwrap_err().code,
            close::TOO_BIG
        );
    }

    #[test]
    fn encode_frame_sizes_and_close_payload_truncation() {
        let mut out = Vec::new();
        encode_frame(Opcode::Text, true, false, b"hi", &mut out);
        assert_eq!(out, [0x81, 2, b'h', b'i']);
        let mut out = Vec::new();
        encode_frame(Opcode::Binary, true, false, &[7; 300], &mut out);
        assert_eq!(&out[..4], &[0x82, 126, 1, 44]);
        let mut out = Vec::new();
        encode_frame(Opcode::Binary, true, false, &vec![0; 70_000], &mut out);
        assert_eq!(&out[..2], &[0x82, 127]);
        assert_eq!(u64::from_be_bytes(out[2..10].try_into().unwrap()), 70_000);
        // A long reason is cut at a char boundary so the control frame stays <= 125 bytes.
        let p = close_payload(1000, &"é".repeat(100));
        assert!(p.len() <= 125);
        assert!(std::str::from_utf8(&p[2..]).is_ok());
    }

    #[test]
    fn masked_frames_decode_on_the_server_side() {
        for len in [0usize, 5, 125, 126, 65_535, 65_536, 70_001] {
            let payload: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
            let mut wire = Vec::new();
            encode_frame_masked(
                Opcode::Binary,
                true,
                false,
                &payload,
                [9, 8, 7, 6],
                &mut wire,
            );
            assert_eq!(
                decode_split(&wire, 1000).unwrap(),
                vec![Event::Binary(payload)]
            );
        }
        // And unmasked server frames decode on the client side.
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, b"hi", &mut wire);
        let mut d = Decoder::new(Role::Client, 1 << 20, None);
        let mut out = Vec::new();
        d.decode(&wire, &mut out).unwrap();
        assert_eq!(out, vec![Event::Text("hi".into())]);
        let mut wire = Vec::new();
        encode_frame_masked(Opcode::Text, true, false, b"hi", [1, 2, 3, 4], &mut wire);
        let mut d = Decoder::new(Role::Client, 1 << 20, None);
        assert_eq!(d.decode(&wire, &mut out).unwrap_err().code, close::PROTOCOL);
    }

    #[test]
    fn unmask_matches_the_naive_loop_at_every_offset() {
        let data: Vec<u8> = (0..100).map(|i| (i * 7) as u8).collect();
        let mask = [1, 2, 3, 4];
        for pos in 0..8 {
            let mut a = data.clone();
            unmask(&mut a, mask, pos);
            let b: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, x)| x ^ mask[(i + pos) % 4])
                .collect();
            assert_eq!(a, b, "pos {pos}");
        }
    }

    #[test]
    fn whole_frames_in_one_read_match_the_byte_at_a_time_path() {
        // Several whole messages (the fast path), a fragmented one with a ping inside, a
        // close: every split gives the same events as one read.
        let mut wire = Vec::new();
        wire.extend(client_frame(0x1, true, b"one"));
        wire.extend(client_frame(0x2, true, &[0u8; 300]));
        wire.extend(client_frame(0x1, true, b""));
        wire.extend(client_frame(0x1, false, "\u{20ac}".as_bytes()));
        wire.extend(client_frame(0x9, true, b"p"));
        wire.extend(client_frame(0x0, true, b"!"));
        wire.extend(client_frame(0x1, true, "\u{e9}t\u{e9}".as_bytes()));
        wire.extend(client_frame(0x8, true, &[0x03, 0xe8, b'b', b'y', b'e']));
        let want = vec![
            Event::Text("one".into()),
            Event::Binary(vec![0; 300]),
            Event::Text(String::new()),
            Event::Ping(b"p".to_vec()),
            Event::Text("\u{20ac}!".into()),
            Event::Text("\u{e9}t\u{e9}".into()),
            Event::Close {
                code: Some(1000),
                reason: "bye".into(),
            },
        ];
        for split in [1, 2, 3, 7, 64, wire.len()] {
            assert_eq!(decode_split(&wire, split).unwrap(), want, "split {split}");
        }
    }

    #[test]
    fn whole_frame_errors_match_the_general_path() {
        let mut bad = client_frame(0x1, true, b"ok");
        bad.extend(client_frame(0x1, true, &[0xff, 0xfe]));
        for split in [1, bad.len()] {
            let mut d = Decoder::new(Role::Server, 1 << 20, None);
            let mut out = Vec::new();
            let mut e = None;
            for piece in bad.chunks(split) {
                if let Err(x) = d.decode(piece, &mut out) {
                    e = Some(x);
                    break;
                }
            }
            assert_eq!(out, vec![Event::Text("ok".into())], "split {split}");
            assert_eq!(e.unwrap().code, close::INVALID_DATA, "split {split}");
        }
        // Over the limit in one read: rejected, not handed out.
        let mut d = Decoder::new(Role::Server, 10, None);
        let mut out = Vec::new();
        let e = d.decode(&client_frame(0x2, true, &[1; 11]), &mut out);
        assert_eq!(e.unwrap_err().code, close::TOO_BIG);
        assert!(out.is_empty());
        // An unmasked client frame in one read is still a protocol error.
        let mut wire = Vec::new();
        encode_frame(Opcode::Text, true, false, b"hi", &mut wire);
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        assert_eq!(d.decode(&wire, &mut out).unwrap_err().code, close::PROTOCOL);
    }

    #[test]
    fn decode_ref_borrows_and_stops_when_asked() {
        let mut wire = Vec::new();
        for m in [&b"a"[..], b"bb", b"ccc"] {
            wire.extend(client_frame(0x2, true, m));
        }
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        let mut seen = Vec::new();
        d.decode_ref(&wire, |ev| {
            if let EventRef::Binary(b) = ev {
                seen.push(b.to_vec());
            }
            seen.len() < 2
        })
        .unwrap();
        assert_eq!(seen, vec![b"a".to_vec(), b"bb".to_vec()]);
        // The client side borrows unmasked payloads straight from the input.
        let mut wire = Vec::new();
        encode_frame(Opcode::Binary, true, false, b"xyz", &mut wire);
        let mut d = Decoder::new(Role::Client, 1 << 20, None);
        let base = wire.as_ptr() as usize;
        d.decode_ref(&wire, |ev| {
            let EventRef::Binary(b) = ev else {
                panic!("{ev:?}")
            };
            assert_eq!(b, b"xyz");
            assert_eq!(b.as_ptr() as usize, base + 2);
            true
        })
        .unwrap();
    }

    /// Short masked text and binary frames (the decoder's fast path): every length up to 125,
    /// whole, split at every byte, and back to back; over the size limit and invalid UTF-8 are
    /// still refused.
    #[test]
    fn short_masked_frames_decode_whole_split_and_back_to_back() {
        for len in 0..=125usize {
            for (op, text) in [(Opcode::Text, true), (Opcode::Binary, false)] {
                let payload: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
                let mut wire = Vec::new();
                encode_frame_masked(op, true, false, &payload, [9, 8, 7, 6], &mut wire);
                let want = || {
                    if text {
                        Event::Text(String::from_utf8(payload.clone()).unwrap())
                    } else {
                        Event::Binary(payload.clone())
                    }
                };
                for cut in 0..=wire.len() {
                    let mut d = Decoder::new(Role::Server, 1 << 20, None);
                    let mut out = Vec::new();
                    d.decode(&wire[..cut], &mut out).unwrap();
                    d.decode(&wire[cut..], &mut out).unwrap();
                    assert_eq!(out, vec![want()], "len {len} cut {cut}");
                }
                let twice = [wire.clone(), wire.clone()].concat();
                let mut d = Decoder::new(Role::Server, 1 << 20, None);
                let mut out = Vec::new();
                d.decode(&twice, &mut out).unwrap();
                assert_eq!(out.len(), 2, "len {len}");
                if len > 0 {
                    let mut d = Decoder::new(Role::Server, len - 1, None);
                    let e = d.decode(&wire, &mut Vec::new()).unwrap_err();
                    assert_eq!(e.code, close::TOO_BIG, "len {len}");
                }
            }
        }
        let mut wire = Vec::new();
        encode_frame_masked(
            Opcode::Text,
            true,
            false,
            &[0xff, 0xfe],
            [1, 2, 3, 4],
            &mut wire,
        );
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        let e = d.decode(&wire, &mut Vec::new()).unwrap_err();
        assert_eq!(e.code, close::INVALID_DATA);
    }

    #[test]
    fn unmask_copy_matches_unmask_at_every_length() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in 0..40 {
            let src: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(31)).collect();
            let mut want = src.clone();
            unmask(&mut want, mask, 0);
            let mut got = vec![0xee; len];
            unmask_copy(&src, &mut got, mask);
            assert_eq!(got, want, "len {len}");
        }
    }

    #[test]
    fn the_message_buffer_is_reused_and_bounded() {
        let mut d = Decoder::new(Role::Server, 1 << 20, None);
        d.decode_ref(&client_frame(0x2, true, &[7; 1000]), |_| true)
            .unwrap();
        let cap = d.mbuf.capacity();
        assert!(cap >= 1000);
        let ptr = d.mbuf.as_ptr();
        d.decode_ref(&client_frame(0x2, true, &[8; 900]), |_| true)
            .unwrap();
        assert_eq!(d.mbuf.as_ptr(), ptr, "reused, not reallocated");
        // A message larger than KEEP_BUF is not kept.
        d.decode_ref(&client_frame(0x2, true, &vec![9; KEEP_BUF + 1]), |_| true)
            .unwrap();
        assert!(d.mbuf.capacity() <= KEEP_BUF);
        // Growing from 40 KiB to 64 KiB stays clamped to KEEP_BUF and reuses the buffer.
        d.decode_ref(&client_frame(0x2, true, &vec![5; 40_000]), |_| true)
            .unwrap();
        d.decode_ref(&client_frame(0x2, true, &vec![6; KEEP_BUF]), |_| true)
            .unwrap();
        assert_eq!(d.mbuf.capacity(), KEEP_BUF);
    }

    #[test]
    fn medium_frames_and_control_fast_paths_match_general_path() {
        // Medium frames (126..=65535), ASCII and multi-byte UTF-8, server & client, plus
        // standalone and interleaved Ping/Pong control frames.
        for len in [126usize, 127, 1024, 4096, 65_535] {
            let ascii: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut wire = Vec::new();
            encode_frame_masked(Opcode::Text, true, false, &ascii, [3, 1, 4, 1], &mut wire);
            encode_frame_masked(Opcode::Ping, true, false, b"ping", [5, 9, 2, 6], &mut wire);
            encode_frame_masked(Opcode::Pong, true, false, b"pong!", [2, 7, 1, 8], &mut wire);
            let want = vec![
                Event::Text(String::from_utf8(ascii.clone()).unwrap()),
                Event::Ping(b"ping".to_vec()),
                Event::Pong(b"pong!".to_vec()),
            ];
            assert_eq!(
                decode_split(&wire, wire.len()).unwrap(),
                want,
                "srv len {len}"
            );
            assert_eq!(
                decode_split(&wire, 17).unwrap(),
                want,
                "srv split len {len}"
            );

            // Client side (unmasked)
            let mut cwire = Vec::new();
            encode_frame(Opcode::Text, true, false, &ascii, &mut cwire);
            encode_frame(Opcode::Ping, true, false, b"ping", &mut cwire);
            encode_frame(Opcode::Pong, true, false, b"pong!", &mut cwire);
            let mut cd = Decoder::new(Role::Client, 1 << 20, None);
            let mut cout = Vec::new();
            cd.decode(&cwire, &mut cout).unwrap();
            assert_eq!(cout, want, "cli len {len}");
        }
        // Invalid UTF-8 in medium frame (masked & unmasked) still fails with 1007.
        let mut bad = vec![b'a'; 300];
        bad[290] = 0xff;
        let mut swire = Vec::new();
        encode_frame_masked(Opcode::Text, true, false, &bad, [1, 2, 3, 4], &mut swire);
        assert_eq!(
            decode_split(&swire, swire.len()).unwrap_err().code,
            close::INVALID_DATA
        );
        let mut cwire = Vec::new();
        encode_frame(Opcode::Text, true, false, &bad, &mut cwire);
        let mut cd = Decoder::new(Role::Client, 1 << 20, None);
        assert_eq!(
            cd.decode(&cwire, &mut Vec::new()).unwrap_err().code,
            close::INVALID_DATA
        );
    }
    #[test]
    fn a_declared_frame_length_does_not_reserve_the_whole_message() {
        let mut hdr = vec![0x82, 0xff]; // FIN binary, 64-bit length, masked
        hdr.extend_from_slice(&(4u64 << 20).to_be_bytes());
        hdr.extend_from_slice(&[1, 2, 3, 4]);
        let mut d = Decoder::new(Role::Server, 16 << 20, None);
        d.decode_ref(&hdr, |_| true).unwrap();
        assert!(
            d.mbuf.capacity() <= KEEP_BUF,
            "reserved {} bytes before any payload",
            d.mbuf.capacity()
        );
    }

    #[test]
    fn fragment_count_limit_and_global_mem_cleanup() {
        let mut d = Decoder::new_lazy(Role::Server, 16 << 20, Some(true));
        let mut start = Vec::new();
        encode_frame_masked(
            Opcode::Binary,
            false,
            false,
            b"ab",
            [1, 2, 3, 4],
            &mut start,
        );
        d.decode_ref(&start, |_| true).unwrap();
        assert_eq!(d.charged, 2);
        assert!(GLOBAL_WS_MEM.load(Ordering::Relaxed) >= 2);
        let mut cont = Vec::new();
        encode_frame_masked(
            Opcode::Continue,
            false,
            false,
            b"c",
            [1, 2, 3, 4],
            &mut cont,
        );
        let mut hit = None;
        for _ in 0..=MAX_WS_FRAGMENTS + 2 {
            if let Err(e) = d.decode_ref(&cont, |_| true) {
                hit = Some(e);
                break;
            }
        }
        assert_eq!(hit.expect("fragment cap").code, close::TOO_BIG);
        assert!(d.charged > 2);
        assert!(GLOBAL_WS_MEM.load(Ordering::Relaxed) >= d.charged);
        d.release_charge();
        assert_eq!(d.charged, 0);
    }
}
