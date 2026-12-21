//! Streams of a connection: opening, writing, finishing, resetting and stopping them; the
//! frames that drive them; stream and connection flow control (RFC 9000 sections 2-4).

use super::super::frame::{TransportError, code};
use super::super::stream::{RecvBuf, SendBuf};
use super::*;
use crate::Error;

/// A stream's send side.
#[derive(Debug, Default)]
pub(crate) struct SendSide {
    pub buf: SendBuf,
    /// The peer's limit on our offsets.
    pub max_data: u64,
    /// RESET_STREAM: code, final size, acknowledged.
    pub reset: Option<(u64, u64, bool)>,
    /// STOP_SENDING code from the peer.
    pub stopped: Option<u64>,
    /// A write was refused (or no room reported): `Event::StreamWritable` once there is room.
    pub wait_writable: bool,
}

/// A stream's receive side.
#[derive(Debug, Default)]
pub(crate) struct RecvSide {
    pub buf: RecvBuf,
    /// The limit we advertised.
    pub max_data: u64,
    pub reset: Option<u64>,
    /// We sent STOP_SENDING: data is dropped.
    pub stop_sent: Option<u64>,
    pub fin_delivered: bool,
    /// Nothing more for the application: FIN or reset delivered.
    pub done: bool,
    /// The application holds reads: data stays here and the window is not extended.
    pub held: bool,
    /// Bytes pushed as `Event::StreamData` not yet consumed by the application handler
    /// (used when `Connection::defer_rx_credit` is enabled).
    pub unconsumed: u64,
    /// Whether a `StreamData(..., fin = true)` event is still unconsumed by the handler.
    pub fin_unconsumed: bool,
}

#[derive(Debug, Default)]
pub(crate) struct StreamState {
    pub send: Option<SendSide>,
    pub recv: Option<RecvSide>,
    pub(super) queued: bool,
    /// Data of the stream arrived in 0-RTT packets (server): possibly replayed.
    pub early: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Send,
    Recv,
}

fn di(dir: Dir) -> usize {
    match dir {
        Dir::Bi => 0,
        Dir::Uni => 1,
    }
}

impl Connection {
    fn new_stream(&self, id: StreamId) -> StreamState {
        let local = id.initiator() == self.side;
        let window = self
            .cfg
            .transport
            .stream_receive_window
            .min(super::super::coding::VARINT_MAX);
        let send = (id.dir() == Dir::Bi || local).then(|| SendSide {
            max_data: initial_send_window(&self.peer, self.side, id),
            ..SendSide::default()
        });
        let recv = (id.dir() == Dir::Bi || !local).then(|| RecvSide {
            max_data: window,
            ..RecvSide::default()
        });
        StreamState {
            send,
            recv,
            queued: false,
            early: false,
        }
    }

    /// Whether data of stream `id` arrived in 0-RTT packets (server): it may be a replay.
    pub fn is_early(&self, id: StreamId) -> bool {
        let raw = u64::from(id);
        self.early_streams.contains(&raw) || self.streams.get(&raw).is_some_and(|s| s.early)
    }

    /// Opens a stream of `dir`; `None` while the peer's limit is reached.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.is_closed() {
            return None;
        }
        let d = di(dir);
        let idx = self.next_local[d];
        if idx >= self.peer_max_streams[d] {
            if !self.streams_blocked[d] && self.tls_done {
                if dir == Dir::Bi {
                    self.pending.streams_blocked_bidi = true;
                } else {
                    self.pending.streams_blocked_uni = true;
                }
            }
            self.streams_blocked[d] = true;
            return None;
        }
        self.next_local[d] += 1;
        let id = StreamId::new(self.side, dir, idx);
        let s = self.new_stream(id);
        self.streams.insert(u64::from(id), s);
        Some(id)
    }

    fn send_side(&mut self, id: StreamId) -> Result<&mut SendSide, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if id.dir() == Dir::Uni && id.initiator() != self.side {
            return Err(Error::UnknownStream);
        }
        let s = self
            .streams
            .get_mut(&u64::from(id))
            .ok_or(Error::UnknownStream)?;
        let snd = s.send.as_mut().ok_or(Error::UnknownStream)?;
        if let Some(c) = snd.stopped {
            return Err(Error::Stopped(c));
        }
        if snd.reset.is_some() || snd.buf.fin {
            return Err(Error::UnknownStream);
        }
        Ok(snd)
    }

    /// The send buffer limits (`TransportConfig::stream_send_buffer` and `send_buffer`).
    fn send_caps(&self) -> (u64, u64) {
        let t = &self.cfg.transport;
        (t.stream_send_buffer.max(1), t.send_buffer.max(1))
    }

    /// Queues bytes on a stream. Refused with `Overloaded` while the stream holds
    /// `stream_send_buffer` bytes or the connection `send_buffer` bytes (written and not
    /// acknowledged yet); `Event::StreamWritable` follows once there is room again. A write
    /// accepted below the limits may pass them: a stream holds at most its limit plus one write.
    pub fn write(&mut self, id: StreamId, data: Bytes) -> Result<(), Error> {
        let (scap, ccap) = self.send_caps();
        let conn_full = self.send_held >= ccap;
        let raw = u64::from(id);
        let snd = self.send_side(id)?;
        if conn_full || snd.buf.held() >= scap {
            if !std::mem::replace(&mut snd.wait_writable, true) {
                self.writable_wait.push(raw);
            }
            return Err(Error::Overloaded);
        }
        let n = data.len() as u64;
        snd.buf.write(data);
        self.send_held += n;
        self.enqueue(raw);
        Ok(())
    }

    /// Bytes a stream can take before writes are refused (the smaller of its own room and the
    /// connection's). When it is zero, `Event::StreamWritable` follows once there is room.
    pub fn send_capacity(&mut self, id: StreamId) -> Result<u64, Error> {
        let (scap, ccap) = self.send_caps();
        let conn_room = ccap.saturating_sub(self.send_held);
        let raw = u64::from(id);
        let snd = self.send_side(id)?;
        let room = scap.saturating_sub(snd.buf.held()).min(conn_room);
        if room == 0 && !std::mem::replace(&mut snd.wait_writable, true) {
            self.writable_wait.push(raw);
        }
        Ok(room)
    }

    /// Streams waiting for room get `Event::StreamWritable` once their buffer and the
    /// connection's are back to three quarters of their limits (so a writer is not woken for
    /// every acknowledgment). Streams reset, stopped or finished meanwhile are dropped.
    fn check_writable(&mut self) {
        if self.writable_wait.is_empty() {
            return;
        }
        let (scap, ccap) = self.send_caps();
        if self.send_held > ccap - ccap / 4 {
            return;
        }
        let low = scap - scap / 4;
        let mut wait = std::mem::take(&mut self.writable_wait);
        let (streams, events) = (&mut self.streams, &mut self.events);
        wait.retain(|&raw| {
            let Some(snd) = streams.get_mut(&raw).and_then(|s| s.send.as_mut()) else {
                return false;
            };
            if snd.reset.is_some() || snd.stopped.is_some() || snd.buf.fin {
                snd.wait_writable = false;
                return false;
            }
            if snd.buf.held() > low {
                return true;
            }
            snd.wait_writable = false;
            events.push_back(Event::StreamWritable(StreamId::from_raw(raw)));
            false
        });
        self.writable_wait = wait;
    }

    /// Ends a stream after its queued bytes.
    pub fn finish(&mut self, id: StreamId) -> Result<(), Error> {
        let snd = self.send_side(id)?;
        snd.buf.fin = true;
        self.enqueue(u64::from(id));
        Ok(())
    }

    /// Abandons sending (RESET_STREAM).
    pub fn reset(&mut self, id: StreamId, code: u64) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if id.dir() == Dir::Uni && id.initiator() != self.side {
            return Err(Error::UnknownStream);
        }
        let raw = u64::from(id);
        let snd = self
            .streams
            .get_mut(&raw)
            .and_then(|s| s.send.as_mut())
            .ok_or(Error::UnknownStream)?;
        if snd.reset.is_some() {
            return Ok(());
        }
        let final_size = snd.buf.sent();
        snd.reset = Some((code, final_size, false));
        let held = snd.buf.held();
        let dropped = snd.buf.clear();
        self.stream_unacked = self.stream_unacked.saturating_sub(dropped);
        self.send_held = self.send_held.saturating_sub(held);
        self.pending.reset_stream.insert(raw);
        self.check_writable();
        Ok(())
    }

    /// Asks the peer to stop sending (STOP_SENDING).
    pub fn stop(&mut self, id: StreamId, code: u64) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if id.dir() == Dir::Uni && id.initiator() == self.side {
            return Err(Error::UnknownStream);
        }
        let raw = u64::from(id);
        let r = self
            .streams
            .get_mut(&raw)
            .and_then(|s| s.recv.as_mut())
            .ok_or(Error::UnknownStream)?;
        if r.done || r.stop_sent.is_some() {
            return Ok(());
        }
        r.stop_sent = Some(code);
        self.pending.stop_sending.insert(raw);
        if r.held {
            // What was held is dropped, and its connection credit returned.
            r.held = false;
            self.deliver_stream(raw);
        }
        Ok(())
    }

    /// Holds (or resumes) delivering a stream's data: held data stays in the stream's receive
    /// buffer and its window is not extended, so the peer stops at the window (flow control is
    /// the backpressure). Resuming delivers what arrived and extends the window.
    pub fn hold_reads(&mut self, id: StreamId, hold: bool) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if id.dir() == Dir::Uni && id.initiator() == self.side {
            return Err(Error::UnknownStream);
        }
        let raw = u64::from(id);
        let r = self
            .streams
            .get_mut(&raw)
            .and_then(|s| s.recv.as_mut())
            .ok_or(Error::UnknownStream)?;
        if r.held == hold || r.done || r.stop_sent.is_some() {
            return Ok(());
        }
        r.held = hold;
        if !hold {
            self.deliver_stream(raw);
        }
        Ok(())
    }

    /// Bytes written on a stream but not sent yet.
    pub fn queued_bytes(&self, id: StreamId) -> usize {
        self.streams
            .get(&u64::from(id))
            .and_then(|s| s.send.as_ref())
            .map_or(0, |s| s.buf.unsent() as usize)
    }

    /// The code of a STOP_SENDING the peer sent for this stream, if any.
    pub(crate) fn enqueue(&mut self, raw: u64) {
        if let Some(s) = self.streams.get_mut(&raw) {
            if !s.queued {
                s.queued = true;
                self.send_queue.push_back(raw);
            }
        }
    }

    pub(super) fn dequeued(&mut self, raw: u64) {
        if let Some(s) = self.streams.get_mut(&raw) {
            s.queued = false;
        }
    }

    pub(super) fn requeue_all_streams(&mut self) {
        let ids: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                s.send
                    .as_ref()
                    .is_some_and(|x| x.buf.unsent() > 0 || x.buf.has_lost())
            })
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            self.enqueue(id);
        }
    }

    /// Validates a stream id in a received frame, opening peer streams implicitly; `None` if the
    /// stream is already closed.
    fn stream_for(
        &mut self,
        raw: u64,
        need: Need,
    ) -> Result<Option<&mut StreamState>, TransportError> {
        let id = StreamId::from_raw(raw);
        let local = id.initiator() == self.side;
        let d = di(id.dir());
        if id.dir() == Dir::Uni {
            let ok = match need {
                Need::Recv => !local,
                Need::Send => local,
            };
            if !ok {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for the wrong direction of a stream",
                ));
            }
        }
        if local {
            if id.index() >= self.next_local[d] {
                return Err(TransportError::new(
                    code::STREAM_STATE_ERROR,
                    "frame for a stream not opened yet",
                ));
            }
        } else {
            if id.index() >= self.local_max_streams[d] {
                return Err(TransportError::new(
                    code::STREAM_LIMIT_ERROR,
                    "stream limit exceeded",
                ));
            }
            while self.peer_opened[d] <= id.index() {
                let nid = StreamId::new(id.initiator(), id.dir(), self.peer_opened[d]);
                self.peer_opened[d] += 1;
                let mut s = self.new_stream(nid);
                if self.rx_early {
                    s.early = true;
                    self.early_streams.insert(u64::from(nid));
                }
                self.streams.insert(u64::from(nid), s);
                self.events.push_back(Event::StreamOpened(nid));
            }
        }
        if self.rx_early {
            self.early_streams.insert(raw);
            if let Some(s) = self.streams.get_mut(&raw) {
                s.early = true;
            }
        }
        Ok(self.streams.get_mut(&raw))
    }

    pub(super) fn check_stream_id(&mut self, raw: u64, send: bool) -> Result<(), TransportError> {
        self.stream_for(raw, if send { Need::Send } else { Need::Recv })
            .map(|_| ())
    }

    pub(super) fn on_stream_frame(
        &mut self,
        raw: u64,
        offset: u64,
        data: Bytes,
        fin: bool,
    ) -> Result<(), TransportError> {
        let early = self.rx_early;
        let fragments = max_fragments(self.cfg.transport.stream_receive_window);
        let Some(s) = self.stream_for(raw, Need::Recv)? else {
            return Ok(());
        };
        s.early |= early;
        let Some(r) = s.recv.as_mut() else {
            return Ok(());
        };
        if r.done {
            return Ok(());
        }
        let end = offset + data.len() as u64;
        if end > r.max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "stream flow control exceeded",
            ));
        }
        let before = r.buf.max_seen;
        r.buf.insert(offset, data, fin)?;
        if r.buf.fragments() > fragments {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "stream data in too many out-of-order pieces",
            ));
        }
        let grown = r.buf.max_seen - before;
        self.rx_data += grown;
        if self.rx_data > self.rx_max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        self.deliver_stream(raw);
        if early {
            self.early_streams.insert(raw);
        }
        Ok(())
    }

    /// Hands in-order data of a stream to the application and extends the windows.
    fn deliver_stream(&mut self, raw: u64) {
        let id = StreamId::from_raw(raw);
        let window = self.cfg.transport.stream_receive_window;
        let Some(r) = self.streams.get_mut(&raw).and_then(|s| s.recv.as_mut()) else {
            return;
        };
        if r.held {
            return;
        }
        // Chunks go straight into the event queue (two temporary vectors per delivery showed up
        // in HTTP/3 profiles); the last one gets the FIN once the stream is known to be done.
        let mut delivered_queued = 0u64;
        let mut delivered_dropped = 0u64;
        let mut n = 0;
        while let Some(c) = r.buf.pop() {
            let len = c.len() as u64;
            if r.stop_sent.is_none() {
                delivered_queued += len;
                self.events.push_back(Event::StreamData(id, c, false));
                n += 1;
            } else {
                delivered_dropped += len;
            }
        }
        let finished = r.buf.finished();
        let mut fin_queued = false;
        if finished && n > 0 {
            if let Some(Event::StreamData(_, _, fin)) = self.events.back_mut() {
                *fin = true;
                fin_queued = true;
            }
        }
        if finished && !r.fin_delivered {
            r.fin_delivered = true;
            if n == 0 && r.stop_sent.is_none() {
                self.events
                    .push_back(Event::StreamData(id, Bytes::new(), true));
                fin_queued = true;
            }
        }
        if self.defer_rx_credit {
            r.unconsumed += delivered_queued;
            if fin_queued {
                r.fin_unconsumed = true;
            }
        }
        let consumed = r.buf.read_offset().saturating_sub(r.unconsumed);
        if !finished
            && r.buf.final_size.is_none()
            && r.max_data.saturating_sub(consumed) < window / 2
        {
            r.max_data = consumed + window;
            self.pending.max_stream_data.insert(raw);
        }
        if finished {
            r.done = true;
        }
        let credit_now = if self.defer_rx_credit {
            delivered_dropped
        } else {
            delivered_queued + delivered_dropped
        };
        if credit_now > 0 {
            self.credit_conn(credit_now);
        }
        if finished {
            self.maybe_free(raw);
        }
    }

    /// Accounts for `Event::StreamData(id, len, fin)` after the handler has processed it:
    /// extends stream and connection flow-control windows and retires finished peer streams.
    pub(crate) fn on_stream_data_consumed(&mut self, id: StreamId, len: usize, fin: bool) {
        if !self.defer_rx_credit {
            return;
        }
        let raw = u64::from(id);
        let window = self.cfg.transport.stream_receive_window;
        if let Some(r) = self.streams.get_mut(&raw).and_then(|s| s.recv.as_mut()) {
            r.unconsumed = r.unconsumed.saturating_sub(len as u64);
            if fin {
                r.fin_unconsumed = false;
            }
            let consumed = r.buf.read_offset().saturating_sub(r.unconsumed);
            if !r.held
                && !r.done
                && r.buf.final_size.is_none()
                && r.max_data.saturating_sub(consumed) < window / 2
            {
                r.max_data = consumed + window;
                self.pending.max_stream_data.insert(raw);
            }
        }
        if len > 0 {
            self.credit_conn(len as u64);
        }
        self.maybe_free(raw);
    }

    /// `n` bytes were consumed: extend the connection window when half of it is used.
    fn credit_conn(&mut self, n: u64) {
        self.rx_delivered += n;
        if let Some(w) = self.cfg.transport.receive_window {
            if self.rx_max_data - self.rx_delivered.min(self.rx_max_data) < w / 2 {
                self.rx_max_data = self.rx_delivered + w;
                self.pending.max_data = true;
            }
        }
    }

    pub(super) fn on_reset_stream(
        &mut self,
        raw: u64,
        code: u64,
        final_size: u64,
    ) -> Result<(), TransportError> {
        let Some(s) = self.stream_for(raw, Need::Recv)? else {
            return Ok(());
        };
        let Some(r) = s.recv.as_mut() else {
            return Ok(());
        };
        if r.reset.is_some() {
            return Ok(());
        }
        if r.buf.final_size.is_some_and(|f| f != final_size) || final_size < r.buf.max_seen {
            return Err(TransportError::new(
                code::FINAL_SIZE_ERROR,
                "RESET_STREAM final size changed",
            ));
        }
        if final_size > r.max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "RESET_STREAM beyond the window",
            ));
        }
        let grown = final_size - r.buf.max_seen;
        r.buf.max_seen = final_size;
        let unread = final_size - r.buf.read_offset();
        let was_done = r.done;
        r.reset = Some(code);
        r.done = true;
        self.rx_data += grown;
        if self.rx_data > self.rx_max_data {
            return Err(TransportError::new(
                code::FLOW_CONTROL_ERROR,
                "connection flow control exceeded",
            ));
        }
        if !was_done {
            self.events
                .push_back(Event::StreamReset(StreamId::from_raw(raw), code));
        }
        self.pending.max_stream_data.remove(&raw);
        self.credit_conn(unread);
        self.maybe_free(raw);
        Ok(())
    }

    pub(in crate::proto) fn on_stop_sending(
        &mut self,
        raw: u64,
        code: u64,
    ) -> Result<(), TransportError> {
        let Some(s) = self.stream_for(raw, Need::Send)? else {
            return Ok(());
        };
        let Some(snd) = s.send.as_mut() else {
            return Ok(());
        };
        if snd.stopped.is_some() || snd.reset.is_some() {
            return Ok(());
        }
        snd.stopped = Some(code);
        let reset = !snd.buf.all_acked();
        if reset {
            // Answer with RESET_STREAM (RFC 9000 section 3.5).
            let final_size = snd.buf.sent();
            snd.reset = Some((code, final_size, false));
            let held = snd.buf.held();
            let dropped = snd.buf.clear();
            self.stream_unacked = self.stream_unacked.saturating_sub(dropped);
            self.send_held = self.send_held.saturating_sub(held);
            self.pending.reset_stream.insert(raw);
        }
        self.events
            .push_back(Event::StreamStopped(StreamId::from_raw(raw), code));
        self.check_writable();
        Ok(())
    }

    pub(super) fn on_max_stream_data(&mut self, raw: u64, max: u64) -> Result<(), TransportError> {
        let Some(s) = self.stream_for(raw, Need::Send)? else {
            return Ok(());
        };
        let Some(snd) = s.send.as_mut() else {
            return Ok(());
        };
        if max > snd.max_data {
            snd.max_data = max;
            self.enqueue(raw);
        }
        Ok(())
    }

    pub(super) fn on_max_streams(&mut self, bidi: bool, max: u64) -> Result<(), TransportError> {
        if max > 1 << 60 {
            return Err(TransportError::new(
                code::FRAME_ENCODING_ERROR,
                "MAX_STREAMS above 2^60",
            ));
        }
        let d = usize::from(!bidi);
        if max > self.peer_max_streams[d] {
            self.peer_max_streams[d] = max;
            if self.streams_blocked[d] {
                self.streams_blocked[d] = false;
                self.events.push_back(Event::StreamsAvailable(if bidi {
                    Dir::Bi
                } else {
                    Dir::Uni
                }));
            }
        }
        Ok(())
    }

    pub(super) fn on_stream_acked(&mut self, raw: u64, off: u64, len: u64, fin: bool) {
        let Some(snd) = self.streams.get_mut(&raw).and_then(|s| s.send.as_mut()) else {
            return;
        };
        if snd.reset.is_some() {
            return;
        }
        let moved = snd.buf.on_ack(off..off + len, fin);
        self.stream_unacked = self.stream_unacked.saturating_sub(moved);
        self.send_held = self.send_held.saturating_sub(moved);
        if self.window_blocked && self.stream_unacked < self.cfg.transport.send_window {
            self.window_blocked = false;
            self.requeue_all_streams();
        }
        if moved > 0 {
            self.check_writable();
        }
        let Some(snd) = self.streams.get_mut(&raw).and_then(|s| s.send.as_mut()) else {
            return;
        };
        if snd.buf.all_acked() {
            self.maybe_free(raw);
        }
    }

    pub(super) fn on_stream_lost(&mut self, raw: u64, off: u64, len: u64, fin: bool) {
        let Some(snd) = self.streams.get_mut(&raw).and_then(|s| s.send.as_mut()) else {
            return;
        };
        if snd.reset.is_some() {
            return;
        }
        snd.buf.on_lost(off..off + len, fin);
        self.enqueue(raw);
    }

    pub(super) fn on_reset_acked(&mut self, raw: u64) {
        if let Some(snd) = self.streams.get_mut(&raw).and_then(|s| s.send.as_mut()) {
            if let Some(r) = snd.reset.as_mut() {
                r.2 = true;
            }
        }
        self.maybe_free(raw);
    }

    /// Forgets a stream whose both sides are over; a peer stream gives the peer a new one.
    fn maybe_free(&mut self, raw: u64) {
        let Some(s) = self.streams.get(&raw) else {
            return;
        };
        let send_done = s
            .send
            .as_ref()
            .is_none_or(|x| x.buf.all_acked() || x.reset.is_some_and(|r| r.2));
        let recv_done = s
            .recv
            .as_ref()
            .is_none_or(|x| x.done && x.unconsumed == 0 && !x.fin_unconsumed);
        if !(send_done && recv_done) {
            return;
        }
        self.streams.remove(&raw);
        let id = StreamId::from_raw(raw);
        if id.initiator() != self.side {
            let d = di(id.dir());
            self.local_closed[d] += 1;
            self.local_max_streams[d] += 1;
            // More credit in batches of an eighth of the limit, or at once when the peer is
            // about to run out.
            let t = &self.cfg.transport;
            let limit = u64::from(if d == 0 {
                t.max_concurrent_bidi_streams
            } else {
                t.max_concurrent_uni_streams
            });
            let step = (limit / 8).max(1);
            let unused = self.local_advertised[d].saturating_sub(self.peer_opened[d]);
            if self.local_max_streams[d] - self.local_advertised[d] >= step || unused < step {
                if d == 0 {
                    self.pending.max_streams_bidi = true;
                } else {
                    self.pending.max_streams_uni = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::sim::Sim;
    use super::*;
    use crate::types::TransportConfig;

    /// A connected server side, and the bound on runs of out-of-order data per stream.
    fn server() -> (Sim, usize) {
        let (mut sim, tls) = Sim::default_pair(7);
        sim.handshake(&tls, ConnConfig::new(TransportConfig::default(), true));
        let window = sim.sconn().cfg.transport.stream_receive_window;
        (sim, max_fragments(window))
    }

    #[test]
    fn out_of_order_pieces_are_bounded() {
        // One-byte pieces with gaps between: each is a run of its own. Up to the bound they
        // are held; one more closes the connection.
        let (mut sim, max) = server();
        let c = sim.sconn();
        for i in 0..max as u64 {
            c.on_stream_frame(0, 1 + 2 * i, Bytes::from_static(b"x"), false)
                .unwrap();
        }
        let r = &c.streams.get(&0).unwrap().recv.as_ref().unwrap().buf;
        assert_eq!((r.fragments(), r.buffered()), (max, max as u64));
        let e = c
            .on_stream_frame(0, 1 + 2 * max as u64, Bytes::from_static(b"x"), false)
            .unwrap_err();
        assert_eq!(e.code, code::FLOW_CONTROL_ERROR);
    }

    #[test]
    fn overlapping_pieces_hold_each_byte_once() {
        // The same out-of-order range sent again and again, at shifted offsets: the bytes
        // held stay the bytes covered, in one run, and arrive whole once the gap is filled.
        let (mut sim, _) = server();
        let c = sim.sconn();
        let data: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
        for _ in 0..3 {
            for at in (1000..3000).step_by(7) {
                let piece = Bytes::copy_from_slice(&data[at..at + 1000]);
                c.on_stream_frame(0, at as u64, piece, false).unwrap();
            }
        }
        // Covered: from 1000 to the end of the last piece.
        let end = (1000..3000).step_by(7).next_back().unwrap() as u64 + 1000;
        let r = &c.streams.get(&0).unwrap().recv.as_ref().unwrap().buf;
        assert_eq!((r.fragments(), r.buffered()), (1, end - 1000));
        c.on_stream_frame(0, 0, Bytes::copy_from_slice(&data[..1000]), false)
            .unwrap();
        let r = &mut c.streams.get_mut(&0).unwrap().recv.as_mut().unwrap().buf;
        let mut got = Vec::new();
        while let Some(b) = r.pop() {
            got.extend_from_slice(&b);
        }
        // Delivered already, or popped here.
        assert!(got.is_empty() || data.ends_with(&got));
        assert_eq!(r.read_offset(), end);
        assert_eq!((r.fragments(), r.buffered()), (0, 0));
    }

    #[test]
    fn lost_packets_in_a_full_window_stay_under_the_bound() {
        // Packet-sized frames over a whole stream window with every other one lost: far
        // fewer runs than the bound.
        let (mut sim, max) = server();
        let c = sim.sconn();
        let window = c.cfg.transport.stream_receive_window;
        let mut at = 1200;
        while at + 1200 <= window {
            c.on_stream_frame(0, at, Bytes::from(vec![1u8; 1200]), false)
                .unwrap();
            at += 2400;
        }
        let r = &c.streams.get(&0).unwrap().recv.as_ref().unwrap().buf;
        assert!(r.fragments() < max, "{} >= {max}", r.fragments());
    }

    #[test]
    fn zero_rtt_reset_and_stop_sending_mark_stream_early() {
        let (mut sim, _) = server();
        let c = sim.sconn();
        // Implicitly open stream 0 via 0-RTT RESET_STREAM.
        c.rx_early = true;
        c.on_reset_stream(0, 42, 0).unwrap();
        c.rx_early = false;
        assert!(
            c.is_early(StreamId::from_raw(0)),
            "0-RTT RESET_STREAM must mark stream as early"
        );
        // Implicitly open stream 4 via 0-RTT STOP_SENDING.
        c.rx_early = true;
        c.on_stop_sending(4, 7).unwrap();
        c.rx_early = false;
        assert!(
            c.is_early(StreamId::from_raw(4)),
            "0-RTT STOP_SENDING must mark stream as early"
        );
        // Stream 8 opened in 1-RTT must NOT be marked early.
        c.on_reset_stream(8, 1, 0).unwrap();
        assert!(!c.is_early(StreamId::from_raw(8)));
    }

    #[test]
    fn deferred_rx_credit_holds_windows_and_stream_retirement_until_consumed() {
        let (mut sim, _) = server();
        let c = sim.sconn();
        c.set_defer_rx_credit(true);
        let stream_win = c.cfg.transport.stream_receive_window;
        let conn_win = c.cfg.transport.receive_window.unwrap();
        let init_max_streams = c.local_max_streams[0];

        // Fill more than half of the stream window: with deferred credit, neither stream nor
        // connection window advances until the handler consumes the queued StreamData.
        let chunk = (stream_win / 2 + 1024) as usize;
        c.on_stream_frame(0, 0, Bytes::from(vec![b'a'; chunk]), false)
            .unwrap();
        assert_eq!(
            c.streams.get(&0).unwrap().recv.as_ref().unwrap().max_data,
            stream_win
        );
        assert_eq!(c.rx_max_data, conn_win);
        assert!(!c.pending.max_stream_data.contains(&0));
        assert!(!c.pending.max_data);

        // Sending past the initial stream window while unconsumed fails with FLOW_CONTROL_ERROR.
        let rest = (stream_win as usize) - chunk;
        c.on_stream_frame(0, chunk as u64, Bytes::from(vec![b'b'; rest]), false)
            .unwrap();
        let err = c
            .on_stream_frame(0, stream_win, Bytes::from_static(b"x"), false)
            .unwrap_err();
        assert_eq!(err.code, code::FLOW_CONTROL_ERROR);

        // Once the handler consumes the queued chunks, stream credit extends.
        c.on_stream_data_consumed(StreamId::from_raw(0), chunk, false);
        assert_eq!(
            c.streams.get(&0).unwrap().recv.as_ref().unwrap().max_data,
            chunk as u64 + stream_win
        );
        assert!(c.pending.max_stream_data.contains(&0));

        // Finishing a uni stream does not retire it (nor grant MAX_STREAMS) until FIN is consumed.
        let uni = StreamId::new(Side::Client, Dir::Uni, 0);
        let init_uni_max = c.local_max_streams[1];
        c.on_stream_frame(u64::from(uni), 0, Bytes::from_static(b"hi"), true)
            .unwrap();
        assert!(c.streams.contains_key(&u64::from(uni)));
        assert_eq!(c.local_max_streams[1], init_uni_max);
        assert_eq!(c.local_max_streams[0], init_max_streams);
        c.on_stream_data_consumed(uni, 2, true);
        assert!(!c.streams.contains_key(&u64::from(uni)));
        assert_eq!(c.local_max_streams[1], init_uni_max + 1);
    }
}
